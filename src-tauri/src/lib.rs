// Scanner API surface is ahead of the UI wiring (Phase 3+ consume the
// rest); dead-code lints would flag the not-yet-used parts.
#[allow(dead_code)]
mod scanner;
mod state;
mod usb;

use scanner::{BuiltinHashes, CleanReport, Finding, Progress, ScanReport};
use state::{derive_state, PersistedState, ProtectionState, Settings};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    AppHandle, Emitter, Manager, State, WindowEvent,
};
use usb::RemovableDrive;

struct AppState {
    persisted: Mutex<PersistedState>,
    config_path: Mutex<Option<PathBuf>>,
    /// Findings from the most recent scan, keyed by finding id,
    /// so clean_findings acts on exactly what the UI showed.
    last_findings: Mutex<HashMap<String, Finding>>,
    scanning: AtomicBool,
    cancel: AtomicBool,
}

impl AppState {
    fn new() -> Self {
        Self {
            persisted: Mutex::new(PersistedState::default()),
            config_path: Mutex::new(None),
            last_findings: Mutex::new(HashMap::new()),
            scanning: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
        }
    }
    fn save(&self) {
        if let (Ok(p), Ok(path)) = (self.persisted.lock(), self.config_path.lock()) {
            if let Some(path) = path.as_ref() {
                let _ = p.save(path);
            }
        }
    }
    fn protection(&self) -> (ProtectionState, &'static str) {
        let p = self.persisted.lock().unwrap();
        derive_state(
            self.scanning.load(Ordering::Relaxed),
            &p.settings,
            p.last_scan.as_ref(),
        )
    }
}

#[derive(Clone, serde::Serialize)]
struct AppStateView {
    settings: Settings,
    last_scan: Option<state::LastScanSummary>,
    state: ProtectionState,
    state_reason: String,
    scanning: bool,
}

fn view(state: &AppState) -> AppStateView {
    let (protection, reason) = state.protection();
    let p = state.persisted.lock().unwrap();
    AppStateView {
        settings: p.settings.clone(),
        last_scan: p.last_scan.clone(),
        state: protection,
        state_reason: reason.to_string(),
        scanning: state.scanning.load(Ordering::Relaxed),
    }
}

fn tray_labels(
    lang: &str,
    protection: ProtectionState,
) -> (&'static str, &'static str, &'static str, String) {
    // (open, quick scan, quit, tooltip). Language follows the UI pref;
    // "system" resolves by OS locale env as a cheap approximation —
    // the frontend pushes its resolved locale on load/change.
    let id = lang.starts_with("id");
    let status = match (id, protection) {
        (true, ProtectionState::Ok) => "Terlindungi",
        (true, ProtectionState::Bad) => "Virus ditemukan",
        (true, ProtectionState::Warn) => "Perlu perhatian",
        (true, ProtectionState::Scan) => "Sedang memeriksa",
        (false, ProtectionState::Ok) => "Protected",
        (false, ProtectionState::Bad) => "Virus found",
        (false, ProtectionState::Warn) => "Needs attention",
        (false, ProtectionState::Scan) => "Scanning",
    };
    if id {
        (
            "Buka JagaPC",
            "Scan Cepat",
            "Keluar",
            format!("JagaPC — {status}"),
        )
    } else {
        (
            "Open JagaPC",
            "Quick Scan",
            "Quit",
            format!("JagaPC — {status}"),
        )
    }
}

fn refresh_tray(app: &AppHandle) {
    let state = app.state::<Arc<AppState>>();
    let (protection, _) = state.protection();
    let lang = state.persisted.lock().unwrap().settings.language.clone();
    let (open, quick, quit, tooltip) = tray_labels(&lang, protection);
    if let Some(tray) = app.tray_by_id("main-tray") {
        let _ = tray.set_tooltip(Some(&tooltip));
        if let (Ok(a), Ok(b), Ok(c)) = (
            MenuItem::with_id(app, "show", open, true, None::<&str>),
            MenuItem::with_id(app, "quick", quick, true, None::<&str>),
            MenuItem::with_id(app, "quit", quit, true, None::<&str>),
        ) {
            if let Ok(menu) = Menu::with_items(app, &[&a, &b, &c]) {
                let _ = tray.set_menu(Some(menu));
            }
        }
    }
}

fn emit_state(app: &AppHandle) {
    let state = app.state::<Arc<AppState>>();
    let _ = app.emit("app-state", view(&state));
    refresh_tray(app);
}

#[tauri::command]
fn get_app_state(state: State<'_, Arc<AppState>>) -> AppStateView {
    view(&state)
}

#[tauri::command]
fn update_settings(
    settings: Settings,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> AppStateView {
    state.persisted.lock().unwrap().settings = settings;
    state.save();
    emit_state(&app);
    view(&state)
}

#[tauri::command]
fn list_removable_drives() -> Vec<RemovableDrive> {
    usb::list_removable_drives()
}

#[tauri::command]
fn cancel_scan(state: State<'_, Arc<AppState>>) {
    state.cancel.store(true, Ordering::Relaxed);
}

fn startup_dir(app: &AppHandle) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let _ = app;
        std::env::var_os("APPDATA").map(|appdata| {
            PathBuf::from(appdata).join("Microsoft\\Windows\\Start Menu\\Programs\\Startup")
        })
    }
    #[cfg(not(windows))]
    {
        app.path()
            .home_dir()
            .ok()
            .map(|h| h.join(".config/autostart"))
    }
}

fn run_scan(
    app: &AppHandle,
    state: &Arc<AppState>,
    kind: &str,
    roots: Vec<PathBuf>,
) -> Result<ScanReport, String> {
    if state.scanning.swap(true, Ordering::Relaxed) {
        return Err("scan already running".into());
    }
    state.cancel.store(false, Ordering::Relaxed);
    emit_state(app);

    let app2 = app.clone();
    let mut last_emit = std::time::Instant::now();
    let mut progress = |p: Progress| {
        if last_emit.elapsed() >= Duration::from_millis(120) {
            last_emit = std::time::Instant::now();
            let _ = app2.emit("scan-progress", &p);
        }
    };
    let report = scanner::scan_paths(
        &roots,
        &BuiltinHashes::default(),
        &mut progress,
        &state.cancel,
    );

    {
        let mut store = state.last_findings.lock().unwrap();
        store.clear();
        for f in &report.findings {
            store.insert(f.id.clone(), f.clone());
        }
    }
    {
        let mut p = state.persisted.lock().unwrap();
        p.last_scan = Some(state::LastScanSummary {
            root: report.root.clone(),
            kind: kind.to_string(),
            finished_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            scanned_files: report.scanned_files,
            danger_count: report.danger_count,
            caution_count: report.caution_count,
            findings_count: report.findings.len() as u64,
            cancelled: report.cancelled,
            cleaned_unhidden: 0,
        });
    }
    state.save();
    state.scanning.store(false, Ordering::Relaxed);
    emit_state(app);
    Ok(report)
}

#[tauri::command]
async fn scan_path(
    path: String,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<ScanReport, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        run_scan(&app, &state, "manual", vec![PathBuf::from(path)])
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn scan_quick(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<ScanReport, String> {
    let roots = state::quick_targets(
        app.path().download_dir().ok(),
        app.path().desktop_dir().ok(),
        startup_dir(&app),
        &|p: &Path| p.exists(),
    );
    if roots.is_empty() {
        return Err("no quick-scan targets found".into());
    }
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || run_scan(&app, &state, "quick", roots))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn scan_usb(
    drive: Option<String>,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<ScanReport, String> {
    let target = match drive {
        Some(d) => d,
        None => usb::list_removable_drives()
            .first()
            .map(|d| d.path.clone())
            .ok_or_else(|| "no removable drive found".to_string())?,
    };
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        run_scan(&app, &state, "usb", vec![PathBuf::from(target)])
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn clean_findings(
    ids: Vec<String>,
    dry_run: bool,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<CleanReport, String> {
    let findings: Vec<Finding> = state
        .last_findings
        .lock()
        .map_err(|e| e.to_string())?
        .values()
        .cloned()
        .collect();
    let report = scanner::clean_findings(&findings, &ids, dry_run);
    if !dry_run && report.unhidden > 0 {
        let mut p = state.persisted.lock().unwrap();
        if let Some(last) = p.last_scan.as_mut() {
            last.cleaned_unhidden += report.unhidden;
            // Unhidden originals were caution findings; danger findings
            // stay until the Phase 3 quarantine vault exists.
            last.caution_count = last.caution_count.saturating_sub(report.unhidden);
        }
        drop(p);
        state.save();
        emit_state(&app);
    }
    Ok(report)
}

/// USB insertion watch: poll removable drives every 2s; on a new drive
/// (and protection enabled + mode not Off) show the window and emit
/// "usb-inserted" — the frontend prompts or auto-scans per usb_mode.
fn spawn_usb_watch(app: AppHandle) {
    std::thread::spawn(move || {
        let mut previous = usb::list_removable_drives();
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let current = usb::list_removable_drives();
            let inserted = usb::new_drives(&previous, &current);
            previous = current;
            if inserted.is_empty() {
                continue;
            }
            let state = app.state::<Arc<AppState>>();
            let (enabled, mode) = {
                let p = state.persisted.lock().unwrap();
                (p.settings.usb_protection, p.settings.usb_mode)
            };
            if !enabled || mode == state::UsbMode::Off {
                continue;
            }
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
            for drive in inserted {
                let _ = app.emit("usb-inserted", &drive);
            }
        }
    });
}

fn show_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = Arc::new(AppState::new());
    tauri::Builder::default()
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            get_app_state,
            update_settings,
            list_removable_drives,
            cancel_scan,
            scan_path,
            scan_quick,
            scan_usb,
            clean_findings
        ])
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app);
        }))
        .setup(|app| {
            // Load persisted settings + last scan from app config dir.
            let state = app.state::<Arc<AppState>>();
            if let Ok(dir) = app.path().app_config_dir() {
                let path = dir.join("state.json");
                *state.persisted.lock().unwrap() = PersistedState::load(&path);
                *state.config_path.lock().unwrap() = Some(path);
            }
            let (protection, _) = state.protection();
            let lang = state.persisted.lock().unwrap().settings.language.clone();
            let (open, quick, quit, tooltip) = tray_labels(&lang, protection);
            let menu = Menu::with_items(
                app,
                &[
                    &MenuItem::with_id(app, "show", open, true, None::<&str>)?,
                    &MenuItem::with_id(app, "quick", quick, true, None::<&str>)?,
                    &MenuItem::with_id(app, "quit", quit, true, None::<&str>)?,
                ],
            )?;
            TrayIconBuilder::with_id("main-tray")
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip(&tooltip)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main(app),
                    "quick" => {
                        show_main(app);
                        let _ = app.emit("tray-quick-scan", ());
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let tauri::tray::TrayIconEvent::DoubleClick { .. } = event {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;
            spawn_usb_watch(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // Close-to-tray: protection keeps running in the tray.
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running JagaPC");
}
