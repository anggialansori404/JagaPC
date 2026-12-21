// Scanner API surface is ahead of the UI wiring (Phase 3+ consume the
// rest); dead-code lints would flag the not-yet-used parts.
#[allow(dead_code)]
mod quarantine;
#[allow(dead_code)]
mod scanner;
mod state;
mod usb;

use quarantine::{AuditEntry, AuditLog, QuarantineItem, RestoreOutcome, Vault};
use scanner::{BuiltinHashes, CleanReport, Finding, Progress, ScanReport, Verdict};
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
    /// App data dir: quarantine vault + audit log live here.
    data_dir: Mutex<Option<PathBuf>>,
}

impl AppState {
    fn new() -> Self {
        Self {
            persisted: Mutex::new(PersistedState::default()),
            config_path: Mutex::new(None),
            last_findings: Mutex::new(HashMap::new()),
            scanning: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
            data_dir: Mutex::new(None),
        }
    }
    fn save(&self) {
        if let (Ok(p), Ok(path)) = (self.persisted.lock(), self.config_path.lock()) {
            if let Some(path) = path.as_ref() {
                let _ = p.save(path);
            }
        }
    }
    fn vault(&self) -> Result<Vault, String> {
        let dir = self
            .data_dir
            .lock()
            .map_err(|e| e.to_string())?
            .clone()
            .ok_or("app data dir not ready")?;
        Vault::open(dir.join("quarantine")).map_err(|e| e.to_string())
    }
    fn audit(&self) -> Option<AuditLog> {
        self.data_dir
            .lock()
            .ok()
            .and_then(|d| d.clone())
            .map(|d| AuditLog::open(d.join("audit.jsonl")))
    }
    fn audit_log(&self, event: &str, detail: serde_json::Value) {
        if let Some(log) = self.audit() {
            log.append(event, detail);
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
    quarantine_count: usize,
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
        quarantine_count: state.vault().map(|v| v.count()).unwrap_or(0),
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
    state.audit_log(
        "settings_changed",
        serde_json::json!({
            "language": settings.language,
            "usb_protection": settings.usb_protection,
            "usb_mode": format!("{:?}", settings.usb_mode).to_lowercase(),
        }),
    );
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
    state.audit_log(
        "scan_finished",
        serde_json::json!({
            "kind": kind,
            "root": report.root,
            "scanned_files": report.scanned_files,
            "danger": report.danger_count,
            "caution": report.caution_count,
            "cancelled": report.cancelled,
        }),
    );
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
    let source = state
        .persisted
        .lock()
        .map_err(|e| e.to_string())?
        .last_scan
        .as_ref()
        .map(|l| l.root.clone())
        .unwrap_or_default();
    let vault = state.vault()?;
    let report = quarantine::clean_with_vault(
        &findings,
        &ids,
        dry_run,
        &source,
        &vault,
        &mut scanner::clear_hidden_system,
    );
    if !dry_run && (report.unhidden > 0 || report.quarantined > 0) {
        // Handled findings leave the pending set so a second clean
        // never re-acts on files that are already gone/unhidden.
        let handled: std::collections::HashSet<&str> = report
            .changes
            .iter()
            .filter(|c| c.result == "unhidden" || c.result == "quarantined")
            .map(|c| c.id.as_str())
            .collect();
        state
            .last_findings
            .lock()
            .unwrap()
            .retain(|id, _| !handled.contains(id.as_str()));
        {
            let mut p = state.persisted.lock().unwrap();
            if let Some(last) = p.last_scan.as_mut() {
                last.cleaned_unhidden += report.unhidden;
                // Danger quarantined -> Bad can finally clear.
                last.danger_count = last.danger_count.saturating_sub(report.quarantined);
                last.caution_count = last.caution_count.saturating_sub(report.unhidden);
            }
        }
        state.audit_log(
            "clean",
            serde_json::json!({
                "unhidden": report.unhidden,
                "quarantined": report.quarantined,
                "skipped": report.skipped,
            }),
        );
        state.save();
        emit_state(&app);
    }
    Ok(report)
}

/// Per-item quarantine for a caution finding (user's explicit choice).
#[tauri::command]
fn quarantine_finding(
    id: String,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<QuarantineItem, String> {
    let finding = state
        .last_findings
        .lock()
        .map_err(|e| e.to_string())?
        .get(&id)
        .cloned()
        .ok_or("finding not found")?;
    let source = state
        .persisted
        .lock()
        .map_err(|e| e.to_string())?
        .last_scan
        .as_ref()
        .map(|l| l.root.clone())
        .unwrap_or_default();
    let item = state
        .vault()?
        .isolate(&finding, &source)
        .map_err(|e| e.to_string())?;
    state.last_findings.lock().unwrap().remove(&id);
    {
        let mut p = state.persisted.lock().unwrap();
        if let Some(last) = p.last_scan.as_mut() {
            match finding.verdict {
                Verdict::Berbahaya => {
                    last.danger_count = last.danger_count.saturating_sub(1)
                }
                Verdict::HatiHati => {
                    last.caution_count = last.caution_count.saturating_sub(1)
                }
                Verdict::Aman => {}
            }
        }
    }
    state.audit_log(
        "quarantine",
        serde_json::json!({"name": item.name, "id": item.id, "path": item.original_path}),
    );
    state.save();
    emit_state(&app);
    Ok(item)
}

#[tauri::command]
fn list_quarantine(state: State<'_, Arc<AppState>>) -> Result<Vec<QuarantineItem>, String> {
    let mut items = state.vault()?.list();
    items.sort_by_key(|a| std::cmp::Reverse(a.quarantined_at_unix));
    Ok(items)
}

#[tauri::command]
fn restore_quarantine(
    id: String,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<RestoreOutcome, String> {
    let outcome = state
        .vault()?
        .restore(&id)
        .map_err(|e| e.to_string())?;
    state.audit_log(
        "quarantine_restore",
        serde_json::json!({"id": id, "restored_path": outcome.restored_path, "renamed": outcome.renamed}),
    );
    emit_state(&app);
    Ok(outcome)
}

#[tauri::command]
fn delete_quarantine(
    id: String,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<QuarantineItem, String> {
    let item = state
        .vault()?
        .delete(&id)
        .map_err(|e| e.to_string())?;
    state.audit_log(
        "quarantine_delete",
        serde_json::json!({"id": item.id, "name": item.name, "path": item.original_path}),
    );
    emit_state(&app);
    Ok(item)
}

#[tauri::command]
fn list_audit(
    limit: usize,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<AuditEntry>, String> {
    Ok(state
        .audit()
        .map(|log| log.read_last(limit.min(200)))
        .unwrap_or_default())
}

/// Export audit CSV to Downloads (no dialog plugin); returns the path.
#[tauri::command]
fn export_audit(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let log = state.audit().ok_or("app data dir not ready")?;
    let dir = app
        .path()
        .download_dir()
        .map_err(|e| e.to_string())?;
    let dest = dir.join(format!(
        "jagapc-audit-{}.csv",
        quarantine::format_utc(quarantine::now_unix()).replace([' ', ':'], "-")
    ));
    let rows = log.export_csv(&dest).map_err(|e| e.to_string())?;
    state.audit_log(
        "audit_export",
        serde_json::json!({"path": dest.to_string_lossy(), "rows": rows}),
    );
    Ok(dest.to_string_lossy().into_owned())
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
            clean_findings,
            quarantine_finding,
            list_quarantine,
            restore_quarantine,
            delete_quarantine,
            list_audit,
            export_audit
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
            if let Ok(dir) = app.path().app_data_dir() {
                *state.data_dir.lock().unwrap() = Some(dir);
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
