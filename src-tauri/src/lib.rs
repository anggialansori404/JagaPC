// Scanner API surface is ahead of the UI wiring (Phase 3+ consume the
// rest); dead-code lints would flag the not-yet-used parts.
mod autostart;
mod cli;
mod contextmenu;
mod download;
mod engine;
mod ml;
#[allow(clippy::chunks_exact_to_as_chunks, clippy::needless_range_loop, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::needless_lifetimes, clippy::identity_op, clippy::manual_range_contains)]
mod ml_features;
mod proc;
mod publisher;
#[allow(dead_code)]
mod quarantine;
#[allow(dead_code)]
mod scan_cache;
#[allow(dead_code)]
mod scanner;
mod sigpack;
mod state;
mod trust;
mod updater;
mod usb;
mod watcher;
mod yara_scan;

use quarantine::{AuditEntry, AuditLog, QuarantineItem, RestoreOutcome, Vault};
use scanner::{CleanReport, CombinedHashes, Finding, Progress, ScanReport, Verdict};
use state::{derive_state, DownloadMode, MlMode, PersistedState, ProtectionState, Settings};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{
    menu::{IsMenuItem, Menu, MenuItem},
    tray::TrayIconBuilder,
    AppHandle, Emitter, Manager, State, WindowEvent,
};
use usb::{EjectResult, RemovableDrive};

/// Headless scan CLI entry (main.rs `scan` subcommand).
pub fn cli_run(args: &[String]) -> i32 {
    cli::run(args)
}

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
    /// Loaded signature pack hashes (None = builtin only).
    pack_hashes: Mutex<Option<sigpack::PackHashes>>,
    /// EMBER2024 ML models from the signature pack (shadow mode).
    ml_models: Mutex<Arc<ml::MlModels>>,
    /// Runtime engine status (downloading progress etc.).
    engine_status: Mutex<Option<engine::EngineStatus>>,
    daemon: engine::Daemon,
    /// Downloads folder watched by the Phase 5 watcher thread.
    download_dir: Mutex<Option<PathBuf>>,
    /// Download findings awaiting the user's decision, by finding id.
    pending_downloads: Mutex<HashMap<String, Finding>>,
    /// (path, sha256) already checked by the watcher: never rescan
    /// the same content at the same path twice.
    checked_downloads: Mutex<std::collections::HashSet<(String, String)>>,
    /// Target from Explorer context menu (--scan-path), consumed by UI.
    pending_scan: Mutex<Option<String>>,
    /// True while the dedicated splash window owns a manual launch;
    /// main stays hidden until splash_done (or the watchdog) fires.
    splash_pending: AtomicBool,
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
            pack_hashes: Mutex::new(None),
            ml_models: Mutex::new(Arc::new(ml::MlModels::default())),
            engine_status: Mutex::new(None),
            daemon: engine::Daemon::new(),
            download_dir: Mutex::new(None),
            pending_downloads: Mutex::new(HashMap::new()),
            checked_downloads: Mutex::new(std::collections::HashSet::new()),
            pending_scan: Mutex::new(None),
            splash_pending: AtomicBool::new(false),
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
    fn data_path(&self) -> Option<PathBuf> {
        self.data_dir.lock().ok().and_then(|d| d.clone())
    }
    fn trust_store(&self) -> Result<trust::TrustStore, String> {
        let dir = self.data_path().ok_or("app data dir not ready")?;
        Ok(trust::TrustStore::open(dir.join("trust.json")))
    }
    fn publisher_check(&self) -> publisher::CachedPublisherCheck {
        // Cache lives in app data; before setup completes, a temp
        // dir keeps behaviour correct (just uncached across runs).
        let dir = self
            .data_path()
            .unwrap_or_else(std::env::temp_dir);
        publisher::CachedPublisherCheck::open(&dir)
    }
    fn trusted_hashes(&self) -> std::collections::HashSet<String> {
        match self.data_path() {
            Some(dir) => trust::trusted_hashes(&dir),
            None => Default::default(),
        }
    }
    fn pack_info(&self) -> sigpack::PackInfo {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match self.data_path() {
            Some(dir) => sigpack::pack_info(&dir, now),
            None => sigpack::PackInfo::builtin(),
        }
    }
    fn reload_pack(&self) {
        if let Some(dir) = self.data_path() {
            let loaded = sigpack::load_installed(&dir);
            let models = match &loaded {
                Some((manifest, _)) => ml::MlModels::load_verified(&dir, manifest),
                None => ml::MlModels::default(),
            };
            *self.ml_models.lock().unwrap() = Arc::new(models);
            *self.pack_hashes.lock().unwrap() = loaded.map(|(_, hashes)| hashes);
        }
    }
    /// ML shadow scorer for a scan: the loaded models when
    /// ml_mode=shadow, an empty (disabled) set when off. Scores
    /// are audit-log only; they never change verdicts.
    fn ml_scorer(&self) -> Arc<ml::MlModels> {
        if self.persisted.lock().unwrap().settings.ml_mode == MlMode::Shadow {
            self.ml_models.lock().unwrap().clone()
        } else {
            Arc::new(ml::MlModels::default())
        }
    }
    /// Record ML shadow scores in the audit log (the scan log /
    /// diagnostics record). One event per scored file.
    fn audit_ml_shadow(&self, context: &str, scores: &[scanner::MlShadowScore]) {
        // One serialized batch append: per-entry appends raced
        // other writers and broke the audit hash chain.
        if let Some(log) = self.audit() {
            let events: Vec<(String, serde_json::Value)> = scores
                .iter()
                .map(|m| {
                    (
                        "ml_shadow_score".to_string(),
                        serde_json::json!({
                            "context": context,
                            "name": m.name,
                            "path": m.path,
                            "sha256": m.sha256,
                            "score": m.score,
                            "model": m.model,
                        }),
                    )
                })
                .collect();
            log.append_batch(&events);
        }
    }
    fn engine_status(&self) -> engine::EngineStatus {
        if let Some(status) = self.engine_status.lock().unwrap().clone() {
            return status;
        }
        match self.data_path() {
            Some(dir) => engine::status(&dir),
            None => engine::EngineStatus::not_installed(),
        }
    }
    fn protection(&self) -> (ProtectionState, &'static str) {
        // A dangerous download awaiting a decision is Bad even if the
        // last manual scan was clean; caution download -> Warn.
        {
            let pending = self.pending_downloads.lock().unwrap();
            if pending.values().any(|f| f.verdict == Verdict::Berbahaya) {
                return (ProtectionState::Bad, "download_danger");
            }
            if pending.values().any(|f| f.verdict == Verdict::HatiHati)
                && !self.scanning.load(Ordering::Relaxed)
            {
                return (ProtectionState::Warn, "download_caution");
            }
        }
        let p = self.persisted.lock().unwrap();
        derive_state(
            self.scanning.load(Ordering::Relaxed),
            &p.settings,
            p.last_scan.as_ref(),
            self.pack_info().stale,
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
    pack: sigpack::PackInfo,
    engine: engine::EngineStatus,
    /// Baked OTA channel: "debug" | "release" (build-time, immutable).
    channel: String,
    app_version: String,
    /// MangCopy present on this PC (scan-while-copy works through it).
    mangcopy_detected: bool,
}

/// Best-effort MangCopy detection: per-user install dir first, then
/// Program Files. Informational only — the copy gate lives in MangCopy.
fn mangcopy_detected_in(bases: &[std::path::PathBuf]) -> bool {
    bases.iter().any(|b| {
        let dir = b.join("MangCopy");
        dir.join("MangCopy.exe").is_file()
            || std::fs::read_dir(&dir).map(|mut it| {
                it.any(|e| e.map(|e| e.path().extension().is_some_and(|x| x.eq_ignore_ascii_case("exe"))).unwrap_or(false))
            }).unwrap_or(false)
    })
}

fn mangcopy_detected() -> bool {
    let mut bases = Vec::new();
    for var in ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(v) = std::env::var(var) { bases.push(std::path::PathBuf::from(v)); }
    }
    mangcopy_detected_in(&bases)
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
        pack: state.pack_info(),
        engine: state.engine_status(),
        channel: updater::CHANNEL.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        mangcopy_detected: mangcopy_detected(),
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

/// Locked shield-J tray icons: shield color = protection status,
/// same slab J. Generated by scripts/gen_icons.py.
fn tray_icon(protection: ProtectionState) -> tauri::image::Image<'static> {
    let bytes: &[u8] = match protection {
        ProtectionState::Ok => include_bytes!("../icons/tray-ok.png"),
        ProtectionState::Warn => include_bytes!("../icons/tray-warn.png"),
        ProtectionState::Bad => include_bytes!("../icons/tray-bad.png"),
        ProtectionState::Scan => include_bytes!("../icons/tray-scan.png"),
    };
    tauri::image::Image::from_bytes(bytes).expect("bundled tray icon png")
}

/// Tray menu item id prefix for safe eject, e.g. "eject:E:".
const TRAY_EJECT_PREFIX: &str = "eject:";

fn tray_eject_label(lang: &str, drive_label: &str) -> String {
    if lang.starts_with("id") {
        format!("Keluarkan Flashdisk ({drive_label}) dengan Aman")
    } else {
        format!("Safely Eject Flash Drive ({drive_label})")
    }
}

/// Tray menu: open / quick scan / one safe-eject item per removable
/// drive currently plugged in / quit. Rebuilt on every refresh so
/// the eject items always match the drives actually present.
fn build_tray_menu(
    app: &AppHandle,
    lang: &str,
    protection: ProtectionState,
) -> tauri::Result<Menu<tauri::Wry>> {
    let (open, quick, quit, _tooltip) = tray_labels(lang, protection);
    let mut items = vec![
        MenuItem::with_id(app, "show", open, true, None::<&str>)?,
        MenuItem::with_id(app, "quick", quick, true, None::<&str>)?,
    ];
    for drive in usb::list_removable_drives() {
        items.push(MenuItem::with_id(
            app,
            format!("{TRAY_EJECT_PREFIX}{}", drive.label),
            tray_eject_label(lang, &drive.label),
            true,
            None::<&str>,
        )?);
    }
    items.push(MenuItem::with_id(app, "quit", quit, true, None::<&str>)?);
    let refs: Vec<&dyn IsMenuItem<tauri::Wry>> = items
        .iter()
        .map(|item| item as &dyn IsMenuItem<tauri::Wry>)
        .collect();
    Menu::with_items(app, &refs)
}

fn refresh_tray(app: &AppHandle) {
    let state = app.state::<Arc<AppState>>();
    let (protection, _) = state.protection();
    let lang = state.persisted.lock().unwrap().settings.language.clone();
    let (_open, _quick, _quit, tooltip) = tray_labels(&lang, protection);
    if let Some(tray) = app.tray_by_id("main-tray") {
        let _ = tray.set_icon(Some(tray_icon(protection)));
        let _ = tray.set_tooltip(Some(&tooltip));
        if let Ok(menu) = build_tray_menu(app, &lang, protection) {
            let _ = tray.set_menu(Some(menu));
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


#[derive(Clone, serde::Serialize)]
struct Diagnostics {
    app_version: String,
    channel: String,
    /// Resident memory of this process in MiB (None = unknown).
    app_ram_mb: Option<f64>,
    cache_entries: u64,
    cache_bytes: u64,
    pack_version: Option<String>,
    pack_age_days: Option<u64>,
    pack_signed: bool,
    engine_state: String,
    engine_version: Option<String>,
    quarantine_count: usize,
    /// ML shadow mode ("shadow" | "off") + models loaded from pack.
    ml_mode: String,
    ml_models: Vec<String>,
}

/// Resident set size of this process, MiB. Windows: working set via
/// GetProcessMemoryInfo; Linux: VmRSS. Best-effort, never fails.
fn app_ram_mb() -> Option<f64> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        // SAFETY: plain-old-data counters struct, zero is valid.
        let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let ok = unsafe {
            GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut counters,
                counters.cb,
            )
        };
        if ok != 0 && counters.WorkingSetSize > 0 {
            return Some(counters.WorkingSetSize as f64 / (1024.0 * 1024.0));
        }
        None
    }
    #[cfg(not(windows))]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let kb: f64 = status
            .lines()
            .find(|l| l.starts_with("VmRSS:"))?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()?;
        Some(kb / 1024.0)
    }
}

/// Small diagnostics for beta reports: idle RAM, scan-cache size,
/// signature-pack age. Read-only, nothing leaves the PC.
#[tauri::command]
fn get_diagnostics(state: State<'_, Arc<AppState>>) -> Diagnostics {
    let pack = state.pack_info();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (cache_entries, cache_bytes) = match state.data_path() {
        Some(dir) => {
            let file = dir.join("scan-cache.json");
            let bytes = std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
            let entries = std::fs::read_to_string(&file)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| {
                    v.get("entries")
                        .and_then(|e| e.as_object())
                        .map(|o| o.len() as u64)
                })
                .unwrap_or(0);
            (entries, bytes)
        }
        None => (0, 0),
    };
    let engine = state.engine_status();
    Diagnostics {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        channel: updater::CHANNEL.to_string(),
        app_ram_mb: app_ram_mb(),
        cache_entries,
        cache_bytes,
        pack_age_days: pack
            .created_at_unix
            .map(|created| now.saturating_sub(created) / 86_400),
        pack_version: pack.version,
        pack_signed: pack.signed,
        engine_state: engine.state,
        engine_version: engine.version,
        quarantine_count: state.vault().map(|v| v.list().len()).unwrap_or(0),
        ml_mode: match state.persisted.lock().unwrap().settings.ml_mode {
            MlMode::Shadow => "shadow".to_string(),
            MlMode::Off => "off".to_string(),
        },
        ml_models: state
            .ml_models
            .lock()
            .unwrap()
            .loaded_names()
            .into_iter()
            .map(str::to_string)
            .collect(),
    }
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
            "download_mode": format!("{:?}", settings.download_mode).to_lowercase(),
            "ml_mode": format!("{:?}", settings.ml_mode).to_lowercase(),
            "autostart": settings.autostart,
        }),
    );
    let autostart_changed = state.persisted.lock().unwrap().settings.autostart != settings.autostart;
    if autostart_changed {
        let _ = autostart::set_autostart(settings.autostart);
    }
    let _ = contextmenu::set_context_menu(settings.context_menu, &settings.language);
    state.persisted.lock().unwrap().settings = settings;
    state.save();
    emit_state(&app);
    view(&state)
}

#[tauri::command]
fn list_removable_drives() -> Vec<RemovableDrive> {
    usb::list_removable_drives()
}

/// Safe-eject one removable drive, shared by the UI command and the
/// tray menu. Refuses while a scan is running (ejecting the drive
/// mid-scan would corrupt the scan and possibly the filesystem).
/// Audits the outcome and refreshes tray + frontend drive lists.
/// Blocking; call off the UI thread.
fn do_eject(app: &AppHandle, drive: &str) -> EjectResult {
    let state = app.state::<Arc<AppState>>();
    let result = if state.scanning.load(Ordering::Relaxed) {
        match usb::parse_drive_letter(drive) {
            Some(letter) => EjectResult::new(letter, usb::BUSY, None),
            None => EjectResult {
                drive: drive.trim().to_string(),
                status: usb::INVALID.to_string(),
                detail: None,
            },
        }
    } else {
        usb::eject_drive(drive)
    };
    state.audit_log(
        if result.status == usb::EJECTED {
            "usb_ejected"
        } else {
            "usb_eject_failed"
        },
        serde_json::json!({
            "drive": result.drive,
            "status": result.status,
            "detail": result.detail,
        }),
    );
    let _ = app.emit("usb-drives-changed", usb::list_removable_drives());
    refresh_tray(app);
    result
}

#[tauri::command]
async fn eject_usb_drive(drive: String, app: AppHandle) -> EjectResult {
    tauri::async_runtime::spawn_blocking(move || do_eject(&app, &drive))
        .await
        .unwrap_or_else(|e| EjectResult {
            drive: String::new(),
            status: usb::FAILED.to_string(),
            detail: Some(e.to_string()),
        })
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
    let pack_guard = state.pack_hashes.lock().unwrap();
    let combined = CombinedHashes {
        pack: pack_guard.as_ref(),
    };
    let publisher = state.publisher_check();
    let pack_version = state
        .pack_info()
        .version
        .unwrap_or_else(|| "builtin".to_string());
    let cache = state
        .data_path()
        .map(|dir| scan_cache::ScanCache::open(&dir, &pack_version));
    let ml = state.ml_scorer();
    let mut report = match &cache {
        Some(cache) => scanner::scan_paths_with_ml(
            &roots,
            &combined,
            &publisher,
            cache,
            &ml,
            &mut progress,
            &state.cancel,
        ),
        None => scanner::scan_paths_with_ml(
            &roots,
            &combined,
            &publisher,
            &scanner::NoCache,
            &ml,
            &mut progress,
            &state.cancel,
        ),
    };
    if let Some(cache) = &cache {
        cache.save();
    }
    drop(pack_guard);
    // User-trusted files (by SHA-256) never appear as findings.
    scanner::apply_trust(&mut report, &state.trusted_hashes());
    // ML shadow scores: audit/scan log only, never a finding.
    state.audit_ml_shadow(kind, &report.ml_shadow_scores);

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
            "known_publisher": report.known_publisher_count,
            "cached_files": report.cached_files,
            "ml_shadow_scored": report.ml_shadow_scores.len(),
            "ml_shadow_max_score": report
                .ml_shadow_scores
                .iter()
                .map(|m| m.score)
                .fold(None::<f32>, |acc, s| Some(acc.map_or(s, |a| a.max(s)))),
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
    state.pending_downloads.lock().unwrap().remove(&id);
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


/// "Percaya": trust a finding's file by SHA-256. Excluded from all
/// future findings until revoked or the file content changes.
#[tauri::command]
fn trust_finding(
    id: String,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<trust::TrustEntry, String> {
    let finding = state
        .last_findings
        .lock()
        .map_err(|e| e.to_string())?
        .get(&id)
        .cloned()
        .or_else(|| {
            state
                .pending_downloads
                .lock()
                .ok()
                .and_then(|m| m.get(&id).cloned())
        })
        .ok_or("finding not found")?;
    if finding.is_dir {
        return Err("cannot trust a folder".into());
    }
    let sha = match &finding.sha256 {
        Some(sha) => sha.clone(),
        None => scanner::hash_file(Path::new(&finding.path))
            .map(|h| h.sha256_hex())
            .map_err(|e| e.to_string())?,
    };
    let entry = state
        .trust_store()?
        .add(&sha, &finding.name, &finding.path)
        .map_err(|e| e.to_string())?;
    state.last_findings.lock().unwrap().remove(&id);
    state.pending_downloads.lock().unwrap().remove(&id);
    {
        let mut p = state.persisted.lock().unwrap();
        if let Some(last) = p.last_scan.as_mut() {
            match finding.verdict {
                Verdict::Berbahaya => last.danger_count = last.danger_count.saturating_sub(1),
                Verdict::HatiHati => last.caution_count = last.caution_count.saturating_sub(1),
                Verdict::Aman => {}
            }
            last.findings_count = last.findings_count.saturating_sub(1);
        }
    }
    state.audit_log(
        "trust_added",
        serde_json::json!({"name": entry.name, "path": entry.path, "sha256": entry.sha256}),
    );
    state.save();
    emit_state(&app);
    Ok(entry)
}

/// "Percaya semua": trust every finding in a group at once (the
/// unknown-program caution group). Same hash-keyed semantics.
#[tauri::command]
fn trust_findings(
    ids: Vec<String>,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<u64, String> {
    let mut trusted = 0u64;
    for id in &ids {
        if trust_finding(id.clone(), app.clone(), state.clone()).is_ok() {
            trusted += 1;
        }
    }
    Ok(trusted)
}

/// Save the plain-text scan debug log Sir can paste into chat.
/// Content is built by the frontend from the visible report.
#[tauri::command]
fn save_scan_log(text: String, app: AppHandle) -> Result<String, String> {
    let dir = app
        .path()
        .download_dir()
        .map_err(|e| e.to_string())?;
    let path = dir.join("jagapc-scan-log.txt");
    std::fs::write(&path, text).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command]
fn list_trusted(state: State<'_, Arc<AppState>>) -> Result<Vec<trust::TrustEntry>, String> {
    Ok(state.trust_store()?.list())
}

#[tauri::command]
fn revoke_trust(
    sha256: String,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let removed = state
        .trust_store()?
        .revoke(&sha256)
        .map_err(|e| e.to_string())?;
    if let Some(entry) = removed {
        state.audit_log(
            "trust_revoked",
            serde_json::json!({"name": entry.name, "path": entry.path, "sha256": entry.sha256}),
        );
    }
    emit_state(&app);
    Ok(())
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


fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Manual "Update Database": download + verify + install the pack.
#[tauri::command]
async fn update_database(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<sigpack::PackInfo, String> {
    let state = state.inner().clone();
    let dir = state.data_path().ok_or("app data dir not ready")?;
    let app2 = app.clone();
    let manifest = tauri::async_runtime::spawn_blocking(move || {
        let mut progress = |done: u64, total: Option<u64>| {
            let percent = total.and_then(|t| (done * 100).checked_div(t));
            let _ = app2.emit("pack-progress", percent);
        };
        sigpack::download_and_install(&dir, &mut progress)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    state.reload_pack();
    {
        let mut p = state.persisted.lock().unwrap();
        p.last_pack_check_unix = now_unix();
    }
    state.audit_log(
        "pack_updated",
        serde_json::json!({
            "version": manifest.version,
            "total": manifest.counts.total,
            "signed": manifest.signed,
        }),
    );
    state.save();
    emit_state(&app);
    Ok(state.pack_info())
}

/// Install the optional ClamAV engine (managed download + freshclam).
#[tauri::command]
async fn engine_install(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<engine::EngineStatus, String> {
    let state = state.inner().clone();
    let dir = state.data_path().ok_or("app data dir not ready")?;
    state.daemon.stop(); // update: don't overwrite a running clamd
    *state.engine_status.lock().unwrap() = Some(engine::EngineStatus {
        state: "downloading".into(),
        version: None,
        source: Some("managed".into()),
        db_updated_unix: None,
        downloading_percent: Some(0),
        downloading_speed_kbps: None,
        downloading_eta_secs: None,
        downloading_connections: None,
        message: None,
        latest_version: engine::CLAMAV_VERSION.into(),
        update_available: false,
    });
    emit_state(&app);
    let app2 = app.clone();
    let state2 = state.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut progress = |stage: &str, p: Option<download::DownloadProgress>| {
            *state2.engine_status.lock().unwrap() = Some(engine::EngineStatus {
                state: "downloading".into(),
                version: None,
                source: Some("managed".into()),
                db_updated_unix: None,
                downloading_percent: p.and_then(|p| p.percent()),
                downloading_speed_kbps: p.map(|p| p.speed_bps / 1024),
                downloading_eta_secs: p.and_then(|p| p.eta_secs),
                downloading_connections: p.map(|p| p.connections),
                message: Some(stage.to_string()),
                latest_version: engine::CLAMAV_VERSION.into(),
                update_available: false,
            });
            emit_state(&app2);
        };
        engine::install(&dir, &mut progress)
    })
    .await
    .map_err(|e| e.to_string())?;
    *state.engine_status.lock().unwrap() = None;
    match result {
        Ok(status) => {
            state.audit_log(
                "engine_installed",
                serde_json::json!({"version": status.version}),
            );
            emit_state(&app);
            Ok(status)
        }
        Err(e) => {
            emit_state(&app);
            Err(e.to_string())
        }
    }
}

/// Update the engine database via freshclam (managed copy only).
#[tauri::command]
async fn engine_update_db(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<engine::EngineStatus, String> {
    let state = state.inner().clone();
    let dir = state.data_path().ok_or("app data dir not ready")?;
    tauri::async_runtime::spawn_blocking(move || engine::run_freshclam(&dir))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    state.audit_log("engine_db_updated", serde_json::json!({}));
    emit_state(&app);
    Ok(state.engine_status())
}

/// Remove the managed engine copy (system installs are never touched).
#[tauri::command]
fn engine_remove(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<engine::EngineStatus, String> {
    let dir = state.data_path().ok_or("app data dir not ready")?;
    state.daemon.stop();
    engine::remove_managed(&dir).map_err(|e| e.to_string())?;
    state.audit_log("engine_removed", serde_json::json!({}));
    emit_state(&app);
    Ok(state.engine_status())
}

/// Warm-start the engine in the background (Scan tab opened / Deep
/// Scan hovered) so the database load overlaps the user deciding.
/// No-op in light mode or when no engine is installed.
#[tauri::command]
async fn warm_engine(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<bool, String> {
    if state.persisted.lock().unwrap().settings.light_mode {
        return Ok(false);
    }
    let state = state.inner().clone();
    let dir = match state.data_path() { Some(d) => d, None => return Ok(false) };
    tauri::async_runtime::spawn_blocking(move || {
        let mut progress = |stage: &str| { let _ = app.emit("engine-warm-stage", stage); };
        let r = engine::warm_up(&dir, &state.daemon, &mut progress);
        if let Err(e) = &r { let _ = app.emit("engine-warm-stage", format!("error:{e}")); }
        r
    }).await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())
}

/// Cancel an in-progress warm-up (user left the Scan tab). A deep
/// scan already running is never cancelled by this.
#[tauri::command]
fn cancel_warm_engine(state: State<'_, Arc<AppState>>) {
    if !state.scanning.load(Ordering::Relaxed) {
        state.daemon.cancel_warm();
    }
}

/// Deep scan with the ClamAV engine (on-demand clamd, keep-warm setting).
/// Light mode forces hash-only: deep scan is refused with a clear error.
#[tauri::command]
async fn deep_scan(
    path: String,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<ScanReport, String> {
    if state.persisted.lock().unwrap().settings.light_mode {
        return Err("light_mode".into());
    }
    if state.scanning.swap(true, Ordering::Relaxed) {
        return Err("scan already running".into());
    }
    let state = state.inner().clone();
    let dir = match state.data_path() {
        Some(d) => d,
        None => {
            state.scanning.store(false, Ordering::Relaxed);
            return Err("app data dir not ready".into());
        }
    };
    emit_state(&app);
    let app2 = app.clone();
    let state2 = state.clone();
    let target = PathBuf::from(&path);
    state.cancel.store(false, Ordering::Relaxed);
    let hits = tauri::async_runtime::spawn_blocking(move || {
        let mut progress = |stage: &str| {
            let _ = app2.emit("deep-scan-stage", stage);
        };
        let app3 = app2.clone();
        let mut scan_progress = move |dp: engine::DeepProgress| {
            let _ = app3.emit(
                "scan-progress",
                Progress {
                    scanned_files: dp.done,
                    total_files: dp.total,
                    scanned_dirs: 0,
                    findings: dp.findings,
                    current_path: dp.current_path,
                },
            );
        };
        engine::deep_scan(
            &dir,
            &state2.daemon,
            &target,
            &mut progress,
            &mut scan_progress,
            &state2.cancel,
        )
    })
    .await
    .map_err(|e| e.to_string())?;
    state.scanning.store(false, Ordering::Relaxed);
    let outcome = match hits {
        Ok(h) => h,
        Err(e) => {
            emit_state(&app);
            return Err(e.to_string());
        }
    };
    let findings: Vec<Finding> = outcome
        .hits
        .iter()
        .map(|hit| {
            let p = PathBuf::from(&hit.path);
            Finding {
                id: format!(
                    "{:x}",
                    <sha2::Sha256 as sha2::Digest>::digest(hit.path.as_bytes())
                )[..16]
                    .to_string(),
                name: p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| hit.path.clone()),
                path: hit.path.clone(),
                is_dir: false,
                size: std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0),
                verdict: Verdict::Berbahaya,
                rule_id: "clamav_engine".into(),
                reason_code: "reason.clamavFound".into(),
                action: scanner::Action::QuarantineLater,
                hidden: false,
                system: false,
                sha256: scanner::hash_file(&p).ok().map(|h| h.sha256_hex()),
                detector: "clamav".into(),
                detail: Some(hit.signature.clone()),
                modified_unix: std::fs::metadata(&p)
                    .ok()
                    .and_then(|m| scanner::modified_unix_of(&m)),
            }
        })
        .collect();
    let trusted = state.trusted_hashes();
    let findings: Vec<Finding> = findings
        .into_iter()
        .filter(|f| match &f.sha256 {
            Some(sha) => !trusted.contains(&sha.to_ascii_lowercase()),
            None => true,
        })
        .collect();
    let report = ScanReport {
        root: path.clone(),
        cancelled: outcome.cancelled,
        scanned_files: outcome.scanned,
        scanned_dirs: 0,
        skipped: outcome.vanished.len() as u64,
        vanished: outcome.vanished.len() as u64,
        cached_files: 0,
        danger_count: findings.len() as u64,
        caution_count: 0,
        known_publisher_count: 0,
        findings,
        // Deep (engine) scan does not shadow-score; ML runs in the
        // local scanner core only.
        ml_shadow_scores: Vec::new(),
    };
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
            root: path.clone(),
            kind: "deep".into(),
            finished_at_unix: now_unix(),
            scanned_files: report.scanned_files,
            danger_count: report.danger_count,
            caution_count: 0,
            findings_count: report.findings.len() as u64,
            cancelled: false,
            cleaned_unhidden: 0,
        });
    }
    state.audit_log(
        "deep_scan_finished",
        serde_json::json!({"root": path, "danger": report.danger_count, "vanished": report.vanished}),
    );
    state.save();
    emit_state(&app);
    Ok(report)
}


/// Payload for the "download-alert" event: the finding plus whether
/// JagaPC already quarantined it (auto mode) or awaits a decision.
#[derive(Clone, serde::Serialize)]
struct DownloadAlert {
    finding: Finding,
    auto_quarantined: bool,
}

/// User chose "keep this file" on a download prompt.
#[tauri::command]
fn dismiss_download_alert(id: String, app: AppHandle, state: State<'_, Arc<AppState>>) {
    state.pending_downloads.lock().unwrap().remove(&id);
    state.audit_log("download_dismissed", serde_json::json!({"id": id}));
    emit_state(&app);
}

/// Check one finished download: rules + hash pack, plus the ClamAV
/// engine when installed AND the user enabled engine-on-download
/// (default off — clamd costs ~1.2 GB RAM per start).
fn check_download(app: &AppHandle, state: &Arc<AppState>, path: &Path, mode: DownloadMode) {
    let (findings, ml_scores) = {
        let pack_guard = state.pack_hashes.lock().unwrap();
        let combined = CombinedHashes {
            pack: pack_guard.as_ref(),
        };
        let ml = state.ml_scorer();
        match scanner::scan_single_file_with_ml(
            path,
            &combined,
            &state.publisher_check(),
            &ml,
        ) {
            Ok(pair) => pair,
            Err(_) => return, // vanished mid-check; nothing to do
        }
    };
    // Shadow score to the audit log only; the prompt/verdict below
    // is computed from findings exactly as before ML existed.
    state.audit_ml_shadow("download", &ml_scores);
    // Dedupe by path+hash: same content never checked twice.
    let sha = scanner::hash_file(path).ok().map(|h| h.sha256_hex());
    if let Some(sha) = &sha {
        let key = (path.to_string_lossy().into_owned(), sha.clone());
        if !state.checked_downloads.lock().unwrap().insert(key) {
            return;
        }
    }

    let mut findings = findings;
    let (engine_on, light) = {
        let p = state.persisted.lock().unwrap();
        (p.settings.engine_on_download, p.settings.light_mode)
    };
    if engine_on && !light && state.engine_status().state == "ready" {
        if let Some(dir) = state.data_path() {
            if let Ok(outcome) = engine::deep_scan(&dir, &state.daemon, path, &mut |_| {}, &mut |_| {}, &AtomicBool::new(false)) {
                for hit in outcome.hits {
                    findings.push(Finding {
                        id: format!(
                            "{:x}",
                            <sha2::Sha256 as sha2::Digest>::digest(
                                format!("{}|clamav", hit.path).as_bytes()
                            )
                        )[..16]
                            .to_string(),
                        name: path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        path: hit.path.clone(),
                        is_dir: false,
                        size: std::fs::metadata(path).map(|m| m.len()).unwrap_or(0),
                        verdict: Verdict::Berbahaya,
                        rule_id: "clamav_engine".into(),
                        reason_code: "reason.clamavFound".into(),
                        action: scanner::Action::QuarantineLater,
                        hidden: false,
                        system: false,
                        sha256: sha.clone(),
                        detector: "clamav".into(),
                        detail: Some(hit.signature.clone()),
                        modified_unix: std::fs::metadata(path)
                            .ok()
                            .and_then(|m| scanner::modified_unix_of(&m)),
                    });
                }
            }
        }
    }

    // Trusted by hash: silent, no prompt (content change re-flags).
    let trusted = state.trusted_hashes();
    findings.retain(|f| match &f.sha256 {
        Some(sha) => !trusted.contains(&sha.to_ascii_lowercase()),
        None => true,
    });
    let verdict = scanner::worst_verdict(&findings);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    state.audit_log(
        "download_checked",
        serde_json::json!({
            "name": name,
            "path": path.to_string_lossy(),
            "verdict": format!("{verdict:?}").to_lowercase(),
            "sha256": sha,
        }),
    );
    // The finding the prompt acts on: the worst one.
    let Some(worst) = findings
        .iter()
        .max_by_key(|f| match f.verdict {
            Verdict::Berbahaya => 2,
            Verdict::HatiHati => 1,
            Verdict::Aman => 0,
        })
        .cloned()
    else {
        return; // Aman with no findings: silent audit only.
    };

    match watcher::route(verdict, mode) {
        watcher::Route::Silent | watcher::Route::Ignore => {}
        watcher::Route::AutoQuarantine => {
            let item = state
                .vault()
                .and_then(|v| v.isolate(&worst, "download").map_err(|e| e.to_string()));
            match item {
                Ok(item) => {
                    state.audit_log(
                        "download_auto_quarantined",
                        serde_json::json!({"name": item.name, "id": item.id, "path": item.original_path}),
                    );
                    show_main(app);
                    let _ = app.emit(
                        "download-alert",
                        DownloadAlert {
                            finding: worst,
                            auto_quarantined: true,
                        },
                    );
                    emit_state(app);
                }
                Err(_) => {
                    // Isolation failed (file locked?): fall back to prompt.
                    state
                        .pending_downloads
                        .lock()
                        .unwrap()
                        .insert(worst.id.clone(), worst.clone());
                    state
                        .last_findings
                        .lock()
                        .unwrap()
                        .insert(worst.id.clone(), worst.clone());
                    show_main(app);
                    let _ = app.emit(
                        "download-alert",
                        DownloadAlert {
                            finding: worst,
                            auto_quarantined: false,
                        },
                    );
                    emit_state(app);
                }
            }
        }
        watcher::Route::Prompt => {
            state
                .pending_downloads
                .lock()
                .unwrap()
                .insert(worst.id.clone(), worst.clone());
            state
                .last_findings
                .lock()
                .unwrap()
                .insert(worst.id.clone(), worst.clone());
            show_main(app);
            let _ = app.emit(
                "download-alert",
                DownloadAlert {
                    finding: worst,
                    auto_quarantined: false,
                },
            );
            emit_state(app);
        }
    }
}

/// Download watcher: poll Downloads every 3s. Existing files are
/// seeded as seen at startup; only genuinely new, size-stable files
/// are checked. Respects Proteksi Unduhan toggle + download_mode.
fn spawn_download_watch(app: AppHandle) {
    std::thread::spawn(move || {
        let mut tracker = watcher::DownloadTracker::new();
        loop {
            std::thread::sleep(Duration::from_secs(3));
            let state = app.state::<Arc<AppState>>().inner().clone();
            let (enabled, mode) = {
                let p = state.persisted.lock().unwrap();
                (p.settings.download_protection, p.settings.download_mode)
            };
            if !enabled || mode == DownloadMode::Off {
                // Re-seed when re-enabled so files that arrived while
                // off are not suddenly treated as new.
                tracker = watcher::DownloadTracker::new();
                continue;
            }
            let Some(dir) = state.download_dir.lock().unwrap().clone() else {
                continue;
            };
            let snapshot = watcher::snapshot_dir(&dir);
            if !tracker.is_seeded() {
                tracker.seed(&snapshot);
                continue;
            }
            for path in tracker.observe(&snapshot) {
                check_download(&app, &state, &path, mode);
            }
        }
    });
}

#[derive(Clone, serde::Serialize)]
struct UpdateInfo {
    version: String,
    current_version: String,
    notes: Option<String>,
    date: Option<String>,
    channel: String,
}

/// Check this build's OTA channel for a newer version. Never
/// downloads anything: Sir's OTA rule is popup first, Download/Later,
/// no auto-download.
#[tauri::command]
async fn check_app_update(app: AppHandle) -> Result<Option<UpdateInfo>, String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app
        .updater_builder()
        .endpoints(vec![updater::endpoint()
            .parse()
            .map_err(|e: url::ParseError| e.to_string())?])
        .map_err(|e| e.to_string())?
        .build()
        .map_err(|e| e.to_string())?;
    let update = updater.check().await.map_err(|e| e.to_string())?;
    Ok(update.map(|u| UpdateInfo {
        version: u.version.clone(),
        current_version: u.current_version.clone(),
        notes: u.body.clone(),
        date: u.date.map(|d| d.to_string()),
        channel: updater::CHANNEL.to_string(),
    }))
}

/// Download + install the channel update (signature verified by the
/// plugin against the embedded public key), progress via
/// "update-progress" percent events, then restart.
#[tauri::command]
async fn install_app_update(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app
        .updater_builder()
        .endpoints(vec![updater::endpoint()
            .parse()
            .map_err(|e: url::ParseError| e.to_string())?])
        .map_err(|e| e.to_string())?
        .build()
        .map_err(|e| e.to_string())?;
    let update = updater
        .check()
        .await
        .map_err(|e| e.to_string())?
        .ok_or("no update available")?;
    state.audit_log(
        "app_update_installing",
        serde_json::json!({"version": update.version, "channel": updater::CHANNEL}),
    );
    let app2 = app.clone();
    let mut downloaded: u64 = 0;
    update
        .download_and_install(
            move |chunk, total| {
                downloaded += chunk as u64;
                let percent = total.and_then(|t| (downloaded * 100).checked_div(t));
                let _ = app2.emit("update-progress", percent);
            },
            || {},
        )
        .await
        .map_err(|e| e.to_string())?;
    app.restart();
}

#[derive(serde::Serialize)]
struct LaunchInfo {
    show_splash: bool,
    first_run: bool,
    updated: bool,
    version: String,
}

/// Splash gate: manual launch / first run / after update only.
/// Silent autostart (--hidden) never shows it and never stamps
/// last_seen_version, so an update splash waits for manual open.
fn splash_decision(hidden: bool, first_run: bool, last_seen: &str, current: &str) -> (bool, bool) {
    let updated = !last_seen.is_empty() && last_seen != current;
    (!hidden, updated || first_run)
}

fn prepare_launch(state: &AppState, hidden: bool) -> LaunchInfo {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let (first_run, last_seen) = {
        let p = state.persisted.lock().unwrap();
        (!p.settings.first_run_done, p.last_seen_version.clone())
    };
    let (show_splash, updated) = splash_decision(hidden, first_run, &last_seen, &current);
    if show_splash {
        state.persisted.lock().unwrap().last_seen_version = current.clone();
        state.save();
    }
    LaunchInfo { show_splash, first_run, updated, version: current }
}

#[tauri::command]
fn launch_info(state: State<'_, Arc<AppState>>) -> LaunchInfo {
    let hidden = start_hidden(&std::env::args().collect::<Vec<_>>());
    prepare_launch(state.inner().as_ref(), hidden)
}

/// Splash stages finished: reveal main, then close the splash window.
/// Guarded by splash_pending: the hidden splash webview also loads on
/// silent autostart, and its completion must never reveal main there.
#[tauri::command]
fn splash_done(app: AppHandle) {
    finish_splash_if_pending(&app);
}

/// Splash database stage: check for a newer pack, download only
/// if changed. Never fails the splash: offline returns "offline",
/// auto-update off returns "skipped".
#[tauri::command]
async fn splash_db_check(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let state = state.inner().clone();
    let auto_update = state.persisted.lock().unwrap().settings.auto_update;
    if !auto_update {
        return Ok("skipped".into());
    }
    let Some(dir) = state.data_path() else { return Ok("offline".into()); };
    let app2 = app.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut progress = |done: u64, total: Option<u64>| {
            let percent = total.and_then(|t| (done * 100).checked_div(t));
            let _ = app2.emit("pack-progress", percent);
        };
        sigpack::download_and_install_if_newer(&dir, &mut progress)
    }).await;
    match result {
        Ok(Ok(Some(manifest))) => {
            state.reload_pack();
            state.persisted.lock().unwrap().last_pack_check_unix = now_unix();
            state.audit_log("pack_updated", serde_json::json!({
                "version": manifest.version, "total": manifest.counts.total,
                "signed": manifest.signed, "auto": true, "splash": true,
            }));
            state.save();
            emit_state(&app);
            Ok("updated".into())
        }
        Ok(Ok(None)) => {
            state.persisted.lock().unwrap().last_pack_check_unix = now_unix();
            state.save();
            Ok("current".into())
        }
        _ => Ok("offline".into()),
    }
}

/// USB insertion watch: poll removable drives every 2s. Any change
/// (insert or remove/eject) refreshes the tray eject items and the
/// frontend drive list via "usb-drives-changed". On a new drive
/// (and protection enabled + mode not Off) also show the window and
/// emit "usb-inserted" — the frontend prompts or auto-scans per
/// usb_mode.
fn spawn_usb_watch(app: AppHandle) {
    std::thread::spawn(move || {
        let mut previous = usb::list_removable_drives();
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let current = usb::list_removable_drives();
            let inserted = usb::new_drives(&previous, &current);
            let changed = current != previous;
            previous = current.clone();
            if changed {
                let _ = app.emit("usb-drives-changed", &current);
                refresh_tray(&app);
            }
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
            show_main(&app);
            for drive in inserted {
                let _ = app.emit("usb-inserted", &drive);
            }
        }
    });
}


/// Silent signature-pack updates: check shortly after start, then
/// keep checking every 30 minutes while running; an actual download
/// happens at most every 6 hours. Failures are silent (offline is
/// normal); the status bar keeps showing the honest installed version.
fn spawn_pack_auto_check(app: AppHandle) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(5));
        loop {
            let state = app.state::<Arc<AppState>>().inner().clone();
            let (enabled, last_check) = {
                let p = state.persisted.lock().unwrap();
                (p.settings.auto_update, p.last_pack_check_unix)
            };
            if enabled && now_unix().saturating_sub(last_check) >= 6 * 3600 {
                if let Some(dir) = state.data_path() {
                    // Stamp the attempt first so a dead network does
                    // not retry every 30 minutes forever.
                    state.persisted.lock().unwrap().last_pack_check_unix = now_unix();
                    state.save();
                    if let Ok(manifest) = sigpack::download_and_install(&dir, &mut |_, _| {}) {
                        state.reload_pack();
                        state.audit_log(
                            "pack_updated",
                            serde_json::json!({
                                "version": manifest.version,
                                "total": manifest.counts.total,
                                "signed": manifest.signed,
                                "auto": true,
                            }),
                        );
                        emit_state(&app);
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(30 * 60));
        }
    });
}

/// Stop clamd after the keep-warm window (default 15 min), releasing
/// its database RAM.
fn spawn_daemon_reaper(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(30));
        let state = app.state::<Arc<AppState>>();
        let warm_secs = (state.persisted.lock().unwrap().settings.keep_warm_minutes.max(1) as u64) * 60;
        if state.daemon.running() && !state.daemon.busy() && state.daemon.idle_secs() >= warm_secs {
            state.daemon.stop();
        }
    });
}

fn dismiss_splash(app: &AppHandle) {
    if let Some(state) = app.try_state::<Arc<AppState>>() {
        state.splash_pending.store(false, Ordering::SeqCst);
    }
    if let Some(splash) = app.get_webview_window("splash") {
        let _ = splash.close();
    }
}

fn reveal_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn finish_splash_if_pending(app: &AppHandle) -> bool {
    let was_pending = app
        .try_state::<Arc<AppState>>()
        .is_some_and(|s| s.splash_pending.swap(false, Ordering::SeqCst));
    if was_pending {
        reveal_main(app);
        if let Some(splash) = app.get_webview_window("splash") {
            let _ = splash.close();
        }
    }
    was_pending
}

fn show_main(app: &AppHandle) {
    dismiss_splash(app);
    reveal_main(app);
}


/// Open an allowlisted external URL in the system browser.
#[tauri::command]
fn take_pending_scan(state: State<'_, Arc<AppState>>) -> Option<String> {
    state.pending_scan.lock().unwrap().take()
}

/// Exact official destinations the UI may open: JagaPC repo plus the
/// credited upstream projects (About > Kredit & Lisensi).
const ALLOWED_URL_PREFIXES: &[&str] = &[
    "https://github.com/anggialansori404/JagaPC",
    "https://www.clamav.net",
    "https://sanesecurity.com",
    "https://bazaar.abuse.ch",
    "https://tauri.app",
    "https://virustotal.github.io/yara",
    "https://huggingface.co/joyce8/EMBER2024-benchmark-models",
];

fn url_allowed(url: &str) -> bool {
    // Prefix must end at a host/path boundary so lookalike hosts
    // (clamav.net.evil.example) never pass.
    ALLOWED_URL_PREFIXES.iter().any(|prefix| {
        url == *prefix
            || url
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('#'))
    })
}

#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    if !url_allowed(&url) {
        return Err("url not allowed".into());
    }
    #[cfg(windows)]
    {
        crate::proc::silent_command("cmd")
            .args(["/C", "start", "", &url])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    {
        crate::proc::silent_command("open").arg(&url).spawn().map_err(|e| e.to_string())?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        crate::proc::silent_command("xdg-open").arg(&url).spawn().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn scan_path_arg(args: &[String]) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == "--scan-path")
        .map(|w| w[1].clone())
}

/// Boot autostart passes --hidden: tray only, watchers running, no
/// window. Manual launch, context-menu scan, and OTA restart show it.
fn start_hidden(args: &[String]) -> bool {
    args.iter().any(|a| a == "--hidden" || a == "--tray")
        && scan_path_arg(args).is_none()
}


#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = Arc::new(AppState::new());
    tauri::Builder::default()
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            get_app_state,
            get_diagnostics,
            update_settings,
            list_removable_drives,
            eject_usb_drive,
            cancel_scan,
            scan_path,
            scan_quick,
            scan_usb,
            clean_findings,
            quarantine_finding,
            trust_finding,
            trust_findings,
            save_scan_log,
            list_trusted,
            revoke_trust,
            list_quarantine,
            restore_quarantine,
            delete_quarantine,
            list_audit,
            export_audit,
            update_database,
            engine_install,
            engine_update_db,
            engine_remove,
            deep_scan,
            warm_engine,
            cancel_warm_engine,
            dismiss_download_alert,
            check_app_update,
            install_app_update,
            open_url,
            take_pending_scan,
            launch_info,
            splash_db_check,
            splash_done
        ])
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            show_main(app);
            if let Some(path) = scan_path_arg(&args) {
                let state = app.state::<Arc<AppState>>();
                *state.pending_scan.lock().unwrap() = Some(path.clone());
                let _ = app.emit("context-scan", path);
            }
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_dialog::init())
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
            if let Ok(dir) = app.path().download_dir() {
                *state.download_dir.lock().unwrap() = Some(dir);
            }
            // Upgraders already know the app: no welcome screen.
            {
                let mut p = state.persisted.lock().unwrap();
                if !p.settings.first_run_done && p.last_scan.is_some() {
                    p.settings.first_run_done = true;
                }
            }
            // Autostart default ON (resident guard); keep the Run key
            // in sync with the setting on every launch.
            let _ = autostart::set_autostart(
                state.persisted.lock().unwrap().settings.autostart,
            );
            {
                let s = &state.persisted.lock().unwrap().settings;
                let _ = contextmenu::set_context_menu(s.context_menu, &s.language);
            }
            if let Some(path) = scan_path_arg(&std::env::args().collect::<Vec<_>>()) {
                *state.pending_scan.lock().unwrap() = Some(path);
            }
            let (protection, _) = state.protection();
            let lang = state.persisted.lock().unwrap().settings.language.clone();
            let (_open, _quick, _quit, tooltip) = tray_labels(&lang, protection);
            let menu = build_tray_menu(app.handle(), &lang, protection)?;
            TrayIconBuilder::with_id("main-tray")
                .icon(tray_icon(protection))
                .tooltip(&tooltip)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| {
                    let id = event.id.as_ref();
                    match id {
                        "show" => show_main(app),
                        "quick" => {
                            show_main(app);
                            let _ = app.emit("tray-quick-scan", ());
                        }
                        "quit" => app.exit(0),
                        _ => {
                            // Safe eject from the tray: show the
                            // window so the plain-language result
                            // ("usb-eject-result") is seen, eject
                            // off-thread (it can take seconds).
                            if let Some(drive) = id.strip_prefix(TRAY_EJECT_PREFIX) {
                                show_main(app);
                                let app = app.clone();
                                let drive = drive.to_string();
                                std::thread::spawn(move || {
                                    let result = do_eject(&app, &drive);
                                    let _ = app.emit("usb-eject-result", &result);
                                });
                            }
                        }
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let tauri::tray::TrayIconEvent::DoubleClick { .. } = event {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;
            state.reload_pack();
            // Both windows start hidden in config (no boot flash).
            // Silent autostart shows neither. A manual launch shows
            // only the dedicated frameless splash window first; main
            // stays hidden until splash_done reveals it. The Run key
            // sync above also upgrades old entries to add --hidden.
            let hidden = start_hidden(&std::env::args().collect::<Vec<_>>());
            if !hidden {
                let info = prepare_launch(state.inner().as_ref(), hidden);
                if info.show_splash {
                    if let Some(splash) = app.get_webview_window("splash") {
                        state.splash_pending.store(true, Ordering::SeqCst);
                        let _ = splash.center();
                        let _ = splash.show();
                        let _ = splash.set_focus();
                        // Watchdog: a broken splash webview must never
                        // strand a manual launch in the tray.
                        let app_handle = app.handle().clone();
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_secs(22));
                            let pending = app_handle
                                .try_state::<Arc<AppState>>()
                                .is_some_and(|s| s.splash_pending.load(Ordering::SeqCst));
                            if pending {
                                finish_splash_if_pending(&app_handle);
                            }
                        });
                    } else {
                        show_main(app.handle());
                    }
                } else {
                    show_main(app.handle());
                }
            }
            spawn_usb_watch(app.handle().clone());
            spawn_download_watch(app.handle().clone());
            spawn_pack_auto_check(app.handle().clone());
            spawn_daemon_reaper(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" {
                    // Close-to-tray: protection keeps running in the tray.
                    api.prevent_close();
                    let _ = window.hide();
                } else if window.label() == "splash" {
                    // Alt+F4 on the splash: reveal main instead of
                    // stranding the manual launch. Backend-initiated
                    // close already cleared splash_pending, so this
                    // cannot recurse through show_main/dismiss_splash.
                    let app = window.app_handle();
                    let was_pending = app
                        .try_state::<Arc<AppState>>()
                        .is_some_and(|s| s.splash_pending.swap(false, Ordering::SeqCst));
                    if was_pending {
                        reveal_main(app);
                    }
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running JagaPC");
}

#[cfg(test)]
mod launch_tests {
    use super::{mangcopy_detected_in, splash_decision, start_hidden, url_allowed};

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn autostart_hidden_manual_shown() {
        assert!(start_hidden(&args(&["JagaPC.exe", "--hidden"])));
        assert!(start_hidden(&args(&["JagaPC.exe", "--tray"])));
        assert!(!start_hidden(&args(&["JagaPC.exe"])));
    }

    #[test]
    fn mangcopy_detection() {
        let base = std::env::temp_dir().join(format!("jagapc-mc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        assert!(!mangcopy_detected_in(std::slice::from_ref(&base)));
        std::fs::create_dir_all(base.join("MangCopy")).unwrap();
        assert!(!mangcopy_detected_in(std::slice::from_ref(&base)));
        std::fs::write(base.join("MangCopy").join("MangCopy.exe"), b"x").unwrap();
        assert!(mangcopy_detected_in(std::slice::from_ref(&base)));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn open_url_allowlist() {
        assert!(url_allowed("https://github.com/anggialansori404/JagaPC"));
        assert!(url_allowed(
            "https://github.com/anggialansori404/JagaPC/blob/main/docs/BETA.md"
        ));
        assert!(url_allowed("https://www.clamav.net"));
        assert!(url_allowed("https://sanesecurity.com"));
        assert!(url_allowed("https://bazaar.abuse.ch"));
        assert!(url_allowed("https://tauri.app"));
        assert!(url_allowed(
            "https://huggingface.co/joyce8/EMBER2024-benchmark-models"
        ));
        assert!(!url_allowed("https://www.clamav.net.evil.example"));
        assert!(!url_allowed("https://evil.example/?x=https://www.clamav.net"));
        assert!(!url_allowed("http://www.clamav.net"));
        assert!(!url_allowed("https://github.com/anggialansori404/Other"));
    }

    #[test]
    fn splash_never_on_silent_boot() {
        // hidden autostart: no splash even first run / after update
        assert_eq!(splash_decision(true, true, "0.7.0", "0.8.0"), (false, true));
        assert_eq!(splash_decision(true, false, "0.8.0", "0.8.0"), (false, false));
        // manual: splash; updated flag only on version change/first
        assert_eq!(splash_decision(false, false, "0.7.0", "0.8.0"), (true, true));
        assert_eq!(splash_decision(false, false, "0.8.0", "0.8.0"), (true, false));
        assert_eq!(splash_decision(false, true, "", "0.8.0"), (true, true));
    }

    #[test]
    fn context_menu_scan_always_shows() {
        assert!(!start_hidden(&args(&[
            "JagaPC.exe",
            "--hidden",
            "--scan-path",
            "E:\\"
        ])));
    }
}
