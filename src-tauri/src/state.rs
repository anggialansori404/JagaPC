//! Persisted app state: settings + last scan summary, and the pure
//! protection-state derivation the Beranda header/lamp/status bar use.
//! Stored as JSON in the app config dir. No telemetry, nothing leaves
//! the PC.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UsbMode {
    /// Prompt "Scan Sekarang / Abaikan" when a drive is inserted.
    #[default]
    Ask,
    /// Scan automatically on insertion.
    Auto,
    /// Never react to insertion (manual scan still works).
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DownloadMode {
    /// Prompt with verdict + reasons; user decides (default).
    #[default]
    Ask,
    /// Danger quarantined immediately; caution still prompts.
    AutoQuarantine,
    /// Watcher does nothing.
    Off,
}

/// ML pattern-detection mode. Shadow (default): EMBER2024 models
/// score unsigned/broken PE files and the score is recorded in the
/// audit/scan log + diagnostics only — verdicts never change.
/// Off: no scoring at all. There is deliberately no "enforce" mode
/// yet; that ships only after shadow false-positive data is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MlMode {
    Off,
    #[default]
    Shadow,
}

fn default_true() -> bool { true }
fn default_keep_warm() -> u32 { 15 }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub usb_protection: bool,
    pub usb_mode: UsbMode,
    pub download_protection: bool,
    pub download_mode: DownloadMode,
    /// Also run the ClamAV engine on new downloads (only when the
    /// engine is installed). Default off: starting clamd costs
    /// ~1.2 GB RAM, too heavy to surprise anyone with per download.
    pub engine_on_download: bool,
    /// Minutes clamd stays warm after last use (deep scan / warm-up)
    /// before the reaper stops it and frees ~1.2 GB RAM. Default 15.
    #[serde(default = "default_keep_warm")]
    pub keep_warm_minutes: u32,
    /// Toggle persisted now; scan-while-copy is post-MVP.
    pub copy_protection: bool,
    pub auto_update: bool,
    pub light_mode: bool,
    /// Run at Windows logon (HKCU Run key). Default ON: a resident
    /// guard that is not running protects nothing; toggle in
    /// Pengaturan ("Jalan saat Windows nyala").
    pub autostart: bool,
    /// Explorer context menu 'Scan dengan JagaPC' (HKCU, no admin). Default on.
    #[serde(default = "default_true")]
    pub context_menu: bool,
    /// First-run welcome shown + acknowledged.
    pub first_run_done: bool,
    /// ML shadow scoring (see MlMode). Default shadow.
    #[serde(default)]
    pub ml_mode: MlMode,
    /// "system" | "id" | "en" — mirrors the frontend language pref so
    /// the tray menu can speak the same language as the UI.
    pub language: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            usb_protection: true,
            usb_mode: UsbMode::Ask,
            download_protection: true,
            download_mode: DownloadMode::Ask,
            engine_on_download: false,
            keep_warm_minutes: 15,
            copy_protection: true,
            auto_update: true,
            light_mode: false,
            autostart: true,
            context_menu: true,
            first_run_done: false,
            ml_mode: MlMode::Shadow,
            language: "system".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastScanSummary {
    /// Display label of what was scanned (path or joined quick targets).
    pub root: String,
    /// "manual" | "quick" | "usb"
    pub kind: String,
    pub finished_at_unix: u64,
    pub scanned_files: u64,
    pub danger_count: u64,
    pub caution_count: u64,
    pub findings_count: u64,
    pub cancelled: bool,
    /// Files unhidden by a later clean action on this scan's findings.
    #[serde(default)]
    pub cleaned_unhidden: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedState {
    pub settings: Settings,
    pub last_scan: Option<LastScanSummary>,
    /// Last signature-pack update check (auto-check at most daily).
    #[serde(default)]
    pub last_pack_check_unix: u64,
    /// Last app version that showed the splash (manual launch).
    /// A change means "after update" -> splash again. Silent
    /// autostart never stamps it, so the update splash waits for
    /// the next manual open instead of flashing at boot.
    #[serde(default)]
    pub last_seen_version: String,
}

impl PersistedState {
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        fs::rename(&tmp, path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionState {
    Ok,
    Bad,
    Warn,
    Scan,
}

/// Pure state derivation. Honest by construction:
/// - scanning always wins;
/// - uncleaned danger findings from the last scan -> Bad;
/// - USB protection off, caution findings, or never scanned -> Warn;
/// - otherwise Ok. The builtin-only database (Phase 4 pack not yet
///   shipped) is shown as "Database: bawaan" in the status bar but does
///   not force a permanent Warn — that would be fake urgency.
pub fn derive_state(
    scanning: bool,
    settings: &Settings,
    last_scan: Option<&LastScanSummary>,
    pack_stale: bool,
) -> (ProtectionState, &'static str) {
    if scanning {
        return (ProtectionState::Scan, "scanning");
    }
    if let Some(last) = last_scan {
        if last.danger_count > 0 {
            return (ProtectionState::Bad, "danger_found");
        }
    }
    if !settings.usb_protection {
        return (ProtectionState::Warn, "usb_off");
    }
    if pack_stale {
        return (ProtectionState::Warn, "database_stale");
    }
    match last_scan {
        None => (ProtectionState::Warn, "never_scanned"),
        Some(last) if last.caution_count > 0 => (ProtectionState::Warn, "caution_found"),
        Some(last) if last.cancelled => (ProtectionState::Warn, "scan_cancelled"),
        Some(_) => (ProtectionState::Ok, "clean"),
    }
}

/// Quick-scan targets in priority order, existing + deduplicated.
/// Pure: existence check is injected for tests.
pub fn quick_targets(
    download: Option<PathBuf>,
    desktop: Option<PathBuf>,
    startup: Option<PathBuf>,
    exists: &dyn Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for cand in [download, desktop, startup].into_iter().flatten() {
        if exists(&cand) && !out.contains(&cand) {
            out.push(cand);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn summary(danger: u64, caution: u64) -> LastScanSummary {
        LastScanSummary {
            root: "E:\\".into(),
            kind: "usb".into(),
            finished_at_unix: 1_700_000_000,
            scanned_files: 100,
            danger_count: danger,
            caution_count: caution,
            findings_count: danger + caution,
            cancelled: false,
            cleaned_unhidden: 0,
        }
    }

    #[test]
    fn derive_state_priority() {
        let s = Settings::default();
        // Scanning wins over everything.
        assert_eq!(
            derive_state(true, &s, Some(&summary(5, 0)), false).0,
            ProtectionState::Scan
        );
        // Danger beats usb-off warn.
        let off = Settings {
            usb_protection: false,
            ..Default::default()
        };
        assert_eq!(
            derive_state(false, &off, Some(&summary(1, 0)), false),
            (ProtectionState::Bad, "danger_found")
        );
        assert_eq!(
            derive_state(false, &off, Some(&summary(0, 0)), false),
            (ProtectionState::Warn, "usb_off")
        );
        // Never scanned -> warn, not fake-ok.
        assert_eq!(
            derive_state(false, &s, None, false),
            (ProtectionState::Warn, "never_scanned")
        );
        // Caution-only -> warn; clean -> ok.
        assert_eq!(
            derive_state(false, &s, Some(&summary(0, 2)), false).0,
            ProtectionState::Warn
        );
        assert_eq!(
            derive_state(false, &s, Some(&summary(0, 0)), false),
            (ProtectionState::Ok, "clean")
        );
        // Stale signature pack warns even after a clean scan.
        assert_eq!(
            derive_state(false, &s, Some(&summary(0, 0)), true),
            (ProtectionState::Warn, "database_stale")
        );
        // Cancelled clean scan is not "protected".
        let mut cancelled = summary(0, 0);
        cancelled.cancelled = true;
        assert_eq!(
            derive_state(false, &s, Some(&cancelled), false),
            (ProtectionState::Warn, "scan_cancelled")
        );
    }

    #[test]
    fn settings_persistence_roundtrip() {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("jagapc-state-{}-{n}", std::process::id()));
        let path = dir.join("state.json");

        // Missing file -> defaults.
        let loaded = PersistedState::load(&path);
        assert!(loaded.settings.usb_protection);
        // ML defaults to shadow, including for pre-ML state files
        // that have no ml_mode key at all.
        assert_eq!(loaded.settings.ml_mode, MlMode::Shadow);
        assert_eq!(loaded.settings.usb_mode, UsbMode::Ask);
        assert!(loaded.last_scan.is_none());

        let mut state = PersistedState::default();
        state.settings.usb_mode = UsbMode::Auto;
        state.settings.language = "en".into();
        state.settings.ml_mode = MlMode::Off;
        state.last_scan = Some(summary(0, 1));
        state.save(&path).unwrap();

        let loaded = PersistedState::load(&path);
        assert_eq!(loaded.settings.usb_mode, UsbMode::Auto);
        assert_eq!(loaded.settings.language, "en");
        assert_eq!(loaded.settings.ml_mode, MlMode::Off);
        assert_eq!(loaded.last_scan.unwrap().caution_count, 1);

        // Corrupt file -> defaults, never a crash.
        fs::write(&path, "{not json").unwrap();
        assert!(PersistedState::load(&path).last_scan.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quick_targets_filter_and_dedupe() {
        let dl = PathBuf::from("/home/u/Downloads");
        let desk = PathBuf::from("/home/u/Desktop");
        let startup = PathBuf::from("/home/u/Startup");
        let startup_cmp = startup.clone();
        let exists = move |p: &Path| p != startup_cmp.as_path();
        let targets = quick_targets(Some(dl.clone()), Some(desk.clone()), Some(startup), &exists);
        assert_eq!(targets, vec![dl.clone(), desk]);
        // Duplicate download==desktop collapses; None is skipped.
        let targets = quick_targets(Some(dl.clone()), Some(dl.clone()), None, &|_| true);
        assert_eq!(targets, vec![dl]);
        assert!(quick_targets(None, None, None, &|_| true).is_empty());
    }
}
