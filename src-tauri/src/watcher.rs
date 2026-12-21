//! Phase 5 download watcher: pure detection logic (polling based).
//!
//! The lib.rs thread snapshots the Downloads folder every 3s and feeds
//! the listing here. A file is "ready" once its size+mtime stamp is
//! identical across two consecutive checks (browser finished writing),
//! partial-download extensions are ignored, and files already present
//! at startup are seeded as seen so old downloads are never rescanned.
//! Polling instead of the `notify` crate: 3s latency is fine for a
//! download check, and polling behaves identically on every Windows
//! version without watcher-handle edge cases on removable/network dirs.

use crate::scanner::Verdict;
use crate::state::DownloadMode;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Extensions browsers use while a download is still in flight.
const PARTIAL_EXTS: &[&str] = &[
    "crdownload", // Chrome / Edge / Brave
    "part",       // Firefox
    "partial",
    "tmp",
    "download",   // Safari-style / some managers
    "opdownload", // Opera
];

pub fn is_partial(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    PARTIAL_EXTS
        .iter()
        .any(|ext| lower.ends_with(&format!(".{ext}")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub size: u64,
    pub mtime_unix: u64,
}

#[derive(Debug, Clone)]
struct Tracked {
    stamp: FileStamp,
    /// Consecutive checks with this exact stamp (ready at >= 2).
    stable_checks: u32,
    /// Stamp last handed out for scanning; a changed stamp re-arms.
    scanned_stamp: Option<FileStamp>,
}

/// Stateful new-file detector. Feed it folder snapshots; it returns
/// the files that just became stable and have not been scanned at
/// their current stamp.
#[derive(Debug, Default)]
pub struct DownloadTracker {
    tracked: HashMap<PathBuf, Tracked>,
    seeded: bool,
}

impl DownloadTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark everything in the first snapshot as already seen: files
    /// that were in Downloads before JagaPC started are not "new".
    pub fn seed(&mut self, snapshot: &[(PathBuf, FileStamp)]) {
        for (path, stamp) in snapshot {
            self.tracked.insert(
                path.clone(),
                Tracked {
                    stamp: *stamp,
                    stable_checks: 2,
                    scanned_stamp: Some(*stamp),
                },
            );
        }
        self.seeded = true;
    }

    pub fn is_seeded(&self) -> bool {
        self.seeded
    }

    /// One poll tick. Returns files ready to scan now.
    pub fn observe(&mut self, snapshot: &[(PathBuf, FileStamp)]) -> Vec<PathBuf> {
        let present: HashSet<&PathBuf> = snapshot.iter().map(|(p, _)| p).collect();
        // Forget deleted files so a later same-name download is new.
        self.tracked.retain(|p, _| present.contains(p));

        let mut ready = Vec::new();
        for (path, stamp) in snapshot {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if is_partial(&name) {
                continue;
            }
            let entry = self.tracked.entry(path.clone()).or_insert(Tracked {
                stamp: *stamp,
                stable_checks: 0,
                scanned_stamp: None,
            });
            if entry.stamp == *stamp {
                entry.stable_checks = entry.stable_checks.saturating_add(1);
            } else {
                // Still being written (or replaced): restart stability.
                entry.stamp = *stamp;
                entry.stable_checks = 1;
            }
            if entry.stable_checks >= 2 && entry.scanned_stamp != Some(*stamp) {
                entry.scanned_stamp = Some(*stamp);
                ready.push(path.clone());
            }
        }
        ready
    }
}

/// Snapshot the top level of a folder (browsers save downloads there;
/// subfolders are the user's own filing and are left alone).
pub fn snapshot_dir(dir: &Path) -> Vec<(PathBuf, FileStamp)> {
    let mut out = Vec::new();
    let Ok(read) = fs::read_dir(dir) else {
        return out;
    };
    for item in read.flatten() {
        let path = item.path();
        let Ok(md) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !md.is_file() || md.file_type().is_symlink() {
            continue;
        }
        let mtime_unix = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        out.push((
            path,
            FileStamp {
                size: md.len(),
                mtime_unix,
            },
        ));
    }
    out
}

/// What to do with a finished download check. Pure routing so the
/// policy is unit-testable without a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Aman: audit entry only, never disturb the user.
    Silent,
    /// Show the window with the verdict + reasons; user decides.
    Prompt,
    /// Danger + auto mode: quarantine immediately, then inform.
    AutoQuarantine,
    /// Watcher off: do nothing at all.
    Ignore,
}

pub fn route(verdict: Verdict, mode: DownloadMode) -> Route {
    match mode {
        DownloadMode::Off => Route::Ignore,
        DownloadMode::Ask => match verdict {
            Verdict::Aman => Route::Silent,
            Verdict::HatiHati | Verdict::Berbahaya => Route::Prompt,
        },
        DownloadMode::AutoQuarantine => match verdict {
            Verdict::Aman => Route::Silent,
            // Caution is never auto-quarantined: unknown != guilty.
            Verdict::HatiHati => Route::Prompt,
            Verdict::Berbahaya => Route::AutoQuarantine,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(size: u64) -> FileStamp {
        FileStamp {
            size,
            mtime_unix: 1_700_000_000,
        }
    }
    fn snap(items: &[(&str, u64)]) -> Vec<(PathBuf, FileStamp)> {
        items
            .iter()
            .map(|(n, s)| (PathBuf::from(format!("/dl/{n}")), stamp(*s)))
            .collect()
    }

    #[test]
    fn new_file_ready_after_two_stable_checks() {
        let mut t = DownloadTracker::new();
        t.seed(&snap(&[("old.pdf", 10)]));
        // First sighting: not yet stable.
        assert!(t.observe(&snap(&[("old.pdf", 10), ("new.exe", 100)])).is_empty());
        // Second identical check: ready exactly once.
        let ready = t.observe(&snap(&[("old.pdf", 10), ("new.exe", 100)]));
        assert_eq!(ready, vec![PathBuf::from("/dl/new.exe")]);
        // Third check: already scanned at this stamp, no rescan.
        assert!(t.observe(&snap(&[("old.pdf", 10), ("new.exe", 100)])).is_empty());
    }

    #[test]
    fn growing_file_waits_until_size_stable() {
        let mut t = DownloadTracker::new();
        t.seed(&[]);
        assert!(t.observe(&snap(&[("big.zip", 100)])).is_empty());
        assert!(t.observe(&snap(&[("big.zip", 200)])).is_empty()); // grew
        assert!(t.observe(&snap(&[("big.zip", 300)])).is_empty()); // grew
        let ready = t.observe(&snap(&[("big.zip", 300)]));
        assert_eq!(ready.len(), 1);
    }

    #[test]
    fn seeded_files_never_rescanned_but_replacement_is() {
        let mut t = DownloadTracker::new();
        t.seed(&snap(&[("setup.exe", 50)]));
        assert!(t.observe(&snap(&[("setup.exe", 50)])).is_empty());
        assert!(t.observe(&snap(&[("setup.exe", 50)])).is_empty());
        // Same name, new content (re-downloaded): re-arms.
        assert!(t.observe(&snap(&[("setup.exe", 60)])).is_empty());
        assert_eq!(t.observe(&snap(&[("setup.exe", 60)])).len(), 1);
        // Deleted then reappears: treated as brand new.
        assert!(t.observe(&snap(&[])).is_empty());
        assert!(t.observe(&snap(&[("setup.exe", 60)])).is_empty());
        assert_eq!(t.observe(&snap(&[("setup.exe", 60)])).len(), 1);
    }

    #[test]
    fn partial_extensions_ignored_until_renamed() {
        for name in [
            "a.exe.crdownload",
            "b.zip.part",
            "c.tmp",
            "d.PARTIAL",
            "e.opdownload",
        ] {
            assert!(is_partial(name), "{name}");
        }
        assert!(!is_partial("invoice.pdf.exe"));
        assert!(!is_partial("photo.jpg"));

        let mut t = DownloadTracker::new();
        t.seed(&[]);
        // Partial file sits stable for several checks: never ready.
        for _ in 0..3 {
            assert!(t.observe(&snap(&[("a.exe.crdownload", 100)])).is_empty());
        }
        // Browser renames to final name: now it counts as new.
        assert!(t.observe(&snap(&[("a.exe", 100)])).is_empty());
        assert_eq!(t.observe(&snap(&[("a.exe", 100)])).len(), 1);
    }

    #[test]
    fn verdict_routing_policy() {
        use DownloadMode::*;
        assert_eq!(route(Verdict::Aman, Ask), Route::Silent);
        assert_eq!(route(Verdict::HatiHati, Ask), Route::Prompt);
        assert_eq!(route(Verdict::Berbahaya, Ask), Route::Prompt);
        assert_eq!(route(Verdict::Aman, AutoQuarantine), Route::Silent);
        assert_eq!(route(Verdict::HatiHati, AutoQuarantine), Route::Prompt);
        assert_eq!(
            route(Verdict::Berbahaya, AutoQuarantine),
            Route::AutoQuarantine
        );
        assert_eq!(route(Verdict::Berbahaya, Off), Route::Ignore);
        assert_eq!(route(Verdict::Aman, Off), Route::Ignore);
    }
}
