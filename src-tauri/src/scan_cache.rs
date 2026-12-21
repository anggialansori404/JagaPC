//! Scan cache: unchanged clean files skip content checks on rescan.
//! Keyed by path + size + mtime + sha256, stamped with the sigpack
//! version — a pack update invalidates the whole cache. Only files
//! that finished a scan with no finding are ever recorded; danger
//! and caution are never cached as clean.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::scanner::CleanCache;

#[derive(Serialize, Deserialize, Clone)]
struct Entry {
    size: u64,
    mtime: Option<i64>,
    sha256: String,
}

#[derive(Serialize, Deserialize, Default)]
struct Store {
    pack_version: String,
    entries: HashMap<String, Entry>,
}

pub struct ScanCache {
    file: PathBuf,
    store: Mutex<Store>,
}

impl ScanCache {
    /// Open (or start) the cache for `pack_version`; a version
    /// mismatch discards every entry.
    pub fn open(data_dir: &Path, pack_version: &str) -> Self {
        let file = data_dir.join("scan-cache.json");
        let mut store: Store = std::fs::read_to_string(&file)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        if store.pack_version != pack_version {
            store = Store {
                pack_version: pack_version.to_string(),
                entries: HashMap::new(),
            };
        }
        Self {
            file,
            store: Mutex::new(store),
        }
    }

    pub fn save(&self) {
        if let Ok(store) = self.store.lock() {
            if let Ok(text) = serde_json::to_string(&*store) {
                let tmp = self.file.with_extension("json.tmp");
                if std::fs::write(&tmp, text).is_ok() {
                    let _ = std::fs::rename(&tmp, &self.file);
                }
            }
        }
    }
}

impl CleanCache for ScanCache {
    fn clean_sha(&self, path: &Path, size: u64, mtime: Option<i64>) -> Option<String> {
        let store = self.store.lock().ok()?;
        let key = path.to_string_lossy();
        let e = store.entries.get(key.as_ref())?;
        if e.size == size && e.mtime == mtime {
            Some(e.sha256.clone())
        } else {
            None
        }
    }

    fn record_clean(&self, path: &Path, size: u64, mtime: Option<i64>, sha256: &str) {
        if let Ok(mut store) = self.store.lock() {
            store.entries.insert(
                path.to_string_lossy().into_owned(),
                Entry {
                    size,
                    mtime,
                    sha256: sha256.to_string(),
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_hit_miss_and_pack_invalidation() {
        let dir = std::env::temp_dir().join(format!("jagapc-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = Path::new("D:\\Software\\app.exe");
        let cache = ScanCache::open(&dir, "2026.12.21-1");
        assert!(cache.clean_sha(p, 100, Some(42)).is_none());
        cache.record_clean(p, 100, Some(42), "abc");
        assert_eq!(cache.clean_sha(p, 100, Some(42)).as_deref(), Some("abc"));
        // Changed size or mtime: miss.
        assert!(cache.clean_sha(p, 101, Some(42)).is_none());
        assert!(cache.clean_sha(p, 100, Some(43)).is_none());
        cache.save();
        // Same pack: persists. New pack: invalidated.
        let cache2 = ScanCache::open(&dir, "2026.12.21-1");
        assert!(cache2.clean_sha(p, 100, Some(42)).is_some());
        let cache3 = ScanCache::open(&dir, "2026.12.22-1");
        assert!(cache3.clean_sha(p, 100, Some(42)).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
