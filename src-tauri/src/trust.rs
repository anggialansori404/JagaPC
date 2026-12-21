//! "Percaya" allowlist: files the user explicitly trusts, keyed by
//! SHA-256 content hash. A trusted file is excluded from findings;
//! if its content changes, the hash changes and it is flagged again.
//! Stored as JSON in app data, atomic writes, corrupt-file fallback.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustEntry {
    pub sha256: String,
    pub name: String,
    pub path: String,
    pub trusted_at_unix: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TrustFile {
    entries: Vec<TrustEntry>,
}

pub struct TrustStore {
    path: PathBuf,
    entries: Vec<TrustEntry>,
}

impl TrustStore {
    /// Open (or create) the store at `path`. A corrupt file is
    /// preserved as `<name>.corrupt` and the store starts empty —
    /// never a crash, never silently trusted entries.
    pub fn open(path: PathBuf) -> TrustStore {
        let entries = match fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<TrustFile>(&text) {
                Ok(f) => f.entries,
                Err(_) => {
                    let corrupt = path.with_extension("json.corrupt");
                    let _ = fs::rename(&path, &corrupt);
                    Vec::new()
                }
            },
            Err(_) => Vec::new(),
        };
        TrustStore { path, entries }
    }

    pub fn list(&self) -> Vec<TrustEntry> {
        let mut out = self.entries.clone();
        out.sort_by_key(|e| std::cmp::Reverse(e.trusted_at_unix));
        out
    }

    pub fn hashes(&self) -> HashSet<String> {
        self.entries
            .iter()
            .map(|e| e.sha256.to_ascii_lowercase())
            .collect()
    }

    pub fn add(&mut self, sha256: &str, name: &str, path: &str) -> io::Result<TrustEntry> {
        let sha = sha256.to_ascii_lowercase();
        self.entries.retain(|e| e.sha256.to_ascii_lowercase() != sha);
        let entry = TrustEntry {
            sha256: sha,
            name: name.to_string(),
            path: path.to_string(),
            trusted_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        };
        self.entries.push(entry.clone());
        self.save()?;
        Ok(entry)
    }

    pub fn revoke(&mut self, sha256: &str) -> io::Result<Option<TrustEntry>> {
        let sha = sha256.to_ascii_lowercase();
        let removed = self
            .entries
            .iter()
            .position(|e| e.sha256.to_ascii_lowercase() == sha)
            .map(|i| self.entries.remove(i));
        if removed.is_some() {
            self.save()?;
        }
        Ok(removed)
    }

    fn save(&self) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let text = serde_json::to_string_pretty(&TrustFile {
            entries: self.entries.clone(),
        })
        .map_err(io::Error::other)?;
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, text)?;
        fs::rename(&tmp, &self.path)
    }
}

/// Convenience: trusted hash set from the app-data dir (empty when the
/// dir/store is unavailable).
pub fn trusted_hashes(data_dir: &Path) -> HashSet<String> {
    TrustStore::open(data_dir.join("trust.json")).hashes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_path(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "jagapc-trust-{}-{}-{}/trust.json",
            std::process::id(),
            tag,
            n
        ))
    }

    #[test]
    fn trust_roundtrip_and_revoke() {
        let path = temp_path("roundtrip");
        let sha = "a".repeat(64);
        {
            let mut store = TrustStore::open(path.clone());
            store.add(&sha, "mytool.exe", "C:\\Downloads\\mytool.exe").unwrap();
            assert!(store.hashes().contains(&sha));
        }
        // Persisted across reopen.
        let mut store = TrustStore::open(path.clone());
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.list()[0].name, "mytool.exe");
        // Re-adding the same hash replaces, never duplicates.
        store.add(&sha, "mytool.exe", "C:\\Downloads\\mytool.exe").unwrap();
        assert_eq!(store.list().len(), 1);
        // Revoke removes and persists.
        assert!(store.revoke(&sha).unwrap().is_some());
        assert!(store.hashes().is_empty());
        assert!(TrustStore::open(path.clone()).list().is_empty());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn trust_corrupt_file_falls_back_empty() {
        let path = temp_path("corrupt");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{not json").unwrap();
        let store = TrustStore::open(path.clone());
        assert!(store.list().is_empty());
        assert!(path.with_extension("json.corrupt").exists());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
