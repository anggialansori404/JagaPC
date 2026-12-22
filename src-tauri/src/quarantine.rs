//! Phase 3 quarantine vault + audit log.
//!
//! Vault: dangerous files are moved into the app-data vault under a
//! randomized `<hex>.jagaq` name (non-executable extension, original
//! name only in the metadata index). Move = copy + SHA-256 verify +
//! delete original, so it works cross-volume (flashdisk -> C:) and
//! never destroys the only copy before the vault copy is proven good.
//! Restore is always possible; delete is explicit, from the vault UI.
//!
//! Audit: append-only JSONL in app data, exportable to CSV. Nothing
//! leaves the PC.

use crate::scanner::{sha256_file, Action, CleanChange, CleanReport, Finding, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub name: String,
    pub size: u64,
    pub sha256: String,
    /// "berbahaya" | "hati_hati"
    pub verdict: String,
    pub rule_id: String,
    pub reason_code: String,
    pub quarantined_at_unix: u64,
    /// What scan found it (root label), for the Sumber column.
    pub source_scan: String,
    /// File name inside the vault dir, e.g. "9f3ac21b77e04d55.jagaq".
    pub vault_file: String,
    /// True when the vault copy is ChaCha20-Poly1305 encrypted
    /// (all new entries). False = legacy plain vault copy.
    #[serde(default)]
    pub encrypted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestoreOutcome {
    pub restored_path: String,
    /// True when the original path was occupied and a suffix was used.
    pub renamed: bool,
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn random_id(seed: &str) -> String {
    use sha2::{Digest, Sha256};
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    h.update(seed.as_bytes());
    h.update(nanos.to_le_bytes());
    h.update(n.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    format!("{:x}", h.finalize())[..16].to_string()
}

// ---------- Vault encryption (ChaCha20-Poly1305, chunked) ----------
// Format: magic "JAGAQ1" + 24-byte base nonce, then repeated
// [u32 LE ciphertext length][ciphertext] over 1 MiB plaintext
// chunks. Chunk i nonce = base nonce with last 8 bytes XOR i.
// Per-install 32-byte key in `<vault>/.vault-key` (hex). Other
// scanners see only ciphertext; a vault file cannot be casually
// renamed back to .exe and run. Losing the key file makes
// encrypted items unrestorable — it lives beside the index.
const VAULT_MAGIC: &[u8; 6] = b"JAGAQ1";
const CHUNK: usize = 1024 * 1024;

fn chunk_nonce(base: &[u8; 24], i: u64) -> chacha20poly1305::XNonce {
    let mut n = *base;
    for (j, b) in i.to_le_bytes().iter().enumerate() {
        n[16 + j] ^= b;
    }
    *chacha20poly1305::XNonce::from_slice(&n)
}

fn encrypt_stream(
    key: &[u8; 32],
    src: &Path,
    dest: &Path,
) -> io::Result<()> {
    use chacha20poly1305::{aead::{Aead, OsRng, rand_core::RngCore}, KeyInit, XChaCha20Poly1305};
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut base = [0u8; 24];
    OsRng.fill_bytes(&mut base);
    let mut input = fs::File::open(src)?;
    let mut out = fs::File::create(dest)?;
    out.write_all(VAULT_MAGIC)?;
    out.write_all(&base)?;
    let mut buf = vec![0u8; CHUNK];
    let mut i: u64 = 0;
    loop {
        let mut filled = 0;
        while filled < CHUNK {
            let n = input.read(&mut buf[filled..])?;
            if n == 0 { break; }
            filled += n;
        }
        if filled == 0 { break; }
        let ct = cipher
            .encrypt(&chunk_nonce(&base, i), &buf[..filled])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vault encryption failed"))?;
        out.write_all(&(ct.len() as u32).to_le_bytes())?;
        out.write_all(&ct)?;
        i += 1;
        if filled < CHUNK { break; }
    }
    out.flush()
}

/// Decrypt to `dest`; returns SHA-256 hex of the plaintext.
fn decrypt_stream(key: &[u8; 32], src: &Path, dest: &Path) -> io::Result<String> {
    use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
    use sha2::{Digest, Sha256};
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut input = fs::File::open(src)?;
    let mut header = [0u8; 30];
    input.read_exact(&mut header)?;
    if &header[..6] != VAULT_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "vault file format unknown"));
    }
    let mut base = [0u8; 24];
    base.copy_from_slice(&header[6..]);
    let mut out = fs::File::create(dest)?;
    let mut hasher = Sha256::new();
    let mut i: u64 = 0;
    loop {
        let mut len_buf = [0u8; 4];
        match input.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > CHUNK + 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "vault chunk too large"));
        }
        let mut ct = vec![0u8; len];
        input.read_exact(&mut ct)?;
        let pt = cipher
            .decrypt(&chunk_nonce(&base, i), ct.as_ref())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vault file damaged or key mismatch; restore aborted"))?;
        hasher.update(&pt);
        out.write_all(&pt)?;
        i += 1;
    }
    out.flush()?;
    Ok(format!("{:x}", hasher.finalize()))
}

pub struct Vault {
    dir: PathBuf,
}

impl Vault {
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join("index.json")
    }

    /// Per-install vault key, created on first use.
    fn key(&self) -> io::Result<[u8; 32]> {
        use chacha20poly1305::aead::{rand_core::RngCore, OsRng};
        let path = self.dir.join(".vault-key");
        if let Ok(hex) = fs::read_to_string(&path) {
            let hex = hex.trim();
            if hex.len() == 64 {
                let mut key = [0u8; 32];
                let mut ok = true;
                for i in 0..32 {
                    match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
                        Ok(b) => key[i] = b,
                        Err(_) => { ok = false; break; }
                    }
                }
                if ok {
                    return Ok(key);
                }
            }
        }
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        fs::create_dir_all(&self.dir)?;
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        fs::write(&path, hex)?;
        Ok(key)
    }

    /// Load the metadata index. A corrupt index never crashes the app:
    /// it is preserved as `index.json.corrupt` and the vault starts
    /// with an empty index (vault files stay on disk, unlisted).
    pub fn list(&self) -> Vec<QuarantineItem> {
        let path = self.index_path();
        let raw = match fs::read_to_string(&path) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        match serde_json::from_str::<Vec<QuarantineItem>>(&raw) {
            Ok(items) => items,
            Err(_) => {
                let _ = fs::rename(&path, self.dir.join("index.json.corrupt"));
                Vec::new()
            }
        }
    }

    fn save_index(&self, items: &[QuarantineItem]) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join("index.json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(items)?)?;
        fs::rename(&tmp, self.index_path())
    }

    pub fn count(&self) -> usize {
        self.list().len()
    }

    /// Isolate one file into the vault. Copy + verify hash + delete
    /// original; never overwrites an existing vault file.
    pub fn isolate(
        &self,
        finding: &Finding,
        source_scan: &str,
    ) -> io::Result<QuarantineItem> {
        let original = Path::new(&finding.path);
        let meta = fs::symlink_metadata(original)?;
        if meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot quarantine a folder",
            ));
        }
        let sha = sha256_file(original)?;
        // TOCTOU guard: if the scan recorded a hash, the file on
        // disk must still be exactly that file. A swapped/changed
        // file aborts plainly — rescan decides its new verdict.
        if let Some(expected) = &finding.sha256 {
            if !expected.eq_ignore_ascii_case(&sha) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "file changed since it was scanned; nothing was quarantined — please scan again",
                ));
            }
        }
        if finding.size > 0 && meta.len() != finding.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file changed since it was scanned; nothing was quarantined — please scan again",
            ));
        }
        let mut items = self.list();

        // Randomized non-executable vault name, collision-free.
        let (id, vault_file) = loop {
            let id = random_id(&finding.path);
            let name = format!("{id}.jagaq");
            if !self.dir.join(&name).exists()
                && !items.iter().any(|i| i.id == id)
            {
                break (id, name);
            }
        };

        let key = self.key()?;
        let tmp = self.dir.join(format!("{vault_file}.tmp"));
        encrypt_stream(&key, original, &tmp)?;
        // Prove the encrypted copy decrypts back to the exact bytes
        // before the original is touched.
        let probe = self.dir.join(format!("{vault_file}.probe"));
        let copied_sha = decrypt_stream(&key, &tmp, &probe);
        let _ = fs::remove_file(&probe);
        let copied_sha = copied_sha?;
        if copied_sha != sha {
            let _ = fs::remove_file(&tmp);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "quarantine copy hash mismatch; original left untouched",
            ));
        }
        fs::rename(&tmp, self.dir.join(&vault_file))?;

        let item = QuarantineItem {
            id,
            original_path: finding.path.clone(),
            name: finding.name.clone(),
            size: meta.len(),
            sha256: sha,
            verdict: match finding.verdict {
                Verdict::Berbahaya => "berbahaya".into(),
                Verdict::HatiHati => "hati_hati".into(),
                Verdict::Aman => "aman".into(),
            },
            rule_id: finding.rule_id.clone(),
            reason_code: finding.reason_code.clone(),
            quarantined_at_unix: now_unix(),
            source_scan: source_scan.to_string(),
            vault_file,
            encrypted: true,
        };
        items.push(item.clone());
        if let Err(e) = self.save_index(&items) {
            // Index write failed: roll back the vault copy so the file
            // is never stranded unlisted; original still exists.
            let _ = fs::remove_file(self.dir.join(&item.vault_file));
            return Err(e);
        }
        // Only now remove the original — vault copy is verified+indexed.
        fs::remove_file(original)?;
        Ok(item)
    }

    /// Restore an item to its original path. If occupied, restore next
    /// to it with a " (restored)" suffix — never overwrite user files.
    pub fn restore(&self, id: &str) -> io::Result<RestoreOutcome> {
        let mut items = self.list();
        let pos = items
            .iter()
            .position(|i| i.id == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "quarantine item not found"))?;
        let item = items[pos].clone();
        let vault_path = self.dir.join(&item.vault_file);

        let original = PathBuf::from(&item.original_path);
        let (target, renamed) = if original.exists() {
            (restored_sibling(&original), true)
        } else {
            (original.clone(), false)
        };
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let restored_sha = if item.encrypted {
            match decrypt_stream(&self.key()?, &vault_path, &target) {
                Ok(sha) => sha,
                Err(e) => {
                    let _ = fs::remove_file(&target);
                    return Err(e);
                }
            }
        } else {
            fs::copy(&vault_path, &target)?;
            sha256_file(&target)?
        };
        if restored_sha != item.sha256 {
            let _ = fs::remove_file(&target);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "restore hash mismatch; vault copy kept",
            ));
        }
        fs::remove_file(&vault_path)?;
        items.remove(pos);
        self.save_index(&items)?;
        Ok(RestoreOutcome {
            restored_path: target.to_string_lossy().into_owned(),
            renamed,
        })
    }

    /// Permanently delete a vault item. Only reachable from the vault
    /// UI behind a confirm dialog.
    pub fn delete(&self, id: &str) -> io::Result<QuarantineItem> {
        let mut items = self.list();
        let pos = items
            .iter()
            .position(|i| i.id == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "quarantine item not found"))?;
        let item = items.remove(pos);
        let _ = fs::remove_file(self.dir.join(&item.vault_file));
        self.save_index(&items)?;
        Ok(item)
    }
}

fn restored_sibling(original: &Path) -> PathBuf {
    let stem = original
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let ext = original
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let parent = original.parent().unwrap_or(Path::new("."));
    for n in 1..1000 {
        let name = if n == 1 {
            format!("{stem} (restored){ext}")
        } else {
            format!("{stem} (restored {n}){ext}")
        };
        let cand = parent.join(name);
        if !cand.exists() {
            return cand;
        }
    }
    parent.join(format!("{stem} (restored {}){ext}", random_id(&stem)))
}

/// Clean orchestration (Phase 3): unhide user files, quarantine danger
/// findings. Caution findings are NOT auto-quarantined — the UI offers
/// a per-item Karantina button for those. `clear` is injectable for
/// cross-platform tests, same pattern as the scanner.
pub fn clean_with_vault(
    findings: &[Finding],
    ids: &[String],
    dry_run: bool,
    source_scan: &str,
    vault: &Vault,
    clear: &mut dyn FnMut(&Path) -> io::Result<bool>,
) -> CleanReport {
    let wanted: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
    let mut report = CleanReport {
        dry_run,
        ..Default::default()
    };
    for f in findings.iter().filter(|f| wanted.contains(f.id.as_str())) {
        let change = |result: &str, detail: Option<String>| CleanChange {
            id: f.id.clone(),
            path: f.path.clone(),
            action: f.action,
            result: result.to_string(),
            detail,
        };
        match f.action {
            Action::Unhide => {
                if dry_run {
                    report.changes.push(change("would_unhide", None));
                } else {
                    match clear(Path::new(&f.path)) {
                        Ok(_) => {
                            report.unhidden += 1;
                            report.changes.push(change("unhidden", None));
                        }
                        Err(e) => {
                            report.skipped += 1;
                            report.changes.push(change("error", Some(e.to_string())));
                        }
                    }
                }
            }
            _ if f.verdict == Verdict::Berbahaya && !f.is_dir => {
                if dry_run {
                    report.changes.push(change("would_quarantine", None));
                } else {
                    match vault.isolate(f, source_scan) {
                        Ok(item) => {
                            report.quarantined += 1;
                            report
                                .changes
                                .push(change("quarantined", Some(item.id)));
                        }
                        Err(e) => {
                            report.skipped += 1;
                            report.changes.push(change("error", Some(e.to_string())));
                        }
                    }
                }
            }
            // Caution (or a danger folder, which we never move): left
            // for the user's per-item decision.
            _ => {
                report.skipped += 1;
                report.changes.push(change("skipped_caution", None));
            }
        }
    }
    report
}

// ---------- Audit log (append-only JSONL + CSV export) ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts_unix: u64,
    pub event: String,
    pub detail: serde_json::Value,
    /// Hash of the previous entry (tamper-evident chain). Empty on
    /// entries written before the chain existed (legacy).
    #[serde(default)]
    pub prev_hash: String,
    /// SHA-256 over prev_hash + ts + event + detail. Empty = legacy.
    #[serde(default)]
    pub hash: String,
    /// Computed on read, never stored: false when the chain breaks.
    #[serde(skip_deserializing, default = "default_true")]
    pub chain_ok: bool,
}

fn default_true() -> bool {
    true
}

pub const AUDIT_GENESIS: &str = "jagapc-audit-genesis";

fn audit_hash(prev: &str, ts: u64, event: &str, detail: &serde_json::Value) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(b"|");
    h.update(ts.to_le_bytes());
    h.update(b"|");
    h.update(event.as_bytes());
    h.update(b"|");
    h.update(detail.to_string().as_bytes());
    format!("{:x}", h.finalize())
}

/// Anchor hash for a legacy (pre-chain) entry, so the first chained
/// entry still binds to the exact legacy history before it.
fn legacy_anchor(e: &AuditEntry) -> String {
    audit_hash("legacy", e.ts_unix, &e.event, &e.detail)
}

pub struct AuditLog {
    path: PathBuf,
}

/// Cross-process audit append lock: an exclusively-created lock
/// file beside the log, spun on briefly, stolen when stale (a
/// crashed writer must not silence the log forever).
struct AuditFileLock {
    path: PathBuf,
}

impl AuditFileLock {
    fn acquire(log_path: &Path) -> Option<Self> {
        let path = log_path.with_extension("jsonl.lock");
        for _ in 0..400 {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => return Some(Self { path }),
                Err(_) => {
                    let stale = fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .map(|t| t.elapsed().map(|d| d.as_secs() > 10).unwrap_or(false))
                        .unwrap_or(false);
                    if stale {
                        let _ = fs::remove_file(&path);
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                }
            }
        }
        // Never block the app on the log: after ~2 s append anyway
        // (the in-process mutex still serializes this process).
        None
    }
}

impl Drop for AuditFileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl AuditLog {
    pub fn open(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn append(&self, event: &str, detail: serde_json::Value) {
        self.append_batch(&[(event.to_string(), detail)]);
    }

    /// Append many entries as one serialized unit: the prev-hash
    /// read and the write happen under a process-wide mutex plus a
    /// cross-process lock file (GUI + CLI/MangCopy gate append to
    /// the same log), and the batch lands in a single write. The
    /// old per-entry read-then-append raced concurrent writers:
    /// two appends read the same prev_hash (or interleaved lines),
    /// breaking the chain for every entry after the collision
    /// (Sir's 22 Dec audit CSV: 65 chain_ok=false from one batch).
    pub fn append_batch(&self, events: &[(String, serde_json::Value)]) {
        if events.is_empty() {
            return;
        }
        static AUDIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let _guard = AUDIT_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _file_lock = AuditFileLock::acquire(&self.path);
        let mut prev_hash = match self.read_all().last() {
            None => AUDIT_GENESIS.to_string(),
            Some(last) if !last.hash.is_empty() => last.hash.clone(),
            Some(last) => legacy_anchor(last),
        };
        let mut buf = String::new();
        for (event, detail) in events {
            let ts_unix = now_unix();
            let hash = audit_hash(&prev_hash, ts_unix, event, detail);
            let entry = AuditEntry {
                ts_unix,
                event: event.clone(),
                detail: detail.clone(),
                prev_hash: prev_hash.clone(),
                hash: hash.clone(),
                chain_ok: true,
            };
            if let Ok(line) = serde_json::to_string(&entry) {
                buf.push_str(&line);
                buf.push('\n');
            }
            prev_hash = hash;
        }
        if let Ok(mut file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = file.write_all(buf.as_bytes());
        }
    }

    pub fn read_all(&self) -> Vec<AuditEntry> {
        let mut entries: Vec<AuditEntry> = fs::read_to_string(&self.path)
            .map(|raw| {
                raw.lines()
                    .filter_map(|l| serde_json::from_str(l).ok())
                    .collect()
            })
            .unwrap_or_default();
        // Verify the hash chain. Legacy entries (no hash) are
        // accepted and anchored; a chained entry must point at the
        // previous hash and recompute exactly, else it (and the
        // trust in everything after it) is marked broken.
        let mut expected = AUDIT_GENESIS.to_string();
        for e in &mut entries {
            if e.hash.is_empty() {
                e.chain_ok = true;
                expected = legacy_anchor(e);
                continue;
            }
            // Per-entry verdict with resync: one broken link (a
            // lost/raced entry, or a tampered one) marks that
            // entry, but later entries that chain correctly from
            // it verify again instead of all reading false. The
            // break itself stays visible via chain_intact()/UI.
            e.chain_ok = e.prev_hash == expected
                && e.hash == audit_hash(&e.prev_hash, e.ts_unix, &e.event, &e.detail);
            expected = e.hash.clone();
        }
        entries
    }

    /// True when every chained entry verifies (legacy entries pass).
    pub fn chain_intact(&self) -> bool {
        self.read_all().iter().all(|e| e.chain_ok)
    }

    /// Newest first, at most `limit`.
    pub fn read_last(&self, limit: usize) -> Vec<AuditEntry> {
        let mut all = self.read_all();
        all.reverse();
        all.truncate(limit);
        all
    }

    pub fn export_csv(&self, dest: &Path) -> io::Result<usize> {
        let entries = self.read_all();
        let mut out = String::from("timestamp_utc,event,detail,entry_hash,chain_ok\n");
        for e in &entries {
            out.push_str(&format!(
                "{},{},{},{},{}\n",
                format_utc(e.ts_unix),
                csv_escape(&e.event),
                csv_escape(&e.detail.to_string()),
                e.hash,
                e.chain_ok
            ));
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(dest, out)?;
        Ok(entries.len())
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Unix seconds -> "YYYY-MM-DD HH:MM:SS" UTC, no chrono dependency.
pub fn format_utc(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{scan_path, BuiltinHashes};

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "jagapc-vault-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn finding(path: &Path, verdict: Verdict) -> Finding {
        Finding {
            id: format!("f-{}", path.file_name().unwrap().to_string_lossy()),
            path: path.to_string_lossy().into_owned(),
            name: path.file_name().unwrap().to_string_lossy().into_owned(),
            is_dir: false,
            size: fs::metadata(path).map(|m| m.len()).unwrap_or(0),
            verdict,
            rule_id: "test_rule".into(),
            reason_code: "reason.shortcutWorm".into(),
            action: Action::QuarantineLater,
            hidden: false,
            system: false,
            sha256: None,
            detector: "jagapc".into(),
            detail: None,
            modified_unix: None,
        }
    }

    #[test]
    fn quarantine_roundtrip_byte_identical() {
        let base = temp_dir("roundtrip");
        let src = base.join("flashdisk");
        fs::create_dir_all(&src).unwrap();
        let file = src.join("Dokumen.lnk");
        fs::write(&file, b"shortcut-bytes\x00\x01\x02").unwrap();
        let vault = Vault::open(base.join("vault")).unwrap();

        let item = vault
            .isolate(&finding(&file, Verdict::Berbahaya), "E:\\")
            .unwrap();
        assert!(!file.exists(), "original must be gone");
        assert!(item.vault_file.ends_with(".jagaq"));
        assert!(item.encrypted);
        let vault_bytes = fs::read(base.join("vault").join(&item.vault_file)).unwrap();
        assert!(!vault_bytes.windows(8).any(|w| w == b"shortcut"), "vault copy must be ciphertext");
        assert_eq!(vault.count(), 1);
        assert_eq!(vault.list()[0].original_path, file.to_string_lossy());

        let outcome = vault.restore(&item.id).unwrap();
        assert!(!outcome.renamed);
        assert_eq!(
            fs::read(&file).unwrap(),
            b"shortcut-bytes\x00\x01\x02".to_vec()
        );
        assert_eq!(vault.count(), 0);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cross_volume_simulated_and_occupied_restore() {
        // Vault in a different tree than the source = cross-volume path
        // (copy+verify+delete, never rename across devices).
        let base = temp_dir("xvol");
        let src = base.join("usb");
        let vault_dir = base.join("appdata").join("quarantine");
        fs::create_dir_all(&src).unwrap();
        let file = src.join("update_flash.exe");
        fs::write(&file, b"MZ-payload").unwrap();
        let vault = Vault::open(vault_dir).unwrap();
        let item = vault
            .isolate(&finding(&file, Verdict::Berbahaya), "E:\\")
            .unwrap();

        // A new file appears at the original path before restore:
        // restore must not overwrite it.
        fs::write(&file, b"user new file").unwrap();
        let outcome = vault.restore(&item.id).unwrap();
        assert!(outcome.renamed);
        assert!(outcome.restored_path.contains("(restored)"));
        assert_eq!(fs::read(&file).unwrap(), b"user new file".to_vec());
        assert_eq!(
            fs::read(&outcome.restored_path).unwrap(),
            b"MZ-payload".to_vec()
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn delete_and_corrupt_index_fallback() {
        let base = temp_dir("delete");
        let file = base.join("evil.vbs");
        fs::write(&file, "msgbox").unwrap();
        let vault = Vault::open(base.join("vault")).unwrap();
        let item = vault
            .isolate(&finding(&file, Verdict::Berbahaya), "Downloads")
            .unwrap();
        let deleted = vault.delete(&item.id).unwrap();
        assert_eq!(deleted.id, item.id);
        assert_eq!(vault.count(), 0);
        assert!(vault.delete(&item.id).is_err());

        // Corrupt index: empty list, no crash, corrupt file preserved.
        fs::write(base.join("vault/index.json"), "{broken").unwrap();
        assert!(vault.list().is_empty());
        assert!(base.join("vault/index.json.corrupt").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn clean_flow_worm_fixture_clears_danger() {
        // Synthetic shortcut worm, no payload (same fixture as Phase 1).
        let base = temp_dir("cleanflow");
        let usb = base.join("usb");
        for (p, c) in [
            (".Dokumen/laporan.xlsx", "data"),
            (".Foto/keluarga.jpg", "data"),
            ("Dokumen.lnk", "shortcut"),
            ("Foto.lnk", "shortcut"),
            ("autorun.inf", "[autorun]\nopen=update_flash.exe\n"),
        ] {
            let path = usb.join(p);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, c).unwrap();
        }
        let report = scan_path(&usb, &BuiltinHashes, &mut |_| {}).unwrap();
        assert!(report.danger_count >= 3, "{:?}", report.findings);
        let ids: Vec<String> = report.findings.iter().map(|f| f.id.clone()).collect();

        let vault = Vault::open(base.join("vault")).unwrap();
        let mut unhidden_paths: Vec<PathBuf> = Vec::new();
        let clean = clean_with_vault(
            &report.findings,
            &ids,
            false,
            &report.root,
            &vault,
            &mut |p| {
                unhidden_paths.push(p.to_path_buf());
                Ok(true)
            },
        );
        // Danger quarantined + gone from the flashdisk; originals unhidden.
        assert_eq!(clean.quarantined, report.danger_count);
        assert!(!usb.join("Dokumen.lnk").exists());
        assert!(!usb.join("autorun.inf").exists());
        assert_eq!(clean.unhidden, 2);
        assert_eq!(unhidden_paths.len(), 2);
        assert_eq!(vault.count() as u64, report.danger_count);
        // Caution left for per-item choice, not silently moved.
        assert!(clean
            .changes
            .iter()
            .all(|c| c.result != "skipped_quarantine_phase3"));
        // User data untouched.
        assert!(usb.join(".Dokumen/laporan.xlsx").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn legacy_plain_vault_entry_still_restores_and_tamper_fails() {
        let base = temp_dir("legacyvault");
        let vault_dir = base.join("vault");
        fs::create_dir_all(&vault_dir).unwrap();
        // Craft a pre-encryption vault entry by hand.
        fs::write(vault_dir.join("old1.jagaq"), b"MZ-legacy").unwrap();
        let item = QuarantineItem {
            id: "old1".into(),
            original_path: base.join("old.exe").to_string_lossy().into_owned(),
            name: "old.exe".into(),
            size: 9,
            sha256: sha256_file(&vault_dir.join("old1.jagaq")).unwrap(),
            verdict: "berbahaya".into(),
            rule_id: "r".into(),
            reason_code: "reason.x".into(),
            quarantined_at_unix: 1,
            source_scan: "test".into(),
            vault_file: "old1.jagaq".into(),
            encrypted: false,
        };
        fs::write(
            vault_dir.join("index.json"),
            serde_json::to_string(&vec![item]).unwrap(),
        )
        .unwrap();
        let vault = Vault::open(vault_dir).unwrap();
        vault.restore("old1").unwrap();
        assert_eq!(fs::read(base.join("old.exe")).unwrap(), b"MZ-legacy".to_vec());

        // Tampered ciphertext: restore must fail, vault copy kept.
        let file = base.join("evil2.exe");
        fs::write(&file, b"MZ-secret-payload").unwrap();
        let item2 = vault.isolate(&finding(&file, Verdict::Berbahaya), "t").unwrap();
        let vp = base.join("vault").join(&item2.vault_file);
        let mut bytes = fs::read(&vp).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&vp, bytes).unwrap();
        assert!(vault.restore(&item2.id).is_err());
        assert!(vp.exists(), "vault copy kept after failed restore");
        assert!(!file.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn toctou_changed_file_aborts_quarantine() {
        let base = temp_dir("toctou");
        let file = base.join("swap.exe");
        fs::write(&file, b"MZ-original").unwrap();
        let vault = Vault::open(base.join("vault")).unwrap();
        let mut f = finding(&file, Verdict::Berbahaya);
        f.sha256 = Some(sha256_file(&file).unwrap());
        // Attacker/user swaps the file between scan and quarantine.
        fs::write(&file, b"MZ-swapped-different").unwrap();
        f.size = fs::metadata(&file).unwrap().len();
        let err = vault.isolate(&f, "t").unwrap_err();
        assert!(err.to_string().contains("changed since it was scanned"));
        assert!(file.exists(), "changed file left untouched");
        assert_eq!(vault.count(), 0);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn audit_append_and_csv_export() {
        let base = temp_dir("audit");
        let log = AuditLog::open(base.join("audit.jsonl"));
        log.append(
            "scan_finished",
            serde_json::json!({"root": "E:\\", "danger": 3}),
        );
        log.append(
            "quarantine",
            serde_json::json!({"name": "a,b\"c.lnk", "id": "x1"}),
        );
        let last = log.read_last(10);
        assert_eq!(last.len(), 2);
        assert_eq!(last[0].event, "quarantine"); // newest first

        let dest = base.join("export.csv");
        assert_eq!(log.export_csv(&dest).unwrap(), 2);
        let csv = fs::read_to_string(&dest).unwrap();
        assert!(csv.starts_with("timestamp_utc,event,detail,entry_hash,chain_ok\n"));
        assert!(csv.contains("scan_finished"));
        // Embedded quotes/commas are CSV-escaped.
        assert!(csv.contains("\"\"name\"\""));
        assert_eq!(format_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14 22:13:20");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn audit_chain_detects_tamper_and_migrates_legacy() {
        let base = temp_dir("chain");
        let path = base.join("audit.jsonl");
        // Legacy pre-chain log.
        fs::write(&path, "{\"ts_unix\":1,\"event\":\"old\",\"detail\":{}}\n").unwrap();
        let log = AuditLog::open(path.clone());
        log.append("scan_finished", serde_json::json!({"danger": 0}));
        log.append("quarantine", serde_json::json!({"name": "x.lnk"}));
        assert!(log.chain_intact());
        let entries = log.read_all();
        assert_eq!(entries.len(), 3);
        assert!(entries[0].hash.is_empty(), "legacy stays legacy");
        assert_eq!(entries[2].prev_hash, entries[1].hash);

        // Tamper with a chained entry's detail: chain must break.
        let raw = fs::read_to_string(&path).unwrap();
        fs::write(&path, raw.replace("x.lnk", "y.lnk")).unwrap();
        assert!(!log.chain_intact());
        assert!(!log.read_all()[2].chain_ok);

        // Deleting a middle entry also breaks the chain.
        let log2 = AuditLog::open(base.join("audit2.jsonl"));
        log2.append("a", serde_json::json!({}));
        log2.append("b", serde_json::json!({}));
        log2.append("c", serde_json::json!({}));
        let lines: Vec<String> = fs::read_to_string(base.join("audit2.jsonl"))
            .unwrap()
            .lines()
            .map(|l| l.to_string())
            .collect();
        fs::write(
            base.join("audit2.jsonl"),
            format!("{}\n{}\n", lines[0], lines[2]),
        )
        .unwrap();
        assert!(!log2.chain_intact());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn audit_concurrent_appends_keep_chain_intact() {
        let base = temp_dir("audit-race");
        let path = base.join("audit.jsonl");
        // Many threads, each with its own AuditLog handle (like GUI
        // scan thread + watcher + CLI), appending batches at once.
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let log = AuditLog::open(path);
                    for i in 0..25 {
                        log.append_batch(&[(
                            "ml_shadow_score".to_string(),
                            serde_json::json!({"thread": t, "i": i, "score": 0.5}),
                        )]);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let log = AuditLog::open(path);
        let entries = log.read_all();
        assert_eq!(entries.len(), 200);
        assert!(log.chain_intact(), "concurrent appends broke the chain");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn audit_chain_resyncs_after_one_broken_link() {
        let base = temp_dir("audit-resync");
        let path = base.join("audit.jsonl");
        let log = AuditLog::open(path.clone());
        log.append("a", serde_json::json!({}));
        log.append("b", serde_json::json!({}));
        log.append("c", serde_json::json!({}));
        // Delete the middle entry: c's prev link breaks, but a
        // later append chaining from c must verify again.
        let lines: Vec<String> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|l| l.to_string())
            .collect();
        fs::write(&path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        log.append("d", serde_json::json!({}));
        let entries = log.read_all();
        assert!(entries[0].chain_ok);
        assert!(!entries[1].chain_ok, "broken link stays marked");
        assert!(entries[2].chain_ok, "chain resyncs after the break");
        assert!(!log.chain_intact(), "break remains visible overall");
        let _ = fs::remove_dir_all(&base);
    }
}
