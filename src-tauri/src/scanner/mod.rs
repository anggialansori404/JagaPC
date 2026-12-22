//! Phase 1 scanner core: directory walk, local detection rules,
//! unhide/restore, and a hash-lookup stub ready for the Phase 4
//! signature pack. No cloud, no uploads — everything on-device.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// EICAR anti-malware test file SHA-256 (standard test vector).
pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
/// The canonical 68-byte EICAR test string (harmless, industry standard).
pub const EICAR_STRING: &str =
    r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// Hash-pack matching cap: files larger than this are not hashed
/// (known-bad payloads are small; hashing multi-GB media would stall
/// the scan). Rules still apply regardless of size.
const HASH_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Legitimate Windows bookkeeping entries that are hidden+system by
/// design. Never counted toward the shortcut-worm pattern and never
/// offered for unhide (Phase 6 false-positive pass: a normal desktop /
/// flashdisk carries these next to legitimate shortcuts).
const SYSTEM_NAMES: &[&str] = &[
    "desktop.ini",
    "thumbs.db",
    "$recycle.bin",
    "system volume information",
    "recycler",
    "config.msi",
];

fn is_system_name(name: &str) -> bool {
    SYSTEM_NAMES.contains(&name.to_ascii_lowercase().as_str())
}

/// Scan threads run below normal priority on Windows so Explorer and
/// the foreground app stay responsive during a full-drive scan.
#[cfg(windows)]
fn lower_thread_priority() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
    };
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }
}
#[cfg(not(windows))]
fn lower_thread_priority() {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Aman,
    HatiHati,
    Berbahaya,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    None,
    Unhide,
    QuarantineLater,
    Review,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub verdict: Verdict,
    pub rule_id: String,
    /// i18n key under `reason.*` in id.json / en.json.
    pub reason_code: String,
    pub action: Action,
    pub hidden: bool,
    pub system: bool,
    pub sha256: Option<String>,
    /// "jagapc" (local rules) | "hash_pack" | "clamav" (deep scan).
    #[serde(default = "default_detector")]
    pub detector: String,
    /// Extra detector detail, e.g. the ClamAV signature name.
    #[serde(default)]
    pub detail: Option<String>,
    /// File modified time (unix seconds), for age display + sorting.
    #[serde(default)]
    pub modified_unix: Option<i64>,
}

fn default_detector() -> String {
    "jagapc".into()
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanReport {
    pub root: String,
    pub cancelled: bool,
    pub scanned_files: u64,
    pub scanned_dirs: u64,
    pub skipped: u64,
    pub findings: Vec<Finding>,
    pub danger_count: u64,
    pub caution_count: u64,
    /// Unknown runnables recognized by a valid Authenticode publisher
    /// signature — counted in the summary, never caution rows.
    pub known_publisher_count: u64,
    /// Files that vanished mid-scan (e.g. quarantined by Defender)
    /// — skipped, never abort the job.
    pub vanished: u64,
    /// Unchanged clean files served from scan cache.
    pub cached_files: u64,
    /// ML shadow scores (Phase A/B): recorded for the audit/scan
    /// log + diagnostics only. Never serialized to the UI and
    /// never part of any verdict — shadow mode must not flag.
    #[serde(skip)]
    pub ml_shadow_scores: Vec<MlShadowScore>,
}

/// One ML shadow score for an unsigned/broken-signature PE file.
#[derive(Debug, Clone)]
pub struct MlShadowScore {
    pub path: String,
    pub name: String,
    pub sha256: Option<String>,
    /// Malware probability in (0, 1) from the EMBER2024 model.
    pub score: f32,
    /// Model that produced it, e.g. "EMBER2024_Win64".
    pub model: &'static str,
}

/// A raw ML score + which model produced it (crate::ml).
#[derive(Debug, Clone, Copy)]
pub struct MlScore {
    pub score: f32,
    pub model: &'static str,
}

/// ML shadow-scoring abstraction — crate::ml::MlModels implements
/// this over the EMBER2024 models from the signature pack; tests
/// inject fixed scores. Scoring must never influence findings.
pub trait ShadowScorer: Send + Sync {
    fn enabled(&self) -> bool {
        true
    }
    fn score_pe(&self, data: &[u8]) -> Option<MlScore>;
}

/// No ML scoring (ml_mode=off, no models in pack, unit tests).
/// Per-entry evaluation outcome: findings, known-publisher delta,
/// cached delta, ML shadow scores.
type EvalOutcome = (Vec<Finding>, u64, u64, Vec<MlShadowScore>);

pub struct NoShadowScorer;
impl ShadowScorer for NoShadowScorer {
    fn enabled(&self) -> bool {
        false
    }
    fn score_pe(&self, _data: &[u8]) -> Option<MlScore> {
        None
    }
}

/// Authenticode publisher verdict for a Windows-runnable file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublisherVerdict {
    /// Valid signature; publisher subject when extractable.
    Valid { publisher: Option<String> },
    /// Signed but broken (tampered, untrusted chain, ...).
    Invalid { publisher: Option<String> },
    /// No signature (or no Authenticode subject form).
    Unsigned,
}

/// Publisher recognition abstraction — the real implementation
/// (crate::publisher) verifies Authenticode on Windows and caches
/// verdicts by SHA-256; tests inject fixed verdicts.
pub trait PublisherCheck: Send + Sync {
    fn check(&self, path: &Path, sha256: Option<&str>) -> PublisherVerdict;
}

/// No publisher recognition: everything reads as unsigned (the
/// pre-round-2 behaviour; used by unit tests and as a fallback).
pub struct NoPublisherCheck;

impl PublisherCheck for NoPublisherCheck {
    fn check(&self, _path: &Path, _sha256: Option<&str>) -> PublisherVerdict {
        PublisherVerdict::Unsigned
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Progress {
    pub scanned_files: u64,
    #[serde(default)]
    pub total_files: u64,
    pub scanned_dirs: u64,
    pub findings: u64,
    pub current_path: String,
}

/// Digests computed in one streaming pass over a file.
#[derive(Debug, Clone, Default)]
pub struct FileHashes {
    pub md5: [u8; 16],
    pub sha1: [u8; 20],
    pub sha256: [u8; 32],
}

impl FileHashes {
    pub fn sha256_hex(&self) -> String {
        self.sha256.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Hash lookup abstraction — builtin set (EICAR + own signatures) and
/// the downloaded ClamAV-derived pack both implement this.
/// Clean-file cache: unchanged files skip content checks.
/// Implementations must only ever record finding-free files.
pub trait CleanCache: Send + Sync {
    fn clean_sha(&self, path: &Path, size: u64, mtime: Option<i64>) -> Option<String>;
    fn record_clean(&self, path: &Path, size: u64, mtime: Option<i64>, sha256: &str);
}

pub struct NoCache;
impl CleanCache for NoCache {
    fn clean_sha(&self, _p: &Path, _s: u64, _m: Option<i64>) -> Option<String> { None }
    fn record_clean(&self, _p: &Path, _s: u64, _m: Option<i64>, _sha: &str) {}
}

pub trait HashLookup: Send + Sync {
    /// Returns a display name when any digest is known-bad.
    fn lookup(&self, hashes: &FileHashes) -> Option<String>;
}

pub const EICAR_MD5: &str = "44d88612fea8a8f36de82e1278abb02f";

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    out
}
fn hex16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    out
}

/// Builtin fallback so a fresh install still catches the EICAR test
/// vector before any pack download.
#[derive(Default)]
pub struct BuiltinHashes;

impl HashLookup for BuiltinHashes {
    fn lookup(&self, hashes: &FileHashes) -> Option<String> {
        if hashes.sha256 == hex32(EICAR_SHA256) || hashes.md5 == hex16(EICAR_MD5) {
            Some("EICAR-Test-File".into())
        } else {
            None
        }
    }
}

/// Builtin + downloaded pack combined.
pub struct CombinedHashes<'a> {
    pub pack: Option<&'a crate::sigpack::PackHashes>,
}

impl HashLookup for CombinedHashes<'_> {
    fn lookup(&self, hashes: &FileHashes) -> Option<String> {
        if let Some(name) = BuiltinHashes.lookup(hashes) {
            return Some(name);
        }
        let pack = self.pack?;
        if pack.contains_md5(&hashes.md5)
            || pack.contains_sha1(&hashes.sha1)
            || pack.contains_sha256(&hashes.sha256)
        {
            Some("ClamAV-Database".into())
        } else {
            None
        }
    }
}

pub fn hash_file(path: &Path) -> io::Result<FileHashes> {
    // Streaming, 64 KiB chunks; caller caps size at HASH_MAX_BYTES.
    use md5::Digest as _;
        let mut file = fs::File::open(path)?;
    let mut md5 = md5::Md5::new();
    let mut sha1 = sha1::Sha1::new();
    let mut sha256 = Sha256::new();
    let mut buf = [0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        md5.update(&buf[..n]);
        sha1.update(&buf[..n]);
        sha256.update(&buf[..n]);
    }
    Ok(FileHashes {
        md5: md5.finalize().into(),
        sha1: sha1.finalize().into(),
        sha256: sha256.finalize().into(),
    })
}

/// Digests from bytes already in memory (single-pass: the same
/// buffer feeds hash lookup and the YARA layer, no second read).
pub fn hash_bytes(data: &[u8]) -> FileHashes {
    use md5::Digest as _;
    let mut md5 = md5::Md5::new();
    let mut sha1 = sha1::Sha1::new();
    let mut sha256 = Sha256::new();
    md5.update(data);
    sha1.update(data);
    sha256.update(data);
    FileHashes {
        md5: md5.finalize().into(),
        sha1: sha1.finalize().into(),
        sha256: sha256.finalize().into(),
    }
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Attrs {
    pub hidden: bool,
    pub system: bool,
}

#[cfg(windows)]
pub fn file_attrs(path: &Path) -> Attrs {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
    match fs::symlink_metadata(path) {
        Ok(m) => {
            let a = m.file_attributes();
            Attrs {
                hidden: a & FILE_ATTRIBUTE_HIDDEN != 0,
                system: a & FILE_ATTRIBUTE_SYSTEM != 0,
            }
        }
        Err(_) => Attrs::default(),
    }
}

/// Non-Windows fallback (tests / dev): dotfiles count as hidden,
/// system attribute does not exist.
#[cfg(not(windows))]
pub fn file_attrs(path: &Path) -> Attrs {
    let hidden = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.starts_with('.') && n.len() > 1)
        .unwrap_or(false);
    Attrs {
        hidden,
        system: false,
    }
}

/// Clear hidden+system attributes. Returns true if a change was made.
#[cfg(windows)]
pub fn clear_hidden_system(path: &Path) -> io::Result<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_SYSTEM,
    };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let current = GetFileAttributesW(wide.as_ptr());
        if current == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        let cleared = current & !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
        if cleared == current {
            return Ok(false);
        }
        let next = if cleared == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            cleared
        };
        if SetFileAttributesW(wide.as_ptr(), next) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(true)
    }
}

#[cfg(not(windows))]
pub fn clear_hidden_system(_path: &Path) -> io::Result<bool> {
    // No hidden/system attributes off Windows; dotfile renaming is
    // deliberately NOT done (would break user files on dev machines).
    Ok(false)
}

#[derive(Clone)]
struct Entry {
    path: PathBuf,
    name: String,
    is_dir: bool,
    size: u64,
    attrs: Attrs,
    modified_unix: Option<i64>,
}

pub fn modified_unix_of(meta: &fs::Metadata) -> Option<i64> {
    meta.modified().ok().map(|t| match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    })
}

/// Normalize a file name for duplicate grouping: lowercase, drop the
/// extension, " (1)" copy suffixes, and version-ish tokens, so
/// `JagaPC_0.6.2_x64-setup (2).exe` and `JagaPC_debug_x64-setup.exe`
/// collapse to one group. Arch tokens (x64/x86/arm64) are kept.
pub fn normalize_group_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let stem = lower.rsplit_once('.').map(|(a, _)| a).unwrap_or(&lower);
    let stem = match stem.rfind(" (") {
        Some(i) if stem.ends_with(')') && stem[i + 2..stem.len() - 1].chars().all(|c| c.is_ascii_digit()) => &stem[..i],
        _ => stem,
    };
    let keep: Vec<&str> = stem
        .split(['-', '_', ' ', '.'])
        .filter(|tok| {
            if tok.is_empty() { return false; }
            if matches!(*tok, "x64" | "x86" | "arm64" | "win64" | "win32") { return true; }
            let t = tok.strip_prefix('v').unwrap_or(tok);
            let versionish = !t.is_empty()
                && t.chars().all(|c| c.is_ascii_digit())
                || (tok.starts_with("debug") && tok[5..].chars().all(|c| c.is_ascii_digit()));
            !versionish
        })
        .collect();
    keep.join("-")
}

/// Age bucket for plain-language display: (i18n suffix, count).
pub fn age_bucket(now_unix: i64, modified_unix: i64) -> (&'static str, i64) {
    let days = ((now_unix - modified_unix).max(0)) / 86_400;
    match days {
        0 => ("ageToday", 0),
        1 => ("ageYesterday", 0),
        2..=6 => ("ageDays", days),
        7..=29 => ("ageWeeks", (days / 7).max(1)),
        30..=364 => ("ageMonths", (days / 30).max(1)),
        _ => ("ageYears", (days / 365).max(1)),
    }
}

/// JagaPC's own (unsigned) installer: distinct copy, still caution.
pub fn is_own_installer(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("jagapc") && lower.contains("setup") && lower.ends_with(".exe")
}

fn ext_of(name: &str) -> String {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn stem_of(name: &str) -> String {
    Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name)
        .to_ascii_lowercase()
}

const DOC_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "mp3",
    "mp4", "zip",
];
/// Directly Windows-runnable types. .apk/.dll/.cpl are NOT here: an
/// APK cannot run on Windows and a DLL is not launched by double-click
/// (both are still hash-checked below).
const EXEC_EXTS: &[&str] = &["exe", "com", "msi", "scr", "pif"];
/// Unknown-file caution applies only to these Windows-runnable types
/// (Sir's real quick scan, 21 Dec 2026: 229 caution rows, mostly .img
/// recovery images and .apk files in Downloads that cannot run here).
/// Archives/images (.zip/.rar/.7z/.iso/.img/.apk) get hash + engine
/// checks, never an "unknown" caution row.
/// .jar is deliberately absent (round 2): it needs a JRE association
/// to run and flooded Sir's scan with his own work jars; hash +
/// engine still check it. Signed installers are recognized by
/// publisher (Authenticode) and never reach this row either.
const UNKNOWN_CAUTION_EXTS: &[&str] = &["exe", "com", "msi", "scr", "pif", "hta"];
const SCRIPT_EXTS: &[&str] = &["vbs", "js", "jse", "wsf", "bat", "cmd", "ps1", "hta"];
const ARCHIVE_EXTS: &[&str] = &["zip", "rar", "7z", "iso", "img", "cab"];
const DOC_WORDS: &[&str] = &[
    "invoice", "undangan", "foto", "photo", "dokumen", "document", "laporan", "report", "surat",
    "bukti", "resi", "gambar", "image", "video", "tugas", "skripsi", "cv", "lamaran",
];

fn path_has_component(path: &Path, needles: &[&str]) -> bool {
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        needles.iter().any(|n| s == *n || s.contains(n))
    })
}

/// Location checks look at the path relative to the scan root (plus the
/// root folder's own name, so scanning Downloads itself still counts) —
/// never at ancestors above the root.
fn location_path(path: &Path, root: &Path) -> PathBuf {
    let rel = path.strip_prefix(root).unwrap_or(path);
    match root.file_name() {
        Some(name) => Path::new(name).join(rel),
        None => rel.to_path_buf(),
    }
}

fn is_risky_location(path: &Path) -> bool {
    path_has_component(
        path,
        &[
            "downloads",
            "download",
            "temp",
            "tmp",
            "appdata",
            "$recycle.bin",
            "recycler",
            "startup",
            "public",
        ],
    )
}

fn is_recycle_or_temp(path: &Path) -> bool {
    path_has_component(path, &["$recycle.bin", "recycler", "temp", "tmp"])
}

fn finding_id(path: &Path, rule_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(path.to_string_lossy().as_bytes());
    h.update(b"|");
    h.update(rule_id.as_bytes());
    format!("{:x}", h.finalize())[..16].to_string()
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    e: &Entry,
    verdict: Verdict,
    rule_id: &str,
    reason_code: &str,
    action: Action,
    sha256: Option<String>,
) -> Finding {
    Finding {
        id: finding_id(&e.path, rule_id),
        path: e.path.to_string_lossy().into_owned(),
        name: e.name.clone(),
        is_dir: e.is_dir,
        size: e.size,
        verdict,
        rule_id: rule_id.to_string(),
        reason_code: reason_code.to_string(),
        action,
        hidden: e.attrs.hidden,
        system: e.attrs.system,
        sha256,
        detector: "jagapc".into(),
        detail: None,
        modified_unix: e.modified_unix,
    }
}

/// Sibling context for one directory: shortcut-worm mirroring
/// needs the whole directory in view, everything else is per-file.
struct DirCtx {
    entries: Vec<Entry>,
    is_root: bool,
    hidden_names: HashSet<String>,
    lnk_count: usize,
    worm_pattern: bool,
}

fn dir_context(entries: Vec<Entry>, is_root: bool) -> DirCtx {
    let hidden_names: HashSet<String> = entries
        .iter()
        .filter(|e| e.attrs.hidden && !is_system_name(&e.name))
        .flat_map(|e| {
            [
                e.name.to_ascii_lowercase(),
                stem_of(&e.name),
                e.name.trim_start_matches('.').to_ascii_lowercase(),
            ]
        })
        .collect();
    let lnk_count = entries.iter().filter(|e| ext_of(&e.name) == "lnk").count();
    let hidden_count = entries
        .iter()
        .filter(|e| e.attrs.hidden && !is_system_name(&e.name))
        .count();
    // Phase 6 FP tuning: "many shortcuts + something hidden" alone is
    // also a normal desktop (legit .lnk files + a hidden folder), so
    // the pattern only counts when shortcuts actually mirror hidden
    // originals — the worm's signature move.
    let mirrored_lnk = entries
        .iter()
        .filter(|e| ext_of(&e.name) == "lnk" && hidden_names.contains(&stem_of(&e.name)))
        .count();
    let worm_pattern = lnk_count >= 3 && hidden_count >= 1 && mirrored_lnk >= 2;
    DirCtx { entries, is_root, hidden_names, lnk_count, worm_pattern }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_dir(
    entries: &[Entry],
    scan_root: &Path,
    is_scan_root: bool,
    hashes: &dyn HashLookup,
    publisher: &dyn PublisherCheck,
    cache: &dyn CleanCache,
    ml: &dyn ShadowScorer,
    known_publisher: &mut u64,
    cached_files: &mut u64,
    out: &mut Vec<Finding>,
    ml_out: &mut Vec<MlShadowScore>,
) {
    let ctx = dir_context(entries.to_vec(), is_scan_root);
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 8))
        .unwrap_or(1);
    if threads <= 1 || ctx.entries.len() < 8 {
        for e in &ctx.entries {
            let (mut f, k, c, mut m) =
                eval_entry(&ctx, scan_root, e, hashes, publisher, cache, ml);
            out.append(&mut f);
            ml_out.append(&mut m);
            *known_publisher += k;
            *cached_files += c;
        }
        return;
    }
    let chunk = ctx.entries.len().div_ceil(threads);
    let results: Vec<EvalOutcome> =
        std::thread::scope(|scope| {
        let handles: Vec<_> = ctx
            .entries
            .chunks(chunk)
            .map(|part| {
                let ctx = &ctx;
                scope.spawn(move || {
                    let mut acc: EvalOutcome =
                        (Vec::new(), 0, 0, Vec::new());
                    for e in part {
                        let (mut f, k, c, mut m) =
                            eval_entry(ctx, scan_root, e, hashes, publisher, cache, ml);
                        acc.0.append(&mut f);
                        acc.1 += k;
                        acc.2 += c;
                        acc.3.append(&mut m);
                    }
                    acc
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    for (mut f, k, c, mut m) in results {
        out.append(&mut f);
        *known_publisher += k;
        *cached_files += c;
        ml_out.append(&mut m);
    }
}

/// Evaluate one entry against its directory context. Returns
/// (findings, known_publisher_delta, cached_delta). Independent
/// per file given the context — hash + YARA + publisher are the
/// expensive parts and they parallelize across entries/dirs.
fn eval_entry(
    ctx: &DirCtx,
    scan_root: &Path,
    e: &Entry,
    hashes: &dyn HashLookup,
    publisher: &dyn PublisherCheck,
    cache: &dyn CleanCache,
    ml: &dyn ShadowScorer,
) -> EvalOutcome {
    let hidden_names = &ctx.hidden_names;
    let worm_pattern = ctx.worm_pattern;
    let lnk_count = ctx.lnk_count;
    let is_scan_root = ctx.is_root;
    let entries = &ctx.entries;
    let mut out: Vec<Finding> = Vec::new();
    let mut known_publisher: u64 = 0;
    let mut cached_files: u64 = 0;
    let mut ml_scores: Vec<MlShadowScore> = Vec::new();

        let ext = ext_of(&e.name);
        let lower = e.name.to_ascii_lowercase();
        let mut flagged = false;

        // Hash lookup for risky / reasonably-sized files: md5+sha1+
        // sha256 in one streaming pass, matched against builtin + pack.
        let mut sha: Option<String> = None;
        let hashable = !e.is_dir
            && e.size <= HASH_MAX_BYTES
            && (EXEC_EXTS.contains(&ext.as_str())
                || ["dll", "cpl", "apk", "jar"].contains(&ext.as_str())
                || SCRIPT_EXTS.contains(&ext.as_str())
                || ARCHIVE_EXTS.contains(&ext.as_str())
                || ext == "lnk"
                || ext == "xlsm"
                || ext == "docm"
                || (e.size <= 4096 && lower.contains("eicar")));
        let mut from_cache = false;
        // Single-pass: files up to the YARA cap are read once; the
        // buffer feeds hashing AND YARA (previously YARA re-read
        // every executable from disk after hashing streamed it).
        let mut content: Option<Vec<u8>> = None;
        if hashable {
            if let Some(cached_sha) = cache.clean_sha(&e.path, e.size, e.modified_unix) {
                sha = Some(cached_sha);
                from_cache = true;
                cached_files += 1;
            } else if let Ok(digests) = if e.size <= crate::yara_scan::YARA_MAX_BYTES {
                match fs::read(&e.path) {
                    Ok(data) => {
                        let d = hash_bytes(&data);
                        content = Some(data);
                        Ok(d)
                    }
                    Err(e) => Err(e),
                }
            } else {
                hash_file(&e.path)
            } {
                sha = Some(digests.sha256_hex());
                if let Some(name) = hashes.lookup(&digests) {
                    let mut f = make_finding(
                        e,
                        Verdict::Berbahaya,
                        "hash_known_bad",
                        "reason.hashKnownBad",
                        Action::QuarantineLater,
                        sha.clone(),
                    );
                    f.detector = "hash_pack".into();
                    f.detail = Some(name);
                    out.push(f);
                    flagged = true;
                }
            }
        }

        // Shortcut worm: .lnk mirroring a hidden original.
        if ext == "lnk" {
            let stem = stem_of(&e.name);
            if hidden_names.contains(&stem) || worm_pattern {
                out.push(make_finding(
                    e,
                    Verdict::Berbahaya,
                    "shortcut_worm",
                    "reason.shortcutWorm",
                    Action::QuarantineLater,
                    sha.clone(),
                ));
                flagged = true;
            }
        }

        // autorun.inf pointing at an executable (drive/scan root).
        if lower == "autorun.inf" && is_scan_root {
            let content = fs::read_to_string(&e.path)
                .unwrap_or_default()
                .to_ascii_lowercase();
            let launches = ["open=", "shellexecute=", "shell\\open\\command="]
                .iter()
                .any(|k| content.contains(k))
                && [".exe", ".bat", ".cmd", ".vbs", ".scr", ".com"]
                    .iter()
                    .any(|x| content.contains(x));
            out.push(make_finding(
                e,
                if launches {
                    Verdict::Berbahaya
                } else {
                    Verdict::HatiHati
                },
                "autorun_inf",
                if launches {
                    "reason.autorunLaunch"
                } else {
                    "reason.autorunPresent"
                },
                // Icon/label-only autorun.inf is legitimate on many
                // flashdisks: caution + review, never auto-quarantine.
                if launches {
                    Action::QuarantineLater
                } else {
                    Action::Review
                },
                sha.clone(),
            ));
            flagged = true;
        }

        // Hidden original (mirrored or hidden+system abuse): recoverable.
        if e.attrs.hidden
            && !is_system_name(&e.name)
            && (e.attrs.system || worm_pattern || lnk_count > 0)
        {
            let mirrored = entries.iter().any(|o| {
                ext_of(&o.name) == "lnk"
                    && (stem_of(&o.name) == lower
                        || stem_of(&o.name) == stem_of(&e.name)
                        || stem_of(&o.name) == lower.trim_start_matches('.'))
            });
            if mirrored || e.attrs.system {
                out.push(make_finding(
                    e,
                    Verdict::HatiHati,
                    "hidden_original",
                    "reason.hiddenOriginal",
                    Action::Unhide,
                    sha.clone(),
                ));
                flagged = true;
            }
        }

        if !e.is_dir {
            // Double extension: invoice.pdf.exe
            let parts: Vec<&str> = lower.split('.').collect();
            if parts.len() >= 3 {
                let penult = parts[parts.len() - 2];
                if DOC_EXTS.contains(&penult)
                    && (EXEC_EXTS.contains(&ext.as_str()) || SCRIPT_EXTS.contains(&ext.as_str()))
                {
                    out.push(make_finding(
                        e,
                        Verdict::Berbahaya,
                        "double_extension",
                        "reason.doubleExtension",
                        Action::QuarantineLater,
                        sha.clone(),
                    ));
                    flagged = true;
                }
            }

            // Scripts in user-writable locations, verdict by location:
            // - Startup folder: CAUTION autostart review. Plenty of
            //   legit tools park a .vbs/.bat there (Sir's 9router.vbs);
            //   danger only via hash/engine hit or masquerade rules.
            // - Directly in Downloads/Temp/Public/AppData: danger
            //   dropper. Nested in a project below Downloads: caution.
            if SCRIPT_EXTS.contains(&ext.as_str()) {
                let loc = location_path(&e.path, scan_root);
                if is_risky_location(&loc) {
                    let parent_name = loc
                        .parent()
                        .and_then(|d| d.file_name())
                        .map(|n| n.to_string_lossy().to_ascii_lowercase())
                        .unwrap_or_default();
                    let in_startup = parent_name == "startup"
                        || path_has_component(&loc, &["startup"]);
                    let parent_risky = [
                        "downloads", "download", "temp", "tmp", "appdata",
                        "$recycle.bin", "recycler", "public",
                    ]
                    .contains(&parent_name.as_str());
                    let (verdict, rule_id, reason, action) = if in_startup {
                        (
                            Verdict::HatiHati,
                            "autostart_script",
                            "reason.autostartScript",
                            Action::Review,
                        )
                    } else if parent_risky {
                        (
                            Verdict::Berbahaya,
                            "script_dropper",
                            "reason.scriptDropper",
                            Action::QuarantineLater,
                        )
                    } else {
                        (
                            Verdict::HatiHati,
                            "script_dropper",
                            "reason.scriptDropper",
                            Action::Review,
                        )
                    };
                    out.push(make_finding(e, verdict, rule_id, reason, action, sha.clone()));
                    flagged = true;
                }
            }

            // Executable in recycle bin / temp.
            if EXEC_EXTS.contains(&ext.as_str())
                && is_recycle_or_temp(&location_path(&e.path, scan_root))
            {
                let doc_like = DOC_WORDS.iter().any(|w| lower.contains(w));
                out.push(make_finding(
                    e,
                    if doc_like {
                        Verdict::Berbahaya
                    } else {
                        Verdict::HatiHati
                    },
                    "exec_in_temp",
                    if doc_like {
                        "reason.execMasquerade"
                    } else {
                        "reason.execInTemp"
                    },
                    Action::QuarantineLater,
                    sha.clone(),
                ));
                flagged = true;
            } else if EXEC_EXTS.contains(&ext.as_str())
                && DOC_WORDS.iter().any(|w| lower.contains(w))
            {
                // Document-named executable elsewhere: name/icon mismatch.
                out.push(make_finding(
                    e,
                    Verdict::HatiHati,
                    "doc_name_executable",
                    "reason.docNameExecutable",
                    Action::Review,
                    sha.clone(),
                ));
                flagged = true;
            }

            // YARA pattern layer: catches variants whose hash
            // changed. Danger always flags; caution is suppressed
            // for valid-publisher programs (debuggers etc.).
            if !flagged && !from_cache
                && e.size <= crate::yara_scan::YARA_MAX_BYTES
                && (EXEC_EXTS.contains(&ext.as_str())
                    || SCRIPT_EXTS.contains(&ext.as_str())
                    || ["dll", "lnk", "inf", "hta"].contains(&ext.as_str()))
            {
                let yara_hits = match &content {
                    Some(data) => crate::yara_scan::scan_bytes(data),
                    None => crate::yara_scan::scan_file(&e.path, e.size),
                };
                for hit in yara_hits {
                    if !hit.danger
                        && matches!(
                            publisher.check(&e.path, sha.as_deref()),
                            PublisherVerdict::Valid { .. }
                        )
                    {
                        continue;
                    }
                    let mut f = make_finding(
                        e,
                        if hit.danger {
                            Verdict::Berbahaya
                        } else {
                            Verdict::HatiHati
                        },
                        "yara_rule",
                        if hit.danger {
                            "reason.yaraDanger"
                        } else {
                            "reason.yaraCaution"
                        },
                        if hit.danger {
                            Action::QuarantineLater
                        } else {
                            Action::Review
                        },
                        sha.clone(),
                    );
                    f.detector = "yara".into();
                    f.detail = Some(if hit.description.is_empty() {
                        hit.rule.clone()
                    } else {
                        format!("{} — {}", hit.rule, hit.description)
                    });
                    out.push(f);
                    flagged = true;
                }
            }

            // Unknown Windows-runnable file: honest "belum dikenal".
            // Archives/images/APKs never get this row (see
            // UNKNOWN_CAUTION_EXTS) — hash pack + engine still check
            // them, but they cannot run on Windows by double-click.
            if !flagged && !from_cache && UNKNOWN_CAUTION_EXTS.contains(&ext.as_str()) {
                match publisher.check(&e.path, sha.as_deref()) {
                    // Recognized publisher (valid Authenticode): no
                    // caution row, just counted in the summary.
                    PublisherVerdict::Valid { .. } => known_publisher += 1,
                    PublisherVerdict::Invalid { publisher } => {
                        let mut f = make_finding(
                            e,
                            Verdict::HatiHati,
                            "broken_signature",
                            "reason.signatureBroken",
                            Action::Review,
                            sha.clone(),
                        );
                        f.detail = publisher;
                        out.push(f);
                        flagged = true; // caution: never cache as clean
                    }
                    PublisherVerdict::Unsigned => {
                        out.push(make_finding(
                            e,
                            Verdict::HatiHati,
                            "unknown_executable",
                            if is_own_installer(&e.name) {
                                "reason.ownInstaller"
                            } else {
                                "reason.unknownExecutable"
                            },
                            Action::Review,
                            sha.clone(),
                        ));
                        flagged = true; // caution: never cache as clean
                    }
                }
            }
            // ML shadow scoring (Phase A/B): unsigned or
            // broken-signature PE <= 16 MB, scored from the same
            // single-pass buffer as hash+YARA. Valid-publisher
            // programs are never scored; cache-clean files are
            // skipped (no buffer was read). The score is recorded
            // for the audit/scan log only — it must not create a
            // finding, change a verdict, or block clean-caching.
            if ml.enabled()
                && !from_cache
                && e.size <= crate::ml::ML_MAX_BYTES
                && content
                    .as_deref()
                    .is_some_and(|d| d.starts_with(b"MZ"))
                && !matches!(
                    publisher.check(&e.path, sha.as_deref()),
                    PublisherVerdict::Valid { .. }
                )
            {
                if let Some(scored) = content.as_deref().and_then(|d| ml.score_pe(d)) {
                    ml_scores.push(MlShadowScore {
                        path: e.path.to_string_lossy().into_owned(),
                        name: e.name.clone(),
                        sha256: sha.clone(),
                        score: scored.score,
                        model: scored.model,
                    });
                }
            }
            // Record finding-free hashed files for the next rescan.
            // Danger/caution (flagged) are never cached as clean.
            if !flagged && !from_cache {
                if let Some(sha) = &sha {
                    cache.record_clean(&e.path, e.size, e.modified_unix, sha);
                }
            }
        }
    (out, known_publisher, cached_files, ml_scores)
}

/// Worst verdict among findings (Aman when none).
pub fn worst_verdict(findings: &[Finding]) -> Verdict {
    if findings.iter().any(|f| f.verdict == Verdict::Berbahaya) {
        Verdict::Berbahaya
    } else if findings.iter().any(|f| f.verdict == Verdict::HatiHati) {
        Verdict::HatiHati
    } else {
        Verdict::Aman
    }
}

/// Scan one file (download watcher): rules evaluated with the parent
/// folder as scan root so location rules (Downloads = risky) apply,
/// plus a hash-pack check for every file type up to the size cap —
/// a downloaded .txt/.pdf can still be a known-bad hash.
pub fn scan_single_file(path: &Path, hashes: &dyn HashLookup) -> io::Result<Vec<Finding>> {
    scan_single_file_with_publisher(path, hashes, &NoPublisherCheck)
}

pub fn scan_single_file_with_publisher(
    path: &Path,
    hashes: &dyn HashLookup,
    publisher: &dyn PublisherCheck,
) -> io::Result<Vec<Finding>> {
    Ok(scan_single_file_with_ml(path, hashes, publisher, &NoShadowScorer)?.0)
}

/// Like scan_single_file_with_publisher, plus ML shadow scores for
/// the audit log (download watcher). Findings are identical either
/// way — shadow scores never flag.
pub fn scan_single_file_with_ml(
    path: &Path,
    hashes: &dyn HashLookup,
    publisher: &dyn PublisherCheck,
    ml: &dyn ShadowScorer,
) -> io::Result<(Vec<Finding>, Vec<MlShadowScore>)> {
    let meta = fs::symlink_metadata(path)?;
    let entry = Entry {
        path: path.to_path_buf(),
        name: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        is_dir: false,
        size: meta.len(),
        attrs: file_attrs(path),
        modified_unix: modified_unix_of(&meta),
    };
    let root = path.parent().unwrap_or(path);
    let mut findings = Vec::new();
    let mut known_publisher = 0;
    let mut cached = 0;
    let mut ml_scores = Vec::new();
    evaluate_dir(std::slice::from_ref(&entry), root, false, hashes, publisher, &NoCache, ml, &mut known_publisher, &mut cached, &mut findings, &mut ml_scores);
    let already_hash_flagged = findings.iter().any(|f| f.rule_id == "hash_known_bad");
    if !already_hash_flagged && entry.size <= HASH_MAX_BYTES {
        if let Ok(digests) = hash_file(path) {
            if let Some(name) = hashes.lookup(&digests) {
                let mut f = make_finding(
                    &entry,
                    Verdict::Berbahaya,
                    "hash_known_bad",
                    "reason.hashKnownBad",
                    Action::QuarantineLater,
                    Some(digests.sha256_hex()),
                );
                f.detector = "hash_pack".into();
                f.detail = Some(name);
                findings.push(f);
            }
        }
    }
    Ok((findings, ml_scores))
}

/// Scan a file or directory tree. Symlinks are never followed;
/// unreadable entries are counted as skipped, never fatal.
pub fn scan_path(
    root: &Path,
    hashes: &dyn HashLookup,
    progress: &mut (dyn FnMut(Progress) + Send),
) -> io::Result<ScanReport> {
    scan_path_cancellable(
        root,
        hashes,
        progress,
        &std::sync::atomic::AtomicBool::new(false),
    )
}

/// Multi-root scan (quick scan): merges per-root reports. Missing roots
/// are counted as skipped, never fatal. Stops between roots on cancel.
pub fn scan_paths(
    roots: &[PathBuf],
    hashes: &dyn HashLookup,
    progress: &mut (dyn FnMut(Progress) + Send),
    cancel: &std::sync::atomic::AtomicBool,
) -> ScanReport {
    scan_paths_with_publisher(roots, hashes, &NoPublisherCheck, progress, cancel)
}

pub fn scan_paths_with_publisher(
    roots: &[PathBuf],
    hashes: &dyn HashLookup,
    publisher: &dyn PublisherCheck,
    progress: &mut (dyn FnMut(Progress) + Send),
    cancel: &std::sync::atomic::AtomicBool,
) -> ScanReport {
    scan_paths_with_cache(roots, hashes, publisher, &NoCache, progress, cancel)
}

pub fn scan_paths_with_cache(
    roots: &[PathBuf],
    hashes: &dyn HashLookup,
    publisher: &dyn PublisherCheck,
    cache: &dyn CleanCache,
    progress: &mut (dyn FnMut(Progress) + Send),
    cancel: &std::sync::atomic::AtomicBool,
) -> ScanReport {
    scan_paths_with_ml(roots, hashes, publisher, cache, &NoShadowScorer, progress, cancel)
}

/// Multi-root scan with ML shadow scoring (scores land in
/// report.ml_shadow_scores for the audit log; verdicts unchanged).
#[allow(clippy::too_many_arguments)]
pub fn scan_paths_with_ml(
    roots: &[PathBuf],
    hashes: &dyn HashLookup,
    publisher: &dyn PublisherCheck,
    cache: &dyn CleanCache,
    ml: &dyn ShadowScorer,
    progress: &mut (dyn FnMut(Progress) + Send),
    cancel: &std::sync::atomic::AtomicBool,
) -> ScanReport {
    use std::sync::atomic::Ordering;
    let mut merged = ScanReport {
        root: roots
            .iter()
            .map(|r| r.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(", "),
        ..Default::default()
    };
    let (mut base_files, mut base_dirs, mut base_findings) = (0u64, 0u64, 0u64);
    for root in roots {
        if cancel.load(Ordering::Relaxed) {
            merged.cancelled = true;
            break;
        }
        let mut offset_progress = |p: Progress| {
            progress(Progress {
                total_files: 0,
                scanned_files: base_files + p.scanned_files,
                scanned_dirs: base_dirs + p.scanned_dirs,
                findings: base_findings + p.findings,
                current_path: p.current_path,
            });
        };
        match scan_path_cancellable_with_ml(root, hashes, publisher, cache, ml, &mut offset_progress, cancel) {
            Ok(r) => {
                merged.scanned_files += r.scanned_files;
                merged.scanned_dirs += r.scanned_dirs;
                merged.skipped += r.skipped;
                merged.cancelled |= r.cancelled;
                merged.known_publisher_count += r.known_publisher_count;
                merged.vanished += r.vanished;
                merged.cached_files += r.cached_files;
                merged.findings.extend(r.findings);
                merged.ml_shadow_scores.extend(r.ml_shadow_scores);
            }
            Err(_) => merged.skipped += 1,
        }
        base_files = merged.scanned_files;
        base_dirs = merged.scanned_dirs;
        base_findings = merged.findings.len() as u64;
    }
    finish(&mut merged);
    merged
}

pub fn scan_path_cancellable(
    root: &Path,
    hashes: &dyn HashLookup,
    progress: &mut (dyn FnMut(Progress) + Send),
    cancel: &std::sync::atomic::AtomicBool,
) -> io::Result<ScanReport> {
    scan_path_cancellable_with_publisher(root, hashes, &NoPublisherCheck, progress, cancel)
}

pub fn scan_path_cancellable_with_publisher(
    root: &Path,
    hashes: &dyn HashLookup,
    publisher: &dyn PublisherCheck,
    progress: &mut (dyn FnMut(Progress) + Send),
    cancel: &std::sync::atomic::AtomicBool,
) -> io::Result<ScanReport> {
    scan_path_cancellable_with_cache(root, hashes, publisher, &NoCache, progress, cancel)
}

pub fn scan_path_cancellable_with_cache(
    root: &Path,
    hashes: &dyn HashLookup,
    publisher: &dyn PublisherCheck,
    cache: &dyn CleanCache,
    progress: &mut (dyn FnMut(Progress) + Send),
    cancel: &std::sync::atomic::AtomicBool,
) -> io::Result<ScanReport> {
    scan_path_cancellable_with_ml(
        root,
        hashes,
        publisher,
        cache,
        &NoShadowScorer,
        progress,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn scan_path_cancellable_with_ml(
    root: &Path,
    hashes: &dyn HashLookup,
    publisher: &dyn PublisherCheck,
    cache: &dyn CleanCache,
    ml: &dyn ShadowScorer,
    progress: &mut (dyn FnMut(Progress) + Send),
    cancel: &std::sync::atomic::AtomicBool,
) -> io::Result<ScanReport> {
    use std::sync::atomic::Ordering;
    lower_thread_priority();
    let meta = fs::symlink_metadata(root)?;
    let mut report = ScanReport {
        root: root.to_string_lossy().into_owned(),
        ..Default::default()
    };

    if !meta.is_dir() {
        let entry = Entry {
            path: root.to_path_buf(),
            name: root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            is_dir: false,
            size: meta.len(),
            attrs: file_attrs(root),
            modified_unix: modified_unix_of(&meta),
        };
        report.scanned_files = 1;
        evaluate_dir(&[entry], root, true, hashes, publisher, cache, ml, &mut report.known_publisher_count, &mut report.cached_files, &mut report.findings, &mut report.ml_shadow_scores);
        finish(&mut report);
        return Ok(report);
    }

    // Walk first (cheap metadata), collecting per-directory
    // contexts; then evaluate every entry through one global
    // work queue. Per-directory barriers wasted cores whenever a
    // media folder sat next to a folder of installers, and knowing
    // the total upfront gives the UI a real percent bar.
    let mut stack: Vec<(PathBuf, bool)> = vec![(root.to_path_buf(), true)];
    let mut contexts: Vec<DirCtx> = Vec::new();
    while let Some((dir, is_root)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        let read = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => {
                report.skipped += 1;
                continue;
            }
        };
        let mut entries: Vec<Entry> = Vec::new();
        for item in read {
            let item = match item {
                Ok(i) => i,
                Err(_) => {
                    report.skipped += 1;
                    continue;
                }
            };
            let path = item.path();
            let md = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => {
                    report.skipped += 1;
                    continue;
                }
            };
            if md.file_type().is_symlink() {
                report.skipped += 1;
                continue;
            }
            let is_dir = md.is_dir();
            if is_dir {
                report.scanned_dirs += 1;
                stack.push((path.clone(), false));
            } else {
                report.scanned_files += 1;
            }
            entries.push(Entry {
                name: item.file_name().to_string_lossy().into_owned(),
                path,
                is_dir,
                size: if is_dir { 0 } else { md.len() },
                attrs: file_attrs(&item.path()),
                modified_unix: modified_unix_of(&md),
            });
        }
        contexts.push(dir_context(entries, is_root));
    }

    let total_files = report.scanned_files;
    let tasks: Vec<(usize, usize)> = contexts
        .iter()
        .enumerate()
        .flat_map(|(ci, ctx)| (0..ctx.entries.len()).map(move |ei| (ci, ei)))
        .collect();
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 8))
        .unwrap_or(1);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let done = std::sync::atomic::AtomicU64::new(0);
    let found = std::sync::atomic::AtomicU64::new(0);
    let progress_mtx = std::sync::Mutex::new(progress);
    let results: Vec<(usize, EvalOutcome)> =
        std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    lower_thread_priority();
                    let mut mine: Vec<(usize, EvalOutcome)> =
                        Vec::new();
                    loop {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        let ti = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&(ci, ei)) = tasks.get(ti) else { break };
                        let ctx = &contexts[ci];
                        let e = &ctx.entries[ei];
                        let (f, k, c, m) =
                            eval_entry(ctx, root, e, hashes, publisher, cache, ml);
                        found.fetch_add(f.len() as u64, Ordering::Relaxed);
                        mine.push((ti, (f, k, c, m)));
                        let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                        if d.is_multiple_of(64) || d == tasks.len() as u64 {
                            if let Ok(mut cb) = progress_mtx.lock() {
                                cb(Progress {
                                    total_files,
                                    scanned_files: d.min(total_files),
                                    scanned_dirs: report.scanned_dirs,
                                    findings: found.load(Ordering::Relaxed),
                                    current_path: e.path.to_string_lossy().into_owned(),
                                });
                            }
                        }
                    }
                    mine
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    if cancel.load(Ordering::Relaxed) {
        report.cancelled = true;
    }
    let mut results = results;
    results.sort_by_key(|(ti, _)| *ti);
    for (_, (mut f, k, c, mut m)) in results {
        report.findings.append(&mut f);
        report.known_publisher_count += k;
        report.cached_files += c;
        report.ml_shadow_scores.append(&mut m);
    }
    finish(&mut report);
    Ok(report)
}

/// Remove findings whose SHA-256 the user explicitly trusted
/// ("Percaya"). Trust is by content hash: if the file changes, its
/// hash changes and it is flagged again. Returns how many were removed.
pub fn apply_trust(report: &mut ScanReport, trusted: &HashSet<String>) -> usize {
    let before = report.findings.len();
    report.findings.retain(|f| match &f.sha256 {
        Some(sha) => !trusted.contains(&sha.to_ascii_lowercase()),
        None => true,
    });
    // Trusted files are not shadow-scored either (exploration
    // design: not trusted, not cache-clean, not valid-publisher).
    report.ml_shadow_scores.retain(|m| match &m.sha256 {
        Some(sha) => !trusted.contains(&sha.to_ascii_lowercase()),
        None => true,
    });
    finish(report);
    before - report.findings.len()
}

fn finish(report: &mut ScanReport) {
    // Danger first, then caution; stable by name within a verdict so
    // the UI never buries a real threat under caution noise.
    report.findings.sort_by(|a, b| {
        let rank = |v: Verdict| match v {
            Verdict::Berbahaya => 0,
            Verdict::HatiHati => 1,
            Verdict::Aman => 2,
        };
        rank(a.verdict)
            .cmp(&rank(b.verdict))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    report.danger_count = report
        .findings
        .iter()
        .filter(|f| f.verdict == Verdict::Berbahaya)
        .count() as u64;
    report.caution_count = report
        .findings
        .iter()
        .filter(|f| f.verdict == Verdict::HatiHati)
        .count() as u64;
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanChange {
    pub id: String,
    pub path: String,
    pub action: Action,
    /// "would_unhide" | "unhidden" | "skipped_quarantine_phase3" | "error"
    pub result: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CleanReport {
    pub dry_run: bool,
    pub changes: Vec<CleanChange>,
    pub unhidden: u64,
    /// Danger findings moved into the quarantine vault (Phase 3).
    pub quarantined: u64,
    pub skipped: u64,
}

/// Clean selected findings. Phase 1 only performs unhide/restore;
/// quarantine-bound findings are reported as skipped (Phase 3 vault).
/// The attribute-clearing step is injectable for cross-platform tests.
pub fn clean_findings_with(
    findings: &[Finding],
    ids: &[String],
    dry_run: bool,
    clear: &mut dyn FnMut(&Path) -> io::Result<bool>,
) -> CleanReport {
    let wanted: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
    let mut report = CleanReport {
        dry_run,
        ..Default::default()
    };
    for f in findings.iter().filter(|f| wanted.contains(f.id.as_str())) {
        match f.action {
            Action::Unhide => {
                if dry_run {
                    report.changes.push(CleanChange {
                        id: f.id.clone(),
                        path: f.path.clone(),
                        action: f.action,
                        result: "would_unhide".into(),
                        detail: None,
                    });
                } else {
                    match clear(Path::new(&f.path)) {
                        Ok(_) => {
                            report.unhidden += 1;
                            report.changes.push(CleanChange {
                                id: f.id.clone(),
                                path: f.path.clone(),
                                action: f.action,
                                result: "unhidden".into(),
                                detail: None,
                            });
                        }
                        Err(e) => {
                            report.skipped += 1;
                            report.changes.push(CleanChange {
                                id: f.id.clone(),
                                path: f.path.clone(),
                                action: f.action,
                                result: "error".into(),
                                detail: Some(e.to_string()),
                            });
                        }
                    }
                }
            }
            _ => {
                report.skipped += 1;
                report.changes.push(CleanChange {
                    id: f.id.clone(),
                    path: f.path.clone(),
                    action: f.action,
                    result: "skipped_quarantine_phase3".into(),
                    detail: None,
                });
            }
        }
    }
    report
}

pub fn clean_findings(findings: &[Finding], ids: &[String], dry_run: bool) -> CleanReport {
    clean_findings_with(findings, ids, dry_run, &mut clear_hidden_system)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("jagapc-test-{}-{}-{}", std::process::id(), tag, n));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(dir: &Path, name: &str, content: &str) {
        let p = dir.join(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn scan(dir: &Path) -> ScanReport {
        scan_path(dir, &BuiltinHashes, &mut |_| {}).unwrap()
    }

    fn rules(report: &ScanReport) -> Vec<&str> {
        report.findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    /// Synthetic-corpus benchmark (ignored in CI):
    /// cargo test --release bench_scan_corpus -- --ignored --nocapture
    #[test]
    #[ignore]
    fn bench_scan_corpus() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/bench-corpus");
        if !dir.join("done").exists() {
            let _ = fs::remove_dir_all(&dir);
            // Deterministic pseudo-random bytes (xorshift64).
            let mut state = 0x9E3779B97F4A7C15u64;
            let mut gen = |n: usize| {
                let mut v = Vec::with_capacity(n);
                while v.len() < n {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    v.extend_from_slice(&state.to_le_bytes());
                }
                v.truncate(n);
                v
            };
            for i in 0..200 {
                let sub = dir.join(format!("apps{}", i % 20));
                fs::create_dir_all(&sub).unwrap();
                let mut data = gen(1024 * 1024);
                data[0] = b'M';
                data[1] = b'Z';
                fs::write(sub.join(format!("program{i}.exe")), data).unwrap();
            }
            for i in 0..200 {
                let sub = dir.join(format!("libs{}", i % 20));
                fs::create_dir_all(&sub).unwrap();
                fs::write(sub.join(format!("lib{i}.dll")), gen(512 * 1024)).unwrap();
            }
            for i in 0..500 {
                let sub = dir.join(format!("media{}", i % 20));
                fs::create_dir_all(&sub).unwrap();
                fs::write(sub.join(format!("photo{i}.jpg")), gen(256 * 1024)).unwrap();
            }
            fs::write(dir.join("done"), b"1").unwrap();
        }
        for run in 0..3 {
            let t = std::time::Instant::now();
            let report = scan(&dir);
            println!(
                "bench run {run}: {:?} files={} findings={}",
                t.elapsed(),
                report.scanned_files,
                report.findings.len()
            );
        }
    }

    #[test]
    fn eicar_hash_vector() {
        let mut h = Sha256::new();
        h.update(EICAR_STRING.as_bytes());
        assert_eq!(format!("{:x}", h.finalize()), EICAR_SHA256);
        let digests = FileHashes {
            sha256: hex32(EICAR_SHA256),
            ..Default::default()
        };
        assert_eq!(
            BuiltinHashes.lookup(&digests).as_deref(),
            Some("EICAR-Test-File")
        );
    }

    #[test]
    fn eicar_file_detected_by_hash() {
        let dir = temp_dir("eicar");
        write(&dir, "eicar.com", EICAR_STRING);
        let report = scan(&dir);
        assert!(
            rules(&report).contains(&"hash_known_bad"),
            "{:?}",
            rules(&report)
        );
        assert_eq!(report.danger_count, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shortcut_worm_fixture() {
        // Synthetic worm layout, NO payload: hidden originals (dotfile
        // stands in for hidden attr off Windows) + mirroring .lnk files
        // + autorun.inf launching an exe.
        let dir = temp_dir("worm");
        write(&dir, ".Dokumen/laporan.xlsx", "data");
        write(&dir, ".Foto/keluarga.jpg", "data");
        write(&dir, ".Laporan/anggaran.xlsx", "data");
        write(&dir, "Dokumen.lnk", "shortcut");
        write(&dir, "Foto.lnk", "shortcut");
        write(&dir, "Laporan.lnk", "shortcut");
        write(&dir, "autorun.inf", "[autorun]\nopen=update_flash.exe\n");
        let report = scan(&dir);
        let r = rules(&report);
        assert_eq!(
            r.iter().filter(|x| **x == "shortcut_worm").count(),
            3,
            "{r:?}"
        );
        assert!(r.contains(&"autorun_inf"), "{r:?}");
        assert_eq!(
            r.iter().filter(|x| **x == "hidden_original").count(),
            3,
            "{r:?}"
        );
        // Every hidden original is recoverable via unhide action.
        assert!(report
            .findings
            .iter()
            .filter(|f| f.rule_id == "hidden_original")
            .all(|f| f.action == Action::Unhide));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn double_extension_detected() {
        let dir = temp_dir("double");
        write(&dir, "invoice.pdf.exe", "MZ");
        write(&dir, "Undangan_Nikah.jpg.scr", "MZ");
        let report = scan(&dir);
        assert_eq!(
            rules(&report)
                .iter()
                .filter(|x| **x == "double_extension")
                .count(),
            2
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn script_dropper_in_downloads() {
        let dir = temp_dir("dropper");
        write(&dir, "Downloads/cek_resi.vbs", "msgbox 1");
        write(&dir, "Downloads/update.ps1", "echo hi");
        // Same script in a project folder is not a dropper finding.
        write(&dir, "project/build.bat", "echo build");
        let report = scan(&dir);
        assert_eq!(
            rules(&report)
                .iter()
                .filter(|x| **x == "script_dropper")
                .count(),
            2,
            "{:?}",
            rules(&report)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_in_temp_masquerade() {
        let dir = temp_dir("temp");
        write(&dir, "Temp/foto_keluarga.exe", "MZ");
        write(&dir, "Temp/helper.exe", "MZ");
        let report = scan(&dir);
        let temp_findings: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "exec_in_temp")
            .collect();
        assert_eq!(temp_findings.len(), 2);
        assert!(temp_findings
            .iter()
            .any(|f| f.verdict == Verdict::Berbahaya));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_folder_zero_false_positives() {
        let dir = temp_dir("clean");
        write(&dir, "Dokumen/laporan.xlsx", "data");
        write(&dir, "Dokumen/surat.pdf", "data");
        write(&dir, "Foto/keluarga.jpg", "data");
        write(&dir, "musik.mp3", "data");
        write(&dir, "catatan.txt", "data");
        write(&dir, "project/build.bat", "echo build");
        let report = scan(&dir);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert_eq!(report.scanned_files, 6);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_executable_is_caution_not_safe() {
        let dir = temp_dir("unknown");
        write(&dir, "setup_tool.exe", "MZ");
        write(&dir, "Downloads/installer.msi", "MSI");
        let report = scan(&dir);
        assert_eq!(report.caution_count, 2);
        assert!(report
            .findings
            .iter()
            .all(|f| f.rule_id == "unknown_executable" && f.sha256.is_some()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unhide_dry_run_and_apply() {
        let dir = temp_dir("unhide");
        write(&dir, ".Dokumen/laporan.xlsx", "data");
        write(&dir, "Dokumen.lnk", "shortcut");
        let report = scan(&dir);
        let ids: Vec<String> = report.findings.iter().map(|f| f.id.clone()).collect();

        // Dry run changes nothing.
        let mut calls = 0;
        let dry = clean_findings_with(&report.findings, &ids, true, &mut |_| {
            calls += 1;
            Ok(true)
        });
        assert_eq!(calls, 0);
        assert!(dry.changes.iter().any(|c| c.result == "would_unhide"));
        assert!(dry
            .changes
            .iter()
            .any(|c| c.result == "skipped_quarantine_phase3"));

        // Apply: unhide runs, quarantine-bound findings skipped.
        let mut cleared: Vec<PathBuf> = Vec::new();
        let applied = clean_findings_with(&report.findings, &ids, false, &mut |p| {
            cleared.push(p.to_path_buf());
            Ok(true)
        });
        assert_eq!(applied.unhidden, 1);
        assert_eq!(cleared.len(), 1);
        assert!(cleared[0].ends_with(".Dokumen"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_cancel_stops_and_marks_report() {
        let dir = temp_dir("cancel");
        for i in 0..20 {
            write(&dir, &format!("sub{i}/file.txt"), "data");
        }
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let report =
            scan_path_cancellable(&dir, &BuiltinHashes, &mut |_| {}, &cancel).unwrap();
        assert!(report.cancelled);
        assert!(report.scanned_files < 20);
        // Multi-root merge + missing root skipped.
        let missing = dir.join("does-not-exist");
        let merged = scan_paths(
            &[dir.clone(), missing],
            &BuiltinHashes,
            &mut |_| {},
            &std::sync::atomic::AtomicBool::new(false),
        );
        assert_eq!(merged.scanned_files, 20);
        assert!(merged.skipped >= 1);
        assert!(!merged.cancelled);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn walker_skips_symlinks_and_counts() {
        let dir = temp_dir("walk");
        write(&dir, "a/b/c.txt", "data");
        write(&dir, "a/d.txt", "data");
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("a"), dir.join("loop")).unwrap();
        let mut progress_calls = 0;
        let report = scan_path(&dir, &BuiltinHashes, &mut |_| {
            progress_calls += 1
        })
        .unwrap();
        assert_eq!(report.scanned_files, 2);
        assert!(progress_calls >= 1);
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- Phase 6 false-positive corpus ----
    // Clean trees that must produce ZERO danger and ZERO quarantine
    // actions. Unknown installers may still be Hati-hati (honest
    // "belum dikenal") — that is by design, never auto-quarantined.

    fn assert_no_danger_no_quarantine(report: &ScanReport) {
        assert_eq!(report.danger_count, 0, "{:?}", rules(report));
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.action != Action::QuarantineLater),
            "{:?}",
            rules(report)
        );
    }

    #[test]
    fn fp_corpus_office_and_media() {
        let dir = temp_dir("fp-office");
        for name in [
            "Dokumen/laporan-keuangan.docx",
            "Dokumen/anggaran-2026.xlsx",
            "Dokumen/presentasi.pptx",
            "Dokumen/surat-undangan.pdf",
            "Dokumen/catatan.txt",
            "Foto/IMG_20261221.jpg",
            "Foto/keluarga.png",
            "Musik/lagu-favorit.mp3",
            "Video/rekaman.mp4",
            "Backup/arsip-2025.zip",
            "Backup/foto-lama.rar",
        ] {
            write(&dir, name, "clean content");
        }
        let report = scan(&dir);
        assert_no_danger_no_quarantine(&report);
        assert_eq!(report.findings.len(), 0, "{:?}", rules(&report));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fp_corpus_desktop_shortcuts_and_system_files() {
        // Normal desktop: legit shortcuts + hidden system bookkeeping
        // + a hidden folder that no shortcut mirrors.
        let dir = temp_dir("fp-desktop");
        write(&dir, "Google Chrome.lnk", "shortcut");
        write(&dir, "Microsoft Excel.lnk", "shortcut");
        write(&dir, "Folder Kerja.lnk", "shortcut");
        write(&dir, "desktop.ini", "[.ShellClassInfo]");
        write(&dir, "Thumbs.db", "cache");
        write(&dir, ".cache/idx.bin", "cache");
        let report = scan(&dir);
        assert_no_danger_no_quarantine(&report);
        assert!(!rules(&report).contains(&"shortcut_worm"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fp_corpus_project_and_installers() {
        let dir = temp_dir("fp-project");
        write(&dir, "project/build.bat", "echo build");
        write(&dir, "project/scripts/deploy.ps1", "echo deploy");
        write(&dir, "project/src/app.js", "console.log(1)");
        write(&dir, "project/.git/config", "[core]");
        write(&dir, "project/node_modules/pkg/index.js", "module.exports=1");
        // Legit installer names in Downloads: caution at most.
        write(&dir, "Downloads/ChromeSetup.exe", "MZ");
        write(&dir, "Downloads/vc_redist.x64.exe", "MZ");
        write(&dir, "Downloads/JagaPC_debug_x64-setup.exe", "MZ");
        write(&dir, "Downloads/driver-printer.msi", "MSI");
        // Nested project under Downloads: scripts caution, not danger.
        write(&dir, "Downloads/myproject/run.bat", "echo run");
        let report = scan(&dir);
        assert_no_danger_no_quarantine(&report);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fp_corpus_clean_usb_tree() {
        // Autorun-free (icon-only) flashdisk as a family actually has.
        let dir = temp_dir("fp-usb");
        write(&dir, "autorun.inf", "[autorun]\nicon=ikon.ico\nlabel=Flashdisk Saya\n");
        write(&dir, "DCIM/IMG_0001.jpg", "photo");
        write(&dir, "Dokumen/skripsi-final.docx", "thesis");
        write(&dir, "Dokumen/skripsi-final (revisi 2).pdf", "thesis");
        write(&dir, "Musik/playlist.m3u", "#EXTM3U");
        write(&dir, "System Volume Information/WPSettings.dat", "sys");
        let report = scan(&dir);
        assert_no_danger_no_quarantine(&report);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fp_corpus_program_files_dlls() {
        let dir = temp_dir("fp-dll");
        write(&dir, "App/helper.dll", "MZ");
        write(&dir, "App/plugin.cpl", "MZ");
        write(&dir, "App/readme.txt", "hi");
        let report = scan(&dir);
        assert_eq!(report.findings.len(), 0, "{:?}", rules(&report));
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn unknown_archives_images_apk_no_caution() {
        // Sir's real Downloads (21 Dec 2026): recovery .img + .apk +
        // archives flooded quick scan with 229 caution rows. None of
        // these run on Windows; hash/engine still check them.
        let dir = temp_dir("fp-archives");
        for name in [
            "Downloads/20260705-recovery.img",
            "Downloads/app-arm64-v8a-debug.apk",
            "Downloads/app-debug.apk",
            "Downloads/arsip.zip",
            "Downloads/backup.rar",
            "Downloads/tools.7z",
            "Downloads/windows.iso",
            "Downloads/paket.cab",
        ] {
            write(&dir, name, "clean content");
        }
        let report = scan(&dir);
        assert_eq!(report.findings.len(), 0, "{:?}", rules(&report));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_script_is_caution_autostart_not_danger() {
        // Sir's 9router.vbs: a legit autostart script must be a
        // review caution with the right reason, never DANGEROUS.
        let dir = temp_dir("startup-vbs");
        write(
            &dir,
            "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/9router.vbs",
            "CreateObject(\"WScript.Shell\").Run \"9router\"",
        );
        // Quick scan roots include the Startup folder itself.
        let startup = dir.join("AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup");
        let report = scan_path(&startup, &BuiltinHashes, &mut |_| {}).unwrap();
        assert_eq!(report.danger_count, 0, "{:?}", rules(&report));
        assert_eq!(report.caution_count, 1);
        let f = &report.findings[0];
        assert_eq!(f.rule_id, "autostart_script");
        assert_eq!(f.reason_code, "reason.autostartScript");
        assert_eq!(f.action, Action::Review);
        assert!(f.sha256.is_some(), "trust action needs the hash");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trust_excludes_by_hash_and_change_reflags() {
        let dir = temp_dir("trust");
        write(&dir, "Downloads/mytool.exe", "MZ v1");
        let mut report = scan(&dir);
        assert_eq!(report.caution_count, 1);
        let sha = report.findings[0].sha256.clone().unwrap();
        let trusted: HashSet<String> = [sha].into_iter().collect();
        assert_eq!(apply_trust(&mut report, &trusted), 1);
        assert_eq!(report.findings.len(), 0);
        assert_eq!(report.caution_count, 0);
        // Same path, changed content -> new hash -> flagged again.
        write(&dir, "Downloads/mytool.exe", "MZ v2 changed");
        let mut report2 = scan(&dir);
        assert_eq!(apply_trust(&mut report2, &trusted), 0);
        assert_eq!(report2.caution_count, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn findings_sorted_danger_first() {
        let dir = temp_dir("sort");
        write(&dir, "Downloads/aaa-setup.exe", "MZ");
        write(&dir, "Downloads/invoice.pdf.exe", "MZ");
        let report = scan(&dir);
        assert_eq!(report.findings[0].verdict, Verdict::Berbahaya);
        assert_eq!(report.findings[1].verdict, Verdict::HatiHati);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn near_miss_still_danger() {
        // Adversarial lookalikes of the clean corpus stay danger.
        let dir = temp_dir("near-miss");
        write(&dir, "Downloads/invoice.pdf.exe", "MZ");
        write(&dir, "Downloads/cek_resi.vbs", "msgbox 1");
        write(&dir, "autorun.inf", "[autorun]\nopen=update_flash.exe\n");
        write(&dir, ".Dokumen/laporan.xlsx", "data");
        write(&dir, ".Foto/keluarga.jpg", "data");
        write(&dir, "Dokumen.lnk", "shortcut");
        write(&dir, "Foto.lnk", "shortcut");
        write(&dir, "Lainnya.lnk", "shortcut");
        let report = scan(&dir);
        let r = rules(&report);
        assert!(r.contains(&"double_extension"), "{r:?}");
        assert!(r.contains(&"script_dropper"), "{r:?}");
        assert!(r.contains(&"autorun_inf"), "{r:?}");
        assert_eq!(r.iter().filter(|x| **x == "shortcut_worm").count(), 3, "{r:?}");
        assert!(report.danger_count >= 5, "{r:?}");
        let _ = fs::remove_dir_all(&dir);
    }
    struct FixedPublisher(PublisherVerdict);
    impl PublisherCheck for FixedPublisher {
        fn check(&self, _path: &Path, _sha256: Option<&str>) -> PublisherVerdict {
            self.0.clone()
        }
    }

    fn scan_with_publisher(dir: &Path, verdict: PublisherVerdict) -> ScanReport {
        scan_path_cancellable_with_publisher(
            dir,
            &BuiltinHashes,
            &FixedPublisher(verdict),
            &mut |_| {},
            &std::sync::atomic::AtomicBool::new(false),
        )
        .unwrap()
    }

    #[test]
    fn signed_installer_recognized_by_publisher_no_caution() {
        // Round 2: Sir's Downloads held 63 caution rows, nearly all
        // legit signed installers (Firefox/Brave/AnyDesk/.msi).
        let dir = temp_dir("publisher-valid");
        write(&dir, "Downloads/Firefox Installer.exe", "MZ");
        write(&dir, "Downloads/filmcraft.msi", "MSI");
        let report = scan_with_publisher(
            &dir,
            PublisherVerdict::Valid {
                publisher: Some("Mozilla Corporation".into()),
            },
        );
        assert_eq!(report.findings.len(), 0, "{:?}", rules(&report));
        assert_eq!(report.known_publisher_count, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn broken_signature_is_distinct_caution() {
        let dir = temp_dir("publisher-invalid");
        write(&dir, "Downloads/setup.exe", "MZ tampered");
        let report = scan_with_publisher(
            &dir,
            PublisherVerdict::Invalid {
                publisher: Some("Example Corp".into()),
            },
        );
        assert_eq!(report.caution_count, 1);
        assert_eq!(report.known_publisher_count, 0);
        let f = &report.findings[0];
        assert_eq!(f.rule_id, "broken_signature");
        assert_eq!(f.reason_code, "reason.signatureBroken");
        assert_eq!(f.detail.as_deref(), Some("Example Corp"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsigned_unknown_stays_caution_and_jar_dropped() {
        let dir = temp_dir("publisher-unsigned");
        write(&dir, "Downloads/echannelregservice_out.jar", "jar");
        write(&dir, "Downloads/ereginhutani.jar", "jar");
        write(&dir, "Downloads/mystery.exe", "MZ");
        let report = scan_with_publisher(&dir, PublisherVerdict::Unsigned);
        assert_eq!(report.caution_count, 1, "{:?}", rules(&report));
        assert_eq!(report.findings[0].name, "mystery.exe");
        assert_eq!(report.findings[0].rule_id, "unknown_executable");
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn group_name_normalization_collapses_copies_and_versions() {
        assert_eq!(normalize_group_name("JagaPC_debug_x64-setup.exe"), "jagapc-x64-setup");
        assert_eq!(normalize_group_name("JagaPC_0.6.2_x64-setup (2).exe"), "jagapc-x64-setup");
        assert_eq!(normalize_group_name("JagaPC_0.6.1_x64-setup (1).exe"), "jagapc-x64-setup");
        assert_eq!(normalize_group_name("MangCopy_0.10.1_x64-setup.exe"), "mangcopy-x64-setup");
        assert_eq!(normalize_group_name("MPC-HC.1.7.13.x64.exe"), "mpc-hc-x64");
        assert_eq!(normalize_group_name("AnyDesk (1).exe"), "anydesk");
        assert_ne!(normalize_group_name("Firefox Installer.exe"), normalize_group_name("BraveBrowserSetup.exe"));
    }

    #[test]
    fn age_buckets_plain() {
        let now = 1_800_000_000i64;
        let d = 86_400i64;
        assert_eq!(age_bucket(now, now), ("ageToday", 0));
        assert_eq!(age_bucket(now, now - d), ("ageYesterday", 0));
        assert_eq!(age_bucket(now, now - 3 * d), ("ageDays", 3));
        assert_eq!(age_bucket(now, now - 14 * d), ("ageWeeks", 2));
        assert_eq!(age_bucket(now, now - 90 * d), ("ageMonths", 3));
        assert_eq!(age_bucket(now, now - 730 * d), ("ageYears", 2));
        assert_eq!(age_bucket(now, now + d), ("ageToday", 0));
    }

    struct FixedScorer(f32);
    impl ShadowScorer for FixedScorer {
        fn score_pe(&self, data: &[u8]) -> Option<MlScore> {
            data.starts_with(b"MZ").then_some(MlScore {
                score: self.0,
                model: "EMBER2024_Win64",
            })
        }
    }

    #[test]
    fn ml_shadow_scores_without_changing_verdicts() {
        // Even a near-1.0 shadow score must not flag, upgrade, or
        // add a finding: unsigned PE keeps its plain unknown
        // caution, a valid-publisher PE stays clean AND unscored,
        // and a non-PE file is never scored.
        let dir = temp_dir("ml-shadow");
        write(&dir, "Downloads/mystery.exe", "MZ unsigned");
        write(&dir, "Downloads/readme.txt", "MZ not a program");
        let scan_ml = |verdict: PublisherVerdict| {
            scan_path_cancellable_with_ml(
                &dir,
                &BuiltinHashes,
                &FixedPublisher(verdict),
                &NoCache,
                &FixedScorer(0.999),
                &mut |_| {},
                &std::sync::atomic::AtomicBool::new(false),
            )
            .unwrap()
        };
        let report = scan_ml(PublisherVerdict::Unsigned);
        assert_eq!(report.danger_count, 0, "{:?}", rules(&report));
        assert_eq!(report.caution_count, 1, "{:?}", rules(&report));
        assert_eq!(report.findings[0].rule_id, "unknown_executable");
        assert_eq!(report.ml_shadow_scores.len(), 1);
        assert_eq!(report.ml_shadow_scores[0].name, "mystery.exe");
        assert_eq!(report.ml_shadow_scores[0].score, 0.999);
        assert!(report.ml_shadow_scores[0].sha256.is_some());
        // Shadow scores never serialize to the UI.
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("ml_shadow"), "{json}");
        assert!(!json.contains("0.999"), "{json}");
        // Broken signature is scored too.
        let report = scan_ml(PublisherVerdict::Invalid { publisher: None });
        assert_eq!(report.ml_shadow_scores.len(), 1);
        assert_eq!(report.findings[0].rule_id, "broken_signature");
        // Valid publisher: skipped entirely, still known-publisher.
        let report = scan_ml(PublisherVerdict::Valid {
            publisher: Some("Example Corp".into()),
        });
        assert_eq!(report.ml_shadow_scores.len(), 0);
        assert_eq!(report.findings.len(), 0);
        assert_eq!(report.known_publisher_count, 1);
        // Trusted by hash: score dropped with the finding.
        let mut report = scan_ml(PublisherVerdict::Unsigned);
        let sha = report.ml_shadow_scores[0].sha256.clone().unwrap();
        apply_trust(&mut report, &[sha].into_iter().collect());
        assert_eq!(report.ml_shadow_scores.len(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn own_installer_recognized() {
        assert!(is_own_installer("JagaPC_debug_x64-setup.exe"));
        assert!(is_own_installer("jagapc_0.6.2_x64-setup.exe"));
        assert!(!is_own_installer("MangCopy_setup.exe"));
        assert!(!is_own_installer("JagaPC.exe"));
    }
}
