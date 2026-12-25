//! Optional ClamAV engine, managed by JagaPC (Sir's decision 21 Dec:
//! hash pack + optional engine). GPL hygiene: clamd/freshclam run as
//! separate processes; no libclamav code is linked into JagaPC.
//!
//! Provisioning: detect an existing install (Program Files / PATH) and
//! use it; otherwise download the official portable Windows x64 zip
//! from clamav.net, unpack into app data (no admin), write configs,
//! run freshclam for the first database. One-click removal deletes
//! only the managed copy.
//!
//! Optimal mode: engine never resident by default. Deep scan starts
//! clamd on demand, keeps it warm (default 15 minutes, setting), then stops it and
//! releases the ~1.2 GB database RAM. ConcurrentDatabaseReload is off
//! so a reload never doubles RAM during use.

use serde::Serialize;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Pinned engine version (latest stable; bump procedure in PLAN.md).
pub const CLAMAV_VERSION: &str = "1.5.5";
pub const CLAMD_PORT: u16 = 13310;

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatus {
    /// "not_installed" | "downloading" | "ready" | "error"
    pub state: String,
    pub version: Option<String>,
    /// "managed" | "system" | null
    pub source: Option<String>,
    pub db_updated_unix: Option<u64>,
    pub downloading_percent: Option<u64>,
    pub downloading_speed_kbps: Option<u64>,
    pub downloading_eta_secs: Option<u64>,
    pub downloading_connections: Option<u64>,
    pub message: Option<String>,
    /// Pinned latest version JagaPC would install.
    pub latest_version: String,
    /// Managed install older than the pin.
    pub update_available: bool,
}

impl EngineStatus {
    pub fn not_installed() -> Self {
        Self {
            state: "not_installed".into(),
            version: None,
            source: None,
            db_updated_unix: None,
            downloading_percent: None,
            downloading_speed_kbps: None,
            downloading_eta_secs: None,
            downloading_connections: None,
            message: None,
            latest_version: CLAMAV_VERSION.into(),
            update_available: false,
        }
    }
}

pub fn managed_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("clamav")
}
pub fn db_dir(data_dir: &Path) -> PathBuf {
    managed_dir(data_dir).join("database")
}

fn exe_name(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

/// Find clamd.exe under a directory (zip layouts nest one level).
fn find_exe(dir: &Path, name: &str) -> Option<PathBuf> {
    let direct = dir.join(exe_name(name));
    if direct.exists() {
        return Some(direct);
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let cand = path.join(exe_name(name));
            if cand.exists() {
                return Some(cand);
            }
        }
    }
    None
}

/// Existing system install: Program Files (Windows) or PATH.
pub fn detect_system() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(pf) = std::env::var_os(var) {
                let cand = PathBuf::from(pf).join("ClamAV").join("clamd.exe");
                if cand.exists() {
                    return Some(cand);
                }
            }
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join(exe_name("clamd"));
            if cand.exists() {
                return Some(cand);
            }
        }
    }
    None
}

/// Parse a ClamAV version banner. Real formats:
/// "ClamAV 1.4.3/28218/Mon Dec 21 09:41:00 2026" (clamscan --version)
/// "ClamAV 1.4.3" (clamd -V). Anything else -> None.
pub fn parse_engine_version(text: &str) -> Option<String> {
    let mut tokens = text.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok.eq_ignore_ascii_case("clamav") {
            let v = tokens.next()?.split('/').next()?;
            if v.chars().next().is_some_and(|c| c.is_ascii_digit())
                && v.chars().all(|c| c.is_ascii_digit() || c == '.')
            {
                return Some(v.to_string());
            }
            return None;
        }
    }
    None
}

fn probe_version(exe: &Path, arg: &str) -> Option<String> {
    let out = crate::proc::silent_command(exe).arg(arg).stdin(Stdio::null()).output().ok()?;
    // clamd prints its banner/usage to stderr on some builds; check both.
    parse_engine_version(&String::from_utf8_lossy(&out.stdout))
        .or_else(|| parse_engine_version(&String::from_utf8_lossy(&out.stderr)))
}

pub fn engine_version(clamd: &Path) -> Option<String> {
    // clamscan --version is the reliable banner; clamd --version is not
    // accepted by every build (usage error, empty stdout -> blank UI).
    if let Some(dir) = clamd.parent() {
        let clamscan = dir.join(exe_name("clamscan"));
        if clamscan.exists() {
            if let Some(v) = probe_version(&clamscan, "--version") {
                return Some(v);
            }
        }
    }
    probe_version(clamd, "--version").or_else(|| probe_version(clamd, "-V"))
}

fn db_mtime(data_dir: &Path) -> Option<u64> {
    ["daily.cvd", "daily.cld", "main.cvd", "main.cld"]
        .iter()
        .filter_map(|name| {
            fs::metadata(db_dir(data_dir).join(name))
                .and_then(|m| m.modified())
                .ok()
        })
        .max()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

/// Numeric dotted-version compare: is `a` older than `b`?
pub fn version_lt(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> {
        v.split('.').map(|p| p.parse().unwrap_or(0)).collect()
    };
    let (a, b) = (parse(a), parse(b));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x < y;
        }
    }
    false
}

pub fn status(data_dir: &Path) -> EngineStatus {
    if let Some(clamd) = find_exe(&managed_dir(data_dir), "clamd") {
        let version = engine_version(&clamd);
        return EngineStatus {
            state: "ready".into(),
            update_available: version
                .as_deref()
                .is_some_and(|v| version_lt(v, CLAMAV_VERSION)),
            version,
            source: Some("managed".into()),
            db_updated_unix: db_mtime(data_dir),
            downloading_percent: None,
            downloading_speed_kbps: None,
            downloading_eta_secs: None,
            downloading_connections: None,
            message: None,
            latest_version: CLAMAV_VERSION.into(),
        };
    }
    if let Some(clamd) = detect_system() {
        return EngineStatus {
            state: "ready".into(),
            version: engine_version(&clamd),
            source: Some("system".into()),
            latest_version: CLAMAV_VERSION.into(),
            update_available: false,
            db_updated_unix: db_mtime(data_dir),
            downloading_percent: None,
            downloading_speed_kbps: None,
            downloading_eta_secs: None,
            downloading_connections: None,
            message: None,
        };
    }
    EngineStatus::not_installed()
}

/// clamd.conf content (pure, unit-tested). Paths use forward slashes,
/// which Windows APIs and ClamAV both accept.
pub fn clamd_conf(data_dir: &Path) -> String {
    clamd_conf_with_db(data_dir, &db_dir(data_dir))
}

/// clamd config pointing at an explicit database directory — a system
/// ClamAV install keeps its own database beside clamd.exe, and JagaPC
/// must not point it at the (possibly empty) managed database.
pub fn clamd_conf_with_db(data_dir: &Path, db_path: &Path) -> String {
    let db = db_path.to_string_lossy().replace('\\', "/");
    let log = managed_dir(data_dir)
        .join("clamd.log")
        .to_string_lossy()
        .replace('\\', "/");
    // Load-speed audit (21 Dec): database parse dominates start time
    // and cannot be trimmed without dropping signatures. What we can
    // do: keep every detection surface explicit/on (no weakening),
    // cache enabled for repeat scans, enough threads for CONTSCAN
    // directory scans, no clean-file logging. Bytecode stays ON —
    // bytecode.cvd is tiny and catches variant families.
    // ReadTimeout/CommandReadTimeout: clamd defaults (120s/30s) close
    // an IDSESSION when the client sends no new command while a batch
    // of big installers scans on a slow PC — Sir's debug.48 session
    // died exactly that way with a healthy clamd. One hour is safe:
    // the socket is localhost-only and we own both ends.
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 4))
        .unwrap_or(2);
    format!(
        "# Written by JagaPC — managed ClamAV engine, on-demand only.\n\
         TCPSocket {CLAMD_PORT}\n\
         TCPAddr 127.0.0.1\n\
         DatabaseDirectory {db}\n\
         ConcurrentDatabaseReload no\n\
         MaxThreads {threads}\n\
         IdleTimeout 30\n\
         ReadTimeout 3600\n\
         CommandReadTimeout 3600\n\
         Bytecode yes\n\
         BytecodeSecurity TrustSigned\n\
         BytecodeTimeout 10000\n\
         ScanPE yes\n\
         ScanELF yes\n\
         ScanOLE2 yes\n\
         ScanPDF yes\n\
         ScanHTML yes\n\
         ScanArchive yes\n\
         HeuristicAlerts yes\n\
         MaxScanSize 256M\n\
         MaxFileSize 128M\n\
         MaxRecursion 16\n\
         MaxFiles 10000\n\
         LogClean no\n\
         LogFile {log}\n\
         LogTime yes\n\
         Foreground yes\n"
    )
}

pub fn freshclam_conf(data_dir: &Path) -> String {
    let db = db_dir(data_dir).to_string_lossy().replace('\\', "/");
    let log = managed_dir(data_dir)
        .join("freshclam.log")
        .to_string_lossy()
        .replace('\\', "/");
    format!(
        "# Written by JagaPC — managed ClamAV engine.\n\
         DatabaseMirror database.clamav.net\n\
         DatabaseDirectory {db}\n\
         UpdateLogFile {log}\n\
         LogTime yes\n\
         NotifyClamd no\n"
    )
}

pub fn write_configs(data_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(db_dir(data_dir))?;
    fs::write(managed_dir(data_dir).join("clamd.conf"), clamd_conf(data_dir))?;
    fs::write(
        managed_dir(data_dir).join("freshclam.conf"),
        freshclam_conf(data_dir),
    )?;
    Ok(())
}

/// Download + unpack the official portable zip, write configs, run
/// freshclam for the first database. Windows only; progress reports
/// (stage, percent) where stage is "download" | "unpack" | "database".
pub fn install(
    data_dir: &Path,
    progress: &mut dyn FnMut(&str, Option<crate::download::DownloadProgress>),
) -> io::Result<EngineStatus> {
    if !cfg!(windows) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "engine provisioning is Windows-only",
        ));
    }
    let dir = managed_dir(data_dir);
    fs::create_dir_all(&dir)?;
    let zip_path = dir.join("clamav-download.zip");

    // Download (official clamav.net; redirects to their S3 mirror).
    // No published SHA-256 checksum exists for the zip (only a PGP
    // .sig), so we verify TLS origin + zip structure + clamd.exe
    // presence, and say so honestly in the README.
    {
        let zip_url = format!("https://www.clamav.net/downloads/production/clamav-{CLAMAV_VERSION}.win.x64.zip");
        // Parallel ranged download with resume (single-stream
        // fallback); verification below is unchanged.
        crate::download::download(&zip_url, &zip_path, &mut |p| {
            progress("download", Some(p));
        })?;
    }

    // Engine update: keep the downloaded virus database. Snapshot it
    // aside before unpacking over the old install, restore after.
    let db_backup = dir.join("database-backup");
    let had_db = db_dir(data_dir).exists();
    if had_db {
        let _ = fs::remove_dir_all(&db_backup);
        let _ = fs::rename(db_dir(data_dir), &db_backup);
    }
    progress("unpack", None);
    {
        let file = fs::File::open(&zip_path)?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            let Some(rel) = entry.enclosed_name() else {
                continue; // zip-slip guard
            };
            let dest = dir.join(rel);
            if entry.is_dir() {
                fs::create_dir_all(&dest)?;
            } else {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut out = fs::File::create(&dest)?;
                io::copy(&mut entry, &mut out)?;
            }
        }
    }
    let _ = fs::remove_file(&zip_path);
    if find_exe(&dir, "clamd").is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "clamd.exe not found in downloaded package",
        ));
    }

    if had_db && db_backup.exists() {
        let _ = fs::remove_dir_all(db_dir(data_dir));
        let _ = fs::rename(&db_backup, db_dir(data_dir));
    }
    write_configs(data_dir)?;
    progress("database", None);
    // Existing database kept: freshclam only tops it up.
    run_freshclam(data_dir)?;
    Ok(status(data_dir))
}

pub fn run_freshclam(data_dir: &Path) -> io::Result<()> {
    let freshclam = find_exe(&managed_dir(data_dir), "freshclam").ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "freshclam not found")
    })?;
    let conf = managed_dir(data_dir).join("freshclam.conf");
    let out = crate::proc::silent_command(&freshclam)
        .arg(format!("--config-file={}", conf.to_string_lossy()))
        .arg(format!("--datadir={}", db_dir(data_dir).to_string_lossy()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
                "freshclam failed: {}",
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .last()
                    .unwrap_or("unknown error")
            ),
        ))
    }
}

/// Remove only the managed copy; a system install is never touched.
pub fn remove_managed(data_dir: &Path) -> io::Result<()> {
    let dir = managed_dir(data_dir);
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    Ok(())
}

/// One clamd FOUND line: "<path>: <signature> FOUND".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClamdHit {
    pub path: String,
    pub signature: String,
}

/// Parse clamd scan replies (pure, unit-tested). Handles paths with
/// colons (drive letters) by anchoring on the trailing " FOUND".
pub fn parse_clamd_reply(text: &str) -> Vec<ClamdHit> {
    let mut hits = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_suffix(" FOUND") else {
            continue;
        };
        // Split at the last ": " — signature names contain no ": ".
        if let Some(idx) = rest.rfind(": ") {
            hits.push(ClamdHit {
                path: rest[..idx].to_string(),
                signature: rest[idx + 2..].to_string(),
            });
        }
    }
    hits
}

/// Deep-scan result: hits plus per-file trouble that must never
/// abort the job — a file Defender quarantined mid-scan shows up
/// as a clamd ERROR line, counted as vanished/skipped.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeepScanOutcome {
    pub hits: Vec<ClamdHit>,
    pub scanned: u64,
    pub vanished: Vec<String>,
    pub cancelled: bool,
}

/// Live deep-scan progress: emitted per completed file batch so
/// the progress bar actually moves (CONTSCAN gave nothing until
/// the very end — Sir watched a frozen bar for 4:57).
#[derive(Debug, Clone, Default)]
pub struct DeepProgress {
    pub done: u64,
    pub total: u64,
    pub findings: u64,
    pub current_path: String,
}

/// Parse a full clamd reply (pure, unit-tested): FOUND -> hit,
/// OK -> scanned, ERROR -> vanished (path kept for the log).
pub fn parse_clamd_outcome(text: &str) -> DeepScanOutcome {
    let mut out = DeepScanOutcome::default();
    for line in text.split('\0').flat_map(|c| c.lines()) {
        let line = line.trim().trim_end_matches('\0').trim();
        if line.is_empty() { continue; }
        // IDSESSION replies are prefixed "<id>: ".
        let line = match line.split_once(": ") {
            Some((id, rest)) if !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()) => rest,
            _ => line,
        };
        if line.ends_with(" FOUND") {
            out.scanned += 1;
            out.hits.extend(parse_clamd_reply(line));
        } else if line.ends_with(": OK") {
            out.scanned += 1;
        } else if line.ends_with(" ERROR") {
            let path = line.strip_suffix(" ERROR").unwrap_or(line);
            let path = path.rsplit_once(": ").map(|(p, _)| p).unwrap_or(path);
            out.vanished.push(path.to_string());
        }
    }
    out
}

/// Connect with a bounded timeout. Plain TcpStream::connect to a
/// hung/stale clamd blocks for the OS default (~21s+) and surfaces
/// as os error 10060 — the exact failure Sir hit.
fn clamd_connect(timeout: Duration) -> io::Result<TcpStream> {
    let addr = SocketAddr::from(([127, 0, 0, 1], CLAMD_PORT));
    TcpStream::connect_timeout(&addr, timeout)
}

/// Health check with tight timeouts: a clamd that cannot answer
/// PING in 3s is hung or still loading — either way, not ready.
/// (The old shared helper gave PING a 600s read timeout, so one
/// ping could stall ensure_daemon for ten minutes.)
fn clamd_ping() -> bool {
    let Ok(mut stream) = clamd_connect(Duration::from_secs(2)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    if stream.write_all(b"zPING\0").is_err() {
        return false;
    }
    let mut reply = String::new();
    BufReader::new(stream)
        .read_line(&mut reply)
        .map(|_| reply.trim().trim_end_matches('\0').trim() == "PONG")
        .unwrap_or(false)
}

/// Connection-class failures worth one engine restart + retry:
/// clamd died, was reaped mid-scan, or the socket timed out
/// (Windows os error 10060 = WSAETIMEDOUT).
pub fn is_connection_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    ) || e.raw_os_error() == Some(10060)
}

/// Enumerate scan targets symlink-safely (unreadable entries are
/// skipped, never fatal). Knowing the total upfront is what makes
/// percent progress possible.
pub fn enumerate_files(target: &Path) -> Vec<PathBuf> {
    if !target.is_dir() {
        return vec![target.to_path_buf()];
    }
    let mut files = Vec::new();
    let mut stack = vec![target.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(read) = fs::read_dir(&dir) else { continue };
        for entry in read.flatten() {
            let path = entry.path();
            let Ok(md) = fs::symlink_metadata(&path) else { continue };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                stack.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// Scan files[*idx..] over clamd IDSESSIONs: one FRESH session per
/// small batch (8 files), replies read as they complete, progress
/// emitted per reply. A single long session died on Sir's PC
/// (debug.48): clamd's ReadTimeout closes a session whose client
/// sends no new command while big installers scan, and one dead
/// session took the whole scan with it. Fresh per-batch sessions
/// bound the blast radius to one batch, and the config now sets
/// ReadTimeout 3600 so even a slow batch cannot trip it.
/// `idx` advances only when a batch completes, so a connection
/// failure resumes at the last completed batch — never file 0
/// (the old code kept idx local, so resume rescanned everything
/// and reported the same FOUND twice). Hits/vanished are deduped
/// because a resumed batch is scanned again.
fn clamd_session_scan(
    files: &[PathBuf],
    idx: &mut usize,
    daemon: &Daemon,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(DeepProgress),
    outcome: &mut DeepScanOutcome,
) -> io::Result<()> {
    const BATCH: usize = 8;
    while *idx < files.len() {
        if cancel.load(Ordering::Relaxed) {
            outcome.cancelled = true;
            return Ok(());
        }
        let batch_start = *idx;
        let batch_end = (batch_start + BATCH).min(files.len());
        let mut stream = clamd_connect(Duration::from_secs(5))?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(b"zIDSESSION\0")?;
        let mut reader = BufReader::new(stream.try_clone()?);
        for f in &files[batch_start..batch_end] {
            stream.write_all(format!("zSCAN {}\0", f.to_string_lossy()).as_bytes())?;
        }
        stream.flush()?;
        let mut received = 0;
        while received < batch_end - batch_start {
            let mut buf = Vec::new();
            let n = reader.read_until(0, &mut buf)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "clamd closed the session mid-scan",
                ));
            }
            let text = String::from_utf8_lossy(&buf);
            let part = parse_clamd_outcome(&text);
            for hit in part.hits {
                if !outcome.hits.contains(&hit) {
                    outcome.hits.push(hit);
                }
            }
            for v in part.vanished {
                if !outcome.vanished.contains(&v) {
                    outcome.vanished.push(v);
                }
            }
            received += 1;
            daemon.touch();
            progress(DeepProgress {
                done: (batch_start + received) as u64,
                total: files.len() as u64,
                findings: outcome.hits.len() as u64,
                current_path: files[batch_start + received - 1]
                    .to_string_lossy()
                    .into_owned(),
            });
        }
        let _ = stream.write_all(b"zEND\0");
        *idx = batch_end;
    }
    Ok(())
}

/// Warm daemon handle: started on demand / warm-up, stopped after
/// the keep-warm window by the reaper thread in lib.rs.
pub struct Daemon {
    pub child: Mutex<Option<Child>>,
    pub last_used: Mutex<Instant>,
    /// Serializes engine starts: warm-up and deep scan never spawn
    /// two clamd processes; the second caller waits, then reuses.
    start_lock: Mutex<()>,
    /// Set by cancel_warm(): aborts an in-progress warm-up load.
    cancel: AtomicBool,
    /// Deep scans in flight. The keep-warm reaper must never stop
    /// clamd mid-scan (it killed long scans -> os error 10060).
    busy: AtomicUsize,
    warming: AtomicBool,
    last_warm_fail: Mutex<Option<Instant>>,
}

impl Daemon {
    pub fn new() -> Self {
        Self {
            child: Mutex::new(None),
            last_used: Mutex::new(Instant::now()),
            start_lock: Mutex::new(()),
            cancel: AtomicBool::new(false),
            busy: AtomicUsize::new(0),
            warming: AtomicBool::new(false),
            last_warm_fail: Mutex::new(None),
        }
    }
    pub fn touch(&self) {
        *self.last_used.lock().unwrap() = Instant::now();
    }
    pub fn stop(&self) {
        if let Some(mut child) = self.child.lock().unwrap().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    pub fn idle_secs(&self) -> u64 {
        self.last_used.lock().unwrap().elapsed().as_secs()
    }
    pub fn cancel_warm(&self) {
        if self.warming.load(Ordering::Relaxed) && !self.busy() {
            self.cancel.store(true, Ordering::Relaxed);
        }
    }
    pub fn running(&self) -> bool {
        self.child.lock().unwrap().is_some()
    }
    pub fn begin_scan(&self) {
        self.busy.fetch_add(1, Ordering::Relaxed);
        self.touch();
    }
    pub fn end_scan(&self) {
        self.busy.fetch_sub(1, Ordering::Relaxed);
        self.touch();
    }
    pub fn busy(&self) -> bool {
        self.busy.load(Ordering::Relaxed) > 0
    }
}

impl Default for Daemon {
    fn default() -> Self {
        Self::new()
    }
}

/// True when a database dir holds main + daily signatures (cvd/cld).
pub fn db_present(dir: &Path) -> bool {
    let has = |stem: &str| ["cvd", "cld"].iter().any(|e| dir.join(format!("{stem}.{e}")).exists());
    has("main") && has("daily")
}

/// Remove stale duplicate signature files: when both main.cvd and
/// main.cld exist (freshclam incremental update beside the original
/// download), clamd parses BOTH — doubling load time on slow PCs.
/// Keep the newer file per stem, delete the older. Managed dir only
/// (caller checks), never a system install's database.
pub fn prune_duplicate_db(dir: &Path) -> usize {
    let mut removed = 0;
    for stem in ["main", "daily", "bytecode"] {
        let cvd = dir.join(format!("{stem}.cvd"));
        let cld = dir.join(format!("{stem}.cld"));
        if cvd.exists() && cld.exists() {
            let mtime = |p: &Path| {
                fs::metadata(p)
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
            };
            let stale = if mtime(&cvd) >= mtime(&cld) { &cld } else { &cvd };
            if fs::remove_file(stale).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

/// Locate a usable database: managed dir first, then beside clamd
/// (zip layouts nest clamav-<ver>/database), then any nested
/// database/ under the managed dir.
fn find_db_dir(data_dir: &Path, clamd: &Path) -> Option<PathBuf> {
    if db_present(&db_dir(data_dir)) { return Some(db_dir(data_dir)); }
    if let Some(parent) = clamd.parent() {
        let cand = parent.join("database");
        if db_present(&cand) { return Some(cand); }
    }
    if let Ok(entries) = fs::read_dir(managed_dir(data_dir)) {
        for e in entries.flatten() {
            let cand = e.path().join("database");
            if cand.is_dir() && db_present(&cand) { return Some(cand); }
        }
    }
    None
}

/// Last n non-empty lines of a log text (pure, unit-tested).
pub fn log_tail(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

fn engine_log_tail(data_dir: &Path) -> String {
    let mut out = String::new();
    for name in ["clamd.log", "freshclam.log"] {
        if let Ok(text) = fs::read_to_string(managed_dir(data_dir).join(name)) {
            let tail = log_tail(&text, 12);
            if !tail.is_empty() { out.push_str(&format!("\n[{name}]\n{tail}")); }
        }
    }
    out
}

/// Ensure clamd is up, starting it if needed. Progress stages:
/// "starting" (spawn) -> "loading" (database parse, the slow part)
/// -> "ready". Serialized via start_lock so a warm-up and a deep
/// scan share one load. Cancellable via daemon.cancel_warm() unless
/// `must_finish` (a real scan the user asked for).
/// A clamd.conf written by an older build lacks the long
/// ReadTimeout and will close IDSESSIONs mid-scan; a warm engine
/// running it must be restarted once, not reused.
pub fn conf_is_current(text: &str) -> bool {
    text.contains("ReadTimeout 3600") && text.contains("CommandReadTimeout 3600") && text.contains("BytecodeTimeout 10000")
}

fn ensure_daemon(
    data_dir: &Path,
    daemon: &Daemon,
    must_finish: bool,
    progress: &mut dyn FnMut(&str),
) -> io::Result<()> {
    let conf_path = managed_dir(data_dir).join("clamd.conf");
    let conf_current = fs::read_to_string(&conf_path)
        .map(|t| conf_is_current(&t))
        .unwrap_or(false);
    if !conf_current && clamd_ping() {
        // Warm engine on an outdated config: stop ours; if an
        // orphan from a previous app run holds the port, ask it
        // to shut down so the new config can take over.
        daemon.stop();
        if clamd_ping() {
            if let Ok(mut s) = clamd_connect(Duration::from_secs(2)) {
                let _ = s.write_all(b"zSHUTDOWN\0");
            }
            for _ in 0..20 {
                if !clamd_ping() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }
    if clamd_ping() {
        daemon.touch();
        progress("ready");
        return Ok(());
    }
    let _guard = daemon.start_lock.lock().unwrap();
    if clamd_ping() {
        daemon.touch();
        progress("ready");
        return Ok(());
    }
    if must_finish {
        daemon.cancel.store(false, Ordering::Relaxed);
    }
    let clamd = find_exe(&managed_dir(data_dir), "clamd")
        .or_else(detect_system)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "clamav engine not installed"))?;
    // (Re)write the config so port/threads always match this build. A
    // system install uses its own database directory when it has
    // one; the managed copy uses the app-data database.
    let managed = find_exe(&managed_dir(data_dir), "clamd").is_some();
    // Missing database (freshclam never completed / update moved it)
    // is repaired automatically instead of dead-ending the scan:
    // run freshclam with progress, then re-check.
    let db = match find_db_dir(data_dir, &clamd) {
        Some(db) => db,
        None if managed => {
            progress("database");
            let _ = write_configs(data_dir);
            if let Err(e) = run_freshclam(data_dir) {
                return Err(io::Error::other(format!(
                    "database virus belum ada dan unduh otomatis gagal: {e}{}",
                    engine_log_tail(data_dir)
                )));
            }
            match find_db_dir(data_dir, &clamd) {
                Some(db) => db,
                None => return Err(io::Error::other(format!(
                    "database virus masih kosong setelah freshclam.{}",
                    engine_log_tail(data_dir)
                ))),
            }
        }
        None => db_dir(data_dir),
    };
    // One DB set only: prune cvd+cld duplicates in our managed
    // database dir so clamd never parses the same signatures twice.
    if db.starts_with(managed_dir(data_dir)) {
        prune_duplicate_db(&db);
    }
    fs::create_dir_all(managed_dir(data_dir))?;
    let conf = managed_dir(data_dir).join("clamd.conf");
    fs::write(&conf, clamd_conf_with_db(data_dir, &db))?;
    progress("starting");
    // A previous child that no longer answers PING is hung or dead;
    // stop it so the new clamd can bind the port (stale-port guard).
    daemon.stop();
    // Orphan clamd from a previous run may hold the port while
    // still loading (no PING yet): ask it to shut down so the
    // fresh engine can bind instead of dying on the port.
    if let Ok(mut s) = clamd_connect(Duration::from_secs(1)) {
        let _ = s.write_all(b"zSHUTDOWN\0");
        std::thread::sleep(Duration::from_millis(500));
    }
    // Silent spawn: no console window; startup output goes to a
    // log file (clamd.conf LogFile covers runtime logging).
    let stdout_log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(managed_dir(data_dir).join("clamd-stdout.log"))
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());
    let stderr_log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(managed_dir(data_dir).join("clamd-stdout.log"))
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());
    let child = crate::proc::silent_command(&clamd)
        .arg(format!("--config-file={}", conf.to_string_lossy()))
        .stdin(Stdio::null())
        .stdout(stdout_log)
        .stderr(stderr_log)
        .spawn()
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "file mesin ClamAV hilang (mungkin dikarantina Defender) — pasang ulang mesin di Pengaturan",
                )
            } else {
                e
            }
        })?;
    *daemon.child.lock().unwrap() = Some(child);
    progress("loading");
    // Database load is genuinely slow on some PCs (Sir: 2:44 and
    // counting). Readiness is activity-based: base 2 minutes,
    // extended while clamd.log keeps growing (it logs each .cvd
    // as it parses), hard cap 6 minutes. Log lines surface as
    // progress detail so the wait is legible, not a frozen lie.
    let log_path = managed_dir(data_dir).join("clamd.log");
    let started = Instant::now();
    let mut last_activity = Instant::now();
    let mut last_log_len: u64 = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
    let mut last_detail = String::new();
    loop {
        if clamd_ping() {
            break;
        }
        // clamd died during load: fail fast with its log, don't
        // wait out the deadline.
        let child_dead = daemon
            .child
            .lock()
            .unwrap()
            .as_mut()
            .map(|c| matches!(c.try_wait(), Ok(Some(_))))
            .unwrap_or(false);
        if child_dead {
            daemon.stop();
            return Err(io::Error::other(format!(
                "engine_connection_failed: clamd berhenti saat memuat database.{}",
                engine_log_tail(data_dir)
            )));
        }
        if let Ok(meta) = fs::metadata(&log_path) {
            if meta.len() != last_log_len {
                last_log_len = meta.len();
                last_activity = Instant::now();
                if let Ok(text) = fs::read_to_string(&log_path) {
                    let detail = log_tail(&text, 1);
                    // Strip clamd's timestamp prefix for display.
                    let detail = detail
                        .split_once(" -> ")
                        .map(|(_, rest)| rest)
                        .unwrap_or(&detail)
                        .trim()
                        .chars()
                        .take(90)
                        .collect::<String>();
                    if !detail.is_empty() && detail != last_detail {
                        last_detail = detail.clone();
                        progress(&format!("loading:{detail}"));
                    }
                }
            }
        }
        if !must_finish && daemon.cancel.load(Ordering::Relaxed) {
            daemon.stop();
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "engine warm-up cancelled",
            ));
        }
        let idle_limit = Duration::from_secs(120);
        let hard_cap = Duration::from_secs(360);
        if last_activity.elapsed() > idle_limit || started.elapsed() > hard_cap {
            daemon.stop();
            return Err(io::Error::other(format!(
                "engine_connection_failed: clamd tidak siap setelah {} detik (database mungkin rusak — coba Update Mesin di Pengaturan).{}",
                started.elapsed().as_secs(),
                engine_log_tail(data_dir)
            )));
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    daemon.touch();
    progress("ready");
    Ok(())
}

/// Warm-start: begin the clamd database load in the background (Scan
/// tab opened / Deep Scan hovered) so the click feels instant.
/// Returns false when no engine is installed. Cancellable.
pub fn warm_up(
    data_dir: &Path,
    daemon: &Daemon,
    progress: &mut dyn FnMut(&str),
) -> io::Result<bool> {
    if find_exe(&managed_dir(data_dir), "clamd").is_none() && detect_system().is_none() {
        return Ok(false);
    }
    // Single-flight + failure cooldown: hover/tab re-entry must
    // never queue repeated 6-minute loads (Sir: 22:06 loading).
    if daemon.warming.swap(true, Ordering::Relaxed) { return Ok(true); }
    if let Some(t) = *daemon.last_warm_fail.lock().unwrap() {
        if t.elapsed() < Duration::from_secs(120) {
            daemon.warming.store(false, Ordering::Relaxed);
            return Err(io::Error::other("engine_connection_failed: mesin belum siap, coba lagi sebentar lagi atau klik Deep Scan"));
        }
    }
    daemon.cancel.store(false, Ordering::Relaxed);
    let r = ensure_daemon(data_dir, daemon, false, progress);
    daemon.warming.store(false, Ordering::Relaxed);
    match r {
        Ok(()) => Ok(true),
        // Leaving the Scan tab cancels background warm-up by design.
        // That is idle, not failure: no cooldown, no error surface.
        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
            progress("idle");
            Ok(false)
        }
        Err(e) => {
            *daemon.last_warm_fail.lock().unwrap() = Some(Instant::now());
            Err(e)
        }
    }
}

/// Ensure clamd is up (starting it if needed) and scan a path.
/// Directory targets use CONTSCAN so MaxThreads work in parallel.
pub fn deep_scan(
    data_dir: &Path,
    daemon: &Daemon,
    target: &Path,
    progress: &mut dyn FnMut(&str),
    scan_progress: &mut dyn FnMut(DeepProgress),
    cancel: &AtomicBool,
) -> io::Result<DeepScanOutcome> {
    if !target.exists() {
        return Ok(DeepScanOutcome {
            hits: Vec::new(),
            scanned: 0,
            vanished: vec![target.to_string_lossy().into_owned()],
            cancelled: false,
        });
    }
    // Explicit Deep Scan always starts fresh: a cancelled or
    // failed background warm-up must never block it.
    daemon.cancel.store(false, Ordering::Relaxed);
    *daemon.last_warm_fail.lock().unwrap() = None;
    daemon.begin_scan();
    let result = deep_scan_inner(data_dir, daemon, target, progress, scan_progress, cancel);
    daemon.end_scan();
    result
}

fn deep_scan_inner(
    data_dir: &Path,
    daemon: &Daemon,
    target: &Path,
    progress: &mut dyn FnMut(&str),
    scan_progress: &mut dyn FnMut(DeepProgress),
    cancel: &AtomicBool,
) -> io::Result<DeepScanOutcome> {
    ensure_daemon(data_dir, daemon, true, progress)?;
    progress("scanning");
    let files = enumerate_files(target);
    scan_progress(DeepProgress {
        done: 0,
        total: files.len() as u64,
        findings: 0,
        current_path: target.to_string_lossy().into_owned(),
    });
    let mut outcome = DeepScanOutcome::default();
    let mut idx = 0;
    // Restart budget: up to 3 engine restarts, but only while the
    // scan keeps making progress — a failure at the same index
    // twice is not a transient disconnect, it is a wall.
    let mut restarts = 0;
    let mut last_restart_idx: Option<usize> = None;
    loop {
        match clamd_session_scan(&files, &mut idx, daemon, cancel, scan_progress, &mut outcome) {
            Ok(()) => break,
            Err(e)
                if is_connection_error(&e)
                    && !outcome.cancelled
                    && restarts < 3
                    && last_restart_idx != Some(idx) =>
            {
                restarts += 1;
                last_restart_idx = Some(idx);
                progress("restarting");
                daemon.stop();
                ensure_daemon(data_dir, daemon, true, progress)?;
                progress("scanning");
            }
            Err(e) => {
                return Err(io::Error::other(format!(
                    "engine_connection_failed: {e}{}",
                    engine_log_tail(data_dir)
                )));
            }
        }
    }
    outcome.scanned = (idx as u64).saturating_sub(outcome.vanished.len() as u64);
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_have_optimal_mode_settings() {
        let dir = Path::new("C:/Users/test/AppData/Roaming/JagaPC");
        let clamd = clamd_conf(dir);
        assert!(clamd.contains("ConcurrentDatabaseReload no"));
        // Session must survive a slow batch: clamd's 120s default
        // ReadTimeout closed IDSESSIONs mid-scan (debug.48).
        assert!(clamd.contains("ReadTimeout 3600"));
        assert!(clamd.contains("CommandReadTimeout 3600"));
        assert!(conf_is_current(&clamd));
        assert!(!conf_is_current("TCPSocket 13310\nIdleTimeout 30\n"));
        assert!(clamd.contains("Bytecode yes"));
        assert!(clamd.contains("ScanArchive yes"));
        assert!(clamd.contains("MaxThreads "));
        assert!(clamd.contains(&format!("TCPSocket {CLAMD_PORT}")));
        assert!(clamd.contains("TCPAddr 127.0.0.1"));
        assert!(clamd.contains("DatabaseDirectory C:/Users/test/AppData/Roaming/JagaPC/clamav/database"));
        assert!(!clamd.contains('\\'));
        let fresh = freshclam_conf(dir);
        assert!(fresh.contains("DatabaseMirror database.clamav.net"));
        assert!(fresh.contains("NotifyClamd no"));
    }

    #[test]
    fn parse_found_lines_with_drive_colons() {
        let reply = "E:\\Dokumen\\update_flash.exe: Win.Trojan.Agent-123 FOUND\n\
                     E:\\Foto.jpg: OK\n\
                     C:\\Users\\a\\invoice.pdf.exe: Doc.Dropper.Agent-9 FOUND\n\
                     E:\\locked.dat: Access denied ERROR\n";
        let hits = parse_clamd_reply(reply);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].path, "E:\\Dokumen\\update_flash.exe");
        assert_eq!(hits[0].signature, "Win.Trojan.Agent-123");
        assert_eq!(hits[1].signature, "Doc.Dropper.Agent-9");
        assert!(parse_clamd_reply("E:\\a.txt: OK\n").is_empty());
    }

    #[test]
    fn outcome_vanished_never_aborts() {
        // Defender quarantined one file mid-CONTSCAN: ERROR line,
        // no hits — outcome still finishes with counts.
        let reply = "D:\\Software\\Utility\\a.exe: OK\n\
                     D:\\Software\\Utility\\Jasi2169 NFO Viewer.exe: Can't access file ERROR\n\
                     D:\\Software\\Utility\\b.dll: OK\n";
        let out = parse_clamd_outcome(reply);
        assert_eq!(out.scanned, 2);
        assert!(out.hits.is_empty());
        assert_eq!(out.vanished.len(), 1);
        assert!(out.vanished[0].ends_with("Jasi2169 NFO Viewer.exe"));
        // Hits survive alongside vanished files.
        let reply2 = "E:\\x.exe: Win.Trojan.Agent-1 FOUND\nE:\\y.exe: No such file or directory ERROR\n";
        let out2 = parse_clamd_outcome(reply2);
        assert_eq!(out2.hits.len(), 1);
        assert_eq!(out2.vanished.len(), 1);
        assert_eq!(out2.scanned, 1);
    }

    #[test]
    fn parse_engine_version_real_formats() {
        assert_eq!(
            parse_engine_version("ClamAV 1.4.3/28218/Mon Dec 21 09:41:00 2026"),
            Some("1.4.3".into())
        );
        assert_eq!(parse_engine_version("ClamAV 1.4.3"), Some("1.4.3".into()));
        assert_eq!(
            parse_engine_version("clamd: unrecognized option '--version'\nUsage: clamd [options]"),
            None
        );
        assert_eq!(parse_engine_version(""), None);
        assert_eq!(parse_engine_version("ClamAV devel"), None);
    }

    #[test]
    fn version_compare() {
        assert!(version_lt("1.4.3", "1.5.5"));
        assert!(!version_lt("1.5.5", "1.5.5"));
        assert!(!version_lt("1.5.10", "1.5.5"));
        assert!(version_lt("1.5", "1.5.5"));
    }

    #[test]
    fn connection_error_classification() {
        // Windows WSAETIMEDOUT, the reported failure.
        assert!(is_connection_error(&io::Error::from_raw_os_error(10060)));
        assert!(is_connection_error(&io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset"
        )));
        assert!(is_connection_error(&io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "refused"
        )));
        assert!(!is_connection_error(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "denied"
        )));
    }

    #[test]
    fn daemon_busy_blocks_reaper() {
        let d = Daemon::new();
        assert!(!d.busy());
        d.begin_scan();
        assert!(d.busy());
        d.begin_scan();
        d.end_scan();
        assert!(d.busy());
        d.end_scan();
        assert!(!d.busy());
    }

    #[test]
    fn prune_duplicate_db_keeps_newer() {
        let dir = std::env::temp_dir().join(format!("jagapc-dbprune-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("main.cvd"), b"old").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        fs::write(dir.join("main.cld"), b"new").unwrap();
        fs::write(dir.join("daily.cvd"), b"only").unwrap();
        assert_eq!(prune_duplicate_db(&dir), 1);
        assert!(!dir.join("main.cvd").exists());
        assert!(dir.join("main.cld").exists());
        assert!(dir.join("daily.cvd").exists());
        assert_eq!(prune_duplicate_db(&dir), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_reply_ids_stripped() {
        let reply = "1: D:\\a.exe: OK\0 2: D:\\b.exe: Win.Trojan.Agent-1 FOUND\0 3: D:\\c.exe: No such file ERROR";
        let out = parse_clamd_outcome(reply);
        assert_eq!(out.scanned, 2);
        assert_eq!(out.hits.len(), 1);
        assert_eq!(out.hits[0].path, "D:\\b.exe");
        assert_eq!(out.vanished, vec!["D:\\c.exe".to_string()]);
    }

    #[test]
    fn enumerate_files_counts_tree() {
        let dir = std::env::temp_dir().join(format!("jagapc-enum-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("a.txt"), b"x").unwrap();
        fs::write(dir.join("sub/b.txt"), b"x").unwrap();
        assert_eq!(enumerate_files(&dir).len(), 2);
        assert_eq!(enumerate_files(&dir.join("a.txt")).len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_not_installed_on_empty_dir() {
        let dir = std::env::temp_dir().join(format!("jagapc-engine-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // PATH may contain a real clamd on dev machines; only assert
        // the managed branch is absent.
        assert!(find_exe(&managed_dir(&dir), "clamd").is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
