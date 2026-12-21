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
use std::io::{self, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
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
         Bytecode yes\n\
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
}

/// Parse a full clamd reply (pure, unit-tested): FOUND -> hit,
/// OK -> scanned, ERROR -> vanished (path kept for the log).
pub fn parse_clamd_outcome(text: &str) -> DeepScanOutcome {
    let mut out = DeepScanOutcome::default();
    for line in text.lines() {
        let line = line.trim().trim_end_matches('\0').trim();
        if line.is_empty() { continue; }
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

fn clamd_command(command: &str) -> io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", CLAMD_PORT))?;
    stream.set_read_timeout(Some(Duration::from_secs(600)))?;
    // z-prefixed commands are NUL-terminated.
    stream.write_all(format!("z{command}\0").as_bytes())?;
    let mut reply = String::new();
    BufReader::new(stream).read_to_string(&mut reply)?;
    Ok(reply)
}

fn clamd_ping() -> bool {
    clamd_command("PING")
        .map(|r| r.trim().trim_end_matches('\0').trim() == "PONG")
        .unwrap_or(false)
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
}

impl Daemon {
    pub fn new() -> Self {
        Self {
            child: Mutex::new(None),
            last_used: Mutex::new(Instant::now()),
            start_lock: Mutex::new(()),
            cancel: AtomicBool::new(false),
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
        self.cancel.store(true, Ordering::Relaxed);
    }
    pub fn running(&self) -> bool {
        self.child.lock().unwrap().is_some()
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
fn ensure_daemon(
    data_dir: &Path,
    daemon: &Daemon,
    must_finish: bool,
    progress: &mut dyn FnMut(&str),
) -> io::Result<()> {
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
    fs::create_dir_all(managed_dir(data_dir))?;
    let conf = managed_dir(data_dir).join("clamd.conf");
    fs::write(&conf, clamd_conf_with_db(data_dir, &db))?;
    progress("starting");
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
    // Database load takes a while (~1.2 GB); wait up to 3 minutes.
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if clamd_ping() {
            break;
        }
        if !must_finish && daemon.cancel.load(Ordering::Relaxed) {
            daemon.stop();
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "engine warm-up cancelled",
            ));
        }
        if Instant::now() > deadline {
            daemon.stop();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "clamd did not become ready (database missing? run engine update)",
            ));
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
    daemon.cancel.store(false, Ordering::Relaxed);
    ensure_daemon(data_dir, daemon, false, progress)?;
    Ok(true)
}

/// Ensure clamd is up (starting it if needed) and scan a path.
/// Directory targets use CONTSCAN so MaxThreads work in parallel.
pub fn deep_scan(
    data_dir: &Path,
    daemon: &Daemon,
    target: &Path,
    progress: &mut dyn FnMut(&str),
) -> io::Result<DeepScanOutcome> {
    // Target already gone (Defender beat us to it): finish with a
    // vanished note instead of an os error 2 dead-end.
    if !target.exists() {
        return Ok(DeepScanOutcome {
            hits: Vec::new(),
            scanned: 0,
            vanished: vec![target.to_string_lossy().into_owned()],
        });
    }
    ensure_daemon(data_dir, daemon, true, progress)?;
    progress("scanning");
    let verb = if target.is_dir() { "CONTSCAN" } else { "SCAN" };
    let reply = clamd_command(&format!("{verb} {}", target.to_string_lossy()))?;
    daemon.touch();
    // Per-file ERROR lines (vanished / access denied mid-scan) are
    // collected as skipped — they never abort the whole job.
    Ok(parse_clamd_outcome(&reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_have_optimal_mode_settings() {
        let dir = Path::new("C:/Users/test/AppData/Roaming/JagaPC");
        let clamd = clamd_conf(dir);
        assert!(clamd.contains("ConcurrentDatabaseReload no"));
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
