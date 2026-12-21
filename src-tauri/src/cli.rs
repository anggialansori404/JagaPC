//! Headless scan CLI — the scan-while-copy foundation.
//!
//! `jagapc scan <path>... [--json]` and `jagapc scan --stdin-paths [--json|--json-lines]`
//! reuse the exact GUI pipeline: local rules + signature-pack hashes +
//! Authenticode publisher recognition + the user's trust list. No GUI,
//! no tray, nothing uploaded. Contract: docs/SCAN-API.md.
//!
//! Exit codes: 0 clean, 1 caution, 2 danger, 3 usage/IO error.

use crate::publisher::CachedPublisherCheck;
use crate::scanner::{self, CombinedHashes, ScanReport, Verdict};
use crate::{sigpack, trust};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

pub const EXIT_CLEAN: i32 = 0;
pub const EXIT_CAUTION: i32 = 1;
pub const EXIT_DANGER: i32 = 2;
pub const EXIT_ERROR: i32 = 3;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CliArgs {
    pub paths: Vec<String>,
    pub json: bool,
    pub json_lines: bool,
    pub stdin_paths: bool,
}

pub fn parse_args(args: &[String]) -> Result<CliArgs, String> {
    let mut out = CliArgs::default();
    for a in args {
        match a.as_str() {
            "--json" => out.json = true,
            "--json-lines" => out.json_lines = true,
            "--stdin-paths" => out.stdin_paths = true,
            "--help" | "-h" => return Err(usage()),
            s if s.starts_with("--") => return Err(format!("unknown option: {s}\n{}", usage())),
            s => out.paths.push(s.to_string()),
        }
    }
    if out.paths.is_empty() && !out.stdin_paths {
        return Err(usage());
    }
    Ok(out)
}

pub fn usage() -> String {
    "Usage:\n  jagapc scan <path>... [--json]\n  jagapc scan --stdin-paths [--json | --json-lines]\n\
     Exit codes: 0 clean, 1 caution, 2 danger, 3 error"
        .into()
}

pub fn exit_code_for(verdict: Verdict) -> i32 {
    match verdict {
        Verdict::Aman => EXIT_CLEAN,
        Verdict::HatiHati => EXIT_CAUTION,
        Verdict::Berbahaya => EXIT_DANGER,
    }
}

fn verdict_str(v: Verdict) -> &'static str {
    match v {
        Verdict::Aman => "aman",
        Verdict::HatiHati => "hati_hati",
        Verdict::Berbahaya => "berbahaya",
    }
}

/// App data dir without Tauri (must match tauri.conf.json identifier).
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("JAGAPC_DATA_DIR") {
        return PathBuf::from(d);
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("net.mangdev.jagapc");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join("Library/Application Support/net.mangdev.jagapc");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(xdg).join("net.mangdev.jagapc");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".local/share/net.mangdev.jagapc");
        }
    }
    std::env::temp_dir().join("net.mangdev.jagapc")
}

pub struct Scanner {
    data_dir: PathBuf,
    pack: Option<sigpack::PackHashes>,
    publisher: CachedPublisherCheck,
    trusted: std::collections::HashSet<String>,
}

impl Scanner {
    pub fn open(data_dir: PathBuf) -> Self {
        let pack = sigpack::load_installed(&data_dir).map(|(_, h)| h);
        let publisher = CachedPublisherCheck::open(&data_dir);
        let trusted = trust::trusted_hashes(&data_dir);
        Self { data_dir, pack, publisher, trusted }
    }

    pub fn scan(&self, path: &Path) -> Result<ScanReport, String> {
        let combined = CombinedHashes { pack: self.pack.as_ref() };
        let mut report = if path.is_dir() {
            scanner::scan_paths_with_publisher(
                &[path.to_path_buf()],
                &combined,
                &self.publisher,
                &mut |_| {},
                &AtomicBool::new(false),
            )
        } else if path.exists() {
            let findings = scanner::scan_single_file_with_publisher(path, &combined, &self.publisher)
                .map_err(|e| e.to_string())?;
            let mut r = ScanReport {
                root: path.to_string_lossy().into_owned(),
                scanned_files: 1,
                findings,
                ..Default::default()
            };
            r.danger_count = r.findings.iter().filter(|f| f.verdict == Verdict::Berbahaya).count() as u64;
            r.caution_count = r.findings.iter().filter(|f| f.verdict == Verdict::HatiHati).count() as u64;
            r
        } else {
            return Err(format!("path not found: {}", path.display()));
        };
        scanner::apply_trust(&mut report, &self.trusted);
        let _ = &self.data_dir;
        Ok(report)
    }
}

fn result_json(path: &str, report: &ScanReport) -> serde_json::Value {
    let worst = scanner::worst_verdict(&report.findings);
    serde_json::json!({
        "path": path,
        "verdict": verdict_str(worst),
        "exit_code": exit_code_for(worst),
        "scanned_files": report.scanned_files,
        "danger": report.danger_count,
        "caution": report.caution_count,
        "known_publisher": report.known_publisher_count,
        "findings": report.findings,
    })
}

#[cfg(windows)]
fn attach_parent_console() {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}
#[cfg(not(windows))]
fn attach_parent_console() {}

/// Entry from main() when argv[1] == "scan". Returns the exit code.
pub fn run(args: &[String]) -> i32 {
    attach_parent_console();
    let parsed = match parse_args(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return EXIT_ERROR;
        }
    };
    let scanner = Scanner::open(data_dir());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    let mut paths = parsed.paths.clone();
    if parsed.stdin_paths {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(l) => {
                    let l = l.trim().to_string();
                    if !l.is_empty() {
                        paths.push(l);
                    }
                }
                Err(_) => break,
            }
        }
    }

    let mut worst = EXIT_CLEAN;
    let mut results = Vec::new();
    let mut had_error = false;
    for p in &paths {
        match scanner.scan(Path::new(p)) {
            Ok(report) => {
                let v = result_json(p, &report);
                worst = worst.max(v["exit_code"].as_i64().unwrap_or(0) as i32);
                if parsed.json_lines {
                    let _ = writeln!(out, "{v}");
                    let _ = out.flush();
                } else if !parsed.json {
                    let _ = writeln!(
                        out,
                        "{}: {} ({} files, {} danger, {} caution, {} known publisher)",
                        p, v["verdict"].as_str().unwrap_or("?"),
                        report.scanned_files, report.danger_count,
                        report.caution_count, report.known_publisher_count
                    );
                    for f in &report.findings {
                        let _ = writeln!(out, "  [{}] {} {} {}", verdict_str(f.verdict), f.rule_id, f.reason_code, f.path);
                    }
                }
                results.push(v);
            }
            Err(e) => {
                had_error = true;
                if parsed.json_lines {
                    let _ = writeln!(out, "{}", serde_json::json!({"path": p, "error": e, "exit_code": EXIT_ERROR}));
                    let _ = out.flush();
                } else if !parsed.json {
                    eprintln!("{p}: error: {e}");
                } else {
                    results.push(serde_json::json!({"path": p, "error": e, "exit_code": EXIT_ERROR}));
                }
            }
        }
    }
    if parsed.json && !parsed.json_lines {
        let doc = serde_json::json!({
            "tool": "jagapc",
            "version": env!("CARGO_PKG_VERSION"),
            "exit_code": if had_error && worst == EXIT_CLEAN { EXIT_ERROR } else { worst },
            "results": results,
        });
        let _ = writeln!(out, "{doc}");
    }
    if had_error && worst == EXIT_CLEAN {
        EXIT_ERROR
    } else {
        worst
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_exit_codes() {
        let a = parse_args(&["C:\\a.exe".into(), "--json".into()]).unwrap();
        assert!(a.json && a.paths.len() == 1);
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["--nope".into()]).is_err());
        assert_eq!(exit_code_for(Verdict::Aman), 0);
        assert_eq!(exit_code_for(Verdict::HatiHati), 1);
        assert_eq!(exit_code_for(Verdict::Berbahaya), 2);
    }

    #[test]
    fn scan_clean_caution_danger() {
        let dir = std::env::temp_dir().join(format!("jagapc-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let scanner = Scanner::open(dir.join("data"));

        let clean = dir.join("notes.txt");
        std::fs::write(&clean, b"hello").unwrap();
        let r = scanner.scan(&clean).unwrap();
        assert_eq!(exit_code_for(scanner::worst_verdict(&r.findings)), 0);

        let unknown = dir.join("mystery-setup.exe");
        std::fs::write(&unknown, b"MZ fake").unwrap();
        let r = scanner.scan(&unknown).unwrap();
        assert_eq!(exit_code_for(scanner::worst_verdict(&r.findings)), 1);

        let danger = dir.join("invoice.pdf.exe");
        std::fs::write(&danger, b"MZ fake").unwrap();
        let r = scanner.scan(&danger).unwrap();
        assert_eq!(exit_code_for(scanner::worst_verdict(&r.findings)), 2);

        assert!(scanner.scan(&dir.join("nope.exe")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
