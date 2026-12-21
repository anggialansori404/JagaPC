//! Parallel ranged download with resume (Phase 6: Sir reported the
//! ~50 MB ClamAV zip crawling on a single connection).
//!
//! Probe with HEAD; if the server advertises Accept-Ranges and the
//! file is big enough, split into 8 range chunks downloaded in
//! parallel threads, each chunk resumable from its `.partN` file.
//! Falls back to a single resumable stream otherwise. Callers verify
//! the result exactly as before (zip structure / pack signature) —
//! this module only moves bytes faster.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const CHUNKS: u64 = 8;
const PARALLEL_MIN_BYTES: u64 = 8 * 1024 * 1024;
const UA: &str = "JagaPC/0.6 (+https://github.com/anggialansori404/JagaPC)";

#[derive(Debug, Clone, Copy)]
pub struct DownloadProgress {
    pub done: u64,
    pub total: Option<u64>,
    pub speed_bps: u64,
    pub eta_secs: Option<u64>,
    /// Parallel connections in use (1 = single stream fallback).
    pub connections: u64,
}

impl DownloadProgress {
    pub fn percent(&self) -> Option<u64> {
        self.total.and_then(|t| (self.done * 100).checked_div(t))
    }
}

/// Inclusive byte ranges covering `total` in `chunks` parts.
pub fn chunk_ranges(total: u64, chunks: u64) -> Vec<(u64, u64)> {
    if total == 0 || chunks == 0 {
        return Vec::new();
    }
    let size = total.div_ceil(chunks);
    let mut out = Vec::new();
    let mut start = 0;
    while start < total {
        let end = (start + size - 1).min(total - 1);
        out.push((start, end));
        start = end + 1;
    }
    out
}

fn progress_of(done: u64, total: Option<u64>, started: Instant, initial: u64, connections: u64) -> DownloadProgress {
    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    let speed = ((done.saturating_sub(initial)) as f64 / elapsed) as u64;
    let eta = match (total, speed) {
        (Some(t), s) if s > 0 && t > done => Some((t - done) / s),
        (Some(t), _) if t <= done => Some(0),
        _ => None,
    };
    DownloadProgress {
        done,
        total,
        speed_bps: speed,
        eta_secs: eta,
        connections,
    }
}

fn part_path(dest: &Path, idx: usize) -> PathBuf {
    dest.with_extension(format!("part{idx}"))
}

fn file_len(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// Download `url` to `dest`, resuming partial chunks when present.
/// Progress fires roughly every 250 ms plus once at completion.
pub fn download(
    url: &str,
    dest: &Path,
    progress: &mut dyn FnMut(DownloadProgress),
) -> io::Result<()> {
    // Probe with a 1-byte range GET, NOT HEAD: clamav.net 302s to a
    // presigned S3 URL signed for GET only, so HEAD lands on S3 as
    // 403 and the old HEAD probe silently fell back to one stream
    // (Sir's slow engine download). Range GET returns 206 +
    // Content-Range with the true total.
    let (total, ranges_ok) = probe_range(url);

    match total {
        Some(total) if ranges_ok && total >= PARALLEL_MIN_BYTES => {
            download_parallel(url, dest, total, progress)
        }
        _ => download_single(url, dest, total, progress),
    }
}

/// (total, ranges_ok) from a `Range: bytes=0-0` GET; HEAD fallback
/// for servers that refuse ranged probes but answer HEAD honestly.
fn probe_range(url: &str) -> (Option<u64>, bool) {
    if let Ok(resp) = ureq::get(url)
        .set("User-Agent", UA)
        .set("Range", "bytes=0-0")
        .call()
    {
        if resp.status() == 206 {
            let total = resp
                .header("Content-Range")
                .and_then(|v| v.rsplit('/').next())
                .and_then(|v| v.trim().parse::<u64>().ok());
            return (total, total.is_some());
        }
        // 200: ranges ignored; length still useful for single stream.
        let total = resp
            .header("Content-Length")
            .and_then(|v| v.parse::<u64>().ok());
        return (total, false);
    }
    match ureq::head(url).set("User-Agent", UA).call() {
        Ok(resp) => {
            let total = resp
                .header("Content-Length")
                .and_then(|v| v.parse::<u64>().ok());
            let ranges = resp
                .header("Accept-Ranges")
                .map(|v| v.to_ascii_lowercase().contains("bytes"))
                .unwrap_or(false);
            (total, ranges)
        }
        Err(_) => (None, false),
    }
}

fn download_parallel(
    url: &str,
    dest: &Path,
    total: u64,
    progress: &mut dyn FnMut(DownloadProgress),
) -> io::Result<()> {
    let ranges = chunk_ranges(total, CHUNKS);
    let done = AtomicU64::new(0);
    let finished = AtomicBool::new(false);
    let started = Instant::now();
    // Bytes already on disk from a previous attempt count as done.
    let initial: u64 = ranges
        .iter()
        .enumerate()
        .map(|(i, (s, e))| file_len(&part_path(dest, i)).min(e - s + 1))
        .sum();
    done.store(initial, Ordering::Relaxed);

    let result: io::Result<()> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (i, (start, end)) in ranges.iter().enumerate() {
            let (start, end) = (*start, *end);
            let part = part_path(dest, i);
            let done_ref = &done;
            handles.push(scope.spawn(move || -> io::Result<()> {
                let want = end - start + 1;
                let have = file_len(&part).min(want);
                if have >= want {
                    return Ok(());
                }
                let resp = ureq::get(url)
                    .set("User-Agent", UA)
                    .set("Range", &format!("bytes={}-{}", start + have, end))
                    .call()
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if resp.status() != 206 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("range request refused: HTTP {}", resp.status()),
                    ));
                }
                let mut reader = resp.into_reader();
                let mut file = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&part)?;
                let mut buf = vec![0u8; 512 * 1024];
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    file.write_all(&buf[..n])?;
                    done_ref.fetch_add(n as u64, Ordering::Relaxed);
                }
                if file_len(&part) != want {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "chunk incomplete (kept for resume)",
                    ));
                }
                Ok(())
            }));
        }
        // Report progress while workers run.
        while !finished.load(Ordering::Relaxed) {
            progress(progress_of(
                done.load(Ordering::Relaxed),
                Some(total),
                started,
                initial,
                ranges.len() as u64,
            ));
            if handles.iter().all(|h| h.is_finished()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        for h in handles {
            h.join()
                .map_err(|_| io::Error::other("download thread panicked"))??;
        }
        Ok(())
    });
    finished.store(true, Ordering::Relaxed);
    result?;

    // Assemble chunks in order, verify size, drop parts.
    {
        let mut out = fs::File::create(dest)?;
        for i in 0..ranges.len() {
            let part = part_path(dest, i);
            let mut f = fs::File::open(&part)?;
            io::copy(&mut f, &mut out)?;
        }
    }
    if file_len(dest) != total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "assembled download size mismatch",
        ));
    }
    for i in 0..ranges.len() {
        let _ = fs::remove_file(part_path(dest, i));
    }
    progress(progress_of(total, Some(total), started, initial, ranges.len() as u64));
    Ok(())
}

fn download_single(
    url: &str,
    dest: &Path,
    total: Option<u64>,
    progress: &mut dyn FnMut(DownloadProgress),
) -> io::Result<()> {
    // Resume into dest.part, rename on completion.
    let part = dest.with_extension("part");
    let have = file_len(&part);
    let mut req = ureq::get(url).set("User-Agent", UA);
    if have > 0 {
        req = req.set("Range", &format!("bytes={have}-"));
    }
    let resp = req
        .call()
        .map_err(|e| io::Error::other(e.to_string()))?;
    let resumed = have > 0 && resp.status() == 206;
    let total = total.or_else(|| {
        resp.header("Content-Length")
            .and_then(|v| v.parse::<u64>().ok())
            .map(|n| if resumed { n + have } else { n })
    });
    let mut reader = resp.into_reader();
    let mut file = if resumed {
        fs::OpenOptions::new().append(true).open(&part)?
    } else {
        fs::File::create(&part)?
    };
    let started = Instant::now();
    let initial = if resumed { have } else { 0 };
    let mut done = initial;
    let mut buf = vec![0u8; 512 * 1024];
    let mut last = Instant::now();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n])?;
        done += n as u64;
        if last.elapsed() >= Duration::from_millis(250) {
            last = Instant::now();
            progress(progress_of(done, total, started, initial, 1));
        }
    }
    drop(file);
    if let Some(t) = total {
        if done != t {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "download incomplete (kept for resume)",
            ));
        }
    }
    fs::rename(&part, dest)?;
    progress(progress_of(done, total, started, initial, 1));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_ranges_cover_exactly() {
        let r = chunk_ranges(100, 6);
        assert_eq!(r.first().unwrap().0, 0);
        assert_eq!(r.last().unwrap().1, 99);
        for w in r.windows(2) {
            assert_eq!(w[0].1 + 1, w[1].0);
        }
        assert_eq!(chunk_ranges(10, 6).len(), 5); // ceil chunking
        assert!(chunk_ranges(0, 6).is_empty());
    }

    #[test]
    fn progress_speed_and_eta() {
        let p = progress_of(50, Some(150), Instant::now(), 0, 8);
        assert_eq!(p.percent(), Some(33));
        let done = progress_of(150, Some(150), Instant::now(), 0, 1);
        assert_eq!(done.eta_secs, Some(0));
    }
}
