//! Signature pack: download, verify, and load the signed hash pack
//! published by .github/workflows/sigpack.yml as a rolling GitHub
//! Release (tag `sigpack`). Pack format is produced by
//! scripts/build_sigpack.py:
//!   manifest.json  version/date/counts + SHA-256 of hashes.bin
//!   hashes.bin     "JGP1" + per-algorithm sorted raw hash sections
//!   manifest.sig   base64 ed25519 signature over manifest + hashes
//!
//! Unsigned dev packs (built before SIGPACK_SIGNING_KEY was added as a
//! repo secret) are accepted but reported as signed=false so the UI
//! labels them honestly. A pack claiming signed=true must verify
//! against the embedded public key or it is rejected.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// ed25519 public key for pack signing. Private seed lives only in the
/// SIGPACK_SIGNING_KEY GitHub Actions secret — never in this repo.
pub const SIGPACK_PUBKEY_HEX: &str =
    "d94fa69835583f68dd5455adeb92ad35d5bb454ed15c3c693010b991b7d216a5";

pub const PACK_BASE_URL: &str =
    "https://github.com/anggialansori404/JagaPC/releases/download/sigpack";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackManifest {
    pub format: u32,
    pub version: String,
    pub created_at_unix: u64,
    pub counts: PackCounts,
    #[serde(default)]
    pub own_signatures: u64,
    pub hashes_sha256: String,
    pub hashes_size: u64,
    pub signed: bool,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct PackCounts {
    pub md5: u64,
    pub sha1: u64,
    pub sha256: u64,
    pub total: u64,
}

/// What the UI shows about the installed pack.
#[derive(Debug, Clone, Serialize)]
pub struct PackInfo {
    pub installed: bool,
    pub version: Option<String>,
    pub created_at_unix: Option<u64>,
    pub total: u64,
    pub signed: bool,
    /// Older than 7 days (drives the Perlu Perhatian reason).
    pub stale: bool,
}

impl PackInfo {
    pub fn builtin() -> Self {
        Self {
            installed: false,
            version: None,
            created_at_unix: None,
            total: 0,
            signed: false,
            stale: false,
        }
    }
}

/// Sorted hash sets loaded from hashes.bin; binary-searched per file.
#[derive(Debug, Default)]
pub struct PackHashes {
    pub md5: Vec<[u8; 16]>,
    pub sha1: Vec<[u8; 20]>,
    pub sha256: Vec<[u8; 32]>,
}

impl PackHashes {
    pub fn total(&self) -> u64 {
        (self.md5.len() + self.sha1.len() + self.sha256.len()) as u64
    }
    pub fn contains_md5(&self, h: &[u8; 16]) -> bool {
        self.md5.binary_search(h).is_ok()
    }
    pub fn contains_sha1(&self, h: &[u8; 20]) -> bool {
        self.sha1.binary_search(h).is_ok()
    }
    pub fn contains_sha256(&self, h: &[u8; 32]) -> bool {
        self.sha256.binary_search(h).is_ok()
    }
}

pub fn parse_hashes_bin(data: &[u8]) -> io::Result<PackHashes> {
    fn bad(msg: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
    }
    if data.len() < 4 || &data[..4] != b"JGP1" {
        return Err(bad("hashes.bin: bad magic"));
    }
    let mut pos = 4usize;
    let mut out = PackHashes::default();
    while pos < data.len() {
        if pos + 5 > data.len() {
            return Err(bad("hashes.bin: truncated section header"));
        }
        let algo = data[pos];
        let count = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        pos += 5;
        let width = match algo {
            1 => 16,
            2 => 20,
            3 => 32,
            _ => return Err(bad("hashes.bin: unknown algorithm")),
        };
        let bytes = count.checked_mul(width).ok_or_else(|| bad("overflow"))?;
        if pos + bytes > data.len() {
            return Err(bad("hashes.bin: truncated section"));
        }
        let section = &data[pos..pos + bytes];
        match algo {
            1 => out.md5 = section.as_chunks::<16>().0.to_vec(),
            2 => out.sha1 = section.as_chunks::<20>().0.to_vec(),
            _ => {
                out.sha256 = section.as_chunks::<32>().0.to_vec()
            }
        }
        pos += bytes;
    }
    // Sections must be sorted for binary search; reject a corrupt pack
    // instead of silently missing detections.
    if !out.md5.windows(2).all(|w| w[0] <= w[1])
        || !out.sha1.windows(2).all(|w| w[0] <= w[1])
        || !out.sha256.windows(2).all(|w| w[0] <= w[1])
    {
        return Err(bad("hashes.bin: section not sorted"));
    }
    Ok(out)
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn verify_signature(
    manifest_bytes: &[u8],
    hashes_bin: &[u8],
    sig_b64: &str,
    pubkey_hex: &str,
) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Some(pub_bytes) = hex_bytes(pubkey_hex) else {
        return false;
    };
    let Ok(pub_arr) = <[u8; 32]>::try_from(pub_bytes.as_slice()) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&pub_arr) else {
        return false;
    };
    let Ok(sig_bytes) = B64.decode(sig_b64.trim()) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_arr);
    let mut message = b"JagaPC-sigpack-v1\n".to_vec();
    message.extend_from_slice(manifest_bytes);
    message.push(b'\n');
    message.extend_from_slice(format!("{:x}", Sha256::digest(hashes_bin)).as_bytes());
    key.verify(&message, &signature).is_ok()
}

/// Validate a downloaded/staged pack trio. Returns parsed hashes.
pub fn validate_pack(
    manifest_bytes: &[u8],
    hashes_bin: &[u8],
    sig_b64: Option<&str>,
) -> io::Result<(PackManifest, PackHashes)> {
    fn bad(msg: String) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }
    let manifest: PackManifest =
        serde_json::from_slice(manifest_bytes).map_err(|e| bad(e.to_string()))?;
    if manifest.format != 1 {
        return Err(bad(format!("unsupported pack format {}", manifest.format)));
    }
    if hashes_bin.len() as u64 != manifest.hashes_size {
        return Err(bad("hashes.bin size does not match manifest".into()));
    }
    let digest = format!("{:x}", Sha256::digest(hashes_bin));
    if digest != manifest.hashes_sha256.to_ascii_lowercase() {
        return Err(bad("hashes.bin SHA-256 does not match manifest".into()));
    }
    if manifest.signed {
        let sig = sig_b64.ok_or_else(|| bad("signed pack but manifest.sig missing".into()))?;
        if !verify_signature(manifest_bytes, hashes_bin, sig, SIGPACK_PUBKEY_HEX) {
            return Err(bad("pack signature verification failed".into()));
        }
    }
    let hashes = parse_hashes_bin(hashes_bin)?;
    if hashes.total() != manifest.counts.total {
        return Err(bad("hash count does not match manifest".into()));
    }
    Ok((manifest, hashes))
}

pub fn pack_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("sigpack")
}

/// Load the installed pack, if present and valid.
pub fn load_installed(data_dir: &Path) -> Option<(PackManifest, PackHashes)> {
    let dir = pack_dir(data_dir);
    let manifest_bytes = fs::read(dir.join("manifest.json")).ok()?;
    let hashes_bin = fs::read(dir.join("hashes.bin")).ok()?;
    let sig = fs::read_to_string(dir.join("manifest.sig")).ok();
    validate_pack(&manifest_bytes, &hashes_bin, sig.as_deref()).ok()
}

pub fn pack_info(data_dir: &Path, now_unix: u64) -> PackInfo {
    match load_installed(data_dir) {
        Some((manifest, _)) => PackInfo {
            installed: true,
            stale: now_unix.saturating_sub(manifest.created_at_unix) > 7 * 24 * 3600,
            version: Some(manifest.version),
            created_at_unix: Some(manifest.created_at_unix),
            total: manifest.counts.total,
            signed: manifest.signed,
        },
        None => PackInfo::builtin(),
    }
}

fn http_get(url: &str, progress: &mut dyn FnMut(u64, Option<u64>)) -> io::Result<Vec<u8>> {
    let resp = ureq::get(url)
        .set("User-Agent", "JagaPC/0.5 (+https://github.com/anggialansori404/JagaPC)")
        .call()
        .map_err(|e| io::Error::other(e.to_string()))?;
    let total: Option<u64> = resp
        .header("Content-Length")
        .and_then(|v| v.parse().ok());
    let mut reader = resp.into_reader();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        progress(buf.len() as u64, total);
    }
    Ok(buf)
}

/// Download the rolling pack release, verify, and atomically install.
/// Progress reports hashes.bin bytes (the big file).
pub fn download_and_install(
    data_dir: &Path,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> io::Result<PackManifest> {
    let manifest_bytes = http_get(&format!("{PACK_BASE_URL}/manifest.json"), &mut |_, _| {})?;
    let manifest: PackManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let hashes_bin = http_get(&format!("{PACK_BASE_URL}/hashes.bin"), progress)?;
    let sig = if manifest.signed {
        Some(String::from_utf8_lossy(&http_get(
            &format!("{PACK_BASE_URL}/manifest.sig"),
            &mut |_, _| {},
        )?)
        .into_owned())
    } else {
        None
    };
    // Verify before touching the installed pack.
    let (manifest, _hashes) = validate_pack(&manifest_bytes, &hashes_bin, sig.as_deref())?;

    let dir = pack_dir(data_dir);
    let staging = data_dir.join("sigpack-staging");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    fs::write(staging.join("manifest.json"), &manifest_bytes)?;
    fs::write(staging.join("hashes.bin"), &hashes_bin)?;
    if let Some(sig) = &sig {
        fs::write(staging.join("manifest.sig"), sig)?;
    }
    // Swap directories; keep the old pack until the new one is in place.
    let backup = data_dir.join("sigpack-old");
    let _ = fs::remove_dir_all(&backup);
    if dir.exists() {
        fs::rename(&dir, &backup)?;
    }
    match fs::rename(&staging, &dir) {
        Ok(()) => {
            let _ = fs::remove_dir_all(&backup);
            Ok(manifest)
        }
        Err(e) => {
            if backup.exists() {
                let _ = fs::rename(&backup, &dir);
            }
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn sample_hashes_bin() -> Vec<u8> {
        let mut out = b"JGP1".to_vec();
        let md5: [[u8; 16]; 2] = [[1u8; 16], [2u8; 16]];
        out.push(1);
        out.extend_from_slice(&(md5.len() as u32).to_le_bytes());
        for h in md5 {
            out.extend_from_slice(&h);
        }
        out.push(3);
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&[7u8; 32]);
        out
    }

    fn sample_manifest(hashes_bin: &[u8], signed: bool) -> Vec<u8> {
        serde_json::json!({
            "format": 1,
            "version": "2026.12.21-1",
            "created_at_unix": 1_797_000_000u64,
            "counts": {"md5": 2, "sha1": 0, "sha256": 1, "total": 3},
            "own_signatures": 0,
            "hashes_sha256": format!("{:x}", Sha256::digest(hashes_bin)),
            "hashes_size": hashes_bin.len(),
            "signed": signed,
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn parse_and_match_hashes() {
        let parsed = parse_hashes_bin(&sample_hashes_bin()).unwrap();
        assert_eq!(parsed.total(), 3);
        assert!(parsed.contains_md5(&[1u8; 16]));
        assert!(!parsed.contains_md5(&[3u8; 16]));
        assert!(parsed.contains_sha256(&[7u8; 32]));
        assert!(parse_hashes_bin(b"NOPE").is_err());
    }

    #[test]
    fn unsigned_pack_validates_but_tamper_fails() {
        let bin = sample_hashes_bin();
        let manifest = sample_manifest(&bin, false);
        let (m, hashes) = validate_pack(&manifest, &bin, None).unwrap();
        assert!(!m.signed);
        assert_eq!(hashes.total(), 3);
        let mut tampered = bin.clone();
        tampered[10] ^= 0xff;
        assert!(validate_pack(&manifest, &tampered, None).is_err());
    }

    #[test]
    fn signature_roundtrip_and_rejection() {
        let bin = sample_hashes_bin();
        let manifest = sample_manifest(&bin, true);
        let signing = SigningKey::from_bytes(&[42u8; 32]);
        let pub_hex: String = signing
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut message = b"JagaPC-sigpack-v1\n".to_vec();
        message.extend_from_slice(&manifest);
        message.push(b'\n');
        message.extend_from_slice(format!("{:x}", Sha256::digest(&bin)).as_bytes());
        let sig = B64.encode(signing.sign(&message).to_bytes());
        assert!(verify_signature(&manifest, &bin, &sig, &pub_hex));
        // Wrong key / tampered manifest must not verify.
        assert!(!verify_signature(&manifest, &bin, &sig, SIGPACK_PUBKEY_HEX));
        let mut bad = manifest.clone();
        bad[20] ^= 1;
        assert!(!verify_signature(&bad, &bin, &sig, &pub_hex));
        // Signed pack without a signature is rejected by validate_pack.
        assert!(validate_pack(&manifest, &bin, None).is_err());
    }
}
