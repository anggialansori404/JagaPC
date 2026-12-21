//! Publisher recognition via Authenticode (round-2 caution-noise fix,
//! Sir's real quick scan 21 Dec 2026: 63 caution rows, nearly all
//! legitimate signed installers — Firefox, Brave, AnyDesk, .msi).
//!
//! A valid Authenticode signature means Windows itself vouches the
//! file came from its publisher untampered, so it needs no "unknown
//! program" caution row. Tampered/invalid signatures get their own
//! caution reason. Unsigned files keep the honest unknown caution.
//! Verdicts are cached by SHA-256 in app data so rescans stay fast;
//! a changed file has a new hash and is verified again.

use crate::scanner::{PublisherCheck, PublisherVerdict};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE_MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedVerdict {
    /// "valid" | "invalid" | "unsigned"
    verdict: String,
    publisher: Option<String>,
    checked_at_unix: u64,
}

impl CachedVerdict {
    fn to_verdict(&self) -> PublisherVerdict {
        match self.verdict.as_str() {
            "valid" => PublisherVerdict::Valid {
                publisher: self.publisher.clone(),
            },
            "invalid" => PublisherVerdict::Invalid {
                publisher: self.publisher.clone(),
            },
            _ => PublisherVerdict::Unsigned,
        }
    }
    fn from_verdict(v: &PublisherVerdict) -> Self {
        let (verdict, publisher) = match v {
            PublisherVerdict::Valid { publisher } => ("valid", publisher.clone()),
            PublisherVerdict::Invalid { publisher } => ("invalid", publisher.clone()),
            PublisherVerdict::Unsigned => ("unsigned", None),
        };
        Self {
            verdict: verdict.into(),
            publisher,
            checked_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        }
    }
}

/// Authenticode checker with a SHA-256 verdict cache persisted in
/// app data (`publisher-cache.json`, atomic writes, corrupt file
/// falls back to an empty cache — never a crash).
pub struct CachedPublisherCheck {
    cache_path: PathBuf,
    cache: Mutex<HashMap<String, CachedVerdict>>,
}

impl CachedPublisherCheck {
    pub fn open(data_dir: &Path) -> Self {
        let cache_path = data_dir.join("publisher-cache.json");
        let cache = fs::read_to_string(&cache_path)
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, CachedVerdict>>(&s).ok())
            .unwrap_or_default();
        Self {
            cache_path,
            cache: Mutex::new(cache),
        }
    }

    fn save(&self, cache: &HashMap<String, CachedVerdict>) {
        if let Some(parent) = self.cache_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string(cache) {
            let tmp = self.cache_path.with_extension("json.tmp");
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, &self.cache_path);
            }
        }
    }
}

impl PublisherCheck for CachedPublisherCheck {
    fn check(&self, path: &Path, sha256: Option<&str>) -> PublisherVerdict {
        if let Some(sha) = sha256 {
            let key = sha.to_ascii_lowercase();
            if let Ok(cache) = self.cache.lock() {
                if let Some(hit) = cache.get(&key) {
                    return hit.to_verdict();
                }
            }
            let verdict = verify_authenticode(path);
            if let Ok(mut cache) = self.cache.lock() {
                if cache.len() >= CACHE_MAX_ENTRIES {
                    // Prune the oldest half rather than growing forever.
                    let mut by_age: Vec<(u64, String)> = cache
                        .iter()
                        .map(|(k, v)| (v.checked_at_unix, k.clone()))
                        .collect();
                    by_age.sort();
                    for (_, k) in by_age.into_iter().take(CACHE_MAX_ENTRIES / 2) {
                        cache.remove(&k);
                    }
                }
                cache.insert(key, CachedVerdict::from_verdict(&verdict));
                self.save(&cache);
            }
            verdict
        } else {
            verify_authenticode(path)
        }
    }
}

/// Verify a file's Authenticode signature. Windows: WinVerifyTrust
/// (no UI, no revocation fetch — offline-friendly) plus signer
/// subject extraction, best-effort. Elsewhere: Unsigned stub.
#[cfg(windows)]
pub fn verify_authenticode(path: &Path) -> PublisherVerdict {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::Cryptography::{
        CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE,
    };

    // HRESULTs that mean "no signature to verify" rather than a
    // broken one: TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN
    // (.hta and friends have no Authenticode subject form).
    const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003u32 as i32;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: std::ptr::null_mut(),
        pwszURLReference: std::ptr::null_mut(),
        dwProvFlags: 0,
        dwUIContext: 0,
        pSignatureSettings: std::ptr::null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };

    // Signer subject, best-effort, while state data is alive.
    let publisher = unsafe {
        let mut name: Option<String> = None;
        if !data.hWVTStateData.is_null() {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !prov.is_null() {
                let signer = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
                if !signer.is_null() && (*signer).csCertChain > 0 {
                    let cert = (*signer).pasCertChain;
                    if !cert.is_null() && !(*cert).pCert.is_null() {
                        let mut buf = [0u16; 256];
                        let len = CertGetNameStringW(
                            (*cert).pCert,
                            CERT_NAME_SIMPLE_DISPLAY_TYPE,
                            0,
                            std::ptr::null(),
                            buf.as_mut_ptr(),
                            buf.len() as u32,
                        );
                        if len > 1 {
                            let s = String::from_utf16_lossy(&buf[..(len as usize - 1)]);
                            let s = s.trim().to_string();
                            if !s.is_empty() {
                                name = Some(s);
                            }
                        }
                    }
                }
            }
        }
        name
    };

    // Always close the state data.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        );
    }

    match status {
        0 => PublisherVerdict::Valid { publisher },
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN => PublisherVerdict::Unsigned,
        // Signed but broken: tampered digest, untrusted/expired chain
        // without timestamp, revoked, etc. Distinct caution reason.
        _ => PublisherVerdict::Invalid { publisher },
    }
}

#[cfg(not(windows))]
pub fn verify_authenticode(_path: &Path) -> PublisherVerdict {
    PublisherVerdict::Unsigned
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "jagapc-publisher-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cache_roundtrip_by_hash() {
        let dir = temp_dir("cache");
        let checker = CachedPublisherCheck::open(&dir);
        // Seed a verdict directly (verify_authenticode is a stub off
        // Windows, so exercise the cache layer itself).
        {
            let mut cache = checker.cache.lock().unwrap();
            cache.insert(
                "abc123".into(),
                CachedVerdict::from_verdict(&PublisherVerdict::Valid {
                    publisher: Some("Mozilla Corporation".into()),
                }),
            );
            checker.save(&cache);
        }
        // Reopen: verdict survives, keyed by hash (case-insensitive).
        let reopened = CachedPublisherCheck::open(&dir);
        match reopened.check(Path::new("whatever.exe"), Some("ABC123")) {
            PublisherVerdict::Valid { publisher } => {
                assert_eq!(publisher.as_deref(), Some("Mozilla Corporation"));
            }
            other => panic!("expected Valid, got {other:?}"),
        }
        // Unknown hash falls through to verification (Unsigned stub
        // off Windows) and gets cached.
        assert_eq!(
            reopened.check(Path::new("nope.exe"), Some("def456")),
            PublisherVerdict::Unsigned
        );
        let again = CachedPublisherCheck::open(&dir);
        assert_eq!(
            again.check(Path::new("nope.exe"), Some("def456")),
            PublisherVerdict::Unsigned
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_corrupt_file_falls_back_empty() {
        let dir = temp_dir("corrupt");
        fs::write(dir.join("publisher-cache.json"), "{not json").unwrap();
        let checker = CachedPublisherCheck::open(&dir);
        assert_eq!(
            checker.check(Path::new("x.exe"), Some("00")),
            PublisherVerdict::Unsigned
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
