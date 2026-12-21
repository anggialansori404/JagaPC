//! Phase 5 app OTA: two signer-matched channels (Sir's standing OTA
//! pattern). A debug build only ever updates from the rolling `debug`
//! prerelease; a release build only from versioned `v*` releases.
//! Both channels sign with the SAME updater keypair, so the public
//! key embedded in the app verifies either channel — the channel
//! split is about which builds you receive, never about trust.
//!
//! The channel is baked in at build time (build.rs reads
//! JAGAPC_CHANNEL, default "release") so an installed build cannot be
//! switched to the other channel from settings.

use serde::Deserialize;

/// "debug" | "release", baked by build.rs from JAGAPC_CHANNEL.
pub const CHANNEL: &str = env!("JAGAPC_CHANNEL");

#[allow(dead_code)] // channel identity for UI/debug tooling
pub fn is_debug_channel() -> bool {
    CHANNEL == "debug"
}

/// Updater manifest endpoint for this build's channel.
/// Release uses GitHub's "latest" (which skips prereleases, so the
/// debug prerelease can never hijack release users); debug pins the
/// rolling `debug` tag directly.
pub fn endpoint_for(channel: &str) -> &'static str {
    match channel {
        "debug" => {
            "https://github.com/anggialansori404/JagaPC/releases/download/debug/latest.json"
        }
        _ => "https://github.com/anggialansori404/JagaPC/releases/latest/download/latest.json",
    }
}

pub fn endpoint() -> &'static str {
    endpoint_for(CHANNEL)
}

/// Tauri updater manifest (latest.json) shape, parsed here for tests
/// and for the release pipeline contract. The actual check/download
/// runs through tauri-plugin-updater, which verifies the minisign
/// signature against the embedded public key before installing.
// Parsed/validated in tests + pipeline contract; the plugin does the
// live parse. Kept so manifest shape changes break tests, not users.
#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct LatestManifest {
    pub version: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub pub_date: Option<String>,
    pub platforms: std::collections::HashMap<String, PlatformEntry>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct PlatformEntry {
    pub signature: String,
    pub url: String,
}

#[allow(dead_code)]
pub fn parse_latest_json(text: &str) -> Result<LatestManifest, String> {
    let manifest: LatestManifest =
        serde_json::from_str(text).map_err(|e| format!("latest.json: {e}"))?;
    if manifest.version.trim().is_empty() {
        return Err("latest.json: empty version".into());
    }
    let win = manifest
        .platforms
        .get("windows-x86_64")
        .ok_or("latest.json: no windows-x86_64 platform")?;
    if win.signature.trim().is_empty() || !win.url.starts_with("https://") {
        return Err("latest.json: windows entry missing signature/https url".into());
    }
    Ok(manifest)
}

/// Semver-ish compare including prerelease tags, enough for our two
/// schemes: release "0.6.0" and debug "0.6.0-debug.123" (run number
/// increases every main push, so debug-to-debug always moves forward;
/// a version bump to 0.7.0-debug.5 still beats 0.6.0-debug.999).
#[allow(dead_code)]
pub fn is_newer(candidate: &str, current: &str) -> bool {
    fn parse(v: &str) -> (Vec<u64>, Vec<String>) {
        let v = v.trim().trim_start_matches('v');
        let (core, pre) = match v.split_once('-') {
            Some((c, p)) => (c, p.split('+').next().unwrap_or("")),
            None => (v.split('+').next().unwrap_or(v), ""),
        };
        let nums = core
            .split('.')
            .map(|n| n.parse::<u64>().unwrap_or(0))
            .collect();
        let pre_parts = if pre.is_empty() {
            Vec::new()
        } else {
            pre.split('.').map(|s| s.to_string()).collect()
        };
        (nums, pre_parts)
    }
    let (a_nums, a_pre) = parse(candidate);
    let (b_nums, b_pre) = parse(current);
    for i in 0..3 {
        let a = a_nums.get(i).copied().unwrap_or(0);
        let b = b_nums.get(i).copied().unwrap_or(0);
        if a != b {
            return a > b;
        }
    }
    // Same core: a release beats any prerelease of itself.
    match (a_pre.is_empty(), b_pre.is_empty()) {
        (true, false) => true,
        (false, true) => false,
        (true, true) => false,
        (false, false) => {
            for (a, b) in a_pre.iter().zip(b_pre.iter()) {
                match (a.parse::<u64>(), b.parse::<u64>()) {
                    (Ok(x), Ok(y)) if x != y => return x > y,
                    (Ok(_), Err(_)) => return false, // numeric < alphanumeric
                    (Err(_), Ok(_)) => return true,
                    _ if a != b => return a > b,
                    _ => {}
                }
            }
            a_pre.len() > b_pre.len()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_endpoints_are_separate() {
        assert!(endpoint_for("debug").contains("/download/debug/latest.json"));
        assert!(endpoint_for("release").contains("/latest/download/latest.json"));
        assert_eq!(endpoint_for("anything-else"), endpoint_for("release"));
    }

    #[test]
    fn manifest_parse_and_validation() {
        let ok = r#"{
            "version": "0.6.0",
            "notes": "Download watcher",
            "pub_date": "2026-12-21T06:00:00Z",
            "platforms": {
                "windows-x86_64": {
                    "signature": "dW50cnVzdGVk...",
                    "url": "https://github.com/anggialansori404/JagaPC/releases/download/v0.6.0/JagaPC_0.6.0_x64-setup.exe"
                }
            }
        }"#;
        let m = parse_latest_json(ok).unwrap();
        assert_eq!(m.version, "0.6.0");
        assert!(m.platforms.contains_key("windows-x86_64"));

        // Missing windows platform / empty signature / http url / junk.
        assert!(parse_latest_json(r#"{"version":"1","platforms":{}}"#).is_err());
        assert!(parse_latest_json(
            r#"{"version":"1","platforms":{"windows-x86_64":{"signature":"","url":"https://x/y.exe"}}}"#
        )
        .is_err());
        assert!(parse_latest_json(
            r#"{"version":"1","platforms":{"windows-x86_64":{"signature":"s","url":"http://x/y.exe"}}}"#
        )
        .is_err());
        assert!(parse_latest_json("not json").is_err());
    }

    #[test]
    fn version_compare_release_and_debug() {
        assert!(is_newer("0.6.0", "0.5.0"));
        assert!(!is_newer("0.5.0", "0.6.0"));
        assert!(!is_newer("0.6.0", "0.6.0"));
        assert!(is_newer("v0.6.1", "0.6.0"));
        // Debug channel: run number moves forward.
        assert!(is_newer("0.6.0-debug.124", "0.6.0-debug.123"));
        assert!(!is_newer("0.6.0-debug.123", "0.6.0-debug.124"));
        // Version bump beats any debug run of the older version.
        assert!(is_newer("0.7.0-debug.5", "0.6.0-debug.999"));
        // Release beats its own prereleases.
        assert!(is_newer("0.6.0", "0.6.0-debug.999"));
        assert!(!is_newer("0.6.0-debug.999", "0.6.0"));
    }
}
