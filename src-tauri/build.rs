fn main() {
    // OTA channel baked at build time (Sir's two-channel pattern):
    // CI main builds set JAGAPC_CHANNEL=debug, tagged releases build
    // "release". Anything else falls back to release.
    println!("cargo:rerun-if-env-changed=JAGAPC_CHANNEL");
    let channel = match std::env::var("JAGAPC_CHANNEL").as_deref() {
        Ok("debug") => "debug",
        _ => "release",
    };
    println!("cargo:rustc-env=JAGAPC_CHANNEL={channel}");
    tauri_build::build()
}
