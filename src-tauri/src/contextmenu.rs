//! Windows Explorer context menu "Scan dengan JagaPC" — per-user
//! HKCU shell verbs for files and folders, no admin. Toggle in
//! Pengaturan (default on); synced on every launch like autostart.
//! The verb launches `JagaPC.exe --scan-path "%1"`; the single-instance
//! plugin forwards it to the running app, which scans the target.

use std::path::Path;

/// Registry keys (relative to HKCU) for the file and folder verbs.
#[cfg_attr(not(windows), allow(dead_code))]
pub const VERB_KEYS: [&str; 2] = [
    "Software\\Classes\\*\\shell\\JagaPCScan",
    "Software\\Classes\\Directory\\shell\\JagaPCScan",
];

#[cfg_attr(not(windows), allow(dead_code))]
pub fn verb_label(lang: &str) -> &'static str {
    if lang.starts_with("en") {
        "Scan with JagaPC"
    } else {
        "Scan dengan JagaPC"
    }
}

/// Command line stored in the verb's `command` subkey.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn verb_command(exe: &Path) -> String {
    format!("\"{}\" --scan-path \"%1\"", exe.to_string_lossy())
}

#[cfg(windows)]
pub fn set_context_menu(enabled: bool, lang: &str) -> std::io::Result<()> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        format!("{s}\0").encode_utf16().collect()
    }
    unsafe fn set_default(key: HKEY, value: &str) -> u32 {
        let v = wide(value);
        let bytes = std::slice::from_raw_parts(v.as_ptr() as *const u8, v.len() * 2);
        RegSetValueExW(key, std::ptr::null(), 0, REG_SZ, bytes.as_ptr(), bytes.len() as u32)
    }

    unsafe {
        for verb in VERB_KEYS {
            if !enabled {
                let _ = RegDeleteTreeW(HKEY_CURRENT_USER, wide(verb).as_ptr());
                continue;
            }
            let exe = std::env::current_exe()?;
            for (subkey, value) in [
                (verb.to_string(), verb_label(lang).to_string()),
                (format!("{verb}\\command"), verb_command(&exe)),
            ] {
                let mut key: HKEY = std::ptr::null_mut();
                let status = RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    wide(&subkey).as_ptr(),
                    0,
                    std::ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_SET_VALUE,
                    std::ptr::null(),
                    &mut key,
                    std::ptr::null_mut(),
                );
                if status != 0 {
                    return Err(std::io::Error::from_raw_os_error(status as i32));
                }
                let result = set_default(key, &value);
                RegCloseKey(key);
                if result != 0 {
                    return Err(std::io::Error::from_raw_os_error(result as i32));
                }
            }
            // Icon: the exe's own icon.
            let mut key: HKEY = std::ptr::null_mut();
            if RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(verb).as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            ) == 0
            {
                let icon = wide(&format!("{},0", exe.to_string_lossy()));
                let name = wide("Icon");
                let bytes = std::slice::from_raw_parts(icon.as_ptr() as *const u8, icon.len() * 2);
                let _ = RegSetValueExW(key, name.as_ptr(), 0, REG_SZ, bytes.as_ptr(), bytes.len() as u32);
                RegCloseKey(key);
            }
        }
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn set_context_menu(_enabled: bool, _lang: &str) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_and_label() {
        assert_eq!(
            verb_command(Path::new("C:\\Users\\Sir\\AppData\\Local\\JagaPC\\JagaPC.exe")),
            "\"C:\\Users\\Sir\\AppData\\Local\\JagaPC\\JagaPC.exe\" --scan-path \"%1\""
        );
        assert_eq!(verb_label("id"), "Scan dengan JagaPC");
        assert_eq!(verb_label("en"), "Scan with JagaPC");
        assert_eq!(VERB_KEYS.len(), 2);
    }
}
