//! Autostart via the per-user registry Run key (HKCU, no admin).
//! Default ON: a resident second-layer guard that only runs when the
//! user remembers to open it protects nothing. The Pengaturan toggle
//! ("Jalan saat Windows nyala") removes/restores the value.

use std::io;
use std::path::Path;

/// Quoted command line stored in the Run value. `--hidden`: boot
/// launch runs silent in the tray, no window (Sir's order).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn autostart_command(exe: &Path) -> String {
    format!("\"{}\" --hidden", exe.to_string_lossy())
}

#[cfg(windows)]
pub fn set_autostart(enabled: bool) -> io::Result<()> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_SZ,
    };
    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
        .encode_utf16()
        .collect();
    let value_name: Vec<u16> = "JagaPC\0".encode_utf16().collect();
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut key,
        );
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let result = if enabled {
            let exe = std::env::current_exe()?;
            let cmd: Vec<u16> = format!("{}\0", autostart_command(&exe))
                .encode_utf16()
                .collect();
            let bytes = std::slice::from_raw_parts(
                cmd.as_ptr() as *const u8,
                cmd.len() * std::mem::size_of::<u16>(),
            );
            RegSetValueExW(
                key,
                value_name.as_ptr(),
                0,
                REG_SZ,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        } else {
            RegDeleteValueW(key, value_name.as_ptr())
        };
        RegCloseKey(key);
        // Deleting an absent value (2 = ERROR_FILE_NOT_FOUND) is fine.
        if result != 0 && (enabled || result != 2) {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn set_autostart(_enabled: bool) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_is_quoted() {
        assert_eq!(
            autostart_command(Path::new(
                "C:\\Users\\Sir\\AppData\\Local\\JagaPC\\JagaPC.exe"
            )),
            "\"C:\\Users\\Sir\\AppData\\Local\\JagaPC\\JagaPC.exe\" --hidden"
        );
    }
}
