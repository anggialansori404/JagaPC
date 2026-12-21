//! Removable-drive enumeration + insertion diffing.
//! Windows: GetLogicalDrives + GetDriveTypeW polling (no driver, no
//! admin). Non-Windows: empty stub so dev builds and tests run anywhere.

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemovableDrive {
    /// Root path, e.g. "E:\\" on Windows.
    pub path: String,
    /// Display label, e.g. "E:".
    pub label: String,
}

/// Drives present in `current` but not in `previous` = newly inserted.
/// Pure function; the polling loop in lib.rs feeds it snapshots.
pub fn new_drives(previous: &[RemovableDrive], current: &[RemovableDrive]) -> Vec<RemovableDrive> {
    current
        .iter()
        .filter(|d| !previous.iter().any(|p| p.path == d.path))
        .cloned()
        .collect()
}

#[cfg(windows)]
pub fn list_removable_drives() -> Vec<RemovableDrive> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_REMOVABLE;

    let mut drives = Vec::new();
    unsafe {
        let mask = GetLogicalDrives();
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = (b'A' + i as u8) as char;
            let root = format!("{letter}:\\");
            let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
            if GetDriveTypeW(wide.as_ptr()) == DRIVE_REMOVABLE {
                drives.push(RemovableDrive {
                    label: format!("{letter}:"),
                    path: root,
                });
            }
        }
    }
    drives
}

#[cfg(not(windows))]
pub fn list_removable_drives() -> Vec<RemovableDrive> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive(letter: &str) -> RemovableDrive {
        RemovableDrive {
            path: format!("{letter}:\\"),
            label: format!("{letter}:"),
        }
    }

    #[test]
    fn diff_detects_insertion_only() {
        let before = vec![drive("E")];
        let after = vec![drive("E"), drive("F")];
        assert_eq!(new_drives(&before, &after), vec![drive("F")]);
        // Removal is not an insertion.
        assert!(new_drives(&after, &before).is_empty());
        // No change -> nothing; first snapshot -> everything is new
        // (caller seeds with the initial list so boot doesn't prompt).
        assert!(new_drives(&before, &before).is_empty());
        assert_eq!(new_drives(&[], &before), before);
    }
}
