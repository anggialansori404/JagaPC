//! Removable-drive enumeration, insertion diffing, and safe eject.
//! Windows: GetLogicalDrives + GetDriveTypeW polling (no driver, no
//! admin). Safe eject asks Windows to remove the device properly
//! (SetupAPI + CM_Request_Device_Eject on the parent USB device,
//! the same path as "Safely Remove Hardware"), with a volume
//! lock + dismount + eject-media fallback. Non-Windows: empty
//! enumeration stub and an "unsupported" eject result, so dev
//! builds and tests run anywhere.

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

// ---------------------------------------------------------------------
// Safe eject: result vocabulary shared with the frontend, which maps
// each status to plain language (id/en). `detail` carries raw codes
// for beta reports; it is never the user-facing explanation.
// ---------------------------------------------------------------------

// Statuses produced only by the Windows eject path carry
// cfg_attr(not(windows), allow(dead_code)): the vocabulary and the
// pure mapping helpers below are shared so tests exercise them on
// every platform, even where no eject can actually run.
pub const EJECTED: &str = "ejected";
#[cfg_attr(not(windows), allow(dead_code))]
pub const IN_USE: &str = "in_use";
#[cfg_attr(not(windows), allow(dead_code))]
pub const REFUSED: &str = "refused";
#[cfg_attr(not(windows), allow(dead_code))]
pub const NOT_FOUND: &str = "not_found";
#[cfg_attr(not(windows), allow(dead_code))]
pub const NOT_REMOVABLE: &str = "not_removable";
/// Only produced off Windows; kept in the shared vocabulary so the
/// frontend mapping is identical on every platform.
#[cfg_attr(windows, allow(dead_code))]
pub const UNSUPPORTED: &str = "unsupported";
pub const BUSY: &str = "busy";
pub const INVALID: &str = "invalid";
pub const FAILED: &str = "failed";

#[derive(Debug, Clone, Serialize)]
pub struct EjectResult {
    /// Display label, e.g. "E:" (echoes the input when unparseable).
    pub drive: String,
    /// One of the status constants above.
    pub status: String,
    /// Raw OS codes for debugging, when available.
    pub detail: Option<String>,
}

impl EjectResult {
    pub fn new(letter: char, status: &str, detail: Option<String>) -> Self {
        Self {
            drive: format!("{letter}:"),
            status: status.to_string(),
            detail,
        }
    }
}

/// Parse a drive designator into its letter. Only root forms are
/// accepted ("E", "E:", "E:\\", "E:/", "\\\\?\\E:\\") — a subfolder
/// path, UNC path, or anything else is rejected so eject can never
/// be aimed at something that is not a drive root.
pub fn parse_drive_letter(input: &str) -> Option<char> {
    let s = input.trim();
    let s = s.strip_prefix(r"\\?\").unwrap_or(s);
    let mut chars = s.chars();
    let letter = chars.next()?.to_ascii_uppercase();
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    match chars.as_str() {
        "" | ":" | ":\\" | ":/" => Some(letter),
        _ => None,
    }
}

// CONFIGRET values returned by CM_Request_Device_Eject (cfgmgr32).
#[cfg_attr(not(windows), allow(dead_code))]
const CR_SUCCESS: u32 = 0x0000_0000;
#[cfg_attr(not(windows), allow(dead_code))]
const CR_NO_SUCH_DEVNODE: u32 = 0x0000_000D;
#[cfg_attr(not(windows), allow(dead_code))]
const CR_REMOVE_VETOED: u32 = 0x0000_0017;
#[cfg_attr(not(windows), allow(dead_code))]
const CR_QUERY_VETOED: u32 = 0x0000_002A;
#[cfg_attr(not(windows), allow(dead_code))]
const CR_ACCESS_DENIED: u32 = 0x0000_0033;
#[cfg_attr(not(windows), allow(dead_code))]
const CR_DEVICE_NOT_THERE: u32 = 0x0000_0024;

// PNP_VETO_TYPE values filled in when an eject is vetoed.
#[cfg_attr(not(windows), allow(dead_code))]
const VETO_PENDING_CLOSE: u32 = 2;
#[cfg_attr(not(windows), allow(dead_code))]
const VETO_WINDOWS_APP: u32 = 3;
#[cfg_attr(not(windows), allow(dead_code))]
const VETO_WINDOWS_SERVICE: u32 = 4;
#[cfg_attr(not(windows), allow(dead_code))]
const VETO_OUTSTANDING_OPEN: u32 = 5;

/// Map a CM_Request_Device_Eject result (+ veto type) to a status.
/// A veto because something still holds the drive open is "in_use"
/// (the user can fix it by closing files); other vetoes are a plain
/// refusal by Windows.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn map_cm_result(ret: u32, veto_type: u32) -> &'static str {
    match ret {
        CR_SUCCESS => EJECTED,
        CR_REMOVE_VETOED | CR_QUERY_VETOED => match veto_type {
            VETO_PENDING_CLOSE | VETO_WINDOWS_APP | VETO_WINDOWS_SERVICE
            | VETO_OUTSTANDING_OPEN => IN_USE,
            _ => REFUSED,
        },
        CR_NO_SUCH_DEVNODE | CR_DEVICE_NOT_THERE => NOT_FOUND,
        CR_ACCESS_DENIED => REFUSED,
        _ => FAILED,
    }
}

/// Map a Win32 error code (GetLastError) to a status.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn map_win32_error(code: u32) -> &'static str {
    match code {
        // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND / ERROR_NOT_READY
        // / ERROR_DEVICE_NOT_CONNECTED: the drive is already gone.
        2 | 3 | 21 | 1167 => NOT_FOUND,
        // ERROR_ACCESS_DENIED
        5 => REFUSED,
        // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION: open files.
        32 | 33 => IN_USE,
        _ => FAILED,
    }
}

/// Whether the volume lock + dismount fallback is worth trying after
/// the device-eject path did not succeed. The fallback still refuses
/// to yank a volume with open files (the lock fails then), so it is
/// safe to attempt after a veto; it is pointless when the drive is
/// gone, not removable, or the request itself was invalid.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn should_try_volume_fallback(status: &str) -> bool {
    matches!(status, IN_USE | REFUSED | FAILED)
}

/// Safely eject the removable drive named by `input` ("E", "E:",
/// "E:\\"). Never ejects a fixed disk: the drive type is checked
/// first. Blocking (retries + disappearance poll); call off the UI
/// thread.
pub fn eject_drive(input: &str) -> EjectResult {
    let Some(letter) = parse_drive_letter(input) else {
        return EjectResult {
            drive: input.trim().to_string(),
            status: INVALID.to_string(),
            detail: None,
        };
    };
    #[cfg(windows)]
    {
        win::eject(letter)
    }
    #[cfg(not(windows))]
    {
        EjectResult::new(letter, UNSUPPORTED, None)
    }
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

#[cfg(windows)]
mod win {
    //! Direct FFI to kernel32 / setupapi / cfgmgr32. Declared here
    //! instead of pulling more windows-sys features: the surface is
    //! small, stable since Windows XP, and this keeps Cargo.toml
    //! (and the lockfile) untouched.
    use super::{
        map_cm_result, map_win32_error, should_try_volume_fallback, EjectResult, EJECTED,
        FAILED, IN_USE, NOT_FOUND, NOT_REMOVABLE,
    };
    use std::ffi::c_void;
    use std::time::Duration;

    type Handle = *mut c_void;
    const INVALID_HANDLE: Handle = -1isize as Handle;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;

    const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
    const IOCTL_STORAGE_MEDIA_REMOVAL: u32 = 0x002D_4804;
    const IOCTL_STORAGE_EJECT_MEDIA: u32 = 0x002D_4808;
    const FSCTL_LOCK_VOLUME: u32 = 0x0009_0018;
    const FSCTL_UNLOCK_VOLUME: u32 = 0x0009_001C;
    const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;

    const DIGCF_PRESENT: u32 = 0x0000_0002;
    const DIGCF_DEVICEINTERFACE: u32 = 0x0000_0010;

    const DRIVE_NO_ROOT_DIR: u32 = 1;
    const DRIVE_REMOVABLE: u32 = 2;
    const ERROR_ACCESS_DENIED: u32 = 5;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    /// GUID_DEVINTERFACE_DISK.
    const GUID_DEVINTERFACE_DISK: Guid = Guid {
        data1: 0x53f5_6307,
        data2: 0xb6bf,
        data3: 0x11d0,
        data4: [0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b],
    };

    #[repr(C)]
    struct SpDevInfoData {
        cb_size: u32,
        class_guid: Guid,
        dev_inst: u32,
        reserved: usize,
    }

    #[repr(C)]
    struct SpDeviceInterfaceData {
        cb_size: u32,
        interface_class_guid: Guid,
        flags: u32,
        reserved: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct StorageDeviceNumber {
        device_type: u32,
        device_number: u32,
        partition_number: u32,
    }

    #[repr(C)]
    struct PreventMediaRemoval {
        prevent: u8,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut c_void,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn DeviceIoControl(
            device: Handle,
            code: u32,
            in_buf: *mut c_void,
            in_size: u32,
            out_buf: *mut c_void,
            out_size: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn GetLastError() -> u32;
        fn GetDriveTypeW(root: *const u16) -> u32;
    }

    #[link(name = "setupapi")]
    extern "system" {
        fn SetupDiGetClassDevsW(
            class_guid: *const Guid,
            enumerator: *const u16,
            parent: Handle,
            flags: u32,
        ) -> Handle;
        fn SetupDiEnumDeviceInterfaces(
            dev_info_set: Handle,
            dev_info_data: *mut SpDevInfoData,
            interface_class_guid: *const Guid,
            member_index: u32,
            device_interface_data: *mut SpDeviceInterfaceData,
        ) -> i32;
        fn SetupDiGetDeviceInterfaceDetailW(
            dev_info_set: Handle,
            device_interface_data: *mut SpDeviceInterfaceData,
            detail: *mut u8,
            detail_size: u32,
            required_size: *mut u32,
            dev_info_data: *mut SpDevInfoData,
        ) -> i32;
        fn SetupDiDestroyDeviceInfoList(dev_info_set: Handle) -> i32;
    }

    #[link(name = "cfgmgr32")]
    extern "system" {
        fn CM_Get_Parent(parent: *mut u32, dev_inst: u32, flags: u32) -> u32;
        fn CM_Request_Device_EjectW(
            dev_inst: u32,
            veto_type: *mut u32,
            veto_name: *mut u16,
            veto_name_len: u32,
            flags: u32,
        ) -> u32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// RAII close for Win32 handles.
    struct OwnedHandle(Handle);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn open(path: &str, access: u32) -> Result<OwnedHandle, u32> {
        let name = wide(path);
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE || handle.is_null() {
            Err(unsafe { GetLastError() })
        } else {
            Ok(OwnedHandle(handle))
        }
    }

    /// Open the volume (`\\.\E:`) read/write, falling back to
    /// read-only when write access is denied (some policies deny
    /// GENERIC_WRITE on removable volumes; lock/dismount can still
    /// work on a read handle).
    fn open_volume(letter: char) -> Result<OwnedHandle, u32> {
        let path = format!(r"\\.\{letter}:");
        match open(&path, GENERIC_READ | GENERIC_WRITE) {
            Ok(h) => Ok(h),
            Err(ERROR_ACCESS_DENIED) => open(&path, GENERIC_READ),
            Err(code) => Err(code),
        }
    }

    fn ioctl(
        handle: &OwnedHandle,
        code: u32,
        input: Option<&mut [u8]>,
        output: Option<&mut [u8]>,
    ) -> Result<(), u32> {
        let (in_ptr, in_size) = match &input {
            Some(buf) => (buf.as_ptr() as *mut c_void, buf.len() as u32),
            None => (std::ptr::null_mut(), 0),
        };
        let (out_ptr, out_size) = match &output {
            Some(buf) => (buf.as_ptr() as *mut c_void, buf.len() as u32),
            None => (std::ptr::null_mut(), 0),
        };
        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                handle.0,
                code,
                in_ptr,
                in_size,
                out_ptr,
                out_size,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(unsafe { GetLastError() })
        }
    }

    fn device_number(handle: &OwnedHandle) -> Result<StorageDeviceNumber, u32> {
        let mut number = StorageDeviceNumber {
            device_type: 0,
            device_number: 0,
            partition_number: 0,
        };
        let out = unsafe {
            std::slice::from_raw_parts_mut(
                &mut number as *mut StorageDeviceNumber as *mut u8,
                std::mem::size_of::<StorageDeviceNumber>(),
            )
        };
        ioctl(handle, IOCTL_STORAGE_GET_DEVICE_NUMBER, None, Some(out))?;
        Ok(number)
    }

    /// Find the devinst of the disk device behind a storage device
    /// number by enumerating the disk device interfaces. Every
    /// handle opened here is closed before returning, so our own
    /// opens can never veto the eject that follows.
    fn find_disk_dev_inst(want: StorageDeviceNumber) -> Option<u32> {
        let set = unsafe {
            SetupDiGetClassDevsW(
                &GUID_DEVINTERFACE_DISK,
                std::ptr::null(),
                std::ptr::null_mut(),
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        };
        if set == INVALID_HANDLE || set.is_null() {
            return None;
        }
        // HDEVINFO is released with SetupDiDestroyDeviceInfoList,
        // not CloseHandle.
        struct DevInfoSet(Handle);
        impl Drop for DevInfoSet {
            fn drop(&mut self) {
                unsafe { SetupDiDestroyDeviceInfoList(self.0) };
            }
        }
        let _guard = DevInfoSet(set);
        // SP_DEVICE_INTERFACE_DETAIL_DATA_W.cbSize: 8 on 64-bit, 6
        // on 32-bit (the classic SetupAPI quirk).
        let detail_cb_size: u32 = if cfg!(target_pointer_width = "64") {
            8
        } else {
            6
        };
        for index in 0.. {
            let mut iface = SpDeviceInterfaceData {
                cb_size: std::mem::size_of::<SpDeviceInterfaceData>() as u32,
                interface_class_guid: GUID_DEVINTERFACE_DISK,
                flags: 0,
                reserved: 0,
            };
            let ok = unsafe {
                SetupDiEnumDeviceInterfaces(
                    set,
                    std::ptr::null_mut(),
                    &GUID_DEVINTERFACE_DISK,
                    index,
                    &mut iface,
                )
            };
            if ok == 0 {
                break; // ERROR_NO_MORE_ITEMS or worse: stop.
            }
            let mut required: u32 = 0;
            unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    set,
                    &mut iface,
                    std::ptr::null_mut(),
                    0,
                    &mut required,
                    std::ptr::null_mut(),
                )
            };
            if required < 4 {
                continue;
            }
            let mut buf = vec![0u8; required as usize];
            buf[0..4].copy_from_slice(&detail_cb_size.to_le_bytes());
            let mut dev_info = SpDevInfoData {
                cb_size: std::mem::size_of::<SpDevInfoData>() as u32,
                class_guid: GUID_DEVINTERFACE_DISK,
                dev_inst: 0,
                reserved: 0,
            };
            let ok = unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    set,
                    &mut iface,
                    buf.as_mut_ptr(),
                    required,
                    std::ptr::null_mut(),
                    &mut dev_info,
                )
            };
            if ok == 0 {
                continue;
            }
            // DevicePath (UTF-16, NUL-terminated) follows cbSize.
            let units: Vec<u16> = buf[4..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&u| u != 0)
                .collect();
            let path = String::from_utf16_lossy(&units);
            // Zero desired access is enough for the device-number
            // query and never needs admin rights.
            if let Ok(handle) = open(&path, 0) {
                if let Ok(number) = device_number(&handle) {
                    if number.device_type == want.device_type
                        && number.device_number == want.device_number
                    {
                        return Some(dev_info.dev_inst);
                    }
                }
            }
        }
        None
    }

    /// Ask PnP to eject the device (parent USB device when known —
    /// that is what "Safely Remove Hardware" removes). Retries a
    /// few times while the veto says handles are still closing.
    fn request_eject(dev_inst: u32) -> (&'static str, String) {
        let mut parent: u32 = 0;
        let target = if unsafe { CM_Get_Parent(&mut parent, dev_inst, 0) } == 0 && parent != 0 {
            parent
        } else {
            dev_inst
        };
        let mut status = FAILED;
        let mut detail = String::new();
        for attempt in 0..3 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            let mut veto_type: u32 = 0;
            let mut veto_name = [0u16; 260];
            let ret = unsafe {
                CM_Request_Device_EjectW(
                    target,
                    &mut veto_type,
                    veto_name.as_mut_ptr(),
                    veto_name.len() as u32,
                    0,
                )
            };
            status = map_cm_result(ret, veto_type);
            detail = format!("cm=0x{ret:02x} veto={veto_type}");
            if status != IN_USE {
                break;
            }
        }
        (status, detail)
    }

    /// Fallback: lock the volume (fails while files are open, so
    /// this can never yank a busy drive), dismount it (flushes
    /// pending writes), allow media removal, and eject the media.
    /// Returns None when the fallback could not prove the drive is
    /// safe to pull; the caller then reports the earlier result.
    fn volume_fallback(letter: char) -> Option<String> {
        let volume = open_volume(letter).ok()?;
        let mut locked = false;
        for attempt in 0..4 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(250));
            }
            if ioctl(&volume, FSCTL_LOCK_VOLUME, None, None).is_ok() {
                locked = true;
                break;
            }
        }
        if !locked {
            return None;
        }
        if ioctl(&volume, FSCTL_DISMOUNT_VOLUME, None, None).is_err() {
            let _ = ioctl(&volume, FSCTL_UNLOCK_VOLUME, None, None);
            return None;
        }
        let mut allow = PreventMediaRemoval { prevent: 0 };
        let allow_buf = unsafe {
            std::slice::from_raw_parts_mut(
                &mut allow as *mut PreventMediaRemoval as *mut u8,
                std::mem::size_of::<PreventMediaRemoval>(),
            )
        };
        let _ = ioctl(&volume, IOCTL_STORAGE_MEDIA_REMOVAL, Some(allow_buf), None);
        match ioctl(&volume, IOCTL_STORAGE_EJECT_MEDIA, None, None) {
            Ok(()) => Some("volume lock+dismount+eject-media".to_string()),
            Err(code) => {
                // Volume is dismounted but the media stayed; unlock
                // so Windows remounts it on next access.
                let _ = ioctl(&volume, FSCTL_UNLOCK_VOLUME, None, None);
                let _ = code;
                None
            }
        }
    }

    /// Wait briefly for the drive letter to disappear after a
    /// successful eject. Best-effort only: a lingering letter does
    /// not undo a successful device removal.
    fn wait_gone(letter: char) {
        for _ in 0..10 {
            let label = format!("{letter}:");
            if !super::list_removable_drives()
                .iter()
                .any(|d| d.label == label)
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    pub fn eject(letter: char) -> EjectResult {
        let root = wide(&format!("{letter}:\\"));
        match unsafe { GetDriveTypeW(root.as_ptr()) } {
            DRIVE_NO_ROOT_DIR => return EjectResult::new(letter, NOT_FOUND, None),
            DRIVE_REMOVABLE => {}
            _ => return EjectResult::new(letter, NOT_REMOVABLE, None),
        }

        // Resolve volume -> storage device number, then close our
        // handle before asking PnP to eject (an open handle of our
        // own would veto the removal as "outstanding open").
        let number = match open_volume(letter) {
            Ok(volume) => device_number(&volume).ok(),
            Err(code) => {
                let status = map_win32_error(code);
                if should_try_volume_fallback(status) {
                    if let Some(detail) = volume_fallback(letter) {
                        wait_gone(letter);
                        return EjectResult::new(letter, EJECTED, Some(detail));
                    }
                }
                return EjectResult::new(
                    letter,
                    status,
                    Some(format!("open volume win32={code}")),
                );
            }
        };

        let (status, detail) = match number.and_then(find_disk_dev_inst) {
            Some(dev_inst) => request_eject(dev_inst),
            None => (FAILED, "disk device not found via SetupAPI".to_string()),
        };
        if status == EJECTED {
            wait_gone(letter);
            return EjectResult::new(letter, EJECTED, Some(detail));
        }
        if should_try_volume_fallback(status) {
            if let Some(fallback_detail) = volume_fallback(letter) {
                wait_gone(letter);
                return EjectResult::new(
                    letter,
                    EJECTED,
                    Some(format!("{detail}; {fallback_detail}")),
                );
            }
        }
        EjectResult::new(letter, status, Some(detail))
    }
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

    #[test]
    fn parse_drive_letter_accepts_root_forms_only() {
        for (input, want) in [
            ("E", 'E'),
            ("e", 'E'),
            ("E:", 'E'),
            ("e:\\", 'E'),
            ("F:/", 'F'),
            ("  g:\\  ", 'G'),
            (r"\\?\H:\", 'H'),
        ] {
            assert_eq!(parse_drive_letter(input), Some(want), "input {input:?}");
        }
        for input in [
            "",
            " ",
            "1:",
            ":\\",
            "EE:",
            "E:\\folder",
            "E:folder",
            r"\\server\share",
            r"\\.\E:",
            "E:\\\\",
            "-E:",
        ] {
            assert_eq!(parse_drive_letter(input), None, "input {input:?}");
        }
    }

    #[test]
    fn cm_result_mapping() {
        assert_eq!(map_cm_result(CR_SUCCESS, 0), EJECTED);
        // Vetoed because something holds the drive open -> in_use.
        for veto in [
            VETO_PENDING_CLOSE,
            VETO_WINDOWS_APP,
            VETO_WINDOWS_SERVICE,
            VETO_OUTSTANDING_OPEN,
        ] {
            assert_eq!(map_cm_result(CR_REMOVE_VETOED, veto), IN_USE);
            assert_eq!(map_cm_result(CR_QUERY_VETOED, veto), IN_USE);
        }
        // Other vetoes (device/driver/power/rights/unknown) -> refused.
        for veto in [0, 1, 6, 7, 9, 10, 12] {
            assert_eq!(map_cm_result(CR_REMOVE_VETOED, veto), REFUSED);
        }
        assert_eq!(map_cm_result(CR_NO_SUCH_DEVNODE, 0), NOT_FOUND);
        assert_eq!(map_cm_result(CR_DEVICE_NOT_THERE, 0), NOT_FOUND);
        assert_eq!(map_cm_result(CR_ACCESS_DENIED, 0), REFUSED);
        assert_eq!(map_cm_result(0x13, 0), FAILED); // CR_FAILURE
    }

    #[test]
    fn win32_error_mapping() {
        assert_eq!(map_win32_error(2), NOT_FOUND);
        assert_eq!(map_win32_error(3), NOT_FOUND);
        assert_eq!(map_win32_error(21), NOT_FOUND);
        assert_eq!(map_win32_error(1167), NOT_FOUND);
        assert_eq!(map_win32_error(5), REFUSED);
        assert_eq!(map_win32_error(32), IN_USE);
        assert_eq!(map_win32_error(33), IN_USE);
        assert_eq!(map_win32_error(1), FAILED);
        assert_eq!(map_win32_error(87), FAILED);
    }

    #[test]
    fn fallback_only_when_it_can_help() {
        for status in [IN_USE, REFUSED, FAILED] {
            assert!(should_try_volume_fallback(status), "{status}");
        }
        for status in [EJECTED, NOT_FOUND, NOT_REMOVABLE, UNSUPPORTED, BUSY, INVALID] {
            assert!(!should_try_volume_fallback(status), "{status}");
        }
    }

    #[test]
    fn eject_rejects_non_root_input() {
        let result = eject_drive(r"E:\folder");
        assert_eq!(result.status, INVALID);
        let result = eject_drive("");
        assert_eq!(result.status, INVALID);
    }

    #[cfg(not(windows))]
    #[test]
    fn eject_unsupported_off_windows() {
        let result = eject_drive("E:\\");
        assert_eq!(result.status, UNSUPPORTED);
        assert_eq!(result.drive, "E:");
    }
}
