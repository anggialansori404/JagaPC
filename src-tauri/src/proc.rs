//! Silent child processes. Every helper JagaPC spawns (clamd,
//! freshclam, clamscan probes, `cmd /C start`) must run without a
//! console window — Sir saw a cmd window hanging open while the
//! engine warmed up (21 Dec). On Windows that means the
//! CREATE_NO_WINDOW creation flag; callers additionally pipe or
//! null stdout/stderr so activity shows only in the app UI/logs.
//! Never call Command::new directly elsewhere.

use std::ffi::OsStr;
use std::process::Command;

/// Windows CREATE_NO_WINDOW: console process without a console window.
#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn silent_command<S: AsRef<OsStr>>(program: S) -> Command {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

#[cfg(test)]
mod tests {
    #[test]
    fn flag_value_is_create_no_window() {
        // Guard against typos: 0x08000000 is CREATE_NO_WINDOW;
        // DETACHED_PROCESS (0x8) would break piped stdio.
        #[cfg(windows)]
        assert_eq!(super::CREATE_NO_WINDOW, 0x0800_0000);
    }
}
