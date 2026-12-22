//! Platform privilege checks.
//!
//! Raw block-device access and ATA/NVMe pass-through require root on Linux and
//! macOS, and an elevated (Administrator) token on Windows.
//!
//! This module uses unsafe code for platform-specific system calls to check
//! user privileges, which is necessary for low-level system operations.

#![allow(unsafe_code)]

use crate::error::{Error, Result};

#[cfg(unix)]
pub fn is_elevated() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    unsafe { geteuid() == 0 }
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    // SAFETY: IsUserAnAdmin has no preconditions.
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(not(any(unix, windows)))]
pub fn is_elevated() -> bool {
    false
}

pub fn elevation_hint() -> &'static str {
    #[cfg(windows)]
    {
        "Run as Administrator (right-click the executable or terminal and choose \"Run as administrator\")."
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        "Run as root, e.g. `sudo diskprobe ...` or `sudo diskprobe-gui`."
    }
    #[cfg(target_os = "macos")]
    {
        "Run as root, e.g. `sudo diskprobe ...` or `sudo diskprobe-gui`."
    }
    #[cfg(not(any(unix, windows)))]
    {
        "Elevated privileges are required to access raw disks."
    }
}

pub fn require_elevated() -> Result<()> {
    if is_elevated() {
        Ok(())
    } else {
        Err(Error::Permission(format!(
            "elevated privileges are required for raw disk access. {}",
            elevation_hint()
        )))
    }
}
