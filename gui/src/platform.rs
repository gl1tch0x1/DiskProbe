//! Re-launch the GUI with elevated privileges (root / Administrator).
//!
//! Linux uses `pkexec` (polkit prompts graphically). macOS uses the standard
//! administrator prompt via `osascript`. Windows re-launches through
//! PowerShell's `Start-Process -Verb RunAs`, which shows the UAC prompt.

use std::process::Command;

pub fn relaunch_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate executable: {e}"))?;
    relaunch_path(&exe)
}

#[cfg(windows)]
fn relaunch_path(exe: &std::path::Path) -> Result<(), String> {
    let exe_s = exe.to_string_lossy().replace('\'', "''");
    let script = format!("Start-Process -FilePath '{exe_s}' -Verb RunAs");
    let status = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .map_err(|e| format!("could not launch PowerShell: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("elevation was cancelled or denied by Windows (UAC prompt).".into())
    }
}

#[cfg(target_os = "linux")]
fn relaunch_path(exe: &std::path::Path) -> Result<(), String> {
    // Keep the graphical session environment across pkexec, which otherwise
    // strips DISPLAY/WAYLAND_DISPLAY/XAUTHORITY.
    let mut cmd = Command::new("pkexec");
    cmd.arg("env");
    for key in [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
    ] {
        if let Ok(value) = std::env::var(key) {
            if !value.is_empty() {
                cmd.arg(format!("{key}={value}"));
            }
        }
    }
    cmd.arg(exe);
    match cmd.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(_) => Err(
            "elevation was cancelled or pkexec failed. Try launching from a terminal with `sudo diskprobe-gui`."
                .into(),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(
            "`pkexec` was not found. Launch from a terminal with `sudo diskprobe-gui`."
                .into(),
        ),
        Err(e) => Err(format!("could not run pkexec: {e}")),
    }
}

#[cfg(target_os = "macos")]
fn relaunch_path(exe: &std::path::Path) -> Result<(), String> {
    let path = exe
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    // `quoted form of` shell-quotes the path (handles spaces) before the
    // elevated shell runs it; macOS shows its standard admin prompt itself.
    let applescript =
        format!("do shell script (quoted form of \"{path}\") with administrator privileges");
    let status = Command::new("osascript")
        .args(["-e", &applescript])
        .status()
        .map_err(|e| format!("could not run osascript: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("elevation was cancelled or denied in the macOS authorization prompt.".into())
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn relaunch_path(_exe: &std::path::Path) -> Result<(), String> {
    Err("automatic elevation is not supported on this platform; restart the app as an administrator.".into())
}
