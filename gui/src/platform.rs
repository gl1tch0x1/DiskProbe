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

/// Reveal `path` in the platform file manager (selecting the file when the
/// file exists, otherwise opening its parent directory).
pub fn reveal_in_file_manager(path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // `explorer.exe` parses its own command line (not the usual argv
        // rules), so `raw_arg` passes `/select,"<path>"` verbatim. Explorer
        // also resolves `/select` most reliably against an absolute path.
        let absolute = if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(p))
                .unwrap_or_else(|_| p.to_path_buf())
        };
        let target = if absolute.exists() {
            format!("/select,\"{}\"", absolute.to_string_lossy())
        } else if let Some(parent) = absolute
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
        {
            // Target does not exist yet: open its folder instead.
            format!("\"{}\"", parent.to_string_lossy())
        } else {
            format!("\"{}\"", absolute.to_string_lossy())
        };
        let mut cmd = std::process::Command::new("explorer");
        cmd.raw_arg(target);
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("could not open Explorer: {e}"))
    }
    #[cfg(target_os = "macos")]
    {
        let arg = if p.exists() {
            format!("-R{}", p.to_string_lossy())
        } else {
            p.parent()
                .map(|d| d.to_string_lossy().to_string())
                .unwrap_or_else(|| path.to_string())
        };
        std::process::Command::new("open")
            .arg(arg)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("could not open Finder: {e}"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let dir = if p.is_dir() {
            p.to_path_buf()
        } else {
            p.parent()
                .map(|d| d.to_path_buf())
                .unwrap_or_else(|| std::path::PathBuf::from("."))
        };
        std::process::Command::new("xdg-open")
            .arg(dir)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("could not open file manager: {e}"))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = p;
        Err("opening the file manager is not supported on this platform.".into())
    }
}
