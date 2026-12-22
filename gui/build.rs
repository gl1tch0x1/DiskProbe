//! Windows GUI resource embedding.
//!
//! On Windows/MSVC targets, compile `diskprobe.rc` (application icon +
//! version info) with `rc.exe` and link the resulting `.res` into
//! `diskprobe-gui.exe`. On other targets - or if `rc.exe` is unavailable -
//! the build still succeeds and simply embeds no icon (a cargo warning
//! says so). The icon is original artwork generated for this project
//! (`gui/assets/diskprobe.ico`); no third-party assets are used.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=diskprobe.rc");
    println!("cargo:rerun-if-changed=assets/diskprobe.ico");
    println!("cargo:rerun-if-changed=assets/diskprobe-128.rgba");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env != "msvc" {
        println!(
            "cargo:warning=skipping Windows icon embedding: target env is '{target_env}', not msvc; \
             rc.exe/.res embedding is only wired for MSVC targets"
        );
        return;
    }

    let out_dir = std::env::var("OUT_DIR").unwrap_or_default();
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    let res_path: PathBuf = PathBuf::from(&out_dir).join("diskprobe.res");
    let rc_path = PathBuf::from(&manifest_dir).join("diskprobe.rc");

    let rc_exe = find_rc_exe();
    match Command::new(&rc_exe)
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(&rc_path)
        .current_dir(&manifest_dir)
        .status()
    {
        Ok(status) if status.success() && res_path.exists() => {
            println!("cargo:rustc-link-arg={}", res_path.display());
        }
        Ok(status) => {
            println!(
                "cargo:warning=rc.exe failed (exit {status}); diskprobe-gui.exe will be built without an embedded icon"
            );
        }
        Err(e) => {
            println!(
                "cargo:warning=could not run rc.exe ({e}); diskprobe-gui.exe will be built without an embedded icon"
            );
        }
    }
}

/// Locate `rc.exe`: `DISKPROBE_RC` override, then PATH, then the newest
/// Windows SDK under the standard Kits directories (rc.exe is not on PATH
/// in a plain shell even when the SDK is installed).
fn find_rc_exe() -> PathBuf {
    if let Ok(p) = std::env::var("DISKPROBE_RC") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    // Bare name: resolved via PATH by the OS loader when spawned.
    // (Existence is verified by the spawn attempt in main.)
    let mut candidates: Vec<PathBuf> = Vec::new();
    for root in [
        r"C:\Program Files (x86)\Windows Kits\10\bin",
        r"C:\Program Files\Windows Kits\10\bin",
    ] {
        if let Ok(entries) = std::fs::read_dir(root) {
            let mut versions: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            versions.sort();
            for v in versions.into_iter().rev() {
                candidates.push(v.join("x64").join("rc.exe"));
                candidates.push(v.join("rc.exe"));
            }
        }
    }
    for c in &candidates {
        if c.exists() {
            return c.clone();
        }
    }
    PathBuf::from("rc.exe")
}
