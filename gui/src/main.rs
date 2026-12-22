mod app;
mod file_picker;
mod format;
mod platform;
mod report_view;

use app::DiskprobeApp;
use eframe::egui;

/// Raw RGBA8 (128×128) DiskProbe logo, generated from
/// `assets/diskprobe.ico`. Embedded so the running window/taskbar shows
/// the logo on every platform; the Windows executable additionally
/// carries the same artwork as its PE application icon (see
/// `gui/build.rs` + `gui/diskprobe.rc`) for Explorer/shortcuts.
const WINDOW_ICON_RGBA: &[u8] = include_bytes!("../assets/diskprobe-128.rgba");
const WINDOW_ICON_SIZE: u32 = 128;

fn window_icon() -> Option<egui::IconData> {
    if WINDOW_ICON_RGBA.len() != (WINDOW_ICON_SIZE * WINDOW_ICON_SIZE * 4) as usize {
        return None;
    }
    Some(egui::IconData {
        rgba: WINDOW_ICON_RGBA.to_vec(),
        width: WINDOW_ICON_SIZE,
        height: WINDOW_ICON_SIZE,
    })
}

fn main() -> eframe::Result {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1320.0, 880.0])
        .with_min_inner_size([1020.0, 700.0]);
    if let Some(icon) = window_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "DiskProbe — Disk Forensics GUI",
        options,
        Box::new(|cc| Ok(Box::new(DiskprobeApp::new(cc)))),
    )
}
