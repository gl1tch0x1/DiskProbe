//! Main GUI application: device browser, scan launcher with live progress and
//! process log, full report viewer, and manifest diff tool.

use crate::file_picker::{FilePicker, PickKind, PickTarget, PickerOutcome};
use crate::format;
use crate::platform;
use crate::report_view::{self, ReportTab};
use diskprobe::media::diff::{self, DiffReport};
use diskprobe::model::Report;
use diskprobe::scan::{self, LogLevel, ScanEvent, ScanOptions, ScanStage};
use diskprobe::{custody, device, privilege};
use eframe::egui::{self, Color32, RichText};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

/// How long a background device enumeration may take before the UI stops
/// waiting for it and lets the user retry.
const DEVICE_REFRESH_TIMEOUT: Duration = Duration::from_secs(20);
/// How long a background manifest comparison may take before the UI stops
/// waiting for it and lets the user retry.
const DIFF_TIMEOUT: Duration = Duration::from_secs(120);

const ACCENT: Color32 = Color32::from_rgb(110, 170, 240);
const GREEN: Color32 = Color32::from_rgb(104, 199, 132);
const ORANGE: Color32 = Color32::from_rgb(240, 160, 76);
const RED: Color32 = Color32::from_rgb(224, 92, 92);
const PURPLE: Color32 = Color32::from_rgb(178, 132, 240);

/// Opaque faint tint: the panel colour lerped towards `color` by `amount`
/// (0.0..=1.0) in gamma space.
///
/// Alpha-based tints do NOT survive egui's colour pipeline at face value —
/// measured on screen, a 30/255-alpha GREEN fill rendered as rgb(58, 97, 70)
/// (≈40% effective, stronger than the old `linear_multiply(0.08)` it replaced)
/// and a 44/255-alpha ACCENT badge as rgb(94, 154, 166). An opaque lerp is
/// deterministic: the colour you compute is the colour on screen, in both
/// themes. Secondary text on the old mid-tone fills dropped to ~2:1 contrast.
fn panel_tint(ui: &egui::Ui, color: Color32, amount: f32) -> Color32 {
    ui.visuals().window_fill().lerp_to_gamma(color, amount)
}

/// Secondary text colour for use *inside* tinted/selected cards: the theme
/// text colour lightened/darkened only 22% towards the panel, as an opaque
/// colour (alpha-blended text measured ~130 grey on screen, far dimmer than
/// its nominal alpha). `weak_text_color()` is a ~50% blend towards the panel
/// and washes out on coloured fills; this stays >4.5:1 on the faint tints
/// from [`panel_tint`] in both dark and light themes.
fn muted_on_tint(ui: &egui::Ui) -> Color32 {
    ui.visuals()
        .text_color()
        .lerp_to_gamma(ui.visuals().window_fill(), 0.22)
}

/// Text colour for a word drawn on a wash of its *own* hue (badges/pills:
/// INTERNAL, RECOMMENDED, READY, stage pills…).
///
/// Same-hue text on a same-hue fill melts into the fill at small sizes even
/// when the luminance ratio passes (measured: GREEN text on its tinted pill
/// ≈2.9:1). Shifting the hue 45% towards white in dark mode (towards black
/// in light mode) keeps the colour identity but separates it strongly in
/// luminance from the fill behind it.
fn vivid_on_tint(ui: &egui::Ui, color: Color32) -> Color32 {
    if ui.visuals().dark_mode {
        color.lerp_to_gamma(Color32::WHITE, 0.45)
    } else {
        color.lerp_to_gamma(Color32::BLACK, 0.45)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MainTab {
    Scan,
    Diff,
}

/// One completed (or failed) scan, kept for the session history list.
struct ScanRecord {
    at: String,
    device: String,
    mode: &'static str,
    duration_secs: f64,
    ok: bool,
    verdict: String,
    score: u32,
    anomalies: usize,
}

enum ScanMessage {
    // Boxed: ScanEvent and a full Report are large, and the channel only
    // carries short-lived worker messages.
    Event(Box<ScanEvent>),
    Finished(Box<Result<(Report, String), String>>),
    Cancelled,
}

struct LogLine {
    at: String,
    level: LogLevel,
    stage: Option<ScanStage>,
    text: String,
}

#[derive(Default)]
struct ProgressState {
    overall: f32,
    stage: Option<ScanStage>,
    detail: String,
    current: u64,
    total: u64,
    unit: &'static str,
}

struct DiffView {
    old_serial: String,
    old_scan_utc: String,
    old_blocks: usize,
    old_block_size: u64,
    old_complete: bool,
    new_serial: String,
    new_scan_utc: String,
    new_blocks: usize,
    new_block_size: u64,
    new_complete: bool,
    report: DiffReport,
}

/// Result sent from the background manifest-comparison worker.
struct DiffOutcome {
    request_id: u64,
    result: std::result::Result<DiffView, String>,
}

fn privilege_badge() -> &'static str {
    if cfg!(windows) {
        "ADMINISTRATOR"
    } else if cfg!(unix) {
        "ROOT"
    } else {
        "ELEVATED"
    }
}

fn level_color(ui: &egui::Ui, level: LogLevel) -> Color32 {
    match level {
        LogLevel::Info => ui.visuals().weak_text_color(),
        LogLevel::Warn => ui.visuals().warn_fg_color,
        LogLevel::Error => ui.visuals().error_fg_color,
    }
}

fn analysis_card(ui: &mut egui::Ui, icon: &str, category: &str, title: &str, description: &str) {
    egui::Frame::group(ui.style())
        .fill(ui.visuals().widgets.noninteractive.bg_fill)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(8.0)
        .inner_margin(16.0)
        .show(ui, |ui| {
            ui.set_min_width(200.0);
            ui.vertical(|ui| {
                // Icon and category
                ui.horizontal(|ui| {
                    ui.label(RichText::new(icon).size(24.0));
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(category)
                                .small()
                                .strong()
                                .color(ACCENT),
                        );
                        ui.label(
                            RichText::new(title)
                                .strong(),
                        );
                    });
                });
                ui.add_space(8.0);
                ui.label(
                    RichText::new(description)
                        .small()
                        .weak(),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new("✓ Will be collected")
                        .small()
                        .color(GREEN),
                );
            });
        });
}

/// Ordered scan stages, matching the pipeline order in `scan.rs`.
const SCAN_STAGES: [ScanStage; 8] = [
    ScanStage::Prepare,
    ScanStage::Identify,
    ScanStage::Logs,
    ScanStage::Timeline,
    ScanStage::Partitions,
    ScanStage::Media,
    ScanStage::Manifest,
    ScanStage::Score,
];

fn stage_index(stage: ScanStage) -> usize {
    SCAN_STAGES.iter().position(|s| *s == stage).unwrap_or(0)
}

fn fmt_duration(secs: f64) -> String {
    if secs < 60.0 {
        format!("{secs:.1}s")
    } else {
        format!("{}m {:02}s", (secs / 60.0) as u64, (secs % 60.0) as u64)
    }
}

fn fmt_rate(bytes_per_sec: f64) -> String {
    if bytes_per_sec >= 1_000_000.0 {
        format!("{:.1} MB/s", bytes_per_sec / 1_000_000.0)
    } else if bytes_per_sec >= 1_000.0 {
        format!("{:.1} KB/s", bytes_per_sec / 1_000.0)
    } else {
        format!("{bytes_per_sec:.0} B/s")
    }
}

/// Small stat tile used on the dashboard and report summary.
fn stat_tile(ui: &mut egui::Ui, icon: &str, label: &str, value: &str, color: Color32) {
    egui::Frame::group(ui.style())
        .fill(ui.visuals().widgets.noninteractive.bg_fill)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(8.0)
        .inner_margin(egui::vec2(14.0, 10.0))
        .show(ui, |ui| {
            ui.set_min_width(120.0);
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(icon).size(14.0).color(color));
                    ui.label(
                        RichText::new(label)
                            .small()
                            .weak(),
                    );
                });
                ui.add_space(2.0);
                ui.label(
                    RichText::new(value)
                        .size(17.0)
                        .strong()
                        .color(color),
                );
            });
        });
}

/// Rounded status pill (DONE / ACTIVE / WAIT).
fn stage_pill(ui: &mut egui::Ui, label: &str, state: PillState) {
    let (text, color, fill, text_color) = match state {
        PillState::Done => (
            format!("✓ {label}"),
            GREEN,
            panel_tint(ui, GREEN, 0.20),
            vivid_on_tint(ui, GREEN),
        ),
        PillState::Active => (
            format!("● {label}"),
            ACCENT,
            panel_tint(ui, ACCENT, 0.20),
            vivid_on_tint(ui, ACCENT),
        ),
        PillState::Pending => (
            label.to_string(),
            ui.visuals().weak_text_color(),
            ui.visuals().faint_bg_color,
            muted_on_tint(ui),
        ),
        PillState::Skipped => (
            format!("– {label}"),
            ui.visuals().weak_text_color(),
            ui.visuals().faint_bg_color,
            muted_on_tint(ui),
        ),
    };
    egui::Frame::group(ui.style())
        .fill(fill)
        .stroke(egui::Stroke::new(1.0_f32, color.linear_multiply(0.6)))
        .corner_radius(10.0)
        .inner_margin(egui::vec2(8.0, 3.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().strong().color(text_color));
        });
}

#[derive(Clone, Copy)]
enum PillState {
    Done,
    Active,
    Pending,
    Skipped,
}

/// Outcome of a custom clickable card: whether it was activated this frame and
/// the rectangle it occupied.
struct ClickResult {
    clicked: bool,
}

/// Full-width selectable scan-mode card. `clicked` is true when activated by
/// mouse, keyboard (Space/Enter while focused) or accessibility action.
fn mode_card(
    ui: &mut egui::Ui,
    icon: &str,
    title: &str,
    badge: Option<&str>,
    desc: &str,
    features: &[&str],
    estimate: &str,
    selected: bool,
) -> ClickResult {
    let bg = if selected {
        panel_tint(ui, ACCENT, 0.16)
    } else {
        ui.visuals().window_fill()
    };
    let stroke = if selected {
        egui::Stroke::new(1.5_f32, ACCENT)
    } else {
        egui::Stroke::new(1.0_f32, ui.visuals().faint_bg_color)
    };
    let text_color = if selected {
        vivid_on_tint(ui, ACCENT)
    } else {
        ui.visuals().text_color()
    };

    let resp = egui::Frame::group(ui.style())
        .fill(bg)
        .stroke(stroke)
        .corner_radius(8.0)
        .inner_margin(egui::vec2(12.0, 10.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(if selected { "◉" } else { "○" })
                        .size(18.0)
                        .color(if selected { ACCENT } else { ui.visuals().weak_text_color() }),
                );
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(icon).size(16.0));
                        ui.label(
                            RichText::new(title)
                                .strong()
                                .color(text_color),
                        );
                        if let Some(b) = badge {
                            egui::Frame::group(ui.style())
                                .fill(panel_tint(ui, GREEN, 0.30))
                                .stroke(egui::Stroke::new(1.0_f32, GREEN))
                                .corner_radius(6.0)
                                .inner_margin(egui::vec2(6.0, 1.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(b)
                                            .size(11.0)
                                            .strong()
                                            .color(vivid_on_tint(ui, GREEN)),
                                    );
                                });
                        }
                    });
                    // Not `.weak()`: on the selected card's tinted fill the
                    // weak colour falls to ~2:1 contrast (see `muted_on_tint`).
                    ui.label(
                        RichText::new(desc)
                            .small()
                            .color(muted_on_tint(ui)),
                    );
                    for f in features {
                        ui.label(
                            RichText::new(format!("• {f}"))
                                .small()
                                .color(muted_on_tint(ui)),
                        );
                    }
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(estimate)
                            .small()
                            .italics()
                            .color(vivid_on_tint(ui, ACCENT)),
                    );
                });
            });
        });
    // `Frame::show` only allocates a hover-sensed response, so `.clicked()`
    // on `resp.response` is always false. Register a real click interaction
    // over the whole card (this also gives keyboard/accessibility activation
    // and a focus ring for free).
    let id = ui.make_persistent_id(("mode_card", title));
    let click = ui.interact(resp.response.rect, id, egui::Sense::click());
    click.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::RadioButton, true, selected, title)
    });
    if click.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        if !selected {
            ui.painter().rect_stroke(
                resp.response.rect,
                8.0,
                egui::Stroke::new(1.0_f32, ACCENT),
                egui::StrokeKind::Inside,
            );
        }
    }
    if click.has_focus() {
        ui.painter().rect_stroke(
            resp.response.rect.expand(2.0),
            10.0,
            egui::Stroke::new(2.0_f32, ACCENT),
            egui::StrokeKind::Outside,
        );
    }
    ClickResult {
        clicked: click.clicked(),
    }
}

/// One selectable device row inside the dropdown.
fn device_option_row(
    ui: &mut egui::Ui,
    d: &device::DeviceEntry,
    is_selected: bool,
) -> ClickResult {
    let resp = egui::Frame::group(ui.style())
        .fill(if is_selected {
            panel_tint(ui, ACCENT, 0.16)
        } else {
            ui.visuals().faint_bg_color
        })
        .stroke(if is_selected {
            egui::Stroke::new(1.0_f32, ACCENT)
        } else {
            ui.visuals().widgets.noninteractive.bg_stroke
        })
        .corner_radius(6.0)
        .inner_margin(egui::vec2(8.0, 6.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(d.model.as_deref().unwrap_or(&d.path))
                                .strong()
                                .small(),
                        );
                        if is_selected {
                            ui.label(
                                RichText::new("✓")
                                    .strong()
                                    .color(vivid_on_tint(ui, GREEN)),
                            );
                        }
                    });
                    ui.label(
                        RichText::new(&d.path)
                            .monospace()
                            .size(11.0)
                            .color(muted_on_tint(ui)),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(d.transport.to_uppercase())
                                .small()
                                .strong()
                                .color(vivid_on_tint(ui, ACCENT)),
                        );
                        ui.label(
                            RichText::new(
                                d.size_bytes
                                    .map(format::bytes)
                                    .unwrap_or_else(|| "size unknown".into()),
                            )
                            .small()
                            .color(muted_on_tint(ui)),
                        );
                        ui.label(
                            RichText::new(if d.removable {
                                "removable"
                            } else {
                                "internal"
                            })
                            .small()
                            .color(muted_on_tint(ui)),
                        );
                        if let Some(s) = d.serial.as_deref() {
                            let short: String = s.chars().take(12).collect();
                            ui.label(
                                RichText::new(format!("s/n {short}"))
                                    .small()
                                    .color(muted_on_tint(ui)),
                            );
                        }
                    });
                });
            });
        });
    // Same pitfall as `mode_card`: `Frame::show` returns a hover-only
    // response, so the row needs its own click interaction.
    let id = ui.make_persistent_id(("device_option", d.path.as_str()));
    let click = ui.interact(resp.response.rect, id, egui::Sense::click());
    click.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::RadioButton,
            true,
            is_selected,
            d.model.as_deref().unwrap_or(&d.path),
        )
    });
    if click.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        if !is_selected {
            ui.painter().rect_stroke(
                resp.response.rect,
                6.0,
                egui::Stroke::new(1.0_f32, ACCENT),
                egui::StrokeKind::Inside,
            );
        }
    }
    if click.has_focus() {
        ui.painter().rect_stroke(
            resp.response.rect.expand(2.0),
            8.0,
            egui::Stroke::new(2.0_f32, ACCENT),
            egui::StrokeKind::Outside,
        );
    }
    ClickResult {
        clicked: click.clicked(),
    }
}

pub struct DiskprobeApp {
    tab: MainTab,
    dark_theme: bool,
    elevated: bool,
    elevation_gate_open: bool,
    elevation_error: Option<String>,

    // Device browser
    devices: Vec<device::DeviceEntry>,
    devices_loaded: bool,
    devices_refreshing: bool,
    devices_refresh_started: Option<Instant>,
    device_rx: Option<Receiver<std::result::Result<Vec<device::DeviceEntry>, String>>>,
    device_error: Option<String>,
    devices_refreshed_at: Option<chrono::DateTime<chrono::Utc>>,
    selected_device: Option<String>,
    manual_path: String,
    transport_hint: Option<String>,

    // Scan options
    full_media: bool,
    write_manifest: bool,
    manifest_path: String,
    read_retries: u32,

    // Scan state
    scanning: bool,
    cancel_scan: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    scan_started: Option<Instant>,
    scan_finished: Option<Duration>,
    scan_device_path: Option<String>,
    progress: ProgressState,
    logs: Vec<LogLine>,
    logs_expanded: bool,
    rx: Option<Receiver<ScanMessage>>,
    report: Option<Report>,
    report_json: String,
    report_tab: ReportTab,
    scan_error: Option<String>,
    report_out_path: String,
    last_save: Option<(bool, String)>,
    log_out_path: String,
    last_log_save: Option<(bool, String)>,

    // Manifest diff
    diff_old: String,
    diff_new: String,
    diff_view: Option<DiffView>,
    diff_error: Option<String>,
    diff_running: bool,
    diff_request_id: u64,
    diff_started: Option<Instant>,
    diff_rx: Option<Receiver<DiffOutcome>>,

    // Session stats, scan history and log filtering
    scan_history: Vec<ScanRecord>,
    session_scans: u32,
    session_scan_secs: f64,
    session_anomalies: u32,
    log_filter: String,

    picker: Option<FilePicker>,
}

impl DiskprobeApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        cc.egui_ctx.style_mut(|style| {
            style.spacing.item_spacing = egui::vec2(8.0, 6.0);
            style.spacing.button_padding = egui::vec2(10.0, 5.0);
        });

        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let manifest_default = cwd.join("diskprobe_manifest.json");
        let report_default = cwd.join("diskprobe_report.json");
        let log_default = cwd.join("diskprobe_evidence.log");
        let elevated = privilege::is_elevated();
        let mut app = DiskprobeApp {
            tab: MainTab::Scan,
            dark_theme: true,
            elevated,
            elevation_gate_open: !elevated,
            elevation_error: None,
            devices: Vec::new(),
            devices_loaded: false,
            devices_refreshing: false,
            devices_refresh_started: None,
            device_rx: None,
            device_error: None,
            devices_refreshed_at: None,
            selected_device: None,
            manual_path: String::new(),
            transport_hint: None,
            full_media: true,
            write_manifest: false,
            manifest_path: manifest_default.to_string_lossy().to_string(),
            read_retries: 2,
            scanning: false,
            cancel_scan: None,
            scan_started: None,
            scan_finished: None,
            scan_device_path: None,
            progress: ProgressState::default(),
            logs: Vec::new(),
            logs_expanded: true,
            rx: None,
            report: None,
            report_json: String::new(),
            report_tab: ReportTab::Overview,
            scan_error: None,
            report_out_path: report_default.to_string_lossy().to_string(),
            last_save: None,
            log_out_path: log_default.to_string_lossy().to_string(),
            last_log_save: None,
            diff_old: String::new(),
            diff_new: String::new(),
            diff_view: None,
            diff_error: None,
            diff_running: false,
            diff_request_id: 0,
            diff_started: None,
            diff_rx: None,
            scan_history: Vec::new(),
            session_scans: 0,
            session_scan_secs: 0.0,
            session_anomalies: 0,
            log_filter: String::new(),
            picker: None,
        };
        if elevated {
            // Enumerate on a worker thread so the first frame is responsive and
            // the result is delivered through the same repaint path as refresh.
            app.start_refresh_devices(&cc.egui_ctx);
        }
        app
    }

    fn select_device(&mut self, d: &device::DeviceEntry) {
        self.selected_device = Some(d.path.clone());
        self.manual_path = d.path.clone();
        self.transport_hint = Some(d.transport.clone());
    }

    /// Device paths are case-insensitive on Windows; compare trimmed paths the
    /// same way everywhere so a selected device survives a refresh.
    fn same_device_path(a: &str, b: &str) -> bool {
        a.trim().eq_ignore_ascii_case(b.trim())
    }

    /// Apply a completed device list on the UI thread. Keeps the current
    /// selection when the device is still present and never leaves a removed
    /// device marked as selected.
    fn apply_device_list(&mut self, devs: Vec<device::DeviceEntry>) {
        self.devices = devs;
        self.devices_loaded = true;
        self.device_error = None;
        self.devices_refreshed_at = Some(chrono::Utc::now());

        let current = self.manual_path.trim().to_string();
        if !current.is_empty() {
            if let Some(d) = self
                .devices
                .iter()
                .find(|d| Self::same_device_path(&d.path, &current))
                .cloned()
            {
                self.select_device(&d);
            } else {
                // The path may be a disk image (not a detected device) or a
                // device that was just unplugged. Keep what the user typed but
                // stop presenting it as a detected device.
                self.selected_device = None;
                self.transport_hint = None;
            }
            return;
        }

        if let Some(first) = self.devices.first().cloned() {
            self.select_device(&first);
        } else {
            self.selected_device = None;
            self.transport_hint = None;
        }
    }

    /// Kick off device enumeration on a worker thread. `device::list_devices`
    /// shells out to PowerShell/CIM on Windows (about a second or more), so it
    /// must never block the UI thread.
    fn start_refresh_devices(&mut self, ctx: &egui::Context) {
        if !self.elevated {
            self.device_error =
                Some("Elevated privileges are required to enumerate drives.".into());
            return;
        }
        if self.devices_refreshing {
            return;
        }
        let (tx, rx) = mpsc::channel::<std::result::Result<Vec<device::DeviceEntry>, String>>();
        let ctx_worker = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("diskprobe-devices".into())
            .spawn(move || {
                let result = device::list_devices().map_err(|e| e.to_string());
                let _ = tx.send(result);
                // Wake the UI even when no input events are pending, so a
                // finished refresh is always painted.
                ctx_worker.request_repaint();
            });
        match spawned {
            Ok(_handle) => {
                self.device_rx = Some(rx);
                self.devices_refreshing = true;
                self.devices_refresh_started = Some(Instant::now());
                self.device_error = None;
                ctx.request_repaint();
            }
            Err(e) => {
                self.devices_loaded = true;
                self.device_error =
                    Some(format!("Could not start device enumeration worker: {e}"));
            }
        }
    }

    /// Collect a finished device enumeration, if any. Called once per frame
    /// before drawing so the sidebar and selector show the new list immediately.
    fn poll_devices(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.device_rx.as_ref() else {
            return;
        };
        let outcome = match rx.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => {
                let timed_out = self
                    .devices_refresh_started
                    .map(|t| t.elapsed() >= DEVICE_REFRESH_TIMEOUT)
                    .unwrap_or(false);
                if timed_out {
                    Some(Err(format!(
                        "Device enumeration did not finish within {} s. Check that PowerShell/WMI is responsive, then refresh again.",
                        DEVICE_REFRESH_TIMEOUT.as_secs()
                    )))
                } else {
                    // Keeps the "refreshing" spinner alive and enforces the timeout.
                    ctx.request_repaint_after(Duration::from_millis(100));
                    None
                }
            }
            Err(TryRecvError::Disconnected) => Some(Err(
                "Device enumeration worker stopped before reporting a result.".into(),
            )),
        };
        let Some(result) = outcome else {
            return;
        };
        self.device_rx = None;
        self.devices_refreshing = false;
        self.devices_refresh_started = None;
        match result {
            Ok(devs) => self.apply_device_list(devs),
            Err(e) => {
                // Keep the previously detected list visible: an enumeration
                // failure must not masquerade as "no devices".
                self.devices_loaded = true;
                self.device_error = Some(e);
            }
        }
        ctx.request_repaint();
    }

    fn push_log(&mut self, level: LogLevel, stage: Option<ScanStage>, text: String) {
        self.logs.push(LogLine {
            at: chrono::Utc::now().to_rfc3339(),
            level,
            stage,
            text,
        });
    }

    fn start_scan(&mut self) {
        if !self.elevated {
            self.scan_error = Some(format!(
                "Elevated privileges are required. {}",
                privilege::elevation_hint()
            ));
            return;
        }
        if self.scanning {
            return;
        }
        let path_text = self.manual_path.trim().to_string();
        if path_text.is_empty() {
            self.scan_error = Some("Select a device or enter a device path first.".into());
            return;
        }
        let manifest = if self.full_media && self.write_manifest {
            let m = self.manifest_path.trim();
            if m.is_empty() {
                self.scan_error = Some(
                    "Choose a manifest output path, or uncheck \"Write block-granularity manifest\"."
                        .into(),
                );
                return;
            }
            Some(PathBuf::from(m))
        } else {
            None
        };
        let opts = ScanOptions {
            manifest_path: manifest,
            no_media: !self.full_media,
            transport_hint: self.transport_hint.clone(),
            read_retries: self.read_retries,
        };
        let path = PathBuf::from(path_text.clone());

        // Reset per-scan state.
        self.logs.clear();
        self.logs_expanded = true;
        self.report = None;
        self.report_json.clear();
        self.report_tab = ReportTab::Overview;
        self.scan_error = None;
        self.scan_finished = None;
        self.scan_started = None;
        self.scan_device_path = Some(path_text);
        self.last_save = None;
        self.last_log_save = None;
        self.progress = ProgressState {
            overall: 0.0,
            stage: Some(ScanStage::Prepare),
            detail: "Starting scan worker".into(),
            current: 0,
            total: 1,
            unit: "steps",
        };

        let (tx, rx) = mpsc::channel::<ScanMessage>();
        let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_worker = cancel_flag.clone();
        let spawned = std::thread::Builder::new()
            .name("diskprobe-scan".into())
            .spawn(move || {
                let tx_events = tx.clone();
                let cancel_emit = cancel_worker.clone();
                // `scan_device_cancellable` actually stops the read loop when
                // cancelled; without it the cancel button would only hide events
                // while the full media read continued in the background.
                let result = scan::scan_device_cancellable(
                    &path,
                    &opts,
                    |ev| {
                        if !cancel_emit
                            .load(std::sync::atomic::Ordering::Relaxed)
                        {
                            let _ = tx_events.send(ScanMessage::Event(Box::new(ev)));
                        }
                    },
                    cancel_worker.as_ref(),
                )
                .map_err(|e| e.to_string())
                .and_then(|report| {
                    if cancel_worker.load(std::sync::atomic::Ordering::Relaxed) {
                        return Err("Scan cancelled by user".to_string());
                    }
                    serde_json::to_string_pretty(&report)
                        .map(|json| (report, json))
                        .map_err(|e| e.to_string())
                });
                if cancel_worker.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = tx.send(ScanMessage::Cancelled);
                } else {
                    let _ = tx.send(ScanMessage::Finished(Box::new(result)));
                }
            });
        match spawned {
            Ok(_handle) => {
                self.rx = Some(rx);
                self.scanning = true;
                self.cancel_scan = Some(cancel_flag);
                self.scan_started = Some(Instant::now());
            }
            Err(e) => {
                self.scanning = false;
                self.scan_error = Some(format!("could not start scan worker: {e}"));
                self.push_log(
                    LogLevel::Error,
                    None,
                    format!("Could not start scan worker: {e}"),
                );
            }
        }
    }

    fn cancel_scan(&mut self) {
        if let Some(ref cancel) = self.cancel_scan {
            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            self.progress.detail = "Cancelling scan…".into();
            self.push_log(
                LogLevel::Info,
                None,
                "Scan cancellation requested".to_string(),
            );
        }
    }

    fn poll_scan(&mut self, ctx: &egui::Context) {
        let mut messages = Vec::new();
        let mut disconnected = false;
        if let Some(rx) = self.rx.as_ref() {
            loop {
                match rx.try_recv() {
                    Ok(m) => messages.push(m),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        let mut got_finished = false;
        for msg in messages {
            match msg {
                ScanMessage::Event(ev) => match *ev {
                    ScanEvent::Progress(p) => {
                        self.progress.overall = p.overall;
                        self.progress.stage = Some(p.stage);
                        self.progress.detail = p.detail;
                        self.progress.current = p.current;
                        self.progress.total = p.total;
                        self.progress.unit = p.unit;
                    }
                    ScanEvent::Log(l) => {
                        self.push_log(l.level, Some(l.stage), l.message);
                    }
                },
                ScanMessage::Finished(res) => {
                    got_finished = true;
                    self.finish_scan(*res);
                }
                ScanMessage::Cancelled => {
                    got_finished = true;
                    self.scanning = false;
                    self.rx = None;
                    self.cancel_scan = None;
                    self.session_scans += 1;
                    self.session_scan_secs += self
                        .scan_started
                        .map(|t| t.elapsed().as_secs_f64())
                        .unwrap_or(0.0);
                    self.scan_history.insert(
                        0,
                        ScanRecord {
                            at: chrono::Utc::now().to_rfc3339(),
                            device: self.scan_device_path.clone().unwrap_or_default(),
                            mode: if self.full_media { "Full media" } else { "Metadata" },
                            duration_secs: self
                                .scan_started
                                .map(|t| t.elapsed().as_secs_f64())
                                .unwrap_or(0.0),
                            ok: false,
                            verdict: "cancelled".into(),
                            score: 0,
                            anomalies: 0,
                        },
                    );
                    self.scan_history.truncate(10);
                    let msg = "Scan cancelled by user".to_string();
                    self.scan_error = Some(msg.clone());
                    self.push_log(LogLevel::Warn, None, msg);
                }
            }
        }
        if disconnected {
            self.rx = None;
            if self.scanning && !got_finished {
                self.scanning = false;
                let msg = "Scan worker stopped unexpectedly before reporting a result.".to_string();
                self.scan_error = Some(msg.clone());
                self.push_log(LogLevel::Error, None, msg);
            }
        }
        if self.scanning && !got_finished {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }

    fn finish_scan(&mut self, res: Result<(Report, String), String>) {
        let elapsed = self.scan_started.map(|t| t.elapsed()).unwrap_or_default();
        self.scan_finished = Some(elapsed);
        self.scanning = false;
        self.rx = None;
        self.session_scans += 1;
        self.session_scan_secs += elapsed.as_secs_f64();
        let device = self
            .scan_device_path
            .clone()
            .unwrap_or_else(|| self.manual_path.clone());
        let mode = if self.full_media { "Full media" } else { "Metadata" };
        match res {
            Ok((report, json)) => {
                self.session_anomalies += report.anomalies.len() as u32;
                self.scan_history.insert(
                    0,
                    ScanRecord {
                        at: chrono::Utc::now().to_rfc3339(),
                        device: device.clone(),
                        mode,
                        duration_secs: elapsed.as_secs_f64(),
                        ok: true,
                        verdict: format::verdict_label(&report.verdict.label).to_string(),
                        score: report.verdict.prior_use_score,
                        anomalies: report.anomalies.len(),
                    },
                );
                self.scan_history.truncate(10);
                self.report = Some(report);
                self.report_json = json;
                self.report_tab = ReportTab::Overview;
                self.scan_error = None;
                self.progress.overall = 1.0;
                self.progress.stage = Some(ScanStage::Score);
                self.progress.detail = "Scan complete".into();
                self.logs_expanded = false;
                self.push_log(
                    LogLevel::Info,
                    Some(ScanStage::Score),
                    format!("Scan completed in {:.2} s", elapsed.as_secs_f64()),
                );
            }
            Err(e) => {
                self.scan_history.insert(
                    0,
                    ScanRecord {
                        at: chrono::Utc::now().to_rfc3339(),
                        device,
                        mode,
                        duration_secs: elapsed.as_secs_f64(),
                        ok: false,
                        verdict: "failed".into(),
                        score: 0,
                        anomalies: 0,
                    },
                );
                self.scan_history.truncate(10);
                self.scan_error = Some(e.clone());
                self.progress.detail = format!("Scan failed: {e}");
                self.push_log(LogLevel::Error, None, format!("Scan failed: {e}"));
            }
        }
    }

    /// Clear the finished/failed scan state so a fresh scan can be configured.
    fn reset_scan_view(&mut self) {
        self.report = None;
        self.report_json.clear();
        self.scan_error = None;
        self.scan_finished = None;
        self.scan_started = None;
        self.scan_device_path = None;
        self.progress = ProgressState::default();
        self.logs.clear();
        self.logs_expanded = true;
        self.last_save = None;
        self.last_log_save = None;
    }

    fn try_elevate(&mut self, ctx: &egui::Context) {
        match platform::relaunch_elevated() {
            Ok(()) => {
                self.elevation_error = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(e) => self.elevation_error = Some(e),
        }
    }

    fn open_picker(&mut self, target: PickTarget, kind: PickKind, current: &str, fallback: &str) {
        let cur = current.trim();
        let start = if cur.is_empty() {
            None
        } else {
            Some(PathBuf::from(cur))
        };
        let name = if kind == PickKind::Save && !cur.is_empty() {
            start
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| fallback.to_string())
        } else {
            fallback.to_string()
        };
        self.picker = Some(FilePicker::new(target, kind, start.as_deref(), &name));
    }

    fn apply_pick(&mut self, target: PickTarget, path: PathBuf) {
        let text = path.to_string_lossy().to_string();
        match target {
            PickTarget::OldManifest => {
                self.diff_old = text;
                // Any displayed comparison belongs to the previous paths.
                self.cancel_diff_state();
                self.diff_view = None;
                self.diff_error = None;
            }
            PickTarget::NewManifest => {
                self.diff_new = text;
                self.cancel_diff_state();
                self.diff_view = None;
                self.diff_error = None;
            }
            PickTarget::ManifestOut => self.manifest_path = text,
            PickTarget::ReportOut => self.report_out_path = text,
            PickTarget::LogOut => self.log_out_path = text,
        }
    }

    fn show_picker(&mut self, ctx: &egui::Context) {
        let mut outcome = PickerOutcome::None;
        let mut target = None;
        if let Some(picker) = self.picker.as_mut() {
            target = Some(picker.target);
            outcome = picker.show(ctx);
        }
        match outcome {
            PickerOutcome::Selected(path) => {
                if let Some(t) = target {
                    self.apply_pick(t, path);
                }
                self.picker = None;
            }
            PickerOutcome::Cancelled => self.picker = None,
            PickerOutcome::None => {}
        }
    }

    fn save_report(&mut self) {
        let path = self.report_out_path.trim().to_string();
        if path.is_empty() {
            self.last_save = Some((false, "Enter a report output path first.".into()));
            return;
        }
        if self.report_json.is_empty() {
            self.last_save = Some((false, "No completed report to save yet.".into()));
            return;
        }
        // Atomic write: a crash or full disk never leaves a truncated report
        // that looks like a valid evidence artifact.
        match custody::write_atomic(Path::new(&path), self.report_json.as_bytes()) {
            Ok(()) => self.last_save = Some((true, format!("Report saved to {path}"))),
            Err(e) => {
                self.last_save = Some((false, format!("Could not save report to {path}: {e}")))
            }
        }
    }

    fn save_process_log(&mut self) {
        let path = self.log_out_path.trim().to_string();
        if path.is_empty() {
            self.last_log_save = Some((false, "Enter a process log output path first.".into()));
            return;
        }
        if self.logs.is_empty() {
            self.last_log_save = Some((
                false,
                "No process log entries are available to save.".into(),
            ));
            return;
        }

        let status = if self.scanning {
            "IN PROGRESS"
        } else if self.scan_error.is_some() {
            "FAILED"
        } else if self.report.is_some() {
            "COMPLETE"
        } else {
            "NOT STARTED"
        };
        let device = self
            .scan_device_path
            .as_deref()
            .unwrap_or(self.manual_path.as_str());
        let elapsed = (if self.scanning {
            self.scan_started.map(|started| started.elapsed())
        } else {
            self.scan_finished
        })
        .map(|duration| format!("{:.3}s", duration.as_secs_f64()))
        .unwrap_or_else(|| "n/a".into());
        let mut contents = format!(
            "DiskProbe process evidence\nGenerated (UTC): {}\nDevice: {}\nStatus: {}\nElapsed: {}\nEvents: {}\n\n",
            chrono::Utc::now().to_rfc3339(),
            device,
            status,
            elapsed,
            self.logs.len()
        );
        for line in &self.logs {
            let stage = line.stage.map(ScanStage::label).unwrap_or("General");
            contents.push_str(&format!(
                "{} [{:<5}] [{}] {}\n",
                line.at,
                line.level.tag(),
                stage,
                line.text
            ));
        }
        match custody::write_atomic(Path::new(&path), contents.as_bytes()) {
            Ok(()) => self.last_log_save = Some((true, format!("Process log saved to {path}"))),
            Err(e) => {
                self.last_log_save =
                    Some((false, format!("Could not save process log to {path}: {e}")))
            }
        }
    }

    /// Drop any in-flight comparison and make sure its result, if it still
    /// arrives, is ignored (the request id no longer matches).
    fn cancel_diff_state(&mut self) {
        self.diff_request_id = self.diff_request_id.wrapping_add(1);
        self.diff_rx = None;
        self.diff_running = false;
        self.diff_started = None;
    }

    /// Load and compare two manifests on a worker thread: large manifests can
    /// take seconds to parse and diff, and that must not freeze the window.
    fn run_diff(&mut self, ctx: &egui::Context) {
        if self.diff_running {
            return;
        }
        let old_path = self.diff_old.trim().to_string();
        let new_path = self.diff_new.trim().to_string();
        if old_path.is_empty() || new_path.is_empty() {
            self.diff_error = Some("Choose both a baseline and a comparison manifest.".into());
            self.diff_view = None;
            return;
        }
        self.diff_request_id = self.diff_request_id.wrapping_add(1);
        let request_id = self.diff_request_id;
        let (tx, rx) = mpsc::channel::<DiffOutcome>();
        let ctx_worker = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("diskprobe-diff".into())
            .spawn(move || {
                let result = (|| -> std::result::Result<DiffView, String> {
                    let load = |p: &str,
                                label: &str|
                     -> std::result::Result<
                        diskprobe::media::diff::Manifest,
                        String,
                    > {
                        diff::load_manifest(Path::new(p))
                            .map_err(|e| format!("Could not load {label} manifest {p}: {e}"))
                    };
                    let old = load(&old_path, "baseline")?;
                    let new = load(&new_path, "comparison")?;
                    let report = diff::diff(&old, &new);
                    Ok(DiffView {
                        old_serial: old.device_serial,
                        old_scan_utc: old.scan_utc,
                        old_blocks: old.entries.len(),
                        old_block_size: old.block_size,
                        old_complete: old.complete,
                        new_serial: new.device_serial,
                        new_scan_utc: new.scan_utc,
                        new_blocks: new.entries.len(),
                        new_block_size: new.block_size,
                        new_complete: new.complete,
                        report,
                    })
                })();
                let _ = tx.send(DiffOutcome { request_id, result });
                ctx_worker.request_repaint();
            });
        match spawned {
            Ok(_handle) => {
                self.diff_rx = Some(rx);
                self.diff_running = true;
                self.diff_started = Some(Instant::now());
                self.diff_error = None;
                self.diff_view = None;
                ctx.request_repaint();
            }
            Err(e) => {
                self.diff_running = false;
                self.diff_error = Some(format!("Could not start diff worker: {e}"));
                self.diff_view = None;
            }
        }
    }

    fn poll_diff(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.diff_rx.as_ref() else {
            return;
        };
        let outcome = match rx.try_recv() {
            Ok(out) => Some(out),
            Err(TryRecvError::Empty) => {
                let timed_out = self
                    .diff_started
                    .map(|t| t.elapsed() >= DIFF_TIMEOUT)
                    .unwrap_or(false);
                if timed_out {
                    self.diff_rx = None;
                    self.diff_running = false;
                    self.diff_started = None;
                    self.diff_request_id = self.diff_request_id.wrapping_add(1);
                    self.diff_error = Some(format!(
                        "Manifest comparison did not finish within {} s; the files may be very large or on a slow drive.",
                        DIFF_TIMEOUT.as_secs()
                    ));
                    ctx.request_repaint();
                } else {
                    ctx.request_repaint_after(Duration::from_millis(50));
                }
                return;
            }
            Err(TryRecvError::Disconnected) => {
                self.diff_rx = None;
                self.diff_running = false;
                self.diff_started = None;
                self.diff_error =
                    Some("Manifest comparison worker stopped unexpectedly.".into());
                ctx.request_repaint();
                return;
            }
        };
        let Some(out) = outcome else {
            return;
        };
        self.diff_rx = None;
        self.diff_running = false;
        self.diff_started = None;
        if out.request_id != self.diff_request_id {
            return;
        }
        match out.result {
            Ok(view) => {
                self.diff_view = Some(view);
                self.diff_error = None;
            }
            Err(e) => {
                self.diff_view = None;
                self.diff_error = Some(e);
            }
        }
        ctx.request_repaint();
    }

    // ------------------------------------------------------------------ chrome

    fn ui_top(&mut self, ctx: &egui::Context) {
        let mut switch_theme = false;
        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("◈ DiskProbe")
                        .heading()
                        .strong()
                        .color(ACCENT),
                );
                ui.label(
                    RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                        .weak(),
                );
                ui.label(RichText::new("disk forensics workbench").weak());
                ui.separator();
                // Live status pill
                let (status_text, status_color) = if self.scanning {
                    ("● SCANNING", ACCENT)
                } else if self.report.is_some() {
                    ("● REPORT READY", GREEN)
                } else if self.scan_error.is_some() {
                    ("● LAST SCAN FAILED", RED)
                } else {
                    ("○ IDLE", ui.visuals().weak_text_color())
                };
                egui::Frame::group(ui.style())
                    .fill(panel_tint(ui, status_color, 0.20))
                    .stroke(egui::Stroke::new(
                        1.0_f32,
                        status_color.linear_multiply(0.6),
                    ))
                    .corner_radius(10.0)
                    .inner_margin(egui::vec2(8.0, 2.0))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(status_text)
                                .small()
                                .strong()
                                .color(vivid_on_tint(ui, status_color)),
                        );
                    });
                if self.elevation_gate_open {
                    ui.label(RichText::new("Scan device  |  Manifest diff").weak());
                } else {
                    let can_scan = self.elevated;
                    if can_scan {
                        ui.selectable_value(&mut self.tab, MainTab::Scan, "Scan device");
                    } else {
                        ui.label(
                            RichText::new("Scan device (requires elevation)")
                                .color(ui.visuals().weak_text_color()),
                        );
                    }
                    ui.selectable_value(&mut self.tab, MainTab::Diff, "Manifest diff");
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(if self.dark_theme {
                            "Light theme"
                        } else {
                            "Dark theme"
                        })
                        .clicked()
                    {
                        switch_theme = true;
                    }
                    ui.separator();
                    if self.elevated {
                        ui.label(
                            RichText::new(format!("{} (elevated)", privilege_badge()))
                                .strong()
                                .color(GREEN),
                        );
                    } else {
                        ui.label(
                            RichText::new("NOT ELEVATED")
                                .strong()
                                .color(ui.visuals().warn_fg_color),
                        );
                    }
                });
            });
            ui.add_space(6.0);
        });
        if switch_theme {
            self.dark_theme = !self.dark_theme;
            ctx.set_visuals(if self.dark_theme {
                egui::Visuals::dark()
            } else {
                egui::Visuals::light()
            });
            ctx.request_repaint();
        }
    }

    fn ui_gate(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() * 0.14).max(24.0));
                ui.heading("Elevated privileges required");
                ui.add_space(10.0);
                ui.label(format!(
                    "DiskProbe needs {} privileges to enumerate storage media and read raw devices.",
                    if cfg!(windows) { "Administrator" } else { "root" }
                ));
                ui.add_space(4.0);
                ui.label(RichText::new(privilege::elevation_hint()).weak());
                ui.add_space(20.0);
                let btn = egui::Button::new(
                    RichText::new("Restart with elevated privileges").strong(),
                )
                .min_size(egui::vec2(320.0, 42.0));
                if ui.add(btn).clicked() {
                    self.try_elevate(ctx);
                }
                if let Some(err) = &self.elevation_error {
                    ui.add_space(8.0);
                    ui.colored_label(ui.visuals().error_fg_color, err);
                }
                ui.add_space(14.0);
                if ui
                    .add(
                        egui::Button::new("Continue in manifest-diff-only mode")
                            .min_size(egui::vec2(320.0, 34.0)),
                    )
                    .clicked()
                {
                    self.tab = MainTab::Diff;
                    self.elevation_gate_open = false;
                    // The gate and tab bar were drawn above with the old state.
                    ctx.request_repaint();
                }
                ui.add_space(14.0);
                ui.label(
                    RichText::new(
                        "Manifest diff only reads JSON manifest files and does not require elevation. \
                         Device browsing and scanning stay disabled until the app is restarted elevated.",
                    )
                    .small()
                    .weak(),
                );
            });
        });
    }

    fn ui_non_elevated_banner(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("non_elevated_banner").show(ctx, |ui| {
            ui.add_space(5.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(
                        "Manifest-diff-only mode: device browsing and scanning require elevation.",
                    )
                    .color(ui.visuals().warn_fg_color),
                );
                if ui.button("Restart with elevated privileges").clicked() {
                    self.try_elevate(ctx);
                }
            });
            if let Some(err) = &self.elevation_error {
                ui.colored_label(ui.visuals().error_fg_color, err);
            }
            ui.add_space(5.0);
        });
    }

    // -------------------------------------------------------------------- scan

    fn ui_scan(&mut self, ctx: &egui::Context) {
        if !self.elevated {
            return;
        }
        self.ui_sidebar(ctx);
        egui::CentralPanel::default().show(ctx, |ui| {
            self.ui_progress(ui);
            ui.add_space(6.0);
            ui.separator();
            self.ui_report_area(ui);
        });
    }

    fn ui_sidebar(&mut self, ctx: &egui::Context) {
        let mut refresh_clicked = false;
        let mut browse_manifest = false;

        egui::SidePanel::left("device_sidebar")
            .resizable(true)
            .default_width(420.0)
            .min_width(360.0)
            .max_width(560.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("device_sidebar_content")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.heading("Storage media");
                                let device_status = if self.devices_refreshing {
                                    "Refreshing devices…".to_string()
                                } else if self.devices_loaded {
                                    format!("{} device(s) detected", self.devices.len())
                                } else {
                                    "Device list not refreshed".to_string()
                                };
                                ui.horizontal(|ui| {
                                    if self.devices_refreshing {
                                        ui.spinner();
                                    }
                                    ui.label(RichText::new(device_status).small().weak());
                                });
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let refresh = ui.add_enabled(
                                        !self.devices_refreshing,
                                        egui::Button::new(if self.devices_refreshing {
                                            "Refreshing…"
                                        } else {
                                            "Refresh"
                                        }),
                                    );
                                    if refresh
                                        .on_hover_text(
                                            "Re-enumerate connected disks. The list also refreshes when this window regains focus.",
                                        )
                                        .clicked()
                                    {
                                        refresh_clicked = true;
                                    }
                                },
                            );
                        });
                        ui.add_space(6.0);

                        if let Some(err) = &self.device_error {
                            ui.colored_label(ui.visuals().error_fg_color, err);
                        }

                        // ==================== TARGET SELECTION ====================
                        egui::Frame::group(ui.style())
                            .fill(ui.visuals().widgets.noninteractive.bg_fill)
                            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                            .corner_radius(10.0)
                            .inner_margin(14.0)
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.vertical(|ui| {
                                    // Card header
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new("🎯")
                                                .size(18.0)
                                                .color(ACCENT),
                                        );
                                        ui.label(
                                            RichText::new("Target device")
                                                .strong()
                                                .size(14.0),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                let refresh_small = ui
                                                    .add_enabled(
                                                        !self.devices_refreshing,
                                                        egui::Button::new("⟳").small(),
                                                    )
                                                    .on_hover_text(
                                                        "Refresh device list",
                                                    );
                                                if refresh_small.clicked() {
                                                    refresh_clicked = true;
                                                }
                                                if self.devices_loaded {
                                                    egui::Frame::group(ui.style())
                                                        .fill(panel_tint(ui, ACCENT, 0.30))
                                                        .stroke(egui::Stroke::new(
                                                            1.0_f32,
                                                            ACCENT,
                                                        ))
                                                        .corner_radius(8.0)
                                                        .inner_margin(egui::vec2(7.0, 1.0))
                                                        .show(ui, |ui| {
                                                            ui.label(
                                                                RichText::new(format!(
                                                                    "{}",
                                                                    self.devices.len()
                                                                ))
                                                                .small()
                                                                .strong()
                                                                .color(vivid_on_tint(ui, ACCENT)),
                                                            );
                                                        });
                                                }
                                            },
                                        );
                                    });
                                    ui.add_space(8.0);

                                    // Selected device detail card
                                    let selected_entry = self
                                        .selected_device
                                        .as_deref()
                                        .and_then(|p| {
                                            self.devices.iter().find(|d| d.path == p)
                                        })
                                        .cloned();
                                    if let Some(d) = &selected_entry {
                                        egui::Frame::group(ui.style())
                                            .fill(panel_tint(ui, GREEN, 0.18))
                                            .stroke(egui::Stroke::new(
                                                1.0_f32,
                                                GREEN.linear_multiply(0.6),
                                            ))
                                            .corner_radius(8.0)
                                            .inner_margin(10.0)
                                            .show(ui, |ui| {
                                                ui.set_min_width(ui.available_width());
                                                ui.vertical(|ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.label(
                                                            RichText::new("💽")
                                                                .size(20.0),
                                                        );
                                                        ui.vertical(|ui| {
                                                            ui.label(
                                                                RichText::new(
                                                                    d.model.as_deref().unwrap_or(&d.path),
                                                                )
                                                                .strong(),
                                                            );
                                                            ui.label(
                                                                RichText::new(&d.path)
                                                                    .monospace()
                                                                    .small()
                                                                    .color(muted_on_tint(ui)),
                                                            );
                                                        });
                                                        ui.with_layout(
                                                            egui::Layout::right_to_left(
                                                                egui::Align::Center,
                                                            ),
                                                            |ui| {
                                                                let kind = if d.removable {
                                                                    ("REMOVABLE", ORANGE)
                                                                } else {
                                                                    ("INTERNAL", ACCENT)
                                                                };
                                                                egui::Frame::group(ui.style())
                                                                    .fill(panel_tint(ui, kind.1, 0.32))
                                                                    .stroke(egui::Stroke::new(
                                                                        1.0_f32,
                                                                        kind.1,
                                                                    ))
                                                                    .corner_radius(6.0)
                                                                    .inner_margin(egui::vec2(6.0, 1.0))
                                                                    .show(ui, |ui| {
                                                                        ui.label(
                                                                            RichText::new(kind.0)
                                                                                .small()
                                                                                .strong()
                                                                                .color(vivid_on_tint(
                                                                                    ui, kind.1,
                                                                                )),
                                                                        );
                                                                    });
                                                            },
                                                        );
                                                    });
                                                    ui.add_space(6.0);
                                                    // Spec grid
                                                    egui::Grid::new("selected_device_specs")
                                                        .num_columns(2)
                                                        .spacing([16.0, 3.0])
                                                        .show(ui, |ui| {
                                                            let rows: [(&str, String); 5] = [
                                                                ("Transport", d.transport.to_uppercase()),
                                                                ("Capacity", d.size_bytes.map(format::bytes).unwrap_or_else(|| "Unknown".into())),
                                                                ("Bus", d.bus.clone().unwrap_or_else(|| "—".into())),
                                                                ("Serial", d.serial.clone().unwrap_or_else(|| "—".into())),
                                                                ("Path", d.path.clone()),
                                                            ];
                                                            for (k, v) in rows {
                                                                // Spec labels must not use `.weak()` here:
                                                                // on this card's tinted fill that was the
                                                                // illegible text in the screenshot.
                                                                ui.label(
                                                                    RichText::new(k)
                                                                        .small()
                                                                        .color(muted_on_tint(ui)),
                                                                );
                                                                ui.label(
                                                                    RichText::new(v)
                                                                        .monospace()
                                                                        .small(),
                                                                );
                                                                ui.end_row();
                                                            }
                                                        });
                                                });
                                            });
                                        ui.add_space(8.0);
                                    } else {
                                        ui.label(
                                            RichText::new(
                                                "No device selected — pick one below or enter a path manually.",
                                            )
                                            .small()
                                            .weak(),
                                        );
                                        ui.add_space(6.0);
                                    }

                                    // Device dropdown
                                    let devices = self.devices.clone();
                                    let selected = self.selected_device.clone();
                                    let mut picked_device: Option<device::DeviceEntry> = None;
                                    egui::ComboBox::from_id_salt("device_selector")
                                        .selected_text(if selected.is_some() {
                                            "Change device...".to_string()
                                        } else {
                                            "Choose a detected device...".to_string()
                                        })
                                        .width(ui.available_width())
                                        .show_ui(ui, |ui| {
                                            ui.set_max_height(320.0);
                                            egui::ScrollArea::vertical()
                                                .id_salt("device_dropdown_scroll")
                                                .auto_shrink([false, true])
                                                .show(ui, |ui| {
                                                    if devices.is_empty() && self.devices_refreshing {
                                                        ui.vertical(|ui| {
                                                            ui.add_space(6.0);
                                                            ui.horizontal(|ui| {
                                                                ui.spinner();
                                                                ui.label(
                                                                    RichText::new("Refreshing devices…")
                                                                        .strong(),
                                                                );
                                                            });
                                                            ui.add_space(6.0);
                                                        });
                                                    } else if devices.is_empty() && self.devices_loaded {
                                                        ui.vertical(|ui| {
                                                            ui.add_space(6.0);
                                                            ui.label(
                                                                RichText::new("No storage devices detected")
                                                                    .strong(),
                                                            );
                                                            ui.label(
                                                                RichText::new(
                                                                    "Click Refresh to rescan, or enter a disk image path below.",
                                                                )
                                                                .small()
                                                                .weak(),
                                                            );
                                                            ui.add_space(6.0);
                                                        });
                                                    }
                                                    for d in &devices {
                                                        if device_option_row(
                                                            ui,
                                                            d,
                                                            selected.as_deref()
                                                                == Some(d.path.as_str()),
                                                        )
                                                        .clicked
                                                        {
                                                            picked_device = Some(d.clone());
                                                        }
                                                        ui.add_space(2.0);
                                                    }
                                                });
                                        });
                                    if let Some(d) = picked_device {
                                        self.select_device(&d);
                                        // The summary card above was already
                                        // drawn this frame with the old choice.
                                        ui.ctx().request_repaint();
                                    }

                                    // Manual path / disk image entry
                                    ui.add_space(8.0);
                                    ui.separator();
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new("Manual path / disk image")
                                            .small()
                                            .strong()
                                            .weak(),
                                    );
                                    let path_resp = ui.add(
                                        egui::TextEdit::singleline(&mut self.manual_path)
                                            .desired_width(f32::INFINITY)
                                            .hint_text(
                                                "e.g. /dev/sda, \\\\.\\PhysicalDrive0 or image.dd",
                                            ),
                                    );
                                    if path_resp.changed() {
                                        self.selected_device = None;
                                        self.transport_hint = None;
                                    }
                                });
                            });

                        ui.add_space(8.0);

                        // ==================== SCAN CONFIGURATION ====================
                        egui::Frame::group(ui.style())
                            .fill(ui.visuals().widgets.noninteractive.bg_fill)
                            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                            .corner_radius(10.0)
                            .inner_margin(14.0)
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.vertical(|ui| {
                                    // Card header
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new("⚙️")
                                                .size(18.0)
                                                .color(ACCENT),
                                        );
                                        ui.label(
                                            RichText::new("Scan configuration")
                                                .strong()
                                                .size(14.0),
                                        );
                                    });
                                    ui.add_space(8.0);

                                    // Scan mode cards (full-width, click to select)
                                    ui.vertical(|ui| {
                                        if mode_card(
                                            ui,
                                            "⚡",
                                            "Metadata Probe",
                                            Some("RECOMMENDED"),
                                            "Fast identity & health probe",
                                            &[
                                                "Device identity (model, firmware, serial)",
                                                "SMART / NVMe / FARM health logs",
                                                "Timeline & partition tables",
                                            ],
                                            "Usually completes in seconds",
                                            !self.full_media,
                                        )
                                        .clicked
                                        {
                                            self.full_media = false;
                                            self.write_manifest = false;
                                            ui.ctx().request_repaint();
                                        }
                                        ui.add_space(6.0);
                                        if mode_card(
                                            ui,
                                            "🔬",
                                            "Full Media Scan",
                                            None,
                                            "Read-only analysis of every sector",
                                            &[
                                                "SHA-256 of each 1 MiB block",
                                                "Bad-sector & unreadable detection",
                                                "Optional manifest for later diffing",
                                            ],
                                            "Duration scales with capacity & interface",
                                            self.full_media,
                                        )
                                        .clicked
                                        {
                                            self.full_media = true;
                                            ui.ctx().request_repaint();
                                        }
                                    });

                                    // Manifest outputs (full-media only)
                                    if self.full_media {
                                        ui.add_space(10.0);
                                        ui.separator();
                                        ui.add_space(6.0);
                                        ui.label(
                                            RichText::new("📦 Evidence outputs")
                                                .small()
                                                .strong(),
                                        );
                                        ui.add_space(4.0);
                                        ui.checkbox(
                                            &mut self.write_manifest,
                                            RichText::new("Write block-granularity manifest")
                                                .strong(),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "Hashes every 1 MiB block for tamper-evidence and Manifest-diff comparisons.",
                                            )
                                            .small()
                                            .weak(),
                                        );
                                        if self.write_manifest {
                                            ui.add_space(4.0);
                                            ui.horizontal(|ui| {
                                                let edit_w =
                                                    (ui.available_width() - 86.0).max(80.0);
                                                ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut self.manifest_path,
                                                    )
                                                    .desired_width(edit_w)
                                                    .hint_text("manifest.json"),
                                                );
                                                if ui.button("Browse...").clicked() {
                                                    browse_manifest = true;
                                                }
                                            });
                                        }
                                    }

                                    // Advanced options
                                    ui.add_space(8.0);
                                    egui::CollapsingHeader::new(
                                        RichText::new("Advanced options").small().weak(),
                                    )
                                    .id_salt("scan_advanced")
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new("Media read retries")
                                                    .small(),
                                            );
                                            ui.add(
                                                egui::Slider::new(
                                                    &mut self.read_retries,
                                                    0..=8,
                                                )
                                                .show_value(true),
                                            );
                                        });
                                        ui.label(
                                            RichText::new(
                                                "Extra whole-segment attempts when a media read fails (0 = recommended default of 2; max 16).",
                                            )
                                            .small()
                                            .weak(),
                                        );
                                    });
                                });
                            });

                        ui.add_space(12.0);

                        // ==================== PRE-FLIGHT CHECKLIST ====================
                        let missing_path = self.manual_path.trim().is_empty();
                        let missing_manifest_path = self.full_media
                            && self.write_manifest
                            && self.manifest_path.trim().is_empty();
                        let can_start =
                            !self.scanning && !missing_path && !missing_manifest_path;

                        egui::Frame::group(ui.style())
                            .fill(ui.visuals().widgets.noninteractive.bg_fill)
                            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                            .corner_radius(10.0)
                            .inner_margin(14.0)
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new("✅")
                                                .size(16.0),
                                        );
                                        ui.label(
                                            RichText::new("Pre-flight checklist")
                                                .strong()
                                                .size(14.0),
                                        );
                                    });
                                    ui.add_space(6.0);

                                    let checks: [(&str, bool, &str); 4] = [
                                        (
                                            "Elevated privileges",
                                            self.elevated,
                                            "required for raw device access",
                                        ),
                                        (
                                            "Target device/path",
                                            !missing_path,
                                            "select a device or enter a path",
                                        ),
                                        (
                                            "Scan mode",
                                            true,
                                            if self.full_media {
                                                "full media scan"
                                            } else {
                                                "metadata probe"
                                            },
                                        ),
                                        (
                                            "Manifest output",
                                            !self.full_media
                                                || !self.write_manifest
                                                || !missing_manifest_path,
                                            "path required when manifest enabled",
                                        ),
                                    ];
                                    for (label, ok, hint) in checks {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(if ok { "✓" } else { "○" })
                                                    .strong()
                                                    .color(if ok { GREEN } else { ui.visuals().weak_text_color() }),
                                            );
                                            ui.label(RichText::new(label).small());
                                            ui.label(
                                                RichText::new(hint)
                                                    .small()
                                                    .weak(),
                                            );
                                        });
                                    }

                                    ui.add_space(8.0);
                                    ui.horizontal(|ui| {
                                        let button_width = ui.available_width();
                                        if ui
                                            .add_enabled(
                                                can_start,
                                                egui::Button::new(
                                                    RichText::new(if self.scanning {
                                                        "⏳ Scan in progress…"
                                                    } else {
                                                        "🚀 Start forensic scan"
                                                    })
                                                    .strong()
                                                    .color(Color32::from_rgb(16, 29, 46)),
                                                )
                                                .fill(ACCENT)
                                                .min_size(egui::vec2(button_width, 44.0)),
                                            )
                                            .clicked()
                                        {
                                            self.start_scan();
                                        }
                                    });
                                    if self.scanning {
                                        ui.horizontal(|ui| {
                                            let cancel_button = egui::Button::new(
                                                RichText::new("✖ Cancel scan")
                                                    .strong()
                                                    .color(Color32::WHITE),
                                            )
                                            // Darkened red: white on raw RED is
                                            // only ~3:1; this keeps the hue at ~5:1.
                                            .fill(RED.lerp_to_gamma(Color32::BLACK, 0.25))
                                            .min_size(egui::vec2(ui.available_width(), 36.0));
                                            if ui.add(cancel_button).clicked() {
                                                self.cancel_scan();
                                                ui.ctx().request_repaint();
                                            }
                                        });
                                    }

                                    ui.add_space(6.0);
                                    if self.scanning {
                                        ui.horizontal(|ui| {
                                            ui.spinner();
                                            let elapsed = self
                                                .scan_started
                                                .map(|t| t.elapsed().as_secs_f32())
                                                .unwrap_or(0.0);
                                            ui.label(
                                                RichText::new(format!(
                                                    "Working… elapsed {:.0}s",
                                                    elapsed
                                                ))
                                                .small()
                                                .weak(),
                                            );
                                        });
                                    } else if let Some(d) = self.scan_finished {
                                        ui.label(
                                            RichText::new(format!(
                                                "Last scan took {:.2} s",
                                                d.as_secs_f64()
                                            ))
                                            .small()
                                            .weak(),
                                        );
                                    }
                                    ui.label(
                                        RichText::new(
                                            "Raw device access requires Administrator on Windows or root on Linux/macOS.",
                                        )
                                        .small()
                                        .weak(),
                                    );
                                });
                            });
                    });
            });

        if refresh_clicked && !self.devices_refreshing {
            self.start_refresh_devices(ctx);
        }
        if browse_manifest {
            let current = self.manifest_path.clone();
            self.open_picker(
                PickTarget::ManifestOut,
                PickKind::Save,
                &current,
                "diskprobe_manifest.json",
            );
        }
    }

    fn ui_progress(&mut self, ui: &mut egui::Ui) {
        if self.scanning {
            let stage = self
                .progress
                .stage
                .map(|s| s.label())
                .unwrap_or("Preparing");
            let elapsed = self
                .scan_started
                .map(|t| t.elapsed().as_secs_f64())
                .unwrap_or(0.0);

            // ---- Status header card ----
            egui::Frame::group(ui.style())
                .fill(ui.visuals().widgets.noninteractive.bg_fill)
                .stroke(egui::Stroke::new(1.0_f32, ACCENT.linear_multiply(0.5)))
                .corner_radius(10.0)
                .inner_margin(16.0)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new(stage)
                                    .size(16.0)
                                    .strong()
                                    .color(ACCENT),
                            );
                            ui.label(
                                RichText::new(&self.progress.detail)
                                    .color(ui.visuals().weak_text_color()),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "Elapsed {}",
                                            fmt_duration(elapsed)
                                        ))
                                        .monospace()
                                        .small()
                                        .weak(),
                                    );
                                },
                            );
                        });

                        // ---- Stage checklist ----
                        let current_idx = self.progress.stage.map(stage_index).unwrap_or(0);
                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            for (i, s) in SCAN_STAGES.iter().enumerate() {
                                let state = if i < current_idx {
                                    PillState::Done
                                } else if i == current_idx {
                                    PillState::Active
                                } else if !self.full_media
                                    && matches!(
                                        s,
                                        ScanStage::Media | ScanStage::Manifest
                                    )
                                {
                                    PillState::Skipped
                                } else {
                                    PillState::Pending
                                };
                                let short = match s {
                                    ScanStage::Prepare => "Prepare",
                                    ScanStage::Identify => "Identify",
                                    ScanStage::Logs => "Logs",
                                    ScanStage::Timeline => "Timeline",
                                    ScanStage::Partitions => "Partitions",
                                    ScanStage::Media => "Media",
                                    ScanStage::Manifest => "Manifest",
                                    ScanStage::Score => "Score",
                                };
                                stage_pill(ui, short, state);
                            }
                        });

                        // ---- Progress bar + ETA ----
                        ui.add_space(10.0);
                        let frac = self.progress.overall.clamp(0.0, 1.0);
                        let pct = frac * 100.0;
                        let eta = if frac > 0.01 && elapsed > 0.5 {
                            let f = frac as f64;
                            let remain = elapsed * (1.0 - f) / f;
                            format!("  •  ETA ~{}", fmt_duration(remain))
                        } else {
                            String::new()
                        };
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .desired_height(10.0)
                                .show_percentage()
                                .animate(true)
                                .text(format!("{pct:.1}%{eta}")),
                        );

                        // ---- Byte/step counters + throughput ----
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if self.progress.unit == "bytes" && self.progress.total > 0 {
                                ui.label(format!(
                                    "{} / {}",
                                    scan::human_bytes(self.progress.current),
                                    scan::human_bytes(self.progress.total)
                                ));
                                if elapsed > 0.5 {
                                    let rate = self.progress.current as f64 / elapsed;
                                    ui.label(
                                        RichText::new(format!("• {} avg", fmt_rate(rate)))
                                            .monospace()
                                            .small()
                                            .weak(),
                                    );
                                }
                            } else {
                                ui.label(format!(
                                    "Step {} of {}",
                                    self.progress.current, self.progress.total
                                ));
                            }
                        });
                    });
                });

            // ---- Process log with filter ----
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.strong("Process log");
                ui.label(RichText::new(format!("({} entries)", self.logs.len())).weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.log_filter)
                            .desired_width(180.0)
                            .hint_text("Filter log..."),
                    );
                });
            });
            ui.add_space(2.0);
            self.ui_logs(ui);
            return;
        }

        if self.report.is_some() || self.scan_error.is_some() {
            if let Some(err) = self.scan_error.clone() {
                ui.add_space(4.0);
                ui.colored_label(
                    ui.visuals().error_fg_color,
                    RichText::new(format!("Scan failed: {err}")).strong(),
                );
            }
            let mut toggle_logs = false;
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if let Some(report) = self.report.as_ref() {
                    let elapsed = self
                        .scan_finished
                        .map(|d| format!(" in {}", fmt_duration(d.as_secs_f64())))
                        .unwrap_or_default();
                    ui.label(
                        RichText::new(format!(
                            "Scan complete{elapsed} — verdict: {} (prior-use score {}/100), {} anomaly(ies)",
                            format::verdict_label(&report.verdict.label),
                            report.verdict.prior_use_score,
                            report.anomalies.len()
                        ))
                        .strong(),
                    );
                } else if let Some(d) = self.scan_finished {
                    ui.label(
                        RichText::new(format!(
                            "Last scan attempt ended after {}",
                            fmt_duration(d.as_secs_f64())
                        ))
                        .weak(),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let label = if self.logs_expanded {
                        "Hide process log"
                    } else {
                        "Show process log"
                    };
                    if ui.button(label).clicked() {
                        toggle_logs = true;
                    }
                });
            });
            if toggle_logs {
                self.logs_expanded = !self.logs_expanded;
            }
            if self.logs_expanded {
                ui.add_space(4.0);
                self.ui_logs(ui);
            }
            return;
        }

        self.ui_ready_dashboard(ui);
    }

    fn ui_ready_dashboard(&self, ui: &mut egui::Ui) {
        let path = self.manual_path.trim();
        let selected = self
            .devices
            .iter()
            .find(|device| Self::same_device_path(&device.path, path));

        // Hero section with modern styling
        ui.add_space(16.0);
        egui::Frame::group(ui.style())
            .fill(ui.visuals().faint_bg_color)
            .stroke(egui::Stroke::new(1.0_f32, ACCENT.linear_multiply(0.5)))
            .corner_radius(12.0)
            .inner_margin(24.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("🎯")
                                    .size(32.0)
                                    .color(ACCENT),
                            );
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Scan Workspace")
                                        .size(24.0)
                                        .strong(),
                                );
                                ui.label(
                                    RichText::new("Configure your forensic analysis")
                                        .small()
                                        .weak(),
                                );
                            });
                        });
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        egui::Frame::group(ui.style())
                            .fill(panel_tint(ui, GREEN, 0.30))
                            .stroke(egui::Stroke::new(1.0_f32, GREEN))
                            .corner_radius(4.0)
                            .inner_margin(egui::vec2(12.0, 6.0))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("READY")
                                        .strong()
                                        .color(vivid_on_tint(ui, GREEN)),
                                );
                            });
                    });
                });
            });

        ui.add_space(16.0);

        // ---- Session stats row ----
        ui.horizontal_wrapped(|ui| {
            let avg = if self.session_scans > 0 {
                fmt_duration(self.session_scan_secs / self.session_scans as f64)
            } else {
                "—".to_string()
            };
            stat_tile(
                ui,
                "💾",
                "Devices detected",
                &self.devices.len().to_string(),
                ACCENT,
            );
            stat_tile(
                ui,
                "🔬",
                "Scans this session",
                &self.session_scans.to_string(),
                PURPLE,
            );
            stat_tile(
                ui,
                "⏱️",
                "Avg scan time",
                &avg,
                ORANGE,
            );
            stat_tile(
                ui,
                "⚠️",
                "Anomalies found",
                &self.session_anomalies.to_string(),
                if self.session_anomalies > 0 { ORANGE } else { GREEN },
            );
        });

        ui.add_space(20.0);

        // Target overview card
        egui::Frame::group(ui.style())
            .fill(ui.visuals().widgets.noninteractive.bg_fill)
            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
            .corner_radius(8.0)
            .inner_margin(16.0)
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("TARGET DEVICE")
                            .small()
                            .strong()
                            .color(ACCENT),
                    );
                    ui.add_space(8.0);

                    if let Some(device) = selected {
                        ui.horizontal_wrapped(|ui| {
                            // Device icon and name
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(device.model.as_deref().unwrap_or(&device.path))
                                        .size(18.0)
                                        .strong(),
                                );
                                ui.label(
                                    RichText::new(&device.path)
                                        .monospace()
                                        .small()
                                        .weak(),
                                );
                            });

                            ui.separator();

                            // Transport and capacity
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(device.transport.to_uppercase())
                                        .strong()
                                        .color(ACCENT),
                                );
                                if let Some(size) = device.size_bytes {
                                    ui.label(format!("Capacity: {}", format::bytes(size)));
                                }
                            });

                            ui.separator();

                            // Additional details
                            ui.vertical(|ui| {
                                if let Some(bus) = device.bus.as_deref() {
                                    ui.label(format!("Interface: {bus}"));
                                }
                                if let Some(serial) = device.serial.as_deref() {
                                    ui.label(format!("Serial: {serial}"));
                                }
                                if device.removable {
                                    ui.label(
                                        RichText::new("Removable Device")
                                            .small()
                                            .color(ui.visuals().warn_fg_color),
                                    );
                                }
                            });
                        });
                    } else if !path.is_empty() {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("💾")
                                    .size(24.0)
                                    .color(ACCENT),
                            );
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(path)
                                        .monospace()
                                        .strong(),
                                );
                                ui.label(
                                    RichText::new("Custom device path")
                                        .small()
                                        .weak(),
                                );
                            });
                        });
                    } else {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("⚠️")
                                    .size(24.0)
                                    .color(ui.visuals().warn_fg_color),
                            );
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("No device selected")
                                        .strong()
                                        .color(ui.visuals().warn_fg_color),
                                );
                                ui.label(
                                    RichText::new("Select a device from the sidebar to begin")
                                        .small()
                                        .weak(),
                                );
                            });
                        });
                    }
                });
            });

        ui.add_space(24.0);

        // Collection plan section
        egui::Frame::group(ui.style())
            .fill(ui.visuals().widgets.noninteractive.bg_fill)
            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
            .corner_radius(8.0)
            .inner_margin(16.0)
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("📋")
                                .size(20.0)
                                .color(ACCENT),
                        );
                        ui.label(
                            RichText::new("Analysis Plan")
                                .size(16.0)
                                .strong(),
                        );
                    });
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("DiskProbe will collect the following forensic data:")
                            .small()
                            .weak(),
                    );
                    ui.add_space(12.0);

                    // Modern card grid
                    ui.horizontal_wrapped(|ui| {
                        analysis_card(
                            ui,
                            "🆔",
                            "IDENTITY",
                            "Device identification",
                            "Model, firmware, serial number, and capacity information",
                        );
                        analysis_card(
                            ui,
                            "💓",
                            "HEALTH",
                            "Health monitoring",
                            "SMART attributes, NVMe health metrics, and FARM data",
                        );
                        analysis_card(
                            ui,
                            "🔍",
                            "HIDDEN",
                            "Hidden area detection",
                            "HPA/DCO checks and manufacturer-reserved regions",
                        );
                        analysis_card(
                            ui,
                            "📅",
                            "TIMELINE",
                            "Temporal analysis",
                            "Filesystem timestamps and device-reported events",
                        );
                    });
                });
            });

        ui.add_space(16.0);

        // Scan configuration summary
        egui::Frame::group(ui.style())
            .fill(ui.visuals().widgets.noninteractive.bg_fill)
            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
            .corner_radius(8.0)
            .inner_margin(16.0)
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("⚙️")
                                .size(20.0)
                                .color(ACCENT),
                        );
                        ui.label(
                            RichText::new("Configuration")
                                .size(16.0)
                                .strong(),
                        );
                    });
                    ui.add_space(12.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("Scan Mode")
                                    .small()
                                    .weak(),
                            );
                            if self.full_media {
                                ui.label(
                                    RichText::new("🔬 Full Media Scan")
                                        .strong()
                                        .color(ACCENT),
                                );
                                ui.label(
                                    RichText::new("Complete SHA-256 analysis of all sectors")
                                        .small()
                                        .weak(),
                                );
                            } else {
                                ui.label(
                                    RichText::new("⚡ Metadata Probe")
                                        .strong()
                                        .color(GREEN),
                                );
                                ui.label(
                                    RichText::new("Device identification and logs only")
                                        .small()
                                        .weak(),
                                );
                            }
                        });

                        if self.full_media && self.write_manifest {
                            ui.separator();
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Manifest Output")
                                        .small()
                                        .weak(),
                                );
                                ui.label(
                                    RichText::new(&self.manifest_path)
                                        .monospace()
                                        .small(),
                                );
                            });
                        }
                    });

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("💡")
                                .color(ui.visuals().weak_text_color()),
                        );
                        ui.label(
                            RichText::new(
                                "After scanning, review the forensic report and export process logs for chain of custody.",
                            )
                            .small()
                            .weak(),
                        );
                    });
                });
            });

        // ---- Recent scans ----
        if !self.scan_history.is_empty() {
            ui.add_space(24.0);
            egui::Frame::group(ui.style())
                .fill(ui.visuals().widgets.noninteractive.bg_fill)
                .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                .corner_radius(8.0)
                .inner_margin(16.0)
                .show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("🕘")
                                    .size(20.0)
                                    .color(ACCENT),
                            );
                            ui.label(
                                RichText::new("Recent scans")
                                    .size(16.0)
                                    .strong(),
                            );
                            ui.label(
                                RichText::new("(this session)")
                                    .small()
                                    .weak(),
                            );
                        });
                        ui.add_space(10.0);
                        egui::Grid::new("scan_history_grid")
                            .num_columns(6)
                            .spacing([14.0, 6.0])
                            .striped(true)
                            .show(ui, |ui| {
                                for h in [
                                    "Time (UTC)",
                                    "Device",
                                    "Mode",
                                    "Duration",
                                    "Verdict",
                                    "Anomalies",
                                ] {
                                    ui.label(RichText::new(h).small().strong().weak());
                                }
                                ui.end_row();
                                for rec in self.scan_history.iter().take(8) {
                                    let time = rec
                                        .at
                                        .get(11..19)
                                        .unwrap_or(rec.at.as_str());
                                    let device_short: String = rec
                                        .device
                                        .rsplit(['\\', '/'])
                                        .next()
                                        .unwrap_or(&rec.device)
                                        .chars()
                                        .take(24)
                                        .collect();
                                    ui.label(RichText::new(time).monospace().small().weak());
                                    ui.label(
                                        RichText::new(device_short)
                                            .monospace()
                                            .small(),
                                    );
                                    ui.label(
                                        RichText::new(rec.mode)
                                            .small()
                                            .color(if rec.mode == "Full media" {
                                                ACCENT
                                            } else {
                                                GREEN
                                            }),
                                    );
                                    ui.label(
                                        RichText::new(fmt_duration(rec.duration_secs))
                                            .monospace()
                                            .small(),
                                    );
                                    let verdict_color = if !rec.ok {
                                        ui.visuals().error_fg_color
                                    } else {
                                        match rec.verdict.as_str() {
                                            "fresh" => GREEN,
                                            "inconclusive" => ui.visuals().warn_fg_color,
                                            "likely_previously_used" => ORANGE,
                                            _ => ui.visuals().error_fg_color,
                                        }
                                    };
                                    let verdict_text = if rec.ok {
                                        format!("{} ({})", rec.verdict, rec.score)
                                    } else {
                                        rec.verdict.clone()
                                    };
                                    ui.label(
                                        RichText::new(verdict_text)
                                            .small()
                                            .strong()
                                            .color(verdict_color),
                                    );
                                    ui.label(
                                        RichText::new(rec.anomalies.to_string())
                                            .monospace()
                                            .small()
                                            .color(if rec.anomalies > 0 {
                                                ORANGE
                                            } else {
                                                ui.visuals().weak_text_color()
                                            }),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
                });
        }

        // ---- Tips & workflow ----
        ui.add_space(24.0);
        egui::Frame::group(ui.style())
            .fill(ui.visuals().widgets.noninteractive.bg_fill)
            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
            .corner_radius(8.0)
            .inner_margin(16.0)
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("📖")
                                .size(20.0)
                                .color(PURPLE),
                        );
                        ui.label(
                            RichText::new("Recommended workflow")
                                .size(16.0)
                                .strong(),
                        );
                    });
                    ui.add_space(10.0);
                    let tips = [
                        ("1", "Select the target device from the dropdown, or type a disk-image path manually."),
                        ("2", "Run a Metadata Probe first — it is fast and reveals identity, health logs and timeline data."),
                        ("3", "For full-disk analysis choose Full Media Scan and enable the block manifest for later comparisons."),
                        ("4", "Review the verdict and anomalies, then export the JSON report and audit log for chain of custody."),
                        ("5", "Use the Manifest diff tab to compare two full-media manifests block by block."),
                    ];
                    for (n, tip) in tips {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("({n})"))
                                    .strong()
                                    .color(ACCENT),
                            );
                            ui.label(RichText::new(tip).small());
                        });
                        ui.add_space(2.0);
                    }
                });
            });
    }

    fn ui_logs(&self, ui: &mut egui::Ui) {
        let filter = self.log_filter.trim().to_lowercase();
        let visible: Vec<&LogLine> = if filter.is_empty() {
            self.logs.iter().collect()
        } else {
            self.logs
                .iter()
                .filter(|l| {
                    l.text.to_lowercase().contains(&filter)
                        || l.level.tag().to_lowercase().contains(&filter)
                        || l.stage
                            .map(|s| s.label().to_lowercase().contains(&filter))
                            .unwrap_or(false)
                })
                .collect()
        };
        egui::ScrollArea::vertical()
            .id_salt("scan_log_scroll")
            .max_height(220.0)
            .min_scrolled_height(80.0)
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if self.logs.is_empty() {
                    ui.label(RichText::new("No log entries yet.").weak());
                    return;
                }
                if visible.is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "No entries match \"{}\".",
                            self.log_filter
                        ))
                        .weak(),
                    );
                    return;
                }
                for line in visible {
                    let color = level_color(ui, line.level);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&line.at).monospace().weak());
                        ui.label(
                            RichText::new(format!("{:<5}", line.level.tag()))
                                .monospace()
                                .strong()
                                .color(color),
                        );
                        if let Some(stage) = line.stage {
                            ui.label(RichText::new(format!("[{}]", stage.label())).small().weak());
                        }
                        ui.label(RichText::new(&line.text).monospace());
                    });
                }
            });
    }

    fn ui_process_log_export(&mut self, ui: &mut egui::Ui) {
        let mut browse_clicked = false;
        let mut save_clicked = false;
        let mut reveal_clicked = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Audit log:").strong());
            ui.add(egui::TextEdit::singleline(&mut self.log_out_path).desired_width(280.0));
            if ui.button("Browse...").clicked() {
                browse_clicked = true;
            }
            if ui
                .add_enabled(
                    !self.logs.is_empty(),
                    egui::Button::new(RichText::new("Save audit log").strong()),
                )
                .clicked()
            {
                save_clicked = true;
            }
            if ui.button("Reveal").clicked() {
                reveal_clicked = true;
            }
        });
        if let Some((ok, message)) = &self.last_log_save {
            let color = if *ok {
                GREEN
            } else {
                ui.visuals().error_fg_color
            };
            ui.colored_label(color, message);
        }
        if browse_clicked {
            let current = self.log_out_path.clone();
            self.open_picker(
                PickTarget::LogOut,
                PickKind::Save,
                &current,
                "diskprobe_evidence.log",
            );
        }
        if save_clicked {
            self.save_process_log();
        }
        if reveal_clicked {
            let path = self.log_out_path.trim().to_string();
            if !path.is_empty() {
                if let Err(e) = platform::reveal_in_file_manager(&path) {
                    self.last_log_save = Some((false, e));
                }
            }
        }
    }

    fn ui_report_area(&mut self, ui: &mut egui::Ui) {
        if self.report.is_none() {
            if self.scanning {
                ui.add_space(10.0);
                let findings: Vec<&LogLine> = self
                    .logs
                    .iter()
                    .filter(|l| {
                        l.level != LogLevel::Info
                            || l.text.starts_with("ATA IDENTIFY:")
                            || l.text.starts_with("NVMe controller:")
                            || l.text.starts_with("NVMe namespace")
                            || l.text.starts_with("OS identity fallback:")
                            || l.text.starts_with("SMART:")
                            || l.text.starts_with("NVMe SMART:")
                            || l.text.starts_with("NVMe supported log IDs:")
                            || l.text.starts_with("NVMe Global Data Erased:")
                            || l.text.starts_with("NVMe Firmware Slot:")
                            || l.text.starts_with("FARM page 1 parsed")
                            || l.text.starts_with("Filesystem:")
                            || l.text.starts_with("USBSTOR:")
                            || l.text.starts_with("Partitions:")
                            || l.text.starts_with("Capacity not reported")
                            || l.text.starts_with("Selected transport probe:")
                            || l.text.starts_with("Verdict:")
                    })
                    .collect();
                egui::Frame::group(ui.style())
                    .fill(ui.visuals().widgets.noninteractive.bg_fill)
                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                    .corner_radius(10.0)
                    .inner_margin(14.0)
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new("Live probe findings")
                                    .size(14.0)
                                    .strong()
                                    .color(ACCENT),
                            );
                            ui.label(
                                RichText::new(format!("({} item(s) collected so far)", findings.len()))
                                    .small()
                                    .weak(),
                            );
                        });
                        ui.add_space(6.0);
                        if findings.is_empty() {
                            ui.label(
                                RichText::new("Waiting for the first probe response from the device…")
                                    .small()
                                    .weak(),
                            );
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt("live_probe_findings_scroll")
                                .max_height(260.0)
                                .stick_to_bottom(true)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    for item in findings {
                                        ui.horizontal_wrapped(|ui| {
                                            if let Some(stage) = item.stage {
                                                ui.label(
                                                    RichText::new(format!("[{}]", stage.label()))
                                                        .small()
                                                        .strong()
                                                        .color(if item.level == LogLevel::Info {
                                                            ACCENT
                                                        } else {
                                                            level_color(ui, item.level)
                                                        }),
                                                );
                                            }
                                            ui.label(
                                                RichText::new(&item.text)
                                                    .small()
                                                    .monospace()
                                                    .color(if item.level == LogLevel::Info {
                                                        ui.visuals().text_color()
                                                    } else {
                                                        level_color(ui, item.level)
                                                    }),
                                            );
                                        });
                                    }
                                });
                        }
                    });
            } else if !self.logs.is_empty() {
                ui.heading("Scan evidence");
                ui.label(
                    RichText::new(
                        "A structured report is unavailable, but the complete process log can still be exported.",
                    )
                    .weak(),
                );
                self.ui_process_log_export(ui);
            }
            return;
        }

        // ---- Verdict summary banner ----
        if let Some(report) = self.report.as_ref() {
            let elapsed = self
                .scan_finished
                .map(|d| fmt_duration(d.as_secs_f64()))
                .unwrap_or_else(|| "—".into());
            let verdict_color = match report.verdict.label {
                diskprobe::model::VerdictLabel::Fresh => GREEN,
                diskprobe::model::VerdictLabel::Inconclusive => ORANGE,
                diskprobe::model::VerdictLabel::LikelyPreviouslyUsed => ORANGE,
                diskprobe::model::VerdictLabel::StrongEvidenceOfPriorUse => RED,
            };
            egui::Frame::group(ui.style())
                .fill(panel_tint(ui, verdict_color, 0.15))
                .stroke(egui::Stroke::new(1.5_f32, verdict_color.linear_multiply(0.7)))
                .corner_radius(10.0)
                .inner_margin(16.0)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("FORENSIC VERDICT")
                                    .small()
                                    .strong()
                                    .color(muted_on_tint(ui)),
                            );
                            ui.label(
                                RichText::new(format::verdict_label(&report.verdict.label))
                                    .size(20.0)
                                    .strong()
                                    .color(vivid_on_tint(ui, verdict_color)),
                            );
                        });
                        ui.separator();
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("PRIOR-USE SCORE")
                                    .small()
                                    .strong()
                                    .color(muted_on_tint(ui)),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{}/100",
                                    report.verdict.prior_use_score
                                ))
                                .size(20.0)
                                .strong(),
                            );
                        });
                        ui.separator();
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("ANOMALIES")
                                    .small()
                                    .strong()
                                    .color(muted_on_tint(ui)),
                            );
                            ui.label(
                                RichText::new(report.anomalies.len().to_string())
                                    .size(20.0)
                                    .strong()
                                    .color(if report.anomalies.is_empty() {
                                        GREEN
                                    } else {
                                        ORANGE
                                    }),
                            );
                        });
                        ui.separator();
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("DEVICE")
                                    .small()
                                    .strong()
                                    .color(muted_on_tint(ui)),
                            );
                            ui.label(
                                RichText::new(
                                    report
                                        .identity
                                        .model
                                        .as_deref()
                                        .unwrap_or(&report.device.path),
                                )
                                .strong(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} • {}",
                                    report.device.transport, elapsed
                                ))
                                .small()
                                .color(muted_on_tint(ui)),
                            );
                        });
                    });
                });
            ui.add_space(12.0);
        }

        let mut save_clicked = false;
        let mut browse_clicked = false;
        let mut new_scan_clicked = false;
        let mut reveal_report = false;
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.heading("Evidence exports");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button(
                        RichText::new("↺ New scan")
                            .strong()
                            .color(ACCENT),
                    )
                    .clicked()
                {
                    new_scan_clicked = true;
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Report output:").strong());
            ui.add(egui::TextEdit::singleline(&mut self.report_out_path).desired_width(280.0));
            if ui.button("Browse...").clicked() {
                browse_clicked = true;
            }
            if ui
                .button(RichText::new("Save report JSON").strong())
                .clicked()
            {
                save_clicked = true;
            }
            if ui.button("Reveal in Explorer").clicked() {
                reveal_report = true;
            }
        });
        if let Some((ok, msg)) = &self.last_save {
            let color = if *ok {
                GREEN
            } else {
                ui.visuals().error_fg_color
            };
            ui.colored_label(color, msg);
        }
        if browse_clicked {
            let current = self.report_out_path.clone();
            self.open_picker(
                PickTarget::ReportOut,
                PickKind::Save,
                &current,
                "diskprobe_report.json",
            );
        }
        if save_clicked {
            self.save_report();
        }
        if reveal_report {
            let path = self.report_out_path.trim().to_string();
            if !path.is_empty() {
                if let Err(e) = platform::reveal_in_file_manager(&path) {
                    self.last_save = Some((false, e));
                }
            }
        }
        if new_scan_clicked {
            self.reset_scan_view();
        }
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "The JSON report contains structured findings; the audit log records timestamped probe results and errors.",
            )
            .small()
            .weak(),
        );
        self.ui_process_log_export(ui);
        ui.add_space(5.0);

        if let Some(report) = self.report.as_ref() {
            report_view::show_report_tabs(ui, &mut self.report_tab, report, &self.report_json);
        }
    }

    // -------------------------------------------------------------------- diff

    fn ui_diff(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(8.0);
            egui::Frame::group(ui.style())
                .fill(ui.visuals().faint_bg_color)
                .stroke(egui::Stroke::new(1.0_f32, ACCENT.linear_multiply(0.5)))
                .corner_radius(10.0)
                .inner_margin(20.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("🔀")
                                .size(28.0)
                                .color(ACCENT),
                        );
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("Manifest Diff")
                                    .size(20.0)
                                    .strong(),
                            );
                            ui.label(
                                RichText::new(
                                    "Compare two block-granularity manifests (JSON) produced by full media scans. \
                                     Changed block indices map directly to offsets of index × block_size.",
                                )
                                .small()
                                .weak(),
                            );
                        });
                    });
                });
            ui.add_space(12.0);

            let mut browse_old = false;
            let mut browse_new = false;
            let mut compare = false;
            let mut swap = false;
            let mut clear = false;

            let row_w = ui.available_width();
            let edit_w = (row_w - 170.0 - 86.0 - 24.0).max(200.0);

            let mut paths_changed = false;
            egui::Grid::new("diff_paths_grid")
                .num_columns(3)
                .spacing([10.0, 8.0])
                .show(ui, |ui| {
                    ui.add_sized(
                        [150.0, 24.0],
                        egui::Label::new(RichText::new("Baseline (older)").strong()),
                    );
                    let old_resp = ui.add_sized(
                        [edit_w, 24.0],
                        egui::TextEdit::singleline(&mut self.diff_old)
                            .hint_text("path to old manifest .json"),
                    );
                    paths_changed |= old_resp.changed();
                    if ui.button("Browse...").clicked() {
                        browse_old = true;
                    }
                    ui.end_row();

                    ui.add_sized(
                        [150.0, 24.0],
                        egui::Label::new(RichText::new("Comparison (newer)").strong()),
                    );
                    let new_resp = ui.add_sized(
                        [edit_w, 24.0],
                        egui::TextEdit::singleline(&mut self.diff_new)
                            .hint_text("path to new manifest .json"),
                    );
                    paths_changed |= new_resp.changed();
                    if ui.button("Browse...").clicked() {
                        browse_new = true;
                    }
                    ui.end_row();
                });
            if paths_changed {
                // A result for the old paths would be misleading next to the
                // edited path text.
                self.cancel_diff_state();
                self.diff_view = None;
                self.diff_error = None;
            }

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let ready = !self.diff_old.trim().is_empty()
                    && !self.diff_new.trim().is_empty()
                    && !self.diff_running;
                let compare_label = if self.diff_running {
                    RichText::new("Comparing…").strong()
                } else {
                    RichText::new("Compare manifests").strong()
                };
                if ui
                    .add_enabled(ready, egui::Button::new(compare_label))
                    .clicked()
                {
                    compare = true;
                }
                if ui.button("Swap baseline / comparison").clicked() {
                    swap = true;
                }
                if ui.button("Clear").clicked() {
                    clear = true;
                }
            });

            if browse_old {
                let current = self.diff_old.clone();
                self.open_picker(
                    PickTarget::OldManifest,
                    PickKind::Open,
                    &current,
                    "baseline manifest",
                );
            }
            if browse_new {
                let current = self.diff_new.clone();
                self.open_picker(
                    PickTarget::NewManifest,
                    PickKind::Open,
                    &current,
                    "comparison manifest",
                );
            }
            if swap {
                std::mem::swap(&mut self.diff_old, &mut self.diff_new);
                self.cancel_diff_state();
                self.diff_view = None;
                self.diff_error = None;
            }
            if clear {
                self.diff_old.clear();
                self.diff_new.clear();
                self.cancel_diff_state();
                self.diff_view = None;
                self.diff_error = None;
            }
            if compare {
                self.run_diff(ctx);
            }

            ui.add_space(8.0);
            if self.diff_running {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new("Loading manifests and comparing blocks…")
                            .weak(),
                    );
                });
                ui.add_space(4.0);
            }
            if let Some(err) = self.diff_error.clone() {
                ui.colored_label(ui.visuals().error_fg_color, format!("Diff failed: {err}"));
                ui.add_space(4.0);
            }
            if let Some(view) = self.diff_view.as_ref() {
                show_diff_view(ui, view);
            } else if self.diff_error.is_none() && !self.diff_running {
                ui.add_space(6.0);
                ui.separator();
                ui.label(
                    RichText::new(
                        "Choose one baseline manifest and one newer manifest, then click Compare. \
                         The comparison stays entirely inside this window.",
                    )
                    .weak(),
                );
            }
        });
    }
}

impl eframe::App for DiskprobeApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_scan(ctx);
        self.poll_devices(ctx);
        self.poll_diff(ctx);

        // Plugging a device in/out happens outside the app. Re-enumerate when
        // the window regains focus (unless a scan is running) so a newly
        // connected device appears without requiring a manual refresh.
        if self.elevated && !self.scanning {
            let focus_gained = ctx.input(|i| {
                i.events
                    .iter()
                    .any(|e| matches!(e, egui::Event::WindowFocused(true)))
            });
            if focus_gained && !self.devices_refreshing {
                self.start_refresh_devices(ctx);
            }
        }

        self.ui_top(ctx);
        if !self.elevated && self.elevation_gate_open {
            self.ui_gate(ctx);
            self.show_picker(ctx);
            return;
        }
        if !self.elevated {
            self.ui_non_elevated_banner(ctx);
        }
        match self.tab {
            MainTab::Scan => self.ui_scan(ctx),
            MainTab::Diff => self.ui_diff(ctx),
        }
        self.show_picker(ctx);
    }
}

// ---------------------------------------------------------------- diff widgets

fn stat_card(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    ui.group(|ui| {
        ui.set_min_width(128.0);
        ui.vertical(|ui| {
            ui.label(RichText::new(label).small().weak());
            ui.label(RichText::new(value).size(20.0).strong().color(color));
        });
    });
}

fn show_diff_view(ui: &mut egui::Ui, view: &DiffView) {
    let d = &view.report;
    let weak = ui.visuals().weak_text_color();

    // Structural incompatibility (block-size mismatch, duplicate indexes)
    // carries no comparable counts; unreadable-block incompatibility does
    // carry counts over the blocks readable on both sides.
    let structural = !d.compatible
        && d.incomparable_blocks.is_empty()
        && d.changed_blocks.is_empty()
        && d.unchanged_blocks == 0
        && d.added_blocks == 0
        && d.removed_blocks == 0;
    if !structural {
        ui.horizontal_wrapped(|ui| {
            stat_card(
                ui,
                "Changed / added blocks",
                &d.changed_blocks.len().to_string(),
                ui.visuals().warn_fg_color,
            );
            stat_card(
                ui,
                "Changed bytes",
                &format::bytes(d.changed_bytes),
                ui.visuals().warn_fg_color,
            );
            stat_card(
                ui,
                "Unchanged blocks",
                &d.unchanged_blocks.to_string(),
                GREEN,
            );
            stat_card(ui, "Added blocks", &d.added_blocks.to_string(), ACCENT);
            stat_card(ui, "Removed blocks", &d.removed_blocks.to_string(), ACCENT);
            if d.unreadable_blocks > 0 {
                stat_card(
                    ui,
                    "Incomparable (unreadable) blocks",
                    &d.unreadable_blocks.to_string(),
                    ui.visuals().error_fg_color,
                );
            }
            stat_card(ui, "Block size", &format::bytes(d.block_size), weak);
        });
    }
    if let Some(note) = d.compatibility_note.as_deref() {
        ui.add_space(4.0);
        ui.colored_label(ui.visuals().error_fg_color, note);
        if structural {
            ui.label(
                RichText::new(
                    "No comparison counts are available for structurally incompatible manifests.",
                )
                .weak(),
            );
        }
    }

    if view.old_serial != view.new_serial {
        ui.add_space(4.0);
        ui.colored_label(
            ui.visuals().warn_fg_color,
            format!(
                "Note: the manifests report different device serials ({} vs {}).",
                view.old_serial, view.new_serial
            ),
        );
    }

    ui.add_space(8.0);
    egui::Grid::new("diff_meta_grid")
        .num_columns(3)
        .spacing([18.0, 6.0])
        .striped(true)
        .show(ui, |ui| {
            for h in ["Field", "Baseline", "Comparison"] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            ui.label(RichText::new("Device serial").color(weak));
            ui.label(&view.old_serial);
            ui.label(&view.new_serial);
            ui.end_row();
            ui.label(RichText::new("Scan UTC").color(weak));
            ui.label(&view.old_scan_utc);
            ui.label(&view.new_scan_utc);
            ui.end_row();
            ui.label(RichText::new("Blocks in manifest").color(weak));
            ui.label(view.old_blocks.to_string());
            ui.label(view.new_blocks.to_string());
            ui.end_row();
            ui.label(RichText::new("Block size").color(weak));
            ui.label(format::bytes(view.old_block_size));
            ui.label(format::bytes(view.new_block_size));
            ui.end_row();
            ui.label(RichText::new("Manifest complete").color(weak));
            ui.label(if view.old_complete {
                "yes"
            } else {
                "no — has unreadable blocks"
            });
            ui.label(if view.new_complete {
                "yes"
            } else {
                "no — has unreadable blocks"
            });
            ui.end_row();
        });

    if structural {
        return;
    }

    if !d.incomparable_blocks.is_empty() {
        ui.add_space(10.0);
        ui.heading(format!(
            "Incomparable blocks ({})",
            d.incomparable_blocks.len()
        ));
        ui.label(
            RichText::new(
                "These blocks could not be read on at least one side, so they are \
                 neither unchanged nor changed. They are excluded from the counts above.",
            )
            .weak(),
        );
        ui.add_space(4.0);
        let blocks = &d.incomparable_blocks;
        let block_size = d.block_size;
        ui.monospace("  block index        byte offset          size");
        egui::ScrollArea::vertical()
            .id_salt("diff_incomparable_blocks_scroll")
            .max_height(220.0)
            .auto_shrink([false, false])
            .show_rows(ui, 20.0, blocks.len(), |ui, range| {
                for i in range {
                    let idx = blocks[i];
                    let offset = idx.saturating_mul(block_size);
                    ui.monospace(format!(
                        "  {:>11}      0x{:012x}      {:>10}",
                        idx,
                        offset,
                        format::bytes(block_size)
                    ));
                }
            });
    }

    ui.add_space(10.0);
    ui.heading(format!(
        "Changed / added blocks ({})",
        d.changed_blocks.len()
    ));
    ui.label(
        RichText::new(
            "Each row is a block present in the comparison manifest whose hash is new or different. \
             Offsets are index × block_size within the new image.",
        )
        .weak(),
    );
    ui.add_space(4.0);

    if d.changed_blocks.is_empty() {
        let msg = if d.incomparable_blocks.is_empty() {
            "No changed or added blocks: all common blocks are identical."
        } else {
            "No changed or added blocks among blocks readable on both sides; incomparable blocks above were not assessed."
        };
        ui.label(RichText::new(msg).color(GREEN));
    } else {
        let blocks = &d.changed_blocks;
        let block_size = d.block_size;
        ui.monospace("  block index        byte offset          size");
        egui::ScrollArea::vertical()
            .id_salt("diff_changed_blocks_scroll")
            .max_height(300.0)
            .auto_shrink([false, false])
            .show_rows(ui, 20.0, blocks.len(), |ui, range| {
                for i in range {
                    let idx = blocks[i];
                    let offset = idx.saturating_mul(block_size);
                    ui.monospace(format!(
                        "  {:>11}      0x{:012x}      {:>10}",
                        idx,
                        offset,
                        format::bytes(block_size)
                    ));
                }
            });
    }

    if d.removed_blocks > 0 {
        ui.add_space(6.0);
        ui.label(
            RichText::new(format!(
                "{} block(s) exist only in the baseline manifest (shorter/truncated new image or missing tail).",
                d.removed_blocks
            ))
            .color(ui.visuals().warn_fg_color),
        );
    }
}
