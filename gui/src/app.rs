//! Main GUI application: device browser, scan launcher with live progress and
//! process log, full report viewer, and manifest diff tool.

use crate::file_picker::{FilePicker, PickKind, PickTarget, PickerOutcome};
use crate::format;
use crate::platform;
use crate::report_view::{self, ReportTab};
use diskprobe::media::diff::{self, DiffReport};
use diskprobe::model::Report;
use diskprobe::scan::{self, LogLevel, ScanEvent, ScanOptions, ScanStage};
use diskprobe::{device, privilege};
use eframe::egui::{self, Color32, RichText};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

const ACCENT: Color32 = Color32::from_rgb(110, 170, 240);
const GREEN: Color32 = Color32::from_rgb(104, 199, 132);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MainTab {
    Scan,
    Diff,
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

fn ready_card(ui: &mut egui::Ui, title: &str, status: &str, detail: &str) {
    ui.group(|ui| {
        ui.set_min_width(180.0);
        ui.vertical(|ui| {
            ui.label(
                RichText::new(title)
                    .small()
                    .strong()
                    .color(ui.visuals().weak_text_color()),
            );
            ui.label(RichText::new(status).strong().color(ACCENT));
            ui.label(RichText::new(detail).small().weak());
        });
    });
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
    device_error: Option<String>,
    selected_device: Option<String>,
    manual_path: String,
    transport_hint: Option<String>,

    // Scan options
    full_media: bool,
    write_manifest: bool,
    manifest_path: String,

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
            device_error: None,
            selected_device: None,
            manual_path: String::new(),
            transport_hint: None,
            full_media: true,
            write_manifest: false,
            manifest_path: manifest_default.to_string_lossy().to_string(),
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
            picker: None,
        };
        if elevated {
            app.refresh_devices();
        }
        app
    }

    fn select_device(&mut self, d: &device::DeviceEntry) {
        self.selected_device = Some(d.path.clone());
        self.manual_path = d.path.clone();
        self.transport_hint = Some(d.transport.clone());
    }

    fn refresh_devices(&mut self) {
        if !self.elevated {
            self.device_error =
                Some("Elevated privileges are required to enumerate drives.".into());
            return;
        }
        match device::list_devices() {
            Ok(devs) => {
                self.device_error = None;
                self.devices = devs;
                self.devices_loaded = true;
                let current = self.manual_path.clone();
                if let Some(d) = self.devices.iter().find(|d| d.path == current).cloned() {
                    self.select_device(&d);
                } else if current.trim().is_empty() {
                    if let Some(first) = self.devices.first().cloned() {
                        self.select_device(&first);
                    }
                } else {
                    self.selected_device = None;
                }
            }
            Err(e) => {
                self.devices_loaded = true;
                self.device_error = Some(e.to_string());
            }
        }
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
            read_retries: 2,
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
        let cancel_clone = cancel_flag.clone();
        let spawned = std::thread::Builder::new()
            .name("diskprobe-scan".into())
            .spawn(move || {
                let tx_events = tx.clone();
                let result = scan::scan_device_with_progress(&path, &opts, |ev| {
                    if cancel_clone.load(std::sync::atomic::Ordering::Relaxed) {
                        // Check for cancellation before sending events
                        return;
                    }
                    let _ = tx_events.send(ScanMessage::Event(Box::new(ev)));
                })
                .map_err(|e| e.to_string())
                .and_then(|report| {
                    if cancel_clone.load(std::sync::atomic::Ordering::Relaxed) {
                        return Err("Scan cancelled by user".to_string());
                    }
                    serde_json::to_string_pretty(&report)
                        .map(|json| (report, json))
                        .map_err(|e| e.to_string())
                });
                if cancel_clone.load(std::sync::atomic::Ordering::Relaxed) {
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
        match res {
            Ok((report, json)) => {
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
                self.scan_error = Some(e.clone());
                self.progress.detail = format!("Scan failed: {e}");
                self.push_log(LogLevel::Error, None, format!("Scan failed: {e}"));
            }
        }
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
            PickTarget::OldManifest => self.diff_old = text,
            PickTarget::NewManifest => self.diff_new = text,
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
        match std::fs::write(&path, self.report_json.as_bytes()) {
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
        match std::fs::write(&path, contents) {
            Ok(()) => self.last_log_save = Some((true, format!("Process log saved to {path}"))),
            Err(e) => {
                self.last_log_save =
                    Some((false, format!("Could not save process log to {path}: {e}")))
            }
        }
    }

    fn run_diff(&mut self) {
        let old_path = self.diff_old.trim().to_string();
        let new_path = self.diff_new.trim().to_string();
        if old_path.is_empty() || new_path.is_empty() {
            self.diff_error = Some("Choose both a baseline and a comparison manifest.".into());
            self.diff_view = None;
            return;
        }
        let load = |p: &str, label: &str| -> Result<diskprobe::media::diff::Manifest, String> {
            diff::load_manifest(std::path::Path::new(p))
                .map_err(|e| format!("Could not load {label} manifest {p}: {e}"))
        };
        let old = match load(&old_path, "baseline") {
            Ok(m) => m,
            Err(e) => {
                self.diff_error = Some(e);
                self.diff_view = None;
                return;
            }
        };
        let new = match load(&new_path, "comparison") {
            Ok(m) => m,
            Err(e) => {
                self.diff_error = Some(e);
                self.diff_view = None;
                return;
            }
        };
        let report = diff::diff(&old, &new);
        self.diff_view = Some(DiffView {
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
        });
        self.diff_error = None;
    }

    // ------------------------------------------------------------------ chrome

    fn ui_top(&mut self, ctx: &egui::Context) {
        let mut switch_theme = false;
        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("DiskProbe").heading().strong());
                ui.label(RichText::new("disk forensics GUI").weak());
                ui.separator();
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
                                let device_status = if self.devices_loaded {
                                    format!(
                                        "{} device(s) detected",
                                        self.devices.len()
                                    )
                                } else {
                                    "Device list not refreshed".to_string()
                                };
                                ui.label(RichText::new(device_status).small().weak());
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.button("Refresh").clicked() {
                                        refresh_clicked = true;
                                    }
                                },
                            );
                        });
                        ui.add_space(6.0);

                        if let Some(err) = &self.device_error {
                            ui.colored_label(ui.visuals().error_fg_color, err);
                        }

                        ui.label(
                            RichText::new("DETECTED DEVICES")
                                .small()
                                .strong(),
                        );
                        let devices = self.devices.clone();
                        let selected = self.selected_device.clone();
                        egui::ScrollArea::vertical()
                            .id_salt("device_list")
                            .max_height(260.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                if devices.is_empty() && self.devices_loaded {
                                    ui.group(|ui| {
                                        ui.label(RichText::new("No drives detected").strong());
                                        ui.label(
                                            RichText::new(
                                                "Refresh the list or enter a device path below.",
                                            )
                                            .weak(),
                                        );
                                    });
                                }
                                for d in &devices {
                                    let is_selected =
                                        selected.as_deref() == Some(d.path.as_str());
                                    ui.group(|ui| {
                                        ui.horizontal(|ui| {
                                            let title = d.model.as_deref().unwrap_or(&d.path);
                                            if ui
                                                .selectable_label(
                                                    is_selected,
                                                    RichText::new(title).strong(),
                                                )
                                                .clicked()
                                            {
                                                self.select_device(d);
                                            }
                                            if is_selected {
                                                ui.label(
                                                    RichText::new("SELECTED")
                                                        .small()
                                                        .strong()
                                                        .color(GREEN),
                                                );
                                            }
                                        });
                                        if d.model.is_some() {
                                            ui.label(
                                                RichText::new(&d.path).monospace().small(),
                                            );
                                        }
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new(d.transport.to_uppercase())
                                                    .strong()
                                                    .color(ACCENT),
                                            );
                                            ui.label(
                                                d.size_bytes
                                                    .map(format::bytes)
                                                    .unwrap_or_else(|| "Size unknown".into()),
                                            );
                                            if let Some(bus) = d.bus.as_deref() {
                                                if !bus.eq_ignore_ascii_case(&d.transport) {
                                                    ui.label(format!("Bus: {bus}"));
                                                }
                                            }
                                            if d.removable {
                                                ui.label(
                                                    RichText::new("Removable")
                                                        .strong()
                                                        .color(ui.visuals().warn_fg_color),
                                                );
                                            }
                                        });
                                        if let Some(serial) = d.serial.as_deref() {
                                            ui.label(format!("Serial: {serial}"));
                                        }
                                    });
                                    ui.add_space(4.0);
                                }
                            });

                        ui.add_space(6.0);
                        ui.group(|ui| {
                            ui.label(RichText::new("Device path").strong());
                            ui.label(
                                RichText::new("Use a detected drive or enter a disk image path.")
                                    .small()
                                    .weak(),
                            );
                            let path_resp = ui.add(
                                egui::TextEdit::singleline(&mut self.manual_path)
                                    .desired_width(f32::INFINITY)
                                    .hint_text(
                                        "e.g. /dev/sda or \\\\.\\PhysicalDrive0",
                                    ),
                            );
                            if path_resp.changed() {
                                self.selected_device = None;
                                self.transport_hint = None;
                            }
                        });

                        ui.add_space(8.0);
                        ui.group(|ui| {
                            ui.heading("Scan profile");
                            if ui
                                .radio_value(
                                    &mut self.full_media,
                                    false,
                                    "Metadata and health probe",
                                )
                                .clicked()
                            {
                                self.write_manifest = false;
                            }
                            ui.label(
                                RichText::new(
                                    "Collects device identity, supported logs and timeline data; skips the full-media read.",
                                )
                                .small()
                            );
                            ui.add_space(4.0);
                            ui.radio_value(
                                &mut self.full_media,
                                true,
                                "Full media scan (SHA-256)",
                            );
                            ui.label(
                                RichText::new(
                                    "Reads the device in 1 MiB chunks. Duration depends on device capacity and speed.",
                                )
                                .small(),
                            );

                            ui.separator();
                            ui.label(RichText::new("Optional output").strong());
                            ui.add_enabled_ui(self.full_media, |ui| {
                                ui.checkbox(
                                    &mut self.write_manifest,
                                    "Create block-granularity manifest",
                                );
                            });
                            if !self.full_media {
                                ui.colored_label(
                                    ui.visuals().warn_fg_color,
                                    RichText::new("A manifest requires the full media scan.")
                                        .small(),
                                );
                            }
                            let manifest_enabled = self.full_media && self.write_manifest;
                            ui.add_enabled_ui(manifest_enabled, |ui| {
                                ui.horizontal(|ui| {
                                    let edit_w = (ui.available_width() - 86.0).max(80.0);
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.manifest_path)
                                            .desired_width(edit_w),
                                    );
                                    if ui.button("Browse...").clicked() {
                                        browse_manifest = true;
                                    }
                                });
                            });
                            ui.label(
                                RichText::new(
                                    "Device identification and supported logs run in both modes; unsupported commands are reported as source warnings.",
                                )
                                .small(),
                            );
                        });

                        ui.add_space(10.0);
                        let missing_path = self.manual_path.trim().is_empty();
                        let missing_manifest_path = self.full_media
                            && self.write_manifest
                            && self.manifest_path.trim().is_empty();
                        let can_start =
                            !self.scanning && !missing_path && !missing_manifest_path;
                        let start_label = if self.scanning {
                            "Scanning..."
                        } else {
                            "Start scan"
                        };
                        if ui
                            .add_enabled(
                                can_start,
                                egui::Button::new(
                                    RichText::new(start_label)
                                        .strong()
                                        .color(Color32::from_rgb(16, 29, 46)),
                                )
                                .fill(ACCENT)
                                .min_size(egui::vec2(ui.available_width(), 42.0)),
                            )
                            .clicked()
                        {
                            self.start_scan();
                        }
                        if self.scanning {
                            if ui
                                .button(
                                    RichText::new("Cancel scan")
                                        .strong()
                                        .color(Color32::from_rgb(255, 100, 100)),
                                )
                                .clicked()
                            {
                                self.cancel_scan();
                            }
                        }
                        if !self.scanning && missing_path {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                "Select a detected drive or enter a device path to continue.",
                            );
                        } else if !self.scanning && missing_manifest_path {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                "Choose a manifest output path or disable the manifest option.",
                            );
                        }

                        ui.add_space(8.0);
                        if self.scanning {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                let elapsed = self
                                    .scan_started
                                    .map(|t| t.elapsed().as_secs_f32())
                                    .unwrap_or(0.0);
                                ui.label(format!("Working... elapsed {elapsed:.1}s"));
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
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(
                                "Raw device access requires root on Linux/macOS or Administrator on Windows.",
                            )
                            .small()
                            .weak(),
                        );
                    });
            });

        if refresh_clicked {
            self.refresh_devices();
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
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                ui.label(RichText::new(stage).strong());
                ui.label(
                    RichText::new(&self.progress.detail).color(ui.visuals().weak_text_color()),
                );
            });
            ui.add_space(4.0);
            ui.add(
                egui::ProgressBar::new(self.progress.overall.clamp(0.0, 1.0))
                    .show_percentage()
                    .animate(true)
                    .text(format!(
                        "{}  —  {:.1}% overall",
                        stage,
                        self.progress.overall * 100.0
                    )),
            );
            if self.progress.unit == "bytes" && self.progress.total > 0 {
                ui.add_space(3.0);
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{} / {}",
                        scan::human_bytes(self.progress.current),
                        scan::human_bytes(self.progress.total)
                    ));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(t) = self.scan_started {
                            ui.label(format!("Elapsed {:.1}s", t.elapsed().as_secs_f32()));
                        }
                    });
                });
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.strong("Process log");
                ui.label(RichText::new(format!("({} entries)", self.logs.len())).weak());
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
                        .map(|d| format!(" in {:.2} s", d.as_secs_f64()))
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
                            "Last scan attempt ended after {:.2} s",
                            d.as_secs_f64()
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
        let selected = self.devices.iter().find(|device| device.path == path);

        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.heading("Scan workspace");
                ui.label(
                    RichText::new(
                        "Review the selected target and collection plan before starting.",
                    )
                    .weak(),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new("READY TO SCAN").strong().color(GREEN));
            });
        });

        ui.add_space(10.0);
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("SELECTED TARGET")
                            .small()
                            .strong()
                            .color(ui.visuals().weak_text_color()),
                    );
                    let name = selected
                        .and_then(|device| device.model.as_deref())
                        .unwrap_or(if path.is_empty() {
                            "No device selected"
                        } else {
                            path
                        });
                    ui.heading(name);
                    if !path.is_empty() {
                        ui.label(RichText::new(path).monospace().small().weak());
                    } else {
                        ui.label(
                            RichText::new(
                                "Select a detected drive or enter a path in the sidebar.",
                            )
                            .weak(),
                        );
                    }
                });
                ui.separator();
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("TRANSPORT")
                            .small()
                            .strong()
                            .color(ui.visuals().weak_text_color()),
                    );
                    let transport = selected
                        .map(|device| device.transport.as_str())
                        .or(self.transport_hint.as_deref())
                        .unwrap_or("Not detected");
                    ui.label(
                        RichText::new(transport.to_uppercase())
                            .strong()
                            .color(ACCENT),
                    );
                    if let Some(device) = selected {
                        if let Some(size) = device.size_bytes {
                            ui.label(format!("Capacity: {}", format::bytes(size)));
                        }
                        if let Some(bus) = device.bus.as_deref() {
                            ui.label(format!("Interface: {bus}"));
                        }
                        if let Some(serial) = device.serial.as_deref() {
                            ui.label(format!("Serial: {serial}"));
                        }
                    } else {
                        ui.label("Device details are reported after probing.");
                    }
                });
            });
        });

        ui.add_space(10.0);
        ui.heading("Collection plan");
        ui.label(
            RichText::new(
                "Each source is reported independently; unsupported device commands are recorded as warnings.",
            )
            .weak(),
        );
        ui.horizontal_wrapped(|ui| {
            ready_card(
                ui,
                "IDENTITY",
                "Planned",
                "Model, firmware, serial and capacity when reported.",
            );
            ready_card(
                ui,
                "HEALTH LOGS",
                "Planned",
                "SMART, NVMe health and FARM data when supported.",
            );
            ready_card(
                ui,
                "HIDDEN AREAS",
                "Planned",
                "HPA / DCO checks where the device exposes them.",
            );
            ready_card(
                ui,
                "TIMELINE",
                "Planned",
                "Filesystem and device-reported timestamps when available.",
            );
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(RichText::new("Full media scan").strong());
            if self.full_media {
                ui.label("Enabled: reads the full device in 1 MiB chunks and computes SHA-256.");
            } else {
                ui.label("Disabled: device metadata and supported logs only.");
            }
            if self.full_media && self.write_manifest {
                ui.label(format!("Block manifest output: {}", self.manifest_path));
            }
            ui.label(
                RichText::new(
                    "After scanning, review the structured report and export the timestamped process log.",
                )
                .small()
                .weak(),
            );
        });
    }

    fn ui_logs(&self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .id_salt("scan_log_scroll")
            .max_height(170.0)
            .min_scrolled_height(80.0)
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if self.logs.is_empty() {
                    ui.label(RichText::new("No log entries yet.").weak());
                    return;
                }
                for line in &self.logs {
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
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Process log:").strong());
            ui.add(egui::TextEdit::singleline(&mut self.log_out_path).desired_width(300.0));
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
    }

    fn ui_report_area(&mut self, ui: &mut egui::Ui) {
        if self.report.is_none() {
            if self.scanning {
                ui.add_space(18.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new(
                            "Collected data will appear here as soon as the scan completes.",
                        )
                        .weak(),
                    );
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

        let mut save_clicked = false;
        let mut browse_clicked = false;
        ui.add_space(4.0);
        ui.heading("Evidence exports");
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Report output:").strong());
            ui.add(egui::TextEdit::singleline(&mut self.report_out_path).desired_width(300.0));
            if ui.button("Browse...").clicked() {
                browse_clicked = true;
            }
            if ui
                .button(RichText::new("Save report JSON").strong())
                .clicked()
            {
                save_clicked = true;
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
            ui.add_space(4.0);
            ui.heading("Manifest diff");
            ui.label(
                RichText::new(
                    "Compare two block-granularity manifests (JSON) produced by full media scans. \
                     Manifests hash 1 MiB blocks by default, so changed block indices map directly to \
                     offsets of index × block_size.",
                )
                .weak(),
            );
            ui.add_space(10.0);

            let mut browse_old = false;
            let mut browse_new = false;
            let mut compare = false;
            let mut swap = false;
            let mut clear = false;

            let row_w = ui.available_width();
            let edit_w = (row_w - 170.0 - 86.0 - 24.0).max(200.0);

            egui::Grid::new("diff_paths_grid")
                .num_columns(3)
                .spacing([10.0, 8.0])
                .show(ui, |ui| {
                    ui.add_sized(
                        [150.0, 24.0],
                        egui::Label::new(RichText::new("Baseline (older)").strong()),
                    );
                    ui.add_sized(
                        [edit_w, 24.0],
                        egui::TextEdit::singleline(&mut self.diff_old)
                            .hint_text("path to old manifest .json"),
                    );
                    if ui.button("Browse...").clicked() {
                        browse_old = true;
                    }
                    ui.end_row();

                    ui.add_sized(
                        [150.0, 24.0],
                        egui::Label::new(RichText::new("Comparison (newer)").strong()),
                    );
                    ui.add_sized(
                        [edit_w, 24.0],
                        egui::TextEdit::singleline(&mut self.diff_new)
                            .hint_text("path to new manifest .json"),
                    );
                    if ui.button("Browse...").clicked() {
                        browse_new = true;
                    }
                    ui.end_row();
                });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let ready =
                    !self.diff_old.trim().is_empty() && !self.diff_new.trim().is_empty();
                if ui
                    .add_enabled(
                        ready,
                        egui::Button::new(RichText::new("Compare manifests").strong()),
                    )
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
                self.diff_view = None;
                self.diff_error = None;
            }
            if clear {
                self.diff_old.clear();
                self.diff_new.clear();
                self.diff_view = None;
                self.diff_error = None;
            }
            if compare {
                self.run_diff();
            }

            ui.add_space(8.0);
            if let Some(err) = self.diff_error.clone() {
                ui.colored_label(ui.visuals().error_fg_color, format!("Diff failed: {err}"));
                ui.add_space(4.0);
            }
            if let Some(view) = self.diff_view.as_ref() {
                show_diff_view(ui, view);
            } else if self.diff_error.is_none() {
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
