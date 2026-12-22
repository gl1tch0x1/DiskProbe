//! Small in-app file/folder picker so manifest and report paths can be chosen
//! by clicking instead of typing. Uses only `std::fs`, so there is no GTK/Qt
//! dependency on Linux and it behaves the same on Windows and macOS.

use crate::format;
use eframe::egui;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickTarget {
    OldManifest,
    NewManifest,
    ManifestOut,
    ReportOut,
    LogOut,
}

impl PickTarget {
    pub fn title(self) -> &'static str {
        match self {
            PickTarget::OldManifest => "Select baseline manifest",
            PickTarget::NewManifest => "Select comparison manifest",
            PickTarget::ManifestOut => "Choose manifest output file",
            PickTarget::ReportOut => "Choose report output file",
            PickTarget::LogOut => "Choose process log output file",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickKind {
    Open,
    Save,
}

pub enum PickerOutcome {
    None,
    Selected(PathBuf),
    Cancelled,
}

#[derive(Clone)]
struct EntryInfo {
    name: String,
    path: PathBuf,
    is_dir: bool,
    size: Option<u64>,
}

#[derive(Clone)]
struct DirCache {
    entries: Vec<EntryInfo>,
    timestamp: std::time::Instant,
}

impl DirCache {
    fn is_valid(&self) -> bool {
        // Cache is valid for 30 seconds
        self.timestamp.elapsed().as_secs() < 30
    }
}

pub struct FilePicker {
    pub target: PickTarget,
    pub kind: PickKind,
    dir: PathBuf,
    dir_edit: String,
    entries: Vec<EntryInfo>,
    selected: Option<PathBuf>,
    filename: String,
    error: Option<String>,
    show_all: bool,
    needs_refresh: bool,
    dir_cache: std::collections::HashMap<PathBuf, DirCache>,
}

fn absolute_dir(start: Option<&Path>) -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let candidate = match start {
        Some(p) if p.is_dir() => Some(p.to_path_buf()),
        Some(p) if p.is_file() => p.parent().map(|x| x.to_path_buf()),
        Some(p) => p.parent().map(|x| x.to_path_buf()),
        None => None,
    };
    let dir = candidate.unwrap_or(cwd);
    if dir.is_absolute() {
        dir
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(dir)
    }
}

fn places() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    if let Some(h) = home {
        out.push(("Home".into(), h));
    }
    #[cfg(windows)]
    {
        for letter in b'A'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            let p = PathBuf::from(&root);
            if p.exists() {
                out.push((root, p));
            }
        }
    }
    #[cfg(not(windows))]
    {
        out.push(("Root /".into(), PathBuf::from("/")));
        for extra in ["/mnt", "/media"] {
            let p = PathBuf::from(extra);
            if p.is_dir() {
                out.push((extra.into(), p));
            }
        }
    }
    out
}

fn is_json(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("json"))
        .unwrap_or(false)
}

impl FilePicker {
    pub fn new(
        target: PickTarget,
        kind: PickKind,
        start: Option<&Path>,
        default_filename: &str,
    ) -> Self {
        let dir = absolute_dir(start);
        let mut picker = FilePicker {
            target,
            kind,
            dir_edit: dir.to_string_lossy().to_string(),
            dir,
            entries: Vec::new(),
            selected: None,
            filename: default_filename.to_string(),
            error: None,
            show_all: false,
            needs_refresh: false,
            dir_cache: std::collections::HashMap::new(),
        };
        if let Some(p) = start {
            if p.is_file() && kind == PickKind::Open {
                picker.selected = Some(p.to_path_buf());
                if let Some(name) = p.file_name() {
                    picker.filename = name.to_string_lossy().to_string();
                }
                if let Some(parent) = p.parent() {
                    picker.dir = absolute_dir(Some(parent));
                    picker.dir_edit = picker.dir.to_string_lossy().to_string();
                }
            }
        }
        picker.refresh();
        picker
    }

    fn refresh(&mut self) {
        // Check cache first
        if let Some(cached) = self.dir_cache.get(&self.dir) {
            if cached.is_valid() {
                self.entries = cached.entries.clone();
                self.error = None;
                return;
            }
        }

        self.entries.clear();
        self.error = None;
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) => {
                self.error = Some(format!("Cannot read {}: {e}", self.dir.display()));
                return;
            }
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') && !self.show_all {
                continue;
            }
            let path = entry.path();
            let meta = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(_) => continue, // broken symlink or permission issue
            };
            let is_dir = meta.is_dir();
            let include = match self.kind {
                PickKind::Save => is_dir,
                PickKind::Open => is_dir || self.show_all || is_json(&path),
            };
            if !include {
                continue;
            }
            self.entries.push(EntryInfo {
                name,
                path,
                is_dir,
                size: if is_dir { None } else { Some(meta.len()) },
            });
        }
        self.entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });

        // Cache the results
        self.dir_cache.insert(
            self.dir.clone(),
            DirCache {
                entries: self.entries.clone(),
                timestamp: std::time::Instant::now(),
            },
        );
    }

    fn go_dir(&mut self, path: PathBuf) {
        if path.is_dir() {
            self.dir = path;
            self.dir_edit = self.dir.to_string_lossy().to_string();
            self.selected = None;
            self.refresh();
        } else {
            self.error = Some(format!("Not a directory: {}", path.display()));
        }
    }

    fn go_edit(&mut self) {
        let text = self.dir_edit.trim().trim_matches('"');
        if text.is_empty() {
            self.error = Some("Enter a folder path".into());
            return;
        }
        self.go_dir(PathBuf::from(text));
    }

    fn parent_dir(&self) -> Option<PathBuf> {
        self.dir.parent().map(|p| p.to_path_buf())
    }

    fn confirm(&mut self) -> Option<PathBuf> {
        match self.kind {
            PickKind::Open => match &self.selected {
                Some(p) if p.is_file() => Some(p.clone()),
                _ => {
                    self.error = Some("Select a file first (single click, then Choose).".into());
                    None
                }
            },
            PickKind::Save => {
                let name = self.filename.trim();
                if name.is_empty() {
                    self.error = Some("Enter a file name.".into());
                    None
                } else if name.ends_with('/') || name.ends_with('\\') {
                    self.error = Some("File name cannot end with a path separator.".into());
                    None
                } else {
                    Some(self.dir.join(name))
                }
            }
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) -> PickerOutcome {
        let mut open = true;
        let mut result: Option<PickerOutcome> = None;

        egui::Window::new(self.target.title())
            .collapsible(false)
            .resizable(true)
            .default_width(760.0)
            .default_height(560.0)
            .open(&mut open)
            .show(ctx, |ui| {
                // Quick places
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Places:").weak());
                    for (label, path) in places() {
                        if ui.button(label).clicked() {
                            self.go_dir(path);
                        }
                    }
                });
                ui.add_space(4.0);

                // Folder navigation row
                ui.horizontal(|ui| {
                    let up = self.parent_dir();
                    if ui
                        .add_enabled(up.is_some(), egui::Button::new("Up"))
                        .clicked()
                    {
                        if let Some(p) = up {
                            self.go_dir(p);
                        }
                    }
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut self.dir_edit)
                            .desired_width(ui.available_width() - 120.0),
                    );
                    let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.button("Go").clicked() || enter {
                        self.go_edit();
                    }
                });
                ui.add_space(4.0);

                // Entries list
                let entries = self.entries.clone();
                let current_dir = self.dir.clone();
                egui::ScrollArea::vertical()
                    .id_salt("file_picker_entries")
                    .max_height(300.0)
                    .min_scrolled_height(180.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if entries.is_empty() && self.error.is_none() {
                            ui.label(egui::RichText::new("(empty folder)").weak());
                        }
                        for entry in &entries {
                            let selected = self.selected.as_deref() == Some(entry.path.as_path());
                            let label = if entry.is_dir {
                                format!("[DIR]  {}", entry.name)
                            } else {
                                format!(
                                    "       {}   ({})",
                                    entry.name,
                                    format::bytes(entry.size.unwrap_or(0))
                                )
                            };
                            let resp = ui.selectable_label(selected, label);
                            if resp.clicked() {
                                if entry.is_dir {
                                    if entry.path != current_dir {
                                        self.go_dir(entry.path.clone());
                                    }
                                } else {
                                    self.selected = Some(entry.path.clone());
                                    self.filename = entry.name.clone();
                                    self.error = None;
                                }
                            }
                            if resp.double_clicked() && !entry.is_dir {
                                self.selected = Some(entry.path.clone());
                                self.filename = entry.name.clone();
                                if let Some(p) = self.confirm() {
                                    result = Some(PickerOutcome::Selected(p));
                                }
                            }
                        }
                    });

                if let Some(err) = &self.error {
                    ui.colored_label(ui.visuals().error_fg_color, err);
                }
                ui.separator();

                // Footer
                if self.kind == PickKind::Save {
                    ui.horizontal(|ui| {
                        ui.label("File name:");
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.filename).desired_width(360.0),
                        );
                        let enter =
                            resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if enter {
                            if let Some(p) = self.confirm() {
                                result = Some(PickerOutcome::Selected(p));
                            }
                        }
                    });
                } else {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Selected:").weak());
                        match &self.selected {
                            Some(p) => {
                                ui.monospace(p.to_string_lossy().to_string());
                            }
                            None => {
                                ui.label(egui::RichText::new("nothing selected").weak());
                            }
                        }
                    });
                }

                ui.horizontal(|ui| {
                    if self.kind == PickKind::Open {
                        ui.checkbox(&mut self.show_all, "Show all files (not only .json)");
                        if self.show_all != self.needs_refresh {
                            self.needs_refresh = self.show_all;
                            self.selected = None;
                            self.refresh();
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Cancel").clicked() {
                            result = Some(PickerOutcome::Cancelled);
                        }
                        let choose_label = match self.kind {
                            PickKind::Open => "Choose file",
                            PickKind::Save => "Save here",
                        };
                        if ui.button(choose_label).clicked() {
                            if let Some(p) = self.confirm() {
                                result = Some(PickerOutcome::Selected(p));
                            }
                        }
                    });
                });
            });

        if let Some(r) = result {
            return r;
        }
        if !open {
            PickerOutcome::Cancelled
        } else {
            PickerOutcome::None
        }
    }
}
