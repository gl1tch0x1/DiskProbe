//! Read-only rendering of a full forensic [`Report`](diskprobe::model::Report),
//! organized into tabs so every collected field is visible in the GUI.

use crate::format;
use diskprobe::model::{Anomaly, Report, Severity, VerdictLabel};
use eframe::egui::{self, Color32, RichText};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportTab {
    Overview,
    Identity,
    Smart,
    Farm,
    HiddenArea,
    Nvme,
    Timeline,
    Media,
    Partitions,
    Health,
    Anomalies,
    RawJson,
}

impl ReportTab {
    pub fn label(self) -> &'static str {
        match self {
            ReportTab::Overview => "Overview",
            ReportTab::Identity => "Identity",
            ReportTab::Smart => "SMART",
            ReportTab::Farm => "FARM",
            ReportTab::HiddenArea => "HPA / DCO",
            ReportTab::Nvme => "NVMe",
            ReportTab::Timeline => "Timeline",
            ReportTab::Media => "Media",
            ReportTab::Partitions => "Partitions",
            ReportTab::Health => "Sector health",
            ReportTab::Anomalies => "Anomalies",
            ReportTab::RawJson => "Raw JSON",
        }
    }

    fn all() -> [ReportTab; 12] {
        [
            ReportTab::Overview,
            ReportTab::Identity,
            ReportTab::Smart,
            ReportTab::Farm,
            ReportTab::HiddenArea,
            ReportTab::Nvme,
            ReportTab::Timeline,
            ReportTab::Media,
            ReportTab::Partitions,
            ReportTab::Health,
            ReportTab::Anomalies,
            ReportTab::RawJson,
        ]
    }
}

fn verdict_color(ui: &egui::Ui, label: &VerdictLabel) -> Color32 {
    match label {
        VerdictLabel::Fresh => Color32::from_rgb(104, 199, 132),
        VerdictLabel::Inconclusive => ui.visuals().warn_fg_color,
        VerdictLabel::LikelyPreviouslyUsed => Color32::from_rgb(240, 160, 76),
        VerdictLabel::StrongEvidenceOfPriorUse => ui.visuals().error_fg_color,
    }
}

fn severity_color(ui: &egui::Ui, sev: &Severity) -> Color32 {
    match sev {
        Severity::Info => ui.visuals().weak_text_color(),
        Severity::Low => Color32::from_rgb(110, 170, 240),
        Severity::Medium => ui.visuals().warn_fg_color,
        Severity::High => ui.visuals().error_fg_color,
    }
}

fn weak(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).color(ui.visuals().weak_text_color()));
}

fn kv_grid(ui: &mut egui::Ui, id: &str, rows: &[(&str, String)]) {
    egui::Grid::new(id)
        .num_columns(2)
        .spacing([18.0, 6.0])
        .striped(true)
        .show(ui, |ui| {
            for (key, value) in rows {
                let muted = ui.visuals().weak_text_color();
                ui.label(RichText::new(*key).color(muted));
                ui.label(value);
                ui.end_row();
            }
        });
}

fn anomalies_list(ui: &mut egui::Ui, anomalies: &[Anomaly]) {
    if anomalies.is_empty() {
        ui.label(
            RichText::new(
                "No integrity findings in this report. Absence of findings is not proof that \
                 no tampering, reset, or abstraction occurred — only that no collected \
                 source contradicted another.",
            )
            .color(ui.visuals().weak_text_color()),
        );
        return;
    }
    for a in anomalies {
        let color = severity_color(ui, &a.severity);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("[{}]", a.severity.tag()))
                    .strong()
                    .color(color),
            );
            ui.label(RichText::new(&a.code).strong());
            ui.label(RichText::new(&a.detail));
        });
        if !a.source.is_empty() || !a.confidence.is_empty() {
            weak(
                ui,
                &format!(
                    "Source: {} · Confidence: {}",
                    if a.source.is_empty() {
                        "n/a"
                    } else {
                        &a.source
                    },
                    if a.confidence.is_empty() {
                        "n/a"
                    } else {
                        &a.confidence
                    }
                ),
            );
        }
        if !a.benign_explanations.is_empty() {
            weak(ui, "Plausible benign explanations:");
            for b in &a.benign_explanations {
                ui.label(RichText::new(format!("  • {b}")).weak());
            }
        }
        if !a.limitations.is_empty() {
            weak(ui, "Limitations:");
            for l in &a.limitations {
                ui.label(RichText::new(format!("  • {l}")).weak());
            }
        }
        ui.add_space(4.0);
    }
}

fn summary_card(ui: &mut egui::Ui, title: &str, value: &str, detail: &str, color: Color32) {
    ui.group(|ui| {
        ui.set_min_width(170.0);
        ui.vertical(|ui| {
            ui.label(RichText::new(title).small().weak());
            ui.label(RichText::new(value).strong().color(color));
            ui.label(RichText::new(detail).small().weak());
        });
    });
}

fn evidence_inventory(ui: &mut egui::Ui, report: &Report) {
    let green = Color32::from_rgb(104, 199, 132);
    let weak_color = ui.visuals().weak_text_color();
    let warn_color = ui.visuals().warn_fg_color;
    let error_color = ui.visuals().error_fg_color;
    let id = &report.identity;
    let id_fields = [
        id.model.is_some(),
        id.firmware.is_some(),
        id.serial.is_some(),
        id.capacity_lba.is_some(),
    ]
    .into_iter()
    .filter(|present| *present)
    .count();
    let identity_status = match id_fields {
        4 => ("Collected", green),
        1..=3 => ("Partial", warn_color),
        _ => ("Unavailable", error_color),
    };

    let smart_row = match report.smart.as_ref() {
        Some(s) => (
            "SMART",
            "Collected",
            format!(
                "{} attributes; POH {}; temperature {}",
                s.attributes.len(),
                format::opt(s.power_on_hours),
                s.temperature_celsius
                    .map(|t| format!("{t} C"))
                    .unwrap_or_else(|| "n/a".into())
            ),
            green,
        ),
        None => (
            "SMART",
            "Unavailable",
            "No SMART section; see the process log for the command outcome.".into(),
            warn_color,
        ),
    };
    let farm_row = match report.farm.as_ref() {
        Some(f) if f.available => ("FARM", "Collected", f.note.clone(), green),
        Some(f) => ("FARM", "Unavailable", f.note.clone(), warn_color),
        None => (
            "FARM",
            "Not queried",
            "No FARM section was produced.".into(),
            weak_color,
        ),
    };
    let hidden_row = match report.hidden_area.as_ref() {
        Some(h) => (
            "HPA / DCO",
            "Probed",
            format!(
                "HPA: {}; native max {}; DCO: {}; DCO max {}",
                format::observed_bool(h.hpa_suspected, h.native_max_lba.is_some()),
                format::opt(h.native_max_lba),
                format::observed_bool(h.dco_suspected, h.dco_max_lba.is_some()),
                format::opt(h.dco_max_lba)
            ),
            if h.native_max_lba.is_some() || h.dco_max_lba.is_some() {
                green
            } else {
                warn_color
            },
        ),
        None => (
            "HPA / DCO",
            "Not queried",
            "No hidden-area section was produced.".into(),
            weak_color,
        ),
    };
    let nvme_row = match report.nvme.as_ref() {
        Some(n) => (
            "NVMe",
            "Collected",
            format!(
                "{} supported log ID(s); percentage used {}",
                n.supported_log_ids.len(),
                n.percentage_used
                    .map(|p| format!("{p}%"))
                    .unwrap_or_else(|| "n/a".into())
            ),
            green,
        ),
        None if report.device.transport.eq_ignore_ascii_case("nvme") => (
            "NVMe",
            "Unavailable",
            "No NVMe section; see the process log for command results.".into(),
            warn_color,
        ),
        None => (
            "NVMe",
            "Not applicable",
            "The selected transport is not NVMe.".into(),
            weak_color,
        ),
    };

    let filesystem = report.timeline.filesystem.as_ref();
    let timeline_items = [
        report.timeline.allocation_time_estimate.is_some(),
        filesystem.is_some(),
        report.timeline.host_first_install.is_some(),
        report.timeline.host_last_connected.is_some(),
        report.timeline.farm_assembly_date.is_some(),
    ]
    .into_iter()
    .filter(|available| *available)
    .count();
    let timeline_row = (
        "Timeline",
        if timeline_items > 0 {
            "Collected"
        } else {
            "No evidence"
        },
        format!(
            "{}; filesystem {}; host USB history {}",
            if report.timeline.allocation_time_estimate.is_some() {
                "allocation estimate available"
            } else {
                "no allocation estimate"
            },
            filesystem
                .map(|f| f.fstype.as_str())
                .unwrap_or("not detected"),
            if report.timeline.host_first_install.is_some()
                || report.timeline.host_last_connected.is_some()
            {
                "available"
            } else {
                "not available"
            }
        ),
        if timeline_items > 0 {
            green
        } else {
            weak_color
        },
    );
    let media_row = match report.media.as_ref() {
        Some(m) => (
            "Raw media",
            if m.is_complete() {
                "Completed"
            } else if m.bytes_scanned > 0 {
                "Partial"
            } else {
                "Unavailable"
            },
            if m.is_complete() {
                format!(
                    "{} of {} scanned; SHA-256 {}",
                    format::bytes(m.bytes_scanned),
                    format::bytes(m.total_bytes),
                    m.device_sha256.as_deref().unwrap_or("n/a")
                )
            } else {
                format!(
                    "{} of {} planned bytes read; {} unreadable range(s) covering {}; no whole-device SHA-256",
                    format::bytes(m.bytes_scanned),
                    format::bytes(m.total_bytes),
                    m.unreadable_ranges.len(),
                    format::bytes(m.bytes_failed)
                )
            },
            if m.is_complete() { green } else { warn_color },
        ),
        None => (
            "Raw media",
            "Not collected",
            "Media scan was skipped, failed, or capacity was unavailable.".into(),
            weak_color,
        ),
    };
    let manifest_row = report
        .media
        .as_ref()
        .and_then(|m| m.manifest_path.as_deref())
        .map(|path| ("Manifest", "Written", path.to_string(), green))
        .unwrap_or((
            "Manifest",
            "Not requested",
            "No manifest path is recorded.".into(),
            weak_color,
        ));

    let rows = [
        (
            "Device identity",
            identity_status.0,
            format!(
                "{}; serial {}; firmware {}; capacity {} LBAs",
                format::text(id.model.as_deref()),
                format::text(id.serial.as_deref()),
                format::text(id.firmware.as_deref()),
                format::opt(id.capacity_lba)
            ),
            identity_status.1,
        ),
        smart_row,
        farm_row,
        hidden_row,
        nvme_row,
        timeline_row,
        media_row,
        manifest_row,
    ];

    egui::Grid::new("evidence_inventory")
        .num_columns(3)
        .spacing([14.0, 7.0])
        .striped(true)
        .show(ui, |ui| {
            for heading in ["Source", "Status", "Collected evidence"] {
                ui.label(RichText::new(heading).strong());
            }
            ui.end_row();
            for (source, status, detail, color) in rows {
                ui.label(RichText::new(source).strong());
                ui.label(RichText::new(status).strong().color(color));
                ui.label(detail);
                ui.end_row();
            }
        });
}

pub fn show_report_tabs(ui: &mut egui::Ui, tab: &mut ReportTab, report: &Report, json: &str) {
    ui.horizontal_wrapped(|ui| {
        for t in ReportTab::all() {
            ui.selectable_value(tab, t, t.label());
        }
    });
    let active = *tab;
    ui.separator();

    if active == ReportTab::RawJson {
        egui::ScrollArea::both()
            .id_salt("report_raw_json_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.monospace(json);
            });
        return;
    }

    egui::ScrollArea::vertical()
        .id_salt(format!("report_scroll_{}", active.label()))
        .auto_shrink([false, false])
        .show(ui, |ui| match active {
            ReportTab::Overview => overview(ui, report),
            ReportTab::Identity => identity(ui, report),
            ReportTab::Smart => smart(ui, report),
            ReportTab::Farm => farm(ui, report),
            ReportTab::HiddenArea => hidden_area(ui, report),
            ReportTab::Nvme => nvme(ui, report),
            ReportTab::Timeline => timeline(ui, report),
            ReportTab::Media => media(ui, report),
            ReportTab::Partitions => partitions(ui, report),
            ReportTab::Health => health(ui, report),
            ReportTab::Anomalies => {
                ui.heading("Integrity / inconsistencies");
                weak(
                    ui,
                    "Cross-source inconsistencies and forensic indicators. Findings are evidence, \
                     not proof of tampering: each carries its source, confidence, plausible \
                     benign explanations, and limitations. Missing findings do not prove \
                     concealment did not occur.",
                );
                ui.add_space(6.0);
                anomalies_list(ui, &report.anomalies);
            }
            ReportTab::RawJson => {}
        });
}

fn overview(ui: &mut egui::Ui, report: &Report) {
    let v = &report.verdict;
    ui.heading("Prior-use assessment");
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        summary_card(
            ui,
            "Assessment",
            format::verdict_label(&v.label),
            "Heuristic, not proof of device history",
            verdict_color(ui, &v.label),
        );
        summary_card(
            ui,
            "Prior-use score",
            &format!("{}/100", v.prior_use_score),
            "Based on recorded indicators",
            verdict_color(ui, &v.label),
        );
        summary_card(
            ui,
            "Anomalies",
            &report.anomalies.len().to_string(),
            "Cross-source or media findings",
            if report.anomalies.is_empty() {
                Color32::from_rgb(104, 199, 132)
            } else {
                ui.visuals().warn_fg_color
            },
        );
    });
    ui.add_space(4.0);
    ui.add(
        egui::ProgressBar::new(v.prior_use_score as f32 / 100.0)
            .show_percentage()
            .text(format!("{} / 100 prior-use score", v.prior_use_score)),
    );
    ui.add_space(4.0);
    weak(
        ui,
        "Assessment reflects accessible device-reported evidence. It is not proof of prior use, secure erasure, or the absence of hidden internal data.",
    );
    ui.add_space(8.0);
    if v.reasons.is_empty() {
        weak(ui, "No scoring reasons were recorded.");
    } else {
        ui.label(RichText::new("Scoring reasons").strong());
        for r in &v.reasons {
            ui.label(format!("- {r}"));
        }
    }
    ui.add_space(10.0);
    ui.separator();

    ui.heading("Device");
    let size = report
        .device
        .size_bytes
        .map(|b| format!("{} bytes ({})", b, format::bytes(b)))
        .unwrap_or_else(|| "n/a".into());
    kv_grid(
        ui,
        "overview_device",
        &[
            ("Path", report.device.path.clone()),
            ("Transport probe", report.device.transport.clone()),
            ("Model", format::string(&report.identity.model).to_string()),
            (
                "Serial",
                format::string(&report.identity.serial).to_string(),
            ),
            ("Size (device-reported)", size),
            (
                "Size (OS-reported)",
                report
                    .device
                    .os_size_bytes
                    .map(|b| format!("{} bytes ({})", b, format::bytes(b)))
                    .unwrap_or_else(|| "n/a".into()),
            ),
            ("Report schema", report.schema.clone()),
            (
                "App version",
                if report.app_version.is_empty() {
                    "n/a (pre-provenance report)".to_string()
                } else {
                    report.app_version.clone()
                },
            ),
            ("Generated (UTC)", report.generated_utc.to_rfc3339()),
            ("Anomalies", report.anomalies.len().to_string()),
        ],
    );

    ui.add_space(8.0);
    ui.separator();
    ui.heading("Evidence inventory");
    weak(
        ui,
        "Status and detail for every report source. Review the exported process log for command-level errors and warnings.",
    );
    ui.add_space(4.0);
    evidence_inventory(ui, report);

    ui.add_space(8.0);
    ui.separator();
    ui.heading("Collection provenance");
    weak(
        ui,
        "Every device/OS query issued (or deliberately not issued): source interface, exact \
         command or query, status, and bytes collected. Unsupported or device-rejected \
         queries are non-fatal but visible here; this list does not imply that every \
         possible device log was collected.",
    );
    ui.add_space(4.0);
    if report.provenance.is_empty() {
        weak(
            ui,
            "No provenance records in this report (collected before provenance tracking).",
        );
    } else {
        egui::Grid::new("provenance_grid")
            .num_columns(5)
            .spacing([14.0, 6.0])
            .striped(true)
            .show(ui, |ui| {
                for h in ["Source", "Command / query", "Status", "Bytes", "Detail"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for p in &report.provenance {
                    ui.label(&p.source);
                    ui.label(&p.command);
                    let color = match p.status {
                        diskprobe::model::CollectionStatus::Collected => {
                            Color32::from_rgb(104, 199, 132)
                        }
                        diskprobe::model::CollectionStatus::Partial => ui.visuals().warn_fg_color,
                        diskprobe::model::CollectionStatus::Unavailable
                        | diskprobe::model::CollectionStatus::NotSupported => {
                            ui.visuals().warn_fg_color
                        }
                        diskprobe::model::CollectionStatus::NotQueried => {
                            ui.visuals().weak_text_color()
                        }
                    };
                    ui.label(RichText::new(p.status.tag()).strong().color(color));
                    ui.label(
                        p.bytes_collected
                            .map(format::bytes)
                            .unwrap_or_else(|| "n/a".into()),
                    );
                    ui.label(p.detail.as_deref().unwrap_or(""));
                    ui.end_row();
                }
            });
    }

    ui.add_space(8.0);
    ui.separator();
    ui.heading("Anomalies");
    ui.add_space(4.0);
    anomalies_list(ui, &report.anomalies);
}

fn identity(ui: &mut egui::Ui, report: &Report) {
    let id = &report.identity;
    ui.heading("Identity");
    weak(
        ui,
        "From ATA IDENTIFY DEVICE or NVMe Identify Controller / Namespace.",
    );
    ui.add_space(6.0);

    let size = id
        .capacity_lba
        .and_then(|l| l.checked_mul(id.logical_sector_size.unwrap_or(512) as u64))
        .map(|b| format!("{} bytes ({})", b, format::bytes(b)))
        .unwrap_or_else(|| "n/a".into());
    let rotation = match id.rotation_rate_rpm {
        Some(0) => "0 (SSD / non-rotating)".to_string(),
        Some(r) => format!("{r} rpm"),
        None => "n/a (not reported)".to_string(),
    };
    kv_grid(
        ui,
        "identity_kv",
        &[
            ("Model", format::string(&id.model).to_string()),
            ("Firmware", format::string(&id.firmware).to_string()),
            ("Serial", format::string(&id.serial).to_string()),
            ("Part number", format::string(&id.part_number).to_string()),
            ("WWN", format::string(&id.wwn).to_string()),
            ("Capacity (LBAs)", format::opt(id.capacity_lba)),
            ("Capacity (bytes)", size),
            (
                "Logical sector size",
                id.logical_sector_size
                    .map(|s| format!("{s} bytes"))
                    .unwrap_or_else(|| "n/a".into()),
            ),
            ("Rotation rate", rotation),
        ],
    );

    ui.add_space(8.0);
    ui.heading("PSID");
    kv_grid(
        ui,
        "psid_kv",
        &[
            ("Status", format::psi_status(&id.psid.status).to_string()),
            ("Value", format::string(&id.psid.value).to_string()),
            ("Note", id.psid.note.clone()),
        ],
    );
}

fn smart(ui: &mut egui::Ui, report: &Report) {
    ui.heading("SMART");
    let Some(s) = report.smart.as_ref() else {
        weak(ui, "SMART data was not collected from this device.");
        return;
    };
    weak(ui, "ATA SMART READ DATA attributes and thresholds.");
    ui.add_space(6.0);
    kv_grid(
        ui,
        "smart_kv",
        &[
            ("Power-on hours", format::opt(s.power_on_hours)),
            ("Power cycle count", format::opt(s.power_cycle_count)),
            ("Reallocated sectors", format::opt(s.reallocated_sectors)),
            ("Pending sectors", format::opt(s.pending_sectors)),
            (
                "Uncorrectable sectors",
                format::opt(s.uncorrectable_sectors),
            ),
            ("CRC error count", format::opt(s.crc_error_count)),
            (
                "Temperature",
                s.temperature_celsius
                    .map(|t| format!("{t} C"))
                    .unwrap_or_else(|| "n/a".into()),
            ),
            (
                "Self-test log present (GPL directory)",
                format::opt_bool(s.self_test_log_present).to_string(),
            ),
            (
                "Self-test log sectors advertised",
                format::opt(s.self_test_log_sector_count),
            ),
            (
                "Last self-test status byte (page 0)",
                s.self_test_last_status
                    .map(|b| format!("0x{b:02x}"))
                    .unwrap_or_else(|| "n/a (page not collected)".into()),
            ),
            (
                "Error log present (GPL directory)",
                format::opt_bool(s.error_log_present).to_string(),
            ),
            (
                "Error log sectors advertised",
                format::opt(s.error_log_sector_count),
            ),
            (
                "Total LBAs written (attr 241)",
                format::opt(s.total_lbas_written),
            ),
            ("Total LBAs read (attr 242)", format::opt(s.total_lbas_read)),
            (
                "Lifetime counters note",
                "Attributes 241/242 are device logical-block counts when exposed; \
                 they are not OS counters and reset behaviour is vendor-specific."
                    .to_string(),
            ),
            ("Attributes parsed", s.attributes.len().to_string()),
        ],
    );
    ui.add_space(8.0);
    ui.heading("Attributes");
    if s.attributes.is_empty() {
        weak(ui, "No SMART attributes were parsed.");
        return;
    }
    egui::ScrollArea::horizontal()
        .id_salt("smart_attrs_hscroll")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            egui::Grid::new("smart_attrs_grid")
                .num_columns(7)
                .spacing([14.0, 5.0])
                .striped(true)
                .show(ui, |ui| {
                    for h in [
                        "ID",
                        "Attribute",
                        "Value",
                        "Worst",
                        "Threshold",
                        "Raw",
                        "Raw hex",
                    ] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for a in &s.attributes {
                        ui.monospace(format!("{:03}", a.id));
                        ui.label(&a.name);
                        ui.monospace(a.value.to_string());
                        ui.monospace(a.worst.to_string());
                        ui.monospace(
                            a.threshold
                                .map(|t| t.to_string())
                                .unwrap_or_else(|| "n/a".into()),
                        );
                        ui.monospace(a.raw.to_string());
                        ui.monospace(&a.raw_hex);
                        ui.end_row();
                    }
                });
        });
}

fn farm(ui: &mut egui::Ui, report: &Report) {
    ui.heading("FARM (Seagate, ATA log 0xA6)");
    let Some(f) = report.farm.as_ref() else {
        weak(ui, "FARM was not queried for this device.");
        return;
    };
    ui.add_space(6.0);
    kv_grid(
        ui,
        "farm_kv",
        &[
            ("Available", format::yes_no(f.available).to_string()),
            ("Serial", format::string(&f.serial).to_string()),
            ("Firmware", format::string(&f.firmware).to_string()),
            (
                "WWN",
                f.wwn
                    .map(|w| format!("0x{w:016x}"))
                    .unwrap_or_else(|| "n/a".into()),
            ),
            ("Power-on hours", format::opt(f.power_on_hours)),
            ("Power cycle count", format::opt(f.power_cycle_count)),
            (
                "Assembly date (YYWW)",
                format::string(&f.assembly_date_yyww).to_string(),
            ),
            ("Note", f.note.clone()),
        ],
    );
    ui.add_space(6.0);
    ui.collapsing(
        format!("Raw page bytes read ({})", f.raw_pages_read.len()),
        |ui| {
            if f.raw_pages_read.is_empty() {
                weak(ui, "No raw page bytes.");
            } else {
                ui.monospace(format::hex_dump(&f.raw_pages_read));
            }
        },
    );
}

fn hidden_area(ui: &mut egui::Ui, report: &Report) {
    ui.heading("HPA / DCO");
    let Some(h) = report.hidden_area.as_ref() else {
        weak(
            ui,
            "Hidden-area checks (HPA / DCO) were not performed for this device.",
        );
        return;
    };
    ui.add_space(6.0);
    kv_grid(
        ui,
        "hidden_kv",
        &[
            ("Addressable LBA", format::opt(h.addressable_lba)),
            ("Native max LBA", format::opt(h.native_max_lba)),
            ("DCO max LBA", format::opt(h.dco_max_lba)),
            (
                "HPA suspected",
                format::observed_bool(h.hpa_suspected, h.native_max_lba.is_some()).to_string(),
            ),
            (
                "DCO suspected",
                format::observed_bool(h.dco_suspected, h.dco_max_lba.is_some()).to_string(),
            ),
            ("Hidden sectors", format::opt(h.hidden_sectors)),
        ],
    );
}

fn nvme(ui: &mut egui::Ui, report: &Report) {
    ui.heading("NVMe");
    let Some(n) = report.nvme.as_ref() else {
        weak(ui, "NVMe data was not collected from this device.");
        return;
    };
    ui.add_space(6.0);
    let log_ids = if n.supported_log_ids.is_empty() {
        "none".to_string()
    } else {
        n.supported_log_ids
            .iter()
            .map(|id| format!("0x{id:02x}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    kv_grid(
        ui,
        "nvme_kv",
        &[
            ("Serial", format::string(&n.serial).to_string()),
            ("Model", format::string(&n.model).to_string()),
            ("Firmware", format::string(&n.firmware).to_string()),
            (
                "Vendor ID",
                n.vendor_id
                    .map(|v| format!("0x{v:04x}"))
                    .unwrap_or_else(|| "n/a".into()),
            ),
            (
                "Subsystem vendor ID",
                n.subsystem_vendor_id
                    .map(|v| format!("0x{v:04x}"))
                    .unwrap_or_else(|| "n/a".into()),
            ),
            ("NGUID", format::string(&n.nguid).to_string()),
            ("EUI64", format::string(&n.eui64).to_string()),
            ("Supported log IDs", log_ids),
            (
                "Global Data Erased",
                format::opt_bool(n.global_data_erased).to_string(),
            ),
            (
                "Data units written (512 B)",
                format::opt(n.data_units_written),
            ),
            (
                "Percentage used",
                n.percentage_used
                    .map(|p| format!("{p}%"))
                    .unwrap_or_else(|| "n/a".into()),
            ),
            (
                "Error Info first-entry error count",
                format::opt(n.error_log_error_count),
            ),
            (
                "Firmware active slot (LID 0x03)",
                n.firmware_active_slot
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "n/a".into()),
            ),
            (
                "Firmware active-slot revision",
                format::string(&n.firmware_active_slot_revision).to_string(),
            ),
        ],
    );
    weak(
        ui,
        "Log pages are queried when advertised in Supported Log Pages (LID 0x00); \
         see Collection provenance for per-page status.",
    );
}

fn timeline(ui: &mut egui::Ui, report: &Report) {
    let t = &report.timeline;
    ui.heading("Timeline");
    weak(
        ui,
        "Allocation-time values are estimates with provenance; drives do not store an activation timestamp.",
    );
    ui.add_space(6.0);

    match t.allocation_time_estimate.as_ref() {
        Some(e) => {
            kv_grid(
                ui,
                "timeline_est",
                &[
                    ("Estimated (UTC)", e.estimated_utc.to_rfc3339()),
                    ("Source", e.source.clone()),
                    ("Confidence", format!("{:.2}", e.confidence)),
                ],
            );
            ui.add_space(6.0);
            if !e.cross_checks.is_empty() {
                ui.label(RichText::new("Cross-checks").strong());
                egui::Grid::new("timeline_cross")
                    .num_columns(3)
                    .spacing([14.0, 5.0])
                    .striped(true)
                    .show(ui, |ui| {
                        for h in ["Source", "Value", "Role"] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for c in &e.cross_checks {
                            ui.label(&c.source);
                            ui.label(&c.value);
                            ui.label(&c.role);
                            ui.end_row();
                        }
                    });
            }
        }
        None => weak(ui, "No allocation-time estimate could be derived."),
    }

    ui.add_space(8.0);
    ui.heading("Filesystem");
    match t.filesystem.as_ref() {
        Some(f) => kv_grid(
            ui,
            "timeline_fs",
            &[
                ("Type", f.fstype.clone()),
                ("Device", f.device.clone()),
                (
                    "mkfs time (UTC)",
                    f.mkfs_time_utc
                        .map(|d| d.to_rfc3339())
                        .unwrap_or_else(|| "n/a".into()),
                ),
            ],
        ),
        None => weak(ui, "No supported filesystem superblock found."),
    }

    ui.add_space(8.0);
    ui.heading("Host and manufacturing");
    kv_grid(
        ui,
        "timeline_host",
        &[
            (
                "Host first install (USBSTOR)",
                t.host_first_install
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_else(|| "n/a".into()),
            ),
            (
                "Host last connected (USBSTOR)",
                t.host_last_connected
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_else(|| "n/a".into()),
            ),
            (
                "FARM assembly date",
                format::string(&t.farm_assembly_date).to_string(),
            ),
        ],
    );
}

fn media(ui: &mut egui::Ui, report: &Report) {
    ui.heading("Media scan");
    let Some(m) = report.media.as_ref() else {
        weak(
            ui,
            "No media scan result (scan was skipped, capacity was unknown, or the scan failed).",
        );
        return;
    };
    ui.add_space(6.0);
    let pct_nonzero = if m.sectors_scanned > 0 {
        format!(
            "{:.3}%",
            m.nonzero_sectors as f64 / m.sectors_scanned as f64 * 100.0
        )
    } else {
        "n/a".into()
    };
    let signatures = if m.residual_signatures.is_empty() {
        "none".to_string()
    } else {
        m.residual_signatures.join("; ")
    };
    let complete = m.is_complete();
    let device_sha = match m.device_sha256.as_deref() {
        Some(s) if complete => s.to_string(),
        _ => "n/a — partial scan: no whole-device digest exists".to_string(),
    };
    kv_grid(
        ui,
        "media_kv",
        &[
            (
                "Status",
                if complete {
                    "complete — every planned byte was read".to_string()
                } else {
                    format!("partial ({}) — see unreadable ranges below", m.status.tag())
                },
            ),
            ("Algorithm", m.algorithm.clone()),
            (
                "Planned range",
                format!(
                    "{}..{} ({} bytes)",
                    m.range_start_bytes,
                    m.range_start_bytes + m.total_bytes,
                    format::bytes(m.total_bytes)
                ),
            ),
            (
                "Chunk size",
                if m.chunk_size_bytes > 0 {
                    format::bytes(m.chunk_size_bytes)
                } else {
                    "n/a".into()
                },
            ),
            (
                "Bytes read",
                format!("{} ({})", m.bytes_scanned, format::bytes(m.bytes_scanned)),
            ),
            (
                "Bytes unreadable",
                format!("{} ({})", m.bytes_failed, format::bytes(m.bytes_failed)),
            ),
            (
                "Sectors scanned (read bytes only)",
                m.sectors_scanned.to_string(),
            ),
            (
                "Nonzero sectors (read bytes only)",
                format!("{} ({pct_nonzero})", m.nonzero_sectors),
            ),
            ("Unreadable ranges", m.unreadable_ranges.len().to_string()),
            (
                "Duration",
                if m.duration_ms > 0 {
                    format!("{} ms", m.duration_ms)
                } else {
                    "n/a".into()
                },
            ),
            ("Device SHA-256 (whole range)", device_sha),
            (
                "SHA-256 of read ranges only",
                match m.read_ranges_sha256.as_deref() {
                    Some(s) => format!(
                        "{s} — {}",
                        if complete {
                            "equals device SHA-256 on a complete scan"
                        } else {
                            "concatenated successfully-read bytes only; NOT a whole-device digest"
                        }
                    ),
                    None => "n/a — no bytes were read".to_string(),
                },
            ),
            ("Residual signatures", signatures),
            (
                "Manifest path",
                format::string(&m.manifest_path).to_string(),
            ),
        ],
    );
    ui.add_space(8.0);
    ui.heading("Unreadable ranges");
    if m.unreadable_ranges.is_empty() {
        weak(ui, "None. Every planned byte was read.");
    } else {
        weak(
            ui,
            "Exact byte ranges that could not be read after retries and smaller-read fallback. \
             No substitute bytes were inserted; offsets are absolute from the start of the planned range.",
        );
        ui.add_space(4.0);
        egui::Grid::new("media_unreadable_grid")
            .num_columns(4)
            .spacing([14.0, 5.0])
            .striped(true)
            .show(ui, |ui| {
                for h in ["Start", "End (exclusive)", "Attempts", "Final error"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for r in &m.unreadable_ranges {
                    ui.monospace(format!("0x{:012x} ({})", r.start, format::bytes(r.start)));
                    ui.monospace(format!("0x{:012x} ({})", r.end, format::bytes(r.end)));
                    ui.monospace(r.attempts.to_string());
                    ui.label(r.error.as_deref().unwrap_or("unknown"));
                    ui.end_row();
                }
            });
    }
    ui.add_space(8.0);
    weak(
        ui,
        "The media scan reflects the drive's current visible contents only; it cannot observe internal NAND remapping. \
         A partial scan's sector counts and readable-range digest cover only successfully read bytes.",
    );
}

fn partitions(ui: &mut egui::Ui, report: &Report) {
    ui.heading("Partition tables");
    let Some(p) = report.partitions.as_ref() else {
        weak(
            ui,
            "No partition analysis is present (report predates schema v0.4, capacity was unknown, or the read failed).",
        );
        return;
    };
    weak(
        ui,
        "MBR/GPT structures and signatures in the first part of the disk. Lost-partition candidates are \
         indicators from a bounded signature scan, not recovered or mountable partitions.",
    );
    ui.add_space(6.0);
    kv_grid(
        ui,
        "partitions_kv",
        &[
            (
                "Scheme",
                p.scheme.clone().unwrap_or_else(|| "none detected".into()),
            ),
            ("Protective MBR", p.protective_mbr.to_string()),
            (
                "Primary GPT valid",
                format::opt_bool(p.primary_table_valid).to_string(),
            ),
            (
                "Backup GPT valid",
                format::opt_bool(p.backup_table_valid).to_string(),
            ),
            (
                "Disk GUID",
                p.disk_guid.clone().unwrap_or_else(|| "n/a".into()),
            ),
            ("Logical sector size", format!("{} bytes", p.sector_size)),
            ("Tables read", p.tables_read.join("; ")),
            (
                "Signature scan",
                format!(
                    "{} bytes ({})",
                    p.bytes_scanned_for_signatures,
                    format::bytes(p.bytes_scanned_for_signatures)
                ),
            ),
        ],
    );
    ui.add_space(8.0);
    ui.label(RichText::new("Table entries").strong());
    if p.entries.is_empty() {
        weak(ui, "No partition entries were found.");
    } else {
        egui::Grid::new("partitions_entries_grid")
            .num_columns(7)
            .spacing([12.0, 5.0])
            .striped(true)
            .show(ui, |ui| {
                for h in [
                    "#",
                    "Source",
                    "Type",
                    "Start LBA",
                    "Sectors",
                    "Size",
                    "Name / GUID",
                ] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for e in &p.entries {
                    ui.monospace(e.index.to_string());
                    ui.label(&e.source);
                    ui.label(format!("{} ({})", e.type_name, e.type_id));
                    ui.monospace(e.start_lba.to_string());
                    ui.monospace(e.sector_count.to_string());
                    ui.label(format::bytes(e.size_bytes));
                    ui.label(
                        e.gpt_name
                            .clone()
                            .or_else(|| e.guid.clone())
                            .unwrap_or_default(),
                    );
                    ui.end_row();
                }
            });
    }
    ui.add_space(8.0);
    ui.label(RichText::new("Lost-partition candidates (indicators)").strong());
    if p.recovered_candidates.is_empty() {
        weak(
            ui,
            "No filesystem signatures were found outside declared partitions.",
        );
    } else {
        egui::Grid::new("partitions_candidates_grid")
            .num_columns(4)
            .spacing([12.0, 5.0])
            .striped(true)
            .show(ui, |ui| {
                for h in ["Start LBA", "Signature", "Confidence", "Source"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for c in &p.recovered_candidates {
                    ui.monospace(c.start_lba.to_string());
                    ui.label(&c.type_name);
                    ui.label(&c.confidence);
                    ui.label(&c.source);
                    ui.end_row();
                }
            });
    }
    if !p.issues.is_empty() {
        ui.add_space(8.0);
        ui.label(RichText::new("Table issues").strong());
        for i in &p.issues {
            ui.label(format!("[{}] {} — {}", i.severity, i.code, i.detail));
        }
    }
    ui.add_space(8.0);
    ui.label(RichText::new("Limitations").strong());
    for l in &p.limitations {
        weak(ui, &format!("- {l}"));
    }
}

fn health(ui: &mut egui::Ui, report: &Report) {
    ui.heading("Sector health");
    let Some(h) = report.health.as_ref() else {
        weak(
            ui,
            "No sector-health summary is present in this report (it predates schema v0.4).",
        );
        return;
    };
    weak(
        ui,
        "Rule-based summary of reported SMART/NVMe counters and the media scan. \
         It is not a failure prediction model; a single snapshot cannot show a trend.",
    );
    ui.add_space(6.0);
    let grade_color = match h.grade {
        diskprobe::model::HealthGrade::Healthy => Color32::from_rgb(104, 199, 132),
        diskprobe::model::HealthGrade::Caution => Color32::from_rgb(110, 170, 240),
        diskprobe::model::HealthGrade::Degraded => ui.visuals().warn_fg_color,
        diskprobe::model::HealthGrade::Critical => ui.visuals().error_fg_color,
        diskprobe::model::HealthGrade::Unknown => ui.visuals().weak_text_color(),
    };
    ui.label(
        RichText::new(format!("Grade: {}", h.grade.tag()))
            .strong()
            .color(grade_color),
    );
    ui.add_space(4.0);
    kv_grid(
        ui,
        "health_kv",
        &[
            ("Reallocated sectors", format::opt(h.reallocated_sectors)),
            ("Pending sectors", format::opt(h.pending_sectors)),
            (
                "Uncorrectable sectors",
                format::opt(h.uncorrectable_sectors),
            ),
            (
                "Reported uncorrectable errors",
                format::opt(h.reported_uncorrectable),
            ),
            ("Command timeouts", format::opt(h.command_timeouts)),
            ("Interface CRC errors", format::opt(h.crc_errors)),
            (
                "Media-scan unreadable ranges",
                h.scan_unreadable_ranges.to_string(),
            ),
            (
                "Media-scan unreadable bytes",
                format!(
                    "{} ({})",
                    h.scan_unreadable_bytes,
                    format::bytes(h.scan_unreadable_bytes)
                ),
            ),
            (
                "Read-error ratio",
                match h.read_error_ratio {
                    Some(r) => format!("{:.6}", r),
                    None => "n/a".into(),
                },
            ),
            (
                "Wear indicator",
                match h.wear_indicator_percent {
                    Some(w) => format!("{w:.1}%"),
                    None => "n/a".into(),
                },
            ),
            (
                "Temperature",
                match h.temperature_celsius {
                    Some(t) => format!("{t} °C"),
                    None => "n/a".into(),
                },
            ),
            ("Power-on hours", format::opt(h.power_on_hours)),
        ],
    );
    ui.add_space(8.0);
    ui.label(RichText::new("Observations").strong());
    if h.observations.is_empty() {
        weak(ui, "No adverse observations from the available sources.");
    } else {
        for o in &h.observations {
            ui.label(
                RichText::new(format!("[{}] {}", o.severity.tag(), o.code))
                    .strong()
                    .color(severity_color(ui, &o.severity)),
            );
            ui.label(&o.detail);
            weak(
                ui,
                &format!("Source: {} · confidence: {}", o.source, o.confidence),
            );
        }
    }
    ui.add_space(8.0);
    ui.label(RichText::new("Limitations").strong());
    for l in &h.limitations {
        weak(ui, &format!("- {l}"));
    }
}
