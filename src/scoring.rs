use crate::model::{Anomaly, Report, Severity, Verdict, VerdictLabel};

/// Compute a prior-use score.
///
/// Design rule: each underlying fact contributes exactly once. Cross-source
/// anomalies (FARM/IDENTIFY mismatches, HPA/DCO, near-blank media) are scored
/// through `report.anomalies` only, not a second time here.
pub fn score(report: &Report) -> Verdict {
    let mut score: i32 = 0;
    let mut reasons: Vec<String> = Vec::new();

    // Power-on hours: count once even if both SMART and FARM report it.
    let smart_poh = report
        .smart
        .as_ref()
        .and_then(|s| s.power_on_hours)
        .filter(|&p| p > 0);
    let farm_poh = report
        .farm
        .as_ref()
        .filter(|f| f.available)
        .and_then(|f| f.power_on_hours)
        .filter(|&p| p > 0);
    if let Some(p) = smart_poh.or(farm_poh) {
        score += 20;
        reasons.push(format!("Power-on hours = {p}"));
    }

    if let Some(ref s) = report.smart {
        if let Some(pc) = s.power_cycle_count {
            if pc > 0 {
                score += 10;
                reasons.push(format!("SMART power cycles = {pc}"));
            }
        }
        if let Some(r) = s.reallocated_sectors {
            if r > 0 {
                score += 15;
                reasons.push(format!("Reallocated sectors = {r}"));
            }
        }
        if s.self_test_log_present == Some(true) {
            score += 5;
            reasons.push("SMART self-test log is populated".into());
        }
        if s.error_log_present == Some(true) {
            score += 5;
            reasons.push("SMART error log is populated".into());
        }
    }

    // Serial and POH mismatches are anomalies; only the firmware mismatch is
    // scored here because it has no dedicated anomaly code.
    if let Some(ref f) = report.farm {
        if f.available {
            if let (Some(ff), Some(ifw)) = (f.firmware.as_ref(), report.identity.firmware.as_ref())
            {
                if ff != ifw {
                    score += 10;
                    reasons.push("FARM firmware != IDENTIFY firmware".into());
                }
            }
        }
    }

    if let Some(ref n) = report.nvme {
        if n.global_data_erased == Some(true) {
            score -= 30;
            reasons.push("NVMe Global Data Erased = true (fresh)".into());
        }
        if let Some(p) = n.percentage_used {
            if p > 0 {
                score += 15;
                reasons.push(format!("NVMe percentage used = {p}%"));
            }
        }
        if let Some(duw) = n.data_units_written {
            if duw > 0 {
                score += 10;
                reasons.push(format!("NVMe data units written = {duw}"));
            }
        }
    }

    if report.timeline.allocation_time_estimate.is_some() {
        score += 10;
        reasons.push("Filesystem mkfs timestamp present".into());
    }
    if report.timeline.host_first_install.is_some() {
        score += 5;
        reasons.push("Windows USBSTOR first-install present".into());
    }

    if let Some(ref m) = report.media {
        if m.nonzero_sectors > 0 && m.sectors_scanned > 0 {
            let frac = m.nonzero_sectors as f64 / m.sectors_scanned as f64;
            if frac > 0.001 {
                score += 5;
                reasons.push(format!("Nonzero sectors: {:.2}%", frac * 100.0));
            }
        }
    }

    // Anomalies contribute once, by severity. The partial-media finding is
    // a data-quality observation (the scan could not read everything), not
    // evidence of prior use, so it is excluded from the score.
    for a in &report.anomalies {
        if a.code == "MEDIA_SCAN_PARTIAL" {
            continue;
        }
        score += match a.severity {
            Severity::Info => 0,
            Severity::Low => 3,
            Severity::Medium => 8,
            Severity::High => 15,
        };
    }

    // "Fresh" is only meaningful when some device or media evidence was
    // actually collected. With nothing collected the zero score reflects
    // missing data, not a fresh device, so the verdict stays inconclusive.
    let evidence_collected = report.smart.is_some()
        || report.nvme.is_some()
        || report
            .media
            .as_ref()
            .is_some_and(|m| m.bytes_scanned > 0 || m.is_complete())
        || report.farm.as_ref().is_some_and(|f| f.available)
        || report.identity.model.is_some()
        || report.identity.serial.is_some()
        || report.identity.capacity_lba.is_some()
        || report.timeline.allocation_time_estimate.is_some()
        || report.timeline.host_first_install.is_some();
    let media_complete = report
        .media
        .as_ref()
        .map(|m| m.is_complete())
        .unwrap_or(true);
    if !evidence_collected {
        reasons.push(
            "No scored device or media evidence was collected; the score reflects missing data, not a fresh device".into(),
        );
    } else if !media_complete {
        reasons.push(
            "The media scan is partial: no verdict of \"fresh\" is issued because the unreadable ranges were not assessed".into(),
        );
    }

    let prior_use_score = score.clamp(0, 100) as u32;
    let label = match prior_use_score {
        0..=30 if evidence_collected && media_complete => VerdictLabel::Fresh,
        0..=60 => VerdictLabel::Inconclusive,
        61..=85 => VerdictLabel::LikelyPreviouslyUsed,
        _ => VerdictLabel::StrongEvidenceOfPriorUse,
    };

    Verdict {
        prior_use_score,
        label,
        reasons,
    }
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// Cross-source integrity observations. Every finding states its evidence
/// source, confidence, plausible benign explanations, and limitations.
/// Findings are indicators, never proof of tampering: counter resets,
/// firmware refurbishment, controller/bridge abstraction, and ordinary
/// vendor behaviour can produce the same observations.
pub fn detect_anomalies(report: &Report) -> Vec<Anomaly> {
    let mut out = Vec::new();

    if let Some(ref f) = report.farm {
        if f.available {
            if let (Some(fs), Some(id)) = (f.serial.as_ref(), report.identity.serial.as_ref()) {
                if fs != id {
                    out.push(Anomaly::with_evidence(
                        "FARM_IDENTIFY_SERIAL_MISMATCH",
                        Severity::High,
                        format!("FARM serial {fs} != IDENTIFY serial {id}"),
                        "Seagate FARM log 0xA6 page 1 vs ATA IDENTIFY DEVICE",
                        "high",
                        strings(&[
                            "FARM field offsets are firmware-dependent heuristics; a parser offset error can read the wrong field",
                            "A USB/RAID bridge or virtualization layer may synthesize one source from cached data",
                            "Refurbished or re-labelled drives may legitimately carry inconsistent reporting after factory service",
                        ]),
                        strings(&[
                            "A mismatch shows the two sources disagree; it does not by itself prove deliberate tampering",
                            "Absence of a mismatch does not prove either source is authentic",
                        ]),
                    ));
                }
            }
            if let (Some(f_poh), Some(s_poh)) = (
                f.power_on_hours,
                report.smart.as_ref().and_then(|s| s.power_on_hours),
            ) {
                if f_poh.abs_diff(s_poh) > 100 {
                    out.push(Anomaly::with_evidence(
                        "FARM_SMART_POH_MISMATCH",
                        Severity::High,
                        format!("FARM POH {f_poh} vs SMART POH {s_poh}"),
                        "Seagate FARM log 0xA6 vs ATA SMART attribute 0x09",
                        "high",
                        strings(&[
                            "FARM counter offsets are firmware-dependent and may be misread",
                            "SMART/FARM counters update at different times and on different events",
                            "Vendor factory/test modes can advance one counter without the other",
                        ]),
                        strings(&[
                            "Counter disagreement cannot distinguish tampering from firmware behaviour or parser error from this observation alone",
                            "Matching counters do not prove counters were never reset",
                        ]),
                    ));
                }
            }
            if let (Some(f_wwn), Some(id_wwn)) = (f.wwn, report.identity.wwn.as_ref()) {
                let parsed = u64::from_str_radix(id_wwn.trim().trim_start_matches("0x"), 16).ok();
                if let Some(p) = parsed {
                    if p != f_wwn {
                        out.push(Anomaly::with_evidence(
                            "FARM_IDENTIFY_WWN_MISMATCH",
                            Severity::Medium,
                            format!("FARM WWN 0x{f_wwn:016x} != IDENTIFY WWN {id_wwn}"),
                            "Seagate FARM log 0xA6 vs ATA IDENTIFY words 108-111",
                            "medium",
                            strings(&[
                                "FARM WWN offset interpretation may differ by firmware",
                                "Bridges may synthesize a WWN for one source only",
                            ]),
                            strings(&[
                                "WWN disagreement alone does not prove deliberate tampering",
                            ]),
                        ));
                    }
                }
            }
        }
    }

    if let Some(ref h) = report.hidden_area {
        if h.hpa_suspected {
            out.push(Anomaly::with_evidence(
                "HPA_DETECTED",
                Severity::High,
                format!(
                    "Addressable LBA {:?} < native max {:?}",
                    h.addressable_lba, h.native_max_lba
                ),
                "ATA IDENTIFY vs READ NATIVE MAX ADDRESS EXT (0x27)",
                "high",
                strings(&[
                    "Legitimate vendor/administrator HPA sizing for BIOS or RAID compatibility",
                    "Firmware reporting quirk behind a bridge or controller",
                ]),
                strings(&[
                    "HPA presence does not by itself show what data, if any, is stored in the hidden area",
                ]),
            ));
        }
        if h.dco_suspected {
            out.push(Anomaly::with_evidence(
                "DCO_DETECTED",
                Severity::High,
                format!(
                    "DCO max LBA {:?} < native max {:?}",
                    h.dco_max_lba, h.native_max_lba
                ),
                "DEVICE CONFIGURATION IDENTIFY (0xB1) vs READ NATIVE MAX ADDRESS EXT (0x27)",
                "high",
                strings(&[
                    "OEM capacity limitation via DCO is a documented manufacturer feature",
                    "Firmware/bridge reporting differences",
                ]),
                strings(&["DCO presence does not by itself prove concealment of user data"]),
            ));
        }
    }

    // Identity capacity (device-reported) vs OS-reported capacity.
    if let (Some(dev_size), Some(os_size)) = (report.device.size_bytes, report.device.os_size_bytes)
    {
        if dev_size != os_size {
            out.push(Anomaly::with_evidence(
                "CAPACITY_MISMATCH_IDENTITY_VS_OS",
                Severity::Medium,
                format!(
                    "Device-reported capacity {dev_size} bytes != OS-reported capacity {os_size} bytes"
                ),
                "IDENTIFY / NVMe namespace size vs OS block-device size",
                "high",
                strings(&[
                    "HPA/DCO or controller capacity clipping visible to one source only",
                    "OS reporting a resized virtual/LUN capacity while the device reports physical capacity",
                    "Sector-size assumption used to derive byte capacity differs between sources",
                ]),
                strings(&[
                    "A capacity disagreement does not identify which source is wrong from this observation alone",
                ]),
            ));
        }
    }

    // Partial media coverage: a whole-device digest does not exist.
    if let Some(ref m) = report.media {
        if !m.is_complete() {
            out.push(Anomaly::with_evidence(
                "MEDIA_SCAN_PARTIAL",
                Severity::Medium,
                format!(
                    "Media scan read {} of {} planned bytes; {} unreadable range(s) totalling {} bytes; no whole-device SHA-256 exists for this scan (device_sha256 is null).",
                    m.bytes_scanned,
                    m.total_bytes,
                    m.unreadable_ranges.len(),
                    m.bytes_failed
                ),
                "streamed media read pass (exact unreadable ranges in media.unreadable_ranges)",
                "high",
                strings(&[
                    "Bad sectors or a failing device",
                    "Controller/bridge timeouts or transfer limits",
                    "Device removed or reset during the scan",
                    "Capacity over-reported to the OS, so the tail does not exist (EOF ranges)",
                ]),
                strings(&[
                    "The scan alone cannot distinguish media defects from transport failures inside a recorded range",
                    "Successfully-read-range hashes and sector counts cover only the readable bytes",
                ]),
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CollectionStatus, DeviceSummary, IdentitySection, MediaSection, Psid, PsidStatus,
        TimelineSection, UnreadableRange,
    };

    fn base_report() -> Report {
        Report {
            schema: "diskprobe/v0.4".into(),
            app_version: "test".into(),
            provenance: Vec::new(),
            generated_utc: chrono::Utc::now(),
            device: DeviceSummary {
                path: "test".into(),
                transport: "ata".into(),
                size_bytes: None,
                os_size_bytes: None,
            },
            identity: IdentitySection {
                model: None,
                firmware: None,
                serial: None,
                part_number: None,
                wwn: None,
                capacity_lba: None,
                logical_sector_size: None,
                rotation_rate_rpm: None,
                psid: Psid {
                    status: PsidStatus::Unavailable,
                    value: None,
                    note: String::new(),
                },
            },
            farm: None,
            hidden_area: None,
            nvme: None,
            smart: None,
            timeline: TimelineSection::default(),
            media: None,
            partitions: None,
            health: None,
            anomalies: Vec::new(),
            verdict: Verdict {
                prior_use_score: 0,
                label: VerdictLabel::Inconclusive,
                reasons: Vec::new(),
            },
        }
    }

    #[test]
    fn partial_media_is_an_anomaly_with_ranges() {
        let mut r = base_report();
        r.media = Some(MediaSection {
            bytes_scanned: 512,
            total_bytes: 1024,
            range_start_bytes: 0,
            algorithm: "SHA-256".into(),
            chunk_size_bytes: 1024,
            sectors_scanned: 1,
            nonzero_sectors: 0,
            read_errors: 1,
            bytes_failed: 512,
            unreadable_ranges: vec![UnreadableRange {
                start: 512,
                end: 1024,
                attempts: 2,
                error: Some("boom".into()),
                substituted: false,
            }],
            status: CollectionStatus::Partial,
            complete: false,
            device_sha256: None,
            read_ranges_sha256: Some("x".into()),
            duration_ms: 0,
            started_utc: None,
            finished_utc: None,
            residual_signatures: Vec::new(),
            manifest_path: None,
        });
        let a = detect_anomalies(&r);
        assert!(a.iter().any(|x| x.code == "MEDIA_SCAN_PARTIAL"));
        let finding = a.iter().find(|x| x.code == "MEDIA_SCAN_PARTIAL").unwrap();
        assert!(!finding.benign_explanations.is_empty());
        assert!(!finding.limitations.is_empty());
        assert!(!finding.source.is_empty());
    }

    #[test]
    fn partial_media_finding_does_not_raise_prior_use_score() {
        let mut r = base_report();
        r.media = Some(MediaSection {
            bytes_scanned: 0,
            total_bytes: 1024,
            range_start_bytes: 0,
            algorithm: "SHA-256".into(),
            chunk_size_bytes: 1024,
            sectors_scanned: 0,
            nonzero_sectors: 0,
            read_errors: 1,
            bytes_failed: 1024,
            unreadable_ranges: vec![UnreadableRange {
                start: 0,
                end: 1024,
                attempts: 1,
                error: None,
                substituted: false,
            }],
            status: CollectionStatus::Unavailable,
            complete: false,
            device_sha256: None,
            read_ranges_sha256: None,
            duration_ms: 0,
            started_utc: None,
            finished_utc: None,
            residual_signatures: Vec::new(),
            manifest_path: None,
        });
        r.anomalies = detect_anomalies(&r);
        assert!(r.anomalies.iter().any(|a| a.code == "MEDIA_SCAN_PARTIAL"));
        let v = score(&r);
        assert_eq!(v.prior_use_score, 0);
    }

    #[test]
    fn capacity_mismatch_identity_vs_os_is_flagged() {
        let mut r = base_report();
        r.device.size_bytes = Some(1000);
        r.device.os_size_bytes = Some(2000);
        let a = detect_anomalies(&r);
        assert!(a
            .iter()
            .any(|x| x.code == "CAPACITY_MISMATCH_IDENTITY_VS_OS"));
    }

    #[test]
    fn verdict_is_inconclusive_when_no_evidence_was_collected() {
        let r = base_report();
        let v = score(&r);
        assert_eq!(v.prior_use_score, 0);
        assert_eq!(v.label, VerdictLabel::Inconclusive);
        assert!(v
            .reasons
            .iter()
            .any(|reason| reason.contains("missing data")));

        // With a collected media scan and zero adverse counters, the same
        // zero score is labelled fresh.
        let mut r = base_report();
        r.media = Some(MediaSection {
            bytes_scanned: 1024,
            total_bytes: 1024,
            range_start_bytes: 0,
            algorithm: "SHA-256".into(),
            chunk_size_bytes: 1024,
            sectors_scanned: 2,
            nonzero_sectors: 0,
            read_errors: 0,
            bytes_failed: 0,
            unreadable_ranges: Vec::new(),
            status: CollectionStatus::Collected,
            complete: true,
            device_sha256: Some("x".into()),
            read_ranges_sha256: Some("x".into()),
            duration_ms: 0,
            started_utc: None,
            finished_utc: None,
            residual_signatures: Vec::new(),
            manifest_path: None,
        });
        let v = score(&r);
        assert_eq!(v.prior_use_score, 0);
        assert_eq!(v.label, VerdictLabel::Fresh);
    }

    #[test]
    fn matching_capacities_produce_no_capacity_anomaly() {
        let mut r = base_report();
        r.device.size_bytes = Some(1000);
        r.device.os_size_bytes = Some(1000);
        let a = detect_anomalies(&r);
        assert!(!a
            .iter()
            .any(|x| x.code == "CAPACITY_MISMATCH_IDENTITY_VS_OS"));
    }
}
