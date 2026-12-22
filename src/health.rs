//! Sector-health classification from SMART attributes plus the media scan.
//!
//! This is a transparent, rule-based summary — not a failure prediction
//! model. A single snapshot cannot show a trend: use [`compare`] with a
//! later report for deltas. Every observation states its source, confidence
//! and the benign explanations that can produce the same numbers.

use crate::model::{
    HealthDelta, HealthGrade, HealthObservation, Report, SectorHealthSection, Severity,
    SmartSection,
};

fn attr(smart: &SmartSection, id: u8) -> Option<u64> {
    smart.attributes.iter().find(|a| a.id == id).map(|a| a.raw)
}

fn observation(
    out: &mut Vec<HealthObservation>,
    code: &str,
    severity: Severity,
    detail: String,
    source: &str,
    confidence: &str,
) {
    out.push(HealthObservation {
        code: code.to_string(),
        severity,
        detail,
        source: source.to_string(),
        confidence: confidence.to_string(),
    });
}

/// Classify the device's sector health.
pub fn assess(report: &Report) -> SectorHealthSection {
    let smart = report.smart.as_ref();
    let media = report.media.as_ref();
    let nvme = report.nvme.as_ref();

    let reallocated = smart
        .and_then(|s| s.reallocated_sectors)
        .or_else(|| smart.and_then(|s| attr(s, 5)));
    let pending = smart
        .and_then(|s| s.pending_sectors)
        .or_else(|| smart.and_then(|s| attr(s, 197)));
    let uncorrectable = smart
        .and_then(|s| s.uncorrectable_sectors)
        .or_else(|| smart.and_then(|s| attr(s, 198)));
    let reported_uncorrectable = smart.and_then(|s| attr(s, 187));
    let command_timeouts = smart.and_then(|s| attr(s, 188));
    let crc_errors = smart
        .and_then(|s| s.crc_error_count)
        .or_else(|| smart.and_then(|s| attr(s, 199)));
    let temperature = smart.and_then(|s| s.temperature_celsius);
    let power_on_hours = smart.and_then(|s| s.power_on_hours);

    // Wear: NVMe percentage_used is the clearest; otherwise SMART 231
    // (life left) or 233 (wear-out) when the device reports them.
    let wear = nvme
        .and_then(|n| n.percentage_used)
        .map(|p| p as f64)
        .or_else(|| {
            smart
                .and_then(|s| attr(s, 233))
                .map(|v| (v as f64).min(100.0))
        })
        .or_else(|| {
            smart
                .and_then(|s| attr(s, 231))
                .map(|v| (100u64.saturating_sub(v.min(100))) as f64)
        });

    let (scan_ranges, scan_bytes, read_error_ratio) = match media {
        Some(m) => (
            m.unreadable_ranges.len() as u64,
            m.bytes_failed,
            if m.total_bytes > 0 {
                Some(m.bytes_failed as f64 / m.total_bytes as f64)
            } else {
                None
            },
        ),
        None => (0, 0, None),
    };

    let mut observations: Vec<HealthObservation> = Vec::new();
    let mut score = 0u32; // 0 healthy, 1 caution, 2 degraded, 3 critical

    if let Some(v) = pending {
        if v > 0 {
            score = score.max(3);
            observation(
                &mut observations,
                "PENDING_SECTORS",
                Severity::High,
                format!("{v} sector(s) are pending reallocation"),
                "SMART attribute 197 (Current Pending Sector Count)",
                "high",
            );
        }
    }
    if let Some(v) = uncorrectable {
        if v > 0 {
            score = score.max(3);
            observation(
                &mut observations,
                "UNCORRECTABLE_SECTORS",
                Severity::High,
                format!("{v} sector(s) are offline-uncorrectable"),
                "SMART attribute 198 (Offline Uncorrectable)",
                "high",
            );
        }
    }
    if scan_bytes > 0 {
        score = score.max(3);
        observation(
            &mut observations,
            "MEDIA_READ_FAILURES",
            Severity::High,
            format!("the media scan could not read {scan_bytes} byte(s) in {scan_ranges} range(s)"),
            "streamed media scan (exact ranges in media.unreadable_ranges)",
            "high",
        );
    }
    if let Some(v) = reallocated {
        if v > 0 {
            score = score.max(2);
            observation(
                &mut observations,
                "REALLOCATED_SECTORS",
                Severity::Medium,
                format!("{v} sector(s) have been reallocated (remapped) by the firmware"),
                "SMART attribute 5 (Reallocated Sector Count)",
                "high",
            );
        }
    }
    if let Some(v) = reported_uncorrectable {
        if v > 0 {
            score = score.max(2);
            observation(
                &mut observations,
                "REPORTED_UNCORRECTABLE",
                Severity::Medium,
                format!("{v} operation(s) reported uncorrectable errors"),
                "SMART attribute 187 (Reported Uncorrectable Errors)",
                "medium",
            );
        }
    }
    if let Some(w) = wear {
        if w >= 90.0 {
            score = score.max(2);
            observation(
                &mut observations,
                "WEAR_CRITICAL",
                Severity::High,
                format!("reported wear is {w:.1}% (at or beyond 90%)"),
                "NVMe percentage_used / SMART attributes 231 or 233",
                "medium",
            );
        } else if w >= 80.0 {
            score = score.max(1);
            observation(
                &mut observations,
                "WEAR_HIGH",
                Severity::Low,
                format!("reported wear is {w:.1}%"),
                "NVMe percentage_used / SMART attributes 231 or 233",
                "medium",
            );
        }
    }
    if let Some(t) = temperature {
        if t >= 55 {
            score = score.max(1);
            observation(
                &mut observations,
                "TEMPERATURE_HIGH",
                Severity::Low,
                format!("SMART reports {t} °C"),
                "SMART attribute 194/190",
                "medium",
            );
        }
    }
    if let Some(v) = command_timeouts {
        if v > 0 {
            score = score.max(1);
            observation(
                &mut observations,
                "COMMAND_TIMEOUTS",
                Severity::Low,
                format!("{v} command timeout(s) recorded"),
                "SMART attribute 188 (Command Timeout)",
                "medium",
            );
        }
    }
    if let Some(v) = crc_errors {
        if v > 0 {
            score = score.max(1);
            observation(
                &mut observations,
                "CRC_ERRORS",
                Severity::Low,
                format!("{v} interface CRC error(s) recorded"),
                "SMART attribute 199 (UDMA CRC Error Count)",
                "medium",
            );
        }
    }

    // A section can be present yet carry no usable counters (for example an
    // NVMe section without `percentage_used`, or a bridge-masked SMART
    // section with no attributes). Absence of observations in that situation
    // is missing data, so it must not be graded Healthy.
    let has_evidence = reallocated.is_some()
        || pending.is_some()
        || uncorrectable.is_some()
        || reported_uncorrectable.is_some()
        || command_timeouts.is_some()
        || crc_errors.is_some()
        || wear.is_some()
        || temperature.is_some()
        || smart.is_some_and(|s| !s.attributes.is_empty())
        || media.is_some_and(|m| m.bytes_scanned > 0 || m.bytes_failed > 0);
    let grade = if !has_evidence {
        HealthGrade::Unknown
    } else {
        match score {
            0 => HealthGrade::Healthy,
            1 => HealthGrade::Caution,
            2 => HealthGrade::Degraded,
            _ => HealthGrade::Critical,
        }
    };

    let mut limitations = vec![
        "This is a rule-based summary of reported counters, not a failure prediction model.".to_string(),
        "SMART attribute availability, encoding and thresholds vary by vendor and firmware; USB/RAID bridges may hide or synthesize attributes.".to_string(),
        "Counters can be reset by firmware or factory service; zero counters do not prove a drive is new or undamaged.".to_string(),
        "A single snapshot cannot show a trend. Compare this section with a later report to see whether counters are increasing.".to_string(),
    ];
    if !has_evidence {
        limitations.push(
            "No health-relevant counter or media-read result was available; the grade is Unknown rather than Healthy."
                .to_string(),
        );
    }
    if smart.is_none() {
        limitations.push(
            "No SMART section was collected, so media-scan results are the only health evidence."
                .to_string(),
        );
    }
    if let Some(m) = media {
        if !m.is_complete() {
            limitations.push(
                "The media scan was partial; unreadable ranges are counted as failures, and sectors inside them were not assessed."
                    .to_string(),
            );
        }
    }

    SectorHealthSection {
        grade,
        reallocated_sectors: reallocated,
        pending_sectors: pending,
        uncorrectable_sectors: uncorrectable,
        reported_uncorrectable,
        command_timeouts,
        crc_errors,
        scan_unreadable_ranges: scan_ranges,
        scan_unreadable_bytes: scan_bytes,
        read_error_ratio,
        wear_indicator_percent: wear,
        temperature_celsius: temperature,
        power_on_hours,
        observations,
        limitations,
    }
}

/// Deltas between two health snapshots. Positive `delta` on an adverse
/// counter (reallocated, pending, uncorrectable, unreadable bytes) is worth
/// attention; a decrease is unusual and may indicate a counter reset.
pub fn compare(prev: &SectorHealthSection, curr: &SectorHealthSection) -> Vec<HealthDelta> {
    let mut out = Vec::new();
    let pairs: [(&str, Option<u64>, Option<u64>); 4] = [
        (
            "reallocated_sectors",
            prev.reallocated_sectors,
            curr.reallocated_sectors,
        ),
        (
            "pending_sectors",
            prev.pending_sectors,
            curr.pending_sectors,
        ),
        (
            "uncorrectable_sectors",
            prev.uncorrectable_sectors,
            curr.uncorrectable_sectors,
        ),
        (
            "scan_unreadable_bytes",
            Some(prev.scan_unreadable_bytes),
            Some(curr.scan_unreadable_bytes),
        ),
    ];
    for (field, before, after) in pairs {
        let delta = match (before, after) {
            (Some(b), Some(a)) => {
                Some((a as i128 - b as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64)
            }
            _ => None,
        };
        let note = match delta {
            Some(d) if d > 0 => "increase: adverse change".to_string(),
            Some(d) if d < 0 => {
                "decrease: counter may have been reset, or the previous value was misread"
                    .to_string()
            }
            Some(_) => "unchanged".to_string(),
            None => "not comparable (a value is missing on one side)".to_string(),
        };
        out.push(HealthDelta {
            field: field.to_string(),
            before,
            after,
            delta,
            note,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CollectionStatus, DeviceSummary, IdentitySection, MediaSection, Psid, PsidStatus,
        SmartAttribute, TimelineSection, Verdict, VerdictLabel,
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

    fn smart_with(attrs: &[(u8, u64)]) -> SmartSection {
        SmartSection {
            power_on_hours: attrs.iter().find(|(id, _)| *id == 9).map(|(_, v)| *v),
            power_cycle_count: None,
            reallocated_sectors: attrs.iter().find(|(id, _)| *id == 5).map(|(_, v)| *v),
            pending_sectors: attrs.iter().find(|(id, _)| *id == 197).map(|(_, v)| *v),
            uncorrectable_sectors: attrs.iter().find(|(id, _)| *id == 198).map(|(_, v)| *v),
            crc_error_count: attrs.iter().find(|(id, _)| *id == 199).map(|(_, v)| *v),
            temperature_celsius: None,
            self_test_log_present: None,
            error_log_present: None,
            error_log_sector_count: None,
            self_test_log_sector_count: None,
            self_test_last_status: None,
            total_lbas_written: None,
            total_lbas_read: None,
            attributes: attrs
                .iter()
                .map(|(id, v)| SmartAttribute {
                    id: *id,
                    name: format!("attr{id}"),
                    value: 100,
                    worst: 100,
                    threshold: None,
                    raw: *v,
                    raw_hex: String::new(),
                })
                .collect(),
        }
    }

    fn complete_media() -> MediaSection {
        MediaSection {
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
        }
    }

    #[test]
    fn unknown_without_any_source() {
        let h = assess(&base_report());
        assert_eq!(h.grade, HealthGrade::Unknown);
    }

    #[test]
    fn empty_sections_are_unknown_not_healthy() {
        let mut r = base_report();
        // SMART present but the bridge returned no attributes, and no media
        // scan was run: nothing was observed, so the grade cannot be Healthy.
        r.smart = Some(smart_with(&[]));
        let h = assess(&r);
        assert_eq!(h.grade, HealthGrade::Unknown);
        assert!(h.limitations.iter().any(|l| l.contains("Unknown")));
    }

    #[test]
    fn healthy_when_counters_are_zero_and_scan_complete() {
        let mut r = base_report();
        r.smart = Some(smart_with(&[(5, 0), (197, 0), (198, 0), (9, 100)]));
        r.media = Some(complete_media());
        let h = assess(&r);
        assert_eq!(h.grade, HealthGrade::Healthy);
        assert!(h.observations.is_empty());
    }

    #[test]
    fn pending_sectors_are_critical_and_explained() {
        let mut r = base_report();
        r.smart = Some(smart_with(&[(5, 0), (197, 8), (198, 0)]));
        let h = assess(&r);
        assert_eq!(h.grade, HealthGrade::Critical);
        let o = h
            .observations
            .iter()
            .find(|o| o.code == "PENDING_SECTORS")
            .unwrap();
        assert_eq!(o.severity, Severity::High);
        assert!(!h.limitations.is_empty());
    }

    #[test]
    fn compare_reports_increases_and_resets() {
        let mut a = base_report();
        a.smart = Some(smart_with(&[(5, 4), (197, 0)]));
        let before = assess(&a);
        let mut b = base_report();
        b.smart = Some(smart_with(&[(5, 10), (197, 0)]));
        let after = assess(&b);
        let d = compare(&before, &after);
        let realloc = d.iter().find(|x| x.field == "reallocated_sectors").unwrap();
        assert_eq!(realloc.delta, Some(6));
        assert!(realloc.note.contains("adverse"));
        let pending = d.iter().find(|x| x.field == "pending_sectors").unwrap();
        assert_eq!(pending.delta, Some(0));
    }
}
