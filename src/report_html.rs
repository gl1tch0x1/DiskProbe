//! Self-contained HTML report renderer (no external assets or scripts).
//!
//! Every dynamic string is HTML-escaped. The output is a static document:
//! it contains no JavaScript and loads no remote resources, so it can be
//! opened offline and archived with the evidence.

use crate::carve::CarveConfidence;
use crate::deep::DeepAnalysis;
use crate::model::{Report, Severity};

pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const STYLE: &str = r#"
body{font-family:system-ui,Segoe UI,Roboto,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#1b1f24;background:#fff;line-height:1.45}
h1,h2,h3{line-height:1.2} h2{margin-top:2rem;border-bottom:2px solid #d0d7de;padding-bottom:.25rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem;font-size:.92rem}
th,td{border:1px solid #d0d7de;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:#f6f8fa} code{background:#f6f8fa;padding:.1rem .3rem;border-radius:3px;font-size:.9em}
.muted{color:#6e7781} .high{color:#b42318;font-weight:600} .medium{color:#b54708;font-weight:600}
.low{color:#8a6d00} .info{color:#57606a} .badge{display:inline-block;padding:.1rem .45rem;border-radius:9px;background:#eef2f5;font-size:.8rem;margin-right:.25rem}
.note{background:#fff8e5;border-left:4px solid #d4a72c;padding:.5rem .75rem;margin:.75rem 0}
footer{margin-top:3rem;color:#6e7781;font-size:.85rem;border-top:1px solid #d0d7de;padding-top:.5rem}
@media print{body{margin:0;max-width:none} h2{break-after:avoid}}
"#;

fn nothing() -> String {
    "<span class=\"muted\">not collected</span>".to_string()
}

fn opt_str(v: Option<&str>) -> String {
    match v {
        Some(s) => escape_html(s),
        None => nothing(),
    }
}

fn opt_num<T: std::fmt::Display>(v: Option<T>) -> String {
    match v {
        Some(n) => escape_html(&n.to_string()),
        None => nothing(),
    }
}

fn tri_state(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "valid",
        Some(false) => "invalid",
        None => "not found / not determined",
    }
}

fn sev_class(s: &Severity) -> &'static str {
    match s {
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn html_head(title: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{}</title><style>{STYLE}</style></head><body>\n",
        escape_html(title)
    )
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        return "<span class=\"muted\">none recorded</span>".to_string();
    }
    let mut s = String::from("<ul>");
    for i in items {
        s.push_str(&format!("<li>{}</li>", escape_html(i)));
    }
    s.push_str("</ul>");
    s
}

fn render_partitions(p: &crate::partitions::PartitionSection, h: &mut String) {
    h.push_str("<h2>Partitions</h2>\n<table><tbody>");
    h.push_str(&format!(
        "<tr><th>Scheme</th><td>{}</td></tr>",
        opt_str(p.scheme.as_deref())
    ));
    h.push_str(&format!(
        "<tr><th>Protective MBR</th><td>{}</td></tr>",
        p.protective_mbr
    ));
    h.push_str(&format!(
        "<tr><th>Primary / backup GPT</th><td>{} / {}</td></tr>",
        tri_state(p.primary_table_valid),
        tri_state(p.backup_table_valid)
    ));
    h.push_str(&format!(
        "<tr><th>Disk GUID</th><td><code>{}</code></td></tr>",
        opt_str(p.disk_guid.as_deref())
    ));
    h.push_str(&format!(
        "<tr><th>Signature scan</th><td>{} bytes</td></tr>",
        p.bytes_scanned_for_signatures
    ));
    h.push_str("</tbody></table>\n");

    if !p.entries.is_empty() {
        h.push_str("<h3>Table entries</h3><table><thead><tr><th>#</th><th>Source</th><th>Type</th><th>Start LBA</th><th>Sectors</th><th>Size (bytes)</th><th>Name / GUID</th></tr></thead><tbody>");
        for e in &p.entries {
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{} ({})</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                e.index,
                escape_html(&e.source),
                escape_html(&e.type_name),
                escape_html(&e.type_id),
                e.start_lba,
                e.sector_count,
                e.size_bytes,
                escape_html(e.gpt_name.as_deref().or(e.guid.as_deref()).unwrap_or(""))
            ));
        }
        h.push_str("</tbody></table>\n");
    }
    if !p.recovered_candidates.is_empty() {
        h.push_str("<h3>Lost-partition candidates <span class=\"badge\">indicators, not recovered partitions</span></h3><table><thead><tr><th>Start LBA</th><th>Signature</th><th>Confidence</th><th>Source</th></tr></thead><tbody>");
        for c in &p.recovered_candidates {
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                c.start_lba,
                escape_html(&c.type_name),
                escape_html(&c.confidence),
                escape_html(&c.source)
            ));
        }
        h.push_str("</tbody></table>\n");
    }
    if !p.issues.is_empty() {
        h.push_str("<h3>Table issues</h3><ul>");
        for i in &p.issues {
            // Partition issue severities are free-form ("high", "medium",
            // "warning"); map known ones onto the stylesheet classes.
            let class = match i.severity.as_str() {
                "high" | "critical" => "high",
                "medium" => "medium",
                "low" => "low",
                _ => "info",
            };
            h.push_str(&format!(
                "<li><span class=\"{class}\">[{}]</span> <code>{}</code>: {}</li>",
                escape_html(&i.severity),
                escape_html(&i.code),
                escape_html(&i.detail)
            ));
        }
        h.push_str("</ul>\n");
    }
    h.push_str(&format!(
        "<p class=\"muted\">Limitations</p>{}\n",
        list(&p.limitations)
    ));
}

/// Render a full scan [`Report`] as a static HTML document.
pub fn render_report_html(report: &Report) -> String {
    let device = escape_html(&report.device.path);
    let mut h = html_head(&format!("DiskProbe report — {}", report.device.path));

    h.push_str(&format!(
        "<h1>DiskProbe forensic report</h1>\
         <p class=\"muted\">Schema <code>{}</code> · DiskProbe {} · generated {}</p>\n",
        escape_html(&report.schema),
        escape_html(&report.app_version),
        escape_html(&report.generated_utc.to_rfc3339())
    ));

    // ------------------------------------------------------------ verdict
    h.push_str("<h2>Verdict</h2><table><tbody>");
    h.push_str(&format!(
        "<tr><th>Prior-use score</th><td>{} / 100</td></tr>",
        report.verdict.prior_use_score
    ));
    h.push_str(&format!(
        "<tr><th>Label</th><td><code>{}</code> ({})</td></tr>",
        escape_html(report.verdict.label.tag()),
        escape_html(report.verdict.label.label())
    ));
    h.push_str(&format!(
        "<tr><th>Reasons</th><td>{}</td></tr>",
        list(&report.verdict.reasons)
    ));
    h.push_str("</tbody></table>\n");

    // ------------------------------------------------------------- health
    if let Some(ref hh) = report.health {
        h.push_str("<h2>Sector health</h2><table><tbody>");
        h.push_str(&format!(
            "<tr><th>Grade</th><td><span class=\"badge\">{}</span></td></tr>",
            escape_html(hh.grade.tag())
        ));
        h.push_str(&format!(
            "<tr><th>Reallocated / pending / uncorrectable sectors</th><td>{} / {} / {}</td></tr>",
            opt_num(hh.reallocated_sectors),
            opt_num(hh.pending_sectors),
            opt_num(hh.uncorrectable_sectors)
        ));
        h.push_str(&format!(
            "<tr><th>Media-scan unreadable ranges / bytes</th><td>{} / {}</td></tr>",
            hh.scan_unreadable_ranges, hh.scan_unreadable_bytes
        ));
        h.push_str(&format!(
            "<tr><th>Wear indicator</th><td>{}</td></tr>",
            match hh.wear_indicator_percent {
                Some(w) => format!("{w:.1}%"),
                None => nothing(),
            }
        ));
        h.push_str(&format!(
            "<tr><th>Temperature</th><td>{}</td></tr>",
            match hh.temperature_celsius {
                Some(t) => format!("{t} °C"),
                None => nothing(),
            }
        ));
        h.push_str(&format!(
            "<tr><th>Observations</th><td>{}</td></tr>",
            if hh.observations.is_empty() {
                "<span class=\"muted\">none</span>".to_string()
            } else {
                let mut s = String::from("<ul>");
                for o in &hh.observations {
                    s.push_str(&format!(
                        "<li><span class=\"{}\">[{}]</span> <code>{}</code> {} <span class=\"muted\">({}; confidence {})</span></li>",
                        sev_class(&o.severity),
                        o.severity.tag(),
                        escape_html(&o.code),
                        escape_html(&o.detail),
                        escape_html(&o.source),
                        escape_html(&o.confidence)
                    ));
                }
                s.push_str("</ul>");
                s
            }
        ));
        h.push_str(&format!(
            "<tr><th>Limitations</th><td>{}</td></tr>",
            list(&hh.limitations)
        ));
        h.push_str("</tbody></table>\n");
    }

    // ------------------------------------------------------------- device
    h.push_str("<h2>Device</h2><table><tbody>");
    h.push_str(&format!(
        "<tr><th>Path</th><td><code>{device}</code></td></tr>"
    ));
    h.push_str(&format!(
        "<tr><th>Transport</th><td>{}</td></tr>",
        escape_html(&report.device.transport)
    ));
    h.push_str(&format!(
        "<tr><th>Device-reported capacity (bytes)</th><td>{}</td></tr>",
        opt_num(report.device.size_bytes)
    ));
    h.push_str(&format!(
        "<tr><th>OS-reported capacity (bytes)</th><td>{}</td></tr>",
        opt_num(report.device.os_size_bytes)
    ));
    h.push_str(&format!(
        "<tr><th>Model / firmware / serial</th><td>{} / {} / {}</td></tr>",
        opt_str(report.identity.model.as_deref()),
        opt_str(report.identity.firmware.as_deref()),
        opt_str(report.identity.serial.as_deref())
    ));
    h.push_str(&format!(
        "<tr><th>WWN / capacity LBA / logical sector</th><td>{} / {} / {}</td></tr>",
        opt_str(report.identity.wwn.as_deref()),
        opt_num(report.identity.capacity_lba),
        opt_num(report.identity.logical_sector_size)
    ));
    h.push_str("</tbody></table>\n");

    // -------------------------------------------------------------- media
    h.push_str("<h2>Media scan</h2>");
    match report.media {
        None => h.push_str("<p class=\"muted\">No media scan was performed.</p>\n"),
        Some(ref m) => {
            h.push_str("<table><tbody>");
            h.push_str(&format!(
                "<tr><th>Status</th><td>{}</td></tr>",
                escape_html(m.status.tag())
            ));
            h.push_str(&format!(
                "<tr><th>Complete</th><td>{}</td></tr>",
                m.is_complete()
            ));
            h.push_str(&format!(
                "<tr><th>Bytes scanned / planned</th><td>{} / {}</td></tr>",
                m.bytes_scanned, m.total_bytes
            ));
            h.push_str(&format!(
                "<tr><th>Whole-device SHA-256</th><td>{}</td></tr>",
                match m.device_sha256.as_deref() {
                    Some(v) => format!("<code>{}</code>", escape_html(v)),
                    None => "<span class=\"high\">none — scan is partial; no whole-device digest exists</span>".to_string(),
                }
            ));
            h.push_str(&format!(
                "<tr><th>Readable-ranges SHA-256 (not a whole-device digest)</th><td>{}</td></tr>",
                match m.read_ranges_sha256.as_deref() {
                    Some(v) => format!("<code>{}</code>", escape_html(v)),
                    None => nothing(),
                }
            ));
            h.push_str(&format!(
                "<tr><th>Sectors scanned / nonzero</th><td>{} / {}</td></tr>",
                m.sectors_scanned, m.nonzero_sectors
            ));
            h.push_str(&format!(
                "<tr><th>Chunk size / duration</th><td>{} bytes / {} ms</td></tr>",
                m.chunk_size_bytes, m.duration_ms
            ));
            h.push_str(&format!(
                "<tr><th>Residual signatures</th><td>{}</td></tr>",
                list(&m.residual_signatures)
            ));
            h.push_str("</tbody></table>\n");
            if !m.unreadable_ranges.is_empty() {
                h.push_str("<h3>Unreadable ranges</h3><table><thead><tr><th>Start</th><th>End</th><th>Bytes</th><th>Attempts</th><th>Error</th><th>Substituted</th></tr></thead><tbody>");
                for r in &m.unreadable_ranges {
                    h.push_str(&format!(
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        r.start,
                        r.end,
                        r.end.saturating_sub(r.start),
                        r.attempts,
                        opt_str(r.error.as_deref()),
                        r.substituted
                    ));
                }
                h.push_str("</tbody></table>\n");
            }
        }
    }

    // --------------------------------------------------------- partitions
    if let Some(ref p) = report.partitions {
        render_partitions(p, &mut h);
    }

    // -------------------------------------------------------------- SMART
    if let Some(ref s) = report.smart {
        h.push_str("<h2>SMART</h2><table><tbody>");
        h.push_str(&format!(
            "<tr><th>Power-on hours / cycles</th><td>{} / {}</td></tr>",
            opt_num(s.power_on_hours),
            opt_num(s.power_cycle_count)
        ));
        h.push_str(&format!(
            "<tr><th>Reallocated / pending / uncorrectable</th><td>{} / {} / {}</td></tr>",
            opt_num(s.reallocated_sectors),
            opt_num(s.pending_sectors),
            opt_num(s.uncorrectable_sectors)
        ));
        h.push_str(&format!(
            "<tr><th>Temperature</th><td>{}</td></tr>",
            match s.temperature_celsius {
                Some(t) => format!("{t} °C"),
                None => nothing(),
            }
        ));
        h.push_str("</tbody></table>\n");
        if !s.attributes.is_empty() {
            h.push_str("<table><thead><tr><th>ID</th><th>Name</th><th>Value</th><th>Worst</th><th>Threshold</th><th>Raw</th></tr></thead><tbody>");
            for a in &s.attributes {
                h.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code> ({})</td></tr>",
                    a.id,
                    escape_html(&a.name),
                    a.value,
                    a.worst,
                    opt_num(a.threshold),
                    escape_html(&a.raw_hex),
                    a.raw
                ));
            }
            h.push_str("</tbody></table>\n");
        }
    }

    // ---------------------------------------------------------- anomalies
    h.push_str(
        "<h2>Integrity observations <span class=\"badge\">indicators, not proof</span></h2>",
    );
    if report.anomalies.is_empty() {
        h.push_str("<p class=\"muted\">No observations were produced. Absence of a finding is not proof that nothing happened.</p>\n");
    } else {
        for a in &report.anomalies {
            h.push_str(&format!(
                "<h3><span class=\"{}\">[{}]</span> <code>{}</code></h3>\
                 <table><tbody><tr><th>Detail</th><td>{}</td></tr>\
                 <tr><th>Source</th><td>{}</td></tr>\
                 <tr><th>Confidence</th><td>{}</td></tr>\
                 <tr><th>Benign explanations</th><td>{}</td></tr>\
                 <tr><th>Limitations</th><td>{}</td></tr></tbody></table>\n",
                sev_class(&a.severity),
                a.severity.tag(),
                escape_html(&a.code),
                escape_html(&a.detail),
                opt_str(Some(a.source.as_str())),
                opt_str(Some(a.confidence.as_str())),
                list(&a.benign_explanations),
                list(&a.limitations)
            ));
        }
    }

    // --------------------------------------------------------- provenance
    h.push_str("<h2>Provenance</h2>");
    if report.provenance.is_empty() {
        h.push_str("<p class=\"muted\">No provenance records (report written before provenance was recorded).</p>\n");
    } else {
        h.push_str("<table><thead><tr><th>Source</th><th>Command / query</th><th>Status</th><th>Bytes</th><th>Timestamp (UTC)</th><th>Detail</th></tr></thead><tbody>");
        for p in &report.provenance {
            h.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&p.source),
                escape_html(&p.command),
                escape_html(p.status.tag()),
                opt_num(p.bytes_collected),
                p.timestamp_utc
                    .map(|t| escape_html(&t.to_rfc3339()))
                    .unwrap_or_else(nothing),
                opt_str(p.detail.as_deref())
            ));
        }
        h.push_str("</tbody></table>\n");
    }

    h.push_str(&format!(
        "<footer>Generated by DiskProbe {} from report schema <code>{}</code>. Findings are evidence-backed indicators, not proof; see each finding's limitations. This document is static HTML with no scripts or remote resources.</footer>\n</body></html>\n",
        escape_html(&report.app_version),
        escape_html(&report.schema)
    ));
    h
}

/// Render a deep-analysis result as a static HTML document.
pub fn render_deep_html(deep: &DeepAnalysis) -> String {
    let mut h = html_head(&format!("DiskProbe deep analysis — {}", deep.target));
    h.push_str(&format!(
        "<h1>DiskProbe deep analysis</h1><p class=\"muted\">Schema <code>{}</code> · DiskProbe {} · generated {} · target <code>{}</code> · size {}</p>\n",
        escape_html(&deep.schema),
        escape_html(&deep.app_version),
        escape_html(&deep.generated_utc.to_rfc3339()),
        escape_html(&deep.target),
        opt_num(deep.size_bytes)
    ));

    if let Some(ref p) = deep.partitions {
        render_partitions(p, &mut h);
    }

    if let Some(ref w) = deep.wipe {
        h.push_str("<h2>Wipe / entropy assessment <span class=\"badge\">statistical indicators</span></h2>");
        h.push_str(&format!(
            "<p>Sampled {} byte(s) across {} requested region(s) (target size {} bytes).</p>",
            w.sampled_bytes, w.requested_samples, w.capacity_bytes
        ));
        h.push_str("<table><thead><tr><th>Offset</th><th>Read bytes</th><th>Class</th><th>Entropy (bits/byte)</th><th>Chi-square</th><th>Period</th><th>Error</th></tr></thead><tbody>");
        for r in &w.regions {
            match &r.stats {
                Some(s) => h.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{:.3}</td><td>{:.1}</td><td>{}</td><td>{}</td></tr>",
                    r.offset,
                    r.read_bytes,
                    escape_html(s.class.tag()),
                    s.entropy_bits_per_byte,
                    s.chi_square,
                    opt_num(s.period),
                    opt_str(r.error.as_deref())
                )),
                None => h.push_str(&format!(
                    "<tr><td>{}</td><td>0</td><td colspan=\"5\">{}</td></tr>",
                    r.offset,
                    opt_str(r.error.as_deref())
                )),
            }
        }
        h.push_str("</tbody></table>\n");
        h.push_str(&format!(
            "<p><strong>Indicators</strong></p>{}\n",
            list(&w.indicators)
        ));
        h.push_str(&format!(
            "<p><strong>Limitations</strong></p>{}\n",
            list(&w.limitations)
        ));
    }

    if let Some(ref c) = deep.carving {
        h.push_str(&format!(
            "<h2>Carving</h2><p>Scanned {} bytes (range {}..{}); {} candidate(s){}.</p>",
            c.bytes_scanned,
            c.range_start,
            c.range_end,
            c.items.len(),
            if c.truncated {
                " — scan stopped at the item limit"
            } else {
                ""
            }
        ));
        if !c.items.is_empty() {
            h.push_str("<table><thead><tr><th>Offset</th><th>Size</th><th>Signature</th><th>Category</th><th>Confidence</th><th>Validation</th><th>SHA-256</th></tr></thead><tbody>");
            for i in &c.items {
                let conf = match i.confidence {
                    CarveConfidence::HeaderOnly => "low",
                    CarveConfidence::FooterMatched => "medium",
                    CarveConfidence::SizeValidated => "high",
                };
                h.push_str(&format!(
                    "<tr><td>0x{:x} ({})</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    i.offset,
                    i.offset,
                    opt_num(i.size),
                    escape_html(&i.signature),
                    escape_html(&i.category),
                    conf,
                    escape_html(&i.validation),
                    opt_str(i.sha256.as_deref())
                ));
            }
            h.push_str("</tbody></table>\n");
        }
        h.push_str(&format!(
            "<p><strong>Limitations</strong></p>{}\n",
            list(&c.limitations)
        ));
    }

    if let Some(ref r) = deep.recovery {
        h.push_str(&format!(
            "<h2>Multi-pass re-read</h2><p>Initial unreadable bytes: {}; recovered: {}; remaining: {}.</p>",
            r.initial_bytes, r.recovered_bytes, r.remaining_bytes
        ));
        h.push_str("<table><thead><tr><th>Pass</th><th>Strategy</th><th>Units attempted</th><th>Recovered</th><th>Recovered bytes</th><th>Remaining bytes</th></tr></thead><tbody>");
        for p in &r.passes {
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                p.index,
                escape_html(&p.strategy),
                p.units_attempted,
                p.units_recovered,
                p.recovered_bytes,
                p.remaining_bytes
            ));
        }
        h.push_str("</tbody></table>\n");
        h.push_str(&format!("<p class=\"note\">{}</p>\n", escape_html(&r.note)));
        h.push_str(&format!(
            "<p><strong>Limitations</strong></p>{}\n",
            list(&r.limitations)
        ));
    }

    h.push_str(&format!(
        "<h2>Limitations</h2>{}\n",
        list(&deep.limitations)
    ));
    h.push_str("<footer>Static HTML generated by DiskProbe; no scripts or remote resources.</footer>\n</body></html>\n");
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report_with(detail: &str) -> Report {
        serde_json::from_value(json!({
            "schema": "diskprobe/v0.4",
            "app_version": "test",
            "generated_utc": "2026-01-01T00:00:00Z",
            "device": {"path": "\\\\.\\PhysicalDrive0", "transport": "ata", "size_bytes": 1000, "os_size_bytes": 1000},
            "identity": {"model": "X", "firmware": "1", "serial": "S", "part_number": null, "wwn": null,
                         "capacity_lba": 2, "logical_sector_size": 512, "rotation_rate_rpm": null,
                         "psid": {"status": "unavailable", "value": null, "note": ""}},
            "farm": null, "hidden_area": null, "nvme": null, "smart": null,
            "timeline": {},
            "media": null,
            "anomalies": [{"code": "TEST_CODE", "severity": "high", "detail": detail, "source": "s",
                           "confidence": "high", "benign_explanations": ["b"], "limitations": ["l"]}],
            "verdict": {"prior_use_score": 10, "label": "fresh", "reasons": ["r"]}
        }))
        .unwrap()
    }

    #[test]
    fn escapes_anomaly_text_and_is_self_contained() {
        let r = report_with("<script>alert('x')</script> & \"quoted\"");
        let html = render_report_html(&r);
        assert!(html
            .contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt; &amp; &quot;quoted&quot;"));
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("TEST_CODE"));
        assert!(html.contains("Prior-use score"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
    }

    #[test]
    fn later_schema_reports_without_new_fields_still_render() {
        // A v0.3-shaped report (no partitions/health) must render.
        let r = report_with("plain");
        let html = render_report_html(&r);
        assert!(html.contains("Verdict"));
        assert!(html.contains("Provenance"));
    }
}
