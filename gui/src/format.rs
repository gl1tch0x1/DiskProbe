//! Small formatting helpers shared by the GUI views.

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = n as f64;
    let mut idx = 0;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{n} B")
    } else {
        format!("{value:.2} {}", UNITS[idx])
    }
}

pub fn text(v: Option<&str>) -> &str {
    match v {
        Some(s) if !s.is_empty() => s,
        _ => "n/a",
    }
}

pub fn string(v: &Option<String>) -> &str {
    text(v.as_deref())
}

pub fn opt<T: std::fmt::Display>(v: Option<T>) -> String {
    match v {
        Some(x) => x.to_string(),
        None => "n/a".into(),
    }
}

pub fn yes_no(v: bool) -> &'static str {
    if v {
        "yes"
    } else {
        "no"
    }
}

pub fn opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

pub fn observed_bool(value: bool, evidence_available: bool) -> &'static str {
    if value {
        "yes"
    } else if evidence_available {
        "no"
    } else {
        "unknown"
    }
}

pub fn psi_status(s: &diskprobe::model::PsidStatus) -> &'static str {
    use diskprobe::model::PsidStatus::*;
    match s {
        LabelOnly => "label_only",
        VendorOem => "vendor_oem",
        UserSupplied => "user_supplied",
        Unavailable => "unavailable",
    }
}

pub fn verdict_label(l: &diskprobe::model::VerdictLabel) -> &'static str {
    use diskprobe::model::VerdictLabel::*;
    match l {
        Fresh => "Fresh",
        Inconclusive => "Inconclusive",
        LikelyPreviouslyUsed => "Likely previously used",
        StrongEvidenceOfPriorUse => "Strong evidence of prior use",
    }
}

pub fn hex_dump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:04x}  ", i * 16));
        for b in chunk {
            out.push_str(&format!("{b:02x} "));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::observed_bool;

    #[test]
    fn observed_boolean_distinguishes_unknown_from_negative() {
        assert_eq!(observed_bool(true, false), "yes");
        assert_eq!(observed_bool(false, true), "no");
        assert_eq!(observed_bool(false, false), "unknown");
    }
}
