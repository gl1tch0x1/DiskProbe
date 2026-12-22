//! Statistical wipe / anti-forensics indicators (read-only, sampled).
//!
//! All classifications here are *statistical indicators*, not proof:
//! zero-filled sectors may be an overwrite or simply never-written media;
//! high-entropy sectors may be a random-overwrite wipe, encrypted data, or
//! compressed data. The code reports what the byte distribution looks like
//! and lists the alternative explanations rather than claiming intent.

use crate::media::PositionalRead;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    Empty,
    ZeroFill,
    OneFill,
    Repetitive,
    LowEntropy,
    Structured,
    HighEntropy,
}

impl DataClass {
    pub fn tag(self) -> &'static str {
        match self {
            DataClass::Empty => "empty",
            DataClass::ZeroFill => "zero_fill",
            DataClass::OneFill => "one_fill",
            DataClass::Repetitive => "repetitive",
            DataClass::LowEntropy => "low_entropy",
            DataClass::Structured => "structured",
            DataClass::HighEntropy => "high_entropy",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ByteStats {
    pub bytes: u64,
    pub zero_bytes: u64,
    pub ff_bytes: u64,
    pub distinct_values: u32,
    /// Shannon entropy in bits per byte (0..=8).
    pub entropy_bits_per_byte: f64,
    /// Pearson chi-square statistic against a uniform byte distribution
    /// (255 degrees of freedom). 0 when there are fewer than 256 bytes.
    pub chi_square: f64,
    /// `Some(true)` when chi-square is consistent with uniform random bytes
    /// (chi-square < 400, df = 255). `None` when the sample is too small.
    pub uniform_compatible: Option<bool>,
    /// Smallest common alignment at which the sample repeats, when found.
    pub period: Option<u32>,
    pub class: DataClass,
}

/// Common fill periods worth checking (sector and cache-line multiples).
const PERIOD_CANDIDATES: &[usize] = &[2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096];

fn detect_period(buf: &[u8]) -> Option<usize> {
    let check = buf.len().min(16 * 1024);
    for &p in PERIOD_CANDIDATES {
        if buf.len() < p * 4 || check <= p {
            continue;
        }
        let mut repeats = true;
        for i in p..check {
            if buf[i] != buf[i - p] {
                repeats = false;
                break;
            }
        }
        if repeats {
            return Some(p);
        }
    }
    None
}

pub fn analyze_bytes(buf: &[u8]) -> ByteStats {
    let n = buf.len() as u64;
    if buf.is_empty() {
        return ByteStats {
            bytes: 0,
            zero_bytes: 0,
            ff_bytes: 0,
            distinct_values: 0,
            entropy_bits_per_byte: 0.0,
            chi_square: 0.0,
            uniform_compatible: None,
            period: None,
            class: DataClass::Empty,
        };
    }
    let mut counts = [0u64; 256];
    for &b in buf {
        counts[b as usize] += 1;
    }
    let zero_bytes = counts[0];
    let ff_bytes = counts[255];
    let distinct_values = counts.iter().filter(|&&c| c > 0).count() as u32;

    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / n as f64;
            entropy -= p * p.log2();
        }
    }
    let (chi_square, uniform_compatible) = if n >= 256 {
        let expected = n as f64 / 256.0;
        let chi: f64 = counts
            .iter()
            .map(|&c| {
                let d = c as f64 - expected;
                d * d / expected
            })
            .sum();
        (chi, Some(chi < 400.0))
    } else {
        (0.0, None)
    };
    let period = detect_period(buf);

    let class = if zero_bytes == n {
        DataClass::ZeroFill
    } else if ff_bytes == n {
        DataClass::OneFill
    } else if period.is_some() {
        DataClass::Repetitive
    } else if n < 256 {
        // Too small for meaningful entropy thresholds.
        DataClass::Structured
    } else if entropy < 3.0 {
        DataClass::LowEntropy
    } else if entropy >= 7.0 {
        DataClass::HighEntropy
    } else {
        DataClass::Structured
    };

    ByteStats {
        bytes: n,
        zero_bytes,
        ff_bytes,
        distinct_values,
        entropy_bits_per_byte: entropy,
        chi_square,
        uniform_compatible,
        period: period.map(|p| p as u32),
        class,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionSample {
    pub offset: u64,
    pub requested_bytes: u64,
    pub read_bytes: u64,
    #[serde(default)]
    pub error: Option<String>,
    pub stats: Option<ByteStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerHit {
    pub offset: u64,
    pub kind: String,
    pub confidence: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WipeAssessment {
    pub capacity_bytes: u64,
    pub requested_samples: u32,
    pub sampled_bytes: u64,
    pub regions: Vec<RegionSample>,
    /// Region counts per [`DataClass::tag`].
    pub class_counts: BTreeMap<String, u64>,
    pub containers: Vec<ContainerHit>,
    pub indicators: Vec<String>,
    pub limitations: Vec<String>,
}

/// Evenly spaced sample offsets covering the start and end of the range.
pub fn sample_offsets(capacity: u64, samples: u32, sample_bytes: u64) -> Vec<u64> {
    if capacity == 0 || samples == 0 || sample_bytes == 0 {
        return Vec::new();
    }
    let len = sample_bytes.min(capacity);
    if samples == 1 || capacity <= len {
        return vec![0];
    }
    let span = capacity - len;
    let mut out = Vec::new();
    for i in 0..samples {
        // u128 keeps the multiply exact for media close to the u64 limit.
        let off = (span as u128 * i as u128 / (samples as u64 - 1) as u128) as u64;
        let aligned = off / 4096 * 4096;
        if !out.contains(&aligned) {
            out.push(aligned);
        }
    }
    out
}

/// Upper bounds for one assessment, protecting against accidental
/// allocation explosions from extreme library arguments.
pub const MAX_SAMPLE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_SAMPLES: u32 = 4096;

fn read_up_to<R: PositionalRead + ?Sized>(
    reader: &R,
    offset: u64,
    len: usize,
) -> (Vec<u8>, Option<String>) {
    let mut buf = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        match reader.read_at(&mut buf[done..], offset + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                buf.truncate(done);
                return (buf, Some(format!("{e} (kind={:?})", e.kind())));
            }
        }
    }
    buf.truncate(done);
    (buf, None)
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            out.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    out
}

fn detect_containers(sample_offset: u64, buf: &[u8], out: &mut Vec<ContainerHit>) {
    // LUKS1/2: magic "LUKS\xba\xbe" followed by a big-endian version.
    for pos in find_all(buf, b"LUKS\xba\xbe") {
        if pos + 8 <= buf.len() {
            let ver = u16::from_be_bytes([buf[pos + 6], buf[pos + 7]]);
            if ver == 1 || ver == 2 {
                out.push(ContainerHit {
                    offset: sample_offset + pos as u64,
                    kind: format!("LUKS{ver} encrypted volume header"),
                    confidence: "high".into(),
                    detail: format!(
                        "LUKS magic and version {ver} at byte offset {}",
                        sample_offset + pos as u64
                    ),
                });
            }
        }
    }
    // BitLocker: OEM ID "-FVE-FS-" at offset 3 of the encrypted volume's
    // boot sector (also valid for BitLocker To Go).
    for pos in find_all(buf, b"-FVE-FS-") {
        if pos >= 3 {
            out.push(ContainerHit {
                offset: sample_offset + pos as u64 - 3,
                kind: "BitLocker (FVE) volume".into(),
                confidence: "high".into(),
                detail: format!(
                    "BitLocker OEM identifier \"-FVE-FS-\" at byte offset {}",
                    sample_offset + pos as u64
                ),
            });
        }
    }
}

/// Sample `samples` evenly spaced regions of `sample_bytes` each and classify
/// their byte statistics. Only the sampled regions are read; the media is
/// not scanned exhaustively here.
pub fn sample_reader<R: PositionalRead + ?Sized>(
    reader: &R,
    capacity: u64,
    samples: u32,
    sample_bytes: u64,
) -> WipeAssessment {
    let effective_samples = samples.min(MAX_SAMPLES);
    let effective_bytes = sample_bytes.min(MAX_SAMPLE_BYTES);
    let offsets = sample_offsets(capacity, effective_samples, effective_bytes);
    let mut regions = Vec::with_capacity(offsets.len());
    let mut class_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut containers: Vec<ContainerHit> = Vec::new();
    let mut sampled_bytes = 0u64;

    for offset in offsets {
        let want = effective_bytes.min(capacity.saturating_sub(offset)) as usize;
        let (buf, error) = read_up_to(reader, offset, want);
        sampled_bytes += buf.len() as u64;
        if !buf.is_empty() {
            let stats = analyze_bytes(&buf);
            *class_counts
                .entry(stats.class.tag().to_string())
                .or_insert(0) += 1;
            detect_containers(offset, &buf, &mut containers);
            regions.push(RegionSample {
                offset,
                requested_bytes: want as u64,
                read_bytes: buf.len() as u64,
                error,
                stats: Some(stats),
            });
        } else {
            regions.push(RegionSample {
                offset,
                requested_bytes: want as u64,
                read_bytes: 0,
                error,
                stats: None,
            });
        }
    }

    let total_regions = regions.iter().filter(|r| r.stats.is_some()).count() as u64;
    let mut indicators = Vec::new();
    let count_of = |tag: &str| class_counts.get(tag).copied().unwrap_or(0);
    if total_regions > 0 {
        for (tag, text) in [
            (
                "zero_fill",
                "entirely 0x00: consistent with a zero-overwrite wipe OR with never-written/unallocated media; statistics cannot distinguish the two",
            ),
            (
                "one_fill",
                "entirely 0xFF: consistent with an all-ones overwrite or erased flash",
            ),
            (
                "repetitive",
                "a short repeating pattern: consistent with a fixed-pattern overwrite (or with a repeated data structure)",
            ),
            (
                "high_entropy",
                "high entropy: consistent with a random-overwrite wipe, encrypted data, or compressed data; byte statistics alone cannot distinguish these",
            ),
            (
                "low_entropy",
                "very low entropy but not a single fill byte: consistent with structured/low-information data",
            ),
        ] {
            let c = count_of(tag);
            if c > 0 {
                indicators.push(format!("{c} of {total_regions} readable sampled region(s): {text}."));
            }
        }
    }
    for h in &containers {
        indicators.push(format!(
            "{} detected at byte offset {} ({} confidence).",
            h.kind, h.offset, h.confidence
        ));
    }
    let partial_regions = regions
        .iter()
        .filter(|r| r.error.is_some() || r.read_bytes < r.requested_bytes)
        .count() as u64;
    if partial_regions > 0 {
        indicators.push(format!(
            "{partial_regions} of {} sampled region(s) were partially or fully unreadable; see the per-region errors and read-byte counts.",
            regions.len()
        ));
    }
    if total_regions == 0 {
        indicators.push("No sampled region could be read.".into());
    }

    let mut limitations = vec![
        "Only evenly spaced samples were read; regions between samples, and all unreadable regions, were not assessed.".to_string(),
        "Zero or high-entropy samples are statistical indicators: they do not prove a wipe tool was used, nor which tool or pass count.".to_string(),
        "Overwrite passes that were later overwritten, or random data in encrypted/compressed volumes, look identical to a wipe in byte statistics.".to_string(),
        "VeraCrypt/TrueCrypt, PGP Disk and FileVault volumes without a documented public header magic are not detectable by magic here; absence of a container hit is not evidence of absence.".to_string(),
        "Filesystem-level secure-deletion traces ($LogFile, $UsnJrnl, tool artifacts, timestamps) are not analysed by this module.".to_string(),
    ];
    if sample_bytes > MAX_SAMPLE_BYTES {
        limitations.push(format!(
            "Requested sample size {sample_bytes} bytes exceeds the per-sample cap of {MAX_SAMPLE_BYTES} bytes; each region was capped at {effective_bytes} bytes."
        ));
    }
    if samples > MAX_SAMPLES {
        limitations.push(format!(
            "Requested sample count {samples} exceeds the cap of {MAX_SAMPLES}; only {effective_samples} regions were sampled."
        ));
    }

    WipeAssessment {
        capacity_bytes: capacity,
        requested_samples: samples,
        sampled_bytes,
        regions,
        class_counts,
        containers,
        indicators,
        limitations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xorshift(n: usize, mut seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            out.push((seed >> 24) as u8);
        }
        out
    }

    #[test]
    fn classifies_zero_one_and_random_fills() {
        let zero = analyze_bytes(&vec![0u8; 8192]);
        assert_eq!(zero.class, DataClass::ZeroFill);
        assert_eq!(zero.entropy_bits_per_byte, 0.0);
        assert_eq!(zero.zero_bytes, 8192);

        let ff = analyze_bytes(&vec![0xFFu8; 8192]);
        assert_eq!(ff.class, DataClass::OneFill);

        let rnd = analyze_bytes(&xorshift(65536, 0x1234_5678_9ABC_DEF0));
        assert_eq!(rnd.class, DataClass::HighEntropy);
        assert!(rnd.entropy_bits_per_byte > 7.5);
        assert_eq!(rnd.uniform_compatible, Some(true));
    }

    #[test]
    fn detects_repeating_sector_pattern() {
        let mut buf = vec![0u8; 8192];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = [0xDE, 0xAD, 0xBE, 0xEF][i % 4];
        }
        let s = analyze_bytes(&buf);
        assert_eq!(s.class, DataClass::Repetitive);
        assert_eq!(s.period, Some(4));
    }

    #[test]
    fn detects_luks_magic_in_sampled_region() {
        let mut img = vec![0u8; 2 * 1024 * 1024];
        img[..6].copy_from_slice(b"LUKS\xba\xbe");
        img[6..8].copy_from_slice(&2u16.to_be_bytes());
        let a = sample_reader(&img[..], img.len() as u64, 4, 4096);
        assert_eq!(a.containers.len(), 1);
        assert!(a.containers[0].kind.starts_with("LUKS2"));
        assert_eq!(a.containers[0].offset, 0);
        assert!(!a.regions.is_empty());
        assert!(!a.limitations.is_empty());
    }

    #[test]
    fn sample_offsets_cover_start_and_end() {
        let offs = sample_offsets(10 * 1024 * 1024, 4, 1024 * 1024);
        assert_eq!(offs.first().copied(), Some(0));
        assert_eq!(offs.last().copied(), Some(9 * 1024 * 1024));
        assert!(offs.len() <= 4);
    }
}
