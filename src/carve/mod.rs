//! Signature-based file carving over a byte range (read-only).
//!
//! The carver scans the range for headers from [`signatures::SIGNATURES`],
//! determines each candidate's extent from a size field or a terminator,
//! and records a confidence level:
//!
//! * `size_validated` — a size field produced an in-bounds extent;
//! * `footer_matched` — a terminator was found within the format's limit;
//! * `header_only` — only the header was seen, so no extent is claimed.
//!
//! Carving metadata is always produced. Extracted bytes are written only
//! when the caller supplies an output directory, and only there — never to
//! the source device.

pub mod signatures;

use crate::media::PositionalRead;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use signatures::{Signature, SizeFieldKind, SIGNATURES};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CarveConfidence {
    HeaderOnly,
    FooterMatched,
    SizeValidated,
}

impl CarveConfidence {
    pub fn tag(self) -> &'static str {
        match self {
            CarveConfidence::HeaderOnly => "header_only",
            CarveConfidence::FooterMatched => "footer_matched",
            CarveConfidence::SizeValidated => "size_validated",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarvedItem {
    /// Absolute byte offset of the first byte of the candidate.
    pub offset: u64,
    /// Absolute end offset (exclusive) when the extent is known.
    #[serde(default)]
    pub end: Option<u64>,
    #[serde(default)]
    pub size: Option<u64>,
    pub signature: String,
    pub category: String,
    pub extension: String,
    pub confidence: CarveConfidence,
    pub validation: String,
    /// SHA-256 of the extracted bytes, only when extraction was requested.
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub written_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CarveOptions {
    pub chunk_size: u64,
    /// Hard cap applied on top of each signature's own limit (0 = no extra
    /// cap).
    pub max_file_size: u64,
    pub max_items: usize,
    /// When set, matching bytes are extracted into this directory.
    pub write_dir: Option<PathBuf>,
}

impl Default for CarveOptions {
    fn default() -> Self {
        CarveOptions {
            chunk_size: 4 * 1024 * 1024,
            max_file_size: 0,
            max_items: 10_000,
            write_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarveReport {
    pub range_start: u64,
    pub range_end: u64,
    pub bytes_scanned: u64,
    pub signatures_available: usize,
    pub items: Vec<CarvedItem>,
    /// True when `max_items` stopped the scan early.
    pub truncated: bool,
    pub limitations: Vec<String>,
}

fn read_up_to<R: PositionalRead + ?Sized>(reader: &R, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        match reader.read_at(&mut buf[done..], offset + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    buf.truncate(done);
    buf
}

fn read_small<R: PositionalRead + ?Sized>(reader: &R, offset: u64, len: usize) -> Option<Vec<u8>> {
    let buf = read_up_to(reader, offset, len);
    (buf.len() == len).then_some(buf)
}

fn find_footer<R: PositionalRead + ?Sized>(
    reader: &R,
    start: u64,
    end_limit: u64,
    needle: &[u8],
) -> Option<u64> {
    if needle.is_empty() || start >= end_limit {
        return None;
    }
    const WINDOW: u64 = 1024 * 1024;
    let overlap = needle.len().saturating_sub(1) as u64;
    let mut pos = start;
    while pos < end_limit {
        // Never read past `end_limit`: a match that would end beyond the
        // configured limit is not within the permitted extent.
        let remaining = end_limit - pos;
        let want = remaining.min(WINDOW.saturating_add(overlap)) as usize;
        let buf = read_up_to(reader, pos, want);
        if buf.len() < needle.len() {
            return None;
        }
        if let Some(i) = buf.windows(needle.len()).position(|w| w == needle) {
            let found = pos.checked_add(i as u64)?;
            let found_end = found.checked_add(needle.len() as u64)?;
            return (found_end <= end_limit).then_some(found);
        }
        if (buf.len() as u64) < want as u64 {
            return None;
        }
        pos = pos.saturating_add(WINDOW);
    }
    None
}

fn read_size<R: PositionalRead + ?Sized>(
    reader: &R,
    offset: u64,
    kind: SizeFieldKind,
) -> Option<u64> {
    let (at, add) = match kind {
        SizeFieldKind::None => return None,
        SizeFieldKind::BmpSize => (offset.checked_add(2)?, 0u64),
        SizeFieldKind::RiffSize => (offset.checked_add(4)?, 8u64),
    };
    let b = read_small(reader, at, 4)?;
    let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
    Some(v.saturating_add(add))
}

fn extract<R: PositionalRead + ?Sized>(
    reader: &R,
    start: u64,
    end: u64,
    dir: &Path,
    name: &str,
    ext: &str,
) -> io::Result<(PathBuf, String)> {
    fs::create_dir_all(dir)?;
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let path = dir.join(format!("{safe}.{ext}"));
    // Write to a temporary file and rename on success: a failed extraction
    // (unreadable source byte, disk full) must never leave a truncated file
    // that looks like a recovered artifact.
    let tmp_path = dir.join(format!(".{safe}.{ext}.partial"));
    let _ = fs::remove_file(&tmp_path);
    let result = (|| -> io::Result<(PathBuf, String)> {
        let mut file = File::create(&tmp_path)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1024 * 1024];
        let mut off = start;
        while off < end {
            let want = ((end - off) as usize).min(buf.len());
            let mut done = 0usize;
            while done < want {
                match reader.read_at(&mut buf[done..want], off + done as u64) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("source ended at offset {}", off + done as u64),
                        ))
                    }
                    Ok(n) => done += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            file.write_all(&buf[..want])?;
            hasher.update(&buf[..want]);
            off += want as u64;
        }
        file.flush()?;
        drop(file);
        // On Windows a rename fails if the destination exists; offsets are
        // unique per candidate, so replacing a stale file is intended.
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        fs::rename(&tmp_path, &path)?;
        Ok((path.clone(), format!("{:x}", hasher.finalize())))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

fn resolve<R: PositionalRead + ?Sized>(
    reader: &R,
    sig: &Signature,
    file_start: u64,
    header_abs: u64,
    range_end: u64,
    opts: &CarveOptions,
) -> (Option<u64>, CarveConfidence, String) {
    let limit = if opts.max_file_size > 0 {
        sig.max_size.min(opts.max_file_size)
    } else {
        sig.max_size
    };
    let max_end = file_start.saturating_add(limit).min(range_end);

    if sig.size_field != SizeFieldKind::None {
        if let Some(size) = read_size(reader, file_start, sig.size_field) {
            let end = file_start.saturating_add(size);
            if size > sig.header.len() as u64 && end <= max_end {
                return (
                    Some(end),
                    CarveConfidence::SizeValidated,
                    format!("size field gives {size} bytes (offset 0x{file_start:x}..0x{end:x})"),
                );
            }
            return (
                None,
                CarveConfidence::HeaderOnly,
                format!("size field value {size} is out of bounds; extent not claimed"),
            );
        }
    }

    if let Some(footer) = sig.footer {
        let search_start = header_abs.saturating_add(sig.header.len() as u64);
        if let Some(pos) = find_footer(reader, search_start, max_end, footer) {
            let end = pos.saturating_add(footer.len() as u64);
            return (
                Some(end),
                CarveConfidence::FooterMatched,
                format!("terminator found at 0x{pos:x}; extent 0x{file_start:x}..0x{end:x}"),
            );
        }
        return (
            None,
            CarveConfidence::HeaderOnly,
            "header matched but no terminator was found within the format limit".into(),
        );
    }

    (
        None,
        CarveConfidence::HeaderOnly,
        "header matched; this format has no reliable terminator, so no extent is claimed".into(),
    )
}

/// Carve `range_start..range_end` from `reader`.
pub fn carve_reader<R: PositionalRead + ?Sized>(
    reader: &R,
    range_start: u64,
    range_end: u64,
    opts: &CarveOptions,
) -> CarveReport {
    let mut report = CarveReport {
        range_start,
        range_end,
        bytes_scanned: 0,
        signatures_available: SIGNATURES.len(),
        items: Vec::new(),
        truncated: false,
        limitations: vec![
            "Carving is signature-based: a header can occur by chance or inside another file, so candidates are not proof of a recoverable file.".to_string(),
            "Only extents confirmed by a size field or terminator are extracted; header-only candidates are listed without bytes.".to_string(),
            "Fragmented files are not reassembled: a candidate's bytes are contiguous in the source.".to_string(),
            "The curated signature set covers common formats; formats not listed (and most vendor-specific ones) are not detected.".to_string(),
            "Extracted files are written only to the chosen output directory; the source device is never modified.".to_string(),
        ],
    };
    if range_start >= range_end {
        return report;
    }
    if opts.max_items == 0 {
        report.truncated = true;
        return report;
    }

    let mut by_first: Vec<Vec<usize>> = vec![Vec::new(); 256];
    for (i, s) in SIGNATURES.iter().enumerate() {
        if let Some(&b) = s.header.first() {
            by_first[b as usize].push(i);
        }
    }

    // Chunk size is clamped so a caller cannot force an unbounded read
    // allocation. The look-ahead (`overlap`) keeps a header that starts in
    // the last bytes of a chunk visible in full.
    let chunk = opts.chunk_size.clamp(64 * 1024, 64 * 1024 * 1024);
    let max_header = SIGNATURES.iter().map(|s| s.header.len()).max().unwrap_or(1);
    let overlap = max_header.saturating_sub(1) as u64;
    let mut pos = range_start;
    // Accepted candidate with a known end: later candidates starting inside
    // it are suppressed.
    let mut accepted_until: u64 = 0;
    let mut accepted_starts: HashSet<u64> = HashSet::new();

    'outer: while pos < range_end {
        let remaining = range_end - pos;
        // Start positions to examine in this chunk; bytes beyond `want` are
        // look-ahead only and are examined as starts in the next iteration.
        let want = remaining.min(chunk) as usize;
        let read_len = remaining.min(chunk.saturating_add(overlap)) as usize;
        let buf = read_up_to(reader, pos, read_len);
        if buf.is_empty() {
            break;
        }
        // Positions at or beyond `scan_limit` either lie in the look-ahead
        // (examined next iteration) or could not be read.
        let scan_limit = want.min(buf.len());
        report.bytes_scanned += scan_limit as u64;
        let n = buf.len();
        let mut i = 0usize;
        while i < scan_limit {
            let candidates = &by_first[buf[i] as usize];
            if candidates.is_empty() {
                i += 1;
                continue;
            }
            let mut advanced = false;
            for &si in candidates {
                let sig = &SIGNATURES[si];
                let hlen = sig.header.len();
                if i + hlen > n || &buf[i..i + hlen] != sig.header {
                    continue;
                }
                // FourCC constraint (read directly when the chunk ends
                // before it).
                if let Some((off, fourcc)) = sig.fourcc {
                    let need = i + off as usize + fourcc.len();
                    let ok = if need <= n {
                        &buf[i + off as usize..need] == fourcc
                    } else {
                        read_small(reader, pos + i as u64 + off as u64, fourcc.len())
                            .map(|b| b.as_slice() == fourcc)
                            .unwrap_or(false)
                    };
                    if !ok {
                        continue;
                    }
                }
                let header_abs = pos + i as u64;
                let Some(file_start) = header_abs.checked_sub(sig.header_offset as u64) else {
                    continue;
                };
                if file_start < range_start {
                    continue;
                }
                if file_start < accepted_until || accepted_starts.contains(&file_start) {
                    continue;
                }
                let (end, confidence, validation) =
                    resolve(reader, sig, file_start, header_abs, range_end, opts);
                let size = end.map(|e| e - file_start);
                let mut item = CarvedItem {
                    offset: file_start,
                    end,
                    size,
                    signature: sig.name.to_string(),
                    category: sig.category.to_string(),
                    extension: sig.extension.to_string(),
                    confidence,
                    validation,
                    sha256: None,
                    written_path: None,
                };
                if let (Some(dir), Some(end)) = (opts.write_dir.as_deref(), end) {
                    let name = format!("carved_{file_start:012x}_{}", sig.name);
                    match extract(reader, file_start, end, dir, &name, sig.extension) {
                        Ok((path, digest)) => {
                            item.sha256 = Some(digest);
                            item.written_path = Some(path.display().to_string());
                        }
                        Err(e) => {
                            item.validation
                                .push_str(&format!("; extraction failed: {e}"));
                        }
                    }
                }
                if let Some(e) = end {
                    accepted_until = accepted_until.max(e);
                }
                accepted_starts.insert(file_start);
                report.items.push(item);
                // Skip past this header so the same signature cannot match
                // again inside its own header.
                i += hlen;
                advanced = true;
                if report.items.len() >= opts.max_items {
                    // "Truncated" means bytes were genuinely left unscanned;
                    // hitting the item cap on the final byte of the range is
                    // a complete scan.
                    let pos_after = pos.saturating_add(scan_limit as u64);
                    report.truncated = i < scan_limit || pos_after < range_end;
                    break 'outer;
                }
                break;
            }
            if !advanced {
                i += 1;
            }
        }
        if scan_limit == 0 {
            break;
        }
        pos += scan_limit as u64;
    }

    report
}

pub fn carve_file(
    file: &File,
    range_start: u64,
    range_end: u64,
    opts: &CarveOptions,
) -> CarveReport {
    carve_reader(file, range_start, range_end, opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(img: &mut [u8], at: usize, bytes: &[u8]) {
        img[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn build_image() -> Vec<u8> {
        let mut img = vec![0x41u8; 128 * 1024]; // 'A' filler, no magics
                                                // PNG at 0: header + 24 bytes + IEND.
        put(&mut img, 0, b"\x89PNG\r\n\x1a\n");
        put(&mut img, 32, b"IEND\xae\x42\x60\x82");
        // JPEG at 1000: SOI + 30 bytes + EOI.
        put(&mut img, 1000, b"\xff\xd8\xff");
        put(&mut img, 1033, b"\xff\xd9");
        // PDF at 5000.
        put(&mut img, 5000, b"%PDF-1.7\n");
        put(&mut img, 5200, b"%%EOF");
        // ZIP at 10000.
        put(&mut img, 10000, b"PK\x03\x04");
        put(&mut img, 10100, b"PK\x05\x06");
        // BMP at 20000 with a validated size field.
        put(&mut img, 20000, b"BM");
        img[20002..20006].copy_from_slice(&64u32.to_le_bytes());
        img
    }

    #[test]
    fn finds_synthetic_files_with_expected_extents() {
        let img = build_image();
        let r = carve_reader(&img[..], 0, img.len() as u64, &CarveOptions::default());
        assert!(r.items.len() >= 5, "items: {:#?}", r.items);
        let png = r.items.iter().find(|i| i.signature == "PNG").unwrap();
        assert_eq!(png.offset, 0);
        assert_eq!(png.size, Some(40));
        assert_eq!(png.confidence, CarveConfidence::FooterMatched);
        let jpg = r.items.iter().find(|i| i.signature == "JPEG").unwrap();
        assert_eq!(jpg.offset, 1000);
        assert_eq!(jpg.size, Some(35));
        let pdf = r.items.iter().find(|i| i.signature == "PDF").unwrap();
        assert_eq!(pdf.offset, 5000);
        assert_eq!(pdf.size, Some(205));
        let zip = r
            .items
            .iter()
            .find(|i| i.signature.contains("ZIP"))
            .unwrap();
        assert_eq!(zip.offset, 10000);
        assert_eq!(zip.size, Some(104));
        let bmp = r.items.iter().find(|i| i.signature == "BMP").unwrap();
        assert_eq!(bmp.offset, 20000);
        assert_eq!(bmp.size, Some(64));
        assert_eq!(bmp.confidence, CarveConfidence::SizeValidated);
    }

    #[test]
    fn extracts_only_when_output_directory_is_given() {
        let img = build_image();
        let dir = std::env::temp_dir().join(format!("diskprobe_carve_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let opts = CarveOptions {
            write_dir: Some(dir.clone()),
            ..CarveOptions::default()
        };
        let r = carve_reader(&img[..], 0, img.len() as u64, &opts);
        let png = r.items.iter().find(|i| i.signature == "PNG").unwrap();
        let path = png.written_path.as_ref().expect("extracted path");
        let bytes = fs::read(path).unwrap();
        assert_eq!(bytes.len(), 40);
        assert_eq!(png.sha256.as_deref().unwrap().len(), 64);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn finds_candidates_that_straddle_a_chunk_boundary() {
        // 64 KiB chunks: the PNG header starts two bytes before the first
        // boundary and the JPEG header starts one byte before it, so both
        // span the boundary. Both must still be found exactly once.
        let mut img = vec![0x41u8; 192 * 1024];
        let png_at = 64 * 1024 - 2;
        put(&mut img, png_at, b"\x89PNG\r\n\x1a\n");
        put(&mut img, png_at + 40, b"IEND\xae\x42\x60\x82");
        // Second boundary: 128 KiB. The PNG above ends before it.
        let jpg_at = 128 * 1024 - 1;
        put(&mut img, jpg_at, b"\xff\xd8\xff");
        put(&mut img, jpg_at + 33, b"\xff\xd9");
        let opts = CarveOptions {
            chunk_size: 64 * 1024,
            ..CarveOptions::default()
        };
        let r = carve_reader(&img[..], 0, img.len() as u64, &opts);
        let pngs: Vec<_> = r.items.iter().filter(|i| i.signature == "PNG").collect();
        assert_eq!(pngs.len(), 1, "items: {:#?}", r.items);
        assert_eq!(pngs[0].offset, png_at as u64);
        assert_eq!(pngs[0].size, Some(48));
        let jpgs: Vec<_> = r.items.iter().filter(|i| i.signature == "JPEG").collect();
        assert_eq!(jpgs.len(), 1, "items: {:#?}", r.items);
        assert_eq!(jpgs[0].offset, jpg_at as u64);
        assert_eq!(jpgs[0].size, Some(35));
        assert_eq!(r.bytes_scanned, img.len() as u64);
    }

    #[test]
    fn failed_extraction_leaves_no_partial_file() {
        // The scan and footer search read large windows; the extraction read
        // is exactly the PNG's 108-byte extent. Fail only that read so the
        // candidate is found but extraction errors halfway.
        struct ExtractFailReader<'a>(&'a [u8]);
        impl PositionalRead for ExtractFailReader<'_> {
            fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
                if buf.len() == 108 {
                    return Err(io::Error::other("simulated read failure"));
                }
                let start = offset as usize;
                if start >= self.0.len() {
                    return Ok(0);
                }
                let n = buf.len().min(self.0.len() - start);
                buf[..n].copy_from_slice(&self.0[start..start + n]);
                Ok(n)
            }
        }

        let mut img = vec![0x41u8; 128 * 1024];
        put(&mut img, 0, b"\x89PNG\r\n\x1a\n");
        put(&mut img, 100, b"IEND\xae\x42\x60\x82");
        let dir =
            std::env::temp_dir().join(format!("diskprobe_carve_partial_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let opts = CarveOptions {
            write_dir: Some(dir.clone()),
            ..CarveOptions::default()
        };
        let reader = ExtractFailReader(&img);
        let r = carve_reader(&reader, 0, img.len() as u64, &opts);
        let png = r.items.iter().find(|i| i.signature == "PNG").unwrap();
        assert_eq!(png.confidence, CarveConfidence::FooterMatched);
        assert!(png.sha256.is_none());
        assert!(png.written_path.is_none());
        assert!(png.validation.contains("extraction failed"));
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .map(|d| d.filter_map(|e| e.ok()).collect())
            .unwrap_or_default();
        assert!(leftovers.is_empty(), "unexpected files: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn item_limit_is_not_reported_as_truncation_at_the_end_of_the_range() {
        // "MZ" is the last two bytes of the range and is the only candidate;
        // stopping after it leaves nothing unscanned.
        let img = b"AAAAAAMZ";
        let opts = CarveOptions {
            max_items: 1,
            ..CarveOptions::default()
        };
        let r = carve_reader(&img[..], 0, img.len() as u64, &opts);
        assert_eq!(r.items.len(), 1);
        assert_eq!(r.items[0].offset, 6);
        assert!(!r.truncated);
        assert_eq!(r.bytes_scanned, img.len() as u64);

        // With an earlier candidate the remaining bytes are left unscanned.
        let img2 = b"MZAAAA";
        let r2 = carve_reader(&img2[..], 0, img2.len() as u64, &opts);
        assert_eq!(r2.items.len(), 1);
        assert!(r2.truncated);
    }

    #[test]
    fn zero_item_limit_returns_no_candidates_and_is_truncated() {
        let img = b"MZAAAA";
        let opts = CarveOptions {
            max_items: 0,
            ..CarveOptions::default()
        };
        let r = carve_reader(&img[..], 0, img.len() as u64, &opts);
        assert!(r.items.is_empty());
        assert!(r.truncated);
        assert_eq!(r.bytes_scanned, 0);
    }

    #[test]
    fn header_only_candidate_claims_no_extent() {
        // A lone MZ header has no terminator: it must not get a size.
        let mut img = vec![0u8; 8192];
        put(&mut img, 4096, b"MZ");
        let r = carve_reader(&img[..], 0, img.len() as u64, &CarveOptions::default());
        let mz = r.items.iter().find(|i| i.signature.contains("MZ")).unwrap();
        assert_eq!(mz.offset, 4096);
        assert_eq!(mz.end, None);
        assert_eq!(mz.size, None);
        assert_eq!(mz.confidence, CarveConfidence::HeaderOnly);
    }
}
