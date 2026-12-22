//! Curated file-signature database for carving.
//!
//! This is deliberately a *curated* set (dozens of formats), not a claim of
//! "10,000+ types". Every entry is a documented magic at a known offset with
//! an optional terminator. Formats without a reliable terminator are marked
//! header-only and therefore carry low confidence.
//!
//! Container/volume formats (NTFS, ext4, LUKS, BitLocker, ...) are handled by
//! the partition analyser, not here: treating a whole filesystem as one
//! carved "file" would produce useless output.

/// How a candidate's extent can be determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeFieldKind {
    /// No size field: rely on a footer, or report header-only.
    None,
    /// BMP: little-endian u32 file size at offset 2.
    BmpSize,
    /// RIFF (WAV/AVI/WEBP): little-endian u32 payload size at offset 4,
    /// total size = 8 + payload.
    RiffSize,
}

#[derive(Debug, Clone, Copy)]
pub struct Signature {
    pub name: &'static str,
    pub category: &'static str,
    pub extension: &'static str,
    pub header: &'static [u8],
    /// Offset of `header` inside the file (e.g. 4 for MP4 `ftyp`).
    pub header_offset: u32,
    pub footer: Option<&'static [u8]>,
    pub max_size: u64,
    pub size_field: SizeFieldKind,
    /// Extra FourCC at a fixed offset inside the file (RIFF subtypes).
    pub fourcc: Option<(u32, &'static [u8])>,
}

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

macro_rules! sig {
    ($name:expr, $cat:expr, $ext:expr, $header:expr, $max:expr) => {
        Signature {
            name: $name,
            category: $cat,
            extension: $ext,
            header: $header,
            header_offset: 0,
            footer: None,
            max_size: $max,
            size_field: SizeFieldKind::None,
            fourcc: None,
        }
    };
}

pub const SIGNATURES: &[Signature] = &[
    // ------------------------------------------------------------- images
    Signature {
        footer: Some(b"\xff\xd9"),
        ..sig!("JPEG", "image", "jpg", b"\xff\xd8\xff", 200 * MIB)
    },
    Signature {
        footer: Some(b"IEND\xae\x42\x60\x82"),
        ..sig!("PNG", "image", "png", b"\x89PNG\r\n\x1a\n", 200 * MIB)
    },
    Signature {
        footer: Some(b";"),
        ..sig!("GIF87a", "image", "gif", b"GIF87a", 100 * MIB)
    },
    Signature {
        footer: Some(b";"),
        ..sig!("GIF89a", "image", "gif", b"GIF89a", 100 * MIB)
    },
    Signature {
        size_field: SizeFieldKind::BmpSize,
        ..sig!("BMP", "image", "bmp", b"BM", 512 * MIB)
    },
    sig!(
        "TIFF (little-endian)",
        "image",
        "tif",
        b"II*\x00",
        512 * MIB
    ),
    sig!("TIFF (big-endian)", "image", "tif", b"MM\x00*", 512 * MIB),
    Signature {
        fourcc: Some((8, b"WEBP")),
        size_field: SizeFieldKind::RiffSize,
        ..sig!("WebP", "image", "webp", b"RIFF", 200 * MIB)
    },
    // ---------------------------------------------------------- documents
    Signature {
        footer: Some(b"%%EOF"),
        ..sig!("PDF", "document", "pdf", b"%PDF-", 2 * GIB)
    },
    sig!("RTF", "document", "rtf", b"{\\rtf", 50 * MIB),
    sig!(
        "OLE (DOC/XLS/PPT)",
        "document",
        "ole",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        GIB
    ),
    sig!("XML", "document", "xml", b"<?xml", 20 * MIB),
    sig!(
        "HTML (doctype)",
        "document",
        "html",
        b"<!DOCTYPE html",
        20 * MIB
    ),
    sig!("HTML (html tag)", "document", "html", b"<html", 20 * MIB),
    // ------------------------------------------------------------- video
    Signature {
        header_offset: 4,
        ..sig!("MP4/MOV (ftyp)", "video", "mp4", b"ftyp", 8 * GIB)
    },
    Signature {
        fourcc: Some((8, b"AVI ")),
        size_field: SizeFieldKind::RiffSize,
        ..sig!("AVI", "video", "avi", b"RIFF", 4 * GIB)
    },
    sig!(
        "Matroska/WebM",
        "video",
        "mkv",
        b"\x1a\x45\xdf\xa3",
        8 * GIB
    ),
    sig!("FLV", "video", "flv", b"FLV\x01", 2 * GIB),
    sig!(
        "ASF/WMV",
        "video",
        "wmv",
        b"\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9\x00\xaa\x00\x62\xce\x6c",
        4 * GIB
    ),
    // ------------------------------------------------------------- audio
    Signature {
        fourcc: Some((8, b"WAVE")),
        size_field: SizeFieldKind::RiffSize,
        ..sig!("WAV", "audio", "wav", b"RIFF", 2 * GIB)
    },
    sig!("MP3 (ID3)", "audio", "mp3", b"ID3", 512 * MIB),
    sig!("FLAC", "audio", "flac", b"fLaC", GIB),
    sig!("Ogg", "audio", "ogg", b"OggS", GIB),
    sig!("AAC (ADTS)", "audio", "aac", b"\xff\xf1", 200 * MIB),
    // ---------------------------------------------------------- archives
    Signature {
        footer: Some(b"PK\x05\x06"),
        ..sig!("ZIP/OOXML/ODF", "archive", "zip", b"PK\x03\x04", 4 * GIB)
    },
    sig!("RAR4", "archive", "rar", b"Rar!\x1a\x07\x00", 4 * GIB),
    sig!("RAR5", "archive", "rar", b"Rar!\x1a\x07\x01\x00", 4 * GIB),
    sig!("7-Zip", "archive", "7z", b"7z\xbc\xaf\x27\x1c", 4 * GIB),
    sig!("GZIP", "archive", "gz", b"\x1f\x8b\x08", GIB),
    sig!("BZIP2", "archive", "bz2", b"BZh", GIB),
    sig!("XZ", "archive", "xz", b"\xfd7zXZ\x00", GIB),
    Signature {
        header_offset: 257,
        ..sig!("TAR", "archive", "tar", b"ustar", 4 * GIB)
    },
    Signature {
        header_offset: 32769,
        ..sig!("ISO 9660", "archive", "iso", b"CD001", 2 * GIB)
    },
    // --------------------------------------------------------- databases
    sig!("SQLite", "database", "sqlite", b"SQLite format 3\x00", GIB),
    // ------------------------------------------------------------ emails
    sig!("Outlook PST/OST", "email", "pst", b"!BDN", 50 * GIB),
    sig!("MBOX", "email", "mbox", b"From ", 100 * MIB),
    // ------------------------------------------------------- executables
    sig!("PE/DOS (MZ)", "executable", "exe", b"MZ", 200 * MIB),
    sig!("ELF", "executable", "elf", b"\x7fELF", 200 * MIB),
    sig!(
        "Mach-O 64",
        "executable",
        "macho",
        b"\xcf\xfa\xed\xfe",
        400 * MIB
    ),
    sig!(
        "Mach-O 32",
        "executable",
        "macho",
        b"\xce\xfa\xed\xfe",
        400 * MIB
    ),
    sig!(
        "Mach-O universal",
        "executable",
        "macho",
        b"\xca\xfe\xba\xbe",
        400 * MIB
    ),
    sig!("WebAssembly", "executable", "wasm", b"\x00asm", 100 * MIB),
    // --------------------------------------------------------- disk images
    Signature {
        footer: Some(b"conectix"),
        ..sig!("VHD", "disk_image", "vhd", b"conectix", 2 * 1024 * GIB)
    },
    sig!("VMDK", "disk_image", "vmdk", b"KDMV", 2 * 1024 * GIB),
    sig!(
        "QCOW/QCOW2",
        "disk_image",
        "qcow2",
        b"QFI\xfb",
        2 * 1024 * GIB
    ),
    sig!(
        "EnCase E01",
        "disk_image",
        "e01",
        b"EVF\x09\x0d\x0a\xff\x00",
        4 * 1024 * GIB
    ),
    sig!("AFF", "disk_image", "aff", b"AFF10\r\n\x00", 4 * 1024 * GIB),
];

/// The signature's bytes plus any FourCC constraint.
pub fn matches(sig: &Signature, buf: &[u8], at: usize) -> bool {
    let end = at + sig.header.len();
    if end > buf.len() || &buf[at..end] != sig.header {
        return false;
    }
    if let Some((off, fourcc)) = sig.fourcc {
        let fend = at + off as usize + fourcc.len();
        if fend <= buf.len() && &buf[at + off as usize..fend] != fourcc {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_has_no_duplicate_header_at_same_offset() {
        for (i, a) in SIGNATURES.iter().enumerate() {
            for b in SIGNATURES.iter().skip(i + 1) {
                if a.header_offset == b.header_offset && a.header == b.header {
                    // RIFF variants are distinguished by FourCC, so identical
                    // headers are allowed only when both have a FourCC.
                    assert!(
                        a.fourcc.is_some() && b.fourcc.is_some(),
                        "duplicate header {} / {}",
                        a.name,
                        b.name
                    );
                }
            }
        }
    }

    #[test]
    fn fourcc_constraint_is_enforced() {
        let webp = SIGNATURES.iter().find(|s| s.name == "WebP").unwrap();
        let mut buf = b"RIFF\x00\x00\x00\x00WEBP".to_vec();
        assert!(matches(webp, &buf, 0));
        buf[8..12].copy_from_slice(b"WAVE");
        assert!(!matches(webp, &buf, 0));
    }
}
