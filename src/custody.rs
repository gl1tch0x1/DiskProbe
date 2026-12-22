//! Append-only, hash-chained audit log and report digests.
//!
//! Each audit entry's `entry_hash` is SHA-256 over the canonical JSON of
//! `(seq, timestamp_utc, action, detail, prev_hash)`, and `prev_hash` is the
//! previous entry's hash (64 zeros for the first entry). Editing, reordering
//! or removing an entry in the middle breaks the chain and is detected by
//! [`verify_chain`].
//!
//! Limitations (stated, not hidden): a hash chain without a trusted external
//! anchor does not stop an attacker from rewriting the *entire* log from the
//! point of tampering onward, and truncating trailing entries is not
//! detectable from the chain alone. This is tamper-*evident*, not
//! tamper-proof.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_utc: String,
    pub action: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainVerification {
    pub valid: bool,
    pub entries: u64,
    #[serde(default)]
    pub first_problem: Option<String>,
    #[serde(default)]
    pub last_hash: Option<String>,
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

fn entry_hash(seq: u64, ts: &str, action: &str, detail: &str, prev: &str) -> String {
    let payload = serde_json::to_string(&(seq, ts, action, detail, prev)).unwrap_or_default();
    sha256_hex(payload.as_bytes())
}

/// Hash a file's bytes with SHA-256 (streaming).
pub fn file_sha256(path: &Path) -> io::Result<String> {
    use std::io::Read;
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

/// The conventional sidecar path for a report: `<report>.sha256`.
pub fn sidecar_path(report_path: &Path) -> PathBuf {
    let mut os = report_path.as_os_str().to_os_string();
    os.push(".sha256");
    PathBuf::from(os)
}

/// Write a file atomically: the bytes go to a sibling temporary file, are
/// flushed to disk, and only then renamed over `path`. A crash, full disk
/// or failed write therefore never leaves a truncated destination that looks
/// like a valid report, manifest or sidecar.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".tmp-{}-{nanos}", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let result = (|| -> io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Write `<report>.sha256` in `sha256sum` format and return (path, hex).
pub fn write_sidecar_digest(report_path: &Path) -> io::Result<(PathBuf, String)> {
    let digest = file_sha256(report_path)?;
    let sidecar = sidecar_path(report_path);
    let name = report_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "report".into());
    write_atomic(&sidecar, format!("{digest}  {name}\n").as_bytes())?;
    Ok((sidecar, digest))
}

/// A handle to an existing or new hash-chained audit log.
pub struct AuditLog {
    path: PathBuf,
    last_seq: u64,
    last_hash: String,
}

impl AuditLog {
    /// Open the log for appending. If it exists, the existing chain is
    /// verified first and appending continues from its last entry; a broken
    /// chain is reported as an error instead of being silently extended.
    pub fn open(path: &Path) -> io::Result<Self> {
        if path.exists() {
            let v = verify_chain(path)?;
            if !v.valid {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "existing audit chain failed verification ({} entries): {}",
                        v.entries,
                        v.first_problem.unwrap_or_default()
                    ),
                ));
            }
            // Appending to a non-empty file without a trailing newline would
            // glue the next JSON object onto the last line and corrupt the
            // log (even a whitespace-only file would corrupt entry 1).
            let len = std::fs::metadata(path)?.len();
            if len > 0 && !ends_with_newline(path)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "audit log does not end with a newline; refusing to append to it",
                ));
            }
            return Ok(AuditLog {
                path: path.to_path_buf(),
                last_seq: v.entries,
                last_hash: v.last_hash.unwrap_or_else(|| GENESIS_HASH.to_string()),
            });
        }
        Ok(AuditLog {
            path: path.to_path_buf(),
            last_seq: 0,
            last_hash: GENESIS_HASH.to_string(),
        })
    }

    pub fn append(&mut self, action: &str, detail: &str) -> io::Result<AuditEntry> {
        let seq = self.last_seq + 1;
        let ts = Utc::now().to_rfc3339();
        let hash = entry_hash(seq, &ts, action, detail, &self.last_hash);
        let entry = AuditEntry {
            seq,
            timestamp_utc: ts,
            action: action.to_string(),
            detail: detail.to_string(),
            prev_hash: self.last_hash.clone(),
            entry_hash: hash.clone(),
        };
        let line = serde_json::to_string(&entry)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{line}")?;
        f.flush()?;
        self.last_seq = seq;
        self.last_hash = hash;
        Ok(entry)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn ends_with_newline(path: &Path) -> io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(true);
    }
    f.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    f.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}

/// Recompute the whole chain and report the first inconsistency.
pub fn verify_chain(path: &Path) -> io::Result<ChainVerification> {
    let file = File::open(path)?;
    let mut expected_seq = 1u64;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut last_hash: Option<String> = None;
    let mut entries = 0u64;
    let mut first_problem: Option<String> = None;

    for (lineno, line) in BufReader::new(file).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = match serde_json::from_str(&line) {
            Ok(e) => e,
            Err(e) => {
                first_problem = Some(format!("line {}: not a valid audit entry: {e}", lineno + 1));
                break;
            }
        };
        if entry.seq != expected_seq {
            first_problem = Some(format!(
                "line {}: sequence {} where {} was expected",
                lineno + 1,
                entry.seq,
                expected_seq
            ));
            break;
        }
        if entry.prev_hash != expected_prev {
            first_problem = Some(format!(
                "line {}: prev_hash does not match the previous entry's hash",
                lineno + 1
            ));
            break;
        }
        let recomputed = entry_hash(
            entry.seq,
            &entry.timestamp_utc,
            &entry.action,
            &entry.detail,
            &entry.prev_hash,
        );
        if recomputed != entry.entry_hash {
            first_problem = Some(format!(
                "line {}: entry hash mismatch (entry content was modified)",
                lineno + 1
            ));
            break;
        }
        entries += 1;
        expected_prev = entry.entry_hash.clone();
        expected_seq += 1;
        last_hash = Some(entry.entry_hash);
    }

    Ok(ChainVerification {
        valid: first_problem.is_none(),
        entries,
        first_problem,
        last_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn refuses_to_append_to_a_log_without_a_trailing_newline() {
        let dir = std::env::temp_dir().join(format!("diskprobe_custody_nl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // A whitespace-only file with no newline must not be appended to.
        let blanks = dir.join("blanks.jsonl");
        std::fs::write(&blanks, b"   ").unwrap();
        assert!(AuditLog::open(&blanks).is_err());
        assert_eq!(std::fs::read(&blanks).unwrap(), b"   ");

        // A valid entry that lacks a trailing newline must not be extended.
        let path = dir.join("audit.jsonl");
        {
            let mut log = AuditLog::open(&path).unwrap();
            log.append("scan", "device=test1").unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let trimmed = text.trim_end_matches('\n').to_string();
        std::fs::write(&path, &trimmed).unwrap();
        assert!(AuditLog::open(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), trimmed);

        // With the newline restored, appending continues the same chain.
        std::fs::write(&path, format!("{trimmed}\n")).unwrap();
        {
            let mut log = AuditLog::open(&path).unwrap();
            log.append("note", "second").unwrap();
        }
        let v = verify_chain(&path).unwrap();
        assert!(v.valid);
        assert_eq!(v.entries, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_replaces_content_and_leaves_no_temp_files() {
        let dir =
            std::env::temp_dir().join(format!("diskprobe_custody_atomic_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.json");
        write_atomic(&path, b"first").unwrap();
        write_atomic(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["report.json".to_string()]);
        // Writing into a missing directory fails cleanly.
        assert!(write_atomic(&dir.join("missing").join("x"), b"x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_detects_modified_entry() {
        let dir = std::env::temp_dir().join(format!("diskprobe_custody_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        {
            let mut log = AuditLog::open(&path).unwrap();
            log.append("scan", "device=test1").unwrap();
            log.append("report", "sha256=deadbeef").unwrap();
            log.append("note", "third").unwrap();
        }
        let v = verify_chain(&path).unwrap();
        assert!(v.valid);
        assert_eq!(v.entries, 3);

        // Tamper with the second entry's detail, keeping its old hash.
        let text = std::fs::read_to_string(&path).unwrap();
        let tampered = text.replace("deadbeef", "deadbeee");
        assert_ne!(text, tampered);
        std::fs::write(&path, tampered).unwrap();
        let v2 = verify_chain(&path).unwrap();
        assert!(!v2.valid);
        assert!(v2.first_problem.unwrap().contains("entry hash mismatch"));

        // A broken chain must not be extended silently.
        assert!(AuditLog::open(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
