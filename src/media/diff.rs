use crate::media::scan::{scan_one_pass_with_progress, MediaScanConfig};
use crate::model::UnreadableRange;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;

/// Granularity of a manifest entry. 1 MiB keeps a full-disk manifest to a
/// manageable size (a 1 TB disk yields ~1M entries instead of ~2B).
pub const BLOCK_SIZE: u64 = 1024 * 1024;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockEntry {
    /// Block index (offset / BLOCK_SIZE), not a 512-byte LBA.
    pub index: u64,
    /// Hex SHA-256 of the block's bytes. Empty when the block is unreadable:
    /// there is no digest of bytes that were never read.
    pub sha256: String,
    /// Whether any successfully read byte in the block was nonzero.
    /// `false` also covers "unknown" for unreadable blocks; use `readable`.
    pub nonzero: bool,
    /// False when any byte of the block could not be read. Manifests written
    /// before this field existed default to true (those builds aborted on
    /// read errors instead of recording partial blocks).
    #[serde(default = "default_true")]
    pub readable: bool,
    /// Bytes of this block that were successfully read. `0` in legacy
    /// manifests means "not recorded".
    #[serde(default)]
    pub bytes_read: u64,
}

impl BlockEntry {
    pub fn readable_entry(index: u64, sha256: String, nonzero: bool, bytes_read: u64) -> Self {
        BlockEntry {
            index,
            sha256,
            nonzero,
            readable: true,
            bytes_read,
        }
    }

    pub fn unreadable_entry(index: u64, bytes_read: u64) -> Self {
        BlockEntry {
            index,
            sha256: String::new(),
            nonzero: false,
            readable: false,
            bytes_read,
        }
    }

    /// Defensively treat an empty digest as unreadable even if a hand-made
    /// or legacy manifest claims otherwise.
    pub fn is_readable(&self) -> bool {
        self.readable && !self.sha256.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub device_serial: String,
    pub scan_utc: String,
    pub block_size: u64,
    pub entries: Vec<BlockEntry>,
    /// False when any planned byte was unreadable. Legacy manifests default
    /// to true. A manifest with `complete == false` must not be treated as
    /// fully comparable (see [`diff`]).
    #[serde(default = "default_true")]
    pub complete: bool,
    /// Exact unreadable ranges observed while building this manifest.
    #[serde(default)]
    pub unreadable_ranges: Vec<UnreadableRange>,
    /// Planned byte range length this manifest covers.
    #[serde(default)]
    pub total_bytes: u64,
}

impl Manifest {
    pub fn unreadable_block_indexes(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .entries
            .iter()
            .filter(|e| !e.is_readable())
            .map(|e| e.index)
            .collect();
        v.sort_unstable();
        v
    }

    pub fn has_unreadable_blocks(&self) -> bool {
        !self.complete || self.entries.iter().any(|e| !e.is_readable())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    pub compatible: bool,
    pub compatibility_note: Option<String>,
    /// Blocks present (readable) in both manifests whose hashes differ,
    /// plus readable blocks added in the comparison manifest.
    pub changed_blocks: Vec<u64>,
    pub changed_bytes: u64,
    pub unchanged_blocks: u64,
    pub added_blocks: u64,
    pub removed_blocks: u64,
    pub block_size: u64,
    /// Blocks that cannot be compared because at least one side is
    /// unreadable there (or the entry exists on only one side unreadable).
    /// When non-empty, `compatible` is false: the diff covers only blocks
    /// readable on both sides and must not be read as a full comparison.
    #[serde(default)]
    pub incomparable_blocks: Vec<u64>,
    /// Number of incomparable blocks (== incomparable_blocks.len()).
    #[serde(default)]
    pub unreadable_blocks: u64,
    /// True only when both manifests are complete and fully readable.
    #[serde(default)]
    pub fully_comparable: bool,
}

fn incompatible(note: String, block_size: u64, incomparable: Vec<u64>) -> DiffReport {
    DiffReport {
        compatible: false,
        compatibility_note: Some(note),
        changed_blocks: Vec::new(),
        changed_bytes: 0,
        unchanged_blocks: 0,
        added_blocks: 0,
        removed_blocks: 0,
        block_size,
        unreadable_blocks: incomparable.len() as u64,
        incomparable_blocks: incomparable,
        fully_comparable: false,
    }
}

pub fn build_manifest(file: &File, capacity_bytes: u64, serial: &str) -> std::io::Result<Manifest> {
    build_manifest_with_progress(file, capacity_bytes, serial, &mut |_, _| {})
}

/// Build a block-granularity manifest, calling `progress(bytes_done,
/// total_bytes)` after each segment. Unreadable blocks are recorded as
/// unreadable entries (with `complete == false`) instead of aborting the
/// build; see `crate::media::scan` for the retry/fallback policy.
pub fn build_manifest_with_progress(
    file: &File,
    capacity_bytes: u64,
    serial: &str,
    progress: &mut dyn FnMut(u64, u64),
) -> std::io::Result<Manifest> {
    let config = MediaScanConfig::default();
    let mut result = scan_one_pass_with_progress(file, capacity_bytes, true, &config, progress);
    let mut m = result.manifest.take().ok_or_else(|| {
        std::io::Error::other("one-pass scan with want_manifest=true returned no manifest")
    })?;
    m.device_serial = serial.to_string();
    Ok(m)
}

pub fn save_manifest(path: &std::path::Path, m: &Manifest) -> std::io::Result<()> {
    // Atomic write: a failed or interrupted save must not leave a truncated
    // manifest that parses as a smaller (wrongly "complete") device.
    let s = serde_json::to_string_pretty(m)?;
    crate::custody::write_atomic(path, s.as_bytes())
}

pub fn load_manifest(path: &std::path::Path) -> std::io::Result<Manifest> {
    let s = std::fs::read_to_string(path)?;
    serde_json::from_str(&s).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

pub fn diff(old: &Manifest, new: &Manifest) -> DiffReport {
    let old_block_size = if old.block_size == 0 {
        BLOCK_SIZE
    } else {
        old.block_size
    };
    let block_size = if new.block_size == 0 {
        BLOCK_SIZE
    } else {
        new.block_size
    };
    if old_block_size != block_size {
        let mut inc: Vec<u64> = old
            .unreadable_block_indexes()
            .into_iter()
            .chain(new.unreadable_block_indexes())
            .collect();
        inc.sort_unstable();
        inc.dedup();
        return incompatible(
            format!(
                "Cannot compare manifests with different block sizes ({} vs {}).",
                old_block_size, block_size
            ),
            block_size,
            inc,
        );
    }

    let old_map: HashMap<u64, &BlockEntry> = old.entries.iter().map(|e| (e.index, e)).collect();
    let new_map: HashMap<u64, &BlockEntry> = new.entries.iter().map(|e| (e.index, e)).collect();
    if old_map.len() != old.entries.len() || new_map.len() != new.entries.len() {
        return incompatible(
            "Cannot compare manifests with duplicate block indexes.".into(),
            block_size,
            Vec::new(),
        );
    }

    // A block is comparable only when present and readable on both sides.
    // Anything else involving an unreadable entry is incomparable: claiming
    // "unchanged" (or "added"/"removed") for bytes nobody read would be
    // fabricated evidence.
    let mut incomparable: Vec<u64> = Vec::new();
    for (index, entry) in old_map.iter().chain(new_map.iter()) {
        if !entry.is_readable() {
            incomparable.push(*index);
        }
    }
    incomparable.sort_unstable();
    incomparable.dedup();
    let incomparable_set: std::collections::HashSet<u64> = incomparable.iter().copied().collect();

    let mut changed = Vec::new();
    let mut unchanged = 0u64;
    for (index, n) in &new_map {
        if incomparable_set.contains(index) || !n.is_readable() {
            continue;
        }
        match old_map.get(index) {
            Some(o) if o.is_readable() => {
                if o.sha256 != n.sha256 {
                    changed.push(*index);
                } else {
                    unchanged += 1;
                }
            }
            Some(_) => {} // already counted incomparable
            None => changed.push(*index),
        }
    }
    changed.sort_unstable();

    let added = new_map
        .keys()
        .filter(|k| !old_map.contains_key(k) && !incomparable_set.contains(k))
        .count() as u64;
    let removed = old_map
        .keys()
        .filter(|k| !new_map.contains_key(k) && !incomparable_set.contains(k))
        .count() as u64;

    let has_unreadable = old.has_unreadable_blocks() || new.has_unreadable_blocks();
    let compatible = incomparable.is_empty() && !has_unreadable;
    let note = if !compatible {
        let ranges_note = if !old.unreadable_ranges.is_empty() || !new.unreadable_ranges.is_empty()
        {
            format!(
                " Baseline has {} unreadable range(s), comparison has {}.",
                old.unreadable_ranges.len(),
                new.unreadable_ranges.len()
            )
        } else {
            String::new()
        };
        Some(format!(
            "Manifests are not fully comparable: {} block(s) are unreadable on at least one side and were excluded from comparison. Counts cover only blocks readable on both sides.{}",
            incomparable.len(),
            ranges_note
        ))
    } else {
        None
    };

    DiffReport {
        compatible,
        compatibility_note: note,
        changed_bytes: changed.len() as u64 * block_size,
        changed_blocks: changed,
        unchanged_blocks: unchanged,
        added_blocks: added,
        removed_blocks: removed,
        block_size,
        unreadable_blocks: incomparable.len() as u64,
        incomparable_blocks: incomparable,
        fully_comparable: compatible,
    }
}
