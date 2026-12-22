use crate::model::FilesystemTimes;
use chrono::{TimeZone, Utc};

/// Read the ext2/3/4 superblock at offset 1024 on the given device path.
/// Useful for partition devices (e.g. /dev/sda1) where the filesystem is at
/// the start of the block device. Will return None on whole-disk paths or
/// non-ext filesystems.
pub fn read_ext_superblock(path: &std::path::Path) -> Option<FilesystemTimes> {
    use std::io::{Read, Seek, SeekFrom};

    let mut f = std::fs::File::open(path).ok()?;
    f.seek(SeekFrom::Start(1024)).ok()?;
    let mut buf = [0u8; 1024];
    f.read_exact(&mut buf).ok()?;

    let magic = u16::from_le_bytes([buf[56], buf[57]]);
    if magic != 0xEF53 {
        return None;
    }
    let mkfs = u32::from_le_bytes([buf[264], buf[265], buf[266], buf[267]]) as i64;
    let mkfs_utc = if mkfs > 0 {
        Utc.timestamp_opt(mkfs, 0).single()
    } else {
        None
    };
    Some(FilesystemTimes {
        fstype: "ext".into(),
        device: path.to_string_lossy().to_string(),
        mkfs_time_utc: mkfs_utc,
    })
}
