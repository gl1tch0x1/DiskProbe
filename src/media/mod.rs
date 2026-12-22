pub mod diff;
pub mod recover;
pub mod scan;

use std::fs::File;
use std::io;

/// Positional byte reader used by the media scanner.
///
/// Implementors return the number of bytes placed into `buf` (which may be
/// less than `buf.len()` for a short read), `Ok(0)` at end of device, or an
/// error describing the failed read. The scanner retries short reads itself;
/// tests inject faults through this trait instead of touching real devices.
pub trait PositionalRead {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;
}

impl PositionalRead for File {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        read_at(self, buf, offset)
    }
}

/// In-memory reader, used by the analysers' tests and by callers that
/// already hold a buffer (never a substitute for reading a real device).
impl PositionalRead for [u8] {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        // try_from avoids silently wrapping a huge offset on 32-bit targets.
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= self.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.len() - start);
        buf[..n].copy_from_slice(&self[start..start + n]);
        Ok(n)
    }
}

/// Positional read that works on Unix, Windows and other targets.
///
/// `FileExt::read_at` is Unix-only and `FileExt::seek_read` is Windows-only,
/// so callers go through this helper instead of importing an OS-specific trait.
#[cfg(unix)]
pub fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(windows)]
pub fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(not(any(unix, windows)))]
pub fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::io::{Read, Seek, SeekFrom};
    let mut clone = file.try_clone()?;
    clone.seek(SeekFrom::Start(offset))?;
    clone.read(buf)
}
