//! Checks that the hosting drive really keeps what it accepts.
//!
//! Counterfeit drives report more space than they have. Writes past the real capacity appear to
//! succeed, then read back as garbage or silently overwrite older data. The operating system
//! answers a plain read from memory and hides this, so these reads go to the drive itself.

use super::reconcile::parse_object;
use super::*;

/// Pieces that may read back wrong before the drive is no longer trusted with new ones.
/// One damaged piece can be ordinary bit rot.
const MAX_DAMAGED: usize = 2;
const READ_CHUNK: usize = 1024 * 1024;
/// Unbuffered reads on Windows need buffer, offset, and length aligned to the sector size.
const ALIGN: usize = 4096;

/// Placements that read back wrong since this store was opened.
#[derive(Default)]
pub(super) struct DriveHealth(Mutex<std::collections::HashSet<PlacementId>>);

impl DriveHealth {
    pub(super) fn require_reliable(&self) -> Result<(), HostedStorageError> {
        if self.0.lock().unwrap_or_else(|e| e.into_inner()).len() >= MAX_DAMAGED {
            return Err(HostedStorageError::DriveUnreliable);
        }
        Ok(())
    }

    fn record_damage(&self, id: PlacementId, root: &Path) {
        let mut damaged = self.0.lock().unwrap_or_else(|e| e.into_inner());
        damaged.insert(id);
        tracing::error!(
            placement = %id,
            damaged = damaged.len(),
            root = %root.display(),
            "The hosting drive did not return what was written to it. It may be failing, or be a counterfeit with less space than it reports"
        );
        if damaged.len() >= MAX_DAMAGED {
            tracing::error!(
                "Refusing new pieces until Backdit is restarted; replace the hosting drive"
            );
        }
    }

    /// Read a finished temp file back before it is published and acknowledged.
    pub(super) fn verify_written(
        &self,
        root: &Path,
        id: PlacementId,
        tmp: &Path,
        expected: &[u8],
    ) -> Result<(), HostedStorageError> {
        if read_from_drive(tmp, expected.len()).is_ok_and(|actual| actual == expected) {
            return Ok(());
        }
        self.record_damage(id, root);
        Err(HostedStorageError::DriveUnreliable)
    }

    /// Re-read one randomly chosen older piece. New data that wraps around to the start of a
    /// counterfeit drive reads back fine itself but destroys an older piece.
    pub(super) fn spot_check(
        &self,
        root: &Path,
        just_written: PlacementId,
        codec: &crate::storage::outer::DiskCodec,
    ) {
        let Some((id, path)) = random_object(root, just_written) else {
            return;
        };
        let limit = codec.stored_size((MAX_SEALED_BYTES + HEADER_BYTES) as u64) as usize;
        let intact = read_from_drive(&path, limit)
            .map_err(HostedStorageError::from)
            .and_then(|bytes| parse_object(id, bytes, codec));
        if let Err(error) = intact {
            tracing::warn!(placement = %id, %error, "Hosted piece failed a spot check");
            self.record_damage(id, root);
        }
    }
}

fn random_object(root: &Path, except: PlacementId) -> Option<(PlacementId, PathBuf)> {
    use rand::seq::IteratorRandom;
    let mut rng = rand::rng();
    let bucket = fs::read_dir(root)
        .ok()?
        .flatten()
        .filter(|entry| entry.file_name().len() == 2)
        .choose(&mut rng)?;
    fs::read_dir(bucket.path())
        .ok()?
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let raw = hex::decode(name.to_str()?.strip_suffix(".hosted")?).ok()?;
            let id = PlacementId::from_bytes(raw.try_into().ok()?);
            (id != except).then(|| (id, entry.path()))
        })
        .choose(&mut rng)
}

/// Read a file of at most `limit` bytes from the drive instead of the operating system's cache.
/// The caller has already synced it.
fn read_from_drive(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_NO_BUFFERING);
    }
    let file = options.open(path)?;
    drop_cached_pages(&file);
    read_aligned(file, limit)
}

fn drop_cached_pages(file: &File) {
    // Best effort: a file system that ignores the hint only makes the check weaker.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor stays open for the call, which takes no pointers.
        unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    }
    #[cfg(target_vendor = "apple")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor stays open for the call, which takes an integer argument.
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1) };
    }
    let _ = file;
}

fn read_aligned(mut file: File, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut buffer = vec![0u8; READ_CHUNK + ALIGN];
    let start = buffer.as_ptr().align_offset(ALIGN);
    let chunk = &mut buffer[start..start + READ_CHUNK];
    let mut bytes = Vec::new();
    loop {
        let read = match file.read(chunk) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        bytes.extend_from_slice(&chunk[..read]);
        if bytes.len() > limit {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        // A length off the sector size can only be the end of the file; reading on from there
        // would no longer be aligned.
        if read % ALIGN != 0 || read == 0 {
            return Ok(bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_reads_return_whole_files_of_any_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("piece");
        for len in [0, 1, ALIGN, READ_CHUNK - 1, READ_CHUNK, 2 * READ_CHUNK + 17] {
            let bytes = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            fs::write(&path, &bytes).unwrap();
            assert_eq!(read_from_drive(&path, len).unwrap(), bytes);
        }
        assert!(read_from_drive(&path, READ_CHUNK).is_err());
        // Linux enforces the same alignment rules for O_DIRECT as Windows does for unbuffered
        // reads. Some file systems (tmpfs) do not support it.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let direct = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECT)
                .open(&path);
            if let Ok(file) = direct {
                assert_eq!(
                    read_aligned(file, usize::MAX).unwrap(),
                    fs::read(&path).unwrap()
                );
            }
        }
    }
}
