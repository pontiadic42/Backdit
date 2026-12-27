//! A small file that keeps disk space free for starting on an otherwise full disk.
//!
//! Without it a full disk stops the app from starting. The owner could then not restore
//! any file, and a host would disappear for everyone who stores backups on it.
use std::{fs, io, path::Path};

const RESERVE_FILE: &str = "disk-space.reserve";
const RESERVE_BYTES: u64 = 32 * 1024 * 1024;
/// Below this the reserve is given up so that metadata can be opened and restores can run.
const LOW_BYTES: u64 = 16 * 1024 * 1024;
/// The reserve is only created while the disk has plenty of space.
const PLENTY_BYTES: u64 = 1024 * 1024 * 1024;

/// Delete the reserve if the disk is nearly full. Returns whether space was freed.
pub fn release_if_low(data_dir: &Path) -> io::Result<bool> {
    release_with(data_dir, fs2::available_space(data_dir)?)
}

/// Create the reserve if it is missing and the disk has plenty of free space.
pub fn replenish(data_dir: &Path) -> io::Result<()> {
    replenish_with(data_dir, fs2::available_space(data_dir)?)
}

fn release_with(data_dir: &Path, available: u64) -> io::Result<bool> {
    if available >= LOW_BYTES {
        return Ok(false);
    }
    match fs::remove_file(data_dir.join(RESERVE_FILE)) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn replenish_with(data_dir: &Path, available: u64) -> io::Result<()> {
    let path = data_dir.join(RESERVE_FILE);
    if available < PLENTY_BYTES || fs::metadata(&path).is_ok_and(|meta| meta.len() == RESERVE_BYTES)
    {
        return Ok(());
    }
    let file = fs::File::create(&path)?;
    // Real blocks, because a sparse file would not hold any space back.
    if let Err(error) = fs2::FileExt::allocate(&file, RESERVE_BYTES) {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserve_is_kept_with_plenty_of_space_and_given_up_on_a_full_disk() {
        let dir = tempfile::tempdir().unwrap();
        let reserve = dir.path().join(RESERVE_FILE);

        replenish_with(dir.path(), PLENTY_BYTES - 1).unwrap();
        assert!(!reserve.exists());
        replenish_with(dir.path(), PLENTY_BYTES).unwrap();
        let file = fs::File::open(&reserve).unwrap();
        assert!(fs2::FileExt::allocated_size(&file).unwrap() >= RESERVE_BYTES);
        drop(file);

        assert!(!release_with(dir.path(), LOW_BYTES).unwrap());
        assert!(reserve.exists());
        assert!(release_with(dir.path(), LOW_BYTES - 1).unwrap());
        assert!(!reserve.exists());
        assert!(!release_with(dir.path(), 0).unwrap());
    }
}
