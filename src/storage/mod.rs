//! Structurally separate local owned cache and remote hosted object boundaries.
//! Hosted storage admits only a sealed-object capability; remote plaintext
//! admission is supplied exclusively by the receiver sealing layer.
pub(crate) mod audit;
pub mod hosted;
pub use hosted::{
    DISK_FLOOR, HostedObjectStore, HostedStorageError, HostedUsage, SealedHostedObject,
};
pub mod headroom;
pub use headroom::*;
pub mod owned;
pub mod space_reserve;
pub use owned::OwnedShardStore;

/// Claim a fresh directory or verify its persisted type before any object access.
/// Caller holds the exclusive store lock; existing untyped files are not adopted.
pub(crate) fn claim_root(root: &std::path::Path, kind: &[u8]) -> std::io::Result<()> {
    use std::io::{Read, Write};
    let path = root.join("store.kind");
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.len() > 64 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Invalid store type marker",
                ));
            }
            let mut bytes = Vec::new();
            std::fs::File::open(path)?
                .take(65)
                .read_to_end(&mut bytes)?;
            if bytes != kind {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Wrong store type",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            for entry in std::fs::read_dir(root)? {
                if entry?.file_name() != "store.lock" {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Existing untyped storage requires a fresh directory",
                    ));
                }
            }
            let mut file = crate::common::fs::create_new_file(&path, Some(0o600))?;
            file.write_all(kind)?;
            file.sync_all()?;
            #[cfg(unix)]
            std::fs::File::open(root)?.sync_all()?;
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Give a finished temp file its final name without ever replacing an existing file.
/// Caller holds the exclusive store lock and removes `tmp` afterwards.
pub(crate) fn publish_new(tmp: &std::path::Path, path: &std::path::Path) -> std::io::Result<()> {
    publish_new_with(tmp, path, |from, to| std::fs::hard_link(from, to))
}

fn publish_new_with(
    tmp: &std::path::Path,
    path: &std::path::Path,
    link: impl FnOnce(&std::path::Path, &std::path::Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let Err(link_error) = link(tmp, path) else {
        return Ok(());
    };
    // exFAT and FAT have no hard links, and each system reports that with a different error.
    // Rename would replace an existing file, so check first; the store lock keeps other writers
    // out in between.
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => std::fs::rename(tmp, path),
        _ => Err(link_error),
    }
}

pub mod memory;
pub use memory::{BufferLease, StripeBufferPool};
mod outer;
pub use hosted::sealing;

#[cfg(test)]
mod tests {
    use super::publish_new_with;
    use std::{fs, io};

    #[test]
    fn publishing_without_hard_links_keeps_the_new_file_and_never_replaces_one() {
        let dir = tempfile::tempdir().unwrap();
        let (tmp, path) = (dir.path().join("piece.tmp"), dir.path().join("piece"));
        let no_links = |_: &std::path::Path, _: &std::path::Path| {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };
        fs::write(&tmp, b"first").unwrap();
        publish_new_with(&tmp, &path, no_links).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        fs::write(&tmp, b"second").unwrap();
        assert!(publish_new_with(&tmp, &path, no_links).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"first");
    }
}
