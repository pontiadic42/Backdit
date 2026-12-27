//! Data wipe command.
//!
//! Intended for use by the Windows NSIS uninstaller ("Delete application data" checkbox)
//! and for manual troubleshooting.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use clap::Args;

use backdit::paths;

#[derive(Debug, Args)]
pub struct WipeArgs {
    /// Required confirmation flag (non-interactive safety).
    #[arg(long)]
    pub yes: bool,
}

pub fn run_wipe(args: WipeArgs) -> anyhow::Result<()> {
    if !args.yes {
        anyhow::bail!(
            "Refusing to wipe data without --yes (this command deletes local Backdit data)"
        );
    }

    let config = backdit::config::BackditConfig::load().ok();

    // Folders picked by the user can hold other files, so only Backdit's own entries go.
    if let Some(cfg) = &config {
        wipe_hosted(&cfg.storage.chunks_dir);
        wipe_data_dir(&cfg.storage.data_dir);
    }
    if let Ok(dir) = paths::try_data_dir() {
        wipe_data_dir(&dir);
    }
    if let Ok(dir) = paths::try_config_dir() {
        wipe_entries(&dir, CONFIG_FILES);
    }

    // Folders Backdit created for itself are removed with everything in them.
    let mut own_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    if paths::explicit_config_dir().is_none()
        && let Ok(dir) = paths::try_config_dir()
    {
        own_dirs.insert(dir);
    }
    if std::env::var_os("BACKDIT_DATA_DIR").is_none_or(|dir| dir.is_empty())
        && let Ok(dir) = paths::try_data_dir()
    {
        own_dirs.insert(dir);
    }
    if let Some(dir) = paths::local_data_dir() {
        own_dirs.insert(dir);
    }
    for dir in own_dirs {
        remove_dir_all(&dir);
    }

    Ok(())
}

const CONFIG_FILES: &[&str] = &[
    "config.toml",
    "identity.key",
    "identity.bundle",
    "host_store.key",
    "recovery_words.txt",
    "api_token",
    "api_token.lock",
    "init_token",
    "daemon.lock",
    "initialization.lock",
];
const DATA_FILES: &[&str] = &[
    "metadata.redb",
    "account.id",
    ".needs_cloud_header_sync",
    "initialization.lock",
];
const LOG_PREFIX: &str = "backdit.log";

/// Remove the named files, then the folder itself if nothing else is in it.
fn wipe_entries(dir: &Path, files: &[&str]) {
    for name in files {
        remove_file(&dir.join(name));
    }
    remove_if_empty(dir);
}

fn wipe_data_dir(dir: &Path) {
    wipe_store(&dir.join("owned"));
    wipe_store(&dir.join("owner-upload-sources"));
    wipe_hosted(&dir.join("chunks"));
    let logs = dir.join("logs");
    for entry in std::fs::read_dir(&logs).into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().starts_with(LOG_PREFIX) {
            remove_file(&entry.path());
        }
    }
    remove_if_empty(&logs);
    // Unfinished folder backups are named after a random identifier.
    let backups = dir.join("folder-backups");
    for entry in std::fs::read_dir(&backups).into_iter().flatten().flatten() {
        let path = entry.path();
        let stem = path.file_stem().and_then(|stem| stem.to_str());
        if stem.is_some_and(|stem| uuid::Uuid::parse_str(stem).is_ok()) {
            remove_file(&path);
        }
    }
    remove_if_empty(&backups);
    // Copies kept by a database upgrade hold the same private data as the database.
    for backup in backdit::metadata::schema_backup_paths(&dir.join("metadata.redb")) {
        remove_file(&backup);
    }
    wipe_entries(dir, DATA_FILES);
}

/// Hosted pieces live in the `hosted` subfolder of the folder the user offered.
fn wipe_hosted(chunks_dir: &Path) {
    wipe_store(&chunks_dir.join("hosted"));
    remove_if_empty(chunks_dir);
}

/// Remove a piece store, recognized by the marker Backdit puts in it.
fn wipe_store(root: &Path) {
    let is_store =
        std::fs::read(root.join("store.kind")).is_ok_and(|kind| kind.starts_with(b"backdit/"));
    if is_store {
        remove_dir_all(root);
    }
}

fn remove_dir_all(dir: &Path) {
    if is_dangerous_dir(dir) {
        tracing::warn!(path = %dir.display(), "Refusing to delete dangerous path");
        return;
    }
    if dir.exists() {
        tracing::info!(path = %dir.display(), "Removing Backdit directory");
        // Best-effort: if deletion fails due to locks, continue other removals.
        if let Err(e) = std::fs::remove_dir_all(dir) {
            tracing::warn!(path = %dir.display(), error = %e, "Failed to remove directory");
        }
    }
}

fn remove_file(file: &Path) {
    if file.exists() {
        tracing::info!(path = %file.display(), "Removing Backdit file");
        if let Err(e) = std::fs::remove_file(file) {
            tracing::warn!(path = %file.display(), error = %e, "Failed to remove file");
        }
    }
}

fn remove_if_empty(dir: &Path) {
    if dir.exists() && std::fs::remove_dir(dir).is_err() {
        tracing::info!(path = %dir.display(), "Keeping directory, it holds other files");
    }
}

fn is_dangerous_dir(path: &Path) -> bool {
    // Reject empty / current directory
    if path.as_os_str().is_empty() || path == Path::new(".") {
        return true;
    }

    // Reject filesystem root (e.g., C:\ or /)
    if is_filesystem_root(path) {
        return true;
    }

    false
}

fn is_filesystem_root(path: &Path) -> bool {
    // Windows: `C:\` is Prefix + RootDir and nothing else.
    // Unix: `/` is RootDir and nothing else.
    let mut components = path.components();

    let first = components.next();
    let second = components.next();
    let third = components.next();

    match (first, second, third) {
        // Unix: just RootDir
        (Some(Component::RootDir), None, None) => true,

        // Windows: Prefix + RootDir only
        (Some(Component::Prefix(_)), Some(Component::RootDir), None) => true,

        // Anything else is not filesystem root
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: PathBuf, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn wipe_keeps_other_files_in_folders_the_user_picked() {
        let temp = tempfile::tempdir().unwrap();
        let drive = temp.path().join("drive");
        write(drive.join("photos/holiday.jpg"), b"photo");
        write(drive.join("hosted/store.kind"), b"backdit/hosted");
        write(drive.join("hosted/ab/piece.hosted"), b"piece");
        wipe_hosted(&drive);
        assert!(drive.join("photos/holiday.jpg").exists());
        assert!(!drive.join("hosted").exists());

        let data = temp.path().join("data");
        write(data.join("notes.txt"), b"notes");
        write(data.join("logs/other.log"), b"other");
        write(data.join("logs/backdit.log.2026-01-01"), b"log");
        write(data.join("metadata.redb"), b"db");
        write(data.join("owned/store.kind"), b"backdit/owned");
        wipe_data_dir(&data);
        assert!(data.join("notes.txt").exists());
        assert!(data.join("logs/other.log").exists());
        assert!(!data.join("logs/backdit.log.2026-01-01").exists());
        assert!(!data.join("metadata.redb").exists());
        assert!(!data.join("owned").exists());
    }

    #[test]
    fn wipe_removes_folders_that_only_held_backdit_data() {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("data");
        for name in DATA_FILES {
            write(data.join(name), b"x");
        }
        write(data.join("owned/store.kind"), b"backdit/owned");
        write(
            data.join("owner-upload-sources/store.kind"),
            b"backdit/owner-sources",
        );
        write(data.join("chunks/hosted/store.kind"), b"backdit/hosted");
        write(data.join("logs/backdit.log.2026-01-01"), b"log");
        wipe_data_dir(&data);
        assert!(!data.exists());
    }

    #[test]
    fn a_folder_named_hosted_without_the_store_marker_is_kept() {
        let temp = tempfile::tempdir().unwrap();
        write(temp.path().join("hosted/mine.txt"), b"mine");
        wipe_hosted(temp.path());
        assert!(temp.path().join("hosted/mine.txt").exists());
    }
}
