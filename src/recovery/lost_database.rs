//! Notices that the local database was lost or replaced by an older copy.
//!
//! Such a database does not know the newest index on the hosts, and the next publish would
//! replace that index with a shorter list. The sequence of the last published index is therefore
//! also kept next to the configuration, outside the data directory.
use std::io;
use std::path::{Path, PathBuf};

use crate::account::AccountId;
use crate::metadata::{MetadataDb, MetadataError};

pub struct PublishedIndexRecord {
    path: PathBuf,
    account: AccountId,
}

impl PublishedIndexRecord {
    pub fn new(config_dir: &Path, account: AccountId) -> Self {
        Self {
            path: config_dir.join("published_recovery_index"),
            account,
        }
    }

    /// Sequence of the last index published by this installation, 0 if unknown.
    fn sequence(&self) -> u64 {
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        text.trim()
            .split_once(' ')
            .filter(|(account, _)| *account == self.account.to_string())
            .and_then(|(_, sequence)| sequence.parse().ok())
            .unwrap_or(0)
    }

    /// Remember the newest index that the database knows.
    pub fn update(&self, db: &MetadataDb) -> io::Result<()> {
        let sequence = db.last_published_capsule_seq().map_err(io::Error::other)?;
        if sequence <= self.sequence() {
            return Ok(());
        }
        crate::common::fs::atomic_write_string(
            &self.path,
            &format!("{} {sequence}\n", self.account),
        )
    }

    /// Whether this installation published an index that is newer than anything the database
    /// knows. The database then waits for that index before it publishes again. Returns since
    /// when it waits: restarting must not start the wait again, or it might never end.
    pub fn is_newer_than(&self, db: &MetadataDb, now: u64) -> Result<Option<u64>, MetadataError> {
        let published = self.sequence();
        let known = db
            .last_published_capsule_seq()?
            .max(db.acknowledged_recovery_sequence()?);
        if published <= known {
            return Ok(None);
        }
        // A wait for another index says nothing about this one.
        let waiting = if db.recovery_sequence_to_restore()? == published {
            db.recovery_restore_pending_since()?
        } else {
            None
        };
        let since = waiting.map_or(now, |since| since.min(now));
        db.set_recovery_sequence_to_restore(published)?;
        db.set_recovery_restore_pending(since)?;
        Ok(Some(since))
    }
}
