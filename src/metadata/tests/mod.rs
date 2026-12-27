//! Tests for metadata module.

use super::*;
use redb::{ReadableDatabase, ReadableTableMetadata};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

fn temp_db() -> MetadataDb {
    let path = std::env::temp_dir().join(format!("backdit_test_{}.redb", Uuid::new_v4()));
    MetadataDb::open(&path, &crate::config::MetadataConfig::default()).unwrap()
}

/// In-memory storage that behaves like a full disk while `full` is set.
#[derive(Debug)]
struct FillableBackend {
    inner: redb::backends::InMemoryBackend,
    full: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl FillableBackend {
    fn check(&self) -> Result<(), redb::BackendError> {
        if self.full.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into());
        }
        Ok(())
    }
}
impl redb::StorageBackend for FillableBackend {
    fn len(&self) -> Result<u64, redb::BackendError> {
        self.inner.len()
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), redb::BackendError> {
        self.inner.read(offset, out)
    }
    fn set_len(&self, len: u64) -> Result<(), redb::BackendError> {
        self.check()?;
        self.inner.set_len(len)
    }
    fn sync_data(&self) -> Result<(), redb::BackendError> {
        self.check()?;
        self.inner.sync_data()
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), redb::BackendError> {
        self.check()?;
        self.inner.write(offset, data)
    }
}

#[test]
fn a_full_disk_leaves_the_database_waiting_to_be_reopened() {
    let mut db = temp_db();
    let full = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    db.db = redb::Database::builder()
        .create_with_backend(FillableBackend {
            inner: redb::backends::InMemoryBackend::new(),
            full: full.clone(),
        })
        .unwrap()
        .into();
    db.set_capsule_dirty(true).unwrap();
    assert!(!db.needs_reopen());

    full.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(db.set_capsule_dirty(true).is_err());
    assert!(db.needs_reopen());

    // Free space alone does not help, which is why the node has to start again.
    full.store(false, std::sync::atomic::Ordering::Relaxed);
    assert!(db.set_capsule_dirty(true).is_err());
    assert!(db.needs_reopen());
}

#[test]
fn test_file_crud() {
    let db = temp_db();

    let manifest = FileManifest {
        storage: crate::metadata::FileStorage::Direct,
        profile: crate::metadata::StripeProfile::default(),
        id: Uuid::new_v4(),
        name: "test.txt".to_string(),
        size: 1024,
        content_hash: [0u8; 32],
        nonce: [0u8; 24],
        merkle_root: [42u8; 32],
        created_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        expires_at: None,
    };

    // Create
    db.put_file(&manifest).unwrap();

    // Read
    let retrieved = db.get_file(&manifest.id).unwrap();
    assert_eq!(retrieved.name, "test.txt");

    // List
    let files = db.list_files().unwrap();
    assert_eq!(files.len(), 1);

    // Delete
    db.delete_file(&manifest.id).unwrap();
    assert!(db.get_file(&manifest.id).is_err());
}

#[test]
fn test_peer_stats() {
    let db = temp_db();

    let peer_id = b"test_peer_id_12345";
    let stats = PeerStats {
        trust_score: 0.8,
        last_seen: 12345,
        debt_ratio: 1.2,
        last_contract_renewal: 12000,
        successful_retrievals: 100,
        failed_retrievals: 5,
        score: 0,
        ..Default::default()
    };

    db.put_peer(peer_id, &stats).unwrap();

    let retrieved = db.get_peer(peer_id).unwrap().unwrap();
    assert_eq!(retrieved.trust_score, 0.8);
    assert_eq!(retrieved.successful_retrievals, 100);
}

#[test]
fn test_placement_index_lists_files_and_shard_hashes_without_file_hashes_table() {
    let db = temp_db();
    let (key, rows) = repair_metadata_fixture(&db);
    let hashes = db.get_shard_hashes_for_chunk(&key.file, 0).unwrap();
    assert_eq!(hashes.len(), crate::config::TOTAL_SHARDS);
    for (idx, row) in rows.iter().enumerate() {
        assert_eq!(hashes[idx], row.source_hash);
    }
    let peer = rows[0].host.as_ref().unwrap().device_peer_id.as_slice();
    let files = db.list_files_with_peer(peer).unwrap();
    assert!(files.contains(&key.file));
}

#[test]
fn test_due_audit_queue_pop_and_reschedule() {
    let db = temp_db();

    let peer_id = b"peer_due_audit";
    let stats = PeerStats {
        last_audit_timestamp: 0,
        ..Default::default()
    };
    db.put_peer(peer_id, &stats).unwrap();

    // Due immediately at timestamp 0.
    let due = db.take_due_audit_peers(0, 10).unwrap();
    assert_eq!(due, vec![peer_id.to_vec()]);

    // Queue entry should be consumed.
    let due_again = db.take_due_audit_peers(0, 10).unwrap();
    assert!(due_again.is_empty());

    // After an audit timestamp update, the next due time should be in the future.
    let now = 1234;
    db.update_peer_audit_timestamp(peer_id, now).unwrap();
    let not_due = db.take_due_audit_peers(now, 10).unwrap();
    assert!(not_due.is_empty());
}

// ========================================================================
// Deferred Reciprocity System Tests

mod journal;
mod repair_claims;
mod repair_queue;
mod retention;
mod scoring;

use journal::{commit_placement, journal_fixture};
pub(crate) use repair_queue::repair_metadata_fixture;
use repair_queue::repair_probes;
