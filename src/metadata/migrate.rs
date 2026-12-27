//! In-place upgrades of older metadata databases.
//!
//! `MetadataDb::open` copies the closed database to `<file>.schema-<N>.bak` before calling
//! [`migrate`], and the upgrade commits together with the new schema number. A failure or power
//! cut therefore leaves the old database as it was.
//!
//! When `METADATA_SCHEMA_VERSION` is raised, add a `from_schema_<N>` step here that rewrites the
//! changed records from a private copy of the old layout.
use std::path::{Path, PathBuf};

use redb::{ReadableTable, WriteTransaction};
use serde::{Deserialize, Serialize};

use super::{
    HostedPlacementRecord, HostedPlacementState, METADATA_SCHEMA_VERSION, MetadataError,
    StorageReceipt, TABLE_HOST_PLACEMENTS,
    envelope::{Record, deserialize, serialize},
};

/// Oldest schema that can be upgraded in place (v0.1.18).
pub(super) const OLDEST_UPGRADABLE_SCHEMA: u32 = 4;

/// Where the copy of a database is kept before it is upgraded from `schema`.
pub(super) fn backup_path(database: &Path, schema: u32) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(format!(".schema-{schema}.bak"));
    PathBuf::from(name)
}

/// Every copy an upgrade may have left next to `database`.
pub fn schema_backup_paths(database: &Path) -> Vec<PathBuf> {
    (OLDEST_UPGRADABLE_SCHEMA..METADATA_SCHEMA_VERSION)
        .map(|schema| backup_path(database, schema))
        .collect()
}

/// Copy a closed database file. The copy only appears under its final name once complete.
pub(super) fn back_up(database: &Path, schema: u32) -> Result<PathBuf, MetadataError> {
    let target = backup_path(database, schema);
    let mut partial = target.as_os_str().to_owned();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    // `copy` also carries over the owner-only permissions of the database.
    let copied = std::fs::copy(database, &partial)
        .and_then(|_| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&partial)?
                .sync_all()
        })
        .and_then(|()| crate::common::fs::rename_resilient(&partial, &target));
    if let Err(error) = copied {
        let _ = std::fs::remove_file(&partial);
        return Err(error.into());
    }
    Ok(target)
}

/// Rewrite records from `schema` to the current layout inside the caller's transaction.
pub(super) fn migrate(transaction: &WriteTransaction, schema: u32) -> Result<(), MetadataError> {
    if schema <= 4 {
        from_schema_4(transaction)?;
    }
    Ok(())
}

/// `HostedPlacementRecord` before schema 5 added `evicted_at`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HostedPlacementRecordV4 {
    pub(super) receipt: StorageReceipt,
    pub(super) state: HostedPlacementState,
    pub(super) draining_deadline: Option<u64>,
}

impl Record for HostedPlacementRecordV4 {
    const KIND: u16 = <HostedPlacementRecord as Record>::KIND;
}

fn from_schema_4(transaction: &WriteTransaction) -> Result<(), MetadataError> {
    let mut table = transaction.open_table(TABLE_HOST_PLACEMENTS)?;
    let keys = table
        .iter()?
        .map(|entry| entry.map(|(key, _)| key.value().to_vec()))
        .collect::<Result<Vec<_>, _>>()?;
    for key in keys {
        let old = table
            .get(key.as_slice())?
            .map(|value| deserialize::<HostedPlacementRecordV4>(value.value()));
        let old = match old {
            Some(Ok(old)) => old,
            Some(Err(error)) => {
                // Already unreadable before the upgrade. Keep it byte for byte rather than
                // letting one damaged record block every other backup.
                tracing::warn!(%error, "Hosted placement record is damaged; left unchanged");
                continue;
            }
            None => continue,
        };
        // `0` makes the tombstone window fall back to `receipt.stored_at`, as in schema 4.
        let upgraded = serialize(&HostedPlacementRecord {
            receipt: old.receipt,
            state: old.state,
            draining_deadline: old.draining_deadline,
            evicted_at: 0,
        })?;
        table.insert(key.as_slice(), upgraded.as_slice())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use redb::{Database, ReadableDatabase};

    use super::*;
    use crate::{
        identity::{IdentityBundle, generate_mnemonic},
        metadata::{
            MetadataDb, PlacementId, ReceiptBinding, TABLE_JOURNAL, TABLE_PEER_AUDIT_QUEUE,
            TABLE_SCHEMA,
        },
    };

    fn hosted_receipt(stored_at: u64) -> StorageReceipt {
        let identity =
            || IdentityBundle::from_mnemonic(&generate_mnemonic().unwrap(), stored_at).unwrap();
        let (owner, host) = (identity(), identity());
        StorageReceipt::sign(
            ReceiptBinding {
                placement_id: PlacementId::random(),
                owner_account_id: owner.account().account_id(),
                storage_recipient_public_key: owner.account().storage_recipient_public(),
                source_size: 4096,
                sealed_size: 4168,
                sealed_root: [10; 32],
                sealed_audit_root: [11; 32],
                store_fingerprint: [9; 32],
            },
            stored_at,
            host.certificate(),
            host.device_keypair(),
        )
        .unwrap()
    }

    /// A database as schema 4 (v0.1.18) wrote it, holding `records` and one damaged record.
    fn write_schema_4(path: &Path, records: &[HostedPlacementRecordV4]) {
        drop(MetadataDb::open(&path.to_path_buf(), &Default::default()).unwrap());
        let db = Database::open(path).unwrap();
        let transaction = db.begin_write().unwrap();
        {
            let mut table = transaction.open_table(TABLE_HOST_PLACEMENTS).unwrap();
            for record in records {
                table
                    .insert(
                        record.receipt.placement_id.as_bytes().as_slice(),
                        serialize(record).unwrap().as_slice(),
                    )
                    .unwrap();
            }
            table
                .insert([0u8; 32].as_slice(), b"damaged".as_slice())
                .unwrap();
            transaction
                .open_table(TABLE_SCHEMA)
                .unwrap()
                .insert(0, 4)
                .unwrap();
        }
        transaction.commit().unwrap();
    }

    fn schema_of(path: &Path) -> u32 {
        let db = Database::open(path).unwrap();
        let read = db.begin_read().unwrap();
        let table = read.open_table(TABLE_SCHEMA).unwrap();
        table.get(0).unwrap().unwrap().value()
    }

    #[test]
    fn schema_4_database_is_upgraded_in_place_and_the_original_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.redb");
        let records: Vec<_> = [
            (HostedPlacementState::Committed, None),
            (HostedPlacementState::Committed, Some(1_700_100_000)),
            (HostedPlacementState::Evicted, None),
        ]
        .into_iter()
        .map(|(state, draining_deadline)| HostedPlacementRecordV4 {
            receipt: hosted_receipt(1_700_000_000),
            state,
            draining_deadline,
        })
        .collect();
        write_schema_4(&path, &records);

        let db = MetadataDb::open(&path, &Default::default()).unwrap();
        for old in &records {
            let new = db
                .get_hosted_placement(old.receipt.placement_id)
                .unwrap()
                .unwrap();
            assert_eq!(new.receipt, old.receipt);
            assert_eq!(new.state, old.state);
            assert_eq!(new.draining_deadline, old.draining_deadline);
            assert_eq!(new.evicted_at, 0);
        }
        {
            let read = db.db.begin_read().unwrap();
            let table = read.open_table(TABLE_HOST_PLACEMENTS).unwrap();
            assert_eq!(
                table.get([0u8; 32].as_slice()).unwrap().unwrap().value(),
                b"damaged"
            );
        }
        db.shutdown().unwrap();
        drop(db);

        assert_eq!(schema_of(&path), METADATA_SCHEMA_VERSION);
        let backup = dir.path().join("metadata.redb.schema-4.bak");
        assert_eq!(schema_backup_paths(&path), std::slice::from_ref(&backup));
        assert_eq!(schema_of(&backup), 4);

        // Opening the upgraded database again neither fails nor touches the copy.
        let copied = std::fs::read(&backup).unwrap();
        drop(MetadataDb::open(&path, &Default::default()).unwrap());
        assert_eq!(std::fs::read(&backup).unwrap(), copied);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn schema_4_database_stays_as_it_was_when_no_copy_can_be_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.redb");
        write_schema_4(&path, &[]);
        // A folder in the way makes the copy fail on every platform.
        std::fs::create_dir_all(dir.path().join("metadata.redb.schema-4.bak/x")).unwrap();
        assert!(MetadataDb::open(&path, &Default::default()).is_err());
        assert_eq!(schema_of(&path), 4);
    }

    #[test]
    fn schema_4_database_with_missing_tables_is_not_upgraded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.redb");
        write_schema_4(&path, &[]);
        {
            let db = Database::open(&path).unwrap();
            let transaction = db.begin_write().unwrap();
            transaction.delete_table(TABLE_JOURNAL).unwrap();
            transaction.delete_table(TABLE_PEER_AUDIT_QUEUE).unwrap();
            transaction.commit().unwrap();
        }
        assert!(matches!(
            MetadataDb::open(&path, &Default::default()),
            Err(MetadataError::InvalidRecord(_))
        ));
        assert_eq!(schema_of(&path), 4);
        assert!(!backup_path(&path, 4).exists());
    }

    #[test]
    fn unreadable_schemas_are_explained_without_advising_a_reset() {
        let dir = tempfile::tempdir().unwrap();
        for (schema, expected) in [(3, "older Backdit"), (999, "newer Backdit")] {
            let path = dir.path().join(format!("{schema}.redb"));
            write_schema_4(&path, &[]);
            {
                let db = Database::open(&path).unwrap();
                let transaction = db.begin_write().unwrap();
                transaction
                    .open_table(TABLE_SCHEMA)
                    .unwrap()
                    .insert(0, schema)
                    .unwrap();
                transaction.commit().unwrap();
            }
            let message = match MetadataDb::open(&path, &Default::default()) {
                Err(MetadataError::UnsupportedSchema(message)) => message,
                other => panic!("schema {schema}: {:?}", other.err()),
            };
            assert!(message.contains(expected), "{message}");
            assert!(!message.contains("reset"), "{message}");
            assert_eq!(schema_of(&path), schema);
        }
    }
}
