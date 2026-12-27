//! Persisted last-audited time per placement, so Sentinel's least-recently-audited sweep
//! continues where it stopped when the node restarts.
//!
//! Stored in `TABLE_STORAGE_METRICS` as `placement_audited:<placement_id>` -> big-endian Unix
//! seconds. Older versions ignore these keys.

use std::collections::{HashMap, HashSet};

use redb::{ReadableDatabase, ReadableTable};

use super::tables::TABLE_STORAGE_METRICS;
use super::{MetadataDb, MetadataError, PlacementId};

const PREFIX: &[u8] = b"placement_audited:";
const END: &[u8] = b"placement_audited;";

fn key(id: &PlacementId) -> Vec<u8> {
    [PREFIX, id.as_bytes().as_slice()].concat()
}

fn parse_id(key: &[u8]) -> Option<PlacementId> {
    let id = <[u8; 32]>::try_from(key.get(PREFIX.len()..)?).ok()?;
    Some(PlacementId::from_bytes(id))
}

impl MetadataDb {
    /// Read the last-audited time of every placement that has one.
    pub fn placement_audit_times(&self) -> Result<HashMap<PlacementId, u64>, MetadataError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TABLE_STORAGE_METRICS)?;
        let mut times = HashMap::new();
        for row in table.range(PREFIX..END)? {
            let (key, value) = row?;
            if let Some(id) = parse_id(key.value())
                && let Ok(at) = <[u8; 8]>::try_from(value.value())
            {
                times.insert(id, u64::from_be_bytes(at));
            }
        }
        Ok(times)
    }

    /// Record that `audited` were audited at `now` and forget placements not in `active`.
    pub fn record_placement_audit_times(
        &self,
        audited: &[PlacementId],
        active: &HashSet<PlacementId>,
        now: u64,
    ) -> Result<(), MetadataError> {
        let txn = self.begin_write_critical()?;
        {
            let mut table = txn.open_table(TABLE_STORAGE_METRICS)?;
            table.retain_in(PREFIX..END, |key, _| {
                parse_id(key).is_some_and(|id| active.contains(&id))
            })?;
            for id in audited.iter().filter(|id| active.contains(id)) {
                table.insert(key(id).as_slice(), now.to_be_bytes().as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_times_survive_a_reopen_and_forget_inactive_placements() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.redb");
        let (kept, dropped) = (PlacementId::random(), PlacementId::random());

        let db = MetadataDb::open(&path, &Default::default()).unwrap();
        let both = HashSet::from([kept, dropped]);
        db.record_placement_audit_times(&[kept, dropped], &both, 10)
            .unwrap();
        db.set_capsule_dirty(true).unwrap();
        drop(db);

        let db = MetadataDb::open(&path, &Default::default()).unwrap();
        assert_eq!(
            db.placement_audit_times().unwrap(),
            HashMap::from([(kept, 10), (dropped, 10)])
        );
        db.record_placement_audit_times(&[], &HashSet::from([kept]), 20)
            .unwrap();
        assert_eq!(
            db.placement_audit_times().unwrap(),
            HashMap::from([(kept, 10)])
        );
        assert!(db.is_capsule_dirty().unwrap(), "other keys are untouched");
    }
}
