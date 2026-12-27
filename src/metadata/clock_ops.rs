//! Recovery from a system clock that was ahead for a while and has been corrected.
use redb::{ReadableDatabase, ReadableTable};

use super::envelope::{deserialize, serialize};
use super::peer_ops::audit_ops::{OFFLINE_SCHEDULE_HORIZON_SECS, ts_from_be_bytes};
use super::repair_policy::StripeRepairState;
use super::repair_records::{PersistedRepairJob, PlacementObservation, RepairClaim, due_key};
use super::tables::*;
use super::{MetadataDb, MetadataError, PeerStats};

/// A clock that is ahead by less than this soon catches up with what it recorded.
pub(crate) const CLOCK_JUMP_SECS: u64 = 3600;
const HARD_BAN_SECS: u64 = 10 * 86_400;

fn pull_back(at: &mut u64, latest: u64) -> bool {
    let future = *at > latest.saturating_add(CLOCK_JUMP_SECS);
    if future {
        *at = latest;
    }
    future
}

/// Returns whether the peer was contacted, or an attempt was made, at a time that is still ahead.
fn pull_back_peer(stats: &mut PeerStats, now: u64) -> bool {
    let mut changed = false;
    for at in [
        &mut stats.last_seen,
        &mut stats.last_audit_timestamp,
        &mut stats.last_successful_audit,
        &mut stats.last_inbound_audit_challenge,
    ] {
        changed |= pull_back(at, now);
    }
    changed |= pull_back(
        &mut stats.draining_cooldown_until,
        now.saturating_add(super::DRAINING_PLACEMENT_COOLDOWN_SECS),
    );
    if let Some(until) = &mut stats.hard_banned_until {
        changed |= pull_back(until, now.saturating_add(HARD_BAN_SECS));
    }
    let today = now / 86_400;
    for day in [
        &mut stats.last_score_decay_day,
        &mut stats.last_retention_update_day,
        &mut stats.last_draining_migration_day,
    ] {
        if *day > today {
            *day = today;
            changed = true;
        }
    }
    if changed {
        // The repairs queued while every host looked offline may never have run.
        stats.offline_repairs_queued = false;
    }
    changed
}

impl MetadataDb {
    /// Pull peer and repair times that lie in the future back to `now`. Otherwise audits and
    /// repairs would wait until the clock reaches them, which can take years.
    pub(crate) fn forget_future_times(&self, now: u64) -> Result<usize, MetadataError> {
        let mut changed = 0;
        for (peer_id, mut stats) in self.list_all_peers()? {
            if pull_back_peer(&mut stats, now) || self.peer_schedule_is_ahead(&peer_id, now)? {
                self.put_peer(&peer_id, &stats)?;
                changed += 1;
            }
        }
        Ok(changed + self.pull_back_repairs(now)?)
    }

    fn peer_schedule_is_ahead(&self, peer_id: &[u8], now: u64) -> Result<bool, MetadataError> {
        let tx = self.db.begin_read()?;
        let latest = now.saturating_add(OFFLINE_SCHEDULE_HORIZON_SECS + CLOCK_JUMP_SECS);
        for table in [TABLE_PEER_AUDIT_SCHEDULE, TABLE_PEER_OFFLINE_SCHEDULE] {
            let due = tx
                .open_table(table)?
                .get(peer_id)?
                .and_then(|value| ts_from_be_bytes(value.value()));
            if due.is_some_and(|due| due != u64::MAX && due > latest) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn pull_back_repairs(&self, now: u64) -> Result<usize, MetadataError> {
        let latest = now.saturating_add(CLOCK_JUMP_SECS);
        let mut changed = 0;
        let tx = self.begin_write_critical()?;
        {
            let mut table = tx.open_table(TABLE_STRIPE_REPAIR_STATE)?;
            let mut ahead = Vec::new();
            for entry in table.iter()? {
                let (key, value) = entry?;
                let state: StripeRepairState = deserialize(value.value())?;
                if state.updated_at > latest {
                    ahead.push((key.value().to_vec(), state));
                }
            }
            for (key, state) in ahead {
                // Observations from the wrong time prove nothing. The next check starts over.
                let mut fresh = StripeRepairState::new(state.key, now);
                fresh.revision = state.revision.saturating_add(1);
                table.insert(key.as_slice(), serialize(&fresh)?.as_slice())?;
                changed += 1;
            }

            let mut table = tx.open_table(TABLE_PLACEMENT_OBSERVATIONS)?;
            let mut ahead = Vec::new();
            for entry in table.iter()? {
                let (key, value) = entry?;
                let observation: PlacementObservation = deserialize(value.value())?;
                if observation.observed_at > latest {
                    ahead.push(key.value().to_vec());
                }
            }
            for key in ahead {
                table.remove(key.as_slice())?;
                changed += 1;
            }

            let mut table = tx.open_table(TABLE_REPAIR_CLAIMS)?;
            let mut ahead = Vec::new();
            for entry in table.iter()? {
                let (key, value) = entry?;
                let claim: RepairClaim = deserialize(value.value())?;
                if claim.updated_at > latest {
                    ahead.push((key.value().to_vec(), claim));
                }
            }
            for (key, mut claim) in ahead {
                claim.claimed_at = claim.claimed_at.min(now);
                claim.updated_at = now;
                claim.lease_until = now;
                table.insert(key.as_slice(), serialize(&claim)?.as_slice())?;
                changed += 1;
            }

            let mut table = tx.open_table(TABLE_REPAIR_JOBS)?;
            let mut due = tx.open_table(TABLE_REPAIR_DUE)?;
            let mut ahead = Vec::new();
            for entry in table.iter()? {
                let (key, value) = entry?;
                let job: PersistedRepairJob = deserialize(value.value())?;
                if job.updated_at > latest {
                    ahead.push((key.value().to_vec(), job));
                }
            }
            for (key, mut job) in ahead {
                due.remove(due_key(&job).as_slice())?;
                job.created_at = job.created_at.min(now);
                job.updated_at = now;
                job.due_at = job.due_at.min(now);
                job.revision = job.revision.saturating_add(1);
                table.insert(key.as_slice(), serialize(&job)?.as_slice())?;
                due.insert(due_key(&job).as_slice(), &[] as &[u8])?;
                changed += 1;
            }
        }
        tx.commit()?;
        Ok(changed)
    }
}
