use super::*;
use crate::account::AccountId;
use crate::controller::distribution::selection::{
    MAX_SHARDS_PER_ASN, MAX_SHARDS_PER_PUBLIC_SUBNET, SubnetPrefix, extract_subnet_prefixes,
};
use crate::network::NetworkError;
use crate::network::protocol::RemoteError;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairOutcome {
    /// Actual missing/corrupt shards replaced and committed (`n > 0`).
    Repaired(usize),
    /// Some missing shards replaced and committed (`n > 0`); others still need a host.
    PartiallyRepaired(usize),
    /// Stripe probed and verified at full target redundancy; nothing left to repair.
    AlreadyHealthy,
    /// Deferred due to local bandwidth budget, concurrency cap, cooldown, or disabled/metered pause.
    DeferredLocalPressure,
}

pub(crate) fn is_remote_repair_failure(err: &ControllerError) -> bool {
    matches!(
        err,
        ControllerError::InsufficientPeers { .. }
            | ControllerError::InsufficientPeersWithBreakdown { .. }
            | ControllerError::DownloadFailed { .. }
            | ControllerError::Network(_)
    )
}

/// Whether another host should get the piece. Only problems on this computer stop the repair:
/// the repair plan is saved, so a host that keeps failing would otherwise block it for good.
fn is_repair_store_failover_error(err: &NetworkError) -> bool {
    !matches!(
        err,
        NetworkError::ResourceUnavailable | NetworkError::Shutdown(_) | NetworkError::ChannelClosed
    )
}

fn host_subnet_tier(
    addrs: &[String],
    subnet_counts: &HashMap<SubnetPrefix, usize>,
    allow_local_network: bool,
) -> Option<usize> {
    let mut max_tier = 0usize;
    for prefix in extract_subnet_prefixes(addrs) {
        let enforce = match prefix {
            SubnetPrefix::V4(_) | SubnetPrefix::V6(_) => {
                !allow_local_network || prefix.is_public_subnet()
            }
            SubnetPrefix::Relayed => false,
        };
        if !enforce {
            continue;
        }
        let count = *subnet_counts.get(&prefix).unwrap_or(&0);
        if count >= MAX_SHARDS_PER_PUBLIC_SUBNET {
            return None;
        }
        max_tier = max_tier.max(count);
    }
    Some(max_tier)
}

fn select_repair_shard_indices(
    failed_indices: &HashSet<u16>,
    available_candidates: usize,
) -> (Vec<u16>, HashSet<u16>) {
    let mut sorted_failed: Vec<u16> = failed_indices.iter().copied().collect();
    sorted_failed.sort_unstable();
    let target_count = sorted_failed.len().min(available_candidates);
    let planned = sorted_failed[..target_count].to_vec();
    let remaining: HashSet<u16> = sorted_failed[target_count..].iter().copied().collect();
    (planned, remaining)
}

/// Plan which pieces of an intact stripe to move so that every host ends up holding as equal a
/// share as possible. `held` is the current `(shard index, host)` of each piece; `candidates` are
/// hosts that can take pieces. Returns `(shard index, position in candidates)` pairs. A host never
/// both gives and receives, and no move leaves the receiver fuller than the giver.
fn plan_even_spread(held: &[(u16, AccountId)], candidates: &[AccountId]) -> Vec<(u16, usize)> {
    let mut pieces: BTreeMap<AccountId, Vec<u16>> = BTreeMap::new();
    for &(shard_index, account) in held {
        pieces.entry(account).or_default().push(shard_index);
    }
    let mut counts: Vec<usize> = candidates
        .iter()
        .map(|account| pieces.get(account).map_or(0, Vec::len))
        .collect();
    for account in candidates {
        pieces.remove(account);
    }
    let mut moves = Vec::new();
    // First candidate wins a tie, which keeps the economic ranking of the candidate list.
    while let Some(emptiest) = (0..counts.len()).min_by_key(|&i| counts[i])
        && let Some(fullest) = pieces.values_mut().max_by_key(|held| held.len())
        && fullest.len() >= counts[emptiest] + 2
        && let Some(shard_index) = fullest.pop()
    {
        counts[emptiest] += 1;
        moves.push((shard_index, emptiest));
    }
    moves.sort_unstable();
    moves
}

fn adjust_asn_counts(addrs: &[String], asn_counts: &mut HashMap<u32, usize>, delta: isize) {
    for asn in crate::network::asn::extract_public_asns(addrs) {
        if delta > 0 {
            *asn_counts.entry(asn).or_insert(0) += delta as usize;
        } else if let Some(count) = asn_counts.get_mut(&asn) {
            *count = count.saturating_sub((-delta) as usize);
        }
    }
}

fn host_asn_tier(
    addrs: &[String],
    asn_counts: &HashMap<u32, usize>,
    enforce_hard_cap: bool,
) -> Option<usize> {
    let mut max_tier = 0usize;
    for asn in crate::network::asn::extract_public_asns(addrs) {
        let count = *asn_counts.get(&asn).unwrap_or(&0);
        if enforce_hard_cap && count >= MAX_SHARDS_PER_ASN {
            return None;
        }
        max_tier = max_tier.max(count);
    }
    Some(max_tier)
}

fn adjust_subnet_counts(
    addrs: &[String],
    subnet_counts: &mut HashMap<SubnetPrefix, usize>,
    delta: isize,
) {
    for prefix in extract_subnet_prefixes(addrs) {
        if delta > 0 {
            *subnet_counts.entry(prefix).or_insert(0) += delta as usize;
        } else if let Some(count) = subnet_counts.get_mut(&prefix) {
            *count = count.saturating_sub((-delta) as usize);
        }
    }
}

impl Controller {
    /// Repair a single stripe (manual caller path: queues/marks `manual_requested = true`).
    pub async fn repair_stripe(&self, key: RepairKey) -> Result<RepairOutcome, ControllerError> {
        self.repair_stripe_with_mode(key, true).await
    }

    /// Background repair worker path (`manual = false`: respects repair hysteresis & cooldowns).
    pub(crate) async fn repair_stripe_for_worker(
        &self,
        key: RepairKey,
    ) -> Result<RepairOutcome, ControllerError> {
        self.repair_stripe_with_mode(key, false).await
    }

    async fn repair_stripe_with_mode(
        &self,
        key: RepairKey,
        manual: bool,
    ) -> Result<RepairOutcome, ControllerError> {
        let manifest = self.metadata_work(move |db| db.get_file(&key.file)).await?;
        let backup = self
            .metadata_work(move |db| {
                db.get_backup_intent(key.file)?.ok_or_else(|| {
                    crate::metadata::MetadataError::InvalidRecord("Backup intent missing".into())
                })
            })
            .await?;
        if backup.file_version_id != key.version {
            return Err(ControllerError::Identity("Backup version mismatch".into()));
        }

        let config = self.config.active().repair;
        if !config.enabled {
            return Ok(RepairOutcome::DeferredLocalPressure);
        }

        let admission = match self
            .db
            .repair_runtime
            .try_admit(key, config.max_concurrent_jobs)
        {
            Some(a) => a,
            None => {
                tracing::debug!(?key, "Repair admission busy or file already repairing");
                return Ok(RepairOutcome::DeferredLocalPressure);
            }
        };

        let now = crate::common::time::unix_timestamp()?;
        let policy = config.policy.clone();
        let job = if manual {
            self.metadata_work(move |db| db.request_repair_now(key, now, &policy))
                .await?
        } else {
            let Some(existing_job) = self.metadata_work(move |db| db.repair_job(key)).await? else {
                return Ok(RepairOutcome::AlreadyHealthy);
            };
            existing_job
        };

        let repair_cfg = config.clone();
        let claim_guard = admission.clone();
        let Some(claim) = self
            .metadata_work(move |db| db.claim_repair(&job, &claim_guard, now, &repair_cfg))
            .await?
        else {
            return Ok(RepairOutcome::DeferredLocalPressure);
        };

        let res = self
            .repair_stripe_inner(key, &manifest, &backup, &config, admission.clone(), &claim)
            .await;
        match &res {
            Ok(RepairOutcome::Repaired(_) | RepairOutcome::PartiallyRepaired(_)) => {}
            Ok(RepairOutcome::AlreadyHealthy) => {
                let policy = config.policy.clone();
                let c = claim.clone();
                let cg = admission.clone();
                let done_now = crate::common::time::unix_timestamp().unwrap_or(now);
                self.invalidate_file_durability(key.file);
                let durability = self.durability.clone();
                let touched: HashSet<uuid::Uuid> = std::iter::once(key.file).collect();
                let _ = self
                    .metadata_work(move |db| {
                        let _ = db.complete_healthy_repair_claim(&c, &cg, done_now, &policy);
                        let empty: HashSet<PlacementId> = HashSet::new();
                        crate::sentinel::audits::reconcile_verified_file_health_with_db(
                            db,
                            Some(&durability),
                            done_now,
                            &touched,
                            &empty,
                            &empty,
                        );
                        Ok(())
                    })
                    .await;
            }
            Ok(RepairOutcome::DeferredLocalPressure) => {
                let policy = config.policy.clone();
                let c = claim.clone();
                let cg = admission.clone();
                let fail_now = crate::common::time::unix_timestamp().unwrap_or(now);
                let _ = self
                    .metadata_work(move |db| {
                        db.retry_repair_claim(&c, &cg, fail_now, false, &policy)
                    })
                    .await;
            }
            Err(err) => {
                let policy = config.policy.clone();
                let c = claim.clone();
                let cg = admission.clone();
                let remote_failure = is_remote_repair_failure(err);
                let insufficient_credit = matches!(
                    err,
                    ControllerError::Network(NetworkError::PlacementRejected(
                        RemoteError::InsufficientCredit
                    ))
                );
                let fail_now = crate::common::time::unix_timestamp().unwrap_or(now);
                let _ = self
                    .metadata_work(move |db| {
                        db.retry_repair_claim_with_credit_backoff(
                            &c,
                            &cg,
                            fail_now,
                            remote_failure,
                            insufficient_credit,
                            &policy,
                        )
                    })
                    .await;
            }
        }
        res
    }

    async fn repair_stripe_inner(
        &self,
        key: RepairKey,
        manifest: &crate::metadata::FileManifest,
        backup: &crate::metadata::BackupIntent,
        config: &crate::config::RepairConfig,
        admission: Arc<crate::repair_runtime::RepairAdmission>,
        claim: &RepairClaim,
    ) -> Result<RepairOutcome, ControllerError> {
        // 1. Audit current placements for the stripe to build fresh observations
        let file = key.file;
        let version = key.version;
        let chunk = key.stripe as u64;
        let rows = self
            .metadata_work(move |db| db.placements_for_chunk(file, version, chunk))
            .await?;

        let mut committed_rows = Vec::new();
        for (journal, row) in rows {
            if journal.state == JournalState::Committed && row.state == PlacementState::Committed {
                committed_rows.push(row);
            }
        }

        // Run audit probes on all committed placements concurrently
        let probe_futures = committed_rows.iter().map(|row| {
            let row = row.clone();
            let transfers = self.owner_transfers.clone();
            let bandwidth = self.bandwidth.clone();
            let bw_cfg = self.config.active().bandwidth;
            async move {
                let observed_at = crate::common::time::unix_timestamp().unwrap_or(0);
                let mut outcome = ProbeOutcome::Unavailable;
                let mut draining = false;
                for attempt in 0..3 {
                    match transfers.client(&row).await {
                        Ok(client) => {
                            if let Some(receipt) = &row.receipt {
                                if let Some(bw) = bandwidth.as_ref() {
                                    let now = crate::common::time::unix_timestamp().unwrap_or(0);
                                    let _ = bw.acquire_audit(64 * 1024, &bw_cfg, now).await;
                                }
                                match client.audit_with_notice(receipt).await {
                                    Ok(draining_deadline) => {
                                        outcome = ProbeOutcome::VerifiedAudit;
                                        if let Some(deadline) = draining_deadline {
                                            let now =
                                                crate::common::time::unix_timestamp().unwrap_or(0);
                                            draining = !matches!(
                                                crate::metadata::classify_draining_deadline(
                                                    deadline, now
                                                ),
                                                crate::metadata::DrainingDeadlineStatus::OutOfBounds
                                            );
                                        }
                                        break;
                                    }
                                    Err(crate::network::NetworkError::CorruptedPlacement) => {
                                        outcome = ProbeOutcome::InvalidData;
                                        break;
                                    }
                                    Err(_) => {
                                        if attempt < 2 {
                                            tokio::time::sleep(std::time::Duration::from_millis(
                                                150,
                                            ))
                                            .await;
                                        }
                                    }
                                }
                            } else {
                                break;
                            }
                        }
                        Err(_) => {
                            if attempt < 2 {
                                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                            }
                        }
                    }
                }
                (
                    PlacementObservation {
                        placement: row,
                        outcome,
                        observed_at,
                    },
                    draining,
                )
            }
        });
        let observations_with_draining: Vec<(PlacementObservation, bool)> =
            futures::future::join_all(probe_futures).await;
        let draining_indices: HashSet<u16> = observations_with_draining
            .iter()
            .filter(|(_, draining)| *draining)
            .map(|(o, _)| o.placement.shard_index)
            .collect();
        let observations: Vec<PlacementObservation> = observations_with_draining
            .into_iter()
            .map(|(o, _)| o)
            .collect();
        let verified_count = observations
            .iter()
            .filter(|o| matches!(o.outcome, ProbeOutcome::VerifiedAudit))
            .count();
        let mut verified_graph = vec![Vec::new(); TOTAL_SHARDS];
        for o in &observations {
            if matches!(o.outcome, ProbeOutcome::VerifiedAudit)
                && let Some(h) = &o.placement.host
                && let Some(slot) = verified_graph.get_mut(o.placement.shard_index as usize)
            {
                slot.push(h.account_id);
            }
        }
        let independent_verified = crate::metadata::independent_shard_hosts(&verified_graph);
        let is_small_swarm_rebalance = verified_count >= TOTAL_SHARDS
            && independent_verified < TOTAL_SHARDS
            && backup
                .policy
                .rebalances_in(self.config.active().network.mode);
        let has_draining_shards = !draining_indices.is_empty();
        let at_target = verified_count >= TOTAL_SHARDS
            && (backup.policy != BackupPolicy::IndependentHosts
                || independent_verified >= TOTAL_SHARDS)
            && !is_small_swarm_rebalance
            && !has_draining_shards;

        // Record the assessment sweep in metadata and update peer stats from probes
        let policy = config.policy.clone();
        let obs_clone = observations.clone();
        let draining_for_db = draining_indices.clone();
        let assessment_now = crate::common::time::unix_timestamp()?;
        let _state = self
            .metadata_work(move |db| {
                for obs in &obs_clone {
                    if let Some(host) = &obs.placement.host {
                        let ts = obs.observed_at.max(assessment_now);
                        if draining_for_db.contains(&obs.placement.shard_index) {
                            // Do NOT award +1 reputation score on draining responses; apply cooldown.
                            let _ = db.record_draining_notice(&host.device_peer_id, ts, false, 0);
                            continue;
                        }
                        let outcome = match obs.outcome {
                            ProbeOutcome::VerifiedAudit | ProbeOutcome::VerifiedGet => {
                                Some(crate::metadata::OutboundAuditOutcome::MerklePass)
                            }
                            ProbeOutcome::InvalidData => {
                                Some(crate::metadata::OutboundAuditOutcome::MerkleFail)
                            }
                            ProbeOutcome::Unavailable => {
                                Some(crate::metadata::OutboundAuditOutcome::Unreachable)
                            }
                            ProbeOutcome::Unknown => None,
                        };
                        if let Some(outcome) = outcome {
                            let _ = db.record_outbound_audit(&host.device_peer_id, outcome, ts);
                        }
                    }
                }
                db.record_repair_assessment(key, &obs_clone, assessment_now, &policy)
            })
            .await?;

        if !at_target && (verified_count < TOTAL_SHARDS || has_draining_shards) {
            let unverified_ids: HashSet<PlacementId> = observations
                .iter()
                .filter(|o| {
                    !matches!(
                        o.outcome,
                        ProbeOutcome::VerifiedAudit | ProbeOutcome::VerifiedGet
                    )
                })
                .map(|o| o.placement.id)
                .collect();
            self.invalidate_file_durability(key.file);
            let durability = self.durability.clone();
            let touched: HashSet<uuid::Uuid> = std::iter::once(key.file).collect();
            let empty_unreachable: HashSet<PlacementId> = HashSet::new();
            let _ = self
                .metadata_work(move |db| {
                    crate::sentinel::audits::reconcile_verified_file_health_with_db(
                        db,
                        Some(&durability),
                        assessment_now,
                        &touched,
                        &unverified_ids,
                        &empty_unreachable,
                    );
                    Ok(())
                })
                .await;
        }

        // If all placements verified across full target redundancy, nothing to repair!
        if at_target {
            return Ok(RepairOutcome::AlreadyHealthy);
        }

        // Peers alone can no longer rebuild this stripe, but the owner's originals may.
        let below_threshold = || ControllerError::DownloadFailed {
            chunk_index: key.stripe,
            fetched: verified_count,
            needed: REPAIR_THRESHOLD,
        };
        let needs_local_source = verified_count < REPAIR_THRESHOLD;
        if needs_local_source && !self.may_have_local_source(manifest).await {
            return Err(below_threshold());
        }

        // 2. Identify missing shards (or duplicate-host shards during a small-swarm diversity
        // rebalance) and select replacement hosts.
        let mut failed_indices: HashSet<u16> = observations
            .iter()
            .filter(|o| {
                matches!(
                    o.outcome,
                    ProbeOutcome::Unavailable | ProbeOutcome::InvalidData
                )
            })
            .map(|o| o.placement.shard_index)
            .collect();

        if failed_indices.is_empty() && has_draining_shards {
            failed_indices.extend(draining_indices.iter().copied());
        } else if failed_indices.is_empty() && is_small_swarm_rebalance {
            let mut seen_accounts = HashSet::new();
            for row in &committed_rows {
                if let Some(host) = &row.host
                    && !seen_accounts.insert(host.account_id)
                {
                    failed_indices.insert(row.shard_index);
                }
            }
        }

        if failed_indices.is_empty() {
            return Ok(RepairOutcome::DeferredLocalPressure);
        }

        // Discover bounded candidate peers for replacement (zero-RPC pre-filtering, <= 48 probes,
        // reserved unmapped slots, Kademlia fallback, and economic ledger ranking).
        let current_host_accounts: HashSet<_> = committed_rows
            .iter()
            .filter_map(|r| r.host.as_ref().map(|h| h.account_id))
            .collect();

        let mut surviving_subnet_counts: HashMap<SubnetPrefix, usize> = HashMap::new();
        let mut surviving_asn_counts: HashMap<u32, usize> = HashMap::new();
        for row in &committed_rows {
            if !failed_indices.contains(&row.shard_index)
                && let Some(ref h) = row.host
            {
                adjust_subnet_counts(&h.addresses, &mut surviving_subnet_counts, 1);
                adjust_asn_counts(&h.addresses, &mut surviving_asn_counts, 1);
            }
        }

        let rebalancing = is_small_swarm_rebalance && !has_draining_shards;
        let held: Vec<(u16, AccountId)> = committed_rows
            .iter()
            .filter_map(|r| r.host.as_ref().map(|h| (r.shard_index, h.account_id)))
            .collect();
        // A rebalance may add pieces to hosts that hold clearly fewer than the fullest one.
        let excluded_accounts: HashSet<_> = if rebalancing {
            let mut counts: HashMap<AccountId, usize> = HashMap::new();
            for (_, account) in &held {
                *counts.entry(*account).or_insert(0) += 1;
            }
            let fullest = counts.values().copied().max().unwrap_or(0);
            counts
                .into_iter()
                .filter(|(_, count)| count + 2 > fullest)
                .map(|(account, _)| account)
                .collect()
        } else {
            current_host_accounts.clone()
        };

        let mut repair_pool = Vec::new();
        let enforce_distinct =
            backup.policy == BackupPolicy::IndependentHosts || is_small_swarm_rebalance;
        let mut candidate_hosts = self
            .select_candidate_hosts_with_subnets(
                backup.owner_account_id,
                &excluded_accounts,
                enforce_distinct,
                failed_indices.len(),
                Some(&surviving_subnet_counts),
                Some(&surviving_asn_counts),
                &mut repair_pool,
            )
            .await?;

        // A small network may have no host left without a piece of this stripe. A second piece on
        // one host is safer than a missing piece, so fall back to the shared placement that the
        // configuration already allows for uploads. The rebalance restores 14 hosts later.
        let share_hosts =
            candidate_hosts.is_empty() && backup.policy == BackupPolicy::IndependentHosts && {
                let network = &self.config.active().network;
                network.mode == crate::config::NetworkMode::Open && network.allow_degraded_open_mesh
            };
        if share_hosts {
            candidate_hosts = self
                .select_candidate_hosts_with_subnets(
                    backup.owner_account_id,
                    &current_host_accounts,
                    false,
                    failed_indices.len(),
                    Some(&surviving_subnet_counts),
                    Some(&surviving_asn_counts),
                    &mut repair_pool,
                )
                .await?;
        }
        let enforce_distinct = enforce_distinct && !share_hosts;

        // A host that just failed its piece must not get it back: the repair plan would be refused.
        // Where hosts may hold several pieces, the selection above does not exclude them.
        let mut failed_accounts = HashSet::new();
        if !enforce_distinct {
            failed_accounts.extend(
                committed_rows
                    .iter()
                    .filter(|row| failed_indices.contains(&row.shard_index))
                    .filter_map(|row| row.host.as_ref().map(|host| host.account_id)),
            );
            candidate_hosts.retain(|ep| !failed_accounts.contains(&ep.account));
            repair_pool.retain(|ep| !failed_accounts.contains(&ep.account));
            let missing = failed_indices.len().saturating_sub(candidate_hosts.len());
            candidate_hosts.extend(repair_pool.drain(..missing.min(repair_pool.len())));
        }

        let relaxed_backup;
        let backup = if share_hosts && !candidate_hosts.is_empty() {
            let (file, version) = (key.file, key.version);
            relaxed_backup = self
                .metadata_work(move |db| db.relax_backup_policy_to_shared_hosts(file, version))
                .await?;
            self.invalidate_file_durability(key.file);
            tracing::warn!(
                ?key,
                "No unused host is available for repair; hosts may now hold several pieces of this backup"
            );
            &relaxed_backup
        } else {
            backup
        };

        // Pre-flight credit check (#4): skip local disk read & 64 MiB RS encoding when every
        // candidate host is already known to reject us with InsufficientCredit.
        let credit_banned = self.owner_transfers.clients().insufficient_credit_peers();
        let had_candidates = !candidate_hosts.is_empty();
        candidate_hosts.retain(|ep| !credit_banned.contains(&ep.peer));
        if candidate_hosts.is_empty() {
            if had_candidates {
                tracing::debug!(
                    ?key,
                    "Skipping stripe repair read/RS-encode: all candidate hosts are in InsufficientCredit cooldown"
                );
                return Err(ControllerError::Network(NetworkError::PlacementRejected(
                    RemoteError::InsufficientCredit,
                )));
            }
            if is_small_swarm_rebalance {
                return Ok(RepairOutcome::AlreadyHealthy);
            }
            return Err(ControllerError::InsufficientPeers {
                needed: failed_indices.len(),
                have: 0,
            });
        }

        let (assignments, remaining_failed_indices) = if rebalancing {
            let accounts: Vec<_> = candidate_hosts.iter().map(|ep| ep.account).collect();
            let moves = plan_even_spread(&held, &accounts);
            if moves.is_empty() {
                return Ok(RepairOutcome::AlreadyHealthy);
            }
            failed_indices = moves.iter().map(|(shard_index, _)| *shard_index).collect();
            let assignments = moves
                .into_iter()
                .map(|(shard_index, host)| (shard_index, candidate_hosts[host]))
                .collect();
            (assignments, HashSet::new())
        } else {
            let (planned, remaining) =
                select_repair_shard_indices(&failed_indices, candidate_hosts.len());
            let assignments: Vec<_> = planned.into_iter().zip(candidate_hosts).collect();
            (assignments, remaining)
        };
        if !remaining_failed_indices.is_empty() {
            tracing::info!(
                ?key,
                repairing = assignments.len(),
                missing = failed_indices.len(),
                remaining = remaining_failed_indices.len(),
                "Partial stripe repair: healing available replacement hosts now and keeping remaining missing shards queued"
            );
        }

        // Build replacement items for the repair plan
        let plan_now = crate::common::time::unix_timestamp()?;
        let mut replacements = Vec::new();

        for (shard_index, host_ep) in assignments {
            let addresses = self
                .network
                .placement_addresses(host_ep.peer)
                .await
                .unwrap_or_default();
            let original_rows: Vec<_> = committed_rows
                .iter()
                .filter(|r| r.shard_index == shard_index)
                .cloned()
                .collect();
            let original_row = original_rows.first().ok_or_else(|| {
                ControllerError::Internal("Missing original row for repair".into())
            })?;

            let replacement_placement = PlacementRecord {
                id: PlacementId::random(),
                owner_account_id: backup.owner_account_id,
                file_id: key.file,
                file_version_id: key.version,
                chunk_index: key.stripe as u64,
                shard_index,
                source_size: original_row.source_size,
                source_hash: original_row.source_hash,
                storage_recipient_public_key: original_row.storage_recipient_public_key,
                host: Some(PlacementHost {
                    account_id: host_ep.account,
                    device_peer_id: host_ep.peer.to_bytes(),
                    addresses,
                }),
                state: PlacementState::Pending,
                receipt: None,
                created_at: plan_now,
                updated_at: plan_now,
            };

            let journal = JournalEntry {
                id: Uuid::new_v4(),
                owner_account_id: backup.owner_account_id,
                kind: JournalKind::Repair,
                state: JournalState::Prepared,
                revision: 0,
                created_at: plan_now,
                updated_at: plan_now,
                placements: vec![replacement_placement.id],
            };

            replacements.push(RepairReplacement {
                original: original_rows,
                pending: replacement_placement,
                journal,
                outcome: ReplacementOutcome::Pending,
            });
        }

        let plan = RepairPlan {
            id: Uuid::new_v4(),
            key,
            backup: backup.clone(),
            revision: 0,
            created_at: plan_now,
            updated_at: plan_now,
            replacements,
        };

        // Without eight verified pieces, prove that the local source still matches every
        // recorded piece hash before planning, so no plan exists that cannot be completed.
        let local_shards = if needs_local_source {
            Some(
                self.encode_stripe_from_local_source(manifest, backup, key.stripe)
                    .await
                    .ok_or_else(below_threshold)?,
            )
        } else {
            None
        };

        // Prepare the repair plan in metadata
        let plan_guard = admission.clone();
        let plan_claim = claim.clone();
        let repair_cfg = config.clone();
        let plan_input = plan.clone();
        let active_plan = self
            .metadata_work(move |db| {
                db.prepare_repair_plan(
                    &plan_claim,
                    &plan_guard,
                    &plan_input,
                    plan_now,
                    &repair_cfg,
                    needs_local_source,
                )
            })
            .await?;

        // 3 & 4. Attempt zero-WAN-download stripe encoding from a persisted local source first;
        // if missing, modified, unreadable, or hash-mismatched, fall back to 8-of-14 P2P repair.
        let key_bytes = self.encryption_key;
        let nonce = backup.nonce;
        let stripe_idx = key.stripe;

        let local_shards = match local_shards {
            Some(shards) => Some(shards),
            None => {
                self.encode_stripe_from_local_source(manifest, backup, stripe_idx)
                    .await
            }
        };

        let shards = if let Some(shards) = local_shards {
            crate::metrics::inc_repair_from_local_source();
            self.local_source_repairs
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            shards
        } else {
            let reconstructed = self
                .fetch_and_reconstruct_chunk(manifest, key.stripe)
                .await?;
            let stripe_bytes = reconstructed.len() as u64;
            let cpu = crate::workers::PlacementCpu::with_workers(self.workers.clone());
            let stripe_ctx = vault::StripeContext::new(
                backup.owner_account_id,
                backup.file_id,
                backup.file_version_id,
                stripe_idx,
            );
            let (_chunk_manifest, shards) = cpu
                .run(move || {
                    vault::process_chunk(&reconstructed.data, &key_bytes, &nonce, &stripe_ctx)
                })
                .await??;
            crate::metrics::inc_repair_from_p2p();
            self.p2p_repairs
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.repair_p2p_bytes_fetched
                .fetch_add(stripe_bytes, std::sync::atomic::Ordering::Relaxed);
            shards
        };

        // 5. Store and publish replacements in batched transactions (Phase 14 Decision 3)
        let allow_local_network = {
            let net_cfg = &self.config.active().network;
            crate::network::address_hygiene::allow_local_network(net_cfg)
                || (net_cfg.allow_local_peers.is_none()
                    && net_cfg.effective_bootnodes().is_empty()
                    && net_cfg.external_addresses.is_empty())
        };
        let mut stripe_subnet_counts: HashMap<SubnetPrefix, usize> = HashMap::new();
        let mut stripe_asn_counts: HashMap<u32, usize> = HashMap::new();
        for row in &committed_rows {
            if !failed_indices.contains(&row.shard_index)
                && let Some(h) = &row.host
            {
                adjust_subnet_counts(&h.addresses, &mut stripe_subnet_counts, 1);
                adjust_asn_counts(&h.addresses, &mut stripe_asn_counts, 1);
            }
        }
        let mut used_accounts = current_host_accounts;
        for r in &active_plan.replacements {
            if r.outcome == ReplacementOutcome::Pending
                && let Some(h) = &r.pending.host
            {
                used_accounts.insert(h.account_id);
                adjust_subnet_counts(&h.addresses, &mut stripe_subnet_counts, 1);
                adjust_asn_counts(&h.addresses, &mut stripe_asn_counts, 1);
            }
            for orig in &r.original {
                if let Some(h) = &orig.host {
                    used_accounts.insert(h.account_id);
                    // The plan may be from an earlier attempt that found other pieces missing.
                    if r.outcome == ReplacementOutcome::Pending {
                        failed_accounts.insert(h.account_id);
                    }
                }
            }
        }
        let mut rejected_peers: HashSet<libp2p::PeerId> = HashSet::new();
        let mut refreshed_pool = false;
        let enforce_distinct =
            backup.policy == BackupPolicy::IndependentHosts || is_small_swarm_rebalance;
        let enforce_asn_hard_cap = enforce_distinct
            && self.config.active().network.mode == crate::config::NetworkMode::Open;
        let mut active_plan = active_plan;

        let mut published_count = 0;
        let mut verified_batch = Vec::new();
        let mut fatal_err: Option<ControllerError> = None;
        let mut deferred_local = false;

        'replacements: for rep_idx in 0..active_plan.replacements.len() {
            if active_plan.replacements[rep_idx].outcome != ReplacementOutcome::Pending {
                continue;
            }
            let mut rep = active_plan.replacements[rep_idx].clone();

            loop {
                let shard_data: Arc<[u8]> =
                    Arc::from(shards[rep.pending.shard_index as usize].data.as_slice());

                let mut failover_err: Option<NetworkError> = None;
                let client = match self.owner_transfers.client(&rep.pending).await {
                    Ok(c) => Some(c),
                    Err(ControllerError::Network(err)) if is_repair_store_failover_error(&err) => {
                        failover_err = Some(err);
                        None
                    }
                    Err(e) => {
                        fatal_err = Some(e);
                        break 'replacements;
                    }
                };

                let receipt = if let Some(ref client) = client {
                    if let Some(bw) = self.bandwidth.as_ref() {
                        let now = crate::common::time::unix_timestamp().unwrap_or(0);
                        let bw_cfg = self.config.active().bandwidth;
                        let is_emergency = crate::config::TOTAL_SHARDS
                            .saturating_sub(failed_indices.len())
                            <= crate::config::REPAIR_THRESHOLD + 1;
                        let admitted = bw
                            .acquire_repair(shard_data.len(), &bw_cfg, is_emergency, now)
                            .await;
                        if !admitted {
                            deferred_local = true;
                            break 'replacements;
                        }
                    }

                    let mut store_attempt = 0;
                    let mut receipt_opt = None;
                    loop {
                        store_attempt += 1;
                        match client
                            .store_owned(
                                rep.pending.id,
                                shard_data.clone(),
                                rep.pending.source_hash,
                            )
                            .await
                        {
                            Ok(r) => {
                                receipt_opt = Some(r);
                                break;
                            }
                            Err(NetworkError::ResourceUnavailable)
                            | Err(NetworkError::PlacementRejected(
                                RemoteError::ResourceUnavailable,
                            )) if store_attempt < 5 => {
                                tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
                                continue;
                            }
                            Err(e) if is_repair_store_failover_error(&e) => {
                                failover_err = Some(e);
                                break;
                            }
                            Err(e) => {
                                fatal_err = Some(e.into());
                                break 'replacements;
                            }
                        }
                    }

                    if let Some(receipt) = &receipt_opt {
                        crate::metrics::add_peer_upload_bytes(shard_data.len() as u64);
                        self.owner_transfers.verify_binding(&rep.pending, receipt)?;

                        // Verify Get
                        if let Some(bw) = self.bandwidth.as_ref() {
                            let now = crate::common::time::unix_timestamp().unwrap_or(0);
                            let bw_cfg = self.config.active().bandwidth;
                            let is_emergency = crate::config::TOTAL_SHARDS
                                .saturating_sub(failed_indices.len())
                                <= crate::config::REPAIR_THRESHOLD + 1;
                            let _ = bw
                                .acquire_repair(
                                    receipt.sealed_size as usize,
                                    &bw_cfg,
                                    is_emergency,
                                    now,
                                )
                                .await;
                        }
                        let mut verify_attempt = 0;
                        loop {
                            verify_attempt += 1;
                            match client.get_verified(receipt, rep.pending.source_hash).await {
                                Ok(_) => {
                                    crate::metrics::inc_repaired_shard();
                                    crate::metrics::add_peer_download_bytes(receipt.sealed_size);
                                    self.owner_transfers.db.record_bilateral_traffic(
                                        client.endpoint().account,
                                        0,
                                        receipt.sealed_size,
                                    );
                                    break;
                                }
                                Err(NetworkError::ResourceUnavailable)
                                | Err(NetworkError::PlacementRejected(
                                    RemoteError::ResourceUnavailable,
                                )) if verify_attempt < 5 => {
                                    tokio::time::sleep(tokio::time::Duration::from_millis(500))
                                        .await;
                                    continue;
                                }
                                Err(e) if is_repair_store_failover_error(&e) => {
                                    failover_err = Some(e);
                                    break;
                                }
                                Err(e) => {
                                    fatal_err = Some(e.into());
                                    break 'replacements;
                                }
                            }
                        }
                    }
                    receipt_opt
                } else {
                    None
                };

                if let Some(err) = failover_err {
                    if let Some(host) = &rep.pending.host {
                        adjust_subnet_counts(&host.addresses, &mut stripe_subnet_counts, -1);
                        adjust_asn_counts(&host.addresses, &mut stripe_asn_counts, -1);
                        if let Ok(peer) = libp2p::PeerId::from_bytes(&host.device_peer_id) {
                            rejected_peers.insert(peer);
                            match err {
                                NetworkError::PlacementRejected(RemoteError::BootstrapOnly) => {
                                    self.owner_transfers.clients().mark_bootstrap_only(peer);
                                }
                                NetworkError::PlacementRejected(
                                    RemoteError::InsufficientCredit,
                                ) => {
                                    self.owner_transfers
                                        .clients()
                                        .mark_insufficient_credit(peer);
                                }
                                NetworkError::PlacementRejected(RemoteError::QuotaExceeded) => {
                                    self.owner_transfers.clients().mark_quota_exceeded(peer);
                                }
                                _ => {}
                            }
                        }
                    }

                    let mut next_candidate: Option<(
                        crate::network::protocol::HostEndpoint,
                        Vec<String>,
                    )> = None;
                    for pass in 0..2 {
                        let mut overflow_candidate: Option<(
                            (usize, usize),
                            crate::network::protocol::HostEndpoint,
                            Vec<String>,
                        )> = None;
                        let mut deferred_pool = Vec::new();
                        while !repair_pool.is_empty() {
                            let cand = repair_pool.remove(0);
                            if cand.account == backup.owner_account_id
                                || rejected_peers.contains(&cand.peer)
                                || failed_accounts.contains(&cand.account)
                                || (enforce_distinct && used_accounts.contains(&cand.account))
                            {
                                continue;
                            }
                            let addrs = self
                                .network
                                .placement_addresses(cand.peer)
                                .await
                                .unwrap_or_default();
                            let Some(subnet_tier) = host_subnet_tier(
                                &addrs,
                                &stripe_subnet_counts,
                                allow_local_network,
                            ) else {
                                continue;
                            };
                            let Some(asn_tier) =
                                host_asn_tier(&addrs, &stripe_asn_counts, enforce_asn_hard_cap)
                            else {
                                continue;
                            };
                            let tier = (subnet_tier, asn_tier);
                            if tier == (0, 0) {
                                next_candidate = Some((cand, addrs));
                                break;
                            }
                            match &mut overflow_candidate {
                                Some((best_tier, best_cand, best_addrs)) if tier < *best_tier => {
                                    let prev = std::mem::replace(best_cand, cand);
                                    *best_tier = tier;
                                    *best_addrs = addrs;
                                    deferred_pool.push(prev);
                                }
                                Some(_) => deferred_pool.push(cand),
                                None => overflow_candidate = Some((tier, cand, addrs)),
                            }
                        }
                        if next_candidate.is_none() {
                            if let Some((_, ov_cand, ov_addrs)) = overflow_candidate {
                                next_candidate = Some((ov_cand, ov_addrs));
                            }
                        } else if let Some((_, ov_cand, _)) = overflow_candidate {
                            deferred_pool.insert(0, ov_cand);
                        }
                        deferred_pool.append(&mut repair_pool);
                        repair_pool = deferred_pool;
                        if next_candidate.is_some() || refreshed_pool || pass == 1 {
                            break;
                        }
                        refreshed_pool = true;
                        let extra_needed = active_plan.replacements[rep_idx..]
                            .iter()
                            .filter(|r| r.outcome == ReplacementOutcome::Pending)
                            .count()
                            .max(1);
                        if let Ok(mut extra) = self
                            .select_candidate_hosts_with_subnets(
                                backup.owner_account_id,
                                &used_accounts,
                                enforce_distinct,
                                extra_needed,
                                Some(&stripe_subnet_counts),
                                Some(&stripe_asn_counts),
                                &mut repair_pool,
                            )
                            .await
                        {
                            extra.append(&mut repair_pool);
                            repair_pool = extra;
                        }
                    }

                    let Some((next_ep, next_addrs)) = next_candidate else {
                        fatal_err = Some(err.into());
                        break 'replacements;
                    };
                    used_accounts.insert(next_ep.account);
                    adjust_subnet_counts(&next_addrs, &mut stripe_subnet_counts, 1);
                    adjust_asn_counts(&next_addrs, &mut stripe_asn_counts, 1);

                    let retarget_claim = claim.clone();
                    let retarget_guard = admission.clone();
                    let plan_id = active_plan.id;
                    let old_id = rep.pending.id;
                    let retarget_now = crate::common::time::unix_timestamp()?;
                    let new_host = PlacementHost {
                        account_id: next_ep.account,
                        device_peer_id: next_ep.peer.to_bytes(),
                        addresses: next_addrs,
                    };
                    let retargeted = self
                        .metadata_work(move |db| {
                            db.retarget_repair_replacement(
                                &retarget_claim,
                                &retarget_guard,
                                plan_id,
                                old_id,
                                new_host,
                                retarget_now,
                            )
                        })
                        .await;
                    // Pieces that are already stored must still be recorded.
                    active_plan = match retargeted {
                        Ok(plan) => plan,
                        Err(err) => {
                            fatal_err = Some(err);
                            break 'replacements;
                        }
                    };
                    rep = active_plan.replacements[rep_idx].clone();
                    tracing::info!(
                        ?key,
                        shard = rep.pending.shard_index,
                        replacement_peer = %next_ep.peer,
                        "Failed over repair shard to next candidate host"
                    );
                    continue;
                }

                let Some(receipt) = receipt else {
                    fatal_err = Some(ControllerError::Internal(
                        "repair store finished without receipt".into(),
                    ));
                    break 'replacements;
                };
                let mut committed = rep.pending.clone();
                let commit_now = crate::common::time::unix_timestamp()?;
                committed.receipt = Some(receipt);
                committed.state = PlacementState::Committed;
                committed.updated_at = commit_now;
                verified_batch.push(committed);
                published_count += 1;
                break;
            }
        }

        if !verified_batch.is_empty() {
            let commit_now = crate::common::time::unix_timestamp()?;
            for p in &mut verified_batch {
                p.updated_at = commit_now;
            }
            let commit_claim = claim.clone();
            let commit_guard = admission.clone();
            let plan_id = active_plan.id;
            let commit_policy = config.policy.clone();
            let verified_for_commit = verified_batch.clone();
            let committed_plan = self
                .metadata_work(move |db| {
                    db.commit_repair_replacements_batch(
                        &commit_claim,
                        &commit_guard,
                        plan_id,
                        &verified_for_commit,
                        commit_now,
                        &commit_policy,
                    )
                })
                .await?;

            // Record the live Merkle audit we just passed on each replacement host, re-enqueue
            // any remaining missing shards from a partial repair, and reconcile file durability
            // immediately so fully healed files flip back to Durable (14/14) right away.
            let published_indices: HashSet<u16> =
                verified_batch.iter().map(|p| p.shard_index).collect();
            let mut still_failed_ids: HashSet<PlacementId> = observations
                .iter()
                .filter(|o| {
                    matches!(
                        o.outcome,
                        ProbeOutcome::Unavailable | ProbeOutcome::InvalidData
                    ) && !published_indices.contains(&o.placement.shard_index)
                })
                .map(|o| o.placement.id)
                .collect();
            for r in &committed_plan.replacements {
                if r.outcome != ReplacementOutcome::Published {
                    for orig in &r.original {
                        still_failed_ids.insert(orig.id);
                    }
                }
            }

            let partial_followup_obs =
                if !remaining_failed_indices.is_empty() && !committed_plan.unfinished() {
                    let mut updated: Vec<crate::metadata::repair_records::PlacementObservation> =
                        observations
                            .iter()
                            .filter(|o| !published_indices.contains(&o.placement.shard_index))
                            .cloned()
                            .collect();
                    for p in &verified_batch {
                        updated.push(crate::metadata::repair_records::PlacementObservation {
                            placement: p.clone(),
                            outcome: ProbeOutcome::VerifiedAudit,
                            observed_at: commit_now,
                        });
                    }
                    Some(updated)
                } else {
                    None
                };

            self.invalidate_file_durability(key.file);
            let durability = self.durability.clone();
            let touched: HashSet<uuid::Uuid> = std::iter::once(key.file).collect();
            let empty_unreachable: HashSet<PlacementId> = HashSet::new();
            let audited_peers: Vec<Vec<u8>> = verified_batch
                .iter()
                .filter_map(|p| p.host.as_ref().map(|h| h.device_peer_id.clone()))
                .collect();
            let followup_policy = config.policy.clone();
            let _ = self
                .metadata_work(move |db| {
                    for peer_id in &audited_peers {
                        let _ = db.record_outbound_audit(
                            peer_id,
                            crate::metadata::OutboundAuditOutcome::MerklePass,
                            commit_now,
                        );
                    }
                    if let Some(updated_obs) = &partial_followup_obs {
                        let _ = db.record_repair_assessment(
                            key,
                            updated_obs,
                            commit_now,
                            &followup_policy,
                        );
                    }
                    crate::sentinel::audits::reconcile_verified_file_health_with_db(
                        db,
                        Some(&durability),
                        commit_now,
                        &touched,
                        &still_failed_ids,
                        &empty_unreachable,
                    );
                    Ok(())
                })
                .await;

            // Issue physical deletion of superseded original placements from live hosts
            for r in &committed_plan.replacements {
                if r.outcome == ReplacementOutcome::Published {
                    for orig in &r.original {
                        let orig_id = orig.id;
                        let this = self.clone();
                        self.workers.spawn(async move {
                            if let Err(err) = this.delete_placement(orig_id).await {
                                tracing::warn!(
                                    placement = %orig_id,
                                    error = %err,
                                    "Failed deleting superseded placement after repair"
                                );
                            }
                        });
                    }
                }
            }
        }

        if let Some(err) = fatal_err {
            // Every piece is still intact, so a host that cannot take its share is not a failed
            // repair. Finishing here also drops the plan, which must not outlive this attempt and
            // hold up a real repair.
            if rebalancing && is_remote_repair_failure(&err) {
                tracing::info!(?key, moved = published_count, error = %err, "Stopped spreading pieces early");
                return Ok(RepairOutcome::AlreadyHealthy);
            }
            return Err(err);
        }

        if deferred_local {
            return Ok(RepairOutcome::DeferredLocalPressure);
        }

        if published_count > 0 {
            tracing::info!(
                ?key,
                repaired_shards = published_count,
                "Repaired stripe after remote placement and metadata commit"
            );
            if remaining_failed_indices.is_empty() {
                Ok(RepairOutcome::Repaired(published_count))
            } else {
                Ok(RepairOutcome::PartiallyRepaired(published_count))
            }
        } else {
            Ok(RepairOutcome::AlreadyHealthy)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{plan_even_spread, select_repair_shard_indices};
    use crate::account::AccountId;
    use std::collections::{BTreeMap, HashSet};

    fn account(seed: u8) -> AccountId {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        AccountId::from_public_key(key.verifying_key().to_bytes()).unwrap()
    }

    /// Pieces per host, fullest first, after spreading `before` (pieces on hosts 1, 2, ...) over
    /// `candidates`.
    fn spread(before: &[usize], candidates: &[u8]) -> Vec<usize> {
        let mut held = Vec::new();
        for (host, &count) in before.iter().enumerate() {
            for _ in 0..count {
                held.push((held.len() as u16, account(host as u8 + 1)));
            }
        }
        let accounts: Vec<_> = candidates.iter().map(|&seed| account(seed)).collect();
        let mut owners: BTreeMap<u16, AccountId> = held.iter().copied().collect();
        let givers: HashSet<_> = plan_even_spread(&held, &accounts)
            .into_iter()
            .map(|(shard, host)| owners.insert(shard, accounts[host]).unwrap())
            .collect();
        assert!(accounts.iter().all(|host| !givers.contains(host)));
        assert_eq!(owners.len(), held.len());
        let last = before
            .len()
            .max(candidates.iter().max().map_or(0, |&s| s as usize));
        let mut counts: Vec<_> = (1..=last as u8)
            .map(|seed| owners.values().filter(|o| **o == account(seed)).count())
            .collect();
        counts.sort_unstable_by(|a, b| b.cmp(a));
        counts
    }

    #[test]
    fn rebalance_gives_every_host_an_equal_share() {
        assert_eq!(spread(&[14], &[2]), [7, 7]);
        assert_eq!(spread(&[14], &[2, 3]), [5, 5, 4]);
        assert_eq!(spread(&[7, 7], &[3]), [5, 5, 4]);
        // A host that only ever got one piece is topped up without a new host joining.
        assert_eq!(spread(&[13, 1], &[2]), [7, 7]);
        assert_eq!(spread(&[9, 5], &[2, 3]), [5, 5, 4]);
        // Nothing to gain: no candidate, or already as even as it gets.
        assert_eq!(spread(&[14], &[]), [14]);
        assert_eq!(spread(&[5, 5, 4], &[3]), [5, 5, 4]);
        let thirteen_more: Vec<u8> = (2..=14).collect();
        assert_eq!(spread(&[14], &thirteen_more), [1; 14]);
    }

    #[test]
    fn partial_repair_selects_min_of_missing_and_available_candidates() {
        let failed: HashSet<u16> = [11, 2, 7, 13, 0, 5].into_iter().collect();

        // 5 available hosts for 6 missing shards -> heals 5 deterministically, leaves 1 queued.
        let (planned, remaining) = select_repair_shard_indices(&failed, 5);
        assert_eq!(planned, vec![0, 2, 5, 7, 11]);
        assert_eq!(remaining, HashSet::from([13]));

        // Full candidate availability -> heals all 6, leaves none.
        let (planned_full, remaining_full) = select_repair_shard_indices(&failed, 6);
        assert_eq!(planned_full, vec![0, 2, 5, 7, 11, 13]);
        assert!(remaining_full.is_empty());

        // Zero candidates -> plans none, leaves all 6.
        let (planned_none, remaining_none) = select_repair_shard_indices(&failed, 0);
        assert!(planned_none.is_empty());
        assert_eq!(remaining_none, failed);
    }
}
