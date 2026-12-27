use super::*;

pub(super) async fn retire_old_placements(
    pool: &PlacementClientPool,
    retiring: Vec<RetiringSegmentPlacement>,
) -> Vec<RetiringSegmentPlacement> {
    if retiring.is_empty() {
        return Vec::new();
    }
    let results: Vec<Option<RetiringSegmentPlacement>> = stream::iter(retiring)
        .map(|entry| async move {
            let Ok(peer) = PeerId::from_bytes(&entry.host.device_peer_id) else {
                return None;
            };
            let ep = HostEndpoint {
                account: entry.host.account_id,
                peer,
            };
            let Ok(client) = connect_or_fallback(pool, ep, &entry.host.addresses).await else {
                return Some(entry);
            };
            match client.delete(entry.placement_id).await {
                Ok(())
                | Err(crate::network::NetworkError::PlacementRejected(
                    crate::network::protocol::RemoteError::NotFound,
                )) => None,
                Err(_) => Some(entry),
            }
        })
        .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY)
        .collect()
        .await;

    results.into_iter().flatten().collect()
}

/// Shard ids that `root` refers to.
pub(super) fn root_piece_ids(
    root: &crate::recovery::segment::RecoveryRootBody,
) -> HashSet<PlacementId> {
    root.segments
        .iter()
        .flat_map(|seg| seg.placements.iter().map(|p| p.placement_id))
        .collect()
}

/// Deletes queued old shards, except those that a root on some host may still refer to.
pub(super) async fn retire_unneeded_placements(
    metadata: &MetadataDb,
    pool: &PlacementClientPool,
    local_state: &mut crate::metadata::LocalRecoveryState,
) -> Result<(), RecoveryError> {
    let held = run_db_blocking(|| metadata.held_recovery_pieces())
        .map_err(RecoveryError::MetadataError)?
        .unwrap_or_default();
    let published_ids = local_state
        .published_root
        .as_ref()
        .map(root_piece_ids)
        .unwrap_or_default();
    let (needed, safe_to_retire): (Vec<_>, Vec<_>) =
        std::mem::take(&mut local_state.retiring_placements)
            .into_iter()
            .partition(|entry| {
                published_ids.contains(&entry.placement_id) || held.contains(&entry.placement_id)
            });
    let mut remaining = retire_old_placements(pool, safe_to_retire).await;
    remaining.extend(needed);
    local_state.retiring_placements = remaining;
    Ok(())
}

/// Flushes any orphaned staged/unconfirmed segments or pending retirements persisted in
/// `LocalRecoveryState` (e.g. after a mid-compaction crash), reconciling `TABLE_BILATERAL_LEDGER`.
pub async fn cleanup_pending_recovery_retirements(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    clients: Option<&PlacementClientPool>,
) -> Result<usize, RecoveryError> {
    let owned_pool;
    let pool = match clients {
        Some(p) => p,
        None => {
            owned_pool = ephemeral_pool(identity, network);
            &owned_pool
        }
    };
    let mut local_state =
        run_db_blocking(|| metadata.load_local_recovery_state()).unwrap_or_default();
    cleanup_pending_recovery_retirements_with_pool(metadata, pool, &mut local_state).await
}

pub(super) async fn cleanup_pending_recovery_retirements_with_pool(
    metadata: &MetadataDb,
    pool: &PlacementClientPool,
    local_state: &mut crate::metadata::LocalRecoveryState,
) -> Result<usize, RecoveryError> {
    if local_state.staged_segments.is_empty()
        && local_state.unconfirmed_staged_placements.is_empty()
        && local_state.retiring_placements.is_empty()
    {
        return Ok(0);
    }

    if !local_state.staged_segments.is_empty() {
        // A host may already have the root of that publish, which must stay recognisable as ours.
        let staged = &local_state.staged_segments;
        metadata
            .record_unfinished_recovery_segments(staged.iter().map(|s| s.segment_ref.segment_id))
            .map_err(RecoveryError::MetadataError)?;
        for seg in local_state.staged_segments.drain(..) {
            for (host, receipt) in seg.shard_receipts {
                local_state
                    .retiring_placements
                    .push(RetiringSegmentPlacement {
                        placement_id: receipt.placement_id,
                        host,
                        sealed_size: receipt.sealed_size,
                    });
            }
        }
        metadata
            .commit_recovery_publish(local_state, None)
            .map_err(RecoveryError::MetadataError)?;
    }

    let unconfirmed_before = local_state.unconfirmed_staged_placements.len();
    if unconfirmed_before > 0 {
        let pending_unconfirmed = std::mem::take(&mut local_state.unconfirmed_staged_placements);
        local_state.unconfirmed_staged_placements =
            retire_old_placements(pool, pending_unconfirmed).await;
    }

    let retiring_before = local_state.retiring_placements.len();
    if retiring_before > 0 {
        // Never retire old shards when a published sequence exists without a known
        // published_root snapshot, or when shards are still referenced by the currently
        // published RecoveryRootCapsule (e.g. restored segments or deferred segment-repair
        // retirements awaiting the next root publish) or by another root on some host.
        if local_state.published_root.is_none() && local_state.last_published_sequence > 0 {
            tracing::debug!(
                pending = retiring_before,
                last_published_sequence = local_state.last_published_sequence,
                "Deferring recovery segment retirements until replacement root capsule is published"
            );
        } else {
            retire_unneeded_placements(metadata, pool, local_state).await?;
        }
    }

    metadata
        .commit_recovery_publish(local_state, None)
        .map_err(RecoveryError::MetadataError)?;

    let cleaned = unconfirmed_before
        .saturating_sub(local_state.unconfirmed_staged_placements.len())
        + retiring_before.saturating_sub(local_state.retiring_placements.len());
    Ok(cleaned)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotAudit {
    Healthy,
    /// No answer, or a temporary refusal. The shard may still be there.
    Unreachable,
    /// The host is banned, no longer has the shard, or returned a corrupt one.
    Lost,
}

fn classify_slot_error(err: &crate::network::NetworkError) -> SlotAudit {
    use crate::network::NetworkError;
    use crate::network::protocol::RemoteError;
    match err {
        NetworkError::CorruptedPlacement
        | NetworkError::PlacementRejected(RemoteError::NotFound | RemoteError::Evicted) => {
            SlotAudit::Lost
        }
        _ => SlotAudit::Unreachable,
    }
}

/// Whether to replace a segment that cannot be rebuilt from its own shards.
///
/// If the shards are gone, always. If the hosts are only unreachable, wait until as many
/// distinct hosts are available as the segment had, so a short outage does not replace a
/// well-spread index with one packed onto a few hosts.
fn should_rebuild_from_catalog(
    lost_slots: usize,
    previous_accounts: usize,
    reachable_accounts: usize,
) -> bool {
    lost_slots > TOTAL_SHARDS - ERASURE_K || reachable_accounts >= previous_accounts
}

/// Audits active recovery segment shards and reconstructs + re-uploads any degraded slots (`< 14`).
/// Invoked by `Sentinel` during periodic maintenance cycles.
///
/// A segment with fewer than `ERASURE_K` usable shards cannot be reconstructed from its hosts.
/// The local catalog still holds the same data, so the active segments are dropped and the
/// capsule is marked dirty, which makes the next publish upload a fresh full snapshot. The
/// published shards stay on their hosts until the new root is confirmed.
pub async fn repair_degraded_capsule_segments(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    clients: Option<&PlacementClientPool>,
    target_hosts: &[PeerId],
    now: u64,
) -> Result<usize, RecoveryError> {
    let owned_pool;
    let pool = match clients {
        Some(p) => p,
        None => {
            owned_pool = ephemeral_pool(identity, network);
            &owned_pool
        }
    };

    let mut local_state =
        run_db_blocking(|| metadata.load_local_recovery_state()).unwrap_or_default();
    let _ = cleanup_pending_recovery_retirements_with_pool(metadata, pool, &mut local_state).await;

    if local_state.active_segments.is_empty() || target_hosts.is_empty() {
        return Ok(0);
    }

    // Lazily discover replacement hosts ONLY if at least one active segment has degraded shards.
    let mut candidate_cursor: Option<ReplicaCandidateCursor> = None;
    let mut total_shards_repaired = 0usize;
    let mut rebuild_from_catalog = false;

    for seg in &mut local_state.active_segments {
        if seg.shard_receipts.len() != TOTAL_SHARDS {
            continue;
        }
        let audit_outcomes: Vec<(usize, SlotAudit)> = stream::iter(0..TOTAL_SHARDS)
            .map(|slot| {
                let (host, receipt) = seg.shard_receipts[slot].clone();
                let is_banned = metadata
                    .get_peer(&host.device_peer_id)
                    .ok()
                    .flatten()
                    .is_some_and(|s| s.ban_state(now).is_banned());
                async move {
                    if is_banned {
                        return (slot, SlotAudit::Lost);
                    }
                    let Ok(peer) = PeerId::from_bytes(&host.device_peer_id) else {
                        return (slot, SlotAudit::Lost);
                    };
                    let Ok(client) = connect_or_fallback(
                        pool,
                        HostEndpoint {
                            account: host.account_id,
                            peer,
                        },
                        &host.addresses,
                    )
                    .await
                    else {
                        return (slot, SlotAudit::Unreachable);
                    };
                    match client.audit(&receipt).await {
                        Ok(_) => (slot, SlotAudit::Healthy),
                        Err(err) => (slot, classify_slot_error(&err)),
                    }
                }
            })
            .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY)
            .collect()
            .await;

        let degraded_slots: Vec<usize> = audit_outcomes
            .iter()
            .filter_map(|&(slot, audit)| (audit != SlotAudit::Healthy).then_some(slot))
            .collect();
        if degraded_slots.is_empty() {
            continue;
        }
        let healthy_slots: Vec<usize> = audit_outcomes
            .iter()
            .filter_map(|&(slot, audit)| (audit == SlotAudit::Healthy).then_some(slot))
            .collect();
        let mut lost_slots = audit_outcomes
            .iter()
            .filter(|(_, audit)| *audit == SlotAudit::Lost)
            .count();
        let previous_accounts = seg
            .shard_receipts
            .iter()
            .map(|(host, _)| host.account_id)
            .collect::<HashSet<_>>()
            .len();
        // The client pool can still hold sessions with hosts that just stopped answering.
        let unreachable_accounts: HashSet<AccountId> = audit_outcomes
            .iter()
            .filter(|(_, audit)| *audit == SlotAudit::Unreachable)
            .map(|&(slot, _)| seg.shard_receipts[slot].0.account_id)
            .collect();

        if candidate_cursor.is_none() {
            candidate_cursor = Some(
                ReplicaCandidateCursor::discover_initial(
                    identity,
                    metadata,
                    network,
                    pool,
                    target_hosts,
                    MAX_CAPSULE_REPLICAS,
                )
                .await,
            );
        }
        let reachable_accounts = candidate_cursor.as_ref().map_or(0, |cursor| {
            cursor
                .distinct_hosts
                .iter()
                .filter(|(client, _)| !unreachable_accounts.contains(&client.endpoint().account))
                .count()
        });

        if healthy_slots.len() < ERASURE_K {
            warn!(
                segment_id = %seg.segment_ref.segment_id,
                healthy = healthy_slots.len(),
                lost = lost_slots,
                "Recovery segment critically degraded (< 8 healthy shards)"
            );
            if should_rebuild_from_catalog(lost_slots, previous_accounts, reachable_accounts) {
                rebuild_from_catalog = true;
                break;
            }
            continue;
        }

        let mut recovered_shards: Vec<Option<Vec<u8>>> = vec![None; TOTAL_SHARDS];
        let mut recovered_count = 0usize;
        let mut fetches = stream::iter(healthy_slots)
            .map(|slot| {
                let (host, receipt) = seg.shard_receipts[slot].clone();
                let expected_source_hash = seg.segment_ref.placements[slot].source_hash;
                async move {
                    let peer = PeerId::from_bytes(&host.device_peer_id)
                        .map_err(|_| SlotAudit::Lost)?;
                    let client = connect_or_fallback(
                        pool,
                        HostEndpoint {
                            account: host.account_id,
                            peer,
                        },
                        &host.addresses,
                    )
                    .await
                    .map_err(|_| SlotAudit::Unreachable)?;
                    match client
                        .get_recovered(
                            receipt.placement_id,
                            receipt.sealed_root,
                            expected_source_hash,
                        )
                        .await
                    {
                        Ok((_, buf)) => Ok((slot, buf.as_slice().to_vec())),
                        Err(err) => {
                            if matches!(err, crate::network::NetworkError::CorruptedPlacement) {
                                warn!(
                                    peer = %peer,
                                    slot,
                                    "Capsule segment repair: host returned corrupted/poisoned shard; penalizing and skipping"
                                );
                                let now = current_time().unwrap_or(0);
                                let _ = metadata.record_outbound_audit(
                                    &peer.to_bytes(),
                                    crate::metadata::OutboundAuditOutcome::FullFetchFail,
                                    now,
                                );
                                let _ = metadata.slash_partner_prepaid_credit(host.account_id, now);
                            }
                            Err(classify_slot_error(&err))
                        }
                    }
                }
            })
            .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY);

        while let Some(item) = fetches.next().await {
            match item {
                Ok((slot, bytes)) => {
                    recovered_shards[slot] = Some(bytes);
                    recovered_count += 1;
                    if recovered_count >= ERASURE_K {
                        break;
                    }
                }
                Err(SlotAudit::Lost) => lost_slots += 1,
                Err(_) => {}
            }
        }
        drop(fetches);

        if recovered_count < ERASURE_K {
            warn!(
                segment_id = %seg.segment_ref.segment_id,
                recovered = recovered_count,
                lost = lost_slots,
                "Recovery segment could not be fetched for repair (< 8 usable shards)"
            );
            if should_rebuild_from_catalog(lost_slots, previous_accounts, reachable_accounts) {
                rebuild_from_catalog = true;
                break;
            }
            continue;
        }
        let seg_ref_owned = seg.segment_ref.clone();
        let account_owned = identity.account().clone();
        let compressed_len = seg.segment_ref.compressed_len as usize;
        let full_shards = tokio::task::spawn_blocking(move || {
            let reconstructed =
                crate::vault::rs_decode_raw(&mut recovered_shards, compressed_len).ok()?;
            // Always authenticate the reconstructed segment (AEAD + plaintext BLAKE3)
            // before re-encoding or republishing replacement shards.
            if let Err(err) =
                crate::recovery::segment::unseal_segment(&seg_ref_owned, &reconstructed, &account_owned)
            {
                warn!(
                    segment = %seg_ref_owned.segment_id,
                    %err,
                    "Capsule segment repair aborted: reconstructed ciphertext failed AEAD/BLAKE3 verification"
                );
                return None;
            }
            crate::vault::rs_encode_raw(&reconstructed).ok()
        })
        .await
        .ok()
        .flatten();
        let Some(full_shards) = full_shards else {
            // The shards verify but do not decode to the segment, so they are of no use.
            rebuild_from_catalog = true;
            break;
        };

        let mut occupied_accounts: HashSet<AccountId> = seg
            .shard_receipts
            .iter()
            .enumerate()
            .filter(|(idx, _)| !degraded_slots.contains(idx))
            .map(|(_, (h, _))| h.account_id)
            .collect();

        for slot in degraded_slots {
            let Some(ref mut cursor) = candidate_cursor else {
                break;
            };
            let new_pid = PlacementId::random();
            let shard_bytes = full_shards[slot].clone();
            let shard_hash: [u8; 32] = Sha256::digest(&shard_bytes).into();
            let mut repaired_host: Option<(Arc<PlacementClient>, Vec<String>, StorageReceipt)> =
                None;
            let mut host_idx = 0usize;
            loop {
                if host_idx >= cursor.distinct_hosts.len()
                    && cursor
                        .discover_next_distinct(pool, network)
                        .await
                        .is_empty()
                {
                    break;
                }
                let (client, hints) = &cursor.distinct_hosts[host_idx];
                host_idx += 1;
                let ep = client.endpoint();
                if occupied_accounts.contains(&ep.account)
                    || pool.insufficient_credit_peers().contains(&ep.peer)
                    || pool.bootstrap_only_peers().contains(&ep.peer)
                {
                    continue;
                }
                let client = Arc::clone(client);
                let hints = hints.clone();
                match client
                    .store_owned(new_pid, Arc::from(shard_bytes.clone()), shard_hash)
                    .await
                {
                    Ok(new_receipt) => {
                        if let Err(err) = client.get_verified(&new_receipt, shard_hash).await {
                            if matches!(err, crate::network::NetworkError::CorruptedPlacement) {
                                let now = current_time().unwrap_or(0);
                                let _ = metadata.record_outbound_audit(
                                    &ep.peer.to_bytes(),
                                    crate::metadata::OutboundAuditOutcome::FullFetchFail,
                                    now,
                                );
                                let _ = metadata.slash_partner_prepaid_credit(ep.account, now);
                            }
                            continue;
                        }
                        let now = current_time().unwrap_or(0);
                        let _ = metadata.record_upload_full_verify_pass(&ep.peer.to_bytes(), now);
                        repaired_host = Some((client, hints, new_receipt));
                        break;
                    }
                    Err(err) => {
                        if matches!(
                            err,
                            crate::network::NetworkError::PlacementRejected(
                                crate::network::protocol::RemoteError::InsufficientCredit
                            )
                        ) {
                            pool.mark_insufficient_credit(ep.peer);
                        } else if matches!(
                            err,
                            crate::network::NetworkError::PlacementRejected(
                                crate::network::protocol::RemoteError::BootstrapOnly
                            )
                        ) {
                            pool.mark_bootstrap_only(ep.peer);
                        }
                    }
                }
            }
            if let Some((client, hints, new_receipt)) = repaired_host {
                let (old_host, old_receipt) = seg.shard_receipts[slot].clone();
                local_state
                    .retiring_placements
                    .push(RetiringSegmentPlacement {
                        placement_id: old_receipt.placement_id,
                        host: old_host,
                        sealed_size: old_receipt.sealed_size,
                    });
                let ep = client.endpoint();
                occupied_accounts.insert(ep.account);
                seg.shard_receipts[slot] = (
                    PlacementHost {
                        account_id: ep.account,
                        device_peer_id: ep.peer.to_bytes(),
                        addresses: hints,
                    },
                    new_receipt.clone(),
                );
                seg.segment_ref.placements[slot].placement_id = new_receipt.placement_id;
                seg.segment_ref.placements[slot].sealed_root = new_receipt.sealed_root;
                seg.segment_ref.placements[slot].source_hash = shard_hash;
                seg.segment_ref.shard_sealed_size = new_receipt.sealed_size;
                seg.repair_needed = true;
                total_shards_repaired += 1;
            }
        }
    }

    if rebuild_from_catalog {
        warn!("Rebuilding the recovery index from the local catalog on the next publish");
        for seg in local_state.active_segments.drain(..) {
            for (host, receipt) in seg.shard_receipts {
                local_state
                    .retiring_placements
                    .push(RetiringSegmentPlacement {
                        placement_id: receipt.placement_id,
                        host,
                        sealed_size: receipt.sealed_size,
                    });
            }
        }
    }

    if total_shards_repaired > 0 || rebuild_from_catalog {
        // Keep replaced old shards live on their hosts until publish_recovery_capsule
        // confirms the updated RecoveryRootCapsule referencing the replacement shards.
        run_db_blocking(|| {
            metadata.commit_recovery_publish(&mut local_state, None)?;
            metadata.set_capsule_dirty(true)
        })
        .map_err(RecoveryError::MetadataError)?;
    }

    Ok(total_shards_repaired)
}
