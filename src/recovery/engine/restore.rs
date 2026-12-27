use super::*;
use crate::recovery::capsule::{RecoveryCapsuleHeader, RecoveryCapsulePayload};
use crate::recovery::segment::{
    CapsuleHostDirEntry, CapsuleSegmentRef, SegmentPayload, merge_segments_to_payload,
    unseal_root_and_catalog, unseal_segment,
};
use discover::{
    DiscoveredRecoveryCapsule, poll_valid_capsule_replicas, summarize_discovered_replicas,
};

/// Options controlling clean-machine disaster recovery hydration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryRestoreOptions {
    /// Explicitly allow hydrating an older/stale capsule if the newest replicas are unreachable
    /// or behind the local metadata monotonic sequence floor / offline checkpoint.
    pub allow_stale: bool,
    /// Honor the `< 14`-peer relaxation switch (`allow_degraded_open_mesh` /
    /// `allow_degraded_backups`) when validating segment distinct-account diversity.
    pub allow_degraded_hosts: bool,
    /// Restore the readable segments when others stay unreadable, instead of failing. The
    /// restored catalog is marked incomplete (`MetadataDb::missing_recovery_parts`) and is not
    /// published over the complete capsule.
    pub allow_partial: bool,
    /// Optional external monotonic sequence floor (e.g. from an existing `metadata.redb`
    /// or `--min-sequence` CLI flag).
    pub min_sequence_floor: Option<u64>,
    /// Optional offline recovery checkpoint (`--checkpoint`) enforcing a minimum sequence
    /// and exact root-body hash when `discovered_seq == checkpoint.sequence`.
    pub checkpoint: Option<crate::recovery::RecoveryCheckpoint>,
}

/// How often each segment is tried before it counts as unreadable.
const SEGMENT_RECOVERY_ATTEMPTS: usize = 3;
const SEGMENT_RETRY_DELAY: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(20)
} else {
    std::time::Duration::from_secs(5)
};

async fn recover_single_segment(
    seg_ref: &CapsuleSegmentRef,
    host_directory: &[CapsuleHostDirEntry],
    pool: &PlacementClientPool,
    metadata: &MetadataDb,
    account: &crate::account::AccountKeys,
) -> Result<SegmentPayload, RecoveryError> {
    let mut shard_slots: Vec<Option<Vec<u8>>> = vec![None; TOTAL_SHARDS];
    let mut fetched = 0usize;

    let mut fetches = stream::iter(seg_ref.placements.iter().copied().enumerate())
        .map(|(slot, placement_ref)| async move {
            let entry = host_directory
                .get(placement_ref.host_idx as usize)
                .ok_or_else(|| {
                    RecoveryError::InvalidBackup("Segment placement host_idx out of bounds".into())
                })?;
            let peer = PeerId::from_bytes(&entry.device_peer_id).map_err(|_| {
                RecoveryError::InvalidBackup("Invalid peer_id in host_directory".into())
            })?;
            let ep = HostEndpoint {
                account: entry.account_id,
                peer,
            };
            let client = connect_or_fallback(pool, ep, &entry.address_hints).await?;
            match client
                .get_recovered(
                    placement_ref.placement_id,
                    placement_ref.sealed_root,
                    placement_ref.source_hash,
                )
                .await
            {
                Ok((_, buf)) => Ok::<_, RecoveryError>((slot, buf.as_slice().to_vec())),
                Err(err) => {
                    if matches!(err, crate::network::NetworkError::CorruptedPlacement) {
                        warn!(
                            peer = %peer,
                            slot,
                            segment = %seg_ref.segment_id,
                            "Recovery segment shard failed source_hash/HPKE verification; penalizing host and skipping shard"
                        );
                        let now = current_time().unwrap_or(0);
                        let _ = metadata.record_outbound_audit(
                            &peer.to_bytes(),
                            crate::metadata::OutboundAuditOutcome::FullFetchFail,
                            now,
                        );
                        let _ = metadata.slash_partner_prepaid_credit(entry.account_id, now);
                    }
                    Err(RecoveryError::NetworkError(err))
                }
            }
        })
        .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY);

    while let Some(res) = fetches.next().await {
        if let Ok((slot, bytes)) = res {
            shard_slots[slot] = Some(bytes);
            fetched += 1;
            if fetched >= ERASURE_K {
                break;
            }
        }
    }
    drop(fetches);

    if fetched < ERASURE_K {
        return Err(RecoveryError::InvalidBackup(format!(
            "Insufficient verified segment shards recovered for {} ({fetched}/{ERASURE_K})",
            seg_ref.segment_id
        )));
    }

    let seg_ref_owned = seg_ref.clone();
    let account_owned = account.clone();
    tokio::task::spawn_blocking(move || {
        let compressed =
            crate::vault::rs_decode_raw(&mut shard_slots, seg_ref_owned.compressed_len as usize)
                .map_err(|e| {
                    RecoveryError::InvalidBackup(format!("Segment RS decode failed: {e}"))
                })?;
        unseal_segment(&seg_ref_owned, &compressed, &account_owned)
    })
    .await
    .map_err(|e| RecoveryError::InvalidBackup(format!("Segment recovery task failed: {e}")))?
}

/// Discovers, validates, reconstructs all segments (`buffer_unordered(4)`), merges deltas,
/// and atomically hydrates a clean machine's `MetadataDb`, returning the discovery summary
/// from the single DHT query pass.
///
/// Fails closed if all replicas advertising the highest verified `(sequence, created_at,
/// ciphertext_hash)` fail `GetCapsule`, or if the winning sequence is older than the local
/// `MetadataDb` sequence floor (unless `options.allow_stale` is explicitly set).
pub async fn restore_clean_machine(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    known_hosts: Option<&[PeerId]>,
    options: RecoveryRestoreOptions,
) -> Result<
    (
        RecoveryCapsuleHeader,
        RecoveryCapsulePayload,
        Option<DiscoveredRecoveryCapsule>,
    ),
    RecoveryError,
> {
    let account = identity.account();
    if let Some(checkpoint) = options.checkpoint {
        checkpoint.verify_account(account.account_id())?;
    }
    let locator = compute_capsule_locator(account);
    let valid_replicas =
        poll_valid_capsule_replicas(identity, network, Some(metadata), known_hosts).await?;
    let Some((_, top_header)) = valid_replicas.first() else {
        return Err(RecoveryError::CapsuleResolutionFailed);
    };
    let winning_key = (
        top_header.sequence,
        top_header.created_at,
        top_header.ciphertext_hash,
    );
    let discovery_summary = summarize_discovered_replicas(&valid_replicas);
    if let Some(ref summary) = discovery_summary {
        info!(
            sequence = summary.capsule_sequence,
            published_unix = summary.capsule_published_unix,
            confirming_hosts = summary.confirming_hosts,
            equivocation_detected = summary.equivocation_detected,
            "Discovered Recovery Capsule #{} · Published {} · Confirmed across {} distinct host accounts",
            summary.capsule_sequence,
            summary.capsule_published_unix,
            summary.confirming_hosts
        );
        if options.checkpoint.is_none() && options.min_sequence_floor.is_none() {
            warn!(
                sequence = summary.capsule_sequence,
                confirming_hosts = summary.confirming_hosts,
                "Clean-machine restore running without an offline checkpoint or sequence floor; cannot cryptographically rule out DHT rollback"
            );
        }
        if summary.confirming_hosts < 3 {
            warn!(
                sequence = summary.capsule_sequence,
                confirming_hosts = summary.confirming_hosts,
                "Top Recovery Capsule has low independent host confirmation (< 3 distinct accounts)"
            );
        }
    }

    // Enforce local monotonic sequence floor and offline checkpoint floor unless overridden.
    let db_floor = metadata.last_published_capsule_seq().unwrap_or(0);
    let checkpoint_floor = options.checkpoint.map_or(0, |c| c.sequence);
    let effective_floor = db_floor
        .max(options.min_sequence_floor.unwrap_or(0))
        .max(checkpoint_floor);
    if effective_floor > 0 && winning_key.0 < effective_floor {
        if !options.allow_stale {
            return Err(RecoveryError::InvalidBackup(format!(
                "Refusing capsule rollback: discovered sequence {} is older than required floor {} (pass --allow-stale-capsule to override)",
                winning_key.0, effective_floor
            )));
        }
        warn!(
            discovered_seq = winning_key.0,
            required_floor = effective_floor,
            "WARNING: --allow-stale-capsule enabled; proceeding with capsule older than required floor"
        );
    }

    // Fail closed on the highest verified (sequence, created_at, ciphertext_hash) unless
    // the caller explicitly opted into stale-capsule fallback.
    let candidate_replicas: Vec<_> = if options.allow_stale {
        valid_replicas
    } else {
        valid_replicas
            .into_iter()
            .filter(|(_, h)| (h.sequence, h.created_at, h.ciphertext_hash) == winning_key)
            .collect()
    };

    let allow_degraded_hosts = options.allow_degraded_hosts;
    let mut fetched_root = None;
    for (winner_session, winner_header) in candidate_replicas {
        let Ok(now) = current_time() else {
            continue;
        };
        let Ok(get_req) = Request::signed(
            identity,
            Some(winner_session.host),
            winner_session.session,
            RequestOperation::GetCapsule { locator },
            None,
            now,
        ) else {
            continue;
        };
        let Ok(get_resp) = network
            .placement_request(winner_session.peer, get_req, vec![])
            .await
        else {
            continue;
        };
        let ResponseOperation::CapsuleFound { header } = get_resp.control.body else {
            continue;
        };
        if *header != winner_header {
            continue;
        }
        let hdr_owned = winner_header.clone();
        let payload_owned = get_resp.payload.clone();
        let acct_owned = account.clone();
        let unseal_res = tokio::task::spawn_blocking(move || {
            unseal_root_and_catalog(
                &hdr_owned,
                &payload_owned,
                &acct_owned,
                allow_degraded_hosts,
            )
        })
        .await
        .map_err(|e| {
            RecoveryError::InvalidBackup(format!("Root capsule unseal task failed: {e}"))
        })?;
        let body = match unseal_res {
            Ok(b) => b,
            Err(err) => {
                warn!(
                    "Root capsule decode failed from {}: {err}",
                    winner_session.peer
                );
                continue;
            }
        };
        fetched_root = Some((winner_header, body));
        break;
    }

    let Some((winner_header, (root_body, inline_catalog))) = fetched_root else {
        return Err(RecoveryError::CapsuleResolutionFailed);
    };

    if let Some(checkpoint) = options.checkpoint
        && let Err(err) = checkpoint.verify_restored_header(&winner_header)
    {
        if !options.allow_stale {
            return Err(err);
        }
        warn!(
            error = %err,
            "WARNING: --allow-stale-capsule enabled; bypassing offline recovery checkpoint mismatch"
        );
    }

    if winner_header.sequence < winning_key.0 {
        // Only possible with `allow_stale`: the user chose this older index, so publishing may
        // later replace the newer one that was seen.
        run_db_blocking(|| metadata.acknowledge_recovery_sequence(winning_key.0))?;
    }

    let pool = Arc::new(ephemeral_pool(identity, network));
    let host_dir = Arc::new(root_body.host_directory.clone());
    let total_segments = root_body.segments.len();

    // Try every segment before giving up on any, and retry the failed ones: hosts that were
    // briefly offline or busy must not block the rest of the catalog.
    let mut ordered: Vec<Option<SegmentPayload>> = vec![None; total_segments];
    let mut pending: Vec<usize> = (0..total_segments).collect();
    let mut last_error = None;
    for attempt in 0..SEGMENT_RECOVERY_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(SEGMENT_RETRY_DELAY).await;
        }
        let results: Vec<(usize, Result<SegmentPayload, RecoveryError>)> =
            stream::iter(std::mem::take(&mut pending))
                .map(|idx| {
                    let pool = Arc::clone(&pool);
                    let host_dir = Arc::clone(&host_dir);
                    let seg_ref = root_body.segments[idx].clone();
                    async move {
                        let result =
                            recover_single_segment(&seg_ref, &host_dir, &pool, metadata, account)
                                .await;
                        (idx, result)
                    }
                })
                .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY)
                .collect()
                .await;
        for (idx, result) in results {
            match result {
                Ok(seg_payload) => ordered[idx] = Some(seg_payload),
                Err(err) => {
                    warn!(
                        segment = %root_body.segments[idx].segment_id,
                        attempt = attempt + 1,
                        error = %err,
                        "Could not read recovery segment"
                    );
                    last_error = Some(err);
                    pending.push(idx);
                }
            }
        }
        if pending.is_empty() {
            break;
        }
    }

    let unreadable = pending.len();
    if unreadable > 0 {
        if !options.allow_partial || (unreadable == total_segments && inline_catalog.is_none()) {
            return Err(RecoveryError::SegmentsUnreadable {
                unreadable,
                total: total_segments,
                reason: last_error.map_or_else(String::new, |err| err.to_string()),
            });
        }
        warn!(
            unreadable,
            total_segments,
            "Partial recovery allowed; restoring only the readable recovery segments"
        );
    }
    let mut ordered_segments: Vec<SegmentPayload> = ordered.into_iter().flatten().collect();
    // Newer than the segments. Publish again soon, in case hosts have credit for segments now.
    let publish_again = inline_catalog.is_some();
    ordered_segments.extend(inline_catalog);

    let account_id = account.account_id();
    let (payload, ledgers) = tokio::task::spawn_blocking(move || {
        merge_segments_to_payload(account_id, &ordered_segments)
    })
    .await
    .map_err(|e| RecoveryError::InvalidBackup(format!("Segment merge task failed: {e}")))??;

    info!(
        "Atomically hydrating local recovery tables ({} files, {} placements, {} segments)...",
        payload.files.len(),
        payload.placements.len(),
        total_segments
    );
    let restored_capsule_hash = winner_header.canonical_hash();
    let missing_parts = u32::try_from(unreadable).unwrap_or(u32::MAX);
    run_db_blocking(|| {
        // Backups made before the index was found are not in it and still have to be published.
        let has_new_backups = !metadata.list_files()?.is_empty();
        // Mark an incomplete catalog before filling it, so a crash in between cannot leave
        // partial data that looks complete.
        if missing_parts > 0 {
            metadata.set_missing_recovery_parts(missing_parts)?;
        }
        metadata.hydrate_recovery_capsule_with_segments(
            &payload,
            &ledgers,
            Some(&root_body),
            Some(restored_capsule_hash),
        )?;
        if missing_parts == 0 {
            metadata.set_missing_recovery_parts(0)?;
        }
        if let Err(err) = metadata.set_capsule_dirty(has_new_backups || publish_again) {
            warn!(error = %err, "Failed updating capsule dirty flag after hydration");
        }
        Ok::<_, RecoveryError>(())
    })?;
    if missing_parts == 0 {
        info!("Clean-machine disaster recovery successfully completed!");
    } else {
        warn!(
            missing_parts,
            total_segments, "Clean-machine disaster recovery completed with an incomplete catalog"
        );
    }

    Ok((winner_header, payload, discovery_summary))
}
