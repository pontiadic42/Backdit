//! Fallback for publishing when hosts refuse the segments of the recovery index.
//!
//! Segments need storage credit and 14 hosts, like files. The root needs neither, so whatever is
//! missing from the published segments is put into the root itself, as long as it fits.

use super::publish::{build_root_body, own_recovery_segments, refuse_to_replace_newer_index};
use super::*;
use crate::recovery::segment::{
    DEFAULT_CAPSULE_SEGMENT_TARGET_BYTES, partition_payload_into_segments, seal_inline_root_capsule,
};

/// An unchanged catalog is sent again only after this long, for hosts that joined since.
const INLINE_REFRESH_SECS: u64 = 24 * 60 * 60;

/// With fewer copies than this, the next attempt sends the root again.
const MIN_COPIES: usize = 3;

pub(super) async fn publish_inline_root(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    clients: Option<&PlacementClientPool>,
    target_hosts: &[PeerId],
    replace_newer_index: bool,
) -> Result<u64, RecoveryError> {
    let mut state = run_db_blocking(|| metadata.load_local_recovery_state())?;
    let has_segments = state.published_root.is_some() && !state.active_segments.is_empty();
    let (generation, catalog) = run_db_blocking(|| {
        if has_segments {
            let delta = metadata.build_recovery_delta_with_gen()?;
            return Ok::<_, RecoveryError>(delta);
        }
        let (generation, payload, ledgers) = metadata.export_recovery_snapshot_with_gen()?;
        let mut parts = partition_payload_into_segments(
            &payload,
            &ledgers,
            DEFAULT_CAPSULE_SEGMENT_TARGET_BYTES,
        )?;
        let whole = if parts.len() == 1 { parts.pop() } else { None };
        Ok(whole.map(|whole| (generation, whole)))
    })?
    .ok_or_else(|| {
        RecoveryError::InvalidBackup("No single catalog part to put into the root".into())
    })?;

    let now = current_time().map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;
    if let Some((published, at)) = run_db_blocking(|| metadata.inline_index_published())?
        && published == generation
        && now.abs_diff(at) < INLINE_REFRESH_SECS
    {
        return Ok(state.last_published_sequence);
    }

    let previous = (
        state.last_published_sequence,
        state.last_published_capsule_hash,
    );
    let persisted = run_db_blocking(|| metadata.last_published_capsule_seq()).unwrap_or(0);
    let sequence = next_capsule_sequence(previous.0.max(persisted));
    let body = build_root_body(
        identity.account().account_id(),
        sequence,
        now,
        if has_segments {
            &state.active_segments
        } else {
            &[]
        },
    )?;
    let (chain_sequence, chain_hash) = match previous {
        (seq, Some(hash)) if seq > 0 && hash != [0; 32] => (seq, hash),
        _ => (0, [0; 32]),
    };
    let account = identity.account().clone();
    let root = tokio::task::spawn_blocking(move || {
        seal_inline_root_capsule(
            &body,
            &catalog,
            &account,
            sequence,
            chain_sequence,
            chain_hash,
        )
    })
    .await
    .map_err(|e| RecoveryError::InvalidBackup(format!("Root capsule seal task failed: {e}")))??;

    let owned_pool;
    let pool = match clients {
        Some(pool) => pool,
        None => {
            owned_pool = ephemeral_pool(identity, network);
            &owned_pool
        }
    };
    let cursor = ReplicaCandidateCursor::discover_initial(
        identity,
        metadata,
        network,
        pool,
        target_hosts,
        MAX_CAPSULE_REPLICAS,
    )
    .await;

    if !replace_newer_index {
        let own_segments = own_recovery_segments(metadata, &state)?;
        refuse_to_replace_newer_index(
            identity,
            metadata,
            network,
            pool,
            &cursor,
            previous.0.max(persisted),
            &own_segments,
        )
        .await?;
    }

    // Hosts may keep the root even if this app stops now, so remember its sequence first. The
    // catalog stays marked as changed: segments are tried again the next time.
    state.last_published_sequence = sequence;
    state.last_published_capsule_hash = Some(root.header.canonical_hash());
    run_db_blocking(|| metadata.commit_recovery_publish(&mut state, None))?;

    let locator = compute_capsule_locator(identity.account());
    let bytes: Arc<[u8]> = Arc::from(root.encode());
    let mut confirmed: HashMap<AccountId, Vec<u8>> = HashMap::new();
    let mut sending = stream::iter(cursor.replica_clients.into_iter().map(|client| {
        let bytes = Arc::clone(&bytes);
        async move {
            (
                client.endpoint(),
                client.store_capsule(locator, bytes).await,
            )
        }
    }))
    .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY);
    while let Some((host, result)) = sending.next().await {
        match result {
            Ok(_) => {
                confirmed.insert(host.account, host.peer.to_bytes());
            }
            Err(error) => debug!(peer = %host.peer, %error, "Host refused the recovery root"),
        }
        if confirmed.len() >= TARGET_CONFIRMED_REPLICAS {
            break;
        }
    }
    drop(sending);
    if confirmed.is_empty() {
        return Err(RecoveryError::CapsuleResolutionFailed);
    }
    if confirmed.len() >= MIN_COPIES {
        run_db_blocking(|| metadata.set_inline_index_published(generation, now))?;
    }
    let peers: Vec<Vec<u8>> = confirmed.into_values().collect();
    if let Err(err) = run_db_blocking(|| metadata.set_recovery_replicas(&peers)) {
        debug!(?err, "Failed persisting recovery replica list");
    }
    info!(
        sequence,
        replicas = peers.len(),
        "Published RecoveryRootCapsule with the catalog inside"
    );
    Ok(sequence)
}
