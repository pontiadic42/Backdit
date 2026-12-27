use super::discover::{
    DiscoveredRecoveryCapsule, poll_valid_capsule_replicas, summarize_discovered_replicas,
};
use super::*;
use crate::recovery::capsule::{RecoveryCapsuleHeader, RecoveryCapsulePayload};
use std::time::Duration;

/// How often, and how far apart, hosts are asked for a newer recovery index before the export
/// file is used without that check. A node that has just started needs a moment to connect.
const NEWER_INDEX_ATTEMPTS: u32 = 5;
const NEWER_INDEX_RETRY_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(1)
} else {
    Duration::from_secs(2)
};

/// Hydrates a clean machine's `MetadataDb` from an opened offline export file
/// ([`crate::recovery::RecoveryCapsule::open_export`]).
///
/// The first index published after this restore replaces the one on the hosts. So when hosts
/// have an index that is newer than the file, this fails instead of dropping the backups made
/// after the export, unless `options.allow_stale` is set. The returned summary describes the
/// index found on the hosts, and is `None` when no host could be asked.
pub async fn restore_from_export(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    (header, payload): &(RecoveryCapsuleHeader, RecoveryCapsulePayload),
    options: RecoveryRestoreOptions,
) -> Result<Option<DiscoveredRecoveryCapsule>, RecoveryError> {
    if header.owner_account_id != identity.account().account_id() {
        return Err(RecoveryError::InvalidBackup(
            "The export file belongs to another account than the one set up on this machine".into(),
        ));
    }
    if let Some(checkpoint) = options.checkpoint {
        checkpoint.verify_account(identity.account().account_id())?;
    }
    let floor = options
        .min_sequence_floor
        .unwrap_or(0)
        .max(options.checkpoint.map_or(0, |c| c.sequence));
    if header.sequence < floor && !options.allow_stale {
        return Err(RecoveryError::InvalidBackup(format!(
            "The export file (sequence {}) is older than the required sequence {floor}, so newer backups would be missing. Restore without the file, or pass --allow-stale-capsule to use it anyway",
            header.sequence
        )));
    }

    let on_hosts = find_index_on_hosts(identity, network).await;
    if let Some(index) = &on_hosts
        && index.capsule_sequence > header.sequence
        && !options.allow_stale
    {
        return Err(RecoveryError::InvalidBackup(format!(
            "Your hosts have a newer recovery index (sequence {}) than the export file (sequence {}), so newer backups would be missing. Restore without the file first. If that fails, pass --allow-stale-capsule to use the file anyway",
            index.capsule_sequence, header.sequence
        )));
    }

    run_db_blocking(|| metadata.hydrate_recovery_capsule(payload))?;
    Ok(on_hosts)
}

async fn find_index_on_hosts(
    identity: &IdentityBundle,
    network: &NetworkHandle,
) -> Option<DiscoveredRecoveryCapsule> {
    for attempt in 1..=NEWER_INDEX_ATTEMPTS {
        match poll_valid_capsule_replicas(identity, network, None, None).await {
            Ok(replicas) => return summarize_discovered_replicas(&replicas),
            Err(err) => debug!("Attempt {attempt} to find a recovery index on hosts: {err}"),
        }
        if attempt < NEWER_INDEX_ATTEMPTS {
            tokio::time::sleep(NEWER_INDEX_RETRY_DELAY).await;
        }
    }
    None
}

#[cfg(test)]
mod tests;
