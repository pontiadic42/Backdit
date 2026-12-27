//! Source-bound file upload and placement-journal resume.
use crate::controller::{Controller, ControllerError, placements::OwnerPlacementIntent};
use crate::{
    config::{NetworkMode, TOTAL_SHARDS},
    metadata::{
        BackupIntent, BackupPolicy, FileManifest, JournalKind, JournalState, MetadataDb,
        MetadataError, PlacementHost, PlacementState, TransferDirection, TransferProgress,
        TransferStatus,
    },
    network::protocol::HostEndpoint,
    vault::{self, ChunkManifest, Shard},
    workers::PlacementCpu,
};
use futures::{StreamExt, stream};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use uuid::Uuid;

mod distribute;
mod progress;
mod resume;

pub(super) struct UploadDriver {
    pub(super) active: Arc<std::sync::Mutex<HashSet<Uuid>>>,
    pub(super) cancellations:
        Arc<std::sync::Mutex<std::collections::HashMap<Uuid, tokio_util::sync::CancellationToken>>>,
    pub(super) live_progress:
        Arc<std::sync::Mutex<std::collections::HashMap<Uuid, Arc<std::sync::atomic::AtomicU64>>>>,
    pub(super) id: Uuid,
}
impl Drop for UploadDriver {
    fn drop(&mut self) {
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
        self.cancellations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
        self.live_progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

pub(super) fn pause_message_for_error(
    error: &ControllerError,
    has_retained_source: bool,
) -> String {
    use crate::network::{NetworkError, protocol::RemoteError};
    match error {
        ControllerError::InsufficientCredit { .. }
        | ControllerError::Network(
            NetworkError::InsufficientCredit(_)
            | NetworkError::PlacementRejected(RemoteError::InsufficientCredit),
        ) => "Paused: insufficient storage credit on peers. Contribute storage or adjust quotas, then resume."
            .into(),
        ControllerError::Network(
            NetworkError::QuotaExceeded
            | NetworkError::PlacementRejected(
                RemoteError::QuotaExceeded | RemoteError::BootstrapOnly,
            ),
        ) => "Paused: remote hosts reached quota or trial limits; resume once capacity opens."
            .into(),
        ControllerError::InsufficientPeersWithBreakdown {
            have,
            connected,
            breakdown,
            ..
        } => format!(
            "Paused: not enough eligible storage peers connected ({have} eligible of {connected} connected: {breakdown}); resume once peers are available."
        ),
        ControllerError::InsufficientPeers { .. }
        | ControllerError::Network(NetworkError::NoProviders) => {
            "Paused: not enough eligible storage peers connected; resume once peers are available."
                .into()
        }
        other => {
            if has_retained_source {
                format!("Paused: {other}")
            } else {
                format!("Paused: {other} (re-select the original source to resume)")
            }
        }
    }
}
/// Longest stored name in bytes. Pack indexes and restore destinations use the same limit.
pub(crate) const MAX_STORED_NAME_BYTES: usize = 255;

/// Shorten `name` to `max_bytes` on a character boundary, keeping its extension when it fits.
pub(crate) fn truncate_filename(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_string();
    }
    let extension = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{e}"))
        .filter(|e| e.len() < max_bytes)
        .unwrap_or_default();
    let mut end = max_bytes - extension.len();
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{extension}", &name[..end])
}

impl Controller {
    pub async fn upload_file(&self, path: PathBuf) -> Result<Uuid, ControllerError> {
        self.upload_source_internal(path, None, self.default_stripe_profile(), None, None, true)
            .await
    }
    pub async fn upload_file_with_name(
        &self,
        path: PathBuf,
        name: Option<String>,
    ) -> Result<Uuid, ControllerError> {
        self.upload_file_with_profile(path, name, self.default_stripe_profile())
            .await
    }

    /// Select a supported profile for a new backup; resume always uses its saved intent.
    pub async fn upload_file_with_profile(
        &self,
        path: PathBuf,
        name: Option<String>,
        profile: crate::metadata::StripeProfile,
    ) -> Result<Uuid, ControllerError> {
        self.upload_source(path, name, profile, None).await
    }

    /// Upload a persistent local source file directly from disk (zero staging copy)
    /// and record its strictly local-only path for zero-WAN-download stripe repair.
    pub async fn upload_local_file_with_profile(
        &self,
        path: PathBuf,
        name: Option<String>,
        profile: crate::metadata::StripeProfile,
        target_file_id: Option<Uuid>,
    ) -> Result<Uuid, ControllerError> {
        self.upload_source_internal(path, name, profile, None, target_file_id, true)
            .await
    }

    /// Like [`Self::upload_local_file_with_profile`], but records the transfer under
    /// `transfer_id` so the caller can follow exactly this upload.
    pub async fn upload_local_file_as_transfer(
        &self,
        transfer_id: Uuid,
        path: PathBuf,
        name: Option<String>,
        profile: crate::metadata::StripeProfile,
        target_file_id: Option<Uuid>,
    ) -> Result<Uuid, ControllerError> {
        self.upload_source_as_transfer(transfer_id, path, name, profile, None, target_file_id, true)
            .await
    }

    pub(crate) async fn upload_pack_file(
        &self,
        path: PathBuf,
        pack: crate::packs::PackRecord,
    ) -> Result<Uuid, ControllerError> {
        self.upload_source(
            path,
            Some(format!("{} files", pack.member_ids.len())),
            crate::metadata::StripeProfile::default(),
            Some(pack),
        )
        .await
    }

    /// Add a failed entry to the transfer list for work that never became a resumable upload.
    pub(crate) async fn record_failed_upload(
        &self,
        path: &Path,
        error: String,
    ) -> Result<(), ControllerError> {
        let now = crate::common::time::unix_timestamp()?;
        let name = path.file_name().unwrap_or(path.as_os_str());
        let transfer = TransferProgress {
            id: Uuid::new_v4(),
            file_id: None,
            direction: TransferDirection::Upload,
            status: TransferStatus::Failed,
            file_name: truncate_filename(&name.to_string_lossy(), 150),
            file_size: 0,
            total_chunks: 0,
            chunks_completed: 0,
            bytes_transferred: 0,
            started_at: now,
            updated_at: now,
            error: Some(error),
            source_path: None,
            nonce: None,
            content_hash: None,
        };
        self.metadata_work(move |db| db.put_transfer(&transfer))
            .await
    }

    pub async fn overwrite_file(
        &self,
        file_id: Uuid,
        path: PathBuf,
        name: Option<String>,
        profile: crate::metadata::StripeProfile,
    ) -> Result<Uuid, ControllerError> {
        self.upload_source_internal(path, name, profile, None, Some(file_id), false)
            .await
    }
    async fn upload_source(
        &self,
        path: PathBuf,
        name: Option<String>,
        profile: crate::metadata::StripeProfile,
        pack: Option<crate::packs::PackRecord>,
    ) -> Result<Uuid, ControllerError> {
        self.upload_source_internal(path, name, profile, pack, None, false)
            .await
    }
    async fn upload_source_internal(
        &self,
        path: PathBuf,
        name: Option<String>,
        profile: crate::metadata::StripeProfile,
        pack: Option<crate::packs::PackRecord>,
        target_file_id: Option<Uuid>,
        persist_local_source: bool,
    ) -> Result<Uuid, ControllerError> {
        self.upload_source_as_transfer(
            Uuid::new_v4(),
            path,
            name,
            profile,
            pack,
            target_file_id,
            persist_local_source,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_source_as_transfer(
        &self,
        transfer_id: Uuid,
        path: PathBuf,
        name: Option<String>,
        profile: crate::metadata::StripeProfile,
        pack: Option<crate::packs::PackRecord>,
        target_file_id: Option<Uuid>,
        persist_local_source: bool,
    ) -> Result<Uuid, ControllerError> {
        profile.validate()?;
        self.check_transfer_running()?;
        let path = self
            .workers
            .spawn_blocking(move || std::fs::canonicalize(path))
            .await
            .map_err(|_| ControllerError::Internal("Source path worker failed".into()))??;
        let fingerprint = self.fingerprint_source(path.clone()).await?;
        let size = fingerprint.size;
        let initial_hash = pack.as_ref().map(|p| p.source_hash).unwrap_or([0u8; 32]);
        let config = self.config.active();
        let policy = if config.network.mode == NetworkMode::FriendsOnly
            && config.network.allow_degraded_backups
        {
            BackupPolicy::DegradedPrivate
        } else if config.network.mode == NetworkMode::Open
            && config.network.allow_degraded_open_mesh
        {
            let connected = self.network.get_connected_peers().await.unwrap_or_default();
            if connected.len() < crate::config::TOTAL_SHARDS {
                BackupPolicy::DegradedAlpha
            } else {
                BackupPolicy::IndependentHosts
            }
        } else {
            BackupPolicy::IndependentHosts
        };
        let now = crate::common::time::unix_timestamp()?;
        let file_id = target_file_id
            .unwrap_or_else(|| pack.as_ref().map(|p| p.id).unwrap_or_else(Uuid::new_v4));
        let backup = BackupIntent {
            file_id,
            file_version_id: pack
                .as_ref()
                .map(|p| p.pack_version)
                .unwrap_or_else(Uuid::new_v4),
            owner_account_id: self.owner_transfers.account_id(),
            source_size: size,
            source_hash: initial_hash,
            nonce: rand::random(),
            profile,
            policy,
            created_at: now,
        };
        backup.validate()?;
        let mut transfer = TransferProgress {
            id: transfer_id,
            file_id: Some(backup.file_id),
            direction: TransferDirection::Upload,
            status: TransferStatus::InProgress,
            file_name: truncate_filename(
                &name.unwrap_or_else(|| {
                    path.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                }),
                MAX_STORED_NAME_BYTES,
            ),
            file_size: size,
            total_chunks: profile.stripe_count(size)?,
            chunks_completed: 0,
            bytes_transferred: 0,
            started_at: now,
            updated_at: now,
            error: None,
            source_path: Some(path.to_string_lossy().into_owned()),
            nonce: Some(backup.nonce),
            content_hash: pack.as_ref().map(|p| p.source_hash),
        };
        let _driver = self.upload_driver(transfer.id)?;
        if target_file_id.is_some() {
            self.discard_stale_overwrite(file_id).await?;
        }
        let intent = backup.clone();
        let progress = transfer.clone();
        let fp = fingerprint.clone();
        self.metadata_work(move |db| {
            db.begin_backup_with_pack(&intent, &progress, pack.as_ref())?;
            db.set_backup_source_fingerprint(intent.file_id, intent.file_version_id, &fp)
        })
        .await?;
        self.drive_upload(&path, &backup, &mut transfer, persist_local_source)
            .await
    }

    /// Clear an unfinished overwrite of `file` so a new one can start. The last completed
    /// version is untouched, and an overwrite that is still running is left alone.
    async fn discard_stale_overwrite(&self, file: Uuid) -> Result<(), ControllerError> {
        let (pending, transfer) = self
            .metadata_work(move |db| {
                let Some(pending) = db.get_pending_backup_intent(file)? else {
                    return Ok((None, None));
                };
                let transfer = db.list_all_transfers()?.into_iter().find(|t| {
                    t.direction == TransferDirection::Upload
                        && t.file_id == Some(file)
                        && t.nonce == Some(pending.nonce)
                });
                Ok((Some(pending), transfer))
            })
            .await?;
        let Some(pending) = pending else {
            return Ok(());
        };
        // Dismissing a failed transfer removes its row but not the staged intent.
        let _driver = match &transfer {
            Some(transfer) => Some(self.upload_driver(transfer.id)?),
            None => None,
        };
        self.discard_pending_overwrite(&pending).await?;
        if let Some(transfer) = transfer {
            self.metadata_work(move |db| db.delete_transfer(&transfer.id))
                .await?;
        }
        Ok(())
    }

    async fn discard_pending_overwrite(
        &self,
        pending: &BackupIntent,
    ) -> Result<(), ControllerError> {
        self.retire_backup_intent_placements(pending, false).await?;
        let (file, version) = (pending.file_id, pending.file_version_id);
        let chunks = pending.profile.stripe_count(pending.source_size)?;
        self.metadata_work(move |db| db.clear_pending_backup_intent(file, version, chunks))
            .await
    }

    pub async fn resume_upload(&self, id: Uuid) -> Result<Uuid, ControllerError> {
        let transfer = self
            .metadata_work(move |db| db.get_transfer(&id))
            .await?
            .ok_or_else(|| MetadataError::InvalidRecord("Upload transfer is missing".into()))?;
        let mut source = match transfer.source_path {
            Some(path) => self
                .upload_sources
                .acquire(Path::new(&path))
                .await
                .map_err(|error| {
                    if error.kind() == std::io::ErrorKind::WouldBlock {
                        ControllerError::TransferBusy
                    } else {
                        error.into()
                    }
                })?,
            None => None,
        };
        let result = self.resume_upload_source(id).await;
        if let Some(source) = source.as_mut()
            && let Err(error) = source.settle().await
        {
            tracing::warn!(%error, "Owner source retained after uncertain cleanup");
        }
        result
    }

    /// Delete the staged copy of an upload that no longer has a transfer, freeing its slot.
    async fn release_cancelled_source(&self, path: &Path) {
        for _ in 0..40 {
            match self.upload_sources.acquire(path).await {
                Ok(Some(mut source)) => {
                    if let Err(error) = source.settle().await {
                        tracing::warn!(%error, "Owner source retained after uncertain cleanup");
                    }
                    return;
                }
                Ok(None) => return,
                // The cancelled upload is still letting go of its source.
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(error) => {
                    tracing::warn!(%error, "Could not release the cancelled upload source");
                    return;
                }
            }
        }
    }

    async fn resume_upload_source(&self, id: Uuid) -> Result<Uuid, ControllerError> {
        self.check_transfer_running()?;
        let _driver = self.upload_driver(id)?;
        let mut transfer = self
            .metadata_work(move |db| {
                db.get_transfer(&id)?.ok_or_else(|| {
                    MetadataError::InvalidRecord("Upload transfer is missing".into())
                })
            })
            .await?;
        if transfer.direction != TransferDirection::Upload
            || !matches!(
                transfer.status,
                TransferStatus::InProgress | TransferStatus::Paused
            )
        {
            return Err(ControllerError::Internal(
                "Transfer cannot be resumed".into(),
            ));
        }
        let file = transfer
            .file_id
            .ok_or_else(|| ControllerError::Internal("Upload has no file identity".into()))?;
        let backup = self
            .metadata_work(move |db| {
                if let Some(pending) = db.get_pending_backup_intent(file)? {
                    return Ok(pending);
                }
                db.get_backup_intent(file)?
                    .ok_or_else(|| MetadataError::InvalidRecord("Backup intent is missing".into()))
            })
            .await?;
        let hash_matches = if backup.source_hash == [0u8; 32] {
            transfer.content_hash.is_none()
        } else {
            transfer.content_hash == Some(backup.source_hash)
        };
        if backup.owner_account_id != self.owner_transfers.account_id()
            || transfer.nonce != Some(backup.nonce)
            || !hash_matches
            || transfer.file_size != backup.source_size
            || transfer.total_chunks != backup.profile.stripe_count(backup.source_size)?
        {
            return Err(ControllerError::Identity(
                "Upload differs from owner intent".into(),
            ));
        }
        let path = PathBuf::from(
            transfer
                .source_path
                .as_ref()
                .ok_or_else(|| ControllerError::Internal("Upload has no source path".into()))?,
        );
        let current_fp = match self.fingerprint_source(path.clone()).await {
            Ok(res) => res,
            Err(ControllerError::Io(ref err)) if err.kind() == std::io::ErrorKind::NotFound => {
                // A missing folder usually means an unplugged drive or network share, so the
                // upload stays resumable. Only a file gone from its folder is lost.
                let folder = path.parent().map(Path::to_path_buf);
                let folder_missing = match folder {
                    Some(folder) => !tokio::fs::try_exists(folder).await.unwrap_or(false),
                    None => false,
                };
                if folder_missing {
                    transfer.status = TransferStatus::Paused;
                    transfer.error = Some(
                        "Paused: the folder of the original file is not available. If it is on a removable or network drive, reconnect it."
                            .into(),
                    );
                } else {
                    transfer.status = TransferStatus::Failed;
                    transfer.error = Some("Local source file no longer exists".into());
                }
                transfer.updated_at = crate::common::time::unix_timestamp().unwrap_or(0);
                let failed = transfer.clone();
                let _ = self.metadata_work(move |db| db.put_transfer(&failed)).await;
                return Err(ControllerError::FileNotFound { path });
            }
            Err(err) => return Err(err),
        };
        if current_fp.size != backup.source_size {
            return Err(self.pause_changed_source(transfer).await);
        }
        let saved_fp = self
            .metadata_work(move |db| db.get_backup_source_fingerprint(file, backup.file_version_id))
            .await?;
        if let Some(expected_fp) = saved_fp
            && (current_fp.size != expected_fp.size
                || current_fp.modified_unix_nanos != expected_fp.modified_unix_nanos
                || current_fp.boundary_hash != expected_fp.boundary_hash)
        {
            return Err(self.pause_changed_source(transfer).await);
        }
        transfer.status = TransferStatus::InProgress;
        transfer.error = None;
        let persist_local_source = !self.upload_sources.is_staged_path(&path).await;
        self.drive_upload(&path, &backup, &mut transfer, persist_local_source)
            .await
    }

    /// Say why the upload cannot resume, instead of leaving it "in progress" forever.
    async fn pause_changed_source(&self, mut transfer: TransferProgress) -> ControllerError {
        transfer.status = TransferStatus::Paused;
        transfer.error = Some(
            "Paused: the file changed after this backup started. Cancel this transfer and back up the file again."
                .into(),
        );
        if let Err(error) = self
            .metadata_work(move |db| db.put_transfer(&transfer))
            .await
        {
            tracing::warn!(%error, "Could not record a paused upload");
        }
        ControllerError::FileModified
    }

    fn upload_driver(&self, id: Uuid) -> Result<UploadDriver, ControllerError> {
        if !self
            .active_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id)
        {
            return Err(ControllerError::TransferBusy);
        }
        self.upload_cancellations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tokio_util::sync::CancellationToken::new());
        self.live_upload_progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, Arc::new(std::sync::atomic::AtomicU64::new(0)));
        Ok(UploadDriver {
            active: self.active_uploads.clone(),
            cancellations: self.upload_cancellations.clone(),
            live_progress: self.live_upload_progress.clone(),
            id,
        })
    }

    fn check_upload_running(&self, id: Uuid) -> Result<(), ControllerError> {
        self.check_transfer_running()?;
        let cancelled = self
            .upload_cancellations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .is_some_and(|token| token.is_cancelled());
        if cancelled {
            return Err(ControllerError::TransferCancelled);
        }
        Ok(())
    }

    /// Cancel an active or paused transfer and clean up any partial remote shards for uploads.
    pub async fn cancel_transfer(&self, id: Uuid) -> Result<(), ControllerError> {
        let transfer = self
            .metadata_work(move |db| db.get_transfer(&id))
            .await?
            .ok_or_else(|| ControllerError::FileNotFound {
                path: PathBuf::new(),
            })?;
        if transfer.status == TransferStatus::Completed {
            self.metadata_work(move |db| db.delete_transfer(&id))
                .await?;
            return Ok(());
        }

        if transfer.direction == TransferDirection::Upload
            && transfer.status == TransferStatus::InProgress
        {
            let signalled = {
                let guard = self
                    .upload_cancellations
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(token) = guard.get(&id) {
                    token.cancel();
                    true
                } else {
                    false
                }
            };
            if signalled {
                for _ in 0..80 {
                    let still_active = self
                        .active_uploads
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains(&id);
                    if !still_active {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }

        let _driver = self.upload_driver(id)?;
        let Some(latest) = self.metadata_work(move |db| db.get_transfer(&id)).await? else {
            return Ok(());
        };
        // Re-check after acquiring upload_driver: an in-progress upload may have committed
        // concurrently while we waited for its driver to exit. Never delete a completed file.
        if latest.status == TransferStatus::Completed {
            self.metadata_work(move |db| db.delete_transfer(&id))
                .await?;
            return Ok(());
        }
        if latest.direction == TransferDirection::Upload
            && let Some(file_id) = latest.file_id
        {
            let pending_overwrite = self
                .metadata_work(move |db| db.get_pending_backup_intent(file_id))
                .await?;
            if let Some(pending) = pending_overwrite {
                // Cancelling an in-progress or failed overwrite must only clean up the staged V2
                // shards and leave the committed V1 manifest, intent, and placements intact.
                self.discard_pending_overwrite(&pending).await?;
            } else if latest.status != TransferStatus::Failed {
                let (completed, has_intent) = self
                    .metadata_work(move |db| {
                        let completed = match db.get_file(&file_id) {
                            Ok(_) => true,
                            Err(MetadataError::FileNotFound(_)) => false,
                            Err(err) => return Err(err),
                        };
                        Ok((completed, db.get_backup_intent(file_id)?.is_some()))
                    })
                    .await?;
                // The manifest is only published with the last piece, so a listed file is a
                // finished backup whatever this progress row says. Only the row may go.
                if !completed {
                    if has_intent {
                        self.delete_direct_file_from_network(file_id).await?;
                    }
                    self.invalidate_file_durability(file_id);
                    self.metadata_work(move |db| {
                        let _ = db.delete_file_health(&file_id);
                        match db.delete_file(&file_id) {
                            Ok(()) | Err(MetadataError::FileNotFound(_)) => Ok(()),
                            Err(err) => Err(err),
                        }
                    })
                    .await?;
                    self.mark_capsule_dirty();
                }
            }
        }
        self.metadata_work(move |db| db.delete_transfer(&id))
            .await?;
        if latest.direction == TransferDirection::Upload
            && let Some(path) = latest.source_path
        {
            self.release_cancelled_source(Path::new(&path)).await;
        }
        Ok(())
    }

    async fn drive_upload(
        &self,
        path: &Path,
        backup: &BackupIntent,
        transfer: &mut TransferProgress,
        persist_local_source: bool,
    ) -> Result<Uuid, ControllerError> {
        let result = self
            .upload_chunks(path, backup, transfer, persist_local_source)
            .await;
        match &result {
            Ok(_) | Err(ControllerError::TransferCancelled) => {}
            Err(error) => {
                transfer.status = TransferStatus::Paused;
                let has_retained_source = persist_local_source || transfer.source_path.is_some();
                transfer.error = Some(pause_message_for_error(error, has_retained_source));
                transfer.updated_at =
                    crate::common::time::unix_timestamp()?.max(transfer.updated_at);
                let progress = transfer.clone();
                self.metadata_work(move |db| db.put_transfer(&progress))
                    .await?;
            }
        }
        result
    }

    /// The policy is chosen from the number of connected peers, but connected peers can be
    /// full, out of credit, or relayed only. Apply the user's small-mesh setting here too.
    fn can_relax_host_policy(&self, backup: &BackupIntent, error: &ControllerError) -> bool {
        let config = self.config.active();
        backup.policy == BackupPolicy::IndependentHosts
            && config.network.mode == NetworkMode::Open
            && config.network.allow_degraded_open_mesh
            && match error {
                ControllerError::InsufficientPeers { have, .. }
                | ControllerError::InsufficientPeersWithBreakdown { have, .. } => *have > 0,
                ControllerError::InsufficientCredit { eligible, .. } => *eligible > 0,
                error => distribute::is_peer_failover_error(error),
            }
    }

    async fn upload_chunks(
        &self,
        path: &Path,
        backup: &BackupIntent,
        transfer: &mut TransferProgress,
        persist_local_source: bool,
    ) -> Result<Uuid, ControllerError> {
        let mut backup = backup.clone();
        let mut file = tokio::fs::File::open(path).await?;
        let (file_id, version_id) = (backup.file_id, backup.file_version_id);
        let fingerprint = self
            .metadata_work(move |db| db.get_backup_source_fingerprint(file_id, version_id))
            .await?;
        let cpu = PlacementCpu::with_workers(self.workers.clone());
        let mut chunk = transfer.chunks_completed.min(transfer.total_chunks);
        let resume_offset = (chunk as u64)
            .saturating_mul(backup.profile.stripe_bytes as u64)
            .min(backup.source_size);
        let mut total = resume_offset;
        if resume_offset > 0 {
            file.seek(std::io::SeekFrom::Start(resume_offset)).await?;
        }
        let mut verified_pool: Vec<crate::network::protocol::HostEndpoint> = Vec::new();

        let live_counter = self
            .live_upload_progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&transfer.id)
            .cloned();
        if let Some(ref counter) = live_counter {
            counter.fetch_max(
                transfer.bytes_transferred.min(backup.source_size),
                std::sync::atomic::Ordering::Release,
            );
        }

        while chunk < transfer.total_chunks {
            self.check_upload_running(transfer.id)?;
            // Admission includes read/CPU/RPC buffers and survives waiter cancellation.
            // Release it between stripes so a long upload cannot monopolize the budget.
            let committed_before_stripe = total;
            let source_length = backup
                .source_size
                .saturating_sub(total)
                .min(backup.profile.stripe_bytes as u64);
            let permit = self.acquire_stripe(backup.profile, source_length).await?;
            let allocation_lease = permit.clone();
            let (mut buffer, _allocation_lease) = cpu
                .run(move || (vec![0; source_length as usize], allocation_lease))
                .await?;
            let mut length = 0;
            while length < buffer.len() {
                let count = file.read(&mut buffer[length..]).await?;
                if count == 0 {
                    break;
                }
                length += count;
            }
            // A same-size rewrite would otherwise mix old and new stripes in one backup.
            if let Some(expected) = &fingerprint {
                let meta = file.metadata().await?;
                if meta.len() != expected.size
                    || crate::metadata::SourceFingerprint::modified_unix_nanos(&meta)
                        != expected.modified_unix_nanos
                {
                    return Err(ControllerError::FileModified);
                }
            }
            if length == 0 {
                break;
            }
            total += length as u64;
            if chunk >= transfer.total_chunks || total > backup.source_size {
                return Err(ControllerError::FileModified);
            }

            let key = self.encryption_key;
            let nonce = backup.nonce;
            let stripe_ctx = vault::StripeContext::new(
                backup.owner_account_id,
                backup.file_id,
                backup.file_version_id,
                chunk,
            );
            let (stripe_hash, (manifest, shards)) = cpu
                .run(move || -> Result<([u8; 32], (ChunkManifest, Vec<Shard>)), vault::VaultError> {
                    let stripe_hash: [u8; 32] = Sha256::digest(&buffer[..length]).into();
                    let processed =
                        vault::process_chunk(&buffer[..length], &key, &nonce, &stripe_ctx)?;
                    Ok((stripe_hash, processed))
                })
                .await??;

            let id = backup.file_id;
            let hashes = manifest.shard_hashes.clone();
            let data_len = manifest.data_len;
            self.check_upload_running(transfer.id)?;
            self.metadata_work(move |db| db.prepare_backup_chunk(id, chunk, &hashes, data_len))
                .await?;
            let shard_sizes: Vec<u64> = shards.iter().map(|s| s.data.len() as u64).collect();
            let stripe_progress = live_counter.as_ref().map(|counter| {
                progress::StripeProgressTracker::new(
                    committed_before_stripe,
                    length as u64,
                    backup.source_size,
                    shard_sizes,
                    Arc::clone(counter),
                )
            });
            let successful = self
                .distribute_shards(
                    shards,
                    &manifest,
                    &backup,
                    permit.clone(),
                    &mut verified_pool,
                    stripe_progress.as_ref(),
                )
                .await;
            let successful = match successful {
                Err(error) if self.can_relax_host_policy(&backup, &error) => {
                    tracing::warn!(
                        file_id = %id,
                        %error,
                        "Too few eligible hosts for independent placement; continuing with fewer"
                    );
                    let version = backup.file_version_id;
                    self.metadata_work(move |db| db.relax_unfinished_backup_policy(id, version))
                        .await?;
                    backup.policy = BackupPolicy::DegradedAlpha;
                    // Placements already made for this stripe are found again by shard index.
                    total = committed_before_stripe;
                    file.seek(std::io::SeekFrom::Start(total)).await?;
                    continue;
                }
                result => result?,
            };
            self.check_upload_running(transfer.id)?;
            if successful < TOTAL_SHARDS {
                return Err(ControllerError::UploadFailed {
                    successful,
                    total: TOTAL_SHARDS,
                });
            }

            if let Some(ref tracker) = stripe_progress {
                tracker.on_stripe_committed();
            }
            transfer.chunks_completed = chunk + 1;
            transfer.bytes_transferred = total;
            transfer.updated_at = crate::common::time::unix_timestamp()?.max(transfer.updated_at);
            let progress = transfer.clone();
            let version_id = backup.file_version_id;
            self.metadata_work(move |db| {
                db.record_backup_stripe_commit(id, version_id, chunk, stripe_hash, &progress)
            })
            .await?;
            chunk += 1;
        }
        let stripe_hashes = if transfer.total_chunks == 0 {
            Vec::new()
        } else {
            let id = backup.file_id;
            let version_id = backup.file_version_id;
            let total_chunks = transfer.total_chunks;
            self.metadata_work(move |db| db.list_backup_stripe_hashes(id, version_id, total_chunks))
                .await?
        };
        let actual = vault::compute_stripe_root_hash(total, &stripe_hashes);
        if total != backup.source_size
            || file.metadata().await?.len() != backup.source_size
            || (backup.source_hash != [0u8; 32] && actual != backup.source_hash)
            || chunk != transfer.total_chunks
        {
            return Err(ControllerError::FileModified);
        }
        let id = backup.file_id;
        let pack = self.metadata_work(move |db| db.get_pack(id)).await?;
        let storage = if pack.is_some() {
            crate::metadata::FileStorage::PackData
        } else {
            crate::metadata::FileStorage::Direct
        };
        let file_manifest = FileManifest {
            storage,
            profile: backup.profile,
            id,
            name: transfer.file_name.clone(),
            size: total,
            content_hash: actual,
            nonce: backup.nonce,
            merkle_root: [0u8; 32],
            created_at: backup.created_at,
            expires_at: None,
        };

        transfer.status = TransferStatus::Completed;
        transfer.bytes_transferred = total;
        transfer.content_hash = Some(actual);
        transfer.error = None;
        transfer.updated_at = crate::common::time::unix_timestamp()?.max(transfer.updated_at);
        let progress = transfer.clone();
        let members = if let Some(pack) = pack {
            let root = self.pack_index_key.clone();
            let owner = self.owner_transfers.account_id();
            let data = file_manifest.clone();
            Some(
                self.workers
                    .spawn_blocking(move || pack.open(owner, &root)?.manifests(&data))
                    .await
                    .map_err(|_| {
                        ControllerError::Internal("Pack publication worker failed".into())
                    })??,
            )
        } else {
            None
        };
        let has_pack = members.is_some();
        let superseded = self
            .metadata_work({
                let fm = file_manifest.clone();
                let prog = progress.clone();
                let mem = members.clone();
                move |db| {
                    db.finish_backup_with_pack_returning_superseded(&fm, &prog, mem.as_deref())
                }
            })
            .await?;
        if let Some(old_intent) = superseded
            && let Err(err) = self
                .retire_backup_intent_placements(&old_intent, false)
                .await
        {
            tracing::warn!(
                file_id = %id,
                old_version = %old_intent.file_version_id,
                error = %err,
                "Failed retiring superseded overwrite placements; background delete reaper will retry"
            );
        }
        if !has_pack {
            let local_path_to_save = persist_local_source.then(|| path.to_path_buf());
            let recorded = self
                .metadata_work(move |db| {
                    // Never leave the path of an older version behind.
                    db.delete_local_source_path(&id)?;
                    match local_path_to_save {
                        Some(local_path) => db.set_local_source_path(&id, &local_path),
                        None => Ok(()),
                    }
                })
                .await;
            // The backup is already published. An error here would mark it as paused.
            if let Err(error) = recorded {
                tracing::warn!(file_id = %id, %error, "Could not record the local source for repairs");
            }
        }
        self.mark_capsule_dirty();
        Ok(id)
    }
}

#[cfg(test)]
mod name_tests {
    use super::*;

    #[test]
    fn truncate_filename_limits_bytes_and_keeps_the_extension() {
        let fits = format!("{}.txt", "a".repeat(251));
        assert_eq!(truncate_filename(&fits, MAX_STORED_NAME_BYTES), fits);
        for base in ["a", "é", "界", "🙂"] {
            let long = format!("{}.txt", base.repeat(300));
            let short = truncate_filename(&long, MAX_STORED_NAME_BYTES);
            assert!(short.len() <= MAX_STORED_NAME_BYTES && short.len() > 250);
            assert!(short.ends_with(&format!("{base}.txt")));
        }
        let odd = format!("a.{}", "b".repeat(300));
        assert_eq!(truncate_filename(&odd, 255), odd[..255]);
    }
}
