//! Download operations for the Controller.

use std::path::{Path, PathBuf};

use indicatif::{ProgressBar, ProgressStyle};
use sha2::{Digest, Sha256};
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tracing::{info, warn};
use uuid::Uuid;

use crate::config::{NetworkMode, REPAIR_THRESHOLD, TOTAL_SHARDS};
use crate::metadata::{FileManifest, TransferDirection, TransferProgress, TransferStatus};
use crate::vault::{self, ChunkManifest, Shard};
use crate::workers::PlacementCpu;

use super::Controller;
use super::error::ControllerError;

/// Deletes the decrypted temp file of a restore unless it was moved into place.
struct PartialRestore(Option<PathBuf>);

impl PartialRestore {
    /// Move the finished file to `dest`; on failure the drop still deletes it.
    fn persist(mut self, dest: &Path, replace: bool) -> std::io::Result<()> {
        if let Some(path) = &self.0 {
            if replace {
                crate::common::fs::persist_temp_file(path, dest)?;
            } else {
                crate::common::fs::persist_new_file(path, dest)?;
            }
        }
        self.0 = None;
        Ok(())
    }
}

impl Drop for PartialRestore {
    fn drop(&mut self) {
        if let Some(path) = self.0.take()
            && let Err(error) = crate::common::fs::remove_file_resilient(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            warn!(path = %path.display(), %error, "Could not delete partial restore file");
        }
    }
}

/// Whether `path` has the name of a temp file created by `restore_to_file`.
fn is_partial_restore(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.rsplit_once(".partial."))
        .is_some_and(|(_, id)| Uuid::parse_str(id).is_ok())
}

impl Controller {
    /// Restores that were running when the app was killed cannot continue: delete their
    /// decrypted temp files and show them as failed. Call before any new restore starts.
    pub async fn clean_up_interrupted_restores(&self) -> Result<(), ControllerError> {
        self.metadata_work(|db| {
            for mut transfer in db.list_all_transfers()? {
                // A restore that ended by itself has no temp file left.
                let running = transfer.status == TransferStatus::InProgress;
                if transfer.direction != TransferDirection::Download
                    || (!running && transfer.source_path.is_none())
                {
                    continue;
                }
                if let Some(path) = transfer.source_path.take().map(PathBuf::from)
                    && is_partial_restore(&path)
                {
                    drop(PartialRestore(Some(path)));
                }
                if running {
                    transfer.status = TransferStatus::Failed;
                    transfer.error =
                        Some("The app stopped during this restore. Restore the file again.".into());
                }
                db.put_transfer(&transfer)?;
            }
            Ok(())
        })
        .await
    }
}

impl Controller {
    /// Download a file from the network, replacing any file at `output_path`.
    pub async fn download_file(
        &self,
        file_id: Uuid,
        output_path: PathBuf,
    ) -> Result<(), ControllerError> {
        self.download(file_id, output_path, true).await
    }

    /// Download a file from the network, but fail if anything exists at `output_path`,
    /// including a file that appeared while the download was running.
    pub async fn download_new_file(
        &self,
        file_id: Uuid,
        output_path: PathBuf,
    ) -> Result<(), ControllerError> {
        if tokio::fs::symlink_metadata(&output_path).await.is_ok() {
            return Err(crate::common::fs::already_exists(&output_path).into());
        }
        self.download(file_id, output_path, false).await
    }

    async fn download(
        &self,
        file_id: Uuid,
        output_path: PathBuf,
        replace: bool,
    ) -> Result<(), ControllerError> {
        // Load file manifest
        let file_manifest = self.db.get_file(&file_id)?;
        if file_manifest.storage == crate::metadata::FileStorage::PackData {
            return Err(ControllerError::Identity(
                "Physical pack is not a logical file".into(),
            ));
        }

        info!(
            "Downloading file '{}' ({} bytes)",
            file_manifest.name, file_manifest.size
        );

        // Calculate number of chunks
        let num_chunks = file_manifest
            .profile
            .stripe_count(file_manifest.storage.source_size(file_manifest.size))?;

        // Get current timestamp
        let now = crate::common::time::unix_timestamp()?;

        // Create transfer progress record for GUI tracking
        let transfer_id = Uuid::new_v4();
        let mut transfer = TransferProgress {
            id: transfer_id,
            file_id: Some(file_id),
            direction: TransferDirection::Download,
            status: TransferStatus::InProgress,
            file_name: file_manifest.name.clone(),
            file_size: file_manifest.size,
            total_chunks: num_chunks,
            chunks_completed: 0,
            bytes_transferred: 0,
            started_at: now,
            updated_at: now,
            error: None,
            source_path: None,
            nonce: None,
            content_hash: None,
        };
        let _ = self.db.put_transfer(&transfer);
        let _running = RunningDownload {
            db: self.db.clone(),
            id: transfer_id,
        };

        // Create progress bar
        let pb = ProgressBar::new(num_chunks as u64);
        let style = ProgressStyle::default_bar()
            .template(
                "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} chunks ({eta})",
            )
            .unwrap_or_else(|e| {
                warn!(error = %e, "Invalid progress bar template; using default style");
                ProgressStyle::default_bar()
            })
            .progress_chars("█▓▒░");
        pb.set_style(style);

        if let Err(e) = self
            .restore_to_file(
                &file_manifest,
                num_chunks,
                (&output_path, replace),
                &mut transfer,
                &pb,
            )
            .await
        {
            transfer.status = TransferStatus::Failed;
            transfer.source_path = None;
            transfer.error = Some(e.to_string());
            if let Ok(ts) = crate::common::time::unix_timestamp() {
                transfer.updated_at = ts;
            }
            let _ = self.db.put_transfer(&transfer);
            return Err(e);
        }

        // Mark transfer as complete
        transfer.status = TransferStatus::Completed;
        transfer.source_path = None;
        if let Ok(ts) = crate::common::time::unix_timestamp() {
            transfer.updated_at = ts;
        }
        let _ = self.db.put_transfer(&transfer);

        info!(
            "File '{}' downloaded successfully to {:?}",
            file_manifest.name, output_path
        );

        // Update health cache to reflect actual shard availability discovered during download
        // This catches degradation (e.g., peer offline) that wasn't yet detected by Sentinel
        if let Ok(health) = self.db.compute_file_health(&file_id) {
            let _ = self.db.put_file_health(&file_id, &health);

            // Log degraded status if not fully healthy
            if health.min_chunk_shards < TOTAL_SHARDS as u8 {
                warn!(
                    file_id = %file_id,
                    min_shards = health.min_chunk_shards,
                    total_shards = TOTAL_SHARDS,
                    "File '{}' is degraded, health cache updated",
                    file_manifest.name
                );
            }
        }

        Ok(())
    }

    /// Fetch, decrypt and verify every chunk, then move the finished file to `output_path`,
    /// replacing an existing file there only if `replace` is set.
    async fn restore_to_file(
        &self,
        file_manifest: &FileManifest,
        num_chunks: u32,
        (output_path, replace): (&Path, bool),
        transfer: &mut TransferProgress,
        pb: &ProgressBar,
    ) -> Result<(), ControllerError> {
        // Issue #31: Write to a sibling temp file and only rename into place
        // after hash verification succeeds, so users don't end up with a
        // truncated file at the final name.
        let parent = output_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        tokio::fs::create_dir_all(&parent).await.ok();

        let tmp_path = crate::common::fs::sibling_with_suffix(
            output_path,
            &format!(".partial.{}", Uuid::new_v4()),
        );

        // Recorded first, so the next start can delete the file if the app is killed.
        transfer.source_path = std::path::absolute(&tmp_path)
            .ok()
            .map(|path| path.to_string_lossy().into_owned());
        let _ = self.db.put_transfer(transfer);

        // Open temp output file (create_new to avoid clobbering an existing partial;
        // owner-only 0o600 on Unix so decrypted plaintext is never world-readable).
        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            open_opts.mode(0o600);
        }
        // Declared before the file handle so the handle closes first on every exit.
        let partial = PartialRestore(Some(tmp_path.clone()));
        let mut output_file = open_opts.open(&tmp_path).await?;
        let mut stripe_hashes: Vec<[u8; 32]> = Vec::with_capacity(num_chunks as usize);
        let cpu = PlacementCpu::with_workers(self.workers.clone());

        // Process each chunk
        for chunk_index in 0..num_chunks {
            let chunk_data = self
                .fetch_and_reconstruct_chunk(file_manifest, chunk_index)
                .await?;

            // The reconstructed stripe owns its memory lease. Keep both in the
            // CPU output if this waiter disappears while the large hash runs.
            let (stripe_hash, chunk_data) = cpu
                .run(move || {
                    let stripe_hash: [u8; 32] = Sha256::digest(&chunk_data).into();
                    (stripe_hash, chunk_data)
                })
                .await?;
            if !chunk_data.is_empty() {
                stripe_hashes.push(stripe_hash);
            }
            output_file.write_all(&chunk_data).await?;

            // Update transfer progress
            transfer.chunks_completed = chunk_index + 1;
            transfer.bytes_transferred += chunk_data.len() as u64;
            transfer.updated_at = crate::common::time::unix_timestamp()?;
            let _ = self.db.put_transfer(transfer);

            pb.inc(1);
        }

        pb.finish_with_message("Download complete!");

        // Flush + fsync the temp file before verification/rename.
        // (Verification uses the hasher; this is about file system durability.)
        output_file.flush().await?;
        output_file.sync_all().await?;
        drop(output_file);

        // Verify domain-separated stripe root hash
        let computed_hash = vault::compute_stripe_root_hash(file_manifest.size, &stripe_hashes);
        if computed_hash != file_manifest.content_hash {
            return Err(ControllerError::HashMismatch {
                context: format!("file download verification for '{}'", file_manifest.name),
            });
        }

        // Finalize: rename temp into place.
        // Use blocking std::fs for Windows-safe replacement semantics.
        let output_path = output_path.to_path_buf();
        tokio::task::spawn_blocking(move || partial.persist(&output_path, replace))
            .await
            .map_err(|e| {
                ControllerError::Internal(format!("download finalize task failed: {}", e))
            })??;

        Ok(())
    }

    /// Only receipt-bound owner-verified placements can enter reconstruction.
    pub(crate) async fn fetch_and_reconstruct_chunk(
        &self,
        manifest: &FileManifest,
        chunk: u32,
    ) -> Result<super::ReconstructedStripe, ControllerError> {
        if matches!(
            manifest.storage,
            crate::metadata::FileStorage::Packed { .. }
        ) {
            return self.fetch_pack_member(manifest, chunk).await;
        }
        let file = manifest.id;
        let backup = self
            .metadata_work(move |db| {
                db.get_backup_intent(file)?.ok_or_else(|| {
                    crate::metadata::MetadataError::InvalidRecord("Backup intent is missing".into())
                })
            })
            .await?;
        if backup.owner_account_id != self.owner_transfers.account_id()
            || backup.nonce != manifest.nonce
            || backup.source_hash != manifest.content_hash
            || backup.source_size != manifest.size
            || backup.profile != manifest.profile
        {
            return Err(ControllerError::Identity(
                "Restore differs from owner backup intent".into(),
            ));
        }
        let expected_length = backup.profile.stripe_length(backup.source_size, chunk)?;
        let permit = self
            .acquire_stripe(backup.profile, expected_length as u64)
            .await?;
        let hashes = self
            .metadata_work(move |db| db.get_shard_hashes_for_chunk(&file, chunk))
            .await?;
        let version = backup.file_version_id;
        let rows = self
            .metadata_work(move |db| db.placements_for_chunk(file, version, chunk as u64))
            .await?;
        let config = self.config.active();
        let friends: std::collections::HashSet<_> = config
            .network
            .friends
            .iter()
            .filter_map(|p| p.parse::<libp2p::PeerId>().ok())
            .collect();
        let banned: std::collections::HashSet<_> = config
            .network
            .banned_peers
            .iter()
            .filter_map(|p| p.parse::<libp2p::PeerId>().ok())
            .collect();
        let mut candidates = Vec::new();
        let mut ids = Vec::new();
        for (journal, row) in rows {
            if journal.state != crate::metadata::JournalState::Committed
                || row.state != crate::metadata::PlacementState::Committed
            {
                continue;
            }
            let index = row.shard_index as usize;
            if index >= hashes.len()
                || row.owner_account_id != backup.owner_account_id
                || row.source_hash != hashes[index]
            {
                return Err(ControllerError::Identity(
                    "Restore placement differs from chunk".into(),
                ));
            }
            let host = row
                .host
                .as_ref()
                .ok_or_else(|| ControllerError::Internal("Restore placement has no host".into()))?;
            let peer = libp2p::PeerId::from_bytes(&host.device_peer_id)
                .map_err(|_| ControllerError::Internal("Invalid restore route".into()))?;
            if !banned.contains(&peer)
                && (config.network.mode != NetworkMode::FriendsOnly || friends.contains(&peer))
            {
                candidates.push(super::retrieval::Candidate {
                    token: ids.len(),
                    piece: index,
                    host: crate::network::protocol::HostEndpoint {
                        account: host.account_id,
                        peer,
                    },
                    account: *host.account_id.as_bytes(),
                });
                ids.push(row.id);
            }
        }
        let mut available: Vec<Option<Shard>> = vec![None; TOTAL_SHARDS];
        let mut count = 0;
        for (index, hash) in hashes.iter().enumerate() {
            match self.shard_store.get(hash).await {
                Ok(Some(bytes)) => {
                    available[index] = Some(Shard {
                        chunk_index: chunk,
                        shard_index: index as u8,
                        data: bytes,
                    });
                    count += 1;
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(%error, index, "Owned cache read failed; trying verified remote placement")
                }
            }
        }
        let mut attempt = 0;
        while count < REPAIR_THRESHOLD && attempt < 3 {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            attempt += 1;

            let mut cur_candidates = Vec::new();
            let mut cur_ids = Vec::new();
            for (c, id) in candidates.iter().zip(ids.iter()) {
                if available[c.piece].is_none() {
                    let mut c_clone = c.clone();
                    c_clone.token = cur_ids.len();
                    cur_candidates.push(c_clone);
                    cur_ids.push(*id);
                }
            }
            if cur_candidates.is_empty() {
                break;
            }
            if let Ok(pieces) = self
                .retrieve_pieces(
                    cur_candidates,
                    cur_ids,
                    REPAIR_THRESHOLD - count,
                    chunk,
                    permit.clone(),
                    &hashes,
                )
                .await
            {
                for piece in pieces {
                    let index = piece.shard_index as usize;
                    if available[index].is_none() {
                        available[index] = Some(piece);
                        count += 1;
                    }
                }
            }
        }
        if count < REPAIR_THRESHOLD {
            return Err(ControllerError::DownloadFailed {
                chunk_index: chunk,
                fetched: count,
                needed: REPAIR_THRESHOLD,
            });
        }
        let chunk_manifest = ChunkManifest {
            chunk_index: chunk,
            shard_hashes: hashes,
            data_len: 0,
        };
        let key = self.encryption_key;
        let nonce = manifest.nonce;
        let stripe_ctx = vault::StripeContext::new(
            backup.owner_account_id,
            backup.file_id,
            backup.file_version_id,
            chunk,
        );
        Ok(PlacementCpu::with_workers(self.workers.clone())
            .run(move || {
                let bytes = vault::reconstruct_chunk_bounded(
                    &available,
                    &chunk_manifest,
                    &key,
                    &nonce,
                    &stripe_ctx,
                    expected_length,
                )?;
                if bytes.len() != expected_length {
                    return Err(vault::VaultError::Reconstruction(
                        "Restored stripe length differs from recorded profile".into(),
                    ));
                }
                Ok(super::ReconstructedStripe {
                    data: bytes,
                    range: None,
                    _permit: permit,
                })
            })
            .await??)
    }
}

/// Marks the download as failed when it is dropped before the download has ended, for example
/// because the browser tab was closed or the disk is full.
struct RunningDownload {
    db: std::sync::Arc<crate::metadata::MetadataDb>,
    id: Uuid,
}

impl Drop for RunningDownload {
    fn drop(&mut self) {
        if let Err(error) = self.db.fail_running_download(&self.id) {
            warn!(%error, transfer_id = %self.id, "Could not mark the stopped download as failed");
        }
    }
}
