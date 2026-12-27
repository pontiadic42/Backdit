//! Owner-side assembly and member restoration. Hosted peers see only sealed pieces.
use super::{Controller, ControllerError, ReconstructedStripe, sources::SourceLease};
use crate::{
    metadata::{FileManifest, FileStorage, PackDeleteAction, SourceFingerprint},
    packs::*,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use uuid::Uuid;

pub(crate) struct PackBuilder {
    source: SourceLease,
    file: tokio::fs::File,
    index: PackIndex,
    length: u64,
    /// Original file of each member, kept on this computer only, so repair can rebuild the pack.
    originals: Vec<(Uuid, std::path::PathBuf)>,
}
impl PackBuilder {
    pub(crate) async fn new(controller: &Controller) -> Result<Self, ControllerError> {
        let (source, mut file) = controller.upload_sources.create().await?;
        let index = PackIndex {
            version: 1,
            pack_id: Uuid::new_v4(),
            pack_version: Uuid::new_v4(),
            members: Vec::new(),
        };
        source.reserve(PACK_HEADER_BYTES as usize)?;
        file.write_all(&pack_header(index.pack_id, index.pack_version, 0))
            .await?;
        Ok(Self {
            source,
            file,
            index,
            length: PACK_HEADER_BYTES,
            originals: Vec::new(),
        })
    }
    pub(crate) fn member_count(&self) -> usize {
        self.index.members.len()
    }
    pub(crate) fn would_fill(&self, size: u64) -> bool {
        self.length.saturating_add(size) > PACK_TARGET
            || self.index.members.len() == MAX_PACK_MEMBERS
    }

    /// Add one file. On error the pack is rolled back to its previous members and stays usable.
    pub(crate) async fn append_path(
        &mut self,
        path: &std::path::Path,
        name: String,
    ) -> Result<(), ControllerError> {
        let length = self.length;
        let members = self.index.members.len();
        let result = self.append_member(path, name).await;
        if result.is_err() {
            self.length = length;
            self.index.members.truncate(members);
            // Settle any buffered write first; its bytes are discarded either way.
            let _ = self.file.flush().await;
            // If this fails, `seal` rejects the pack because its size no longer matches.
            self.file.set_len(length).await?;
            self.file.seek(std::io::SeekFrom::Start(length)).await?;
            self.source.reset_reservation(length);
        }
        result
    }

    async fn append_member(
        &mut self,
        path: &std::path::Path,
        name: String,
    ) -> Result<(), ControllerError> {
        let mut input = tokio::fs::File::open(path).await?;
        let before = input.metadata().await?;
        let size = before.len();
        if self.would_fill(size) {
            return Err(ControllerError::ShardTooLarge {
                size: size as usize,
            });
        }
        let mut member = PackMember {
            id: Uuid::new_v4(),
            version: Uuid::new_v4(),
            name,
            offset: self.length,
            size,
            hash: [0; 32],
        };
        let mut hash = Sha256::new();
        let mut bytes = vec![0; 1024 * 1024];
        let mut copied = 0;
        loop {
            let length = input.read(&mut bytes).await?;
            if length == 0 {
                break;
            }
            copied += length as u64;
            if copied > size {
                return Err(ControllerError::FileModified);
            }
            self.source.reserve(length)?;
            self.file.write_all(&bytes[..length]).await?;
            hash.update(&bytes[..length]);
        }
        // Surface deferred write errors now, while they still belong to this member.
        self.file.flush().await?;
        if copied != size || input.metadata().await?.len() != size {
            return Err(ControllerError::FileModified);
        }
        member.hash = if size == 0 {
            crate::vault::compute_stripe_root_hash(0, &[])
        } else {
            let digest: [u8; 32] = hash.finalize().into();
            crate::vault::compute_stripe_root_hash(size, &[digest])
        };
        let after = input.metadata().await?;
        if SourceFingerprint::modified_unix_nanos(&after)
            != SourceFingerprint::modified_unix_nanos(&before)
        {
            return Err(ControllerError::FileModified);
        }
        self.length += size;
        if let Ok(original) = tokio::fs::canonicalize(path).await {
            self.originals.push((member.id, original));
        }
        self.index.members.push(member);
        self.index.validate(self.length)?;
        Ok(())
    }
    pub(crate) async fn seal(
        mut self,
        controller: &Controller,
    ) -> Result<(SourceLease, PackRecord), ControllerError> {
        self.index.validate(self.length)?;
        self.file.seek(std::io::SeekFrom::Start(0)).await?;
        self.file
            .write_all(&pack_header(
                self.index.pack_id,
                self.index.pack_version,
                self.index.members.len(),
            ))
            .await?;
        self.file.sync_all().await?;
        drop(self.file);
        self.source.sync_parent().await?;
        let (size, hash) = controller
            .hash_source(self.source.path().to_path_buf())
            .await?;
        if size != self.length {
            return Err(ControllerError::FileModified);
        }
        let root = controller.pack_index_key.clone();
        let owner = controller.owner_transfers.account_id();
        let index = self.index;
        let record = controller
            .workers
            .spawn_blocking(move || PackRecord::seal(&index, owner, size, hash, &root))
            .await
            .map_err(|_| ControllerError::Internal("Pack index worker failed".into()))??;
        let originals = self.originals;
        controller
            .metadata_work(move |db| db.set_local_source_paths(&originals))
            .await?;
        Ok((self.source, record))
    }
}
impl Controller {
    pub(crate) async fn fetch_pack_member(
        &self,
        member: &FileManifest,
        chunk: u32,
    ) -> Result<ReconstructedStripe, ControllerError> {
        if chunk != 0 {
            return Err(ControllerError::Internal(
                "Pack member stripe out of range".into(),
            ));
        }
        let id = member.id;
        let (data, pack) = self
            .metadata_work(move |db| {
                let data = db.get_storage_manifest(id)?;
                let pack = db
                    .pack_for_member(id)?
                    .ok_or(crate::metadata::MetadataError::FileNotFound(id))?;
                Ok((data, pack))
            })
            .await?;
        let mut bytes = Box::pin(self.fetch_and_reconstruct_chunk(&data, 0)).await?;
        let logical = member.clone();
        let root = self.pack_index_key.clone();
        let owner = self.owner_transfers.account_id();
        bytes = self
            .workers
            .spawn_blocking(move || {
                let index = pack.open(owner, &root)?;
                bytes.range = Some(pack.member_range(&index, &logical, &bytes.data)?);
                Ok::<_, crate::metadata::MetadataError>(bytes)
            })
            .await
            .map_err(|_| ControllerError::Internal("Pack restore worker failed".into()))??;
        Ok(bytes)
    }
    /// Rebuild all pieces of a pack from the original files of its members. Returns `None` unless
    /// every original is still there and every piece matches the hash recorded at upload.
    pub(super) async fn encode_pack_from_originals(
        &self,
        manifest: &FileManifest,
        backup: &crate::metadata::BackupIntent,
    ) -> Option<Vec<crate::vault::Shard>> {
        let id = manifest.id;
        let (record, expected) = self
            .metadata_work(move |db| Ok((db.get_pack(id)?, db.get_shard_hashes_for_chunk(&id, 0)?)))
            .await
            .ok()?;
        let record = record?;
        if expected.len() != crate::config::TOTAL_SHARDS
            || expected.contains(&[0; 32])
            || record.size != backup.source_size
            || record.pack_version != backup.file_version_id
        {
            return None;
        }
        let _permit = self
            .acquire_stripe(backup.profile, record.size)
            .await
            .ok()?;
        let db = self.db.clone();
        let owner = self.owner_transfers.account_id();
        let root = self.pack_index_key.clone();
        let key = self.encryption_key;
        let nonce = backup.nonce;
        let stripe = crate::vault::StripeContext::new(
            backup.owner_account_id,
            backup.file_id,
            backup.file_version_id,
            0,
        );
        self.workers
            .spawn_blocking(move || {
                use std::io::Read;
                let index = record.open(owner, &root).ok()?;
                let mut bytes = Vec::with_capacity(record.size as usize);
                bytes.extend_from_slice(&pack_header(
                    index.pack_id,
                    index.pack_version,
                    index.members.len(),
                ));
                for member in index.members.iter().filter(|member| member.size > 0) {
                    let path = db.get_local_source_path(&member.id).ok()??;
                    let unusable = |reason: &str| {
                        tracing::info!(
                            path = %path.display(),
                            pack = %index.pack_id,
                            reason,
                            "Original of a packed file cannot be used for repair"
                        );
                    };
                    let file = std::fs::File::open(&path)
                        .and_then(|file| Ok((file.metadata()?, file)))
                        .map_err(|error| unusable(&error.to_string()))
                        .ok()?;
                    if !file.0.is_file() || file.0.len() != member.size {
                        unusable("size changed");
                        return None;
                    }
                    let start = bytes.len();
                    file.1
                        .take(member.size)
                        .read_to_end(&mut bytes)
                        .map_err(|error| unusable(&error.to_string()))
                        .ok()?;
                    if (bytes.len() - start) as u64 != member.size {
                        unusable("size changed");
                        return None;
                    }
                }
                let (chunk, shards) =
                    crate::vault::process_chunk(&bytes, &key, &nonce, &stripe).ok()?;
                if chunk.shard_hashes != expected {
                    tracing::info!(pack = %index.pack_id, "Originals of packed files have changed");
                    return None;
                }
                Some(shards)
            })
            .await
            .ok()
            .flatten()
    }
    pub(crate) async fn delete_pack_member(&self, file: Uuid) -> Result<bool, ControllerError> {
        let pack = self
            .metadata_work(move |db| db.pack_for_member(file))
            .await?;
        let Some(pack) = pack else {
            return Ok(false);
        };
        if pack.owner != self.owner_transfers.account_id() {
            return Err(ControllerError::Identity("Foreign pack deletion".into()));
        }
        let owner = self.owner_transfers.account_id();
        let action = self
            .metadata_work(move |db| db.begin_pack_member_delete(file, owner))
            .await?;
        if let PackDeleteAction::DeleteData(id) = action {
            self.delete_direct_file_from_network(id).await?;
            self.metadata_work(move |db| {
                db.finish_pack_member_delete(file, owner)?;
                db.delete_local_source_paths(&pack.member_ids)
            })
            .await?;
        }
        self.invalidate_file_durability(file);
        Ok(true)
    }
    pub(crate) async fn pack_result_files(
        &self,
        physical: Uuid,
    ) -> Result<Vec<Uuid>, ControllerError> {
        Ok(self
            .metadata_work(move |db| db.get_pack(physical))
            .await?
            .map(|p| p.member_ids)
            .unwrap_or(vec![physical]))
    }
    pub(crate) async fn reject_physical_pack(&self, id: Uuid) -> Result<(), ControllerError> {
        if self
            .metadata_work(move |db| db.get_file(&id))
            .await?
            .storage
            == FileStorage::PackData
        {
            return Err(ControllerError::Identity(
                "Physical packs are internal; select a logical member".into(),
            ));
        }
        Ok(())
    }
}
