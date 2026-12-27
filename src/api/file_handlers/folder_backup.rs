//! Folder backups that survive a restart. The list of files and how far it got are kept on disk
//! until every file is stored, waiting as a transfer, or reported as missed.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::controller::{Controller, ControllerError, packs::PackBuilder};
use crate::metadata::{StripeProfile, TransferDirection};

/// Individual uploads that may fail in a row before the rest of a folder is reported as missed.
const MAX_CONSECUTIVE_FAILURES: usize = 5;

/// Written once, when the backup starts.
#[derive(Serialize, Deserialize)]
struct Job {
    /// Lossy, like the paths of transfers: a name that is not valid Unicode is reported as
    /// missed if the backup has to continue after a restart.
    root: String,
    profile: StripeProfile,
    started_at: u64,
    files: Vec<(String, String, u64)>,
}

/// Rewritten whenever a pack or a file has been dealt with.
#[derive(Default, Serialize, Deserialize)]
struct Progress {
    /// Every file before this index is done, or listed in `unpacked`.
    next: usize,
    unpacked: Vec<usize>,
    /// The pack being uploaded and the value of `next` once its transfer exists.
    pack: Option<(Uuid, usize)>,
    missed: MissedFiles,
}

pub(super) struct FolderBackup {
    job_path: PathBuf,
    root: PathBuf,
    profile: StripeProfile,
    started_at: u64,
    files: Vec<(PathBuf, String, u64)>,
    progress: Progress,
}

fn jobs_dir(controller: &Controller) -> PathBuf {
    controller
        .config
        .active()
        .storage
        .data_dir
        .join("folder-backups")
}

fn progress_path(job_path: &Path) -> PathBuf {
    job_path.with_extension("progress")
}

async fn save<T: Serialize>(path: PathBuf, value: &T) {
    let saved = match serde_json::to_vec(value) {
        Ok(bytes) => tokio::task::spawn_blocking(move || {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir.parent().unwrap_or(dir))?;
                crate::common::fs::create_private_dir(dir)?;
            }
            crate::common::fs::atomic_write(&path, &bytes, Some(0o600))
        })
        .await
        .unwrap_or_else(|error| Err(std::io::Error::other(error))),
        Err(error) => Err(error.into()),
    };
    if let Err(error) = saved {
        tracing::warn!(%error, "Folder backup will not continue after a restart");
    }
}

fn load<T: serde::de::DeserializeOwned>(path: &Path) -> std::io::Result<T> {
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

/// The folder backups that were cut short when Backdit last stopped. Call this before new ones
/// can start: those are already running and would be backed up twice.
pub fn interrupted_folder_backups(controller: &Controller) -> Vec<PathBuf> {
    std::fs::read_dir(jobs_dir(controller))
        .into_iter()
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|extension| extension == "job"))
        .collect()
}

/// Continue the backups found by [`interrupted_folder_backups`].
pub async fn resume_folder_backups(
    controller: &Controller,
    jobs: Vec<PathBuf>,
    stop: &CancellationToken,
) {
    if jobs.is_empty() {
        return;
    }
    // Without a host every pack would only pause, and there is room for just a few of those.
    while controller
        .network
        .get_connected_peers()
        .await
        .unwrap_or_default()
        .is_empty()
    {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => {}
        }
    }
    for path in jobs {
        match FolderBackup::reopen(path) {
            Ok(backup) => {
                tracing::info!(
                    path = %backup.root.display(),
                    done = backup.progress.next,
                    total = backup.files.len(),
                    "Continuing interrupted folder backup"
                );
                backup.run(controller).await;
            }
            Err(error) => tracing::warn!(%error, "Could not read an interrupted folder backup"),
        }
    }
}

impl FolderBackup {
    pub(super) async fn start(
        controller: &Controller,
        root: PathBuf,
        profile: StripeProfile,
        files: Vec<(PathBuf, String, u64)>,
    ) -> Self {
        let backup = Self {
            job_path: jobs_dir(controller).join(format!("{}.job", Uuid::new_v4())),
            root,
            profile,
            started_at: crate::common::time::unix_timestamp().unwrap_or(0),
            files,
            progress: Progress::default(),
        };
        let job = Job {
            root: backup.root.to_string_lossy().into_owned(),
            profile,
            started_at: backup.started_at,
            files: backup
                .files
                .iter()
                .map(|(path, name, size)| {
                    (path.to_string_lossy().into_owned(), name.clone(), *size)
                })
                .collect(),
        };
        save(backup.job_path.clone(), &job).await;
        backup
    }

    fn reopen(job_path: PathBuf) -> std::io::Result<Self> {
        let job: Job = load(&job_path)?;
        let progress = match load(&progress_path(&job_path)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Progress::default(),
            progress => progress?,
        };
        Ok(Self {
            job_path,
            root: job.root.into(),
            profile: job.profile,
            started_at: job.started_at,
            files: job
                .files
                .into_iter()
                .map(|(path, name, size)| (path.into(), name, size))
                .collect(),
            progress,
        })
    }

    /// Back up every remaining file. Returns early, keeping the job, when Backdit is stopping.
    pub(super) async fn run(mut self, controller: &Controller) {
        self.settle_interrupted_pack(controller).await;
        let pack_limit = crate::packs::PACK_TARGET - crate::packs::PACK_HEADER_BYTES;
        let mut builder: Option<PackBuilder> = None;
        for index in self.progress.next..self.files.len() {
            if stopping(controller) {
                return;
            }
            let (file_path, file_name, size) = self.files[index].clone();
            if size > pack_limit {
                if let Some(pack) = builder.take() {
                    self.flush_pack(controller, pack, index).await;
                }
                let uploaded = self.upload_one(controller, index).await;
                if stopping(controller) {
                    return;
                }
                if let Err(error) = uploaded {
                    tracing::warn!(path = %file_path.display(), %error, "Background local-path file upload failed");
                    self.progress.missed.record_unstarted(1, &error);
                }
                self.advance(index + 1).await;
                continue;
            }

            if builder.as_ref().is_some_and(|p| p.would_fill(size))
                && let Some(pack) = builder.take()
            {
                self.flush_pack(controller, pack, index).await;
            }
            if builder.is_none() {
                match PackBuilder::new(controller).await {
                    Ok(pack) => builder = Some(pack),
                    Err(error) => {
                        tracing::warn!(path = %file_path.display(), %error, "No pack available during local folder upload; will upload file individually");
                        self.progress.unpacked.push(index);
                        continue;
                    }
                }
            }
            if let Some(pack) = builder.as_mut()
                && let Err(error) = pack.append_path(&file_path, file_name).await
            {
                tracing::warn!(path = %file_path.display(), %error, "Failed appending local file to pack; will retry it individually");
                self.progress.unpacked.push(index);
            }
        }
        let total = self.files.len();
        if let Some(pack) = builder.take() {
            self.flush_pack(controller, pack, total).await;
        }
        if stopping(controller) {
            return;
        }
        self.advance(total).await;

        // Files that were locked, changed, or could not use a pack get one direct attempt.
        let mut failures = 0;
        while failures < MAX_CONSECUTIVE_FAILURES
            && let Some(&index) = self.progress.unpacked.first()
        {
            match self.upload_one(controller, index).await {
                Ok(()) => failures = 0,
                Err(_) if stopping(controller) => return,
                Err(error) => {
                    tracing::warn!(path = %self.files[index].0.display(), %error, "Local file was not backed up during folder upload");
                    self.progress.missed.record_unstarted(1, &error);
                    // An unreadable file says nothing about whether the next one can upload.
                    if !matches!(error, ControllerError::Io(_)) {
                        failures += 1;
                    }
                }
            }
            self.progress.unpacked.remove(0);
            self.save_progress().await;
        }
        let mut missed = std::mem::take(&mut self.progress.missed);
        missed.record(
            self.progress.unpacked.len(),
            "stopped after repeated upload failures",
        );
        missed.report(controller, &self.root, total).await;
        self.forget();
    }

    /// After a restart, skip the members of a pack whose own transfer resumes or has finished.
    async fn settle_interrupted_pack(&mut self, controller: &Controller) {
        if let Some((pack, next)) = self.progress.pack.take()
            && has_upload(controller, move |t| t.file_id == Some(pack)).await
        {
            self.progress.next = next;
        }
        // Everything from `next` on is tried again, including files set aside earlier.
        let next = self.progress.next;
        self.progress.unpacked.retain(|index| *index < next);
    }

    async fn upload_one(
        &self,
        controller: &Controller,
        index: usize,
    ) -> Result<(), ControllerError> {
        let (path, name, _) = &self.files[index];
        // The restart may have come after this upload started.
        let (source, since) = (path.to_string_lossy().into_owned(), self.started_at);
        let started = has_upload(controller, move |t| {
            t.source_path.as_deref() == Some(&source) && t.started_at >= since
        });
        if started.await {
            return Ok(());
        }
        controller
            .upload_local_file_with_profile(path.clone(), Some(name.clone()), self.profile, None)
            .await
            .map(|_| ())
    }

    /// Upload `builder`, which holds the packable files before index `next`.
    async fn flush_pack(&mut self, controller: &Controller, builder: PackBuilder, next: usize) {
        let members = builder.member_count();
        match builder.seal(controller).await {
            Ok((mut source, record)) => {
                self.progress.pack = Some((record.id, next));
                self.save_progress().await;
                source.hand_off();
                let result = controller
                    .upload_pack_file(source.path().to_path_buf(), record)
                    .await;
                if let Err(error) = source.settle().await {
                    tracing::warn!(%error, "Local pack source retained after uncertain cleanup");
                }
                if let Err(error) = result {
                    if stopping(controller) {
                        return;
                    }
                    tracing::warn!(%error, "Background local pack upload failed");
                    self.progress.missed.record_unstarted(members, &error);
                }
            }
            Err(_) if stopping(controller) => return,
            Err(error) => {
                tracing::warn!(%error, "Failed sealing local directory pack");
                self.progress.missed.record(members, error);
            }
        }
        self.advance(next).await;
    }

    async fn advance(&mut self, next: usize) {
        self.progress.next = next;
        self.progress.pack = None;
        self.save_progress().await;
    }

    async fn save_progress(&self) {
        save(progress_path(&self.job_path), &self.progress).await;
    }

    fn forget(&self) {
        for path in [self.job_path.clone(), progress_path(&self.job_path)] {
            if let Err(error) = crate::common::fs::remove_file_resilient(&path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(path = %path.display(), %error, "Could not remove finished folder backup");
            }
        }
    }
}

fn stopping(controller: &Controller) -> bool {
    controller.workers.cancellation_token().is_cancelled()
}

async fn has_upload(
    controller: &Controller,
    matches: impl Fn(&crate::metadata::TransferProgress) -> bool + Send + 'static,
) -> bool {
    controller
        .metadata_work(move |db| {
            Ok(db
                .list_all_transfers()?
                .iter()
                .any(|t| t.direction == TransferDirection::Upload && matches(t)))
        })
        .await
        .unwrap_or(false)
}

/// Folder files that ended up with neither a backup nor a transfer the user could resume.
#[derive(Default, Serialize, Deserialize)]
struct MissedFiles {
    count: usize,
    first_reason: Option<String>,
}

impl MissedFiles {
    fn record(&mut self, count: usize, reason: impl std::fmt::Display) {
        if count > 0 {
            self.count += count;
            self.first_reason.get_or_insert_with(|| reason.to_string());
        }
    }

    /// Any other error leaves a paused transfer behind, which is already visible and resumable.
    fn record_unstarted(&mut self, count: usize, error: &ControllerError) {
        if matches!(error, ControllerError::Io(_)) {
            self.record(count, error);
        }
    }

    /// Show an incomplete folder backup in the transfer list, not only in the log.
    async fn report(self, controller: &Controller, root: &Path, total: usize) {
        let Some(reason) = self.first_reason else {
            return;
        };
        let error = format!(
            "{} of {total} files in this folder were not backed up. First reason: {reason}",
            self.count
        );
        tracing::warn!(path = %root.display(), %error, "Local folder backup is incomplete");
        if let Err(error) = controller.record_failed_upload(root, error).await {
            tracing::warn!(%error, "Failed recording incomplete folder backup");
        }
    }
}
