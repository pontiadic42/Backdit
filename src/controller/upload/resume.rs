//! Background retry of uploads that stopped before every piece was stored.

use std::time::Duration;

use tokio_util::sync::CancellationToken;

use super::super::{Controller, ControllerError};
use crate::network::NetworkError;

const FIRST_RETRY: Duration = Duration::from_secs(60);
const MAX_RETRY: Duration = Duration::from_secs(15 * 60);

impl Controller {
    /// Resume unfinished uploads shortly after startup, then keep retrying the paused ones,
    /// because hosts often connect later than that.
    pub async fn run_upload_resumer(&self, stop: CancellationToken) {
        let mut delay = Duration::from_secs(5);
        let mut retry = FIRST_RETRY;
        loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }
            if self.resume_unfinished_uploads(&stop).await > 0 {
                retry = FIRST_RETRY;
            }
            delay = retry;
            retry = (retry * 2).min(MAX_RETRY);
        }
    }

    /// Try every unfinished upload once and return how many completed.
    pub(crate) async fn resume_unfinished_uploads(&self, stop: &CancellationToken) -> usize {
        let transfers = match self.list_resumable_uploads() {
            Ok(transfers) => transfers,
            Err(error) => {
                tracing::warn!(%error, "Could not list resumable uploads");
                return 0;
            }
        };
        let mut completed = 0;
        for transfer in transfers {
            if stop.is_cancelled() {
                break;
            }
            match self.resume_upload(transfer.id).await {
                Ok(_) => completed += 1,
                // Still being uploaded by the request that started it.
                Err(ControllerError::TransferBusy) => {}
                Err(ControllerError::FileNotFound { path }) => {
                    tracing::info!(
                        transfer_id = %transfer.id,
                        path = %path.display(),
                        "Skipping resume for missing local source file"
                    );
                }
                // Every other upload would encrypt a stripe only to fail the same way.
                Err(
                    error @ (ControllerError::InsufficientPeers { .. }
                    | ControllerError::InsufficientPeersWithBreakdown { .. }
                    | ControllerError::Network(NetworkError::NoProviders)),
                ) => {
                    tracing::info!(%error, "Paused uploads are waiting for storage hosts");
                    break;
                }
                Err(error) => {
                    tracing::warn!(%error, transfer_id = %transfer.id, "Upload resume failed");
                }
            }
        }
        completed
    }
}
