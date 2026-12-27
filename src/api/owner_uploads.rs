//! Owner-source handoff outlives the HTTP waiter; shutdown still joins the producer.
use super::{error::ApiError, state::ApiState};
use crate::controller::{Controller, ControllerError};
use axum::http::StatusCode;
use std::sync::Arc;
use uuid::Uuid;

pub(super) async fn controller(state: &ApiState) -> Result<Controller, ApiError> {
    state.controller.read().await.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Controller not initialized",
        )
    })
}
pub(super) async fn resume(
    state: &Arc<ApiState>,
    controller: Controller,
    transfer: crate::metadata::TransferProgress,
) -> Result<Uuid, ApiError> {
    if transfer.source_path.is_none() {
        return Err(ApiError::new(StatusCode::CONFLICT, "Upload has no source"));
    }
    let task = state
        .workers
        .spawn(async move { controller.resume_upload(transfer.id).await });
    finish(task).await
}
async fn finish(
    task: tokio::task::JoinHandle<Result<Uuid, ControllerError>>,
) -> Result<Uuid, ApiError> {
    task.await
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "upload_worker"))?
        .map_err(|e| match e {
            ControllerError::TransferBusy => {
                ApiError::new(StatusCode::CONFLICT, "Upload is already running")
            }
            e => ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "owner_upload"),
        })
}
