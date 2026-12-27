//! File commands: put, get, repair, file delete.
//!
//! Without `--direct` every command is delegated to the running daemon over its local
//! HTTP API (see [`super::daemon_delegate`]) and never opens the metadata database,
//! which the daemon locks exclusively. `--direct` runs the operation in-process.

use std::path::PathBuf;

use backdit::config::BackditConfig;
use backdit::controller::RepairStatus;
use backdit::identity;
use backdit::network::start_network_runtime;

use super::daemon_delegate;
use super::helpers::{build_owned_store, format_bytes, map_db_lock_error};

const RECOVERY_INDEX_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// Run the put (upload) command.
pub fn run_put(file: PathBuf, direct: bool) -> anyhow::Result<()> {
    if !file.exists() {
        anyhow::bail!("File not found: {}", file.display());
    }
    if !direct {
        return daemon_delegate::put(&file);
    }

    let file_size = std::fs::metadata(&file)?.len();
    let size_str = format_bytes(file_size);

    if direct {
        tracing::info!("🚀 Direct Mode Upload: {}", file.display());
        tracing::info!("   Size: {}", size_str);
        tracing::info!("   Mode: Bypassing HTTP daemon, streaming directly to network");
        tracing::info!("");
    } else {
        tracing::info!("📤 Uploading: {}", file.display());
        tracing::info!("   Size: {}", size_str);
        tracing::info!("");
    }

    // Load configuration
    let config = BackditConfig::load()?;

    // Load identity
    let bundle = identity::IdentityBundle::load(&backdit::paths::try_identity_bundle_path()?)?;

    // Create tokio runtime
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async { upload_file(config, bundle, file, direct).await })
        .map_err(|e| map_db_lock_error(e, true))?;

    Ok(())
}

async fn upload_file(
    config: BackditConfig,
    bundle: identity::IdentityBundle,
    file: PathBuf,
    direct: bool,
) -> anyhow::Result<()> {
    use backdit::controller::Controller;
    use backdit::metadata::MetadataDb;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    backdit::init::validate_runtime_identity(&config, &bundle)?;
    let keypair = bundle.device_keypair().clone();
    // Initialize database
    let db_path = config.storage.data_dir.join("metadata.redb");
    let db = Arc::new(MetadataDb::open(&db_path, &config.metadata)?);

    // Initialize shard store
    let storage_workers = backdit::workers::WorkerSet::new(CancellationToken::new());
    let shard_store = Arc::new(build_owned_store(&config, storage_workers.clone()).await?);

    // Best-effort cleanup of stale shard temp files left behind by crashes.
    // Use a conservative threshold to avoid interfering with any in-progress writer.
    let deleted_tmp = shard_store
        .cleanup_stale_temp_files(std::time::Duration::from_secs(10 * 60))
        .await?;
    if deleted_tmp > 0 {
        tracing::info!(deleted_tmp, "Cleaned up stale shard temp files");
    }

    // CLI uses only the owned cache; it does not host remote storage.
    let runtime_config = Arc::new(backdit::runtime_config::RuntimeConfig::new(
        config.clone(),
        &BackditConfig::try_default_config_path()?,
    )?);
    let cancel = CancellationToken::new();
    let network = start_network_runtime(
        keypair.clone(),
        runtime_config.clone(),
        Some(db.clone()),
        cancel.clone(),
    )
    .await?;

    let handle = network.handle.clone();

    // Create controller
    let controller = Controller::new(
        handle,
        db.clone(),
        shard_store,
        runtime_config,
        Arc::new(bundle),
        storage_workers.clone(),
    );

    if direct {
        tracing::info!("   📡 Connecting to network...");
    }

    // Upload the file - streaming directly, no HTTP
    let upload_result = controller.upload_file(file.clone()).await;
    publish_recovery_index(&controller, &db).await;

    // Stop producers before the durable final metadata flush.
    cancel.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(35), network.task)
        .await
        .map_err(|_| anyhow::anyhow!("Network shutdown deadline exceeded"))???;
    storage_workers
        .shutdown(std::time::Duration::from_secs(30))
        .await?;
    let final_db = db.clone();
    tokio::task::spawn_blocking(move || final_db.shutdown()).await??;

    let file_id = upload_result?;

    tracing::info!("");
    tracing::info!("✅ Upload complete!");
    tracing::info!("");
    tracing::info!("   File ID: {}", file_id);
    tracing::info!("");
    tracing::info!("   Save this ID to download the file later:");
    tracing::info!("   backdit get {} <output_path>", file_id);
    if direct {
        tracing::info!("");
        tracing::info!("   ℹ️  Uploaded in direct mode (no HTTP daemon required)");
    }
    tracing::info!("");

    Ok(())
}

/// Run the get (download) command.
pub fn run_get(file_id: String, output: PathBuf, direct: bool) -> anyhow::Result<()> {
    tracing::info!("📥 Downloading: {}", file_id);
    tracing::info!("   Output: {}", output.display());
    tracing::info!("");

    // Parse UUID
    let uuid: uuid::Uuid = file_id.parse()?;
    if !direct {
        return daemon_delegate::get(uuid, &output);
    }

    // Load configuration
    let config = BackditConfig::load()?;

    // Load identity
    let bundle = identity::IdentityBundle::load(&backdit::paths::try_identity_bundle_path()?)?;

    // Create tokio runtime
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async { download_file(config, bundle, uuid, output).await })
        .map_err(|e| map_db_lock_error(e, true))?;

    Ok(())
}

async fn download_file(
    config: BackditConfig,
    bundle: identity::IdentityBundle,
    file_id: uuid::Uuid,
    output: PathBuf,
) -> anyhow::Result<()> {
    use backdit::controller::Controller;
    use backdit::metadata::MetadataDb;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    backdit::init::validate_runtime_identity(&config, &bundle)?;
    let keypair = bundle.device_keypair().clone();
    // Initialize database
    let db_path = config.storage.data_dir.join("metadata.redb");
    let db = Arc::new(MetadataDb::open(&db_path, &config.metadata)?);

    // Initialize shard store
    let storage_workers = backdit::workers::WorkerSet::new(CancellationToken::new());
    let shard_store = Arc::new(build_owned_store(&config, storage_workers.clone()).await?);

    // Best-effort cleanup of stale shard temp files left behind by crashes.
    // Use a conservative threshold to avoid interfering with any in-progress writer.
    let deleted_tmp = shard_store
        .cleanup_stale_temp_files(std::time::Duration::from_secs(10 * 60))
        .await?;
    if deleted_tmp > 0 {
        tracing::info!(deleted_tmp, "Cleaned up stale shard temp files");
    }

    // CLI uses only the owned cache.
    let runtime_config = Arc::new(backdit::runtime_config::RuntimeConfig::new(
        config.clone(),
        &BackditConfig::try_default_config_path()?,
    )?);
    let cancel = CancellationToken::new();
    let network = start_network_runtime(
        keypair.clone(),
        runtime_config.clone(),
        Some(db.clone()),
        cancel.clone(),
    )
    .await?;

    let handle = network.handle.clone();

    // Create controller
    let controller = Controller::new(
        handle,
        db.clone(),
        shard_store,
        runtime_config,
        Arc::new(bundle),
        storage_workers.clone(),
    );

    // Download the file
    let download_result = controller.download_new_file(file_id, output.clone()).await;

    // Stop producers before the durable final metadata flush.
    cancel.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(35), network.task)
        .await
        .map_err(|_| anyhow::anyhow!("Network shutdown deadline exceeded"))???;
    storage_workers
        .drain(std::time::Duration::from_secs(30))
        .await?;
    let final_db = db.clone();
    tokio::task::spawn_blocking(move || final_db.shutdown()).await??;

    download_result?;

    tracing::info!("");
    tracing::info!("✅ Download complete!");
    tracing::info!("   Saved to: {}", output.display());
    tracing::info!("");

    Ok(())
}

/// Run the repair command.
pub fn run_repair(file_id: String, direct: bool) -> anyhow::Result<()> {
    tracing::info!("🔧 Repairing file: {}", file_id);
    tracing::info!("");

    // Parse UUID
    let uuid: uuid::Uuid = file_id.parse()?;
    if !direct {
        return daemon_delegate::repair(uuid);
    }

    // Load configuration
    let config = BackditConfig::load()?;

    // Load identity
    let bundle = identity::IdentityBundle::load(&backdit::paths::try_identity_bundle_path()?)?;

    // Create tokio runtime
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async { repair_file_async(config, bundle, uuid).await })
        .map_err(|e| map_db_lock_error(e, true))?;

    Ok(())
}

async fn repair_file_async(
    config: BackditConfig,
    bundle: identity::IdentityBundle,
    file_id: uuid::Uuid,
) -> anyhow::Result<()> {
    use backdit::controller::Controller;
    use backdit::controller::repair::FileHealth;
    use backdit::metadata::MetadataDb;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    backdit::init::validate_runtime_identity(&config, &bundle)?;
    let keypair = bundle.device_keypair().clone();
    // Initialize database
    let db_path = config.storage.data_dir.join("metadata.redb");
    let db = Arc::new(MetadataDb::open(&db_path, &config.metadata)?);

    // Initialize shard store
    let storage_workers = backdit::workers::WorkerSet::new(CancellationToken::new());
    let shard_store = Arc::new(build_owned_store(&config, storage_workers.clone()).await?);

    // Best-effort cleanup of stale shard temp files left behind by crashes.
    // Use a conservative threshold to avoid interfering with any in-progress writer.
    let deleted_tmp = shard_store
        .cleanup_stale_temp_files(std::time::Duration::from_secs(10 * 60))
        .await?;
    if deleted_tmp > 0 {
        tracing::info!(deleted_tmp, "Cleaned up stale shard temp files");
    }

    // CLI repair uses only its owned reconstruction cache.
    let runtime_config = Arc::new(backdit::runtime_config::RuntimeConfig::new(
        config.clone(),
        &BackditConfig::try_default_config_path()?,
    )?);
    let cancel = CancellationToken::new();
    let network = start_network_runtime(
        keypair.clone(),
        runtime_config.clone(),
        Some(db.clone()),
        cancel.clone(),
    )
    .await?;

    let handle = network.handle.clone();

    // Create controller
    let controller = Controller::new(
        handle,
        db.clone(),
        shard_store,
        runtime_config,
        Arc::new(bundle),
        storage_workers.clone(),
    );

    // Check file health first
    let health = controller.get_file_health(&file_id).await?;

    match &health {
        FileHealth::Healthy => {
            tracing::info!("✅ File is healthy (all shards available)");
            tracing::info!("   No repair needed.");
            cancel.cancel();
            let _ = network.task.await;
            storage_workers
                .drain(std::time::Duration::from_secs(30))
                .await?;
            let final_db = db.clone();
            tokio::task::spawn_blocking(move || final_db.shutdown()).await??;
            return Ok(());
        }
        FileHealth::Degraded {
            min_shards,
            degraded_chunks,
        } => {
            tracing::warn!("⚠️  File is degraded:");
            tracing::warn!("   Minimum shards per chunk: {}/14", min_shards);
            tracing::warn!("   Degraded chunks: {}", degraded_chunks);
            tracing::info!("");
            tracing::info!("   Starting repair...");
        }
        FileHealth::Critical {
            min_shards,
            worst_chunk,
        } => {
            tracing::error!("❌ File is CRITICAL:");
            tracing::error!(
                "   Minimum shards: {}/8 (below recovery threshold)",
                min_shards
            );
            tracing::error!("   Worst chunk: {}", worst_chunk);
            tracing::info!("");
            cancel.cancel();
            let _ = network.task.await;
            storage_workers
                .drain(std::time::Duration::from_secs(30))
                .await?;
            let final_db = db.clone();
            tokio::task::spawn_blocking(move || final_db.shutdown()).await??;
            anyhow::bail!("Cannot repair: insufficient shards for recovery");
        }
    }

    let repair_result = controller.repair_file(file_id).await;
    publish_recovery_index(&controller, &db).await;

    // Stop producers before the durable final metadata flush.
    cancel.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(35), network.task)
        .await
        .map_err(|_| anyhow::anyhow!("Network shutdown deadline exceeded"))???;
    storage_workers
        .shutdown(std::time::Duration::from_secs(30))
        .await?;
    let final_db = db.clone();
    tokio::task::spawn_blocking(move || final_db.shutdown()).await??;

    let result = repair_result?;

    report_repair(
        result.status(),
        result.chunks_repaired as u64,
        result.shards_regenerated as u64,
        result.new_peer_assignments as u64,
        result.chunks_unrepaired as u64,
    )
}

/// Print what a repair achieved. Fails when chunks are still damaged, so scripts notice.
pub(super) fn report_repair(
    status: RepairStatus,
    chunks_repaired: u64,
    shards_regenerated: u64,
    new_peer_assignments: u64,
    chunks_unrepaired: u64,
) -> anyhow::Result<()> {
    match status {
        RepairStatus::Healthy => {
            tracing::info!("✅ Nothing to repair: every chunk was checked and is healthy.");
            return Ok(());
        }
        RepairStatus::Repaired => tracing::info!("✅ Repair complete!"),
        RepairStatus::Incomplete => tracing::warn!("⚠️  Repair is not complete."),
    }
    tracing::info!("   Chunks repaired: {chunks_repaired}");
    tracing::info!("   Shards regenerated: {shards_regenerated}");
    tracing::info!("   New peer assignments: {new_peer_assignments}");
    if status == RepairStatus::Incomplete {
        anyhow::bail!(
            "{chunks_unrepaired} chunk(s) still have missing pieces. Either no suitable host was available, or repair is turned off, already running or limited by bandwidth settings. Run the repair again later."
        );
    }
    Ok(())
}

#[derive(clap::Subcommand)]
pub enum FileAction {
    /// Delete a file and destroy all remote shards immediately
    Delete {
        /// File ID (UUID)
        file_id: String,

        /// Direct mode: operate in-process instead of through the running daemon.
        /// Fails while a daemon holds the metadata database.
        #[arg(long, short = 'd')]
        direct: bool,
    },
}

pub fn run_file_action(action: FileAction) -> anyhow::Result<()> {
    match action {
        FileAction::Delete { file_id, direct } => run_file_delete(file_id, direct),
    }
}

fn run_file_delete(file_id_str: String, direct: bool) -> anyhow::Result<()> {
    let file_id: uuid::Uuid = file_id_str.parse()?;
    if !direct {
        return daemon_delegate::delete(file_id);
    }
    run_file_delete_direct(file_id).map_err(|e| map_db_lock_error(e, true))
}

fn run_file_delete_direct(file_id: uuid::Uuid) -> anyhow::Result<()> {
    let config = BackditConfig::load()?;
    let bundle = identity::IdentityBundle::load(&backdit::paths::try_identity_bundle_path()?)?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        use backdit::controller::Controller;
        use backdit::metadata::MetadataDb;
        use std::sync::Arc;
        use tokio_util::sync::CancellationToken;

        backdit::init::validate_runtime_identity(&config, &bundle)?;
        let keypair = bundle.device_keypair().clone();
        let db_path = config.storage.data_dir.join("metadata.redb");
        let db = Arc::new(MetadataDb::open(&db_path, &config.metadata)?);
        let storage_workers = backdit::workers::WorkerSet::new(CancellationToken::new());
        let shard_store = Arc::new(build_owned_store(&config, storage_workers.clone()).await?);

        let runtime_config = Arc::new(backdit::runtime_config::RuntimeConfig::new(
            config.clone(),
            &BackditConfig::try_default_config_path()?,
        )?);
        let cancel = CancellationToken::new();
        let network = start_network_runtime(
            keypair.clone(),
            runtime_config.clone(),
            Some(db.clone()),
            cancel.clone(),
        )
        .await?;

        let controller = Controller::new(
            network.handle.clone(),
            db.clone(),
            shard_store,
            runtime_config,
            Arc::new(bundle),
            storage_workers.clone(),
        );

        let delete_result = delete_file(&controller, &db, file_id).await;
        publish_recovery_index(&controller, &db).await;

        cancel.cancel();
        let _ = network.task.await;
        storage_workers
            .shutdown(std::time::Duration::from_secs(30))
            .await?;
        let final_db = db.clone();
        tokio::task::spawn_blocking(move || final_db.shutdown()).await??;
        delete_result?;
        println!("Deleted file {} from network", file_id);
        Ok(())
    })
}

async fn delete_file(
    controller: &backdit::controller::Controller,
    db: &backdit::metadata::MetadataDb,
    file_id: uuid::Uuid,
) -> anyhow::Result<()> {
    controller.delete_file_from_network(file_id).await?;
    controller.invalidate_file_durability(file_id);
    let _ = db.delete_file_health(&file_id);
    match db.delete_file(&file_id) {
        // Deleting a packed file already removes its entry.
        Ok(()) | Err(backdit::metadata::MetadataError::FileNotFound(_)) => {}
        Err(error) => return Err(error.into()),
    }
    controller.mark_capsule_dirty();
    Ok(())
}

/// Send a changed recovery index to the hosts before a direct command exits. No daemon is
/// running that would do it later, and the 24 recovery words only restore what the index lists.
async fn publish_recovery_index(
    controller: &backdit::controller::Controller,
    db: &backdit::metadata::MetadataDb,
) {
    if !db.is_capsule_dirty().unwrap_or(true) {
        return;
    }
    let publish = controller.publish_recovery_capsule();
    let error = match tokio::time::timeout(RECOVERY_INDEX_TIMEOUT, publish).await {
        Ok(Ok(_)) => return,
        Ok(Err(error)) => error.to_string(),
        Err(_) => "timed out".to_string(),
    };
    tracing::warn!(
        "⚠️  The recovery index was not updated: {error}. Until `backdit daemon` runs again, \
         the 24 recovery words cannot restore this change."
    );
}
