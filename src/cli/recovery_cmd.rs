//! CLI commands for Disaster Recovery Capsules.

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use backdit::account::AccountKeys;
use backdit::config::BackditConfig;
use backdit::identity::{IdentityBundle, IdentityError};
use backdit::metadata::MetadataDb;
use backdit::network::start_network_runtime;
use backdit::paths;
use backdit::recovery::{
    RecoveryCapsule, RecoveryCapsuleHeader, RecoveryCapsulePayload, RecoveryCheckpoint,
    RecoveryRestoreOptions, next_capsule_sequence, restore_clean_machine, restore_from_export,
};
use backdit::runtime_config::RuntimeConfig;

#[derive(Subcommand)]
pub enum RecoveryAction {
    /// Print an offline anti-rollback Recovery Capsule checkpoint for clean-machine restore
    Checkpoint {
        /// Optional metadata data directory override
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Output structured JSON instead of a single checkpoint line
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Export a sealed disaster recovery capsule from local metadata
    Export {
        /// Optional destination path for the exported capsule binary
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,

        /// Optional metadata data directory override
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },

    /// Restore clean machine from DHT/network capsule providers using 24-word mnemonic
    Restore {
        /// 24-word mnemonic as a single space-delimited string
        #[arg(long, conflicts_with = "mnemonic_file")]
        mnemonic: Option<String>,

        /// Path to a file containing the 24-word mnemonic
        #[arg(long, value_name = "PATH", conflicts_with = "mnemonic")]
        mnemonic_file: Option<PathBuf>,

        /// Restore from a file written by `backdit recovery export` when the recovery index
        /// on the network cannot be used. Backups made after the export are not included.
        #[arg(long, value_name = "PATH")]
        from_file: Option<PathBuf>,

        /// Target data directory to restore metadata into
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Optional hosted chunks directory override written to generated config.toml
        #[arg(long)]
        chunks_dir: Option<PathBuf>,

        /// Optional storage quota in GiB written to generated config.toml
        #[arg(long)]
        quota_gb: Option<u64>,

        /// Optional P2P listen port written to generated config.toml (default: 9010)
        #[arg(long)]
        port: Option<u16>,

        /// Optional bootstrap peers to dial (multiaddr format)
        #[arg(long)]
        peer: Vec<String>,

        /// Offline recovery checkpoint string (`bkdt-ckpt-v1:...`) from `backdit recovery checkpoint`
        /// to prevent DHT rollback or same-sequence equivocation during clean-machine restore
        #[arg(long, value_name = "CHECKPOINT")]
        checkpoint: Option<String>,

        /// Minimum acceptable Recovery Capsule sequence number (combined with `--checkpoint` via max)
        #[arg(long, value_name = "SEQUENCE")]
        min_sequence: Option<u64>,

        /// Explicitly allow hydrating an older/stale capsule if the newest replicas are unreachable
        /// or behind the local metadata monotonic sequence floor / offline checkpoint
        #[arg(long, default_value_t = false)]
        allow_stale_capsule: bool,

        /// Allow restoring capsules published under the `< 14`-peer relaxation switch
        /// (`BACKDIT_ALLOW_DEGRADED_OPEN_MESH` / `BACKDIT_ALLOW_DEGRADED_BACKUPS`).
        /// When omitted, inherits the active config/environment switch.
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        allow_degraded_hosts: Option<bool>,

        /// Restore what is readable if some parts of the recovery index stay unreadable.
        /// The result is incomplete, so it is not published over the complete index on the network
        #[arg(long, default_value_t = false)]
        allow_partial_recovery: bool,
    },

    /// Keep a partially restored catalog and publish it as the new recovery index.
    /// The parts that could not be read are given up for good
    AcceptPartial {
        /// Optional metadata data directory override
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
}

pub fn run_recovery(action: RecoveryAction) -> Result<()> {
    match action {
        RecoveryAction::Checkpoint { data_dir, json } => run_checkpoint(data_dir, json),
        RecoveryAction::Export { output, data_dir } => run_export(output, data_dir),
        RecoveryAction::Restore {
            mnemonic,
            mnemonic_file,
            from_file,
            data_dir,
            chunks_dir,
            quota_gb,
            port,
            peer,
            checkpoint,
            min_sequence,
            allow_stale_capsule,
            allow_degraded_hosts,
            allow_partial_recovery,
        } => run_restore(
            mnemonic,
            mnemonic_file,
            from_file,
            data_dir,
            chunks_dir,
            quota_gb,
            port,
            peer,
            checkpoint,
            min_sequence,
            allow_stale_capsule,
            allow_degraded_hosts,
            allow_partial_recovery,
        ),
        RecoveryAction::AcceptPartial { data_dir } => run_accept_partial(data_dir),
    }
}

fn run_accept_partial(data_dir: Option<PathBuf>) -> Result<()> {
    let config = match BackditConfig::load() {
        Ok(config) => config,
        Err(backdit::config::ConfigError::NotFound { .. }) => BackditConfig::default(),
        Err(error) => return Err(error).context("Failed to read config.toml"),
    };
    let resolved_data_dir = match data_dir {
        Some(p) => p,
        None => config.storage.data_dir.clone(),
    };
    let db_path = resolved_data_dir.join("metadata.redb");
    if !db_path.exists() {
        bail!("Metadata database not found at {}", db_path.display());
    }
    let db = MetadataDb::open(&db_path, &config.metadata).map_err(|e| {
        super::helpers::map_db_lock_error(
            anyhow::Error::new(e).context("Failed to open metadata database"),
            false,
        )
    })?;
    let missing = db.missing_recovery_parts()?;
    if missing == 0 {
        println!("This catalog is complete. Nothing to accept.");
        return Ok(());
    }
    db.set_capsule_dirty(true)?;
    db.set_missing_recovery_parts(0)?;
    println!(
        "Accepted the catalog without {missing} unreadable part(s). It will be published as the new recovery index when the daemon next connects."
    );
    Ok(())
}

fn run_checkpoint(data_dir: Option<PathBuf>, json_output: bool) -> Result<()> {
    let loaded_config = BackditConfig::load().unwrap_or_default();
    let custom_data_dir = data_dir.is_some();
    let resolved_data_dir = match data_dir {
        Some(p) => p,
        None => configured_data_dir(BackditConfig::load())?,
    };

    // If using the default data dir and the daemon is running, delegate to GET /api/v1/recovery/checkpoint
    // When a local daemon is running and using the default data_dir, query its API
    // so we don't contend on the exclusive `metadata.redb` file lock.
    if !custom_data_dir && let Some(api_val) = fetch_checkpoint_from_running_daemon(&loaded_config)?
    {
        if json_output {
            println!("{}", serde_json::to_string_pretty(&api_val)?);
        } else if let Some(ckpt) = api_val.get("checkpoint").and_then(|v| v.as_str()) {
            println!("{ckpt}");
        } else {
            bail!("Daemon returned malformed checkpoint response");
        }
        return Ok(());
    }

    let identity_path =
        paths::try_identity_bundle_path().context("Failed to determine identity path")?;
    if !identity_path.exists() {
        bail!(
            "Identity bundle not found at {}. Is this node initialized?",
            identity_path.display()
        );
    }
    let bundle = IdentityBundle::load(&identity_path).context("Failed to load node identity")?;
    let db_path = resolved_data_dir.join("metadata.redb");
    if !db_path.exists() {
        bail!("Metadata database not found at {}", db_path.display());
    }
    let db = MetadataDb::open(&db_path, &loaded_config.metadata).map_err(|e| {
        super::helpers::map_db_lock_error(
            anyhow::Error::new(e).context("Failed to open metadata database"),
            false,
        )
    })?;
    let recovery_state = db
        .load_local_recovery_state()
        .context("Failed to load local recovery state")?;
    let Some(capsule_hash) = recovery_state
        .last_published_capsule_hash
        .filter(|_| recovery_state.last_published_sequence > 0)
    else {
        bail!(
            "No Recovery Capsule has been published yet (sequence is 0). Back up at least one file or wait for capsule publication."
        );
    };
    let checkpoint = RecoveryCheckpoint::from_parts(
        bundle.account().account_id(),
        recovery_state.last_published_sequence,
        capsule_hash,
    )
    .context("Failed to derive recovery checkpoint")?;
    let created_at = recovery_state
        .published_root
        .as_ref()
        .map_or(0, |r| r.timestamp);

    if json_output {
        let obj = serde_json::json!({
            "checkpoint": checkpoint.encode(),
            "account_id_prefix": hex::encode(checkpoint.account_id_prefix),
            "sequence": checkpoint.sequence,
            "capsule_hash": hex::encode(checkpoint.capsule_hash),
            "created_at": created_at,
        });
        println!("{}", serde_json::to_string_pretty(&obj)?);
    } else {
        println!("{}", checkpoint.encode());
    }
    Ok(())
}

fn fetch_checkpoint_from_running_daemon(
    config: &BackditConfig,
) -> Result<Option<serde_json::Value>> {
    use std::net::Ipv4Addr;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let port = backdit::api::configured_api_port_for(Some(config));
    let config_dir = paths::try_config_dir().unwrap_or_else(|_| config.storage.data_dir.clone());
    let Ok(token_raw) = std::fs::read_to_string(config_dir.join("api_token")) else {
        return Ok(None);
    };
    let token = token_raw.trim().to_string();
    if token.is_empty() {
        return Ok(None);
    }

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        let Ok(Ok(mut stream)) = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
        )
        .await
        else {
            return Ok(None);
        };
        let req = format!(
            "GET /api/v1/recovery/checkpoint HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        const MAX_CHECKPOINT_RESPONSE_BYTES: u64 = 1024 * 1024;
        stream.write_all(req.as_bytes()).await?;
        let mut raw = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            stream
                .take(MAX_CHECKPOINT_RESPONSE_BYTES + 1)
                .read_to_end(&mut raw),
        )
        .await??;
        if raw.len() as u64 > MAX_CHECKPOINT_RESPONSE_BYTES {
            bail!("Local API checkpoint response exceeded maximum size");
        }
        let Ok(parsed_http) = backdit::api::local_client::parse_response(&raw) else {
            return Ok(None);
        };
        let body = String::from_utf8(parsed_http.body)
            .map_err(|_| anyhow::anyhow!("Non-UTF-8 response body from local API daemon"))?;
        if parsed_http.status == 200 {
            let parsed: serde_json::Value = serde_json::from_str(&body)?;
            return Ok(Some(parsed));
        }
        if let Ok(err_json) = serde_json::from_str::<serde_json::Value>(&body)
            && let Some(msg) = err_json
                .get("message")
                .or_else(|| err_json.get("error"))
                .and_then(|v| v.as_str())
        {
            bail!("{msg}");
        }
        bail!("Daemon returned error status: HTTP {}", parsed_http.status);
    })
}

/// The folder this node keeps its database in. The default folder is only right when there is no
/// configuration: it may be empty or hold the database of an earlier setup.
fn configured_data_dir(
    config: std::result::Result<BackditConfig, backdit::config::ConfigError>,
) -> Result<PathBuf> {
    match config {
        Ok(config) => Ok(config.storage.data_dir),
        Err(backdit::config::ConfigError::NotFound { .. }) => {
            paths::try_data_dir().context("Failed to determine data directory")
        }
        Err(error) => Err(error)
            .context("Failed to read the data directory from config.toml; pass --data-dir"),
    }
}

fn run_export(output: Option<PathBuf>, data_dir: Option<PathBuf>) -> Result<()> {
    let resolved_data_dir = match data_dir {
        Some(p) => p,
        None => configured_data_dir(BackditConfig::load())?,
    };

    let identity_path =
        paths::try_identity_bundle_path().context("Failed to determine identity path")?;
    if !identity_path.exists() {
        bail!(
            "Identity bundle not found at {}. Is this node initialized?",
            identity_path.display()
        );
    }
    let bundle = IdentityBundle::load(&identity_path).context("Failed to load node identity")?;

    let db_path = resolved_data_dir.join("metadata.redb");
    if !db_path.exists() {
        bail!("Metadata database not found at {}", db_path.display());
    }
    let config = BackditConfig::load().unwrap_or_default();
    let db = MetadataDb::open(&db_path, &config.metadata).map_err(|e| {
        super::helpers::map_db_lock_error(
            anyhow::Error::new(e).context("Failed to open metadata database"),
            false,
        )
    })?;

    let payload = db
        .export_recovery_payload()
        .context("Failed to export recovery payload")?;
    let sequence = next_capsule_sequence(0);
    let capsule = RecoveryCapsule::seal_export(&payload, bundle.account(), sequence)
        .context("Failed to seal recovery capsule")?;
    let encoded = capsule.encode();

    let out_path = match output {
        Some(p) => p,
        None => {
            let account_id = bundle.account().account_id();
            let hex_id = hex::encode(account_id.as_bytes());
            resolved_data_dir.join(format!("recovery-capsule-{}.bin", &hex_id[..8]))
        }
    };

    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Replaces an older export only once the new one is complete.
    backdit::common::fs::atomic_write(&out_path, &encoded, None)
        .context("Failed to write recovery capsule file")?;

    tracing::info!(
        sequence = sequence,
        bytes = encoded.len(),
        files = payload.files.len(),
        packs = payload.packs.len(),
        placements = payload.placements.len(),
        path = %out_path.display(),
        "Recovery capsule successfully exported"
    );
    println!("Exported recovery capsule to {}", out_path.display());

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_restore(
    mnemonic: Option<String>,
    mnemonic_file: Option<PathBuf>,
    from_file: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    chunks_dir: Option<PathBuf>,
    quota_gb: Option<u64>,
    port: Option<u16>,
    peers: Vec<String>,
    checkpoint_str: Option<String>,
    min_sequence: Option<u64>,
    allow_stale_capsule: bool,
    allow_degraded_hosts_flag: Option<bool>,
    allow_partial: bool,
) -> Result<()> {
    let parsed_checkpoint = match checkpoint_str {
        Some(raw) => Some(RecoveryCheckpoint::parse(&raw).context(
            "Invalid --checkpoint value (expected output from `backdit recovery checkpoint`)",
        )?),
        None => None,
    };
    let words = Zeroizing::new(if let Some(m) = mnemonic {
        let m = Zeroizing::new(m);
        m.split_whitespace()
            .map(|w| w.to_string())
            .collect::<Vec<_>>()
    } else if let Some(path) = mnemonic_file {
        let content = Zeroizing::new(std::fs::read_to_string(&path)?);
        content
            .split_whitespace()
            .map(|w| w.to_string())
            .collect::<Vec<_>>()
    } else {
        bail!("Must specify --mnemonic or --mnemonic-file");
    });

    if words.len() != 24 {
        bail!("Mnemonic must be exactly 24 words (got {}).", words.len());
    }

    let mnemonic_str = Zeroizing::new(words.join(" "));
    let parsed_mnemonic = bip39::Mnemonic::parse(mnemonic_str.as_str())
        .map_err(|e| anyhow::anyhow!("Invalid BIP-39 mnemonic: {e}"))?;
    let export = from_file
        .map(|path| read_export_file(&path, &parsed_mnemonic))
        .transpose()?;

    let resolved_data_dir = match data_dir {
        Some(p) => p,
        None => paths::try_data_dir().context("Failed to determine data directory")?,
    };

    // Settle which account is restored, and refuse mismatches, before changing anything.
    let bundle_path =
        paths::try_identity_bundle_path().context("Failed to determine identity path")?;
    let identity = restore_identity(&bundle_path, &resolved_data_dir, &parsed_mnemonic)?;
    if let Some(ckpt) = parsed_checkpoint {
        ckpt.verify_account(identity.account().account_id())
            .context("Recovery checkpoint does not match restored account")?;
    }
    std::fs::create_dir_all(&resolved_data_dir)?;

    let config_path = BackditConfig::try_default_config_path()
        .unwrap_or_else(|_| resolved_data_dir.join("config.toml"));
    let had_existing_config = config_path.exists();
    let mut persisted_config = BackditConfig::load().unwrap_or_else(|_| {
        let mut cfg = BackditConfig::default();
        cfg.storage.data_dir = resolved_data_dir.clone();
        cfg.normalized_for(&config_path).unwrap_or(cfg)
    });
    if let Some(ref cdir) = chunks_dir {
        persisted_config.storage.chunks_dir = cdir.clone();
    } else if !had_existing_config {
        persisted_config.storage.chunks_dir = resolved_data_dir.join("chunks");
    }
    if let Some(q) = quota_gb {
        persisted_config.storage.max_capacity_gb = q;
    }
    if let Some(p) = port {
        persisted_config.network.port = p;
    }
    let mut config = persisted_config.clone();
    // Use an ephemeral listen port for one-shot recovery restore so port is not held in TIME_WAIT
    config.network.port = 0;
    apply_recovery_peers(&mut config, peers);

    let allow_degraded_hosts =
        allow_degraded_hosts_flag.unwrap_or_else(|| config.network.allows_degraded_hosts());

    let db_path = resolved_data_dir.join("metadata.redb");
    let existing_sequence_floor = existing_sequence_floor(&db_path, &config.metadata)?;

    // Hydrate into a temporary staging database and atomically move it into `metadata.redb`
    // only after decode and hydration succeed, so failed restores never leave a dirty DB.
    let staging_db_path = resolved_data_dir.join(format!(
        "metadata.redb.restore-{}.tmp",
        uuid::Uuid::new_v4()
    ));
    let staging_db = Arc::new(
        MetadataDb::open(&staging_db_path, &config.metadata)
            .context("Failed to open staging metadata database")?,
    );

    let runtime_config = Arc::new(RuntimeConfig::new(config, &config_path)?);

    let node_keypair = identity.device_keypair().clone();
    let cancel = CancellationToken::new();

    let combined_min_floor = match (existing_sequence_floor, min_sequence) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let restore_options = RecoveryRestoreOptions {
        allow_stale: allow_stale_capsule,
        allow_degraded_hosts,
        allow_partial,
        min_sequence_floor: combined_min_floor,
        checkpoint: parsed_checkpoint,
    };

    let rt = tokio::runtime::Runtime::new()?;
    let restore_res = rt.block_on(async {
        let network =
            start_network_runtime(node_keypair, runtime_config, None, cancel.clone()).await?;

        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        let res = match export {
            Some(export) => restore_from_export(
                &identity,
                &staging_db,
                &network.handle,
                &export,
                restore_options,
            )
            .await
            .map(|index_on_hosts| {
                print_export_notice(&export.0, index_on_hosts.is_some());
                (export.0, export.1, None)
            }),
            None => {
                restore_clean_machine(
                    &identity,
                    &staging_db,
                    &network.handle,
                    None,
                    restore_options,
                )
                .await
            }
        };

        cancel.cancel();
        let _ = network.task.await;
        res
    });

    let missing_parts = staging_db.missing_recovery_parts();

    // Release the redb file handle before cleaning up or renaming `staging_db_path`.
    drop(staging_db);

    let (header, payload, discovery_summary) = match restore_res {
        Ok(ok) => ok,
        Err(err) => {
            let _ = std::fs::remove_file(&staging_db_path);
            return Err(err.into());
        }
    };

    let previous_db_path = match replace_database(&staging_db_path, &db_path) {
        Ok(previous) => previous,
        Err(err) => {
            let _ = std::fs::remove_file(&staging_db_path);
            return Err(err).context("Failed to move hydrated staging database into place");
        }
    };

    if let Some(summary) = discovery_summary {
        println!(
            "Discovered Recovery Capsule #{} · Published {} · Confirmed across {} hosts",
            summary.capsule_sequence, summary.capsule_published_unix, summary.confirming_hosts
        );
        if parsed_checkpoint.is_none() && combined_min_floor.is_none() {
            eprintln!(
                "WARNING: Clean-machine restore ran without an offline checkpoint (--checkpoint) or sequence floor; cannot cryptographically rule out DHT rollback."
            );
        }
        if summary.confirming_hosts < 3 {
            eprintln!(
                "WARNING: Top Recovery Capsule confirmed by only {} independent host account(s) (< 3).",
                summary.confirming_hosts
            );
        }
        if summary.equivocation_detected {
            eprintln!(
                "WARNING: Capsule equivocation detected — multiple valid signed capsules share sequence #{} (timestamp {}).",
                summary.capsule_sequence, summary.capsule_published_unix
            );
        }
    }

    // Ensure the restored identity bundle, storage dirs, and default config.toml are persisted
    // so `backdit daemon` boots initialized immediately without manual setup (#2).
    if !bundle_path.exists() {
        if let Some(parent) = bundle_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        identity
            .save(&bundle_path)
            .context("Failed to persist restored identity bundle")?;
    }
    persist_restored_config_and_dirs(
        &config_path,
        &mut persisted_config,
        &resolved_data_dir,
        identity.account().account_id(),
        had_existing_config,
    )?;

    tracing::info!(
        sequence = header.sequence,
        created_at = header.created_at,
        files = payload.files.len(),
        packs = payload.packs.len(),
        placements = payload.placements.len(),
        db_path = %db_path.display(),
        "Disaster recovery successfully restored clean machine from capsule"
    );
    let missing_parts = missing_parts.context("Failed to read the restored catalog state")?;
    if missing_parts == 0 {
        println!("Disaster recovery successfully completed!");
    } else {
        eprintln!(
            "WARNING: Partial recovery. {missing_parts} part(s) of the recovery index could not be read, so some files are missing, listed without their data, or out of date."
        );
        eprintln!(
            "Copy what you need, then run `backdit recovery restore` again when more of your hosts are online. A new restore replaces this catalog, including anything backed up since."
        );
        eprintln!(
            "Until then this node does not update your recovery index. To give up on the missing parts, stop the daemon and run `backdit recovery accept-partial`."
        );
    }
    println!("Capsule sequence: {}", header.sequence);
    println!("Ciphertext size: {} bytes", header.ciphertext_len);
    println!("Database atomically hydrated at: {}", db_path.display());
    if let Some(previous) = previous_db_path {
        println!(
            "The previous database was kept at {}. It may list newer backups and the pieces this computer stores for others. Delete it once you no longer need it.",
            previous.display()
        );
    }
    println!(
        "Restored: {} files, {} packs, {} placements",
        payload.files.len(),
        payload.packs.len(),
        payload.placements.len(),
    );

    Ok(())
}

/// Pick the identity to restore: always the account the 24 words name.
///
/// An installed identity is reused only when it is that same account, which keeps this
/// computer's device key. Any other identity or data folder is left alone and refused,
/// because the restore replaces `metadata.redb`.
fn restore_identity(
    bundle_path: &std::path::Path,
    data_dir: &std::path::Path,
    mnemonic: &bip39::Mnemonic,
) -> Result<IdentityBundle> {
    let now = backdit::common::time::unix_timestamp().unwrap_or(0);
    let from_words = IdentityBundle::from_mnemonic(mnemonic, now)?;
    let account_id = from_words.account().account_id();

    let identity = match IdentityBundle::load(bundle_path) {
        Ok(installed) if installed.account().account_id() == account_id => installed,
        Ok(_) => bail!(
            "The identity at {} belongs to a different account than these 24 words. Nothing was changed. To restore this account next to it, use a separate --config-dir and --data-dir.",
            bundle_path.display()
        ),
        Err(IdentityError::NotFound { .. }) => from_words,
        Err(err) => bail!(
            "The identity at {} cannot be read: {err}. Nothing was changed. Fix the file, or move it aside and run this command again to recreate it from the 24 words.",
            bundle_path.display()
        ),
    };

    let marker_path = data_dir.join("account.id");
    match std::fs::read_to_string(&marker_path) {
        Ok(marker) if marker.trim() != account_id.to_string() => bail!(
            "The data folder {} holds another account's data. Nothing was changed. Use a different --data-dir.",
            data_dir.display()
        ),
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("Failed to read {}", marker_path.display()));
        }
    }
    Ok(identity)
}

fn apply_recovery_peers(config: &mut BackditConfig, peers: Vec<String>) {
    config.network.bootnodes.extend(peers);
}

/// Opens an export file before anything on this machine is changed.
fn read_export_file(
    path: &std::path::Path,
    mnemonic: &bip39::Mnemonic,
) -> Result<(RecoveryCapsuleHeader, RecoveryCapsulePayload)> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("Failed to read export file {}", path.display()))?;
    let account = AccountKeys::from_mnemonic(mnemonic)?;
    RecoveryCapsule::open_export(&bytes, &account).with_context(|| {
        format!(
            "Cannot use {}. It must be a complete file from `backdit recovery export`, made with the same 24 words",
            path.display()
        )
    })
}

fn print_export_notice(header: &RecoveryCapsuleHeader, asked_hosts: bool) {
    let hours = backdit::common::time::unix_timestamp()
        .unwrap_or(0)
        .saturating_sub(header.created_at)
        / 3600;
    let age = if hours < 48 {
        format!("{hours} hour(s)")
    } else {
        format!("{} days", hours / 24)
    };
    println!("Restored from an export file made {age} ago");
    eprintln!("WARNING: Backups made after the export are not in this file.");
    if !asked_hosts {
        eprintln!(
            "WARNING: No recovery index was found on any host, so it is not known whether a newer one exists. The next backup replaces it."
        );
    }
}

fn persist_restored_config_and_dirs(
    config_path: &std::path::Path,
    persisted_config: &mut BackditConfig,
    resolved_data_dir: &std::path::Path,
    account_id: backdit::account::AccountId,
    had_existing_config: bool,
) -> Result<()> {
    std::fs::create_dir_all(resolved_data_dir)
        .context("Failed to create restored data directory")?;
    std::fs::create_dir_all(&persisted_config.storage.data_dir)
        .context("Failed to create restored data directory")?;
    std::fs::create_dir_all(&persisted_config.storage.chunks_dir)
        .context("Failed to create restored chunks directory")?;
    backdit::init::write_storage_account_marker(resolved_data_dir, account_id).with_context(
        || {
            format!(
                "Failed to write restored account ownership marker in {}",
                resolved_data_dir.display()
            )
        },
    )?;
    if !had_existing_config {
        if let Some(parent) = config_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        persisted_config.storage.data_dir = resolved_data_dir.to_path_buf();
        persisted_config.save_to(config_path).with_context(|| {
            format!(
                "Failed to write restored config at {}",
                config_path.display()
            )
        })?;
    }
    Ok(())
}

/// Sequence of the last index published from an existing database, if it can be read.
///
/// A database in use is refused: replacing it would silently discard everything the running
/// daemon records from then on.
fn existing_sequence_floor(
    db_path: &std::path::Path,
    config: &backdit::config::MetadataConfig,
) -> Result<Option<u64>> {
    if !db_path.exists() {
        return Ok(None);
    }
    match MetadataDb::open(&db_path.to_path_buf(), config) {
        Ok(existing) => Ok(existing
            .last_published_capsule_seq()
            .ok()
            .filter(|&seq| seq > 0)),
        Err(err) => {
            let err = anyhow::Error::new(err);
            if super::helpers::is_db_lock_error(&err) {
                return Err(super::helpers::map_db_lock_error(err, false));
            }
            // Unreadable, which is a reason to restore.
            Ok(None)
        }
    }
}

/// Move the restored database into place and return where the previous one was kept.
///
/// The previous database gets a second name first, so `db_path` always exists.
fn replace_database(
    staging: &std::path::Path,
    db_path: &std::path::Path,
) -> std::io::Result<Option<PathBuf>> {
    let previous = if db_path.exists() {
        let previous =
            db_path.with_extension(format!("redb.before-restore-{}", uuid::Uuid::new_v4()));
        // exFAT and FAT have no hard links.
        if std::fs::hard_link(db_path, &previous).is_err()
            && let Err(err) = std::fs::copy(db_path, &previous)
        {
            let _ = std::fs::remove_file(&previous);
            return Err(err);
        }
        Some(previous)
    } else {
        None
    };
    if let Err(err) = backdit::common::fs::rename_resilient(staging, db_path) {
        if let Some(previous) = previous {
            let _ = std::fs::remove_file(previous);
        }
        return Err(err);
    }
    Ok(previous)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_and_checkpoint_use_the_configured_data_dir() {
        let mut config = BackditConfig::default();
        config.storage.data_dir = "/mnt/disk/backdit".into();
        assert_eq!(
            configured_data_dir(Ok(config)).unwrap(),
            PathBuf::from("/mnt/disk/backdit")
        );
        // A broken configuration must not fall back to another folder.
        assert!(configured_data_dir(Err(backdit::config::ConfigError::MissingSchema)).is_err());
    }

    #[test]
    fn recovery_peers_are_dialed_as_bootnodes_and_never_written_to_friends() {
        let mut config = BackditConfig::default();
        let peer_multiaddr =
            "/ip4/198.51.100.10/tcp/9010/p2p/12D3KooWRBhwfeP2Y4TCx1SM6s9rUoHhR5STiGwxBhgFRm3U3d3U"
                .to_string();
        apply_recovery_peers(&mut config, vec![peer_multiaddr.clone()]);
        assert_eq!(config.network.bootnodes, vec![peer_multiaddr]);
        assert!(config.network.friends.is_empty());
    }

    #[test]
    fn restore_keeps_installed_device_key_for_the_same_account() {
        let dir = tempfile::tempdir().unwrap();
        let bundle_path = dir.path().join("identity.bundle");
        let mnemonic = backdit::identity::generate_mnemonic().unwrap();

        // Clean machine: the words alone decide.
        let fresh = restore_identity(&bundle_path, dir.path(), &mnemonic).unwrap();
        fresh.save(&bundle_path).unwrap();
        backdit::init::write_storage_account_marker(dir.path(), fresh.account().account_id())
            .unwrap();

        let reused = restore_identity(&bundle_path, dir.path(), &mnemonic).unwrap();
        assert_eq!(reused.account().account_id(), fresh.account().account_id());
        assert_eq!(
            reused.device_keypair().public(),
            fresh.device_keypair().public()
        );
    }

    #[test]
    fn atomic_restore_replace_cleans_up_staging_and_replaces_target() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("metadata.redb");
        let staging = dir.path().join("metadata.redb.restore-test.tmp");
        std::fs::write(&staging, b"hydrated-db").unwrap();

        assert_eq!(replace_database(&staging, &dst).unwrap(), None);
        assert!(!staging.exists());
        assert_eq!(std::fs::read(&dst).unwrap(), b"hydrated-db");

        // Overwriting an existing metadata.redb also succeeds cleanly on Windows & Unix.
        let staging2 = dir.path().join("metadata.redb.restore-test2.tmp");
        std::fs::write(&staging2, b"hydrated-db-v2").unwrap();
        let previous = replace_database(&staging2, &dst).unwrap().unwrap();
        assert!(!staging2.exists());
        assert_eq!(std::fs::read(&dst).unwrap(), b"hydrated-db-v2");
        assert_eq!(std::fs::read(previous).unwrap(), b"hydrated-db");
    }

    #[test]
    fn failed_replacement_leaves_the_existing_database_alone() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("metadata.redb");
        std::fs::write(&dst, b"existing").unwrap();

        replace_database(&dir.path().join("missing.tmp"), &dst).unwrap_err();
        assert_eq!(std::fs::read(&dst).unwrap(), b"existing");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn restore_refuses_a_database_in_use() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.redb");
        let config = BackditConfig::default().metadata;
        assert_eq!(existing_sequence_floor(&path, &config).unwrap(), None);

        let running = MetadataDb::open(&path, &config).unwrap();
        let err = existing_sequence_floor(&path, &config).unwrap_err();
        assert!(err.to_string().contains("Stop the daemon"), "{err:#}");
        drop(running);
        assert_eq!(existing_sequence_floor(&path, &config).unwrap(), None);

        std::fs::write(&path, b"damaged").unwrap();
        assert_eq!(existing_sequence_floor(&path, &config).unwrap(), None);
    }

    #[test]
    fn restore_writes_default_config_account_marker_and_dirs_for_headless_daemon_boot() {
        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("cfg");
        let data_dir = dir.path().join("data");
        let chunks_dir = data_dir.join("chunks");
        let config_path = config_dir.join("config.toml");
        let bundle_path = config_dir.join("identity.bundle");

        let mnemonic = backdit::identity::generate_mnemonic().unwrap();
        let now = backdit::common::time::unix_timestamp().unwrap();
        let identity = IdentityBundle::from_mnemonic(&mnemonic, now).unwrap();
        std::fs::create_dir_all(&config_dir).unwrap();
        identity.save(&bundle_path).unwrap();

        let mut cfg = BackditConfig::default();
        cfg.storage.data_dir = data_dir.clone();
        cfg.storage.chunks_dir = chunks_dir.clone();
        cfg.storage.max_capacity_gb = 25;
        cfg.network.port = 9022;

        persist_restored_config_and_dirs(
            &config_path,
            &mut cfg,
            &data_dir,
            identity.account().account_id(),
            false,
        )
        .unwrap();

        assert!(config_path.exists());
        assert!(data_dir.is_dir());
        assert!(chunks_dir.is_dir());
        let marker_path = data_dir.join("account.id");
        assert!(marker_path.exists());
        let marker_contents = std::fs::read_to_string(&marker_path).unwrap();
        assert_eq!(marker_contents.len(), 64);
        assert_eq!(marker_contents, identity.account().account_id().to_string());

        let loaded = BackditConfig::load_from(&config_path).unwrap();
        assert_eq!(
            std::fs::canonicalize(&loaded.storage.data_dir).unwrap(),
            std::fs::canonicalize(&data_dir).unwrap()
        );
        assert_eq!(
            std::fs::canonicalize(&loaded.storage.chunks_dir).unwrap(),
            std::fs::canonicalize(&chunks_dir).unwrap()
        );
        assert_eq!(loaded.storage.max_capacity_gb, 25);
        assert_eq!(loaded.network.port, 9022);

        // Headless daemon boot validates runtime identity with zero manual file copies.
        let loaded_bundle = IdentityBundle::load(&bundle_path).unwrap();
        backdit::init::validate_runtime_identity(&loaded, &loaded_bundle).unwrap();
    }
}
