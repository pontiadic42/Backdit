use super::*;
use crate::config::{BackditConfig, MetadataConfig};
use crate::metadata::{FileManifest, FileStorage, StripeProfile};
use crate::network::NetworkCommand;
use crate::network::protocol::HostService;
use crate::recovery::segment::seal_root_capsule;
use crate::recovery::{RecoveryCapsule, RecoveryCheckpoint};
use crate::runtime_config::RuntimeConfig;
use crate::storage::HostedObjectStore;
use std::path::Path;
use tokio::sync::mpsc;

fn test_identity(seed: u8, now: u64) -> Arc<IdentityBundle> {
    let words = bip39::Mnemonic::from_entropy(&[seed; 32]).unwrap();
    Arc::new(IdentityBundle::from_mnemonic(&words, now - 10).unwrap())
}

/// Answers like one host that holds `root`, or like a network without any host.
fn network_with_index(
    root: Option<crate::recovery::segment::RecoveryRootCapsule>,
    owner_peer: PeerId,
    temp: &Path,
    workers: WorkerSet,
) -> NetworkHandle {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(32);
    let dir = temp.join("index-host");
    tokio::spawn(async move {
        let now = current_time().unwrap();
        let mut host = None;
        if let Some(root) = root {
            let id = test_identity(2, now);
            std::fs::create_dir_all(&dir).unwrap();
            let mut cfg = BackditConfig::default();
            cfg.storage.data_dir = dir.clone();
            cfg.storage.max_capacity_gb = 10;
            let cfg = Arc::new(RuntimeConfig::new(cfg, &dir.join("config.toml")).unwrap());
            let store = HostedObjectStore::open(dir.join("hosted"), cfg, workers.clone())
                .await
                .unwrap();
            store
                .store_capsule(root.header.locator, root)
                .await
                .unwrap();
            let db = Arc::new(MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap());
            let peer = id.device_keypair().public().to_peer_id();
            let service = HostService::open(id, db, store, workers).await.unwrap();
            host = Some((peer, service));
        }
        while let Some(cmd) = cmd_rx.recv().await {
            let peers: Vec<PeerId> = host.iter().map(|(peer, _)| *peer).collect();
            match cmd {
                NetworkCommand::GetProviders { response, .. } => {
                    let _ = response.send(Ok(peers.into_iter().collect()));
                }
                NetworkCommand::GetConnectedPeers { response } => {
                    let _ = response.send(peers);
                }
                NetworkCommand::PlacementAddresses { response, .. } => {
                    let _ = response.send(vec![]);
                }
                NetworkCommand::Placement {
                    request, response, ..
                } => {
                    let (_, service) = host.as_ref().unwrap();
                    let mut request = *request;
                    if !matches!(
                        request.control.body,
                        RequestOperation::Hello | RequestOperation::Prove { .. }
                    ) {
                        request
                            .admit_for_test(
                                &service.admission(),
                                owner_peer,
                                current_time().unwrap(),
                            )
                            .unwrap();
                    }
                    let answer = service.handle(request, owner_peer).await;
                    let _ =
                        response
                            .send(answer.map_err(|e| {
                                crate::network::NetworkError::Protocol(e.to_string())
                            }));
                }
                _ => {}
            }
        }
    });
    NetworkHandle { cmd_tx }
}

fn index_on_host(
    owner: &IdentityBundle,
    sequence: u64,
) -> crate::recovery::segment::RecoveryRootCapsule {
    let body = crate::recovery::segment::RecoveryRootBody {
        format_version: crate::recovery::segment::ROOT_BODY_VERSION,
        account_id: owner.account().account_id(),
        sequence,
        timestamp: current_time().unwrap(),
        host_directory: vec![],
        segments: vec![],
    };
    seal_root_capsule(&body, owner.account(), sequence, 0, [0u8; 32]).unwrap()
}

fn export_with_one_file(
    owner: &IdentityBundle,
    sequence: u64,
) -> (
    crate::recovery::RecoveryCapsuleHeader,
    RecoveryCapsulePayload,
) {
    let manifest = FileManifest {
        storage: FileStorage::Direct,
        profile: StripeProfile::default(),
        id: Uuid::new_v4(),
        name: "photo.jpg".into(),
        size: 1024,
        content_hash: [1; 32],
        nonce: [2; 24],
        merkle_root: [3; 32],
        created_at: 1000,
        expires_at: None,
    };
    let payload = RecoveryCapsulePayload::new(
        vec![crate::recovery::capsule::CapsuleFileEntry { manifest }],
        vec![],
        vec![],
        vec![],
        vec![],
    );
    let bytes = RecoveryCapsule::seal_export(&payload, owner.account(), sequence)
        .unwrap()
        .encode();
    RecoveryCapsule::open_export(&bytes, owner.account()).unwrap()
}

fn listed_files(db: &MetadataDb) -> usize {
    db.export_recovery_payload().unwrap().files.len()
}

#[tokio::test]
async fn export_file_is_refused_when_hosts_have_a_newer_index() {
    let owner = test_identity(1, current_time().unwrap());
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let temp = tempfile::tempdir().unwrap();
    let workers = WorkerSet::new(CancellationToken::new());
    let network = network_with_index(
        Some(index_on_host(&owner, 200)),
        owner_peer,
        temp.path(),
        workers.clone(),
    );
    let db = MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap();

    let older = export_with_one_file(&owner, 100);
    let options = RecoveryRestoreOptions::default();
    let err = restore_from_export(&owner, &db, &network, &older, options)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("newer recovery index"), "{err}");
    assert_eq!(listed_files(&db), 0);

    let forced = RecoveryRestoreOptions {
        allow_stale: true,
        ..options
    };
    restore_from_export(&owner, &db, &network, &older, forced)
        .await
        .unwrap();
    assert_eq!(listed_files(&db), 1);

    let newer = export_with_one_file(&owner, 300);
    let db = MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap();
    let on_hosts = restore_from_export(&owner, &db, &network, &newer, options)
        .await
        .unwrap();
    assert_eq!(on_hosts.unwrap().capsule_sequence, 200);
    assert_eq!(listed_files(&db), 1);

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn export_file_restores_without_any_host_but_respects_the_checkpoint_and_account() {
    let owner = test_identity(1, current_time().unwrap());
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let temp = tempfile::tempdir().unwrap();
    let workers = WorkerSet::new(CancellationToken::new());
    let network = network_with_index(None, owner_peer, temp.path(), workers);
    let db = MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap();
    let export = export_with_one_file(&owner, 100);

    let options = RecoveryRestoreOptions {
        checkpoint: Some(
            RecoveryCheckpoint::from_parts(owner.account().account_id(), 101, [7; 32]).unwrap(),
        ),
        ..RecoveryRestoreOptions::default()
    };
    let err = restore_from_export(&owner, &db, &network, &export, options)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("older than"), "{err}");

    let other = test_identity(3, current_time().unwrap());
    let options = RecoveryRestoreOptions::default();
    let err = restore_from_export(&other, &db, &network, &export, options)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("another account"), "{err}");
    assert_eq!(listed_files(&db), 0);

    let on_hosts = restore_from_export(&owner, &db, &network, &export, options)
        .await
        .unwrap();
    assert!(on_hosts.is_none());
    assert_eq!(listed_files(&db), 1);
}
