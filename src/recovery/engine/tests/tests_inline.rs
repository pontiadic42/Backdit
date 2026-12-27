use super::*;
use crate::network::protocol::RemoteError;
use std::sync::atomic::AtomicBool;

fn file(name: &str, seed: u8, now: u64) -> FileManifest {
    FileManifest {
        storage: FileStorage::Direct,
        profile: StripeProfile::new(64).unwrap(),
        id: Uuid::new_v4(),
        name: name.into(),
        size: 1024,
        content_hash: [seed; 32],
        nonce: [seed + 1; 24],
        merkle_root: [seed + 2; 32],
        created_at: now - 50,
        expires_at: None,
    }
}

#[tokio::test]
async fn index_is_published_and_restored_while_hosts_refuse_pieces_for_lack_of_credit() {
    let now = current_time().unwrap();
    let owner = test_identity(5, now);
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let temp = tempfile::tempdir().unwrap();
    let workers = WorkerSet::new(CancellationToken::new());
    let mut hosts: HashMap<PeerId, Arc<HostService>> = HashMap::new();
    for idx in 300u16..316 {
        let hid = test_identity(idx, now);
        let dir = temp.path().join(format!("host-{idx}"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = BackditConfig::default();
        cfg.storage.data_dir = dir.clone();
        cfg.storage.max_capacity_gb = 10;
        let rcfg = Arc::new(RuntimeConfig::new(cfg, &dir.join("config.toml")).unwrap());
        let store = HostedObjectStore::open(dir.join("hosted"), rcfg, workers.clone())
            .await
            .unwrap();
        let host_db = Arc::new(MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap());
        let svc = HostService::open(hid.clone(), host_db, store, workers.clone())
            .await
            .unwrap();
        hosts.insert(hid.device_keypair().public().to_peer_id(), svc);
    }
    let peers: Vec<PeerId> = hosts.keys().copied().collect();
    let hosts = Arc::new(hosts);
    let no_credit = Arc::new(AtomicBool::new(true));
    let roots_sent = Arc::new(AtomicUsize::new(0));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(256);
    let network = NetworkHandle { cmd_tx };
    let (known, refuse, roots) = (peers.clone(), no_credit.clone(), roots_sent.clone());
    let responder = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                NetworkCommand::Placement {
                    peer,
                    request,
                    response,
                    ..
                } => {
                    let svc = hosts[&peer].clone();
                    let refuse = refuse.load(Ordering::Acquire);
                    let roots = roots.clone();
                    tokio::spawn(async move {
                        let mut req = *request;
                        match req.control.body {
                            RequestOperation::Store { .. } if refuse => {
                                let error = crate::network::NetworkError::PlacementRejected(
                                    RemoteError::InsufficientCredit,
                                );
                                let _ = response.send(Err(error));
                                return;
                            }
                            RequestOperation::StoreCapsule { .. } => {
                                roots.fetch_add(1, Ordering::AcqRel);
                            }
                            _ => {}
                        }
                        if !matches!(
                            req.control.body,
                            RequestOperation::Hello | RequestOperation::Prove { .. }
                        ) {
                            req.admit_for_test(
                                &svc.admission(),
                                owner_peer,
                                current_time().unwrap(),
                            )
                            .unwrap();
                        }
                        let reply = svc.handle(req, owner_peer).await.map_err(|error| {
                            crate::network::NetworkError::Protocol(error.to_string())
                        });
                        let _ = response.send(reply);
                    });
                }
                NetworkCommand::GetProviders { response, .. } => {
                    let _ = response.send(Ok(known.iter().copied().collect()));
                }
                NetworkCommand::GetConnectedPeers { response } => {
                    let _ = response.send(known.clone());
                }
                _ => {}
            }
        }
    });

    let db = MetadataDb::open(&temp.path().join("src.redb"), &MetadataConfig::default()).unwrap();
    let publish = async || {
        // A new pool each time: hosts that refused a piece are not asked again for minutes.
        let pool = PlacementClientPool::new(owner.clone(), network.clone(), workers.clone());
        let mut sequence = 0;
        // The second time, every host is already known to refuse pieces.
        for _ in 0..2 {
            sequence = publish_recovery_capsule_with_config(
                &owner,
                &db,
                &network,
                Some(&pool),
                &peers,
                0,
                crate::recovery::segment::RecoveryPublishConfig::default(),
            )
            .await
            .unwrap();
        }
        sequence
    };
    let restored = async || {
        let clean = MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap();
        let (header, _, _) = restore_clean_machine(
            &owner,
            &clean,
            &network,
            Some(&peers),
            RecoveryRestoreOptions::default(),
        )
        .await
        .unwrap();
        let mut names: Vec<_> = clean
            .list_files()
            .unwrap()
            .into_iter()
            .map(|file| file.name)
            .collect();
        names.sort();
        (header.sequence, names, clean.is_capsule_dirty().unwrap())
    };

    // No host takes a piece from the start: the root carries the whole catalog.
    db.put_file(&file("first", 10, now)).unwrap();
    let sequence = publish().await;
    assert_eq!(roots_sent.load(Ordering::Acquire), 16, "sent once per host");
    assert_eq!(restored().await, (sequence, vec!["first".into()], true));

    // With credit the index goes back to normal segments.
    no_credit.store(false, Ordering::Release);
    db.put_file(&file("second", 20, now)).unwrap();
    let sequence = publish().await;
    assert_eq!(
        restored().await,
        (sequence, vec!["first".into(), "second".into()], false)
    );

    // Credit runs out later: the root carries only what the segments do not have yet.
    no_credit.store(true, Ordering::Release);
    db.put_file(&file("third", 30, now)).unwrap();
    let sequence = publish().await;
    assert_eq!(
        restored().await,
        (
            sequence,
            vec!["first".into(), "second".into(), "third".into()],
            true
        )
    );
    responder.abort();
}
