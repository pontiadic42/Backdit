use super::*;

/// In-memory hosts whose shard reads can be made to fail per peer.
struct Mesh {
    owner: Arc<IdentityBundle>,
    peers: Vec<PeerId>,
    network: NetworkHandle,
    pool: PlacementClientPool,
    workers: WorkerSet,
    /// Shards their hosts report as gone.
    lost: Arc<StdMutex<HashSet<PlacementId>>>,
    /// How many more shard downloads fail before hosts answer again.
    failing_gets: Arc<StdMutex<usize>>,
    responder: tokio::task::JoinHandle<()>,
    temp: tempfile::TempDir,
}

impl Mesh {
    async fn new(owner_seed: u16, host_seeds: std::ops::Range<u16>) -> Self {
        let now = current_time().unwrap();
        let owner = test_identity(owner_seed, now);
        let owner_peer = owner.device_keypair().public().to_peer_id();
        let temp = tempfile::tempdir().unwrap();
        let workers = WorkerSet::new(CancellationToken::new());
        let mut hosts: HashMap<PeerId, Arc<HostService>> = HashMap::new();
        let mut peers = Vec::new();
        for seed in host_seeds {
            let id = test_identity(seed, now);
            let peer = id.device_keypair().public().to_peer_id();
            let dir = temp.path().join(format!("host-{seed}"));
            std::fs::create_dir_all(&dir).unwrap();
            let mut cfg = BackditConfig::default();
            cfg.storage.data_dir = dir.clone();
            cfg.storage.max_capacity_gb = 10;
            let cfg = Arc::new(RuntimeConfig::new(cfg, &dir.join("config.toml")).unwrap());
            let objects = HostedObjectStore::open(dir.join("hosted"), cfg, workers.clone())
                .await
                .unwrap();
            let db = Arc::new(MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap());
            let service = HostService::open(id, db, objects, workers.clone())
                .await
                .unwrap();
            hosts.insert(peer, service);
            peers.push(peer);
        }

        let lost: Arc<StdMutex<HashSet<PlacementId>>> = Arc::default();
        let failing_gets: Arc<StdMutex<usize>> = Arc::default();
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(256);
        let network = NetworkHandle { cmd_tx };
        let (srv_lost, srv_failing, srv_peers) =
            (lost.clone(), failing_gets.clone(), peers.clone());
        let responder = tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    NetworkCommand::Placement {
                        peer,
                        request,
                        response,
                        ..
                    } => {
                        let service = hosts.get(&peer).cloned();
                        let is_offline =
                            matches!(request.control.body, RequestOperation::Get { .. }) && {
                                let mut left = srv_failing.lock().unwrap();
                                let fail = *left > 0;
                                *left = left.saturating_sub(1);
                                fail
                            };
                        let is_lost = match &request.control.body {
                            RequestOperation::Audit { placement, .. }
                            | RequestOperation::Get { placement, .. } => {
                                srv_lost.lock().unwrap().contains(placement)
                            }
                            _ => false,
                        };
                        tokio::spawn(async move {
                            let result = if is_offline {
                                Err(crate::network::NetworkError::PeerUnreachable(
                                    "simulated offline host".into(),
                                ))
                            } else if is_lost {
                                Err(crate::network::NetworkError::PlacementRejected(
                                    crate::network::protocol::RemoteError::NotFound,
                                ))
                            } else {
                                serve(service.unwrap(), *request, owner_peer).await
                            };
                            let _ = response.send(result);
                        });
                    }
                    NetworkCommand::GetProviders { response, .. } => {
                        let _ = response.send(Ok(srv_peers.iter().copied().collect()));
                    }
                    NetworkCommand::GetConnectedPeers { response } => {
                        let _ = response.send(srv_peers.clone());
                    }
                    _ => {}
                }
            }
        });
        let pool = PlacementClientPool::new(owner.clone(), network.clone(), workers.clone());
        Self {
            owner,
            peers,
            network,
            pool,
            workers,
            lost,
            failing_gets,
            responder,
            temp,
        }
    }

    fn db(&self, name: &str) -> MetadataDb {
        MetadataDb::open(&self.temp.path().join(name), &MetadataConfig::default()).unwrap()
    }

    async fn publish(&self, db: &MetadataDb, prev: u64) -> Result<u64, RecoveryError> {
        publish_recovery_capsule_with_pool(
            &self.owner,
            db,
            &self.network,
            Some(&self.pool),
            &self.peers,
            prev,
        )
        .await
    }

    /// Restores and returns the file names. Hosts keep one session per device, so the owner's own
    /// clients have to reconnect afterwards.
    async fn restore(
        &mut self,
        db: &MetadataDb,
        allow_partial: bool,
    ) -> Result<Vec<String>, RecoveryError> {
        let result = restore_clean_machine(
            &self.owner,
            db,
            &self.network,
            Some(&self.peers),
            RecoveryRestoreOptions {
                allow_partial,
                ..RecoveryRestoreOptions::default()
            },
        )
        .await
        .map(|(_, payload, _)| {
            let mut names: Vec<_> = payload.files.into_iter().map(|f| f.manifest.name).collect();
            names.sort_unstable();
            names
        });
        self.pool = PlacementClientPool::new(
            self.owner.clone(),
            self.network.clone(),
            self.workers.clone(),
        );
        result
    }

    async fn stop(self) {
        drop(self.pool);
        self.workers
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
        drop(self.network);
        let _ = self.responder.await;
    }
}

async fn serve(
    service: Arc<HostService>,
    mut request: Request,
    owner: PeerId,
) -> Result<Response, crate::network::NetworkError> {
    if !matches!(
        request.control.body,
        RequestOperation::Hello | RequestOperation::Prove { .. }
    ) {
        request
            .admit_for_test(&service.admission(), owner, current_time().unwrap())
            .map_err(|e| crate::network::NetworkError::Protocol(e.to_string()))?;
    }
    service
        .handle(request, owner)
        .await
        .map_err(|e| crate::network::NetworkError::Protocol(e.to_string()))
}

fn add_file(db: &MetadataDb, name: &str) {
    db.put_file(&FileManifest {
        storage: FileStorage::Direct,
        profile: StripeProfile::new(64).unwrap(),
        id: Uuid::new_v4(),
        name: name.into(),
        size: 1024,
        content_hash: [11u8; 32],
        nonce: [12u8; 24],
        merkle_root: [13u8; 32],
        created_at: current_time().unwrap(),
        expires_at: None,
    })
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_retries_segments_whose_hosts_fail_briefly() {
    let mut mesh = Mesh::new(63, 440..454).await;
    let source = mesh.db("source.redb");
    add_file(&source, "kept.txt");
    mesh.publish(&source, 0).await.unwrap();

    // Every host fails long enough to use up the client's own three quick retries.
    *mesh.failing_gets.lock().unwrap() = 3 * TOTAL_SHARDS;
    let restored = mesh.db("restored.redb");
    assert_eq!(mesh.restore(&restored, false).await.unwrap(), ["kept.txt"]);
    assert_eq!(restored.missing_recovery_parts().unwrap(), 0);
    mesh.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partial_restore_is_opt_in_and_never_replaces_the_complete_index() {
    let mut mesh = Mesh::new(64, 460..478).await;
    let source = mesh.db("source.redb");
    add_file(&source, "in-base.txt");
    let seq1 = mesh.publish(&source, 0).await.unwrap();
    add_file(&source, "in-delta.txt");
    let seq2 = mesh.publish(&source, seq1).await.unwrap();

    let root = source
        .load_local_recovery_state()
        .unwrap()
        .published_root
        .unwrap();
    assert_eq!(root.segments.len(), 2);
    mesh.lost.lock().unwrap().extend(
        root.segments[1]
            .placements
            .iter()
            .take(7)
            .map(|p| p.placement_id),
    );

    // By default nothing is restored, and the error says what is wrong.
    let untouched = mesh.db("untouched.redb");
    let err = mesh.restore(&untouched, false).await.unwrap_err();
    assert!(
        matches!(
            err,
            RecoveryError::SegmentsUnreadable {
                unreadable: 1,
                total: 2,
                ..
            }
        ),
        "{err}"
    );
    assert!(untouched.list_files().unwrap().is_empty());

    let partial = mesh.db("partial.redb");
    assert_eq!(mesh.restore(&partial, true).await.unwrap(), ["in-base.txt"]);
    assert_eq!(partial.missing_recovery_parts().unwrap(), 1);

    // The incomplete catalog must not replace the index, even after new changes.
    add_file(&partial, "new.txt");
    let err = mesh.publish(&partial, seq2).await.unwrap_err();
    assert!(matches!(err, RecoveryError::PartialCatalog(1)), "{err}");

    // The hosts come back: a full restore still finds everything.
    let lost = std::mem::take(&mut *mesh.lost.lock().unwrap());
    let full = mesh.db("full.redb");
    assert_eq!(
        mesh.restore(&full, true).await.unwrap(),
        ["in-base.txt", "in-delta.txt"]
    );
    assert_eq!(full.missing_recovery_parts().unwrap(), 0);

    // Or the owner gives up on the missing part and publishes what is left.
    *mesh.lost.lock().unwrap() = lost;
    partial.set_missing_recovery_parts(0).unwrap();
    mesh.publish(&partial, seq2).await.unwrap();
    let accepted = mesh.db("accepted.redb");
    assert_eq!(
        mesh.restore(&accepted, false).await.unwrap(),
        ["in-base.txt", "new.txt"]
    );
    mesh.stop().await;
}
