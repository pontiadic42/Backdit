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
    /// Peers that do not answer at all.
    offline: Arc<StdMutex<HashSet<PeerId>>>,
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
        let offline: Arc<StdMutex<HashSet<PeerId>>> = Arc::default();
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(256);
        let network = NetworkHandle { cmd_tx };
        let (srv_lost, srv_offline, srv_peers) = (lost.clone(), offline.clone(), peers.clone());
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
                        let is_offline = srv_offline.lock().unwrap().contains(&peer);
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
            offline,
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

    async fn repair(&self, db: &MetadataDb) -> usize {
        repair_degraded_capsule_segments(
            &self.owner,
            db,
            &self.network,
            Some(&self.pool),
            &self.peers,
            current_time().unwrap(),
        )
        .await
        .unwrap()
    }

    /// Restores into a new database. Hosts keep one session per device, so the owner's own
    /// clients have to reconnect afterwards.
    async fn restore(&mut self, name: &str) -> Result<RecoveryCapsulePayload, RecoveryError> {
        let result = restore_clean_machine(
            &self.owner,
            &self.db(name),
            &self.network,
            Some(&self.peers),
            RecoveryRestoreOptions::default(),
        )
        .await
        .map(|(_, payload, _)| payload);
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
async fn segment_below_eight_shards_is_rebuilt_from_the_local_catalog() {
    let mut mesh = Mesh::new(61, 400..418).await;
    let db = mesh.db("source.redb");
    add_file(&db, "in-base.txt");
    let seq1 = mesh.publish(&db, 0).await.unwrap();
    add_file(&db, "in-delta.txt");
    let seq2 = mesh.publish(&db, seq1).await.unwrap();

    // Seven of the 14 base shards are gone for good, so the base cannot be decoded.
    let state = db.load_local_recovery_state().unwrap();
    let old_root = state.published_root.clone().unwrap();
    assert_eq!(old_root.segments.len(), 2);
    let base = old_root.segments[0].clone();
    mesh.lost
        .lock()
        .unwrap()
        .extend(base.placements.iter().take(7).map(|p| p.placement_id));
    assert!(mesh.restore("before.redb").await.is_err());

    mesh.repair(&db).await;
    assert!(
        db.is_capsule_dirty().unwrap(),
        "an unrecoverable segment must trigger a new publish"
    );
    // The published root is untouched until its replacement is confirmed.
    let state = db.load_local_recovery_state().unwrap();
    assert!(state.published_root.as_ref() == Some(&old_root));

    let seq3 = mesh.publish(&db, seq2).await.unwrap();
    let state = db.load_local_recovery_state().unwrap();
    let root = state.published_root.unwrap();
    assert_eq!(root.sequence, seq3);
    assert!(
        root.segments
            .iter()
            .all(|s| s.segment_id != base.segment_id)
    );

    let payload = mesh.restore("after.redb").await.unwrap();
    let mut names: Vec<_> = payload
        .files
        .iter()
        .map(|f| f.manifest.name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["in-base.txt", "in-delta.txt"]);
    assert_eq!(mesh.repair(&db).await, 0);
    assert!(!db.is_capsule_dirty().unwrap());
    mesh.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_outage_does_not_replace_a_well_spread_segment() {
    let mut mesh = Mesh::new(62, 420..434).await;
    let db = mesh.db("source.redb");
    add_file(&db, "kept.txt");
    mesh.publish(&db, 0).await.unwrap();
    let before = db.load_local_recovery_state().unwrap();

    // Seven of the 14 hosts do not answer, and nobody else could take their place.
    mesh.offline
        .lock()
        .unwrap()
        .extend(mesh.peers.iter().take(7).copied());
    assert_eq!(mesh.repair(&db).await, 0);
    let during = db.load_local_recovery_state().unwrap();
    assert!(during.active_segments == before.active_segments);
    assert!(!db.is_capsule_dirty().unwrap());

    mesh.offline.lock().unwrap().clear();
    let payload = mesh.restore("after.redb").await.unwrap();
    assert_eq!(payload.files.len(), 1);
    mesh.stop().await;
}
