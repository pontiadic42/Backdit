use super::*;
use crate::recovery::RecoveryPublishConfig;
use std::sync::atomic::AtomicU8;

/// Every host works normally.
const NORMAL: u8 = 0;
/// Only the first host accepts a new root capsule, the others refuse it.
const ONE_ACCEPTS_ROOT: u8 = 1;
/// Hosts save the root capsule, but every reply is lost.
const ROOT_REPLIES_LOST: u8 = 2;
/// The first host is offline.
const FIRST_HOST_OFFLINE: u8 = 3;
/// Every host refuses a new root capsule.
const ALL_REFUSE_ROOT: u8 = 4;

struct Net {
    owner: Arc<IdentityBundle>,
    network: NetworkHandle,
    peers: Vec<PeerId>,
    mode: Arc<AtomicU8>,
    workers: WorkerSet,
    db: MetadataDb,
    file: Uuid,
    _temp: tempfile::TempDir,
}

impl Net {
    async fn start(seed: u16) -> Self {
        let now = current_time().unwrap();
        let owner = test_identity(seed, now);
        let owner_peer = owner.device_keypair().public().to_peer_id();
        let temp = tempfile::tempdir().unwrap();
        let workers = WorkerSet::new(CancellationToken::new());
        let mut hosts: HashMap<PeerId, Arc<HostService>> = HashMap::new();
        let mut peers = Vec::new();
        for idx in 0..16u16 {
            let hid = test_identity(300 + idx, now);
            let pid = hid.device_keypair().public().to_peer_id();
            let dir = temp.path().join(format!("host-{idx}"));
            std::fs::create_dir_all(&dir).unwrap();
            let mut cfg = BackditConfig::default();
            cfg.storage.data_dir = dir.clone();
            cfg.storage.max_capacity_gb = 10;
            let rcfg = Arc::new(RuntimeConfig::new(cfg, &dir.join("config.toml")).unwrap());
            let objects = HostedObjectStore::open(dir.join("hosted"), rcfg, workers.clone())
                .await
                .unwrap();
            let host_db = Arc::new(
                MetadataDb::open(&dir.join("host.redb"), &MetadataConfig::default()).unwrap(),
            );
            let svc = HostService::open(hid, host_db, objects, workers.clone())
                .await
                .unwrap();
            hosts.insert(pid, svc);
            peers.push(pid);
        }

        let mode = Arc::new(AtomicU8::new(NORMAL));
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(512);
        let (srv_mode, srv_peers) = (mode.clone(), peers.clone());
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    NetworkCommand::Placement {
                        peer,
                        request,
                        response,
                        ..
                    } => {
                        let svc = hosts.get(&peer).cloned();
                        let first = srv_peers[0] == peer;
                        let mode = srv_mode.load(Ordering::SeqCst);
                        tokio::spawn(async move {
                            let _ = response
                                .send(serve(svc, *request, owner_peer, first, mode, now).await);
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

        let db = MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap();
        let file = Uuid::new_v4();
        db.put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::new(64).unwrap(),
            id: file,
            name: "first.bin".into(),
            size: 4096,
            content_hash: [1; 32],
            nonce: [2; 24],
            merkle_root: [3; 32],
            created_at: now,
            expires_at: None,
        })
        .unwrap();
        Self {
            owner,
            network: NetworkHandle { cmd_tx },
            peers,
            mode,
            workers,
            db,
            file,
            _temp: temp,
        }
    }

    fn set(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }

    /// Publishes after a rename. Every publish with changes replaces the whole index.
    async fn publish_renamed(&self, name: &str) -> Result<u64, RecoveryError> {
        self.db.update_file_name(&self.file, name.into()).unwrap();
        // A fresh client pool each time, like the app after a restart.
        let pool = PlacementClientPool::new(
            self.owner.clone(),
            self.network.clone(),
            self.workers.clone(),
        );
        publish_recovery_capsule_with_config(
            &self.owner,
            &self.db,
            &self.network,
            Some(&pool),
            &self.peers,
            0,
            RecoveryPublishConfig {
                compact_delta_count: 1,
                ..RecoveryPublishConfig::default()
            },
        )
        .await
    }

    async fn cleanup(&self) {
        cleanup_pending_recovery_retirements(&self.owner, &self.db, &self.network, None)
            .await
            .unwrap();
    }

    fn retiring(&self) -> usize {
        self.db
            .load_local_recovery_state()
            .unwrap()
            .retiring_placements
            .len()
    }

    /// The file name that a clean computer gets back from the 24 words.
    async fn restored_name(&self) -> Result<String, RecoveryError> {
        let clean = MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap();
        restore_clean_machine(
            &self.owner,
            &clean,
            &self.network,
            Some(&self.peers),
            RecoveryRestoreOptions::default(),
        )
        .await?;
        Ok(clean.get_file(&self.file).unwrap().name)
    }
}

async fn serve(
    svc: Option<Arc<HostService>>,
    mut req: crate::network::protocol::Request,
    owner_peer: PeerId,
    first: bool,
    mode: u8,
    now: u64,
) -> Result<Response, crate::network::NetworkError> {
    use crate::network::NetworkError;
    use crate::network::protocol::RemoteError;
    let svc = svc.ok_or_else(|| NetworkError::PeerUnreachable("unknown".into()))?;
    if mode == FIRST_HOST_OFFLINE && first {
        return Err(NetworkError::PeerUnreachable("offline".into()));
    }
    let is_root = matches!(req.control.body, RequestOperation::StoreCapsule { .. });
    if is_root && (mode == ALL_REFUSE_ROOT || (mode == ONE_ACCEPTS_ROOT && !first)) {
        return Err(NetworkError::PlacementRejected(RemoteError::QuotaExceeded));
    }
    if !matches!(
        req.control.body,
        RequestOperation::Hello | RequestOperation::Prove { .. }
    ) {
        req.admit_for_test(&svc.admission(), owner_peer, current_time().unwrap_or(now))
            .map_err(|e| NetworkError::Protocol(e.to_string()))?;
    }
    let reply = svc
        .handle(req, owner_peer)
        .await
        .map_err(|e| NetworkError::Protocol(e.to_string()));
    if is_root && mode == ROOT_REPLIES_LOST {
        return Err(NetworkError::PeerUnreachable("connection lost".into()));
    }
    reply
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_index_survives_while_only_one_host_has_the_new_one() {
    let net = Net::start(41).await;
    net.publish_renamed("old.bin").await.unwrap();

    net.set(ONE_ACCEPTS_ROOT);
    net.publish_renamed("new.bin").await.unwrap();
    net.set(NORMAL);
    net.cleanup().await;
    assert_eq!(net.restored_name().await.unwrap(), "new.bin");

    // The only host with the new index is gone, so the older index has to work.
    net.set(FIRST_HOST_OFFLINE);
    assert_eq!(net.restored_name().await.unwrap(), "old.bin");
    net.set(NORMAL);

    // Repeated weak publishes must not pile up pieces.
    net.set(ONE_ACCEPTS_ROOT);
    for i in 0..3 {
        net.publish_renamed(&format!("weak-{i}.bin")).await.unwrap();
    }
    assert_eq!(net.retiring(), TOTAL_SHARDS);

    // Once enough hosts have a newer index, the old pieces are deleted.
    net.set(NORMAL);
    net.publish_renamed("final.bin").await.unwrap();
    assert_eq!(net.retiring(), 0);
    assert_eq!(net.restored_name().await.unwrap(), "final.bin");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn index_saved_by_hosts_survives_when_their_replies_are_lost() {
    let net = Net::start(42).await;
    net.publish_renamed("old.bin").await.unwrap();

    net.set(ROOT_REPLIES_LOST);
    net.publish_renamed("new.bin").await.unwrap_err();
    net.set(NORMAL);
    net.cleanup().await;
    assert_eq!(net.restored_name().await.unwrap(), "new.bin");

    net.publish_renamed("final.bin").await.unwrap();
    assert_eq!(net.retiring(), 0);
    assert_eq!(net.restored_name().await.unwrap(), "final.bin");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_index_is_cleaned_up() {
    let net = Net::start(43).await;
    net.publish_renamed("old.bin").await.unwrap();

    net.set(ALL_REFUSE_ROOT);
    net.publish_renamed("new.bin").await.unwrap_err();
    net.set(NORMAL);
    net.cleanup().await;
    assert_eq!(net.retiring(), 0);
    assert_eq!(net.restored_name().await.unwrap(), "old.bin");
}
