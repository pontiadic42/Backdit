//! Two installations of one account share a single recovery index on the hosts.
use super::*;
use crate::recovery::segment::RecoveryPublishConfig;
use crate::recovery::{RecoveryRestoreOptions, restore_clean_machine};
use std::sync::atomic::{AtomicBool, AtomicU64};

const HOSTS: u16 = 14;

struct Swarm {
    hosts: Arc<HashMap<PeerId, Arc<HostService>>>,
    /// While set, hosts keep a published root but the reply is lost.
    lose_capsule_replies: Arc<AtomicBool>,
    /// Hosts still advertise the root with this sequence but cannot hand it over.
    unreadable_sequence: Arc<AtomicU64>,
    /// While set, hosts refuse every piece for lack of storage credit.
    refuse_pieces: Arc<AtomicBool>,
    dir: tempfile::TempDir,
    now: u64,
}

struct Computer {
    identity: Arc<IdentityBundle>,
    db: MetadataDb,
    network: NetworkHandle,
    peers: Vec<PeerId>,
}

impl Swarm {
    async fn new(first_seed: u16) -> Self {
        let now = current_time().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let workers = WorkerSet::new(CancellationToken::new());
        let mut hosts = HashMap::new();
        for seed in first_seed..first_seed + HOSTS {
            let identity = test_identity(seed, now);
            let peer = identity.device_keypair().public().to_peer_id();
            let host_dir = dir.path().join(format!("host-{seed}"));
            std::fs::create_dir_all(&host_dir).unwrap();
            let mut config = BackditConfig::default();
            config.storage.data_dir = host_dir.clone();
            config.storage.max_capacity_gb = 10;
            let config =
                Arc::new(RuntimeConfig::new(config, &host_dir.join("config.toml")).unwrap());
            let store = HostedObjectStore::open(host_dir.join("hosted"), config, workers.clone())
                .await
                .unwrap();
            let db = Arc::new(MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap());
            let service = HostService::open(identity, db, store, workers.clone())
                .await
                .unwrap();
            hosts.insert(peer, service);
        }
        Self {
            hosts: Arc::new(hosts),
            lose_capsule_replies: Arc::default(),
            unreadable_sequence: Arc::default(),
            refuse_pieces: Arc::default(),
            dir,
            now,
        }
    }

    /// A computer set up with the words of account `seed`, on its own device identity.
    fn computer(&self, seed: u16, name: &str) -> Computer {
        let identity = test_identity(seed, self.now);
        let device = identity.device_keypair().public().to_peer_id();
        let peers: Vec<PeerId> = self.hosts.keys().copied().collect();
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(256);
        let hosts = Arc::clone(&self.hosts);
        let lose_replies = Arc::clone(&self.lose_capsule_replies);
        let unreadable = Arc::clone(&self.unreadable_sequence);
        let refuse_pieces = Arc::clone(&self.refuse_pieces);
        let providers = peers.clone();
        tokio::spawn(async move {
            while let Some(command) = cmd_rx.recv().await {
                match command {
                    NetworkCommand::Placement {
                        peer,
                        request,
                        response,
                        ..
                    } => {
                        let service = Arc::clone(&hosts[&peer]);
                        let lose_replies = Arc::clone(&lose_replies);
                        let unreadable = unreadable.load(Ordering::Relaxed);
                        let refuse_pieces = refuse_pieces.load(Ordering::Relaxed);
                        tokio::spawn(async move {
                            let mut request = *request;
                            if refuse_pieces
                                && matches!(request.control.body, RequestOperation::Store { .. })
                            {
                                let _ =
                                    response
                                        .send(Err(crate::network::NetworkError::PlacementRejected(
                                        crate::network::protocol::RemoteError::InsufficientCredit,
                                    )));
                                return;
                            }
                            let lost = lose_replies.load(Ordering::Relaxed)
                                && matches!(
                                    request.control.body,
                                    RequestOperation::StoreCapsule { .. }
                                );
                            let protocol =
                                |e: String| Err(crate::network::NetworkError::Protocol(e));
                            if !matches!(
                                request.control.body,
                                RequestOperation::Hello | RequestOperation::Prove { .. }
                            ) && let Err(e) = request.admit_for_test(
                                &service.admission(),
                                device,
                                current_time().unwrap(),
                            ) {
                                let _ = response.send(protocol(e.to_string()));
                                return;
                            }
                            let reply = match service.handle(request, device).await {
                                Ok(_) if lost => protocol("reply lost".into()),
                                Ok(reply) => match &reply.control.body {
                                    ResponseOperation::CapsuleFound { header }
                                        if header.sequence == unreadable =>
                                    {
                                        protocol("root unreadable".into())
                                    }
                                    _ => Ok(reply),
                                },
                                Err(e) => protocol(e.to_string()),
                            };
                            let _ = response.send(reply);
                        });
                    }
                    NetworkCommand::GetProviders { response, .. } => {
                        let _ = response.send(Ok(providers.iter().copied().collect()));
                    }
                    NetworkCommand::GetConnectedPeers { response } => {
                        let _ = response.send(providers.clone());
                    }
                    _ => {}
                }
            }
        });
        Computer {
            identity,
            db: MetadataDb::open(
                &self.dir.path().join(format!("{name}.redb")),
                &MetadataConfig::default(),
            )
            .unwrap(),
            network: NetworkHandle { cmd_tx },
            peers,
        }
    }
}

impl Computer {
    fn add_file(&self, name: &str) {
        let created_at = current_time().unwrap();
        self.db
            .put_file(&FileManifest {
                storage: FileStorage::Direct,
                profile: StripeProfile::new(64).unwrap(),
                id: Uuid::new_v4(),
                name: name.into(),
                size: 0,
                content_hash: [1; 32],
                nonce: [2; 24],
                merkle_root: [3; 32],
                created_at,
                expires_at: None,
            })
            .unwrap();
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<_> = self
            .db
            .list_files()
            .unwrap()
            .into_iter()
            .map(|file| file.name)
            .collect();
        names.sort();
        names
    }

    async fn publish_with(&self, replace_newer_index: bool) -> Result<u64, RecoveryError> {
        // Sequences are milliseconds; keep two computers from publishing in the same one.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        publish_recovery_capsule_with_config(
            &self.identity,
            &self.db,
            &self.network,
            None,
            &self.peers,
            0,
            RecoveryPublishConfig {
                replace_newer_index,
                allow_degraded_hosts: true,
                ..Default::default()
            },
        )
        .await
    }

    async fn publish(&self) -> Result<u64, RecoveryError> {
        self.publish_with(false).await
    }

    async fn restore(&self, options: RecoveryRestoreOptions) -> Result<(), RecoveryError> {
        restore_clean_machine(&self.identity, &self.db, &self.network, None, options)
            .await
            .map(|_| ())
    }
}

#[tokio::test]
async fn second_computer_with_the_same_words_cannot_silently_replace_the_index() {
    let swarm = Swarm::new(300).await;
    let first = swarm.computer(40, "first");
    let second = swarm.computer(40, "second");
    assert_ne!(
        first.identity.device_keypair().public(),
        second.identity.device_keypair().public()
    );

    first.add_file("first.txt");
    let published = first.publish().await.unwrap();
    second.add_file("second.txt");
    match second.publish().await {
        Err(RecoveryError::NewerIndexElsewhere { sequence }) => assert_eq!(sequence, published),
        other => panic!("the first computer's index was replaced: {other:?}"),
    }

    // The words still recover the first computer's files, and it can keep publishing.
    let recovered = swarm.computer(40, "recovered");
    recovered.restore(Default::default()).await.unwrap();
    assert_eq!(recovered.files(), ["first.txt"]);
    first.add_file("later.txt");
    first.publish().await.unwrap();

    // A recovered computer continues from the index it restored, and then the old one must stop.
    let successor = swarm.computer(40, "successor");
    successor.restore(Default::default()).await.unwrap();
    successor.add_file("successor.txt");
    successor.publish().await.unwrap();
    first.add_file("too-late.txt");
    assert!(matches!(
        first.publish().await,
        Err(RecoveryError::NewerIndexElsewhere { .. })
    ));

    // The user can still decide which computer counts.
    second.publish_with(true).await.unwrap();
    second.add_file("second-again.txt");
    second.publish().await.unwrap();
}

/// v0.1.23 did not record which roots it sent. When it stopped before it noted the publish, the
/// first start of a newer version has to recognise that root by its segments.
#[tokio::test]
async fn an_index_that_an_older_version_did_not_finish_is_recognised_as_our_own() {
    let swarm = Swarm::new(340).await;
    let computer = swarm.computer(42, "computer");
    computer.add_file("one.txt");
    computer.publish().await.unwrap();

    for cleaned_up_first in [false, true] {
        computer.add_file("two.txt");
        swarm.lose_capsule_replies.store(true, Ordering::Relaxed);
        computer.publish().await.unwrap_err();
        swarm.lose_capsule_replies.store(false, Ordering::Relaxed);
        computer.db.clear_attempted_recovery_roots().unwrap();
        if cleaned_up_first {
            // The maintenance cycle may run before the next publish.
            let (identity, network) = (&computer.identity, &computer.network);
            cleanup_pending_recovery_retirements(identity, &computer.db, network, None)
                .await
                .unwrap();
        }
        computer.publish().await.unwrap();
    }
    let unfinished = computer.db.unfinished_recovery_segments().unwrap();
    assert!(unfinished.is_empty());

    // An index with a segment from elsewhere is still not replaced.
    let successor = swarm.computer(42, "successor");
    successor.restore(Default::default()).await.unwrap();
    successor.add_file("three.txt");
    successor.publish().await.unwrap();
    computer.add_file("four.txt");
    assert!(matches!(
        computer.publish().await,
        Err(RecoveryError::NewerIndexElsewhere { .. })
    ));
}

#[tokio::test]
async fn own_index_is_recognised_after_lost_replies_and_a_deliberately_old_restore() {
    let swarm = Swarm::new(320).await;
    let computer = swarm.computer(41, "computer");
    computer.add_file("one.txt");
    let old = computer.publish().await.unwrap();

    // Every host stores the next index, but the computer never hears back.
    computer.add_file("two.txt");
    swarm.lose_capsule_replies.store(true, Ordering::Relaxed);
    for _ in 0..2 {
        let error = computer.publish().await.unwrap_err();
        assert!(
            matches!(error, RecoveryError::CapsuleResolutionFailed),
            "{error}"
        );
    }
    swarm.lose_capsule_replies.store(false, Ordering::Relaxed);
    let newest = computer.publish().await.unwrap();
    assert!(newest > old);
    assert!(computer.db.attempted_recovery_roots().unwrap().is_empty());

    // The newest index reaches only half of the hosts, and none of them can hand it over.
    let mut lagging = computer;
    let all_peers = lagging.peers.clone();
    lagging.peers.truncate(all_peers.len() / 2);
    lagging.add_file("three.txt");
    let unreadable = lagging.publish_with(false).await.unwrap();
    swarm
        .unreadable_sequence
        .store(unreadable, Ordering::Relaxed);
    let restored = swarm.computer(41, "restored");
    let allow_stale = RecoveryRestoreOptions {
        allow_stale: true,
        ..Default::default()
    };
    restored.restore(allow_stale).await.unwrap();
    assert_eq!(restored.files(), ["one.txt", "two.txt"]);
    // Choosing the older index also means it may replace the newer one.
    restored.add_file("four.txt");
    assert!(restored.publish().await.unwrap() > unreadable);
}

#[tokio::test]
async fn an_index_inside_the_root_is_not_replaced_by_another_computer() {
    let swarm = Swarm::new(380).await;
    let first = swarm.computer(46, "first");
    let second = swarm.computer(46, "second");
    let config_dir = tempfile::tempdir().unwrap();
    let account = first.identity.account().account_id();
    let record =
        crate::recovery::lost_database::PublishedIndexRecord::new(config_dir.path(), account);
    swarm.refuse_pieces.store(true, Ordering::Relaxed);
    first.add_file("first.txt");
    first.publish().await.unwrap();
    record.update(&first.db).unwrap();
    first.add_file("more.txt");
    first.publish().await.unwrap();

    // The root lists no segments, which must not look like an index of the second computer.
    second.add_file("second.txt");
    for refuse in [true, false] {
        swarm.refuse_pieces.store(refuse, Ordering::Relaxed);
        assert!(matches!(
            second.publish().await,
            Err(RecoveryError::NewerIndexElsewhere { .. })
        ));
    }

    // An installation that lost its database gets such an index back as well.
    let lost = swarm.computer(46, "lost");
    assert!(record.is_newer_than(&lost.db, swarm.now).unwrap().is_some());
    lost.restore(Default::default()).await.unwrap();
    assert!(lost.db.is_recovery_index_known().unwrap());
    assert_eq!(lost.files(), ["first.txt", "more.txt"]);
    lost.publish().await.unwrap();
}

#[tokio::test]
async fn a_lost_or_older_database_gets_the_newer_file_list_back() {
    let swarm = Swarm::new(360).await;
    let now = current_time().unwrap();
    let current = swarm.computer(44, "current");
    let config_dir = tempfile::tempdir().unwrap();
    let account = current.identity.account().account_id();
    let record =
        crate::recovery::lost_database::PublishedIndexRecord::new(config_dir.path(), account);
    current.add_file("one.txt");
    current.publish().await.unwrap();
    assert!(record.is_newer_than(&current.db, now).unwrap().is_none());
    record.update(&current.db).unwrap();

    // `older` stands for a copy of the database from this moment, `lost` for an empty one.
    let older = swarm.computer(44, "older");
    older.restore(Default::default()).await.unwrap();
    assert!(record.is_newer_than(&older.db, now).unwrap().is_none());
    current.add_file("two.txt");
    current.publish().await.unwrap();
    record.update(&current.db).unwrap();
    let lost = swarm.computer(44, "lost");

    for (computer, new_file) in [(older, "three.txt"), (lost, "four.txt")] {
        assert_eq!(record.is_newer_than(&computer.db, now).unwrap(), Some(now));
        // A restart does not start the wait again.
        assert_eq!(
            record.is_newer_than(&computer.db, now + 3600).unwrap(),
            Some(now)
        );
        assert!(!computer.db.is_recovery_index_known().unwrap());
        computer.add_file(new_file);
        assert!(matches!(
            computer.publish().await,
            Err(RecoveryError::RestorePending)
        ));
        computer.restore(Default::default()).await.unwrap();
        assert!(computer.db.is_recovery_index_known().unwrap());
        computer.publish().await.unwrap();
        record.update(&computer.db).unwrap();
    }
    let next = swarm.computer(44, "next");
    next.restore(Default::default()).await.unwrap();
    assert_eq!(
        next.files(),
        ["four.txt", "one.txt", "three.txt", "two.txt"]
    );

    // The record of another account says nothing about this one.
    let other = swarm.computer(45, "other");
    let record = crate::recovery::lost_database::PublishedIndexRecord::new(
        config_dir.path(),
        other.identity.account().account_id(),
    );
    assert!(record.is_newer_than(&other.db, now).unwrap().is_none());
}

#[tokio::test]
async fn new_backups_before_the_restore_keep_the_old_file_list() {
    let swarm = Swarm::new(340).await;
    let lost = swarm.computer(42, "lost");
    lost.add_file("old.txt");
    lost.publish().await.unwrap();

    // The replacement makes a backup before it reaches any host with the old index.
    let replacement = swarm.computer(42, "replacement");
    replacement
        .db
        .set_recovery_restore_pending(current_time().unwrap())
        .unwrap();
    replacement.add_file("new.txt");
    assert!(matches!(
        replacement.publish().await,
        Err(RecoveryError::RestorePending)
    ));

    replacement.restore(Default::default()).await.unwrap();
    assert_eq!(replacement.files(), ["new.txt", "old.txt"]);
    assert!(replacement.db.is_capsule_dirty().unwrap());
    replacement.publish().await.unwrap();
    let next = swarm.computer(42, "next");
    next.restore(Default::default()).await.unwrap();
    assert_eq!(next.files(), ["new.txt", "old.txt"]);
    assert!(!next.db.is_capsule_dirty().unwrap());

    // Words without any index: new backups are held back for a day only.
    let unused = swarm.computer(43, "unused");
    let day_ago = current_time().unwrap() - RESTORE_PENDING_HOLD_SECS;
    unused.db.set_recovery_restore_pending(day_ago).unwrap();
    unused.add_file("first.txt");
    unused.publish().await.unwrap();
    assert!(
        unused
            .db
            .recovery_restore_pending_since()
            .unwrap()
            .is_none()
    );
}
