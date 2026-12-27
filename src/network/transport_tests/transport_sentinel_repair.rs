use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checks_and_repairs_resume_after_the_clock_was_ahead_for_a_while() {
    let mut hosts = Vec::new();
    for entropy in 160..174 {
        hosts.push(Disk::new(entropy).launch(false).await);
    }
    let owner = Disk::new(174).launch(false).await;
    for host in &hosts {
        owner_pool(&owner, host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
    }
    let controller = file_controller(&owner).await;
    let input = owner.disk.temp.path().join("clock.bin");
    tokio::fs::write(&input, b"CLOCK_JUMP_".repeat(128))
        .await
        .unwrap();
    let file = controller.upload_file(input).await.unwrap();
    let version = owner
        .db
        .get_backup_intent(file)
        .unwrap()
        .unwrap()
        .file_version_id;
    let key = crate::metadata::repair_policy::RepairKey {
        file,
        version,
        stripe: 0,
    };
    let mut sentinel = crate::sentinel::Sentinel::new(
        owner.db.clone(),
        owner.network.handle.clone(),
        owner.disk.config.clone(),
    )
    .with_identity_bundle(owner.disk.identity.clone())
    .with_placement_pool(controller.placement_clients())
    .with_durability_monitor(controller.durability_monitor());

    // While the clock is a year ahead no host accepts our requests, so all of them look offline.
    let now = crate::common::time::unix_timestamp().unwrap();
    let ahead = now + 365 * 86_400;
    for host in &hosts {
        let peer = host.peer().to_bytes();
        for outcome in [
            crate::metadata::OutboundAuditOutcome::MerklePass,
            crate::metadata::OutboundAuditOutcome::Unreachable,
        ] {
            let at = if outcome == crate::metadata::OutboundAuditOutcome::MerklePass {
                now
            } else {
                ahead
            };
            owner.db.record_outbound_audit(&peer, outcome, at).unwrap();
        }
    }
    sentinel
        .check_offline_bans(ahead, &mut std::collections::HashSet::new())
        .await;
    assert!(owner.db.repair_job(key).unwrap().unwrap().updated_at >= ahead);

    // The clock is right again, and a host has lost its piece.
    let later = now + 5 * 3600;
    sentinel.recover_from_clock_jump(later);
    let due = owner.db.due_repairs(later, 8).unwrap();
    assert!(due.iter().any(|job| job.key == key), "repair must be due");
    let lost = &hosts[0];
    let piece = lost.db.list_hosted_placements().unwrap()[0]
        .receipt
        .placement_id;
    lost.objects
        .delete_for_owner(piece, owner.disk.identity.account().account_id())
        .await
        .unwrap();
    // The next check is due one normal interval after the correction, not in a year.
    let next_check = later + 4 * 3600;
    sentinel.run_risk_based_audits(next_check).await;
    let stats = owner.db.get_peer(&lost.peer().to_bytes()).unwrap().unwrap();
    assert_eq!(stats.merkle_audits_fail + stats.full_fetch_audits_fail, 1);
    owner
        .db
        .request_manual_repair(key, next_check, &Default::default())
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_started_while_the_clock_was_ahead_can_still_be_repaired() {
    use crate::metadata::envelope::{deserialize, serialize};
    use crate::metadata::{TABLE_BACKUP_INTENTS, TABLE_PLACEMENTS};
    use redb::ReadableTable;

    let mut hosts = Vec::new();
    for entropy in 175..190 {
        hosts.push(Disk::new(entropy).launch(false).await);
    }
    let owner = Disk::new(190).launch(false).await;
    for host in &hosts {
        owner_pool(&owner, host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
    }
    let controller = file_controller(&owner).await;
    let input = owner.disk.temp.path().join("ahead.bin");
    tokio::fs::write(&input, b"STARTED_AHEAD_".repeat(128))
        .await
        .unwrap();
    let file = controller.upload_file(input.clone()).await.unwrap();
    tokio::fs::remove_file(input).await.unwrap();

    // An upload that was started a year ahead and finished later keeps the future times.
    let ahead = crate::common::time::unix_timestamp().unwrap() + 365 * 86_400;
    let tx = owner.db.db.begin_write().unwrap();
    {
        let mut table = tx.open_table(TABLE_BACKUP_INTENTS).unwrap();
        let mut backup: crate::metadata::BackupIntent = deserialize(
            table
                .get(file.as_bytes().as_slice())
                .unwrap()
                .unwrap()
                .value(),
        )
        .unwrap();
        backup.created_at = ahead;
        table
            .insert(
                file.as_bytes().as_slice(),
                serialize(&backup).unwrap().as_slice(),
            )
            .unwrap();
        let mut table = tx.open_table(TABLE_PLACEMENTS).unwrap();
        let rows: Vec<crate::metadata::PlacementRecord> = table
            .iter()
            .unwrap()
            .map(|entry| deserialize(entry.unwrap().1.value()).unwrap())
            .collect();
        for mut row in rows {
            row.created_at = ahead;
            row.updated_at = ahead;
            table
                .insert(
                    row.id.as_bytes().as_slice(),
                    serialize(&row).unwrap().as_slice(),
                )
                .unwrap();
        }
    }
    tx.commit().unwrap();

    let lost = hosts
        .iter()
        .find(|host| !host.db.list_hosted_placements().unwrap().is_empty())
        .unwrap();
    let piece = lost.db.list_hosted_placements().unwrap()[0]
        .receipt
        .placement_id;
    lost.objects
        .delete_for_owner(piece, owner.disk.identity.account().account_id())
        .await
        .unwrap();
    let repair = controller.repair_file(file).await.unwrap();
    assert_eq!(repair.shards_regenerated, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_audit_background_verifies_and_enforces_metered_mode() {
    use crate::{
        bandwidth::{BandwidthManager, TransferVolumeTracker},
        config::BackditConfig,
        controller::{ControllerError, placements::OwnerTransfers},
        runtime_config::RuntimeConfig,
    };

    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(122).launch(false).await;
        let owner = Disk::new(123).launch(false).await;
        let pool = owner_pool(&owner, &host).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(
            RuntimeConfig::new(BackditConfig::default(), &dir.path().join("config.toml")).unwrap(),
        );
        let now = crate::common::time::unix_timestamp().unwrap();
        let tracker = Arc::new(TransferVolumeTracker::new(now));
        let bw = Arc::new(BandwidthManager::new(tracker, &cfg.active().bandwidth, now));
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            owner.db.clone(),
            pool,
            owner.workers.clone(),
        )
        .with_bandwidth(bw)
        .with_config(cfg.clone());

        let bytes: Arc<[u8]> = Arc::from(b"BACKGROUND_AUDIT_METERED_MODE_CHECK_2026".repeat(64));
        let journal = transfers
            .prepare_store(owner_intent(&host, &bytes))
            .await
            .unwrap();
        let id = owner.db.get_journal(journal).unwrap().unwrap().placements[0];
        transfers.apply_store(journal, bytes).await.unwrap();

        assert!(!transfers.is_metered());
        transfers.audit_background(id).await.unwrap();

        cfg.update(|c| {
            c.bandwidth.metered_mode = true;
            Ok(())
        })
        .unwrap();
        assert!(transfers.is_metered());
        assert!(matches!(
            transfers.audit_background(id).await,
            Err(ControllerError::Network(NetworkError::ResourceUnavailable))
        ));

        cfg.update(|c| {
            c.bandwidth.metered_mode = false;
            Ok(())
        })
        .unwrap();
        transfers.audit_background(id).await.unwrap();

        drop(transfers);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_that_returns_after_being_offline_is_audited_again() {
    use crate::controller::placements::OwnerTransfers;

    tokio::time::timeout(Duration::from_secs(60), async {
        let host = Disk::new(161).launch(false).await;
        let owner = Disk::new(162).launch(false).await;
        let pool = owner_pool(&owner, &host).await;
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            owner.db.clone(),
            pool.clone(),
            owner.workers.clone(),
        );
        let bytes: Arc<[u8]> = Arc::from(b"RETURNING_HOST_".repeat(64));
        let journal = transfers
            .prepare_store(owner_intent(&host, &bytes))
            .await
            .unwrap();
        transfers.apply_store(journal, bytes).await.unwrap();

        // The host passed its last audit 30 hours ago, was then unreachable, and is back now.
        let now = crate::common::time::unix_timestamp().unwrap();
        let peer = host.peer().to_bytes();
        let mut stats = crate::metadata::PeerStats {
            last_seen: now,
            last_successful_audit: now - 30 * 3600,
            last_audit_timestamp: now - 5 * 3600,
            offline_repairs_queued: true,
            ..Default::default()
        };
        stats.record_availability_sample(false);
        assert!(stats.is_offline(now));
        owner.db.put_peer(&peer, &stats).unwrap();

        crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(pool)
        .run_risk_based_audits(now)
        .await;

        let stats = owner.db.get_peer(&peer).unwrap().unwrap();
        assert!(
            !stats.is_offline(now),
            "a passed audit clears the offline mark"
        );
        assert!(!stats.offline_repairs_queued);

        drop(transfers);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sentinel_risk_audits_populate_stats_hosts_health_and_audit_coverage() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 180..194 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(195).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("sentinel-pass.bin");
        let bytes = b"SENTINEL_V2_PASS_REGRESSION_".repeat(128);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();

        let (app, token) = file_api(&owner, controller.clone());
        let pre_file = file_api_get(&app, &token, &format!("/api/v1/files/{file}")).await;
        assert_eq!(pre_file["health_status"], "unknown");
        let pre_metrics = file_api_get(&app, &token, "/api/v1/metrics").await;
        assert_eq!(pre_metrics["percent_recently_audited"], 0.0);

        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor());

        let now = crate::common::time::unix_timestamp().unwrap();
        sentinel.run_risk_based_audits(now).await;

        // Every host peer now has populated PeerStats with last_successful_audit >= now.
        for host in &hosts {
            let stats = owner
                .db
                .get_peer(&host.peer().to_bytes())
                .unwrap()
                .expect("sentinel audit must persist PeerStats");
            assert!(stats.last_successful_audit >= now);
            assert!(stats.successful_audits >= 1);
            assert!(stats.score >= 1);
            assert!(stats.merkle_audits_pass + stats.full_fetch_audits_pass >= 1);
        }

        // /api/v1/peers/hosting-my-data is populated from active placement records.
        let hosts_resp = file_api_get(&app, &token, "/api/v1/peers/hosting-my-data").await;
        assert_eq!(hosts_resp["total"], 14);
        for peer_info in hosts_resp["peers"].as_array().unwrap() {
            assert_eq!(peer_info["shards_hosted"], 1);
            let passes = peer_info["quick_check_pass"].as_u64().unwrap()
                + peer_info["data_proof_pass"].as_u64().unwrap();
            assert!(passes >= 1);
            assert!(peer_info["last_audit_timestamp"].as_u64().unwrap() >= now);
        }

        // Uploaded file transitions from "unknown" to "healthy", and percent_recently_audited hits 100%.
        let post_file = file_api_get(&app, &token, &format!("/api/v1/files/{file}")).await;
        assert_eq!(post_file["health_status"], "healthy");
        assert_eq!(post_file["durability"]["state"], "durable");
        let post_metrics = file_api_get(&app, &token, "/api/v1/metrics").await;
        assert_eq!(post_metrics["percent_recently_audited"], 100.0);

        drop(app);
        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_without_any_connection_does_not_judge_others_as_offline() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let host = Disk::new(163).launch(false).await;
        let owner = Disk::new(164).launch(false).await;
        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        );
        assert!(!sentinel.own_node_is_connected().await);
        owner_pool(&owner, &host).await;
        assert!(sentinel.own_node_is_connected().await);

        drop(sentinel);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sentinel_risk_audits_penalize_and_enqueue_repair_on_missing_or_corrupt_shard() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 196..210 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(211).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("sentinel-fail.bin");
        let bytes = b"SENTINEL_V2_FAIL_REGRESSION_".repeat(128);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();

        // A restore leaves its pieces on disk. A week later the cleanup removes them.
        let output = owner.disk.temp.path().join("restored.bin");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert!(controller.get_owned_cache_usage().await.unwrap() > 0);
        assert_eq!(controller.clean_restored_shards().await.unwrap(), (0, 0));
        let make_cache_old = || {
            for hash in std::fs::read_dir(controller.shard_store.root())
                .unwrap()
                .filter_map(|bucket| std::fs::read_dir(bucket.unwrap().path()).ok())
                .flatten()
            {
                std::fs::File::options()
                    .write(true)
                    .open(hash.unwrap().path())
                    .unwrap()
                    .set_modified(
                        std::time::SystemTime::now() - Duration::from_secs(8 * 24 * 60 * 60),
                    )
                    .unwrap();
            }
        };
        make_cache_old();
        let (removed, _) = controller.clean_restored_shards().await.unwrap();
        assert!(removed >= 8, "removed {removed}");
        assert_eq!(controller.get_owned_cache_usage().await.unwrap(), 0);
        // The file is still restorable, and its pieces are on disk again for the check below.
        tokio::fs::remove_file(&output).await.unwrap();
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(&output).await.unwrap(), bytes);
        make_cache_old();

        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let (_, victim_row) = &rows[0];
        let victim_host = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim_row.host.as_ref().unwrap().account_id
            })
            .unwrap();
        let victim_peer = victim_host.peer();

        // Remove the sealed shard on victim_host so its PlacementStreams RPC fails immediately.
        victim_host
            .objects
            .delete_for_owner(victim_row.id, victim_row.owner_account_id)
            .await
            .unwrap();

        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor());

        let now = crate::common::time::unix_timestamp().unwrap();
        sentinel.run_risk_based_audits(now).await;

        // Victim peer was penalized immediately (-10) and marked Suspect.
        let victim_stats = owner
            .db
            .get_peer(&victim_peer.to_bytes())
            .unwrap()
            .expect("victim peer stats must exist");
        // Victim host holds both file_a (corrupt: -10) and file_b (healthy: +1), so net score <= -9.
        assert!(victim_stats.score <= -9, "score={}", victim_stats.score);
        assert_eq!(
            victim_stats.risk_level(),
            crate::metadata::RiskLevel::Suspect
        );
        assert!(
            victim_stats.merkle_audits_fail + victim_stats.full_fetch_audits_fail >= 1,
            "fail counters should increment"
        );

        // Repair job was enqueued for the degraded stripe.
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };
        assert!(
            owner.db.repair_job(key).unwrap().is_some(),
            "sentinel failure must enqueue stripe repair"
        );
        // With a repair waiting, old restored pieces are kept.
        assert_eq!(controller.clean_restored_shards().await.unwrap(), (0, 0));
        assert!(controller.get_owned_cache_usage().await.unwrap() > 0);

        // File health reflects degraded/at_risk status (13/14 verified).
        let (app, token) = file_api(&owner, controller.clone());
        let file_info = file_api_get(&app, &token, &format!("/api/v1/files/{file}")).await;
        assert_eq!(file_info["health_status"], "at_risk");
        assert_eq!(file_info["durability"]["state"], "degraded");

        drop(app);
        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

async fn lose_piece(hosts: &[Node], row: &crate::metadata::PlacementRecord) {
    let account = row.host.as_ref().unwrap().account_id;
    let host = hosts
        .iter()
        .find(|h| h.endpoint().account == account)
        .unwrap();
    assert!(
        host.objects
            .delete_for_owner(row.id, row.owner_account_id)
            .await
            .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_repair_reports_when_missing_pieces_were_not_replaced() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // Only 14 hosts: a lost piece has no independent host to move to.
        let mut hosts = Vec::new();
        for entropy in 140..154 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(154).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        // Never put two pieces on one host, so a lost piece really has nowhere to go.
        owner
            .disk
            .config
            .update(|cfg| {
                cfg.network.allow_degraded_open_mesh = false;
                Ok(())
            })
            .unwrap();
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("repair-report.bin");
        tokio::fs::write(&input, b"REPAIR_REPORT_".repeat(256))
            .await
            .unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let (app, token) = file_api(&owner, controller.clone());
        let path = format!("/api/v1/files/{file}/repair");

        let healthy = file_api_post(&app, &token, &path).await;
        assert_eq!(healthy["status"], "healthy", "{healthy}");
        assert_eq!(healthy["chunks_unrepaired"], 0);

        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        lose_piece(&hosts, &rows[0].1).await;
        let no_host = file_api_post(&app, &token, &path).await;
        assert_eq!(no_host["status"], "incomplete", "{no_host}");
        assert_eq!(no_host["shards_regenerated"], 0);
        assert_eq!(no_host["chunks_unrepaired"], 1);

        // One spare host for two missing pieces: progress, but not a finished repair.
        hosts.push(Disk::new(155).launch(false).await);
        owner_pool(&owner, &hosts[14])
            .await
            .discover(hosts[14].peer())
            .await
            .unwrap();
        lose_piece(&hosts, &rows[1].1).await;
        let partial = file_api_post(&app, &token, &path).await;
        assert_eq!(partial["status"], "incomplete", "{partial}");
        assert_eq!(partial["shards_regenerated"], 1);
        assert_eq!(partial["chunks_unrepaired"], 1);

        // The host whose piece was replaced is free again and takes the last one.
        let finished = file_api_post(&app, &token, &path).await;
        assert_eq!(finished["status"], "repaired", "{finished}");
        assert_eq!(finished["shards_regenerated"], 1);
        assert_eq!(finished["chunks_unrepaired"], 0);

        // Repair switched off does nothing, so it must not report success either.
        owner
            .disk
            .config
            .update(|cfg| {
                cfg.repair.enabled = false;
                Ok(())
            })
            .unwrap();
        let disabled = file_api_post(&app, &token, &path).await;
        assert_eq!(disabled["status"], "incomplete", "{disabled}");
        assert_eq!(disabled["chunks_unrepaired"], 1);

        drop(app);
        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_sweep_continues_with_unchecked_pieces_after_a_restart() {
    use crate::controller::placements::OwnerTransfers;

    tokio::time::timeout(Duration::from_secs(60), async {
        let host = Disk::new(165).launch(false).await;
        let owner = Disk::new(166).launch(false).await;
        let pool = owner_pool(&owner, &host).await;
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            owner.db.clone(),
            pool.clone(),
            owner.workers.clone(),
        );
        const PIECES: usize = 16;
        for n in 0..PIECES {
            let bytes: Arc<[u8]> = Arc::from(format!("PIECE_{n}_").repeat(64).into_bytes());
            let journal = transfers
                .prepare_store(owner_intent(&host, &bytes))
                .await
                .unwrap();
            transfers.apply_store(journal, bytes).await.unwrap();
        }

        // Every round is a restarted node. A new host gets 5 checks per round: the 4 pieces
        // that waited longest plus 1 at random.
        let start = crate::common::time::unix_timestamp().unwrap();
        for round in 0..4u64 {
            crate::sentinel::Sentinel::new(
                owner.db.clone(),
                owner.network.handle.clone(),
                owner.disk.config.clone(),
            )
            .with_identity_bundle(owner.disk.identity.clone())
            .with_placement_pool(pool.clone())
            .run_risk_based_audits(start + round * 5 * 3600)
            .await;
        }
        assert_eq!(owner.db.placement_audit_times().unwrap().len(), PIECES);

        drop(transfers);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_source_repair_avoids_wan_fetch_and_falls_back_when_modified() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // Launch 16 hosts so we have 14 initial hosts + 2 fresh replacement hosts.
        let mut hosts = Vec::new();
        for entropy in 212..228 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(228).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("local-repair.bin");
        let original_bytes = b"LOCAL_SOURCE_REPAIR_DATA_".repeat(256);
        tokio::fs::write(&input, &original_bytes).await.unwrap();
        let file = controller.upload_file(input.clone()).await.unwrap();
        let canonical_input = std::fs::canonicalize(&input).unwrap();

        // 1. Local source path is persisted locally and never included in Recovery Capsules.
        assert_eq!(
            owner.db.get_local_source_path(&file).unwrap(),
            Some(canonical_input)
        );
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };

        // Delete 1 shard on a host to trigger repair onto a fresh host.
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let (_, victim1_row) = &rows[0];
        let victim1_host = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim1_row.host.as_ref().unwrap().account_id
            })
            .unwrap();
        victim1_host
            .objects
            .delete_for_owner(victim1_row.id, victim1_row.owner_account_id)
            .await
            .unwrap();

        let before_local = crate::metrics::snapshot().repairs_from_local_source_total;
        let before_ctrl_local = controller
            .local_source_repairs
            .load(std::sync::atomic::Ordering::Relaxed);
        let before_ctrl_p2p = controller
            .p2p_repairs
            .load(std::sync::atomic::Ordering::Relaxed);
        let before_ctrl_fetched = controller
            .repair_p2p_bytes_fetched
            .load(std::sync::atomic::Ordering::Relaxed);

        let published1 = controller.repair_stripe(key).await.unwrap();
        assert_eq!(
            published1,
            crate::controller::repair::RepairOutcome::Repaired(1)
        );

        let after1 = crate::metrics::snapshot();
        assert!(
            after1.repairs_from_local_source_total > before_local,
            "global local-source repair metric must increment"
        );
        assert_eq!(
            controller
                .local_source_repairs
                .load(std::sync::atomic::Ordering::Relaxed),
            before_ctrl_local + 1,
            "untouched local source must repair via local source"
        );
        assert_eq!(
            controller
                .p2p_repairs
                .load(std::sync::atomic::Ordering::Relaxed),
            before_ctrl_p2p,
            "untouched local source must not trigger P2P reconstruction"
        );
        assert_eq!(
            controller
                .repair_p2p_bytes_fetched
                .load(std::sync::atomic::Ordering::Relaxed),
            before_ctrl_fetched,
            "zero WAN reconstruction fetches should occur when local source matches"
        );

        // 2. Modify 1 byte on disk and delete another surviving shard -> must seamlessly fall back to 8-of-14 P2P repair.
        let mut modified = original_bytes.clone();
        modified[42] ^= 0xFF;
        tokio::fs::write(&input, &modified).await.unwrap();

        let rows_after1 = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let (_, victim2_row) = rows_after1
            .iter()
            .find(|(j, r)| {
                j.state == crate::metadata::JournalState::Committed
                    && r.state == crate::metadata::PlacementState::Committed
                    && r.shard_index != victim1_row.shard_index
            })
            .unwrap()
            .clone();
        let victim2_host = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim2_row.host.as_ref().unwrap().account_id
            })
            .unwrap();
        victim2_host
            .objects
            .delete_for_owner(victim2_row.id, victim2_row.owner_account_id)
            .await
            .unwrap();

        let before2 = crate::metrics::snapshot();
        let before2_ctrl_local = controller
            .local_source_repairs
            .load(std::sync::atomic::Ordering::Relaxed);
        let before2_ctrl_p2p = controller
            .p2p_repairs
            .load(std::sync::atomic::Ordering::Relaxed);
        let before2_ctrl_fetched = controller
            .repair_p2p_bytes_fetched
            .load(std::sync::atomic::Ordering::Relaxed);
        let published2 = controller.repair_stripe(key).await.unwrap();
        assert_eq!(
            published2,
            crate::controller::repair::RepairOutcome::Repaired(1)
        );

        let after2 = crate::metrics::snapshot();
        assert!(
            after2.repairs_from_p2p_total > before2.repairs_from_p2p_total,
            "global P2P repair metric must increment on fallback"
        );
        assert_eq!(
            controller
                .local_source_repairs
                .load(std::sync::atomic::Ordering::Relaxed),
            before2_ctrl_local,
            "modified local source must not be used for repair"
        );
        assert_eq!(
            controller
                .p2p_repairs
                .load(std::sync::atomic::Ordering::Relaxed),
            before2_ctrl_p2p + 1,
            "modified local source must fall back to 8-of-14 P2P reconstruction"
        );
        assert!(
            controller
                .repair_p2p_bytes_fetched
                .load(std::sync::atomic::Ordering::Relaxed)
                > before2_ctrl_fetched,
            "P2P reconstruction fallback must reconstruct stripe bytes from peers"
        );

        // Download still restores the exact original unmodified content.
        let restored_path = owner.disk.temp.path().join("restored-local-repair.bin");
        controller
            .download_file(file, restored_path.clone())
            .await
            .unwrap();
        assert_eq!(std::fs::read(&restored_path).unwrap(), original_bytes);

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repair_reuses_hosts_when_every_host_already_holds_a_piece() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 40..54 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(54).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("fourteen-hosts.bin");
        let bytes = b"FOURTEEN_HOSTS_REPAIR_".repeat(256);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        assert_eq!(
            backup.policy,
            crate::metadata::BackupPolicy::IndependentHosts
        );
        let committed = || -> Vec<_> {
            owner
                .db
                .placements_for_chunk(file, backup.file_version_id, 0)
                .unwrap()
                .into_iter()
                .filter(|(journal, row)| {
                    journal.state == crate::metadata::JournalState::Committed
                        && row.state == crate::metadata::PlacementState::Committed
                })
                .map(|(_, row)| row)
                .collect()
        };
        let lost = committed().remove(0);
        let lost_account = lost.host.as_ref().unwrap().account_id;
        hosts
            .iter()
            .find(|host| host.disk.identity.account().account_id() == lost_account)
            .unwrap()
            .objects
            .delete_for_owner(lost.id, lost.owner_account_id)
            .await
            .unwrap();
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };

        // Whoever insists on 14 different hosts keeps them.
        let allow_sharing = |allow: bool| {
            owner
                .disk
                .config
                .update(|config| {
                    config.network.allow_degraded_open_mesh = allow;
                    Ok(())
                })
                .unwrap();
        };
        allow_sharing(false);
        assert!(matches!(
            controller.repair_stripe(key).await,
            Err(crate::controller::ControllerError::InsufficientPeers { .. })
        ));

        allow_sharing(true);
        assert_eq!(
            controller.repair_stripe(key).await.unwrap(),
            crate::controller::repair::RepairOutcome::Repaired(1)
        );
        let rows = committed();
        assert_eq!(rows.len(), 14);
        assert!(
            rows.iter()
                .all(|row| row.host.as_ref().unwrap().account_id != lost_account),
            "the host that lost the piece must not get it back"
        );
        assert_eq!(
            owner.db.get_backup_intent(file).unwrap().unwrap().policy,
            crate::metadata::BackupPolicy::DegradedAlpha,
            "the rebalance may spread the pieces again once there are more hosts"
        );

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_file_and_healthy_repair_clear_stale_pressure_and_worker_keeps_manual_false() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 230..244 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(245).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("stale-pressure-sync.bin");
        tokio::fs::write(&input, b"AUDIT_AND_REPAIR_LIFECYCLE_".repeat(128))
            .await
            .unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };
        let rows: Vec<_> = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap()
            .into_iter()
            .map(|(_, row)| row)
            .collect();
        assert_eq!(rows.len(), crate::config::TOTAL_SHARDS);

        let row_base = rows
            .iter()
            .map(|r| r.updated_at)
            .max()
            .unwrap_or_else(|| crate::common::time::unix_timestamp().unwrap());
        let mut policy = crate::metadata::repair_policy::RepairPolicy {
            confirmation_spacing_secs: 1,
            evidence_fresh_secs: 15,
            cooldown_secs: 1,
            critical_grace_secs: 1,
            urgent_grace_secs: 1,
            watch_grace_secs: 60,
            healthy_grace_secs: 60,
            ..crate::metadata::repair_policy::RepairPolicy::default()
        };
        owner
            .disk
            .config
            .update(|cfg| {
                cfg.repair.policy = policy.clone();
                Ok(())
            })
            .unwrap();
        let degraded_probes =
            |observed_at: u64| -> Vec<crate::metadata::repair_records::PlacementObservation> {
                rows.iter()
                    .enumerate()
                    .map(
                        |(i, row)| crate::metadata::repair_records::PlacementObservation {
                            placement: row.clone(),
                            outcome: if i < 3 {
                                crate::metadata::repair_records::ProbeOutcome::Unavailable
                            } else {
                                crate::metadata::repair_records::ProbeOutcome::VerifiedAudit
                            },
                            observed_at,
                        },
                    )
                    .collect()
            };

        // 1. Stale non-due automatic job (`manual_requested = false`): worker path respects grace
        // (`DeferredLocalPressure`, preserves `manual_requested = false`), then manual Verify
        // (`audit_file`) reconciles 14/14 health and clears the unclaimed stale job & pressure.
        let t0 = row_base;
        let t1 = row_base + 1;
        owner
            .db
            .record_repair_assessment(key, &degraded_probes(t0), t0, &policy)
            .unwrap();
        owner
            .db
            .record_repair_assessment(key, &degraded_probes(t1), t1, &policy)
            .unwrap();
        assert!(!owner.db.repair_job(key).unwrap().unwrap().manual_requested);
        tokio::time::sleep(Duration::from_secs(2)).await;

        let worker_deferred = controller.repair_stripe_for_worker(key).await.unwrap();
        assert_eq!(
            worker_deferred,
            crate::controller::repair::RepairOutcome::DeferredLocalPressure
        );
        assert!(!owner.db.repair_job(key).unwrap().unwrap().manual_requested);
        assert_eq!(
            owner
                .db
                .redundancy_repair_pressure_summary(
                    t1 + 2,
                    86_400,
                    &std::collections::HashSet::new(),
                )
                .unwrap()
                .stripes_below_target_redundancy,
            1
        );

        let audit = controller.audit_file(file).await.unwrap();
        assert_eq!(audit.placements_audited, crate::config::TOTAL_SHARDS);
        assert_eq!(audit.placements_passed, crate::config::TOTAL_SHARDS);
        assert_eq!(audit.placements_failed, 0);
        assert!(owner.db.repair_job(key).unwrap().is_none());
        let after_audit = owner
            .db
            .redundancy_repair_pressure_summary(t1 + 3, 86_400, &std::collections::HashSet::new())
            .unwrap();
        assert_eq!(after_audit.shards_pending_repair, 0);
        assert_eq!(after_audit.stripes_below_target_redundancy, 0);

        // 2. Due automatic job (`manual_requested = false`): worker claims it, verifies 14/14 health,
        // returns `AlreadyHealthy`, releases claim/job via `complete_healthy_repair_claim`, and clears pressure.
        policy.watch_grace_secs = 1;
        policy.healthy_grace_secs = 1;
        owner
            .disk
            .config
            .update(|cfg| {
                cfg.repair.policy = policy.clone();
                Ok(())
            })
            .unwrap();
        let now2 = crate::common::time::unix_timestamp().unwrap().max(t1 + 2);
        let t2 = now2;
        let t3 = now2 + 1;
        owner
            .db
            .record_repair_assessment(key, &degraded_probes(t2), t2, &policy)
            .unwrap();
        owner
            .db
            .record_repair_assessment(key, &degraded_probes(t3), t3, &policy)
            .unwrap();
        assert!(!owner.db.repair_job(key).unwrap().unwrap().manual_requested);
        tokio::time::sleep(Duration::from_secs(4)).await;

        let worker_healthy = controller.repair_stripe_for_worker(key).await.unwrap();
        assert_eq!(
            worker_healthy,
            crate::controller::repair::RepairOutcome::AlreadyHealthy
        );
        assert!(owner.db.repair_job(key).unwrap().is_none());
        assert!(owner.db.repair_claim(key).unwrap().is_none());
        let after_worker = owner
            .db
            .redundancy_repair_pressure_summary(t3 + 3, 86_400, &std::collections::HashSet::new())
            .unwrap();
        assert_eq!(after_worker.shards_pending_repair, 0);
        assert_eq!(after_worker.stripes_below_target_redundancy, 0);

        // 3. Healthy jobless stripe on worker path is an `AlreadyHealthy` no-op with no job created.
        let worker_noop = controller.repair_stripe_for_worker(key).await.unwrap();
        assert_eq!(
            worker_noop,
            crate::controller::repair::RepairOutcome::AlreadyHealthy
        );
        assert!(owner.db.repair_job(key).unwrap().is_none());

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

// Windows reports this damage as a missing file instead of an I/O error.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn piece_the_host_cannot_read_is_replaced_without_a_penalty() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // 14 hosts for the upload + 1 spare for the replacement.
        let mut hosts = Vec::new();
        for entropy in 100..115 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(115).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("unreadable.bin");
        tokio::fs::write(&input, b"UNREADABLE_PIECE_".repeat(256))
            .await
            .unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let victim_row = &rows[0].1;
        let victim = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim_row.host.as_ref().unwrap().account_id
            })
            .unwrap();

        // With a file where the piece's folder should be, reading fails with an I/O error, like
        // on a bad sector: the host answers every request for it with `RemoteError::Internal`.
        let path = find_hosted_file_path(&victim.disk.temp.path().join("hosted"), victim_row.id);
        let folder = path.parent().unwrap();
        std::fs::remove_dir_all(folder).unwrap();
        std::fs::write(folder, b"").unwrap();

        crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor())
        .run_risk_based_audits(crate::common::time::unix_timestamp().unwrap())
        .await;

        let stats = owner
            .db
            .get_peer(&victim.peer().to_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(
            stats.score, 0,
            "an unreadable piece is not proof of cheating"
        );
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };
        assert!(
            owner.db.repair_job(key).unwrap().is_some(),
            "the unreadable piece must be queued for replacement"
        );
        assert_eq!(
            controller.repair_stripe(key).await.unwrap(),
            crate::controller::repair::RepairOutcome::Repaired(1)
        );

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

fn find_hosted_file_path(root: &std::path::Path, placement_id: PlacementId) -> std::path::PathBuf {
    let target = format!("{placement_id}.hosted");
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.file_name().and_then(|n| n.to_str()) == Some(target.as_str()) {
                    return path;
                }
            }
        }
    }
    panic!("hosted file {target} not found under {}", root.display());
}

// Only Unix reports a file in place of a folder as an internal error of the host.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn small_swarm_repair_never_picks_the_host_that_failed() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 180..183 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let mut owner = private_owner_disk(184, &hosts[0]);
        let mut config = owner.config.active();
        config.network.friends = hosts.iter().map(|h| h.peer().to_string()).collect();
        owner.config =
            Arc::new(RuntimeConfig::new(config, &owner.temp.path().join("config.toml")).unwrap());
        let owner = owner.launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("small-swarm.bin");
        let bytes = b"SMALL_SWARM_REPAIR_".repeat(256);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let version = owner
            .db
            .get_backup_intent(file)
            .unwrap()
            .unwrap()
            .file_version_id;
        let held_by = |node: &Node| -> Vec<_> {
            owner
                .db
                .placements_for_chunk(file, version, 0)
                .unwrap()
                .into_iter()
                .map(|(_, row)| row)
                .filter(|row| row.state == crate::metadata::PlacementState::Committed)
                .filter(|row| row.host.as_ref().unwrap().account_id == node.endpoint().account)
                .collect()
        };

        // The host stays online, but it can no longer read what it stored.
        let broken = &hosts[0];
        let lost = held_by(broken);
        assert!(lost.len() >= 4, "14 pieces on 3 hosts");
        let hosted = broken.disk.temp.path().join("hosted");
        let folders: std::collections::HashSet<_> = lost
            .iter()
            .map(|row| find_hosted_file_path(&hosted, row.id))
            .map(|path| path.parent().unwrap().to_path_buf())
            .collect();
        for folder in folders {
            std::fs::remove_dir_all(&folder).unwrap();
            std::fs::write(&folder, b"unreadable").unwrap();
        }

        controller.repair_file(file).await.unwrap();
        assert!(held_by(broken).len() < lost.len());

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sentinel_detects_on_disk_bitrot_no_flicker_hedged_download_and_heals() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // 15 hosts: 14 initial + 1 clean replacement host for repair.
        let mut hosts = Vec::new();
        for entropy in 230..245 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(245).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;

        let input_a = owner.disk.temp.path().join("bitrot-victim.bin");
        let bytes_a = b"BITROT_OUTER_ENVELOPE_VICTIM_".repeat(256);
        tokio::fs::write(&input_a, &bytes_a).await.unwrap();
        let file_a = controller.upload_file(input_a).await.unwrap();

        let input_b = owner.disk.temp.path().join("bitrot-sibling.bin");
        let bytes_b = b"BITROT_HEALTHY_SIBLING_FILE_".repeat(256);
        tokio::fs::write(&input_b, &bytes_b).await.unwrap();
        let file_b = controller.upload_file(input_b).await.unwrap();

        let backup_a = owner.db.get_backup_intent(file_a).unwrap().unwrap();
        let rows_a = owner
            .db
            .placements_for_chunk(file_a, backup_a.file_version_id, 0)
            .unwrap();
        let (_, victim_row) = &rows_a[0];
        let victim_host = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim_row.host.as_ref().unwrap().account_id
            })
            .unwrap();
        let victim_peer = victim_host.peer();

        // Corrupt 1 byte of the .hosted file on disk (triggers HostedStorageError::InvalidObject).
        let hosted_path =
            find_hosted_file_path(&victim_host.disk.temp.path().join("hosted"), victim_row.id);
        let mut raw = tokio::fs::read(&hosted_path).await.unwrap();
        let flip_idx = 512.min(raw.len() - 1);
        raw[flip_idx] ^= 0xFF;
        tokio::fs::write(&hosted_path, &raw).await.unwrap();

        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor());

        let before_failed = crate::metrics::snapshot().outbound_audits_failed_total;
        let now = crate::common::time::unix_timestamp().unwrap();
        sentinel.run_risk_based_audits(now).await;

        // 1. Audit classified InvalidObject as Failed: outbound_audits_failed++, -10 penalty, Suspect, repair queued.
        assert!(
            crate::metrics::snapshot().outbound_audits_failed_total > before_failed,
            "on-disk InvalidObject must increment outbound_audits_failed_total"
        );
        let victim_stats = owner
            .db
            .get_peer(&victim_peer.to_bytes())
            .unwrap()
            .expect("victim peer stats must exist");
        // Victim host holds both file_a (corrupt: -10) and file_b (healthy: +1), so net score <= -9.
        assert!(victim_stats.score <= -9, "score={}", victim_stats.score);
        assert_eq!(
            victim_stats.risk_level(),
            crate::metadata::RiskLevel::Suspect
        );
        assert!(
            victim_stats.merkle_audits_fail + victim_stats.full_fetch_audits_fail >= 1,
            "victim peer fail counter must increment"
        );
        let key_a = crate::metadata::repair_policy::RepairKey {
            file: file_a,
            version: backup_a.file_version_id,
            stripe: 0,
        };
        assert!(
            owner.db.repair_job(key_a).unwrap().is_some(),
            "bit-rot audit failure must enqueue repair job"
        );

        let (app, token) = file_api(&owner, controller.clone());
        let file_a_info = file_api_get(&app, &token, &format!("/api/v1/files/{file_a}")).await;
        assert_eq!(file_a_info["health_status"], "at_risk");
        assert_eq!(file_a_info["durability"]["state"], "degraded");

        // 2. Verify /api/v1/integrity reports degraded file, queued repair, and problem peer.
        let integrity = file_api_get(&app, &token, "/api/v1/integrity").await;
        assert!(
            integrity["degraded_files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["file_id"] == file_a.to_string())
        );
        assert!(
            integrity["active_repairs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["file_id"] == file_a.to_string())
        );
        assert!(
            integrity["problem_peers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["peer_id"] == victim_peer.to_string())
        );

        // 3. No-flicker check: auditing healthy sibling file_b on the same host refreshes
        // peer-level last_successful_audit, but file_a must NOT flicker back to 14/14 healthy.
        let sibling_audit = controller.audit_file(file_b).await.unwrap();
        assert_eq!(sibling_audit.placements_failed, 0);
        let file_a_after_sibling =
            file_api_get(&app, &token, &format!("/api/v1/files/{file_a}")).await;
        assert_eq!(
            file_a_after_sibling["health_status"], "at_risk",
            "file_a must remain at_risk while its stripe repair job is unresolved"
        );
        assert!(
            file_a_after_sibling["healthy_shards"].as_u64().unwrap()
                < crate::config::TOTAL_SHARDS as u64
        );

        // 4. Hedged 8/14 download still succeeds seamlessly despite the corrupt shard on victim_host.
        let restored_path = owner.disk.temp.path().join("bitrot-restored.bin");
        controller
            .download_file(file_a, restored_path.clone())
            .await
            .unwrap();
        let restored = tokio::fs::read(&restored_path).await.unwrap();
        assert_eq!(restored, bytes_a);

        // 5. Repair heals the corrupt shard onto a surviving/spare host and records persisted history.
        let outcome = controller.repair_stripe(key_a).await.unwrap();
        assert_eq!(
            outcome,
            crate::controller::repair::RepairOutcome::Repaired(1)
        );
        assert!(owner.db.repair_job(key_a).unwrap().is_none());
        let integrity_after = file_api_get(&app, &token, "/api/v1/integrity").await;
        assert!(
            integrity_after["recent_repairs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["file_id"] == file_a.to_string() && r["published_shards"] == 1)
        );

        drop(app);
        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

/// A friends-only owner with one host puts all 14 pieces there. When a second friend joins, the
/// Sentinel and the repair worker must share them out, for direct files and for packed small files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_backup_spreads_evenly_when_a_second_host_joins() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let first = Disk::new(60).launch(false).await;
        let second = Disk::new(61).launch(false).await;
        let mut disk = private_owner_disk(62, &first);
        let mut config = disk.config.active();
        config.network.friends.push(second.peer().to_string());
        disk.config =
            Arc::new(RuntimeConfig::new(config, &disk.temp.path().join("config.toml")).unwrap());
        let owner = disk.launch(false).await;
        owner_pool(&owner, &first)
            .await
            .discover(first.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("only-host.bin");
        let bytes = b"ALL_PIECES_ON_ONE_HOST_".repeat(256);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();

        let small_bytes = b"SMALL_FILE_IN_A_PACK_".repeat(40);
        let small_path = owner.disk.temp.path().join("small.txt");
        tokio::fs::write(&small_path, &small_bytes).await.unwrap();
        let mut builder = crate::controller::packs::PackBuilder::new(&controller)
            .await
            .unwrap();
        builder
            .append_path(&small_path, "small.txt".into())
            .await
            .unwrap();
        let (mut source, record) = builder.seal(&controller).await.unwrap();
        let (pack, small) = (record.id, record.member_ids[0]);
        source.hand_off();
        controller
            .upload_pack_file(source.path().to_path_buf(), record)
            .await
            .unwrap();
        let _ = source.settle().await;
        drop(source);

        let keys = [file, pack].map(|stored| crate::metadata::repair_policy::RepairKey {
            file: stored,
            version: owner
                .db
                .get_backup_intent(stored)
                .unwrap()
                .unwrap()
                .file_version_id,
            stripe: 0,
        });
        let pieces_on = |node: &Node, key: crate::metadata::repair_policy::RepairKey| {
            let account = node.disk.identity.account().account_id();
            owner
                .db
                .placements_for_chunk(key.file, key.version, 0)
                .unwrap()
                .into_iter()
                .filter(|(journal, row)| {
                    journal.state == crate::metadata::JournalState::Committed
                        && row.state == crate::metadata::PlacementState::Committed
                        && row.host.as_ref().is_some_and(|h| h.account_id == account)
                })
                .count()
        };
        let queued = || keys.map(|key| owner.db.repair_job(key).unwrap().is_some());
        for key in keys {
            assert_eq!((pieces_on(&first, key), pieces_on(&second, key)), (14, 0));
        }

        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor());
        let now = crate::common::time::unix_timestamp().unwrap();
        sentinel.run_small_swarm_rebalance(now).await;
        assert_eq!(queued(), [false, false]);

        owner_pool(&owner, &second)
            .await
            .discover(second.peer())
            .await
            .unwrap();
        sentinel.run_small_swarm_rebalance(now).await;
        assert_eq!(
            queued(),
            [true, true],
            "a new private host must queue a rebalance"
        );
        for key in keys {
            assert_eq!(
                controller.repair_stripe(key).await.unwrap(),
                crate::controller::repair::RepairOutcome::Repaired(7)
            );
            assert_eq!((pieces_on(&first, key), pieces_on(&second, key)), (7, 7));
        }
        assert_eq!(queued(), [false, false]);
        for shown in [file, small] {
            let health = owner.db.get_file_health(&shown).unwrap().unwrap();
            assert_eq!(
                health.min_chunk_shards as usize,
                crate::config::TOTAL_SHARDS
            );
        }

        // Evenly spread: nothing further is queued or moved.
        sentinel.run_small_swarm_rebalance(now).await;
        assert_eq!(queued(), [false, false]);

        for (id, original) in [(file, bytes), (small, small_bytes)] {
            let restored = owner.disk.temp.path().join(format!("{id}.restored"));
            controller
                .download_file(id, restored.clone())
                .await
                .unwrap();
            assert_eq!(tokio::fs::read(&restored).await.unwrap(), original);
        }

        drop(controller);
        owner.stop().await;
        first.stop().await;
        second.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_that_vanishes_before_its_first_audit_goes_offline_and_is_repaired_around() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 146..160 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(160).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("vanished.bin");
        tokio::fs::write(&input, b"VANISHED_HOST_".repeat(256))
            .await
            .unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };

        // One host disappears for good before the owner's first audit cycle.
        let gone = hosts.remove(0);
        let gone_peer = gone.peer().to_bytes();
        gone.stop().await;

        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor());
        let now = crate::common::time::unix_timestamp().unwrap();
        sentinel.run_risk_based_audits(now).await;
        let mut queued = std::collections::HashSet::new();
        sentinel.check_offline_bans(now, &mut queued).await;
        assert!(
            owner.db.repair_job(key).unwrap().is_none(),
            "a short outage must not trigger repairs"
        );

        let later = now + 13 * 3600;
        sentinel.check_offline_bans(later, &mut queued).await;
        let stats = owner.db.get_peer(&gone_peer).unwrap().unwrap();
        assert_eq!(stats.last_successful_audit, 0);
        assert!(stats.is_offline(later));
        assert!(
            owner.db.repair_job(key).unwrap().is_some(),
            "the vanished host's piece must be queued for replacement"
        );

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sentinel_detects_reframed_inner_payload_bitrot_and_heals() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // Launch 15 hosts with host_store_encryption = false so we can rewrite a valid outer
        // BKDTHOST envelope around a 1-byte-corrupted inner sealed payload.
        let mut hosts = Vec::new();
        for entropy in 246..=255 {
            hosts.push(
                Disk::new(entropy)
                    .without_host_encryption()
                    .launch(false)
                    .await,
            );
        }
        for entropy in 10..15 {
            hosts.push(
                Disk::new(entropy)
                    .without_host_encryption()
                    .launch(false)
                    .await,
            );
        }
        let owner = Disk::new(16).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("inner-bitrot.bin");
        let bytes = b"INNER_PAYLOAD_MERKLE_BITROT_".repeat(256);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();

        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let (_, victim_row) = &rows[0];
        let victim_host = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim_row.host.as_ref().unwrap().account_id
            })
            .unwrap();
        let victim_peer = victim_host.peer();

        // Rewrite the unencrypted BKDTHOST file with 1 flipped byte inside the sealed ciphertext
        // and updated outer header digests/checksum so DiskCodec & SealedHostedObject::decode pass,
        // exercising receipt / Merkle root verification on Audit.
        let hosted_path =
            find_hosted_file_path(&victim_host.disk.temp.path().join("hosted"), victim_row.id);
        let mut raw = tokio::fs::read(&hosted_path).await.unwrap();
        const CHECKSUM_OFFSET: usize = 8 + 2 + 32 + 32 + 32 + 8 + 32 + 32;
        const HEADER_BYTES: usize = CHECKSUM_OFFSET + 32;
        assert_eq!(&raw[..8], b"BKDTHOST");
        assert!(raw.len() > HEADER_BYTES + 64);
        raw[HEADER_BYTES + 32] ^= 0xFF;
        let new_sealed_root: [u8; 32] = Sha256::digest(&raw[HEADER_BYTES..]).into();
        let new_audit_root = crate::storage::audit::SealedAuditTree::new(&raw[HEADER_BYTES..])
            .unwrap()
            .root();
        raw[114..146].copy_from_slice(&new_sealed_root);
        raw[146..178].copy_from_slice(&new_audit_root);
        let mut checksum = Sha256::new();
        checksum.update(&raw[..CHECKSUM_OFFSET]);
        checksum.update(&raw[HEADER_BYTES..]);
        let new_checksum: [u8; 32] = checksum.finalize().into();
        raw[CHECKSUM_OFFSET..HEADER_BYTES].copy_from_slice(&new_checksum);
        tokio::fs::write(&hosted_path, &raw).await.unwrap();

        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor());

        let now = crate::common::time::unix_timestamp().unwrap();
        sentinel.run_risk_based_audits(now).await;

        let victim_stats = owner
            .db
            .get_peer(&victim_peer.to_bytes())
            .unwrap()
            .expect("victim peer stats must exist");
        // Victim host holds both file_a (corrupt: -10) and file_b (healthy: +1), so net score <= -9.
        assert!(victim_stats.score <= -9, "score={}", victim_stats.score);
        assert_eq!(
            victim_stats.risk_level(),
            crate::metadata::RiskLevel::Suspect
        );
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };
        assert!(owner.db.repair_job(key).unwrap().is_some());

        let outcome = controller.repair_stripe(key).await.unwrap();
        assert_eq!(
            outcome,
            crate::controller::repair::RepairOutcome::Repaired(1)
        );
        assert!(owner.db.repair_job(key).unwrap().is_none());

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repair_uses_intact_local_source_when_fewer_than_eight_pieces_survive() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // 14 initial hosts plus 7 fresh replacement hosts.
        let mut hosts = Vec::new();
        for entropy in 100..121 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(121).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("critical-repair.bin");
        let original = b"BELOW_THRESHOLD_LOCAL_SOURCE_".repeat(256);
        tokio::fs::write(&input, &original).await.unwrap();
        let file = controller.upload_file(input.clone()).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };

        // Lose 7 of 14 pieces: one fewer than reconstruction from peers needs.
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        for (_, row) in rows.iter().take(7) {
            let account = row.host.as_ref().unwrap().account_id;
            let host = hosts
                .iter()
                .find(|h| h.endpoint().account == account)
                .unwrap();
            assert!(
                host.objects
                    .delete_for_owner(row.id, row.owner_account_id)
                    .await
                    .unwrap()
            );
        }

        // A changed original must not be used, and must not weaken the refusal.
        let mut modified = original.clone();
        modified[42] ^= 0xFF;
        tokio::fs::write(&input, &modified).await.unwrap();
        assert!(matches!(
            controller.repair_stripe(key).await,
            Err(crate::controller::ControllerError::DownloadFailed {
                fetched: 7,
                needed: 8,
                ..
            })
        ));

        tokio::fs::write(&input, &original).await.unwrap();
        assert_eq!(
            controller.repair_stripe(key).await.unwrap(),
            crate::controller::repair::RepairOutcome::Repaired(7)
        );

        // The healed copy alone restores the file.
        tokio::fs::remove_file(&input).await.unwrap();
        let restored = owner.disk.temp.path().join("critical-restored.bin");
        controller
            .download_file(file, restored.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(&restored).await.unwrap(), original);

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}
