use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_moves_on_when_a_host_has_no_space_left() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let mut hosts = Vec::new();
        for entropy in 160..163 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let mut owner = private_owner_disk(163, &hosts[0]);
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
        hosts[0]
            .objects
            .set_before_publish(|_| Err(std::io::ErrorKind::StorageFull.into()));
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("full-host.bin");
        tokio::fs::write(&input, b"FULL_HOST_".repeat(300))
            .await
            .unwrap();

        let file = controller.upload_file(input).await.unwrap();

        let version = owner
            .db
            .get_backup_intent(file)
            .unwrap()
            .unwrap()
            .file_version_id;
        let committed = owner
            .db
            .placements_for_chunk(file, version, 0)
            .unwrap()
            .into_iter()
            .filter(|(_, row)| row.state == crate::metadata::PlacementState::Committed)
            .count();
        assert_eq!(committed, 14);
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
async fn production_owner_unrestorable_receipt_remains_pending_until_authorized_cleanup() {
    use crate::{
        controller::placements::OwnerTransfers,
        metadata::{JournalState, PlacementState},
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(71).launch(false).await;
        let owner = Disk::new(37).launch(false).await;
        let pool = owner_pool(&owner, &host).await;
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            owner.db.clone(),
            pool,
            owner.workers.clone(),
        );
        let bytes: Arc<[u8]> =
            Arc::from(b"SIGNED_RECEIPT_WITHOUT_RESTORABLE_DATA_9c4810".repeat(3));
        let journal = transfers
            .prepare_store(owner_intent(&host, &bytes))
            .await
            .unwrap();
        let id = owner.db.get_journal(journal).unwrap().unwrap().placements[0];
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        transfers.test_after_receipt(move || {
            let _ = started_tx.send(());
            held.recv().unwrap();
        });
        let worker = transfers.clone();
        let mut call = tokio::spawn(async move { worker.apply_store(journal, bytes).await });
        // Report an early Store failure instead of waiting for a hook that never ran.
        tokio::select! {
            result = &mut call => panic!("Store ended before its receipt checkpoint: {result:?}"),
            result = started => result.unwrap(),
        }
        host.objects
            .delete_for_owner(id, owner.endpoint().account)
            .await
            .unwrap();
        release.send(()).unwrap();
        assert!(call.await.unwrap().is_err());
        let pending = owner.db.get_placement(id).unwrap().unwrap();
        assert_eq!(pending.state, PlacementState::Pending);
        assert!(pending.receipt.is_some());
        assert_eq!(
            owner.db.get_journal(journal).unwrap().unwrap().state,
            JournalState::Applying
        );
        let deletion = transfers.prepare_delete(id).await.unwrap();
        transfers.apply_delete(deletion).await.unwrap();
        assert_eq!(
            owner.db.get_placement(id).unwrap().unwrap().state,
            PlacementState::Deleted
        );
        assert_eq!(
            host.db.get_hosted_placement(id).unwrap().unwrap().state,
            HostedPlacementState::Deleted
        );
        // The upload's cleanup/rollback remains an explicit unfinished operation.
        assert_eq!(owner.db.unfinished_journals().unwrap().len(), 1);
        drop(transfers);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_local_restore_never_replaces_a_file_that_appeared_meanwhile() {
    use tower::ServiceExt;
    tokio::time::timeout(Duration::from_secs(60), async {
        let host = Disk::new(175).launch(true).await;
        let owner = private_owner_disk(176, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let (app, token) = file_api(&owner, controller.clone());
        let profile = crate::metadata::StripeProfile::new(16).unwrap();
        let mut files = Vec::new();
        for folder in ["one", "two"] {
            let dir = owner.disk.temp.path().join(folder);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("notes.txt"), folder).unwrap();
            files.push(
                controller
                    .upload_file_with_profile(dir.join("notes.txt"), None, profile)
                    .await
                    .unwrap(),
            );
        }
        let target = tempfile::tempdir().unwrap();
        let restore = |file: uuid::Uuid, overwrite: bool| {
            let body = serde_json::json!({
                "dest_dir": target.path().to_string_lossy(),
                "overwrite": overwrite,
            });
            app.clone().oneshot(post_auth_request(
                &token,
                &format!("/api/v1/files/{file}/download-local"),
                axum::body::Body::from(body.to_string()),
                "application/json",
            ))
        };
        let settled = || async {
            use crate::metadata::{TransferDirection, TransferStatus};
            loop {
                let restores: Vec<_> = owner
                    .db
                    .list_all_transfers()
                    .unwrap()
                    .into_iter()
                    .filter(|t| t.direction == TransferDirection::Download)
                    .collect();
                if restores
                    .iter()
                    .all(|t| t.status != TransferStatus::InProgress)
                    && restores.len() >= 2
                {
                    break restores;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };

        // Both are accepted because neither has written its file yet.
        let held = controller
            .test_hold_stripe(crate::metadata::StripeProfile::default())
            .await;
        for file in &files {
            let response = restore(*file, false).await.unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::ACCEPTED);
        }
        drop(held);
        let restores = settled().await;
        let kept = std::fs::read_to_string(target.path().join("notes.txt")).unwrap();
        let refused: Vec<_> = restores.iter().filter(|t| t.error.is_some()).collect();
        assert_eq!(refused.len(), 1, "one restore must report the conflict");
        assert_ne!(
            refused[0].file_id,
            Some(files[usize::from(kept == "two")]),
            "the restore that reported success must own the file on disk"
        );
        assert!(
            refused[0]
                .error
                .as_ref()
                .unwrap()
                .contains("already exists at")
        );
        assert_eq!(std::fs::read_dir(target.path()).unwrap().count(), 1);

        // Asking to overwrite still replaces it.
        let other = files[usize::from(kept == "one")];
        let response = restore(other, true).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::ACCEPTED);
        while std::fs::read_to_string(target.path().join("notes.txt")).unwrap() == kept {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        settled().await;
        drop(app);
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn production_shared_client_permanent_revocation_cannot_be_rolled_back_by_stale_route_lookup()
{
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(72).launch(false).await;
        let owner = Disk::new(38).launch(false).await;
        let pool = owner_pool(&owner, &host).await;
        let client = pool.discover(host.peer()).await.unwrap();
        let bytes = b"host receipt is invalidated by a signed historical device cutoff";
        let receipt = client
            .store(PlacementId::random(), bytes, Sha256::digest(bytes).into())
            .await
            .unwrap();
        let cutoff = crate::device::DeviceRevocation::issue(
            host.disk.identity.account(),
            host.peer(),
            receipt.stored_at,
        )
        .unwrap();
        let refreshed = pool
            .pinned(host.endpoint(), vec![cutoff.clone()])
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&client, &refreshed));
        assert!(matches!(
            refreshed.get_sealed(&receipt).await,
            Err(NetworkError::CorruptedPlacement)
        ));
        let stale = pool.pinned(host.endpoint(), vec![]).await.unwrap();
        assert!(Arc::ptr_eq(&client, &stale));
        assert!(matches!(
            stale.get_sealed(&receipt).await,
            Err(NetworkError::CorruptedPlacement)
        ));
        let later = crate::device::DeviceRevocation::issue(
            host.disk.identity.account(),
            host.peer(),
            cutoff.revoked_at + 10,
        )
        .unwrap();
        let delayed = pool.pinned(host.endpoint(), vec![later]).await.unwrap();
        assert!(matches!(
            delayed.get_sealed(&receipt).await,
            Err(NetworkError::CorruptedPlacement)
        ));
        drop(client);
        drop(refreshed);
        drop(stale);
        drop(delayed);
        drop(pool);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_file_upload_rejects_same_size_rewrite_between_stripes() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(144).launch(true).await;
        let owner = private_owner_disk(145, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let profile = crate::metadata::StripeProfile::new(16).unwrap();
        let length = profile.stripe_bytes as usize + 37;
        let input = owner.disk.temp.path().join("rewritten.bin");
        std::fs::write(&input, vec![1u8; length]).unwrap();
        let old_mtime = std::fs::metadata(&input).unwrap().modified().unwrap();
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        host.host.test_after_publication(move || {
            let _ = started_tx.send(());
            held.recv().unwrap();
            Ok(())
        });
        let worker = controller.clone();
        let path = input.clone();
        let call =
            tokio::spawn(async move { worker.upload_file_with_profile(path, None, profile).await });
        started.await.unwrap();
        // The first stripe has been read; the second one has not.
        std::fs::write(&input, vec![2u8; length]).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&input)
            .unwrap()
            .set_modified(old_mtime + Duration::from_secs(5))
            .unwrap();
        release.send(()).unwrap();
        let result = call.await.unwrap();
        assert!(
            matches!(
                result,
                Err(crate::controller::ControllerError::FileModified)
            ),
            "a backup mixing old and new contents was accepted: {result:?}"
        );
        assert!(owner.db.list_files().unwrap().is_empty());
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_file_public_backup_restores_from_fourteen_independent_accounts() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut hosts = Vec::new();
        for entropy in 100..114 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(120).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let marker = b"V2_PUBLIC_FILE_ORIGINAL_NOT_HOST_PERSISTENCE_85c30";
        let bytes = marker.repeat(65);
        let input = owner.disk.temp.path().join("source.bin");
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let facts = controller
            .observe_file_durability(file, bytes.len() as u64)
            .await
            .unwrap();
        assert_eq!(
            facts.state,
            crate::controller::durability::DurabilityState::Durable
        );
        assert_eq!(facts.reconstructable, Some(true));
        assert_eq!(facts.min_independent_hosts, Some(14));
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        assert_ne!(backup.file_id, backup.file_version_id);
        assert_eq!(
            backup.policy,
            crate::metadata::BackupPolicy::IndependentHosts
        );
        assert_eq!(
            owner
                .db
                .placements_for_chunk(file, backup.file_version_id, 0)
                .unwrap()
                .len(),
            14
        );
        assert_eq!(
            owner.db.compute_file_health(&file).unwrap().status,
            crate::metadata::HealthStatus::Healthy
        );
        for host in &hosts {
            assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        }
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        let output = owner.disk.temp.path().join("restored.bin");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(output).await.unwrap(), bytes);
        let original_rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let hashes = owner.db.get_shard_hashes_for_chunk(&file, 0).unwrap();
        for (_, row) in original_rows.iter().take(6) {
            let account = row.host.as_ref().unwrap().account_id;
            let host = hosts
                .iter()
                .find(|host| host.disk.identity.account().account_id() == account)
                .unwrap();
            host.objects
                .delete_for_owner(row.id, row.owner_account_id)
                .await
                .unwrap();
        }
        for hash in &hashes {
            controller.shard_store.delete(hash).await.unwrap();
        }
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        let restored = controller
            .fetch_and_reconstruct_chunk(&owner.db.get_file(&file).unwrap(), 0)
            .await
            .unwrap();
        assert_eq!(restored.as_ref(), bytes);
        drop(restored);
        // Seven valid remote pieces must fail even though all fourteen receipts remain.
        let row = &original_rows[6].1;
        let account = row.host.as_ref().unwrap().account_id;
        let host = hosts
            .iter()
            .find(|host| host.disk.identity.account().account_id() == account)
            .unwrap();
        host.objects
            .delete_for_owner(row.id, row.owner_account_id)
            .await
            .unwrap();
        for hash in &hashes {
            controller.shard_store.delete(hash).await.unwrap();
        }
        assert!(matches!(
            controller
                .fetch_and_reconstruct_chunk(&owner.db.get_file(&file).unwrap(), 0)
                .await,
            Err(crate::controller::ControllerError::DownloadFailed {
                fetched: 7,
                needed: 8,
                ..
            })
        ));
        assert_eq!(
            owner
                .db
                .placements_for_chunk(file, backup.file_version_id, 0)
                .unwrap(),
            original_rows
        );
        controller.delete_file_from_network(file).await.unwrap();
        controller.delete_file_from_network(file).await.unwrap();
        for host in &hosts {
            assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
        }
        drop(controller);
        owner.stop().await;
        for host in hosts {
            let disk = host.stop().await;
            scan(disk.temp.path(), marker);
            scan(disk.temp.path(), &Sha256::digest(&bytes));
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_file_overwrite_replaces_an_unfinished_overwrite() {
    use tower::ServiceExt;
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(149).launch(true).await;
        let owner = private_owner_disk(150, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let (app, token) = file_api(&owner, controller.clone());
        let profile = crate::metadata::StripeProfile::new(16).unwrap();
        let source = |name: &str| {
            let path = owner.disk.temp.path().join(name);
            std::fs::write(&path, name).unwrap();
            path
        };
        let file = controller
            .upload_file_with_profile(source("version-1"), None, profile)
            .await
            .unwrap();

        // First with the unfinished transfer still listed, then after dismissing it as failed.
        for (round, dismiss) in [false, true].into_iter().enumerate() {
            let (started_tx, started) = tokio::sync::oneshot::channel();
            let (release, held) = std::sync::mpsc::channel();
            host.host.test_after_publication(move || {
                let _ = started_tx.send(());
                held.recv().unwrap();
                Ok(())
            });
            let interrupted = source(&format!("interrupted-{round}"));
            let worker = controller.clone();
            let path = interrupted.clone();
            let call =
                tokio::spawn(async move { worker.overwrite_file(file, path, None, profile).await });
            started.await.unwrap();
            let next = source(&format!("next-{round}"));
            // A running overwrite must not be replaced.
            assert!(
                controller
                    .overwrite_file(file, next.clone(), None, profile)
                    .await
                    .is_err()
            );
            call.abort();
            assert!(call.await.unwrap_err().is_cancelled());
            release.send(()).unwrap();
            let unfinished = owner
                .db
                .list_active_transfers()
                .unwrap()
                .into_iter()
                .find(|t| t.file_id == Some(file))
                .unwrap();
            if dismiss {
                std::fs::remove_file(&interrupted).unwrap();
                assert!(controller.resume_upload(unfinished.id).await.is_err());
                let response = app
                    .clone()
                    .oneshot(
                        axum::http::Request::builder()
                            .method("DELETE")
                            .uri(format!("/api/v1/transfers/{}", unfinished.id))
                            .header("Authorization", format!("Bearer {}", token.as_str()))
                            .body(axum::body::Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), axum::http::StatusCode::OK);
            }
            assert_eq!(
                controller
                    .overwrite_file(file, next.clone(), None, profile)
                    .await
                    .unwrap(),
                file
            );
            assert!(owner.db.get_transfer(&unfinished.id).unwrap().is_none());
            assert!(owner.db.get_pending_backup_intent(file).unwrap().is_none());
            let output = owner.disk.temp.path().join(format!("restored-{round}"));
            controller
                .download_file(file, output.clone())
                .await
                .unwrap();
            assert_eq!(std::fs::read(output).unwrap(), std::fs::read(next).unwrap());
        }
        drop(app);
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_file_private_resume_preserves_unknown_placement_and_rejects_changed_source() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(115).launch(true).await;
        let owner = private_owner_disk(121, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let profile = crate::metadata::StripeProfile::new(16).unwrap();
        let marker = b"V2_PRIVATE_TWO_CHUNK_RESUME_SOURCE_58a701";
        let length = profile.stripe_bytes as usize + 37;
        let mut bytes = marker.repeat(length.div_ceil(marker.len()));
        bytes.truncate(length);
        let input = owner.disk.temp.path().join("resume.bin");
        tokio::fs::write(&input, &bytes).await.unwrap();
        let orig_mtime = std::fs::metadata(&input).unwrap().modified().unwrap();
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        host.host.test_after_publication(move || {
            let _ = started_tx.send(());
            held.recv().unwrap();
            Ok(())
        });
        let worker = controller.clone();
        let path = input.clone();
        let call =
            tokio::spawn(async move { worker.upload_file_with_profile(path, None, profile).await });
        started.await.unwrap();
        let transfer = owner
            .db
            .list_active_transfers()
            .unwrap()
            .into_iter()
            .find(|t| t.direction == crate::metadata::TransferDirection::Upload)
            .unwrap();
        let file = transfer.file_id.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let row = first_hosted_row(&owner, &host, file, backup.file_version_id);
        let original = host
            .db
            .get_hosted_placement(row.id)
            .unwrap()
            .unwrap()
            .receipt;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if host.db.get_hosted_placement(row.id).unwrap().unwrap().state
                    == HostedPlacementState::Committed
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let mut changed = bytes.clone();
        changed[0] ^= 1;
        tokio::fs::write(&input, changed).await.unwrap();
        assert!(matches!(
            controller.resume_upload(transfer.id).await,
            Err(crate::controller::ControllerError::FileModified)
        ));
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        tokio::fs::write(&input, &bytes).await.unwrap();
        std::fs::File::options()
            .write(true)
            .open(&input)
            .unwrap()
            .set_modified(orig_mtime)
            .unwrap();
        assert_eq!(controller.resume_upload(transfer.id).await.unwrap(), file);
        assert_eq!(
            owner
                .db
                .get_placement(row.id)
                .unwrap()
                .unwrap()
                .receipt
                .as_ref(),
            Some(&original)
        );
        assert_eq!(host.objects.usage().await.unwrap().object_count, 28);
        assert_eq!(owner.db.get_file(&file).unwrap().profile, profile);
        let health = owner.db.compute_file_health(&file).unwrap();
        assert_eq!(health.healthy_shards, 28);
        assert_eq!(health.status, crate::metadata::HealthStatus::Critical);
        // Reopen the actual owner daemon state and restore with an empty cache;
        // no explicit redial supplies a hidden address book for this journey.
        drop(controller);
        let disk = owner.stop().await;
        let owner = disk.launch(true).await;
        let controller = file_controller(&owner).await;
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        let output = owner.disk.temp.path().join("private-restore.bin");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(output).await.unwrap(), bytes);
        assert!(owner.db.unfinished_journals().unwrap().is_empty());
        drop(controller);
        owner.stop().await;
        let disk = host.stop().await;
        scan(
            disk.temp.path(),
            b"V2_PRIVATE_TWO_CHUNK_RESUME_SOURCE_58a701",
        );
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_file_paused_uploads_finish_once_a_host_or_drive_is_back() {
    use crate::metadata::TransferStatus;
    tokio::time::timeout(Duration::from_secs(60), async {
        let host = Disk::new(181).launch(true).await;
        let owner = private_owner_disk(182, &host).launch(true).await;
        let controller = file_controller(&owner).await;
        let profile = crate::metadata::StripeProfile::new(16).unwrap();
        let drive = owner.disk.temp.path().join("drive");
        std::fs::create_dir(&drive).unwrap();
        for name in ["first.txt", "second.txt"] {
            std::fs::write(drive.join(name), name).unwrap();
            assert!(
                controller
                    .upload_local_file_with_profile(drive.join(name), None, profile, None)
                    .await
                    .is_err()
            );
        }
        let states = || {
            let transfers = owner.db.list_all_transfers().unwrap();
            transfers.into_iter().map(|t| t.status).collect::<Vec<_>>()
        };
        let stop = tokio_util::sync::CancellationToken::new();
        // Startup: no host has connected yet.
        assert_eq!(controller.resume_unfinished_uploads(&stop).await, 0);
        assert_eq!(states(), [TransferStatus::Paused, TransferStatus::Paused]);

        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        // The host is back, but the drive with the originals is unplugged.
        let unplugged = owner.disk.temp.path().join("unplugged");
        std::fs::rename(&drive, &unplugged).unwrap();
        assert_eq!(controller.resume_unfinished_uploads(&stop).await, 0);
        assert_eq!(states(), [TransferStatus::Paused, TransferStatus::Paused]);

        std::fs::rename(&unplugged, &drive).unwrap();
        assert_eq!(controller.resume_unfinished_uploads(&stop).await, 2);
        assert_eq!(
            states(),
            [TransferStatus::Completed, TransferStatus::Completed]
        );
        assert_eq!(owner.db.list_files().unwrap().len(), 2);
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_store_wave_failure_drains_siblings_and_restarts_with_every_original_id() {
    use crate::metadata::{JournalState, PlacementState};
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut hosts = Vec::new();
        for entropy in 180..194 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(194).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let (started_tx, mut started) = tokio::sync::mpsc::channel(14);
        let once = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut releases = Vec::new();
        for host in &hosts {
            let (release, held) = std::sync::mpsc::channel();
            releases.push(release);
            let started = started_tx.clone();
            let once = once.clone();
            host.host.test_after_publication(move || {
                started.blocking_send(()).unwrap();
                held.recv().unwrap();
                if !once.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return Err(std::io::Error::other(
                        "injected first-wave uncertain publication",
                    ));
                }
                Ok(())
            });
        }
        drop(started_tx);
        let bytes = b"bounded store wave with independent receipts and retry handles".repeat(13);
        let input = owner.disk.temp.path().join("wave.bin");
        tokio::fs::write(&input, &bytes).await.unwrap();
        let worker = controller.clone();
        let upload = tokio::spawn(async move { worker.upload_file(input).await });
        for _ in 0..4 {
            started.recv().await.unwrap();
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), started.recv())
                .await
                .is_err()
        );
        let transfer = owner
            .db
            .list_active_transfers()
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let file = transfer.file_id.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let before = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        assert_eq!(before.len(), 14);
        assert_eq!(
            before
                .iter()
                .filter(|(journal, _)| journal.state == JournalState::Applying)
                .count(),
            4
        );
        assert_eq!(
            before
                .iter()
                .filter(|(journal, _)| journal.state == JournalState::Prepared)
                .count(),
            10
        );
        assert!(
            before
                .iter()
                .all(|(_, row)| row.state == PlacementState::Pending && row.receipt.is_none())
        );
        let stats = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        assert_eq!(stats.active_outbound, 4, "{stats:?}");
        for release in releases {
            release.send(()).unwrap();
        }
        assert!(upload.await.unwrap().is_err());
        let after = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        assert_eq!(
            after
                .iter()
                .filter(|(journal, row)| journal.state == JournalState::Committed
                    && row.state == PlacementState::Committed)
                .count(),
            3
        );
        assert_eq!(
            after
                .iter()
                .filter(|(journal, _)| journal.state == JournalState::Applying)
                .count(),
            1
        );
        assert_eq!(
            after
                .iter()
                .filter(|(journal, _)| journal.state == JournalState::Prepared)
                .count(),
            10
        );
        assert!(owner.db.list_files().unwrap().is_empty());
        let mut hosted = std::collections::HashMap::new();
        for (_, row) in &after {
            for host in &hosts {
                if let Some(record) = host.db.get_hosted_placement(row.id).unwrap() {
                    hosted.insert(row.id, record.receipt);
                }
            }
        }
        assert_eq!(
            hosted.len(),
            4,
            "no later wave publishes after the first-wave error"
        );
        drop(controller);
        let owner = owner.stop().await.launch(false).await;
        // Hosts may still be closing the connection to the previous process.
        for host in &hosts {
            let pool = owner_pool(&owner, host).await;
            while pool.discover(host.peer()).await.is_err() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        let controller = file_controller(&owner).await;
        assert_eq!(controller.resume_upload(transfer.id).await.unwrap(), file);
        let resumed = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        assert_eq!(resumed.len(), 14);
        for (journal, row) in resumed {
            assert!(
                before
                    .iter()
                    .any(|(old_journal, old_row)| old_journal.id == journal.id
                        && old_row.id == row.id)
            );
            assert_eq!(journal.state, JournalState::Committed);
            if let Some(receipt) = hosted.get(&row.id) {
                assert_eq!(row.receipt.as_ref(), Some(receipt));
            }
        }
        let output = owner.disk.temp.path().join("wave-restored.bin");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(output).await.unwrap(), bytes);
        controller.delete_file_from_network(file).await.unwrap();
        drop(controller);
        owner.stop().await;
        for host in hosts {
            assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

// Windows cannot rename a folder while the store holds its lock file open.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partner_with_unplugged_hosting_drive_is_repaired_around_but_not_banned() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 130..144 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(144).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("unplugged.bin");
        tokio::fs::write(&input, b"UNPLUGGED_PARTNER_DRIVE_".repeat(128))
            .await
            .unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let version = owner
            .db
            .get_backup_intent(file)
            .unwrap()
            .unwrap()
            .file_version_id;

        let partner = &hosts[0];
        let mounted = partner.disk.temp.path().join("hosted");
        std::fs::rename(&mounted, partner.disk.temp.path().join("unplugged")).unwrap();
        std::fs::create_dir(&mounted).unwrap();

        let not_banned = || {
            let now = crate::common::time::unix_timestamp().unwrap();
            let stats = owner
                .db
                .get_peer(&partner.peer().to_bytes())
                .unwrap()
                .unwrap();
            assert!(
                !stats.is_cryptographically_banned(now),
                "score={}",
                stats.score
            );
            assert_eq!(stats.merkle_audits_fail + stats.full_fetch_audits_fail, 0);
        };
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
        not_banned();
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version,
            stripe: 0,
        };
        assert!(
            owner.db.repair_job(key).unwrap().is_some(),
            "the unreadable piece must be queued for replacement"
        );

        // The manual "check this file" path applies the same rule.
        let audit = controller.audit_file(file).await.unwrap();
        assert_eq!(audit.placements_failed, 1);
        not_banned();

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}
