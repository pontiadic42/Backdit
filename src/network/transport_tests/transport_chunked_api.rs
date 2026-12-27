use super::*;

// A name that is not valid UTF-8 can be backed up, but not kept as the local repair source.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_file_cancel_never_deletes_a_completed_backup() {
    use std::os::unix::ffi::OsStringExt;
    tokio::time::timeout(Duration::from_secs(60), async {
        let host = Disk::new(173).launch(true).await;
        let owner = private_owner_disk(174, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let name = std::ffi::OsString::from_vec(b"holiday-\xe9t\xe9.txt".to_vec());
        let source = owner.disk.temp.path().join(name);
        std::fs::write(&source, b"only copy").unwrap();
        let profile = crate::metadata::StripeProfile::new(16).unwrap();
        let uploaded = controller
            .upload_local_file_with_profile(source, None, profile, None)
            .await;

        let files = owner.db.list_files().unwrap();
        assert_eq!(files.len(), 1);
        let file = files[0].id;
        let mut transfer = owner.db.list_all_transfers().unwrap().pop().unwrap();
        // A finished backup whose progress row still says it is unfinished.
        transfer.status = crate::metadata::TransferStatus::Paused;
        owner.db.put_transfer(&transfer).unwrap();
        controller.cancel_transfer(transfer.id).await.unwrap();

        assert!(owner.db.get_transfer(&transfer.id).unwrap().is_none());
        let output = owner.disk.temp.path().join("restored.txt");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert_eq!(std::fs::read(output).unwrap(), b"only copy");
        assert_eq!(uploaded.unwrap(), file);
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_api_canceled_waiter_shutdown_restart_resumes_original_source_and_placement() {
    use tokio::io::AsyncWriteExt;
    use tower::ServiceExt;
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(124).launch(true).await;
        let owner = private_owner_disk(125, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let (app, token) = file_api(&owner, controller.clone());
        let bytes = b"API_OWNER_SOURCE_RESTART_34c786".repeat(200);
        let (ready, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        host.host.test_after_publication(move || {
            let _ = ready.send(());
            held.recv().unwrap();
            Ok(())
        });

        let (mut staged_source, mut staged_file) =
            controller.upload_sources.create().await.unwrap();
        staged_source.reserve(bytes.len()).unwrap();
        staged_file.write_all(&bytes).await.unwrap();
        staged_file.sync_all().await.unwrap();
        drop(staged_file);
        staged_source.sync_parent().await.unwrap();
        staged_source.hand_off();
        let worker_task = owner.workers.spawn({
            let controller = controller.clone();
            let path = staged_source.path().to_path_buf();
            async move {
                let result = controller
                    .upload_file_with_name(path, Some("restart.bin".into()))
                    .await;
                let _ = staged_source.settle().await;
                result
            }
        });
        let call = tokio::spawn(worker_task);

        started.await.unwrap();
        let transfer = owner
            .db
            .list_active_transfers()
            .unwrap()
            .into_iter()
            .find(|t| t.direction == crate::metadata::TransferDirection::Upload)
            .unwrap();
        let source = std::path::PathBuf::from(transfer.source_path.as_ref().unwrap());
        assert_eq!(std::fs::read(&source).unwrap(), bytes);
        let file = transfer.file_id.unwrap();
        let intent = owner.db.get_backup_intent(file).unwrap().unwrap();
        let row = first_hosted_row(&owner, &host, file, intent.file_version_id);
        let receipt = host
            .db
            .get_hosted_placement(row.id)
            .unwrap()
            .unwrap()
            .receipt;
        // A live producer prevents another driver from taking over the same source.
        let response = app
            .clone()
            .oneshot(post_auth_request(
                &token,
                &format!("/api/v1/transfers/{}/resume", transfer.id),
                axum::body::Body::empty(),
                "application/json",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::CONFLICT);
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        assert!(source.is_file());
        drop(app);
        drop(controller);
        let disk = owner.stop().await;
        assert!(source.is_file());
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
        let owner = disk.launch(true).await;
        let controller = file_controller(&owner).await;
        let (app, token) = file_api(&owner, controller.clone());
        assert_eq!(
            owner.db.get_transfer(&transfer.id).unwrap().unwrap().status,
            crate::metadata::TransferStatus::Paused
        );
        let request = post_auth_request(
            &token,
            &format!("/api/v1/transfers/{}/resume", transfer.id),
            axum::body::Body::empty(),
            "application/json",
        );
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(json["file_id"], file.to_string());
        assert_eq!(
            owner
                .db
                .get_placement(row.id)
                .unwrap()
                .unwrap()
                .receipt
                .as_ref(),
            Some(&receipt)
        );
        assert_eq!(host.objects.usage().await.unwrap().object_count, 14);
        tokio::time::timeout(Duration::from_secs(5), async {
            while source.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let output = owner.disk.temp.path().join("api-restored.bin");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert_eq!(std::fs::read(output).unwrap(), bytes);
        drop(app);
        drop(controller);
        owner.stop().await;
        let disk = host.stop().await;
        scan(disk.temp.path(), b"API_OWNER_SOURCE_RESTART_34c786");
    })
    .await
    .unwrap();
}

fn partial_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().contains(".partial."))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_or_cancelled_restore_leaves_no_decrypted_partial_file() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(126).launch(true).await;
        let owner = private_owner_disk(127, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let bytes = b"RESTORED_PLAINTEXT_MUST_NOT_LINGER".repeat(200);
        let input = owner.disk.temp.path().join("partial-source.bin");
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let restores = tempfile::tempdir().unwrap();

        // Every byte restores and verifies, but the final rename cannot replace a folder.
        let blocked = restores.path().join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(blocked.join("keep.txt"), b"keep").unwrap();
        assert!(
            controller
                .download_file(file, blocked.clone())
                .await
                .is_err()
        );
        assert_eq!(
            partial_files(restores.path()),
            Vec::<std::path::PathBuf>::new()
        );
        assert_eq!(std::fs::read(blocked.join("keep.txt")).unwrap(), b"keep");
        let failed = owner
            .db
            .list_all_transfers()
            .unwrap()
            .into_iter()
            .find(|t| t.direction == crate::metadata::TransferDirection::Download)
            .unwrap();
        assert_eq!(failed.status, crate::metadata::TransferStatus::Failed);
        assert!(failed.error.is_some());

        // A restore dropped part-way, such as at shutdown, also cleans up. Empty the owner
        // cache first so that it has to wait for the host.
        for hash in owner.db.get_shard_hashes_for_chunk(&file, 0).unwrap() {
            controller.shard_store.delete(&hash).await.unwrap();
        }
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        host.host.test_before_read_reply(move || {
            let _ = started_tx.send(());
            held.recv_timeout(Duration::from_secs(60))
                .map_err(std::io::Error::other)
        });
        let output = restores.path().join("cancelled.bin");
        let restore = tokio::spawn({
            let controller = controller.clone();
            let output = output.clone();
            async move { controller.download_file(file, output).await }
        });
        started.await.unwrap();
        assert!(!restore.is_finished());
        let running = partial_files(restores.path());
        assert_eq!(running.len(), 1);
        restore.abort();
        assert!(restore.await.unwrap_err().is_cancelled());
        assert_eq!(
            partial_files(restores.path()),
            Vec::<std::path::PathBuf>::new()
        );
        assert!(!output.exists());
        release.send(()).unwrap();

        // A killed app cannot clean up by itself, so the next start does.
        std::fs::write(&running[0], b"RESTORED_PLAINTEXT").unwrap();
        controller.clean_up_interrupted_restores().await.unwrap();
        assert_eq!(
            partial_files(restores.path()),
            Vec::<std::path::PathBuf>::new()
        );
        assert!(owner.db.list_active_transfers().unwrap().is_empty());
        let interrupted = owner
            .db
            .list_all_transfers()
            .unwrap()
            .into_iter()
            .filter(|t| t.status == crate::metadata::TransferStatus::Failed)
            .find(|t| t.file_name == "partial-source.bin" && t.id != failed.id)
            .unwrap();
        assert!(interrupted.error.is_some());
        assert!(interrupted.source_path.is_none());

        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}
