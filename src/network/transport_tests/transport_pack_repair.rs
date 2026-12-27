use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pack_repair_uses_the_originals_when_fewer_than_eight_pieces_survive() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // 14 initial hosts plus 7 fresh replacement hosts.
        let mut hosts = Vec::new();
        for entropy in 60..81 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(81).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let folder = owner.disk.temp.path().join("originals");
        std::fs::create_dir_all(&folder).unwrap();
        let contents = [
            b"PACKED_ORIGINAL_ONE_".repeat(300),
            Vec::new(),
            b"PACKED_ORIGINAL_TWO_".repeat(500),
        ];
        let mut builder = crate::controller::packs::PackBuilder::new(&controller)
            .await
            .unwrap();
        for (i, bytes) in contents.iter().enumerate() {
            let path = folder.join(format!("{i}.bin"));
            std::fs::write(&path, bytes).unwrap();
            builder
                .append_path(&path, format!("{i}.bin"))
                .await
                .unwrap();
        }
        let (mut source, record) = builder.seal(&controller).await.unwrap();
        let (pack, members) = (record.id, record.member_ids.clone());
        source.hand_off();
        controller
            .upload_pack_file(source.path().to_path_buf(), record)
            .await
            .unwrap();
        let _ = source.settle().await;
        drop(source);

        // Lose 7 of 14 pieces: one fewer than reconstruction from peers needs.
        let backup = owner.db.get_backup_intent(pack).unwrap().unwrap();
        let rows = owner
            .db
            .placements_for_chunk(pack, backup.file_version_id, 0)
            .unwrap();
        assert_eq!(rows.len(), 14);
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
        let key = crate::metadata::repair_policy::RepairKey {
            file: pack,
            version: backup.file_version_id,
            stripe: 0,
        };

        // A changed original must not be used.
        let changed = folder.join("2.bin");
        std::fs::write(&changed, b"PACKED_ORIGINAL_TOO_".repeat(500)).unwrap();
        assert!(matches!(
            controller.repair_stripe(key).await,
            Err(crate::controller::ControllerError::DownloadFailed {
                fetched: 7,
                needed: 8,
                ..
            })
        ));
        std::fs::write(&changed, &contents[2]).unwrap();
        assert_eq!(
            controller.repair_stripe(key).await.unwrap(),
            crate::controller::repair::RepairOutcome::Repaired(7)
        );

        // The healed pack alone restores every member.
        std::fs::remove_dir_all(&folder).unwrap();
        for (id, bytes) in members.iter().zip(&contents) {
            let output = owner.disk.temp.path().join(format!("{id}.restored"));
            controller.download_file(*id, output.clone()).await.unwrap();
            assert_eq!(std::fs::read(output).unwrap(), *bytes);
        }

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}
