use super::*;
use crate::metadata::MetadataDb;
use crate::recovery::{RecoveryRestoreOptions, restore_clean_machine};

/// Packs `names` into one physical file and returns the ids of the members.
async fn seal_pack(
    owner: &Node,
    controller: &crate::controller::Controller,
    names: &[&str],
) -> (
    crate::controller::sources::SourceLease,
    crate::packs::PackRecord,
) {
    let mut builder = crate::controller::packs::PackBuilder::new(controller)
        .await
        .unwrap();
    for name in names {
        let path = owner.disk.temp.path().join(name);
        std::fs::write(&path, name.repeat(300)).unwrap();
        builder.append_path(&path, name.to_string()).await.unwrap();
    }
    builder.seal(controller).await.unwrap()
}

async fn upload_pack(
    owner: &Node,
    controller: &crate::controller::Controller,
    names: &[&str],
) -> Vec<uuid::Uuid> {
    let (mut source, record) = seal_pack(owner, controller, names).await;
    let ids = record.member_ids.clone();
    source.hand_off();
    controller
        .upload_pack_file(source.path().to_path_buf(), record)
        .await
        .unwrap();
    let _ = source.settle().await;
    ids
}

/// Publishes the recovery index and returns the file names a clean computer gets from it.
async fn publish_and_recover(
    owner: &Node,
    host: &Node,
    controller: &crate::controller::Controller,
) -> Vec<String> {
    controller.publish_recovery_capsule().await.unwrap();
    let clean = MetadataDb::open_in_memory(&Default::default()).unwrap();
    restore_clean_machine(
        &owner.disk.identity,
        &clean,
        &owner.network.handle,
        Some(&[host.peer()]),
        RecoveryRestoreOptions {
            allow_degraded_hosts: true,
            ..Default::default()
        },
    )
    .await
    .expect("recovery from the 24 words must work");
    let files = clean.list_files().unwrap();
    for file in &files {
        clean.get_storage_manifest(file.id).unwrap();
    }
    let mut names: Vec<_> = files.into_iter().map(|f| f.name).collect();
    names.sort();
    names
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_works_after_all_files_of_a_pack_are_deleted() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(60).launch(true).await;
        let owner = private_owner_disk(61, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let deleted = upload_pack(&owner, &controller, &["a.txt", "b.txt"]).await;
        upload_pack(&owner, &controller, &["c.txt", "d.txt"]).await;
        assert_eq!(
            publish_and_recover(&owner, &host, &controller).await,
            ["a.txt", "b.txt", "c.txt", "d.txt"]
        );

        for id in deleted {
            controller.delete_file_from_network(id).await.unwrap();
        }
        assert_eq!(
            publish_and_recover(&owner, &host, &controller).await,
            ["c.txt", "d.txt"]
        );
        // The deleted pack is not published any more, so older versions can recover as well.
        assert_eq!(owner.db.export_recovery_payload().unwrap().packs.len(), 1);

        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_works_while_the_upload_of_a_pack_is_unfinished() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(62).launch(true).await;
        let owner = private_owner_disk(63, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        upload_pack(&owner, &controller, &["a.txt", "b.txt"]).await;

        // The host cannot save anything for a moment, so this upload stops half way.
        let (mut source, record) = seal_pack(&owner, &controller, &["c.txt", "d.txt"]).await;
        let pack = record.id;
        source.hand_off();
        let hosted = host.disk.temp.path().join("hosted");
        let away = host.disk.temp.path().join("hosted-away");
        std::fs::rename(&hosted, &away).unwrap();
        controller
            .upload_pack_file(source.path().to_path_buf(), record)
            .await
            .unwrap_err();
        std::fs::rename(&away, &hosted).unwrap();
        assert_eq!(
            owner.db.get_pack(pack).unwrap().unwrap().state,
            crate::packs::PackState::Prepared
        );

        assert_eq!(
            publish_and_recover(&owner, &host, &controller).await,
            ["a.txt", "b.txt"]
        );
        assert_eq!(owner.db.export_recovery_payload().unwrap().packs.len(), 1);

        drop(source);
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}
