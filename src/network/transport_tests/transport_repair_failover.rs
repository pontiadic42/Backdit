use super::*;
use crate::controller::repair::RepairOutcome;

/// How the first replacement host fails.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// Its hosting folder is gone, so it cannot save the piece.
    CannotStore,
    /// It confirms the piece but cannot return it.
    CannotReturn,
}

/// Forwards everything to the real network, but hides host addresses. All test hosts run on this
/// computer, and on one with a public address the limit per subnet would rule out every host.
fn without_addresses(real: &NetworkHandle) -> NetworkHandle {
    let (cmd_tx, mut commands) = mpsc::channel(256);
    let real = real.cmd_tx.clone();
    tokio::spawn(async move {
        while let Some(command) = commands.recv().await {
            if let NetworkCommand::PlacementAddresses { response, .. } = command {
                let _ = response.send(Vec::new());
            } else if real.send(command).await.is_err() {
                break;
            }
        }
    });
    NetworkHandle { cmd_tx }
}

async fn repair_uses_another_host(first_entropy: u8, fault: Fault) {
    let mut hosts = Vec::new();
    for entropy in first_entropy..first_entropy + 16 {
        hosts.push(Disk::new(entropy).launch(false).await);
    }
    let owner = Disk::new(first_entropy + 16).launch(false).await;
    for host in &hosts {
        owner_pool(&owner, host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
    }
    let controller = crate::controller::Controller::new(
        without_addresses(&owner.network.handle),
        owner.db.clone(),
        Arc::new(
            crate::storage::OwnedShardStore::open(
                owner.disk.temp.path().join("owned-cache"),
                owner.workers.clone(),
            )
            .await
            .unwrap(),
        ),
        owner.disk.config.clone(),
        owner.disk.identity.clone(),
        owner.workers.clone(),
    );
    let input = owner.disk.temp.path().join("repair-failover.bin");
    tokio::fs::write(&input, b"REPAIR_FAILOVER_".repeat(256))
        .await
        .unwrap();
    let file = controller.upload_file(input).await.unwrap();
    let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
    let key = crate::metadata::repair_policy::RepairKey {
        file,
        version: backup.file_version_id,
        stripe: 0,
    };
    let holders = || -> Vec<_> {
        owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap()
            .into_iter()
            .filter(|(_, row)| row.state == crate::metadata::PlacementState::Committed)
            .map(|(_, row)| (row.id, row.host.unwrap().account_id))
            .collect()
    };
    let account = |host: &Node| host.disk.identity.account().account_id();

    // One of the two hosts without a piece fails, and repair prefers that one.
    let before = holders();
    let spares: Vec<_> = hosts
        .iter()
        .filter(|h| !before.iter().any(|(_, holder)| *holder == account(h)))
        .collect();
    assert_eq!(spares.len(), 2);
    let (failing, working) = (spares[0], spares[1]);
    owner
        .db
        .put_peer(
            &failing.peer().to_bytes(),
            &crate::metadata::PeerStats {
                successful_audits: 5,
                score: 50,
                ..Default::default()
            },
        )
        .unwrap();
    let hosted = failing.disk.temp.path().join("hosted");
    let spoil = match fault {
        Fault::CannotStore => {
            std::fs::remove_dir_all(&hosted).unwrap();
            None
        }
        Fault::CannotReturn => {
            // Delete every saved piece right after it is confirmed.
            let db = failing.db.clone();
            Some(tokio::spawn(async move {
                loop {
                    for record in db.list_hosted_placements().unwrap() {
                        if record.state == crate::metadata::HostedPlacementState::Committed {
                            let name = record.receipt.placement_id.to_string();
                            let path = hosted.join(&name[..2]).join(format!("{name}.hosted"));
                            let _ = std::fs::remove_file(path);
                        }
                    }
                    tokio::time::sleep(Duration::from_micros(200)).await;
                }
            }))
        }
    };

    // A third host loses its piece.
    let (lost_id, lost_account) = before[0];
    hosts
        .iter()
        .find(|h| account(h) == lost_account)
        .unwrap()
        .objects
        .delete_for_owner(lost_id, backup.owner_account_id)
        .await
        .unwrap();

    // Repair may need more than one attempt, but must not stay with the failing host.
    let mut outcomes = Vec::new();
    for _ in 0..3 {
        let outcome = controller.repair_stripe(key).await;
        let done = matches!(outcome, Ok(RepairOutcome::Repaired(1)));
        outcomes.push(format!("{outcome:?}"));
        if done {
            break;
        }
    }
    let after = holders();
    assert!(
        after.iter().any(|(_, holder)| *holder == account(working)),
        "{fault:?}: the working host never got the piece: {outcomes:#?}"
    );
    assert_eq!(after.len(), 14);

    if let Some(spoil) = spoil {
        spoil.abort();
    }
    drop(controller);
    owner.stop().await;
    for host in hosts {
        host.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repair_moves_on_from_a_host_that_cannot_store() {
    tokio::time::timeout(
        Duration::from_secs(120),
        repair_uses_another_host(20, Fault::CannotStore),
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repair_moves_on_from_a_host_that_cannot_return_the_piece() {
    tokio::time::timeout(
        Duration::from_secs(120),
        repair_uses_another_host(40, Fault::CannotReturn),
    )
    .await
    .unwrap();
}
