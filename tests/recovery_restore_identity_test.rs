//! `backdit recovery restore` must restore the account its 24 words name.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use backdit::identity::IdentityBundle;

fn phrase(entropy: u8) -> bip39::Mnemonic {
    bip39::Mnemonic::from_entropy(&[entropy; 32]).unwrap()
}

/// Run the real command. Refusals happen before any networking, so a run that is
/// still going after 60 s was accepted; it is stopped and reported as `None`.
fn restore(config_dir: &Path, data_dir: &Path, words: &bip39::Mnemonic) -> Option<Output> {
    let words_file = config_dir.join("words.txt");
    std::fs::write(&words_file, words.to_string()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_backdit"))
        .env("BACKDIT_CONFIG_DIR", config_dir)
        .env("BACKDIT_DATA_DIR", data_dir)
        .args(["recovery", "restore", "--mnemonic-file"])
        .arg(&words_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() > Duration::from_secs(60) {
            child.kill().unwrap();
            child.wait().unwrap();
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Some(child.wait_with_output().unwrap())
}

fn assert_refused(output: Option<Output>, reason: &str) {
    let output = output.expect("restore must refuse before it reaches the network");
    let printed = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success());
    assert!(printed.contains(reason), "unexpected output: {printed}");
}

#[test]
fn restore_refuses_when_this_computer_holds_another_account() {
    let config = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let bundle_path = config.path().join("identity.bundle");
    let now = backdit::common::time::unix_timestamp().unwrap();
    let installed = IdentityBundle::from_mnemonic(&phrase(1), now).unwrap();
    installed.save(&bundle_path).unwrap();
    let bundle_before = std::fs::read(&bundle_path).unwrap();
    let db_path = data.path().join("metadata.redb");
    std::fs::write(&db_path, b"existing account index").unwrap();

    assert_refused(
        restore(config.path(), data.path(), &phrase(2)),
        "belongs to a different account than these 24 words",
    );
    assert_eq!(std::fs::read(&bundle_path).unwrap(), bundle_before);
    assert_eq!(std::fs::read(&db_path).unwrap(), b"existing account index");
}

#[test]
fn restore_refuses_when_data_folder_belongs_to_another_account() {
    let config = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let now = backdit::common::time::unix_timestamp().unwrap();
    let other = IdentityBundle::from_mnemonic(&phrase(1), now).unwrap();
    backdit::init::write_storage_account_marker(data.path(), other.account().account_id()).unwrap();
    let db_path = data.path().join("metadata.redb");
    std::fs::write(&db_path, b"existing account index").unwrap();

    assert_refused(
        restore(config.path(), data.path(), &phrase(2)),
        "holds another account's data",
    );
    assert_eq!(std::fs::read(&db_path).unwrap(), b"existing account index");
}

#[test]
fn restore_refuses_when_existing_identity_is_unreadable() {
    let config = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let bundle_path = config.path().join("identity.bundle");
    std::fs::write(&bundle_path, b"damaged").unwrap();

    assert_refused(
        restore(config.path(), data.path(), &phrase(2)),
        "cannot be read",
    );
    assert_eq!(std::fs::read(&bundle_path).unwrap(), b"damaged");
}
