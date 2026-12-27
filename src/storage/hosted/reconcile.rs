use super::*;

pub(super) fn usage(
    inner: &Inner,
    inventory: &Inventory,
) -> Result<HostedUsage, HostedStorageError> {
    if inner.lock.is_none() {
        // Hosting is paused: nothing is offered, and there is no folder to measure.
        return Ok(HostedUsage {
            committed_bytes: 0,
            object_count: 0,
            offered_bytes: 0,
            reserve_bytes: 0,
            usable_bytes: 0,
            available_bytes: 0,
            physical_available_bytes: 0,
        });
    }
    let active_cfg = inner.config.active();
    let profile = active_cfg.network.profile;
    let storage_cfg = &active_cfg.storage;
    let (offered, reserve, usable) = {
        #[cfg(test)]
        {
            let override_offered = *inner
                .offered_bytes_override
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(offered) = override_offered {
                let reserve =
                    offered.saturating_mul(storage_cfg.reserve_basis_points as u64) / 10_000;
                let usable = offered.saturating_sub(reserve);
                (offered, reserve, usable)
            } else {
                (
                    storage_cfg.total_capacity_bytes_for(profile),
                    storage_cfg.reserve_bytes_for(profile),
                    storage_cfg.usable_capacity_bytes_for(profile),
                )
            }
        }
        #[cfg(not(test))]
        {
            (
                storage_cfg.total_capacity_bytes_for(profile),
                storage_cfg.reserve_bytes_for(profile),
                storage_cfg.usable_capacity_bytes_for(profile),
            )
        }
    };
    let physical_available_bytes = {
        #[cfg(test)]
        {
            let override_avail = *inner
                .physical_available_override
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match override_avail {
                Some(v) => v,
                None => fs2::available_space(&inner.root)?,
            }
        }
        #[cfg(not(test))]
        {
            fs2::available_space(&inner.root)?
        }
    };
    Ok(HostedUsage {
        committed_bytes: inventory.bytes,
        object_count: inventory.count,
        offered_bytes: offered,
        reserve_bytes: reserve,
        usable_bytes: usable,
        available_bytes: usable.saturating_sub(inventory.bytes),
        physical_available_bytes,
    })
}
pub(super) fn check_admission(
    status: &HostedUsage,
    bytes: u64,
    disk_available: u64,
) -> Result<(), HostedStorageError> {
    if bytes > status.available_bytes || status.committed_bytes > status.usable_bytes {
        return Err(HostedStorageError::QuotaExceeded);
    }
    if disk_available < bytes.saturating_add(DISK_FLOOR) {
        return Err(HostedStorageError::DiskFull);
    }
    Ok(())
}
/// `claim_root` writes this marker once; it disappears together with the drive.
pub(super) fn root_is_attached(root: &Path, lock: &Option<File>) -> bool {
    fs::read(root.join("store.kind")).is_ok_and(|kind| kind == STORE_KIND)
        && lock
            .as_ref()
            .is_some_and(|lock| is_opened_store(root, lock))
}
/// False when a drive was mounted over the folder that this store opened. Its pieces can be read,
/// but the inventory does not know them, so nothing may be added before a restart.
#[cfg(unix)]
fn is_opened_store(root: &Path, lock: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    let same_file = |a: fs::Metadata, b: fs::Metadata| (a.dev(), a.ino()) == (b.dev(), b.ino());
    match (fs::metadata(root.join("store.lock")), lock.metadata()) {
        (Ok(current), Ok(opened)) => same_file(current, opened),
        _ => false,
    }
}
#[cfg(not(unix))]
fn is_opened_store(_root: &Path, _lock: &File) -> bool {
    true
}
/// Refuse to create folders in an empty mount point, which would fill the system disk with
/// pieces that become unreachable as soon as the hosting drive is mounted again.
pub(super) fn require_attached(root: &Path, lock: &Option<File>) -> Result<(), HostedStorageError> {
    if root_is_attached(root, lock) {
        return Ok(());
    }
    // Owners understand this kind as "no room here" and use another host.
    Err(std::io::Error::new(
        std::io::ErrorKind::QuotaExceeded,
        "Hosting folder is missing, empty or was replaced; connect its drive and restart Backdit",
    )
    .into())
}
pub(super) fn object_path(root: &Path, id: PlacementId) -> PathBuf {
    let name = id.to_string();
    root.join(&name[..2]).join(format!("{name}.hosted"))
}
pub(super) fn reject_symlink(path: &Path) -> Result<(), HostedStorageError> {
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(HostedStorageError::InvalidObject("symlink in object store"));
    }
    Ok(())
}
pub(super) fn read_object(
    path: &Path,
    id: PlacementId,
    codec: &crate::storage::outer::DiskCodec,
) -> Result<Option<SealedHostedObject>, HostedStorageError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.file_type().is_file()
        || meta.len() > codec.stored_size((MAX_SEALED_BYTES + HEADER_BYTES) as u64)
    {
        return Err(HostedStorageError::InvalidObject("invalid physical object"));
    }
    let parent = path.parent().ok_or(HostedStorageError::InvalidObject(
        "missing object parent directory",
    ))?;
    reject_symlink(parent)?;
    let mut bytes = Vec::new();
    File::open(path)?
        .take(codec.stored_size((MAX_SEALED_BYTES + HEADER_BYTES) as u64) + 1)
        .read_to_end(&mut bytes)?;
    parse_object(id, bytes, codec).map(Some)
}
/// Verify the stored bytes of one object in full.
pub(super) fn parse_object(
    id: PlacementId,
    bytes: Vec<u8>,
    codec: &crate::storage::outer::DiskCodec,
) -> Result<SealedHostedObject, HostedStorageError> {
    let frame = codec.decode(id, bytes)?;
    let object = SealedHostedObject::decode(&frame)?;
    if object.placement_id != id {
        return Err(HostedStorageError::InvalidObject("placement/path mismatch"));
    }
    Ok(object)
}
fn warn_foreign(path: &Path) {
    tracing::warn!(path = %path.display(), "Ignoring a file that Backdit did not create in the hosting folder");
}
/// Placement and suffix of a file this store wrote: `<id>.hosted` or `<id>.tmp.<uuid>`.
fn parse_object_name<'a>(name: &'a str, prefix: &str) -> Option<(PlacementId, &'a str)> {
    let (id_hex, suffix) = name.split_once('.')?;
    let id = PlacementId::from_bytes(hex::decode(id_hex).ok()?.try_into().ok()?);
    let known = suffix == "hosted"
        || suffix
            .strip_prefix("tmp.")
            .is_some_and(|nonce| uuid::Uuid::parse_str(nonce).is_ok());
    (known && id.to_string() == id_hex && id_hex.starts_with(prefix)).then_some((id, suffix))
}
/// Startup check of one stored object: its headers and length, not its content.
///
/// Reading and hashing every piece would take hours on a drive with terabytes of them.
/// Content is still verified in full whenever a piece is read or audited.
pub(super) fn header_matches(
    path: &Path,
    id: PlacementId,
    codec: &crate::storage::outer::DiskCodec,
) -> std::io::Result<bool> {
    let mut file = File::open(path)?;
    let stored = file.metadata()?.len();
    if stored > codec.stored_size((MAX_SEALED_BYTES + HEADER_BYTES) as u64)
        || stored < codec.stored_size(HEADER_BYTES as u64)
    {
        return Ok(false);
    }
    let mut header = [0; HEADER_BYTES];
    file.read_exact(&mut header)?;
    if let Some(matches) = codec.wrapper_matches(&header) {
        // The inner frame is encrypted, so the wrapper is all that can be checked cheaply.
        return Ok(matches);
    }
    Ok(&header[..8] == MAGIC
        && header[8..10] == VERSION.to_be_bytes()
        && header[10..42] == *id.as_bytes()
        && crate::common::bytes::read_u64_be(&header, 106)
            .and_then(|size| size.checked_add(HEADER_BYTES as u64))
            == Some(stored))
}
pub(super) fn reconcile(
    root: &Path,
    codec: &crate::storage::outer::DiskCodec,
) -> Result<Inventory, HostedStorageError> {
    reject_symlink(root)?;
    let mut inventory = Inventory::default();
    for bucket in fs::read_dir(root)? {
        let bucket = bucket?;
        if bucket.file_name() == "store.lock"
            || bucket.file_name() == "store.kind"
            || bucket.file_name() == "disk.profile"
            || bucket.file_name() == "capsules"
        {
            continue;
        }
        let prefix = bucket.file_name().to_string_lossy().into_owned();
        // Desktop systems drop their own files (.DS_Store, Thumbs.db, desktop.ini) into any
        // folder. They are never read or removed, and must not keep the node from starting.
        if !bucket.file_type()?.is_dir()
            || prefix.len() != 2
            || !prefix
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            warn_foreign(&bucket.path());
            continue;
        }
        for entry in fs::read_dir(bucket.path())? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some((id, suffix)) = parse_object_name(&name, &prefix)
                .filter(|_| entry.file_type().is_ok_and(|kind| kind.is_file()))
            else {
                warn_foreign(&entry.path());
                continue;
            };
            if suffix != "hosted" {
                fs::remove_file(entry.path())?;
                continue;
            }
            if header_matches(&entry.path(), id, codec).unwrap_or(false) {
                inventory.bytes = inventory
                    .bytes
                    .checked_add(entry.metadata()?.len())
                    .ok_or(HostedStorageError::QuotaExceeded)?;
                inventory.count += 1;
                continue;
            }
            // Something is off: the full read tells damage from an unsupported version.
            match read_object(&entry.path(), id, codec) {
                Ok(Some(object)) => {
                    inventory.bytes = inventory
                        .bytes
                        .checked_add(codec.stored_size(object.framed_size()))
                        .ok_or(HostedStorageError::QuotaExceeded)?;
                    inventory.count += 1;
                }
                Ok(None) => {
                    return Err(HostedStorageError::InvalidObject("object disappeared"));
                }
                Err(error @ (HostedStorageError::InvalidObject(_) | HostedStorageError::Io(_))) => {
                    // Never brick host startup on a single bit-rotted or unreadable .hosted shard:
                    // keep its physical size accounted in inventory so the node boots,
                    // Audit/Get return RemoteError::InvalidRequest, and the owner's
                    // repair + Delete RPC cleans it up.
                    let physical_len = entry.metadata()?.len();
                    tracing::warn!(
                        placement = %id,
                        %error,
                        bytes = physical_len,
                        "Corrupted .hosted object detected during startup reconciliation; skipping so node can boot"
                    );
                    inventory.bytes = inventory
                        .bytes
                        .checked_add(physical_len)
                        .ok_or(HostedStorageError::QuotaExceeded)?;
                    inventory.count += 1;
                }
                Err(other) => return Err(other),
            }
        }
        sync_directory(&bucket.path())?;
    }
    let capsules_dir = root.join("capsules");
    if capsules_dir.is_dir() {
        for entry in fs::read_dir(&capsules_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                if let Some(file_name) = entry.file_name().to_str()
                    && (file_name.starts_with(".tmp-")
                        || file_name.ends_with(".tmp")
                        // `atomic_write` names its temporary file `<name>.tmp-<uuid>`.
                        || file_name.contains(".capsule.tmp-"))
                {
                    let _ = fs::remove_file(entry.path());
                    continue;
                }
                let meta = entry.metadata()?;
                inventory.bytes = inventory
                    .bytes
                    .checked_add(meta.len())
                    .ok_or(HostedStorageError::QuotaExceeded)?;
                let mut header_buf = [0u8; HEADER_SIZE];
                if let Some(file_name) = entry.file_name().to_str()
                    && let Some(stem) = file_name.strip_suffix(".capsule")
                    && let Some((owner_hex, locator_hex)) = stem.split_once('_')
                    && owner_hex.len() == 64
                    && locator_hex.len() == 64
                    && let Ok(loc_bytes) = hex::decode(locator_hex)
                    && let Ok(locator) = <[u8; 32]>::try_from(loc_bytes)
                    && let Ok(mut file) = File::open(entry.path())
                    && file.read_exact(&mut header_buf).is_ok()
                    && let Ok(header) = RecoveryCapsuleHeader::decode(&header_buf)
                    && hex::encode(header.owner_account_id.as_bytes()) == owner_hex
                {
                    inventory
                        .capsules
                        .insert((header.owner_account_id, locator), meta.len());
                }
            }
        }
    }
    Ok(inventory)
}
pub(super) struct TempFile(pub(super) PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
pub(in crate::storage) fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    // Windows File::open cannot open directories for flush. File content is synced
    // before atomic publication; sudden-power-loss directory durability is platform-specific.
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}
