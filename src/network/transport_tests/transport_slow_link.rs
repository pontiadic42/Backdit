//! Whole backups and restores over one slow home connection shared by every host.
use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// One direction of the owner's connection. All proxied hosts share its rate.
struct Direction {
    bytes_per_second: AtomicU64,
    free_at: tokio::sync::Mutex<tokio::time::Instant>,
    carried: AtomicU64,
}
impl Direction {
    fn new(bytes_per_second: u64) -> Arc<Self> {
        Arc::new(Self {
            bytes_per_second: bytes_per_second.into(),
            free_at: tokio::sync::Mutex::new(tokio::time::Instant::now()),
            carried: 0.into(),
        })
    }
    async fn carry(&self, bytes: usize) {
        let rate = self.bytes_per_second.load(Ordering::Relaxed);
        let arrives = {
            let mut free_at = self.free_at.lock().await;
            *free_at = (*free_at).max(tokio::time::Instant::now())
                + Duration::from_secs_f64(bytes as f64 / rate as f64);
            *free_at
        };
        tokio::time::sleep_until(arrives).await;
        self.carried.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

struct SlowLink {
    up: Arc<Direction>,
    down: Arc<Direction>,
    tasks: tokio::task::JoinSet<()>,
}
impl SlowLink {
    fn new(up: u64, down: u64) -> Self {
        Self {
            up: Direction::new(up),
            down: Direction::new(down),
            tasks: tokio::task::JoinSet::new(),
        }
    }
    /// Put `host` behind the link: the owner only ever learns the proxy's address.
    async fn attach(&mut self, host: &mut Node) {
        let port = host
            .address
            .iter()
            .find_map(|part| match part {
                Protocol::Tcp(port) => Some(port),
                _ => None,
            })
            .unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        // Small buffers, so the sender feels the link instead of the kernel hiding it.
        socket.set_recv_buffer_size(64 * 1024).unwrap();
        socket.set_send_buffer_size(64 * 1024).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(16).unwrap();
        host.address = format!(
            "/ip4/127.0.0.1/tcp/{}",
            listener.local_addr().unwrap().port()
        )
        .parse()
        .unwrap();
        let (up, down) = (self.up.clone(), self.down.clone());
        self.tasks.spawn(async move {
            let mut pumps = tokio::task::JoinSet::new();
            while let Ok((owner, _)) = listener.accept().await {
                let socket = tokio::net::TcpSocket::new_v4().unwrap();
                socket.set_recv_buffer_size(64 * 1024).unwrap();
                let Ok(host) = socket.connect(([127, 0, 0, 1], port).into()).await else {
                    continue;
                };
                let (owner_read, owner_write) = owner.into_split();
                let (host_read, host_write) = host.into_split();
                pumps.spawn(pump(owner_read, host_write, up.clone()));
                pumps.spawn(pump(host_read, owner_write, down.clone()));
            }
        });
    }
}

async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    link: Arc<Direction>,
) {
    let mut chunk = vec![0; 8 * 1024];
    while let Ok(length @ 1..) = from.read(&mut chunk).await {
        link.carry(length).await;
        if to.write_all(&chunk[..length]).await.is_err() {
            return;
        }
    }
}

const FAST: u64 = 200_000_000;
const FOUR_MBIT: u64 = 500_000;

/// Fourteen hosts that the owner reaches over `link`.
async fn hosts_behind(link: &mut SlowLink) -> (Vec<Node>, Node) {
    let mut hosts = Vec::new();
    for entropy in 100..114 {
        let mut host = Disk::new(entropy).launch(false).await;
        link.attach(&mut host).await;
        hosts.push(host);
    }
    let owner = Disk::new(130).launch(false).await;
    for host in &hosts {
        owner_pool(&owner, host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
    }
    (hosts, owner)
}

/// Back up and restore 64 MiB, which is one stripe of 8 MiB pieces.
async fn backup_and_restore(up: u64, down: u64) {
    let mut link = SlowLink::new(up, FAST);
    let (_hosts, owner) = hosts_behind(&mut link).await;
    let controller = file_controller(&owner).await;
    let mut bytes = vec![0_u8; 64 * 1024 * 1024];
    getrandom::fill(&mut bytes).unwrap();
    let input = owner.disk.temp.path().join("slow.bin");
    tokio::fs::write(&input, &bytes).await.unwrap();
    let file = controller.upload_file(input).await.unwrap();
    link.down.bytes_per_second.store(down, Ordering::Relaxed);
    let output = owner.disk.temp.path().join("restored.bin");
    controller
        .download_file(file, output.clone())
        .await
        .unwrap();
    assert!(tokio::fs::read(output).await.unwrap() == bytes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "takes about 5 minutes, because the time limits it checks are real"]
async fn backup_finishes_on_a_4_mbit_uplink() {
    backup_and_restore(FOUR_MBIT, FAST).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "takes about 5 minutes, because the time limits it checks are real"]
async fn restore_finishes_on_a_4_mbit_downlink() {
    backup_and_restore(FAST, FOUR_MBIT).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abandoned_download_stops_using_the_connection() {
    let mut link = SlowLink::new(FAST, FAST);
    let mut host = Disk::new(100).launch(false).await;
    link.attach(&mut host).await;
    let owner = Disk::new(130).launch(false).await;
    let client = owner.client(&host).await;
    let bytes: Arc<[u8]> = vec![7; 8 * 1024 * 1024].into();
    let hash = Sha256::digest(&bytes).into();
    let receipt = client
        .store_owned(PlacementId::random(), bytes, hash)
        .await
        .unwrap();
    // Two seconds for the whole piece, given up after a quarter of that.
    link.down
        .bytes_per_second
        .store(4 * 1024 * 1024, Ordering::Relaxed);
    let before = link.down.carried.load(Ordering::Relaxed);
    let download = client.get_verified(&receipt, hash);
    assert!(
        tokio::time::timeout(Duration::from_millis(500), download)
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    let carried = link.down.carried.load(Ordering::Relaxed) - before;
    assert!(carried < 6 * 1024 * 1024, "{carried} bytes arrived");
}
