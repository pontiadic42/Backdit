//! Bounded, sequential exchanges on authenticated libp2p streams. Host mutations
//! stay owned by HostService when a stream, timeout, or caller disappears.
use super::{
    NetworkError,
    protocol::{self, HostService, PlacementCodec, Request, Response},
};
use crate::{device::DeviceRevocation, workers::PlacementCpu};
use futures::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use libp2p::{Multiaddr, PeerId, Stream};
use std::{
    collections::HashMap,
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

const MAX_OUTBOUND: usize = 256;
const MAX_INBOUND: usize = 64;
const MAX_INBOUND_PER_PEER: usize = 2;
const MAX_INBOUND_PER_ACCOUNT: usize = 8;
const MAX_EXCHANGES: u16 = 256;
const MAX_LIFETIME: Duration = Duration::from_secs(300);
const IDLE_LIFETIME: Duration = Duration::from_secs(30);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);
const PRE_AUTH_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct InboundAccountLimiter {
    counts: std::sync::Mutex<HashMap<crate::account::AccountId, usize>>,
}

struct AccountStreamGuard {
    limiter: Arc<InboundAccountLimiter>,
    account: crate::account::AccountId,
}

impl Drop for AccountStreamGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.account) {
            if *count <= 1 {
                counts.remove(&self.account);
            } else {
                *count -= 1;
            }
        }
    }
}

impl InboundAccountLimiter {
    fn try_acquire(
        self: &Arc<Self>,
        account: crate::account::AccountId,
    ) -> Option<AccountStreamGuard> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = counts.entry(account).or_insert(0);
        if *entry >= MAX_INBOUND_PER_ACCOUNT {
            return None;
        }
        *entry += 1;
        Some(AccountStreamGuard {
            limiter: Arc::clone(self),
            account,
        })
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PlacementTransportStats {
    pub connections_opened: u64,
    pub outbound_streams: u64,
    pub inbound_streams: u64,
    pub outbound_exchanges: u64,
    pub inbound_exchanges: u64,
    pub active_outbound: usize,
    pub active_inbound: usize,
    pub idle_outbound: usize,
}
#[derive(Default)]
struct Counters {
    outbound_streams: AtomicU64,
    inbound_streams: AtomicU64,
    outbound_exchanges: AtomicU64,
    inbound_exchanges: AtomicU64,
}
struct ReusableStream {
    stream: Stream,
    opened: Instant,
    last_used: Instant,
    exchanges: u16,
}
impl ReusableStream {
    fn reusable(&self) -> bool {
        // The host closes the stream at MAX_LIFETIME, even in the middle of a piece.
        self.exchanges < MAX_EXCHANGES
            && self.opened.elapsed() < MAX_LIFETIME - EXCHANGE_TIMEOUT
            && self.last_used.elapsed() < IDLE_LIFETIME
    }
}
pub(super) struct OutboundRequest {
    pub peer: PeerId,
    pub request: Request,
    pub revocations: Vec<DeviceRevocation>,
    pub sender: oneshot::Sender<Result<Response, NetworkError>>,
}
enum Outcome {
    Response(Box<Response>, ReusableStream),
}
pub(super) enum Completion {
    Outbound(Box<OutboundCompletion>),
    Inbound { peer: PeerId, id: u64 },
}
impl Completion {
    pub fn peer(&self) -> PeerId {
        match self {
            Self::Outbound(out) => out.peer,
            Self::Inbound { peer, .. } => *peer,
        }
    }
}
pub(super) struct OutboundCompletion {
    peer: PeerId,
    sender: oneshot::Sender<Result<Response, NetworkError>>,
    result: Result<Outcome, NetworkError>,
}

pub(super) struct PlacementStreams {
    control: libp2p_stream::Control,
    incoming: Option<libp2p_stream::IncomingStreams>,
    jobs: FuturesUnordered<BoxFuture<'static, Completion>>,
    outbound: HashMap<PeerId, CancellationToken>,
    inbound: HashMap<PeerId, HashMap<u64, CancellationToken>>,
    inbound_accounts: Arc<InboundAccountLimiter>,
    idle: HashMap<PeerId, ReusableStream>,
    next_inbound: u64,
    counters: Arc<Counters>,
    connections_opened: u64,
    cpu: PlacementCpu,
}
impl PlacementStreams {
    /// Also accepts streams while this node does not host, for example during a `--direct`
    /// command. The network loop then closes them at once, which partners treat like a host that
    /// is offline. If the protocol were unknown instead, their audits would count our pieces of
    /// their files as lost, ban this node, and delete the pieces they host for it.
    pub fn new(mut control: libp2p_stream::Control) -> io::Result<Self> {
        let incoming = Some(
            control
                .accept(protocol::STREAM_PROTOCOL)
                .map_err(io::Error::other)?,
        );
        Ok(Self {
            control,
            incoming,
            jobs: FuturesUnordered::new(),
            outbound: HashMap::new(),
            inbound: HashMap::new(),
            inbound_accounts: Arc::new(InboundAccountLimiter::default()),
            idle: HashMap::new(),
            next_inbound: 0,
            counters: Arc::new(Counters::default()),
            connections_opened: 0,
            cpu: PlacementCpu::default(),
        })
    }
    pub fn with_cpu(mut self, cpu: PlacementCpu) -> Self {
        self.cpu = cpu;
        self
    }
    pub fn note_connection(&mut self) {
        self.connections_opened = self.connections_opened.saturating_add(1);
    }
    pub fn stats(&self) -> PlacementTransportStats {
        PlacementTransportStats {
            connections_opened: self.connections_opened,
            outbound_streams: self.counters.outbound_streams.load(Ordering::Relaxed),
            inbound_streams: self.counters.inbound_streams.load(Ordering::Relaxed),
            outbound_exchanges: self.counters.outbound_exchanges.load(Ordering::Relaxed),
            inbound_exchanges: self.counters.inbound_exchanges.load(Ordering::Relaxed),
            active_outbound: self.outbound.len(),
            active_inbound: self.inbound.values().map(HashMap::len).sum(),
            idle_outbound: self.idle.len(),
        }
    }
    pub fn has_jobs(&self) -> bool {
        !self.jobs.is_empty()
    }
    pub async fn completed(&mut self) -> Option<Completion> {
        self.jobs.next().await
    }
    pub fn take_incoming(&mut self) -> Option<libp2p_stream::IncomingStreams> {
        self.incoming.take()
    }
    pub fn expire_idle(&mut self) {
        self.idle.retain(|_, stream| stream.reusable());
    }
    pub fn is_peer_active(&self, peer: &PeerId) -> bool {
        self.outbound.contains_key(peer) || self.inbound.get(peer).is_some_and(|m| !m.is_empty())
    }
    pub fn send(&mut self, operation: OutboundRequest) {
        let OutboundRequest {
            peer,
            request,
            revocations,
            mut sender,
        } = operation;
        if sender.is_closed() {
            return;
        }
        // One exchange per peer prevents multiplexing replies or unbounded queues
        // inside a stream. The shared client serializes this route normally.
        if self.outbound.len() >= MAX_OUTBOUND || self.outbound.contains_key(&peer) {
            let _ = sender.send(Err(NetworkError::ResourceUnavailable));
            return;
        }
        self.expire_idle();
        let cached = self.idle.remove(&peer);
        if cached.is_none()
            && self.idle.len() + self.outbound.len() >= MAX_OUTBOUND
            && let Some(oldest) = self
                .idle
                .iter()
                .min_by_key(|(_, stream)| stream.last_used)
                .map(|(peer, _)| *peer)
        {
            self.idle.remove(&oldest);
        }
        let cancel = CancellationToken::new();
        self.outbound.insert(peer, cancel.clone());
        // At most MAX_OUTBOUND clones can submit an open concurrently.
        let mut control = self.control.clone();
        let counters = self.counters.clone();
        let cpu = self.cpu.clone();
        let is_read = matches!(request.control.body, protocol::RequestOperation::Get { .. });
        self.jobs.push(Box::pin(async move {
            let exchange = async {
                let mut lease = if let Some(cached) = cached {
                    cached
                } else {
                    match control.open_stream(peer, protocol::STREAM_PROTOCOL).await {
                        Ok(stream) => {
                            counters.outbound_streams.fetch_add(1, Ordering::Relaxed);
                            ReusableStream { stream, opened: Instant::now(), last_used: Instant::now(), exchanges: 0 }
                        }
                        Err(libp2p_stream::OpenStreamError::UnsupportedProtocol(_)) => {
                            return Err(NetworkError::NotHosting(
                                "Peer does not support placement stream protocol".into(),
                            ));
                        }
                        Err(error) => {
                            tracing::debug!(peer = %peer, error = ?error, "Placement stream negotiation failed");
                            #[cfg(test)]
                            eprintln!("placement-stream-open-failed: peer={peer} error={error:?}");
                            return Err(NetworkError::PeerUnreachable("Placement stream negotiation failed".into()));
                        }
                    }
                };
                let signed = request.control.clone();
                let mut codec = PlacementCodec::default().with_cpu(cpu.clone());
                codec.write_stream_request(&mut lease.stream, request).await.map_err(stream_error)?;
                let response = codec.read_stream_response(&mut lease.stream).await.map_err(stream_error)?;
                let response = cpu.run(move || {
                    let now = protocol::wire::current_time()?;
                    response.verify_for(&signed, peer, signed.auth.target, &revocations, now)?;
                    Ok::<_, io::Error>(response)
                }).await.map_err(stream_error)?
                    .map_err(|err| {
                        tracing::warn!(
                            peer = %peer,
                            error = %err,
                            "Placement response verify_for failed"
                        );
                        verification_error(err)
                    })?;
                counters.outbound_exchanges.fetch_add(1, Ordering::Relaxed);
                lease.exchanges += 1;
                lease.last_used = Instant::now();
                Ok(Outcome::Response(Box::new(response), lease))
            };
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(NetworkError::ChannelClosed),
                // Nobody wants this piece any more. Closing the stream stops the host from
                // sending the rest of it over a connection that other pieces need.
                _ = sender.closed(), if is_read => Err(NetworkError::ChannelClosed),
                result = tokio::time::timeout(EXCHANGE_TIMEOUT, exchange) => {
                    result.unwrap_or_else(|_| Err(NetworkError::PeerUnreachable("Placement stream deadline exceeded".into())))
                }
            };
            Completion::Outbound(Box::new(OutboundCompletion { peer, sender, result }))
        }));
    }
    pub fn accept(
        &mut self,
        peer: PeerId,
        stream: Stream,
        host: Arc<HostService>,
        remote_addr: Option<Multiaddr>,
    ) {
        let active: usize = self.inbound.values().map(HashMap::len).sum();
        if active >= MAX_INBOUND
            || self
                .inbound
                .get(&peer)
                .is_some_and(|streams| streams.len() >= MAX_INBOUND_PER_PEER)
        {
            return;
        }
        let id = self.next_inbound;
        self.next_inbound = self.next_inbound.wrapping_add(1);
        let cancel = CancellationToken::new();
        self.inbound
            .entry(peer)
            .or_default()
            .insert(id, cancel.clone());
        let counters = self.counters.clone();
        let inbound_accounts = Arc::clone(&self.inbound_accounts);
        counters.inbound_streams.fetch_add(1, Ordering::Relaxed);
        self.jobs.push(Box::pin(async move {
            let serve = serve(
                peer,
                stream,
                host,
                counters,
                inbound_accounts,
                remote_addr,
                PRE_AUTH_READ_TIMEOUT,
            );
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {},
                _ = serve => {},
            }
            Completion::Inbound { peer, id }
        }));
    }
    pub fn finish(&mut self, completion: Completion, allowed: impl Fn(PeerId) -> bool) {
        match completion {
            Completion::Inbound { peer, id } => {
                if let Some(streams) = self.inbound.get_mut(&peer) {
                    streams.remove(&id);
                    if streams.is_empty() {
                        self.inbound.remove(&peer);
                    }
                }
            }
            Completion::Outbound(completion) => {
                let OutboundCompletion {
                    peer,
                    sender,
                    result,
                } = *completion;
                self.outbound.remove(&peer);
                if !allowed(peer) {
                    let _ = sender.send(Err(NetworkError::PlacementAuthenticationFailed));
                    return;
                }
                match result {
                    Ok(Outcome::Response(response, lease)) => {
                        if let Err(err) = protocol::wire::current_time()
                            .and_then(|now| response.recheck_auth(now))
                        {
                            tracing::warn!(
                                peer = %peer,
                                error = %err,
                                "Placement response recheck_auth failed"
                            );
                            let _ = sender.send(Err(verification_error(err)));
                            return;
                        }
                        // Error replies are also signed/correlated; a new proof
                        // can use the same stream, but cannot use an old session.
                        if lease.reusable() {
                            if self.idle.len() >= MAX_OUTBOUND
                                && let Some(oldest) = self
                                    .idle
                                    .iter()
                                    .min_by_key(|(_, stream)| stream.last_used)
                                    .map(|(peer, _)| *peer)
                            {
                                self.idle.remove(&oldest);
                            }
                            self.idle.insert(peer, lease);
                        }
                        let _ = sender.send(Ok(*response));
                    }
                    Err(error) => {
                        let _ = sender.send(Err(error));
                    }
                }
            }
        }
    }
    pub fn disconnect(&mut self, peer: PeerId) {
        self.idle.remove(&peer);
        if let Some(cancel) = self.outbound.get(&peer) {
            cancel.cancel();
        }
        if let Some(streams) = self.inbound.get(&peer) {
            for cancel in streams.values() {
                cancel.cancel();
            }
        }
    }
}

#[cfg(test)]
pub(super) async fn serve_with_pre_auth_timeout<T>(
    peer: PeerId,
    stream: T,
    host: Arc<HostService>,
    pre_auth_timeout: Duration,
) where
    T: futures::AsyncRead + futures::AsyncWrite + Unpin + Send,
{
    serve(
        peer,
        stream,
        host,
        Arc::default(),
        Arc::default(),
        None,
        pre_auth_timeout,
    )
    .await;
}

async fn serve<T: futures::AsyncRead + futures::AsyncWrite + Unpin + Send>(
    peer: PeerId,
    mut stream: T,
    host: Arc<HostService>,
    counters: Arc<Counters>,
    inbound_accounts: Arc<InboundAccountLimiter>,
    remote_addr: Option<Multiaddr>,
    pre_auth_timeout: Duration,
) {
    let mut codec = PlacementCodec::with_admission(host.admission())
        .with_cpu(host.cpu())
        .with_reject_inbound_payloads(host.is_zero_storage());
    let lifetime = tokio::time::Instant::now() + MAX_LIFETIME;
    let mut account_guard: Option<AccountStreamGuard> = None;
    for exchange_idx in 0..MAX_EXCHANGES {
        let exchange_budget = if exchange_idx == 0 {
            pre_auth_timeout
        } else {
            EXCHANGE_TIMEOUT
        };
        let started = tokio::time::Instant::now();
        let mut deadline = lifetime.min(started + exchange_budget);
        let Ok(Ok(head)) =
            tokio::time::timeout_at(deadline, codec.read_request_head(&mut stream, Some(peer)))
                .await
        else {
            break;
        };
        if head.has_session() {
            // A known owner gets the full time for its piece on a new stream too.
            deadline = lifetime.min(started + EXCHANGE_TIMEOUT);
        }
        let operation = async {
            let request = codec
                .read_request_body(&mut stream, Some(peer), head)
                .await?;
            if account_guard.is_none() {
                let account = request.control.auth.certificate.account_id;
                let Some(guard) = inbound_accounts.try_acquire(account) else {
                    tracing::debug!(
                        peer = %peer,
                        account = %account,
                        cap = MAX_INBOUND_PER_ACCOUNT,
                        "Rejecting inbound placement stream exceeding per-AccountId cap"
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "per-account inbound stream cap exceeded",
                    ));
                };
                account_guard = Some(guard);
            }
            // The independently bounded host owns the mutation through disk/DB
            // reconciliation. Dropping this waiter cannot abort publication.
            let response = host
                .handle_with_addr(request, peer, remote_addr.as_ref())
                .await?;
            codec.write_stream_response(&mut stream, response).await?;
            counters.inbound_exchanges.fetch_add(1, Ordering::Relaxed);
            Ok::<_, io::Error>(())
        };
        if !matches!(
            tokio::time::timeout_at(deadline, operation).await,
            Ok(Ok(()))
        ) {
            break;
        }
    }
}
/// A reply that is only outside its time window comes from a host whose clock differs from ours
/// or over a slow link. That must not count as a failed check, which would ban the host.
fn verification_error(error: io::Error) -> NetworkError {
    match error.kind() {
        io::ErrorKind::TimedOut => {
            NetworkError::PeerUnreachable("Placement response outside its time window".into())
        }
        _ => NetworkError::PlacementAuthenticationFailed,
    }
}
fn stream_error(error: io::Error) -> NetworkError {
    match error.kind() {
        io::ErrorKind::PermissionDenied => {
            tracing::warn!(error = %error, "Placement stream PermissionDenied");
            NetworkError::PlacementAuthenticationFailed
        }
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
            NetworkError::CorruptedPlacement
        }
        io::ErrorKind::WouldBlock => NetworkError::ResourceUnavailable,
        _ => NetworkError::PeerUnreachable("Placement stream unavailable".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn outbound_admission_bounds_jobs_and_disconnect_releases_pending_owner() {
        let behaviour = libp2p_stream::Behaviour::new();
        let mut streams = PlacementStreams::new(behaviour.new_control()).unwrap();
        let now = protocol::wire::current_time().unwrap();
        let identity = crate::identity::IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[91; 32]).unwrap(),
            now - 1,
        )
        .unwrap();
        let request = || {
            Request::signed(
                &identity,
                Some(identity.account().account_id()),
                [0; 32],
                protocol::RequestOperation::Hello,
                None,
                now,
            )
            .unwrap()
        };
        let peers: Vec<_> = (0..MAX_OUTBOUND).map(|_| PeerId::random()).collect();
        let mut receivers = Vec::new();
        for peer in &peers {
            let (sender, receiver) = oneshot::channel();
            streams.send(OutboundRequest {
                peer: *peer,
                request: request(),
                revocations: vec![],
                sender,
            });
            receivers.push(receiver);
        }
        assert_eq!(streams.stats().active_outbound, MAX_OUTBOUND);
        assert_eq!(streams.jobs.len(), MAX_OUTBOUND);
        for peer in [peers[0], PeerId::random()] {
            let (sender, receiver) = oneshot::channel();
            streams.send(OutboundRequest {
                peer,
                request: request(),
                revocations: vec![],
                sender,
            });
            assert!(matches!(
                receiver.await.unwrap(),
                Err(NetworkError::ResourceUnavailable)
            ));
        }
        streams.disconnect(peers[0]);
        let completion = tokio::time::timeout(Duration::from_secs(1), streams.completed())
            .await
            .unwrap()
            .unwrap();
        streams.finish(completion, |_| true);
        assert!(matches!(
            receivers.remove(0).await.unwrap(),
            Err(NetworkError::ChannelClosed)
        ));
        assert_eq!(streams.stats().active_outbound, MAX_OUTBOUND - 1);
        // No swarm was polled or background task spawned. Dropping the bounded
        // runtime owns every remaining request/sender and releases those waits.
        drop(streams);
        for receiver in receivers {
            assert!(receiver.await.is_err());
        }
    }

    #[test]
    fn a_reply_outside_its_time_window_is_not_a_failed_check() {
        let now = protocol::wire::current_time().unwrap();
        let identity = |entropy| {
            crate::identity::IdentityBundle::from_mnemonic(
                &bip39::Mnemonic::from_entropy(&[entropy; 32]).unwrap(),
                now - 1000,
            )
            .unwrap()
        };
        let (owner, host) = (identity(92), identity(93));
        let request = Request::signed(
            &owner,
            Some(host.account().account_id()),
            [0; 32],
            protocol::RequestOperation::Hello,
            None,
            now,
        )
        .unwrap();
        let verify = |clock_difference: i64, tamper: bool| {
            let mut response = Response::signed(
                &host,
                &request.control,
                [0; 32],
                protocol::ResponseOperation::Error {
                    code: protocol::RemoteError::NotFound,
                },
                vec![],
                now.saturating_add_signed(clock_difference),
            )
            .unwrap();
            if tamper {
                response.control.auth.signature[0] ^= 1;
            }
            response
                .verify_for(
                    &request.control,
                    host.device_keypair().public().to_peer_id(),
                    None,
                    &[],
                    now,
                )
                .map_err(verification_error)
        };
        assert!(verify(-100, false).is_ok());
        for clock_difference in [-130, 130] {
            assert!(matches!(
                verify(clock_difference, false),
                Err(NetworkError::PeerUnreachable(_))
            ));
        }
        assert!(matches!(
            verify(0, true),
            Err(NetworkError::PlacementAuthenticationFailed)
        ));
    }

    #[test]
    fn inbound_account_limiter_caps_concurrent_streams_across_multiple_devices() {
        let limiter = Arc::new(InboundAccountLimiter::default());
        let account_a = crate::account::AccountKeys::from_mnemonic(
            &bip39::Mnemonic::parse(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            )
            .unwrap(),
        )
        .unwrap()
        .account_id();
        let account_b = crate::account::AccountKeys::from_mnemonic(
            &bip39::Mnemonic::parse(
                "legal winner thank year wave sausage worth useful legal winner thank yellow",
            )
            .unwrap(),
        )
        .unwrap()
        .account_id();

        let mut guards_a = Vec::new();
        for _ in 0..MAX_INBOUND_PER_ACCOUNT {
            guards_a.push(limiter.try_acquire(account_a).expect("within cap"));
        }
        // Further streams from account A (even via distinct PeerIds) must be rejected.
        assert!(limiter.try_acquire(account_a).is_none());
        // Another honest account B can still acquire slots independently.
        let guard_b = limiter.try_acquire(account_b);
        assert!(guard_b.is_some());

        // Dropping one guard frees a slot for account A.
        guards_a.pop();
        assert!(limiter.try_acquire(account_a).is_some());
    }
}
