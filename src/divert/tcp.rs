//! Start tunnels only on the opening SYN. A restored rule can close a known
//! direct socket locally so the application can retry through a new tunnel.
mod stack;
use super::diagnostics::{Cause, Counters};
use super::identity::review;
use super::route::{self, Rules};
use super::tasks::{Active, Queue, QueueError, Receiver, Sessions};
use super::{
    Address, Api, Handle, identity,
    packet_io::{Listener, SNIFF, open},
};
use crate::{
    flow::Flow,
    tunnel::{self, Mode},
};
use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

pub(super) const MAX_ACTIVE: usize = 256;
const MAX_TRACKED: usize = 16384;
const RETAIN: Duration = Duration::from_secs(120);
// Keep quiet, established connections longer than SYN retransmissions.
// The table is still capped and a local FIN or reset retires the owner.
const DIRECT_IDLE: Duration = Duration::from_secs(2 * 60 * 60);

pub(crate) fn parse(raw: &[u8]) -> Option<(Flow, TcpPacket<&[u8]>)> {
    let (src, dst, data): (IpAddr, IpAddr, _) = match raw.first()? >> 4 {
        4 => {
            let p = Ipv4Packet::new_checked(raw).ok()?;
            if p.more_frags() || p.frag_offset() != 0 || p.next_header() != IpProtocol::Tcp {
                return None;
            }
            (p.src_addr().into(), p.dst_addr().into(), p.payload())
        }
        6 => {
            let p = Ipv6Packet::new_checked(raw).ok()?;
            if p.next_header() != IpProtocol::Tcp {
                return None;
            }
            (p.src_addr().into(), p.dst_addr().into(), p.payload())
        }
        _ => return None,
    };
    let tcp = TcpPacket::new_checked(data).ok()?;
    Some((
        Flow {
            local: SocketAddr::new(src, tcp.src_port()),
            remote: SocketAddr::new(dst, tcp.dst_port()),
        },
        tcp,
    ))
}

#[derive(Default)]
pub struct Stats {
    pub(super) active: Active,
    pub(super) causes: Counters,
    pub(super) stale_syn_dropped: AtomicU64,
    pub(super) stale_syn_repeats: AtomicU64,
    pub direct: AtomicU64,
    pub selected: AtomicU64,
    pub tunnels: AtomicU64,
    pub(super) app_resets: AtomicU64,
    pub unknown: AtomicU64,
    pub errors: AtomicU64,
    pub refused: AtomicU64,
    pub(super) limited: AtomicU64,
    first: Mutex<Option<String>>,
}
impl Stats {
    pub(super) fn health(&self) -> (u64, u64) {
        (self.unknown.load(Relaxed), self.errors.load(Relaxed))
    }
    fn error(&self, msg: io::Error) {
        self.causes.record(Cause::classify(&msg));
        self.errors.fetch_add(1, Relaxed);
        self.first
            .lock()
            .unwrap()
            .get_or_insert_with(|| msg.to_string());
    }
    pub fn clean(&self) -> bool {
        self.health() == (0, 0)
    }
    pub fn summary(&self) -> String {
        let n = |c: &AtomicU64| c.load(Relaxed);
        let mut line = format!(
            "direct={} selected={} connected={} unknown={} refused={} limited={} errors={}",
            n(&self.direct),
            n(&self.selected),
            n(&self.tunnels),
            n(&self.unknown),
            n(&self.refused),
            n(&self.limited),
            n(&self.errors)
        );
        if let Some(first) = &*self.first.lock().unwrap() {
            line.push_str(&format!(" first_error={first}"));
        }
        line
    }
}

// Only installed for explicitly reserved test ports. The witness opens a
// separate read-only handle below the router's priority on each observed leg.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Leg {
    Direct,
    ToApp,
    ToProxy,
    FromProxy,
}
pub type Audit = Arc<dyn Fn(Leg, u16, &[u8]) + Send + Sync>;

struct Context {
    handle: Arc<Handle>,
    rules: Arc<Rules>,
    stats: Arc<Stats>,
    stop: AtomicBool,
    audit: Option<Audit>,
}
trait Transport: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Transport for T {}
type Connected = (Box<dyn Transport>, Vec<u8>, Option<Listener>);

// Dropping the future releases both the socket and the in-flight handshake.
async fn while_active<T>(
    work: impl Future<Output = io::Result<T>>,
    cancelled: impl Fn() -> bool,
) -> io::Result<Option<T>> {
    tokio::pin!(work);
    loop {
        if cancelled() {
            return Ok(None);
        }
        tokio::select! {
            result = &mut work => return result.map(Some),
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
}

impl Context {
    fn witness(&self, socket: SocketAddr, flow: Flow) -> io::Result<Option<Listener>> {
        let Some(audit) = self.audit.clone() else {
            return Ok(None);
        };
        let proxy = self.rules.server;
        let (a, b) = (socket.port(), proxy.port());
        let filter = format!(
            "loopback and tcp and ((tcp.SrcPort == {a} and tcp.DstPort == {b}) or (tcp.SrcPort == {b} and tcp.DstPort == {a}))"
        );
        Listener::start(
            open(&self.handle.api, &filter, 0, -500, SNIFF)?,
            true,
            move |_, bytes| {
                if let Some((f, _)) = parse(bytes) {
                    if f.local == socket && f.remote == proxy {
                        audit(Leg::ToProxy, flow.local.port(), bytes);
                    }
                    if f.local == proxy && f.remote == socket {
                        audit(Leg::FromProxy, flow.local.port(), bytes);
                    }
                }
            },
        )
        .map(Some)
    }

    fn connect_plain(
        &self,
        flow: Flow,
    ) -> io::Result<(std::net::TcpStream, Vec<u8>, Option<Listener>)> {
        identity::check_target(&self.rules)?;
        let mut socket = tunnel::dial(self.rules.server).map_err(|e| Cause::ProxyDial.tag(e))?;
        let witness = self.witness(socket.local_addr()?, flow)?;
        let prefix = tunnel::establish_with(
            &mut socket,
            self.rules.mode,
            flow.remote,
            self.rules.auth.as_ref(),
        )
        .map_err(|e| self.setup_error(e))?;
        Ok((socket, prefix, witness))
    }

    async fn connect_https(&self, flow: Flow, tls: &tunnel::tls::Proxy) -> io::Result<Connected> {
        if self.rules.local_proxy {
            let rules = self.rules.clone();
            tokio::task::spawn_blocking(move || identity::check_target(&rules))
                .await
                .map_err(io::Error::other)??;
        }
        let socket = tokio::time::timeout(
            tunnel::TIMEOUT,
            tokio::net::TcpStream::connect(self.rules.server),
        )
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))
        .and_then(|result| result)
        .map_err(|e| Cause::ProxyDial.tag(e))?;
        socket.set_nodelay(true)?;
        let witness = self.witness(socket.local_addr()?, flow)?;
        let stream = tls
            .establish(socket, flow.remote, self.rules.auth.as_ref())
            .await
            .map_err(|e| self.setup_error(e))?;
        Ok((Box::new(stream), vec![], witness))
    }

    fn setup_error(&self, e: io::Error) -> io::Error {
        if matches!(
            e.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::PermissionDenied
        ) {
            self.stats.refused.fetch_add(1, Relaxed);
        }
        if e.kind() == io::ErrorKind::ConnectionRefused {
            Cause::Refused.tag(e)
        } else {
            Cause::handshake(e)
        }
    }

    async fn open(
        self: &Arc<Self>,
        flow: Flow,
        grant: &Arc<route::Grant>,
        rx: &Receiver,
    ) -> io::Result<Option<Connected>> {
        if let Some(tls) = &self.rules.tls {
            return while_active(self.connect_https(flow, tls), || {
                self.stop.load(Relaxed) || !grant.valid() || rx.is_closed()
            })
            .await;
        }
        let ctx = self.clone();
        let permit = grant.clone();
        let Some((socket, prefix, witness)) = tokio::task::spawn_blocking(move || {
            if ctx.stop.load(Relaxed) || !permit.valid() {
                return Ok(None);
            }
            ctx.connect_plain(flow).map(Some)
        })
        .await
        .map_err(io::Error::other)??
        else {
            return Ok(None);
        };
        let socket = tokio::net::TcpStream::from_std(socket)?;
        Ok(Some((Box::new(socket), prefix, witness)))
    }

    async fn session(
        self: &Arc<Self>,
        flow: Flow,
        first: Vec<u8>,
        addr: Address,
        rx: Receiver,
        grant: Arc<route::Grant>,
    ) -> io::Result<()> {
        let inbound = Address {
            endpoint: addr.endpoint,
            flags: addr.flags & (1 << 20),
            ..Default::default()
        };
        let mut deliver = |reply: &[u8]| self.handle.forward(&inbound, reply);
        let connected = self.open(flow, &grant, &rx).await;
        let (socket, prefix, _witness) = match connected {
            Ok(Some(c)) if !self.stop.load(Relaxed) && grant.valid() => c,
            Ok(_) => return stack::Stack::reject(flow, first, &mut deliver),
            Err(error) => {
                stack::Stack::reject(flow, first, &mut deliver)?;
                return Err(error);
            }
        };
        let mut stack = stack::Stack::new(flow, first);
        let _active = self.stats.active.enter();
        self.stats.tunnels.fetch_add(1, Relaxed);
        if let Err(e) = stack
            .relay(socket, prefix, rx, &self.stop, &grant, &mut deliver)
            .await
        {
            stack.abort(&mut deliver)?;
            if Cause::classify(&e) == Cause::Idle {
                grant.meter.idle_timeouts.fetch_add(1, Relaxed);
            }
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
#[tokio::test]
async fn cancelling_a_stalled_https_handshake_releases_the_socket() -> io::Result<()> {
    use tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
        time::timeout,
    };
    let (tls, _) = tunnel::tls::tests::pair();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let socket = TcpStream::connect(listener.local_addr()?).await?;
    let (mut peer, _) = listener.accept().await?;
    let stop = AtomicBool::new(false);
    let setup = while_active(
        tls.establish(socket, "192.0.2.1:443".parse().unwrap(), None),
        || stop.load(Relaxed),
    );
    let observe = async {
        assert_eq!(peer.read_u8().await?, 0x16);
        stop.store(true, Relaxed);
        peer.read_to_end(&mut vec![]).await
    };
    let (result, _) = timeout(Duration::from_secs(2), async {
        tokio::try_join!(setup, observe)
    })
    .await??;
    assert!(result.is_none());
    Ok(())
}

struct Entry {
    seq: i32,
    tx: Option<Queue>,
    closed: Arc<std::sync::OnceLock<Instant>>,
}
struct Direct {
    seq: i32,
    expires: Instant,
    owner: Option<identity::DirectOwner>,
}

#[derive(Default)]
struct Discarded(HashMap<Flow, (i32, u64, Instant)>);
impl Discarded {
    fn remember(&mut self, flow: Flow, seq: i32, epoch: u64) {
        if self.0.len() < MAX_TRACKED {
            self.0.insert(flow, (seq, epoch, Instant::now() + RETAIN));
        }
    }

    fn repeat(&mut self, flow: Flow, seq: i32, epoch: u64) -> bool {
        let Some(&(old, version, until)) = self.0.get(&flow) else {
            return false;
        };
        if seq == old && epoch == version && Instant::now() < until {
            return true;
        }
        self.0.remove(&flow);
        false
    }
}
#[cfg(test)]
#[test]
fn discarded_syn_cache_is_scoped_to_tuple_sequence_epoch_and_lifetime() {
    let flow = Flow {
        local: "192.0.2.1:43000".parse().unwrap(),
        remote: "198.51.100.2:443".parse().unwrap(),
    };
    let mut other = flow;
    other.remote.set_port(80);
    let mut cache = Discarded::default();
    cache.remember(flow, 100, 3);
    assert!(cache.repeat(flow, 100, 3));
    assert!(!cache.repeat(other, 100, 3));
    assert!(!cache.repeat(flow, 101, 3));
    assert!(!cache.repeat(flow, 100, 3));
    cache.remember(flow, 100, 3);
    assert!(!cache.repeat(flow, 100, 4));
    cache.0.insert(flow, (100, 3, Instant::now()));
    assert!(!cache.repeat(flow, 100, 3));
}

struct Router {
    ctx: Arc<Context>,
    review: review::Tcp,
    discarded: Discarded,
    owners: identity::TcpOwners,
    selected: HashMap<Flow, Entry>,
    direct: HashMap<Flow, Direct>,
    workers: Sessions,
    cleaned: Instant,
}
impl Router {
    fn route(&mut self, addr: Address, bytes: &[u8]) -> io::Result<()> {
        let direct = || self.ctx.handle.forward(&addr, bytes);
        if !self.ctx.rules.active() {
            return direct();
        }
        let Some((flow, tcp)) = parse(bytes) else {
            return direct();
        };
        if !flow.eligible() {
            return direct();
        }
        let syn = tcp.syn() && !tcp.ack() && !tcp.rst();
        let seq = tcp.seq_number().0;
        if self.cleaned.elapsed() > Duration::from_secs(1) {
            self.selected.retain(|_, entry| {
                if let Some(t) = entry.closed.get() {
                    // Release the queue but retain the decision for delayed segments.
                    entry.tx = None;
                    t.elapsed() < RETAIN
                } else {
                    true
                }
            });
            self.cleaned = Instant::now();
            self.direct.retain(|_, entry| entry.expires > self.cleaned);
            self.discarded
                .0
                .retain(|_, (_, _, until)| *until > self.cleaned);
        }
        if let Some(entry) = self.selected.get_mut(&flow) {
            if !syn || seq == entry.seq {
                if let Some(tx) = &entry.tx {
                    match tx.push(bytes) {
                        Ok(()) => {
                            if tcp.rst() {
                                self.ctx.stats.app_resets.fetch_add(1, Relaxed);
                            }
                            return Ok(());
                        }
                        Err(QueueError::Full(())) => {
                            return Err(
                                Cause::QueueFull.tag(io::Error::other("TCP input queue full"))
                            );
                        }
                        Err(QueueError::Closed(())) => {
                            entry.closed.get_or_init(Instant::now);
                            entry.tx = None;
                        }
                    }
                }
                if syn {
                    self.reject(flow, addr, bytes)?;
                }
                return Ok(());
            }
            self.selected.remove(&flow);
        }
        if !syn {
            if tcp.syn() || tcp.rst() || tcp.fin() {
                // A SYN-ACK belongs to a locally accepted connection.
                self.direct.remove(&flow);
            } else if tcp.ack()
                && let Some(entry) = self.direct.get_mut(&flow)
                && let Some(owner) = &mut entry.owner
            {
                entry.expires = self.cleaned + DIRECT_IDLE;
                if owner.reconnect(flow, &self.ctx.rules) {
                    // This ACK belongs to a direct stream. Reply only to the
                    // local application and never forward its pending payload.
                    return self.reject(flow, addr, bytes);
                }
            }
            return direct();
        }
        if self.direct.get(&flow).is_some_and(|entry| entry.seq == seq) {
            return direct();
        }
        self.direct.remove(&flow);
        let counters = &self.ctx.stats;
        let mut remember = |owner| {
            if self.direct.len() < MAX_TRACKED {
                self.direct.insert(
                    flow,
                    Direct {
                        seq,
                        expires: Instant::now() + RETAIN,
                        owner,
                    },
                );
            }
        };
        let epoch = self
            .ctx
            .rules
            .epoch
            .load(std::sync::atomic::Ordering::Acquire);
        if self.discarded.repeat(flow, seq, epoch) {
            counters.stale_syn_repeats.fetch_add(1, Relaxed);
            return Ok(());
        }
        let grant = match self.owners.target(flow, addr.timestamp, &self.ctx.rules) {
            Ok(identity::TcpTarget::Proxy(grant)) => grant,
            Ok(identity::TcpTarget::Direct(owner)) => {
                counters.direct.fetch_add(1, Relaxed);
                remember(Some(owner));
                return direct();
            }
            Err(identity::LookupFailure { cause, reason }) => {
                counters.causes.record(cause);
                counters.unknown.fetch_add(1, Relaxed);
                counters
                    .first
                    .lock()
                    .unwrap()
                    .get_or_insert_with(|| reason.to_string());
                if cause == Cause::OwnerMissing
                    && self
                        .review
                        .stale(&self.ctx.rules, flow, addr.timestamp, epoch)
                {
                    self.discarded.remember(flow, seq, epoch);
                    counters.stale_syn_dropped.fetch_add(1, Relaxed);
                    return Ok(());
                }
                remember(None);
                return direct();
            }
        };
        counters.selected.fetch_add(1, Relaxed);
        if self.workers.full()? || self.selected.len() >= MAX_TRACKED {
            counters.limited.fetch_add(1, Relaxed);
            self.reject(flow, addr, bytes)?;
            return Err(Cause::Capacity.tag(io::Error::other("TCP session limit reached")));
        }
        let (tx, rx) = Queue::new(128);
        let ctx = self.ctx.clone();
        let first = bytes.to_vec();
        let closed = Arc::new(std::sync::OnceLock::new());
        let finished = closed.clone();
        self.workers.spawn(async move {
            if let Err(e) = ctx.session(flow, first, addr, rx, grant).await {
                ctx.stats.error(e);
            }
            finished.get_or_init(Instant::now);
        });
        self.selected.insert(
            flow,
            Entry {
                seq,
                tx: Some(tx),
                closed,
            },
        );
        Ok(())
    }
    fn reject(&self, flow: Flow, addr: Address, bytes: &[u8]) -> io::Result<()> {
        let inbound = Address {
            endpoint: addr.endpoint,
            flags: addr.flags & (1 << 20),
            ..Default::default()
        };
        stack::Stack::reject(flow, bytes.to_vec(), &mut |reply| {
            self.ctx.handle.forward(&inbound, reply)
        })
    }
}
impl Drop for Router {
    fn drop(&mut self) {
        self.ctx.stop.store(true, Relaxed);
        self.selected.clear();
        if let Err(e) = self.workers.finish() {
            self.ctx.stats.error(e);
        }
    }
}

pub struct Relay {
    context: Arc<Context>,
    packets: Listener,
    observer: Option<Listener>,
}
impl Relay {
    pub fn start(
        target: PathBuf,
        mode: Mode,
        server: impl Into<tunnel::Resolved>,
        test: Option<(&[u16], SocketAddr, Audit)>,
    ) -> io::Result<Self> {
        let rules = Rules::from_server(vec![target], mode, server.into())?;
        let relay = Self::prepare(rules.clone(), test)?;
        rules.activate();
        Ok(relay)
    }
    pub(super) fn prepare(
        rules: Arc<Rules>,
        test: Option<(&[u16], SocketAddr, Audit)>,
    ) -> io::Result<Self> {
        identity::check_target(&rules)?;
        if let Some(tls) = &rules.tls {
            let stream =
                tunnel::dial(rules.server).map_err(|_| io::Error::other("Proxy unavailable."))?;
            tls.probe(stream, None)?;
        }
        if !rules.local_proxy && rules.mode == Mode::Http {
            // Fail before intercepting traffic if the remote TCP proxy is offline.
            drop(tunnel::dial(rules.server)?);
        }
        let api = Api::load()?;
        let mut filter = rules.capture_filter("tcp");
        let mut observer = None;
        if let Some((ports, dest, record)) = &test {
            let restrict = |name: &str| {
                ports
                    .iter()
                    .map(|port| format!("tcp.{name}Port == {port}"))
                    .collect::<Vec<_>>()
                    .join(" or ")
            };
            filter.push_str(&format!(
                " and ip.DstAddr == {} and tcp.DstPort == {} and ({})",
                dest.ip(),
                dest.port(),
                restrict("Src")
            ));
            let watch = format!(
                "({filter}) or (inbound and tcp and ip.SrcAddr == {} and tcp.SrcPort == {} and ({}))",
                dest.ip(),
                dest.port(),
                restrict("Dst")
            );
            let record = record.clone();
            observer = Some(Listener::start(
                open(&api, &watch, 0, -500, SNIFF)?,
                true,
                move |a, p| {
                    if let Some((f, _)) = parse(p) {
                        if a.flags & (1 << 17) != 0 {
                            record(Leg::Direct, f.local.port(), p);
                        } else {
                            record(Leg::ToApp, f.remote.port(), p);
                        }
                    }
                },
            )?);
        }
        let context = Arc::new(Context {
            handle: open(&api, &filter, 0, 500, 0)?,
            rules,
            stats: Arc::default(),
            stop: AtomicBool::new(false),
            audit: test.map(|(_, _, a)| a),
        });
        let mut router = Router {
            review: review::tcp(&api, context.audit.is_none()),
            discarded: Discarded::default(),
            ctx: context.clone(),
            owners: identity::TcpOwners::default(),
            selected: HashMap::new(),
            direct: HashMap::new(),
            workers: Sessions::new(MAX_ACTIVE)?,
            cleaned: Instant::now(),
        };
        let packets = Listener::start(context.handle.clone(), true, move |a, b| {
            if let Err(e) = router.route(a, b) {
                router.ctx.stats.error(e);
            }
        })?;
        Ok(Self {
            context,
            packets,
            observer,
        })
    }
    pub(super) fn stats(&self) -> &Stats {
        &self.context.stats
    }
    pub(super) fn running(&self) -> bool {
        self.packets.running()
    }
    pub(super) fn stop(&mut self) -> io::Result<()> {
        self.context.stop.store(true, Relaxed);
        self.packets.stop()
    }
    pub fn finish(mut self) -> io::Result<Arc<Stats>> {
        self.stop()?;
        self.packets.finish()?;
        if let Some(observer) = &mut self.observer {
            observer.finish()?;
        }
        Ok(self.context.stats.clone())
    }
    pub fn run_for(self, duration: Duration) -> io::Result<Arc<Stats>> {
        if !route::wait(duration, || self.running()) {
            self.finish()?;
            return Err(io::Error::other("TCP receiver exited early"));
        }
        self.finish()
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.context.stop.store(true, Relaxed);
    }
}
