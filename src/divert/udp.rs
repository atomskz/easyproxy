//! UDP forwarding. Only outbound unicast UDP can enter the relay.
//! Replies use the captured interface and original five-tuple.
use super::{
    Address, Api, Handle,
    route::{self, Rules},
};
use super::{
    diagnostics::{self, Cause},
    identity::{self, Binding, Owners},
    packet_io::{Listener, SNIFF, open},
    tasks::{Active, Queue, QueueError, Receiver, Sessions},
};
use crate::tunnel::Mode;
use crate::{flow::Flow, socks::Association, udp_packet};
use std::{
    collections::HashMap,
    io::{self, ErrorKind},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

pub(super) const MAX_SESSIONS: usize = 256;
const IDLE: Duration = Duration::from_secs(120);

#[derive(Default)]
pub struct Counters {
    pub(super) active: Active,
    pub(super) causes: diagnostics::Counters,
    pub(super) attempts: AtomicU64,
    pub(super) lookups: AtomicU64,
    pub(crate) direct: AtomicU64,
    pub(crate) blocked: AtomicU64,
    pub(crate) proxy: AtomicU64,
    pub(crate) replies: AtomicU64,
    errors: AtomicU64,
    pub(super) limited: AtomicU64,
    proxy_timeouts: AtomicU64,
    unknown: AtomicU64,
    pub(crate) opens: AtomicU64,
    socket_hits: AtomicU64,
    stale: AtomicU64,
    first_error: Mutex<Option<String>>,
    unknown_reasons: Mutex<Vec<String>>,
}
impl Counters {
    pub(super) fn health(&self) -> (u64, u64, u64) {
        (
            self.unknown.load(Relaxed),
            self.errors.load(Relaxed) + self.stale.load(Relaxed),
            self.blocked.load(Relaxed),
        )
    }
    fn error(&self, e: io::Error) {
        self.causes.record(Cause::classify(&e));
        self.errors.fetch_add(1, Relaxed);
        self.first_error
            .lock()
            .unwrap()
            .get_or_insert_with(|| e.to_string());
    }
    pub fn summary(&self) -> String {
        let mut result = format!(
            "direct={} blocked={} socks_sent={} replies={} associations={} socket_matches={} unknown={} stale={} limited={} errors={} proxy_timeouts={}",
            self.direct.load(Relaxed),
            self.blocked.load(Relaxed),
            self.proxy.load(Relaxed),
            self.replies.load(Relaxed),
            self.opens.load(Relaxed),
            self.socket_hits.load(Relaxed),
            self.unknown.load(Relaxed),
            self.stale.load(Relaxed),
            self.limited.load(Relaxed),
            self.errors.load(Relaxed),
            self.proxy_timeouts.load(Relaxed)
        );
        if let Some(e) = &*self.first_error.lock().unwrap() {
            result.push_str(&format!(" first_error={e}"));
        }
        for reason in self.unknown_reasons.lock().unwrap().iter() {
            result.push_str(&format!("\nUnknown owner: {reason}"));
        }
        result
    }
    pub fn clean(&self) -> bool {
        let (unknown, errors, _) = self.health();
        errors == 0 && unknown == 0
    }
    pub fn failed_closed(&self) -> bool {
        self.errors.load(Relaxed) == 1
            && self.proxy_timeouts.load(Relaxed) == 1
            && self.stale.load(Relaxed) == 0
            && self.opens.load(Relaxed) == 0
            && self.unknown.load(Relaxed) == 0
            && self.direct.load(Relaxed) == 1
            && self.proxy.load(Relaxed) == 0
            && self.replies.load(Relaxed) == 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Leg {
    Direct,
    ToRelay,
    FromRelay,
    ToApp,
}
pub type Audit = Arc<dyn Fn(Leg, Flow, &[u8]) + Send + Sync>;

impl Handle {
    fn deliver(&self, flow: Flow, original: Address, data: &[u8]) -> io::Result<()> {
        let mut packet = flow
            .reply(data)
            .ok_or_else(|| io::Error::other("reply exceeds unfragmented IP limit"))?;
        // NETWORK union begins with IfIdx and SubIfIdx. Clear outbound, sniff
        // and checksum flags. Never use peer-controlled values as a local address.
        let mut addr = Address {
            endpoint: original.endpoint,
            flags: original.flags & (1 << 20),
            ..Default::default()
        };
        // SAFETY: valid mutable IP packet and matching WinDivert metadata.
        if unsafe { (self.api.checksums)(packet.as_mut_ptr(), packet.len() as u32, &mut addr, 0) }
            == 0
        {
            return Err(io::Error::other("reply checksum calculation failed"));
        }
        self.forward(&addr, &packet)
    }
}

// Only enabled in the paired test. Observe the negotiated SOCKS5 relay
// independently of the router's counters, including off-machine relays.
fn relay_witness(
    api: &Arc<Api>,
    association: &Association,
    flow: Flow,
    record: Audit,
) -> io::Result<Listener> {
    let peer = association.relay()?;
    let local = association.local()?;
    let address = if peer.ip().is_loopback() {
        "loopback".to_owned()
    } else {
        let family = if peer.is_ipv4() { "ip" } else { "ipv6" };
        let ip = peer.ip();
        format!("({family}.SrcAddr == {ip} or {family}.DstAddr == {ip})")
    };
    let filter = format!(
        "{address} and udp and ((udp.SrcPort == {} and udp.DstPort == {}) or (udp.SrcPort == {} and udp.DstPort == {}))",
        local.port(),
        peer.port(),
        peer.port(),
        local.port()
    );
    Listener::start(
        open(api, &filter, 0, -500, SNIFF)?,
        true,
        move |_, bytes| {
            let Some((frame, raw)) = udp_packet::parse(bytes) else {
                return;
            };
            let Ok((dest, body)) = crate::socks::unpack(raw) else {
                return;
            };
            if dest != flow.remote {
                return;
            }
            if frame.local == local && frame.remote == peer {
                record(Leg::ToRelay, flow, body)
            }
            if frame.local == peer && frame.remote == local {
                record(Leg::FromRelay, flow, body)
            }
        },
    )
}

struct Context {
    handle: Arc<Handle>,
    owners: Owners,
    stats: Arc<Counters>,
    rules: Arc<Rules>,
    audit: Option<Audit>,
    stop: AtomicBool,
}

struct Session {
    tx: Queue,
    alive: Arc<AtomicBool>,
    binding: Binding,
}

struct DatagramRelay {
    ctx: Arc<Context>,
    addr: Address,
    flow: Flow,
    binding: Binding,
    alive: Arc<AtomicBool>,
}

impl DatagramRelay {
    fn valid(&self) -> bool {
        self.alive.load(Relaxed)
            && !self.ctx.stop.load(Relaxed)
            && self.ctx.owners.valid(self.flow, &self.binding)
    }

    fn connect(&self) -> io::Result<(Association, Option<Listener>)> {
        let ctx = &self.ctx;
        identity::check_target(&ctx.rules)?;
        ctx.stats.attempts.fetch_add(1, Relaxed);
        let assoc = Association::open_with(ctx.rules.server, ctx.rules.auth.as_ref())
            .map_err(|e| {
                if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                    ctx.stats.proxy_timeouts.fetch_add(1, Relaxed);
                    return io::Error::new(ErrorKind::TimedOut, "SOCKS5 handshake timed out");
                }
                e
            })
            .map_err(Cause::handshake)?;
        ctx.stats.opens.fetch_add(1, Relaxed);
        let witness = ctx
            .audit
            .clone()
            .map(|record| relay_witness(&ctx.handle.api, &assoc, self.flow, record))
            .transpose()?;
        Ok((assoc, witness))
    }

    fn reply(&self, socket: &tokio::net::UdpSocket, grant: &route::Grant) -> io::Result<bool> {
        // Borrow only for a synchronous try_recv. No buffer lives across a yield.
        thread_local! {
            static BUFFER: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0; 65535]);
        }
        BUFFER.with_borrow_mut(|buf| {
            let n = match socket.try_recv(buf) {
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            };
            let (src, body) = crate::socks::unpack(&buf[..n])?;
            if src != self.flow.remote || !self.valid() {
                self.ctx.stats.causes.record(Cause::Stale);
                self.ctx.stats.stale.fetch_add(1, Relaxed);
                return Ok(false);
            }
            self.ctx.handle.deliver(self.flow, self.addr, body)?;
            grant.received(body.len());
            self.ctx.stats.replies.fetch_add(1, Relaxed);
            Ok(true)
        })
    }

    async fn send(&self, socket: &tokio::net::UdpSocket, frame: &[u8]) -> io::Result<bool> {
        while self.valid() {
            match socket.try_send(frame) {
                Ok(n) if n == frame.len() => return Ok(true),
                Ok(_) => return Err(io::Error::other("short UDP send")),
                Err(e) if e.kind() == ErrorKind::WouldBlock => socket.writable().await?,
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    async fn run(self: &Arc<Self>, mut rx: Receiver) -> io::Result<()> {
        let task = self.clone();
        let Some((assoc, mut witness)) =
            tokio::task::spawn_blocking(move || task.valid().then(|| task.connect()).transpose())
                .await
                .map_err(io::Error::other)??
        else {
            return Ok(());
        };
        let (control, socket) = assoc.into_async()?;
        if !self.valid() {
            return Ok(());
        }
        let _active = self.ctx.stats.active.enter();
        let grant = self.binding.grant.as_ref().expect("selected UDP session");
        let mut frame = Vec::with_capacity(1500);
        frame.extend([0, 0, 0]);
        crate::socks::address(&mut frame, self.flow.remote);
        let header = frame.len();
        let mut last = Instant::now();
        let mut check = tokio::time::interval(Duration::from_millis(100));
        check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while self.valid() && last.elapsed() < IDLE {
            tokio::select! {
                packet = rx.recv() => {
                    let Some(packet) = packet else { break; };
                    frame.truncate(header);
                    frame.extend_from_slice(&packet.data);
                    let sent = tokio::time::timeout(Duration::from_millis(100), self.send(&socket, &frame))
                        .await.map_err(|_| io::Error::from(ErrorKind::TimedOut))??;
                    if !sent { break; }
                    grant.sent(packet.data.len());
                    self.ctx.stats.proxy.fetch_add(1, Relaxed);
                    last = Instant::now();
                }
                ready = socket.readable() => {
                    ready?;
                    if self.reply(&socket, grant)? {
                        last = Instant::now();
                    }
                }
                ready = control.readable() => {
                    ready?;
                    match control.try_read(&mut [0]) {
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e),
                        Ok(0) => return Err(Cause::ControlClosed.tag(io::Error::new(ErrorKind::ConnectionAborted, "UDP control channel closed"))),
                        Ok(_) => return Err(io::Error::other("unexpected bytes on SOCKS5 control channel")),
                    }
                }
                _ = check.tick() => {}
            }
        }
        if let Some(observer) = &mut witness {
            observer.finish()?;
        }
        Ok(())
    }
}

impl Session {
    fn start(
        workers: &mut Sessions,
        ctx: Arc<Context>,
        addr: Address,
        flow: Flow,
        binding: Binding,
    ) -> Self {
        let alive = Arc::new(AtomicBool::new(true));
        let (tx, rx) = Queue::new(64);
        let task = Arc::new(DatagramRelay {
            ctx,
            addr,
            flow,
            binding: binding.clone(),
            alive: alive.clone(),
        });
        workers.spawn(async move {
            if let Err(e) = task.run(rx).await {
                task.ctx.stats.error(e);
            }
            task.alive.store(false, Relaxed);
        });
        Self { tx, alive, binding }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.alive.store(false, Relaxed);
    }
}

struct Router {
    ctx: Arc<Context>,
    workers: Sessions,
    sessions: HashMap<Flow, Session>,
    decisions: HashMap<Flow, (Binding, Instant)>,
    epoch: u64,
    last_clean: Instant,
}
impl Drop for Router {
    fn drop(&mut self) {
        // Never block unrelated UDP packets on another session's shutdown.
        // Wait for outstanding workers only when the capture loop has stopped.
        self.sessions.clear();
        if let Err(e) = self.workers.finish() {
            self.ctx.stats.error(e);
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Action {
    Direct,
    Block,
    Associate,
}

fn action(mode: Mode, selected: bool) -> Action {
    if !selected {
        Action::Direct
    } else if mode.tcp_only() {
        Action::Block
    } else {
        Action::Associate
    }
}

#[test]
fn connect_modes_block_selected_udp_and_keep_direct_exceptions() -> io::Result<()> {
    use crate::filter::AppRule;
    let path = PathBuf::from("client.exe");
    let mut rule = AppRule::from(path.clone());
    rule.filter.addresses.push("192.0.2.0/24".parse().unwrap());
    rule.filter.bypass_private = true;
    for mode in [Mode::Https, Mode::Http, Mode::Socks5] {
        let rules = Rules::with_auth(vec![rule.clone()], mode, mode.default_server(), None)?;
        let decide = |ip: &str| action(mode, rules.grant_for(&path, ip.parse().unwrap()).is_some());
        assert_eq!(decide("192.0.2.10"), Action::Direct);
        assert_eq!(decide("fd00::1"), Action::Direct);
        let expected = if mode == Mode::Socks5 {
            Action::Associate
        } else {
            Action::Block
        };
        assert_eq!(decide("198.51.100.10"), expected);
        assert_eq!(decide("2001:db8::1"), expected);
    }
    Ok(())
}

impl Router {
    fn direct(&self, addr: &Address, packet: &[u8]) -> io::Result<()> {
        self.ctx.handle.forward(addr, packet)?;
        self.ctx.stats.direct.fetch_add(1, Relaxed);
        Ok(())
    }
    fn without_relay(
        &self,
        flow: Flow,
        binding: &Binding,
        addr: &Address,
        packet: &[u8],
    ) -> io::Result<()> {
        if action(self.ctx.rules.mode, binding.grant.is_some()) == Action::Block {
            self.ctx.stats.blocked.fetch_add(1, Relaxed);
            return Ok(());
        }
        if let Some(window) = identity::DirectWindow::measure(|| self.direct(addr, packet))? {
            self.ctx.owners.sent_direct(flow, binding, window);
        }
        Ok(())
    }
    fn route(&mut self, addr: Address, packet: &[u8]) -> io::Result<()> {
        if !self.ctx.rules.active() {
            return self.ctx.handle.forward(&addr, packet);
        }
        let Some((flow, payload)) = udp_packet::parse(packet) else {
            return self.direct(&addr, packet);
        };
        if !flow.eligible() {
            return self.direct(&addr, packet);
        }
        let epoch = self
            .ctx
            .rules
            .epoch
            .load(std::sync::atomic::Ordering::Acquire);
        if self.epoch != epoch {
            self.decisions.clear();
            self.epoch = epoch;
        }
        let now = Instant::now();
        if self.last_clean.elapsed() > Duration::from_secs(1) {
            self.decisions
                .retain(|_, (_, t)| t.elapsed() < Duration::from_secs(2));
            self.sessions.retain(|_, s| s.alive.load(Relaxed));
            self.last_clean = now;
        }
        let owners = &self.ctx.owners;
        if let Some((b, t)) = self.decisions.get(&flow)
            && t.elapsed() < Duration::from_secs(2)
            && owners.valid(flow, b)
        {
            return self.without_relay(flow, b, &addr, packet);
        }
        self.decisions.remove(&flow);
        let reuse = self
            .sessions
            .get(&flow)
            .is_some_and(|s| s.alive.load(Relaxed) && owners.valid(flow, &s.binding));
        if !reuse {
            self.sessions.remove(&flow);
            self.ctx.stats.lookups.fetch_add(1, Relaxed);
            let binding = match owners.resolve(flow, &self.ctx.rules) {
                Ok(b) => b,
                Err(identity::LookupFailure { cause, reason }) => {
                    self.ctx.stats.causes.record(cause);
                    if self.ctx.stats.unknown.fetch_add(1, Relaxed) < 8 {
                        let label = if self.ctx.audit.is_some() {
                            format!("{} -> {} {reason}", flow.local.port(), flow.remote)
                        } else {
                            reason.to_owned()
                        };
                        self.ctx.stats.unknown_reasons.lock().unwrap().push(label);
                    }
                    return self.direct(&addr, packet);
                }
            };
            if binding.socket_event {
                self.ctx.stats.socket_hits.fetch_add(1, Relaxed);
            }
            if action(self.ctx.rules.mode, binding.grant.is_some()) != Action::Associate {
                let result = self.without_relay(flow, &binding, &addr, packet);
                if self.decisions.len() < 8192 {
                    self.decisions.insert(flow, (binding, now));
                }
                return result;
            }
            if self.workers.full()? {
                self.ctx.stats.limited.fetch_add(1, Relaxed);
                return Err(Cause::Capacity.tag(io::Error::other("UDP session limit reached")));
            }
            let session = Session::start(&mut self.workers, self.ctx.clone(), addr, flow, binding);
            self.sessions.insert(flow, session);
        }
        self.sessions[&flow].tx.push(payload).map_err(|error| {
            let cause = match error {
                QueueError::Full(()) => Cause::QueueFull,
                QueueError::Closed(()) => Cause::QueueClosed,
            };
            cause.tag(io::Error::other("UDP queue full or closed"))
        })
    }
}

pub struct Relay {
    packets: Listener,
    metadata: Listener,
    observer: Option<Listener>,
    context: Arc<Context>,
}
impl Relay {
    pub fn start(
        target: PathBuf,
        server: SocketAddr,
        test: Option<(&[u16], Audit)>,
    ) -> io::Result<Self> {
        let rules = Rules::new(vec![target], Mode::Socks5, server)?;
        let preflight = test.is_none();
        let relay = Self::prepare(rules.clone(), test, preflight)?;
        rules.activate();
        Ok(relay)
    }
    pub(super) fn prepare(
        rules: Arc<Rules>,
        test: Option<(&[u16], Audit)>,
        preflight: bool,
    ) -> io::Result<Self> {
        identity::check_target(&rules)?;
        if preflight && rules.mode == Mode::Socks5 {
            // Confirm the server accepts UDP ASSOCIATE before touching traffic.
            drop(Association::open_with(rules.server, rules.auth.as_ref())?);
        }
        let api = Api::load()?;
        let mut filter = rules.capture_filter("udp");
        let mut meta = "protocol == 17".to_string();
        let mut observer = None;
        if let Some((ports, record)) = &test {
            let restrict = |field: &str| {
                ports
                    .iter()
                    .map(|p| format!("{field} == {p}"))
                    .collect::<Vec<_>>()
                    .join(" or ")
            };
            filter.push_str(&format!(" and ({})", restrict("udp.SrcPort")));
            meta.push_str(&format!(" and ({})", restrict("localPort")));
            let watch = format!(
                "({filter}) or (inbound and udp and ({}))",
                restrict("udp.DstPort")
            );
            let record = record.clone();
            observer = Some(Listener::start(
                open(&api, &watch, 0, -500, SNIFF)?,
                true,
                move |a, bytes| {
                    if let Some((f, data)) = udp_packet::parse(bytes) {
                        if a.flags & (1 << 17) != 0 {
                            record(Leg::Direct, f, data);
                        } else {
                            record(
                                Leg::ToApp,
                                Flow {
                                    local: f.remote,
                                    remote: f.local,
                                },
                                data,
                            );
                        }
                    }
                },
            )?);
        }
        let owners = Owners::default();
        let handle = open(&api, &filter, 0, 500, 0)?;
        let context = Arc::new(Context {
            handle,
            rules,
            owners,
            stats: Arc::default(),
            audit: test.map(|(_, a)| a),
            stop: AtomicBool::new(false),
        });
        let ctx = context.clone();
        let metadata = Listener::start(open(&api, &meta, 3, 0, SNIFF)?, false, move |a, _| {
            ctx.owners.observe(&a)
        })?;
        let mut router = Router {
            ctx: context.clone(),
            workers: Sessions::new(MAX_SESSIONS)?,
            sessions: HashMap::new(),
            decisions: HashMap::new(),
            epoch: 0,
            last_clean: Instant::now(),
        };
        let packets = Listener::start(context.handle.clone(), true, move |a, p| {
            if let Err(e) = router.route(a, p) {
                router.ctx.stats.error(e);
            }
        })?;
        Ok(Self {
            packets,
            metadata,
            observer,
            context,
        })
    }
    pub(super) fn stats(&self) -> &Counters {
        &self.context.stats
    }
    pub(super) fn running(&self) -> bool {
        self.packets.running() && self.metadata.running()
    }
    pub(super) fn stop(&mut self) -> io::Result<()> {
        self.context.stop.store(true, Relaxed);
        self.packets.stop()
    }
    pub fn run_for(self, duration: Duration) -> io::Result<Arc<Counters>> {
        if !route::wait(duration, || self.running()) {
            self.finish()?;
            return Err(io::Error::other("UDP receiver exited early"));
        }
        self.finish()
    }

    pub fn finish(mut self) -> io::Result<Arc<Counters>> {
        self.stop()?;
        self.packets.finish()?;
        self.metadata.finish()?;
        if let Some(w) = &mut self.observer {
            w.finish()?
        }
        Ok(self.context.stats.clone())
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.context.stop.store(true, Relaxed);
    }
}
