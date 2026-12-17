//! UDP forwarding. Only outbound unicast UDP can enter the relay.
//! Replies use the captured interface and original five-tuple.
use super::{
    Address, Api, Handle,
    route::{self, Rules},
};
use super::{
    identity::{self, Binding, Owners},
    packet_io::{Listener, SNIFF, open},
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
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAX_SESSIONS: usize = 64;
const IDLE: Duration = Duration::from_secs(120);

#[derive(Default)]
pub struct Counters {
    pub(crate) direct: AtomicU64,
    pub(crate) blocked: AtomicU64,
    pub(crate) proxy: AtomicU64,
    pub(crate) replies: AtomicU64,
    errors: AtomicU64,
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
    fn error(&self, e: impl ToString) {
        self.errors.fetch_add(1, Relaxed);
        self.first_error
            .lock()
            .unwrap()
            .get_or_insert_with(|| e.to_string());
    }
    pub fn summary(&self) -> String {
        let mut result = format!(
            "direct={} blocked={} socks_sent={} replies={} associations={} socket_matches={} unknown={} stale={} errors={} proxy_timeouts={}",
            self.direct.load(Relaxed),
            self.blocked.load(Relaxed),
            self.proxy.load(Relaxed),
            self.replies.load(Relaxed),
            self.opens.load(Relaxed),
            self.socket_hits.load(Relaxed),
            self.unknown.load(Relaxed),
            self.stale.load(Relaxed),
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
        self.errors.load(Relaxed) == 0
            && self.unknown.load(Relaxed) == 0
            && self.stale.load(Relaxed) == 0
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
    tx: SyncSender<Vec<u8>>,
    alive: Arc<AtomicBool>,
    binding: Binding,
}

impl Session {
    fn start(
        ctx: Arc<Context>,
        addr: Address,
        flow: Flow,
        binding: Binding,
    ) -> io::Result<(Self, JoinHandle<()>)> {
        let alive = Arc::new(AtomicBool::new(true));
        let running = alive.clone();
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(64);
        let owner = binding.clone();
        let worker = thread::Builder::new().spawn(move || {
            let run = || -> io::Result<()> {
                let grant = owner.grant.as_ref().expect("selected UDP session");
                if !grant.valid_udp() {
                    return Ok(());
                }
                identity::check_target(&ctx.rules)?;
                let assoc = Association::open_with(ctx.rules.server, ctx.rules.auth.as_ref())
                    .map_err(|e| {
                        if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                            ctx.stats.proxy_timeouts.fetch_add(1, Relaxed);
                            return io::Error::new(
                                ErrorKind::TimedOut,
                                "SOCKS5 handshake timed out",
                            );
                        }
                        e
                    })?;
                ctx.stats.opens.fetch_add(1, Relaxed);
                let mut witness = ctx
                    .audit
                    .clone()
                    .map(|record| relay_witness(&ctx.handle.api, &assoc, flow, record))
                    .transpose()?;
                let valid = || {
                    running.load(Relaxed)
                        && !ctx.stop.load(Relaxed)
                        && ctx.owners.valid(flow, &owner)
                };
                let activity = Mutex::new(Instant::now());
                thread::scope(|scope| -> io::Result<()> {
                    let receiver = &assoc;
                    let stats = &ctx.stats;
                    let active = &activity;
                    let sender =
                        thread::Builder::new().spawn_scoped(scope, move || -> io::Result<()> {
                            while valid() {
                                match rx.recv_timeout(Duration::from_millis(100)) {
                                    Ok(msg) if valid() => {
                                        receiver.send(flow.remote, &msg)?;
                                        grant.sent(msg.len());
                                        *active.lock().unwrap() = Instant::now();
                                        stats.proxy.fetch_add(1, Relaxed);
                                    }
                                    Err(mpsc::RecvTimeoutError::Timeout)
                                        if active.lock().unwrap().elapsed() < IDLE =>
                                    {
                                        continue;
                                    }
                                    _ => break,
                                }
                            }
                            Ok(())
                        })?;
                    let mut buf = vec![0; 65535];
                    let received = (|| -> io::Result<()> {
                        while valid() && !sender.is_finished() {
                            match assoc.receive(&mut buf) {
                                Ok((src, body)) if src == flow.remote && valid() => {
                                    ctx.handle.deliver(flow, addr, body)?;
                                    grant.received(body.len());
                                    *activity.lock().unwrap() = Instant::now();
                                    ctx.stats.replies.fetch_add(1, Relaxed);
                                }
                                Ok(_) => {
                                    ctx.stats.stale.fetch_add(1, Relaxed);
                                }
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        ErrorKind::WouldBlock | ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        Ok(())
                    })();
                    running.store(false, Relaxed);
                    sender
                        .join()
                        .map_err(|_| io::Error::other("SOCKS sender stopped"))??;
                    received
                })?;
                if let Some(observer) = witness.as_mut() {
                    observer.finish()?
                }
                Ok(())
            };
            if let Err(e) = run() {
                ctx.stats.error(e);
            }
            running.store(false, Relaxed);
        })?;
        Ok((Self { tx, alive, binding }, worker))
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.alive.store(false, Relaxed);
    }
}

struct Router {
    ctx: Arc<Context>,
    workers: Vec<JoinHandle<()>>,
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
        for w in self.workers.drain(..) {
            if w.join().is_err() {
                self.ctx.stats.error("SOCKS5 worker stopped unexpectedly");
            }
        }
    }
}
impl Router {
    fn direct(&self, addr: &Address, packet: &[u8]) -> io::Result<()> {
        self.ctx.handle.forward(addr, packet)?;
        self.ctx.stats.direct.fetch_add(1, Relaxed);
        Ok(())
    }
    fn without_relay(&self, blocked: bool, addr: &Address, packet: &[u8]) -> io::Result<()> {
        if blocked {
            self.ctx.stats.blocked.fetch_add(1, Relaxed);
            return Ok(());
        }
        self.direct(addr, packet)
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
            return self.without_relay(b.grant.is_some(), &addr, packet);
        }
        self.decisions.remove(&flow);
        let reuse = self
            .sessions
            .get(&flow)
            .is_some_and(|s| s.alive.load(Relaxed) && owners.valid(flow, &s.binding));
        if !reuse {
            self.sessions.remove(&flow);
            let binding = match owners.resolve(flow, &self.ctx.rules) {
                Ok(b) => b,
                Err(reason) => {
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
            if binding.grant.is_none() || self.ctx.rules.mode == Mode::Http {
                let blocked = binding.grant.is_some();
                if self.decisions.len() < 8192 {
                    self.decisions.insert(flow, (binding, now));
                }
                return self.without_relay(blocked, &addr, packet);
            }
            self.workers.retain(|w| !w.is_finished());
            if self.workers.len() >= MAX_SESSIONS {
                return Err(io::Error::other("UDP session limit reached"));
            }
            let (session, worker) = Session::start(self.ctx.clone(), addr, flow, binding)?;
            self.workers.push(worker);
            self.sessions.insert(flow, session);
        }
        self.sessions[&flow]
            .tx
            .try_send(payload.to_owned())
            .map_err(|_| io::Error::other("UDP queue full or closed"))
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
        let mut filter = "outbound and !loopback and udp".to_string();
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
            workers: Vec::new(),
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
