//! One live application list and proxy endpoint for the two packet paths.
use super::{
    diagnostics::{Breakdown, Cause},
    identity, tcp, udp,
};
use crate::filter::{AddressFilter, AppRule};
use crate::tunnel::{Mode, Resolved, tls};
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
mod options;
mod registry;
mod selector;
pub use options::Options;
use registry::Registry;
pub use selector::{is_name, matches_exe, normalize_selector, overlap, same_exe};

#[derive(Default, Debug)]
pub(crate) struct Meter {
    pub rx: AtomicU64,
    pub tx: AtomicU64,
    pub idle_timeouts: AtomicU64,
}
#[derive(Default, Debug)]
pub(crate) struct Grant {
    // All filter revisions in one activation share the TCP lifetime and meter.
    revoked: Arc<AtomicBool>,
    udp_obsolete: AtomicBool,
    // Nonzero only when this rule was restored during a running session.
    pub(super) resumed_at: u64,
    filter: AddressFilter,
    pub meter: Arc<Meter>,
}
impl Grant {
    pub fn valid(&self) -> bool {
        !self.revoked.load(Ordering::Acquire)
    }
    pub(super) fn valid_udp(&self) -> bool {
        self.valid() && !self.udp_obsolete.load(Ordering::Acquire)
    }
    pub fn received(&self, n: usize) {
        self.meter.rx.fetch_add(n as u64, Ordering::Relaxed);
    }
    pub fn sent(&self, n: usize) {
        self.meter.tx.fetch_add(n as u64, Ordering::Relaxed);
    }
}
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Traffic {
    pub path: PathBuf,
    pub rx: u64,
    pub tx: u64,
    #[serde(default, skip_serializing_if = "no_timeouts")]
    pub idle_timeouts: u64,
}

fn no_timeouts(count: &u64) -> bool {
    *count == 0
}

#[derive(Clone, Copy, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Diagnostics {
    pub unknown: u64,
    pub blocked: u64,
    pub tcp_errors: u64,
    pub udp_errors: u64,
    /// Capacity rejections are also included in the corresponding error totals.
    pub tcp_limited: u64,
    pub udp_limited: u64,
    pub tcp_attempts: u64,
    pub tcp_connected: u64,
    pub tcp_direct: u64,
    pub tcp_app_resets: u64,
    pub stale_syn_dropped: u64,
    pub stale_syn_repeats: u64,
    pub udp_lookups: u64,
    pub udp_attempts: u64,
    pub udp_opened: u64,
    pub udp_sent: u64,
    pub udp_replies: u64,
    pub tcp: Breakdown,
    pub udp: Breakdown,
}
impl Diagnostics {
    fn sample(tcp: &tcp::Stats, udp: &udp::Counters) -> Self {
        // Derive session totals from the same sample as the rows. A concurrent
        // error must not show up twice or move between categories across polls.
        let t = tcp.causes.snapshot();
        let u = udp.causes.snapshot();
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let tcp_connected = read(&tcp.tunnels);
        let udp_opened = read(&udp.opens);
        Self {
            unknown: t.sum(Cause::TCP_OWNERS) + u.sum(Cause::UDP_OWNERS),
            blocked: read(&udp.blocked),
            tcp_errors: t.sum(Cause::TCP),
            udp_errors: u.sum(Cause::UDP),
            tcp_limited: t[Cause::Capacity],
            udp_limited: u[Cause::Capacity],
            tcp_attempts: read(&tcp.selected),
            tcp_connected,
            tcp_direct: read(&tcp.direct),
            tcp_app_resets: read(&tcp.app_resets),
            stale_syn_dropped: read(&tcp.stale_syn_dropped),
            stale_syn_repeats: read(&tcp.stale_syn_repeats),
            udp_lookups: read(&udp.lookups),
            udp_attempts: read(&udp.attempts),
            udp_opened,
            udp_sent: read(&udp.proxy),
            udp_replies: read(&udp.replies),
            tcp: t,
            udp: u,
        }
    }

    /// The original error totals include timeouts. Split them only for display.
    pub fn idle_timeouts(&self) -> u64 {
        self.tcp[Cause::Idle]
    }

    pub fn tcp_routing_errors(&self) -> u64 {
        self.tcp_errors.saturating_sub(self.idle_timeouts())
    }

    pub fn routing_errors(&self) -> u64 {
        self.tcp_routing_errors() + self.udp_errors
    }

    pub fn errors(&self) -> u64 {
        self.tcp_errors + self.udp_errors
    }
}
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    pub apps: Vec<Traffic>,
    /// [received, sent] for applications outside the recent history.
    pub archived: [u64; 2],
    pub active_tcp: u64,
    pub active_udp: u64,
    pub diagnostics: Diagnostics,
}
pub struct Rules {
    #[cfg(test)]
    pub(super) load_port: Option<u16>,
    apps: RwLock<Registry>,
    pub(super) epoch: AtomicU64,
    pub(super) last_resume: AtomicU64,
    pub mode: Mode,
    pub server: SocketAddr,
    pub(super) tls: Option<Arc<tls::Proxy>>,
    pub(super) local_proxy: bool,
    pub(super) auth: Option<crate::socks::Credentials>,
    active: AtomicBool,
    pub(super) client: Option<Arc<super::account::Client>>,
}
impl Rules {
    pub fn new(paths: Vec<PathBuf>, mode: Mode, server: SocketAddr) -> io::Result<Arc<Self>> {
        Self::from_server(paths, mode, server.into())
    }
    pub(super) fn from_server(
        paths: Vec<PathBuf>,
        mode: Mode,
        server: Resolved,
    ) -> io::Result<Arc<Self>> {
        Self::resolved(
            paths.into_iter().map(AppRule::from).collect(),
            mode,
            server,
            None,
        )
    }
    pub fn with_auth(
        rules: Vec<AppRule>,
        mode: Mode,
        server: SocketAddr,
        auth: Option<crate::socks::Credentials>,
    ) -> io::Result<Arc<Self>> {
        Self::resolved(rules, mode, server.into(), auth)
    }
    pub(crate) fn resolved(
        rules: Vec<AppRule>,
        mode: Mode,
        server: Resolved,
        auth: Option<crate::socks::Credentials>,
    ) -> io::Result<Arc<Self>> {
        let endpoint = server.endpoint()?;
        let tls = (mode == Mode::Https)
            .then(|| tls::Proxy::new(&endpoint).map(Arc::new))
            .transpose()?;
        Self::build(rules, mode, server.address, auth, tls)
    }
    fn build(
        rules: Vec<AppRule>,
        mode: Mode,
        server: SocketAddr,
        auth: Option<crate::socks::Credentials>,
        tls: Option<Arc<tls::Proxy>>,
    ) -> io::Result<Arc<Self>> {
        crate::proxy::validate(server)?;
        // A proxy on this PC may also listen on its LAN address. Check once
        // per ruleset, without sending any packets or binding the proxy port.
        let local_proxy =
            server.ip().is_loopback() || UdpSocket::bind(SocketAddr::new(server.ip(), 0)).is_ok();
        let mut apps = Vec::<(PathBuf, Arc<Grant>)>::new();
        let own = std::env::current_exe()?;
        for AppRule { path, filter } in rules {
            filter.validate()?;
            let path = normalize_selector(path)?;
            if matches_exe(&path, &own) {
                return Err(io::Error::other("cannot proxy easyproxy itself"));
            }
            if let Some((existing, grant)) = apps.iter().find(|(a, _)| overlap(a, &path)) {
                if !same_exe(existing, &path) || grant.filter != filter {
                    return Err(io::Error::other("name and path rules overlap"));
                }
            } else {
                apps.push((
                    path,
                    Arc::new(Grant {
                        filter,
                        ..Grant::default()
                    }),
                ));
            }
        }
        if apps.is_empty() {
            return Err(io::Error::other("no applications selected"));
        }
        Ok(Arc::new(Self {
            #[cfg(test)]
            load_port: None,
            apps: RwLock::new(Registry::new(apps)),
            epoch: AtomicU64::new(0),
            last_resume: AtomicU64::new(0),
            mode,
            server,
            tls,
            local_proxy,
            auth,
            active: AtomicBool::new(false),
            client: None,
        }))
    }
    pub fn for_client(
        mut self: Arc<Self>,
        client: Arc<super::account::Client>,
    ) -> io::Result<Arc<Self>> {
        if self.selects(&client.image) {
            return Err(io::Error::other("cannot proxy easyproxy itself"));
        }
        Arc::get_mut(&mut self)
            .ok_or_else(|| io::Error::other("rules already active"))?
            .client = Some(client);
        Ok(self)
    }
    pub(super) fn selects(&self, path: &Path) -> bool {
        self.grant(path).is_some()
    }
    pub(super) fn capture_filter(&self, protocol: &str) -> String {
        let filter = format!("outbound and !loopback and {protocol}");
        #[cfg(test)]
        if let Some(port) = self.load_port {
            return format!(
                "{filter} and ip.DstAddr == 192.0.2.1 and {protocol}.DstPort == {port}"
            );
        }
        filter
    }
    pub(super) fn grant_for(
        &self,
        path: &Path,
        destination: std::net::IpAddr,
    ) -> Option<Arc<Grant>> {
        self.grant(path).filter(|g| g.filter.proxies(destination))
    }
    pub(super) fn grant(&self, path: &Path) -> Option<Arc<Grant>> {
        self.apps
            .read()
            .unwrap()
            .active
            .iter()
            .find(|(p, _)| matches_exe(p, path))
            .map(|(_, g)| g.clone())
    }
    fn apply(&self, next: &Rules) {
        self.replace_active(&next.apps.read().unwrap().active);
    }
    fn replace_active(&self, fresh: &[(PathBuf, Arc<Grant>)]) {
        let mut current = self.apps.write().unwrap();
        let epoch = self.epoch.load(Ordering::Relaxed) + 1;
        current.apply(fresh, epoch);
        // Avoid new process lookups on direct connections for filter edits,
        // disabling a rule or adding an unrelated application.
        if current.active.iter().any(|(_, g)| g.resumed_at == epoch) {
            self.last_resume.store(epoch, Ordering::Release);
        }
        self.epoch.store(epoch, Ordering::Release);
    }
    fn traffic(&self) -> Snapshot {
        self.apps.read().unwrap().snapshot()
    }
    pub(super) fn activate(&self) {
        self.active.store(true, Ordering::Release);
    }
    pub(super) fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

pub(super) fn wait(duration: Duration, running: impl Fn() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < duration {
        if !running() {
            return false;
        }
        thread::sleep(
            duration
                .saturating_sub(start.elapsed())
                .min(Duration::from_millis(100)),
        );
    }
    true
}

pub struct TestScope<'a> {
    pub tcp_ports: &'a [u16],
    pub dest: SocketAddr,
    pub tcp_audit: tcp::Audit,
    pub udp_ports: &'a [u16],
    pub udp_audit: udp::Audit,
}

pub struct Relay {
    rules: Arc<Rules>,
    tcp: tcp::Relay,
    udp: udp::Relay,
}
impl Relay {
    pub fn start(rules: Arc<Rules>, scope: Option<TestScope<'_>>) -> io::Result<Self> {
        let tcp_test = scope
            .as_ref()
            .map(|s| (s.tcp_ports, s.dest, s.tcp_audit.clone()));
        let udp_test = scope.map(|s| (s.udp_ports, s.udp_audit));
        // Start in pass-through mode. A failed second open drops the first
        // listener before either can select an application.
        let udp = udp::Relay::prepare(rules.clone(), udp_test, true)?;
        let tcp = tcp::Relay::prepare(rules.clone(), tcp_test)?;
        if !tcp.running() || !udp.running() {
            return Err(io::Error::other("could not start both receivers"));
        }
        rules.activate();
        Ok(Self { rules, tcp, udp })
    }
    pub fn update_rules(&self, rules: Vec<AppRule>) -> io::Result<()> {
        if rules.is_empty() {
            // Empty starts are invalid, but an active session can temporarily
            // have every switch off. Revoke existing grants even if the proxy is down.
            self.rules.replace_active(&[]);
            return Ok(());
        }
        let build = || {
            Rules::build(
                rules,
                self.rules.mode,
                self.rules.server,
                None,
                self.rules.tls.clone(),
            )
        };
        let next = if let Some(c) = &self.rules.client {
            c.as_user(build)?.for_client(c.clone())?
        } else {
            build()?
        };
        identity::check_target(&next)?;
        self.rules.apply(&next);
        Ok(())
    }
    pub fn snapshot(&self) -> io::Result<Snapshot> {
        if !self.tcp.running() || !self.udp.running() {
            return Err(io::Error::other("WinDivert receiver exited early"));
        }
        Ok(Self::totals(
            &self.rules,
            self.tcp.stats(),
            self.udp.stats(),
        ))
    }
    fn totals(rules: &Rules, tcp: &tcp::Stats, udp: &udp::Counters) -> Snapshot {
        Snapshot {
            active_tcp: tcp.active.count(),
            active_udp: udp.active.count(),
            diagnostics: Diagnostics::sample(tcp, udp),
            ..rules.traffic()
        }
    }

    pub fn finish_snapshot(self) -> io::Result<Snapshot> {
        let rules = self.rules.clone();
        let (tcp, udp) = self.finish()?;
        Ok(Self::totals(&rules, &tcp, &udp))
    }

    pub fn finish(mut self) -> io::Result<(Arc<tcp::Stats>, Arc<udp::Counters>)> {
        // Stop both captures before waiting for any CONNECT/ASSOCIATE workers.
        let a = self.tcp.stop();
        let b = self.udp.stop();
        let tcp = self.tcp.finish();
        let udp = self.udp.finish();
        a?;
        b?;
        Ok((tcp?, udp?))
    }
}

#[cfg(test)]
mod tests;
