use super::{
    Address, Owner,
    account::same_user,
    lookup,
    route::{Grant, Rules},
};
use crate::flow::Flow;
use std::sync::Arc;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
        TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
    },
    System::Performance::QueryPerformanceCounter,
};

#[derive(Clone, Copy)]
enum Table {
    Udp,
    TcpListeners,
    Connecting(SocketAddr),
}

fn table(local: SocketAddr, kind: Table) -> io::Result<Vec<u32>> {
    let mut data = vec![0u32; 2048];
    query_table(local, kind, &mut data)?;
    owner_rows(local, kind, &data)
}

fn query_table(local: SocketAddr, kind: Table, data: &mut Vec<u32>) -> io::Result<()> {
    let mut size = (data.len() * 4) as u32;
    let family = if local.is_ipv4() { 2 } else { 23 };
    for _ in 0..4 {
        // SAFETY: both Windows owner tables consist of a u32 count followed
        // by four-byte aligned rows. Windows receives the byte capacity.
        let error = unsafe {
            let buf = data.as_mut_ptr().cast();
            match kind {
                Table::Udp => {
                    GetExtendedUdpTable(buf, &mut size, 0, family, UDP_TABLE_OWNER_PID, 0)
                }
                Table::TcpListeners => {
                    GetExtendedTcpTable(buf, &mut size, 0, family, TCP_TABLE_OWNER_PID_LISTENER, 0)
                }
                Table::Connecting(_) => GetExtendedTcpTable(
                    buf,
                    &mut size,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                ),
            }
        };
        if error == ERROR_INSUFFICIENT_BUFFER {
            // Allow the table to grow between sizing and reading it.
            data.resize(size.div_ceil(4) as usize + 1024, 0);
            size = (data.len() * 4) as u32;
            continue;
        }
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        return Ok(());
    }
    Err(io::Error::other("unstable owner table"))
}

fn owner_rows(local: SocketAddr, kind: Table, data: &[u32]) -> io::Result<Vec<u32>> {
    let count = data[0] as usize;
    let mut result = vec![];
    let mut check = |ip: IpAddr, port: u32, pid: u32| {
        if (ip.is_unspecified() || ip == local.ip()) && u16::from_be(port as u16) == local.port() {
            result.push(pid);
        }
    };
    macro_rules! rows {
        ($row:ty) => {{
            if count * size_of::<$row>() + 4 > size_of_val(data) {
                return Err(io::Error::other("short owner table"));
            }
            // SAFETY: bounds checked, rows only contain integers.
            unsafe { std::slice::from_raw_parts(data[1..].as_ptr().cast::<$row>(), count) }
        }};
    }
    macro_rules! read_rows {
        ($v4:ty, $v6:ty) => {{
            if local.is_ipv4() {
                for row in rows!($v4) {
                    check(
                        Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).into(),
                        row.dwLocalPort,
                        row.dwOwningPid,
                    );
                }
            } else {
                for row in rows!($v6) {
                    check(
                        Ipv6Addr::from(row.ucLocalAddr).into(),
                        row.dwLocalPort,
                        row.dwOwningPid,
                    );
                }
            }
        }};
    }
    match kind {
        Table::Udp => read_rows!(MIB_UDPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID),
        Table::TcpListeners => read_rows!(MIB_TCPROW_OWNER_PID, MIB_TCP6ROW_OWNER_PID),
        Table::Connecting(remote) => {
            // Only SYN_SENT rows match a new locally initiated connection.
            let matches = |state: u32, ip: IpAddr, port: u32| {
                state == 3 && ip == remote.ip() && u16::from_be(port as u16) == remote.port()
            };
            if local.is_ipv4() {
                for row in rows!(MIB_TCPROW_OWNER_PID) {
                    if matches(
                        row.dwState,
                        Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).into(),
                        row.dwRemotePort,
                    ) {
                        check(
                            Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).into(),
                            row.dwLocalPort,
                            row.dwOwningPid,
                        );
                    }
                }
            } else {
                for row in rows!(MIB_TCP6ROW_OWNER_PID) {
                    if matches(
                        row.dwState,
                        Ipv6Addr::from(row.ucRemoteAddr).into(),
                        row.dwRemotePort,
                    ) {
                        check(
                            Ipv6Addr::from(row.ucLocalAddr).into(),
                            row.dwLocalPort,
                            row.dwOwningPid,
                        );
                    }
                }
            }
        }
    }
    Ok(result)
}

fn matches_target(
    pid: u32,
    selected: &Rules,
    flow: Flow,
) -> Result<Option<Arc<Grant>>, &'static str> {
    let Owner { path, created, .. } = lookup(pid).ok_or("process no longer available")?;
    let Some(grant) = selected.grant_for(&path, flow.remote.ip()) else {
        return Ok(None);
    };
    if pid == std::process::id()
        || !selected
            .client
            .as_ref()
            .map_or_else(|| same_user(pid), |c| c.allows(pid))
    {
        return Ok(None);
    }
    if lookup(pid).ok_or("process exited")?.created != created {
        return Err("process changed");
    }
    Ok(Some(grant))
}

/// A burst of already captured SYNs can share one Windows table read. A SYN
/// captured after the query started must always trigger a new lookup, even
/// when it reuses the same local port and remote endpoint.
#[derive(Default)]
pub(super) struct TcpOwners {
    data: Vec<u32>,
    sampled: Option<(Instant, i64, bool)>,
}

impl TcpOwners {
    fn covers(&self, timestamp: i64, ipv4: bool) -> bool {
        self.sampled.is_some_and(|(when, before, family)| {
            timestamp > 0
                && timestamp < before
                && family == ipv4
                && when.elapsed() < Duration::from_millis(10)
        })
    }

    pub(super) fn target(
        &mut self,
        flow: Flow,
        timestamp: i64,
        selected: &Rules,
    ) -> Result<Option<Arc<Grant>>, &'static str> {
        let start = Instant::now();
        let kind = Table::Connecting(flow.remote);
        let ipv4 = flow.local.is_ipv4();
        let mut reuse = self.covers(timestamp, ipv4);
        loop {
            if !reuse {
                self.sampled = None;
                if self.data.is_empty() {
                    self.data.resize(2048, 0);
                }
                let mut before = 0;
                let when = Instant::now();
                // SAFETY: WinDivert timestamps use QPC. Failure leaves reuse disabled.
                let timed = unsafe { QueryPerformanceCounter(&mut before) } != 0;
                query_table(flow.local, kind, &mut self.data)
                    .map_err(|_| "TCP table unavailable")?;
                if timed {
                    self.sampled = Some((when, before, ipv4));
                }
            }
            let rows =
                owner_rows(flow.local, kind, &self.data).map_err(|_| "TCP table unavailable")?;
            match rows.as_slice() {
                [pid] => return matches_target(*pid, selected, flow),
                _ if reuse => reuse = false,
                [] if start.elapsed() < Duration::from_millis(5) => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                [] => return Err("no SYN_SENT row for TCP flow"),
                _ => return Err("ambiguous TCP owner"),
            }
        }
    }
}

pub(super) fn check_target(rules: &Rules) -> io::Result<()> {
    if !rules.local_proxy {
        return Ok(());
    }
    let rows = table(rules.server, Table::TcpListeners)?;
    let [pid] = rows.as_slice() else {
        return Err(io::Error::other(
            "expected exactly one local proxy listener",
        ));
    };
    let proxy = lookup(*pid).ok_or_else(|| io::Error::other("cannot identify local proxy"))?;
    if rules.selects(&proxy.path) {
        return Err(io::Error::other("cannot proxy the proxy server itself"));
    }
    Ok(())
}

fn addr(words: [u32; 4]) -> IpAddr {
    if let [v4, 0xffff, 0, 0] = words {
        return Ipv4Addr::from(v4).into();
    }
    let value = words
        .iter()
        .rev()
        .fold(0u128, |ip, &word| (ip << 32) | u128::from(word));
    Ipv6Addr::from(value).into()
}

#[derive(Clone, Copy)]
struct Hint {
    pid: u32,
    endpoint: u64,
    direct: bool,
}

#[derive(Default)]
struct Port {
    generation: u64,
    // At most a small set of hints per live source port. A missing hint can
    // still be resolved via IP Helper (already-open sockets).
    hints: HashMap<SocketAddr, Hint>,
}

#[derive(Default)]
pub(super) struct Owners {
    ports: Mutex<HashMap<u16, Port>>,
    changed: Condvar,
}

#[derive(Clone, Debug)]
pub(super) struct Binding {
    pub pid: u32,
    pub generation: u64,
    pub grant: Option<Arc<Grant>>,
    pub socket_event: bool,
}

impl Owners {
    pub(super) fn observe(&self, event: &Address) {
        if event.protocol != 17 || event.local_port == 0 {
            return;
        }
        let mut ports = self.ports.lock().unwrap();
        let p = ports.entry(event.local_port).or_default();
        match (event.flags >> 8) & 255 {
            3 | 7 => {
                p.hints.clear();
                p.generation += 1;
            }
            4 => {
                let remote = SocketAddr::new(addr(event.remote), event.remote_port);
                if let Some(prev) = p.hints.get(&remote) {
                    // Reinjecting a direct datagram can produce another CONNECT
                    // from System (PID 4). Only keep a verified direct owner.
                    // BIND/CLOSE and real ownership changes still invalidate it.
                    if (prev.direct && event.pid == 4 && prev.pid != 4)
                        || (prev.pid == event.pid && prev.endpoint == event.endpoint)
                    {
                        return;
                    }
                    p.generation += 1;
                }
                if p.hints.len() >= 64 {
                    p.hints.clear();
                }
                p.hints.insert(
                    remote,
                    Hint {
                        pid: event.pid,
                        endpoint: event.endpoint,
                        direct: false,
                    },
                );
            }
            _ => return,
        }
        self.changed.notify_all();
    }

    pub(super) fn valid(&self, flow: Flow, b: &Binding) -> bool {
        if b.grant.as_ref().is_some_and(|g| !g.valid_udp()) {
            return false;
        }
        let ports = self.ports.lock().unwrap();
        let Some(p) = ports.get(&flow.local.port()) else {
            return b.generation == 0;
        };
        p.generation == b.generation
            && p.hints
                .get(&flow.remote)
                .is_none_or(|hint| hint.pid == b.pid)
    }

    fn mark_direct(&self, flow: Flow, b: &Binding) {
        let mut ports = self.ports.lock().unwrap();
        if let Some(p) = ports.get_mut(&flow.local.port())
            && p.generation == b.generation
            && let Some(hint) = p.hints.get_mut(&flow.remote)
            && hint.pid == b.pid
        {
            hint.direct = true;
        }
    }

    pub(super) fn resolve(&self, flow: Flow, selected: &Rules) -> Result<Binding, &'static str> {
        let start = Instant::now();
        let port = flow.local.port();
        let mut ports = self.ports.lock().unwrap();
        let hint = |ports: &HashMap<u16, Port>| ports.get(&port)?.hints.get(&flow.remote).copied();
        if hint(&ports).is_none() {
            ports = self
                .changed
                .wait_timeout_while(ports, Duration::from_millis(2), |p| hint(p).is_none())
                .unwrap()
                .0;
        }
        let generation = ports.get(&port).map_or(0, |p| p.generation);
        let event = hint(&ports);
        drop(ports);
        let rows = table(flow.local, Table::Udp).map_err(|_| "UDP table unavailable")?;
        let pid = match (event, rows.as_slice()) {
            (Some(hint), [only]) if hint.pid == *only => hint.pid,
            (Some(hint), []) => hint.pid, // dual-stack socket may be listed under IPv6
            (None, [pid]) => *pid,
            (None, []) => return Err("no table row or socket event"),
            (_, [_]) => return Err("UDP table differs from socket PID"),
            _ => return Err("multiple UDP bindings"),
        };
        let grant = matches_target(pid, selected, flow)?;
        let binding = Binding {
            pid,
            generation,
            grant,
            socket_event: event.is_some(),
        };
        if !self.valid(flow, &binding) {
            return Err("socket generation changed");
        }
        if start.elapsed() > Duration::from_millis(20) {
            return Err("lookup exceeded 20 ms");
        }
        if binding.grant.is_none() && rows.len() == 1 {
            self.mark_direct(flow, &binding);
        }
        Ok(binding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tcp_snapshot_only_covers_syns_already_waiting_in_the_same_family() {
        let mut owners = TcpOwners {
            data: vec![],
            sampled: Some((Instant::now(), 100, true)),
        };
        assert!(owners.covers(99, true));
        assert!(!owners.covers(100, true));
        assert!(!owners.covers(101, true));
        assert!(!owners.covers(99, false));
        assert!(!owners.covers(0, true));
        owners.sampled = Some((Instant::now() - Duration::from_secs(1), 100, true));
        assert!(!owners.covers(99, true));
    }

    #[test]
    fn identifies_listener_and_accepts_unrelated_target() -> io::Result<()> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let server = listener.local_addr()?;
        assert_eq!(table(server, Table::TcpListeners)?, [std::process::id()]);
        let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        let rules = Rules::new(vec![system], crate::tunnel::Mode::Socks5, server)?;
        check_target(&rules)
    }
    #[test]
    fn system_connect_after_direct_send_does_not_replace_verified_owner() {
        let owners = Owners::default();
        let f = Flow {
            local: "192.0.2.1:12345".parse().unwrap(),
            remote: "1.1.1.1:53".parse().unwrap(),
        };
        let b = Binding {
            pid: 333,
            generation: 0,
            grant: None,
            socket_event: true,
        };
        let mut a = Address {
            flags: 4 << 8,
            pid: b.pid,
            local_port: f.local.port(),
            remote_port: 53,
            remote: [0x01010101, 0xffff, 0, 0],
            protocol: 17,
            ..Default::default()
        };
        owners.observe(&a);
        owners.mark_direct(f, &b);
        a.pid = 4;
        a.endpoint = 123;
        owners.observe(&a);
        assert!(owners.valid(f, &b));
        a.pid = 555;
        owners.observe(&a);
        assert!(!owners.valid(f, &b));
    }
    #[test]
    fn closing_socket_invalidates_cached_owner() {
        let owners = Owners::default();
        let f = Flow {
            local: "192.0.2.1:12345".parse().unwrap(),
            remote: "1.1.1.1:53".parse().unwrap(),
        };
        let b = Binding {
            pid: 333,
            generation: 0,
            grant: Some(Arc::default()),
            socket_event: true,
        };
        let mut a = Address {
            flags: 4 << 8,
            pid: 333,
            local_port: 12345,
            remote_port: 53,
            remote: [0x01010101, 0xffff, 0, 0],
            protocol: 17,
            ..Default::default()
        };
        owners.observe(&a);
        assert!(owners.valid(f, &b));
        a.flags = 7 << 8;
        owners.observe(&a);
        assert!(!owners.valid(f, &b));
    }
}
