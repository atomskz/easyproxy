//! Two same-named children in distinct directories produce independent ground truth.
//! Only the observer sees WinDivert. Client logs are used strictly for grading.
use crate::divert::Capture;
use std::{
    collections::HashMap,
    env, fs,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::PathBuf,
    process::{self, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const TIMEOUT: Duration = Duration::from_secs(3);
const ADDRESSES: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

// One fixed destination per family in each observation session.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Key {
    pub v6: bool,
    pub proto: u8,
    pub src: u16,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Owner {
    pub pid: u32,
    pub path: PathBuf,
    pub created: u64,
}
pub enum Event {
    Packet(Key, i64),
    Metadata {
        key: Key,
        timestamp: i64,
        owner: Option<Owner>,
        ready: i64,
        socket: bool,
    },
}

pub fn client(port: u16, n: usize) -> io::Result<()> {
    let mut held = Vec::new();
    let mut log = String::new();
    // Alternate ownership of one identical IPv4 UDP tuple. Acknowledge only
    // after the socket has been dropped and the echo verified.
    for i in 0..n {
        let mut bytes = [0; 2];
        io::stdin().read_exact(&mut bytes)?;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, u16::from_be_bytes(bytes)))?;
        udp.set_read_timeout(Some(TIMEOUT))?;
        let target = SocketAddr::new(ADDRESSES[0], port);
        let mut msg = process::id().to_be_bytes().to_vec();
        msg.extend((i as u32).to_be_bytes());
        udp.send_to(&msg, target)?;
        let mut reply = [0; 8];
        let (len, src) = udp.recv_from(&mut reply)?;
        if src != target || reply[..len] != msg {
            return Err(io::Error::other("reused port: wrong echo"));
        }
        drop(udp);
        io::stdout().write_all(&[1])?;
        io::stdout().flush()?;
    }
    // Both clients are released by the parent only after both have been spawned.
    io::stdin().read_exact(&mut [0])?;
    for i in 0..n {
        for ip in ADDRESSES {
            let target = SocketAddr::new(ip, port);
            let mut msg = process::id().to_be_bytes().to_vec();
            msg.extend((i as u32).to_be_bytes());
            let mut reply = [0; 8];
            let mut tcp = TcpStream::connect_timeout(&target, TIMEOUT)?;
            tcp.set_read_timeout(Some(TIMEOUT))?;
            tcp.write_all(&msg)?;
            tcp.read_exact(&mut reply)?;
            if reply[..] != msg {
                return Err(io::Error::other("TCP echo mismatch"));
            }
            let udp = UdpSocket::bind(SocketAddr::new(ip, 0))?;
            udp.set_read_timeout(Some(TIMEOUT))?;
            let connected = i % 2 == 0;
            if connected {
                udp.connect(target)?;
                udp.send(&msg)?;
            } else {
                udp.send_to(&msg, target)?;
            }
            let (len, src) = udp.recv_from(&mut reply)?;
            if src != target || reply[..len] != msg {
                return Err(io::Error::other("UDP echo mismatch"));
            }
            log.push_str(&format!(
                "{} {} {} {}\n",
                ip.is_ipv6() as u8,
                tcp.local_addr()?.port(),
                udp.local_addr()?.port(),
                connected as u8
            ));
            // No tuple reuse in this first measurement. Reuse is a separate test.
            held.push(udp);
        }
    }
    print!("{log}");
    io::stdout().flush()?;
    // Allow lookups for the final observations to finish while this PID is alive.
    thread::sleep(Duration::from_millis(150));
    Ok(())
}

struct Servers {
    port: u16,
    stop: Arc<AtomicBool>,
    workers: Vec<thread::JoinHandle<()>>,
}
impl Servers {
    fn start() -> io::Result<Self> {
        let mut s = Self {
            port: 0,
            stop: Arc::new(AtomicBool::new(false)),
            workers: vec![],
        };
        for ip in ADDRESSES {
            let tcp = TcpListener::bind(SocketAddr::new(ip, s.port))?;
            s.port = tcp.local_addr()?.port();
            let udp = UdpSocket::bind(SocketAddr::new(ip, s.port))?;
            tcp.set_nonblocking(true)?;
            udp.set_read_timeout(Some(Duration::from_millis(100)))?;
            let stop = s.stop.clone();
            s.workers.push(thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match tcp.accept() {
                        Ok((mut c, _)) => {
                            let mut msg = [0; 8];
                            if c.set_nonblocking(false).is_ok()
                                && c.set_read_timeout(Some(TIMEOUT)).is_ok()
                                && c.read_exact(&mut msg).is_ok()
                            {
                                let _ = c.write_all(&msg);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1))
                        }
                        Err(_) => break,
                    }
                }
            }));
            let stop = s.stop.clone();
            s.workers.push(thread::spawn(move || {
                let mut msg = [0; 9];
                while !stop.load(Ordering::Relaxed) {
                    if let Ok((8, from)) = udp.recv_from(&mut msg) {
                        let _ = udp.send_to(&msg[..8], from);
                    }
                }
            }));
        }
        Ok(s)
    }
}
impl Drop for Servers {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

pub(crate) struct Workspace(PathBuf);
impl Drop for Workspace {
    fn drop(&mut self) {
        for name in ["a", "b"] {
            let dir = self.0.join(name);
            let _ = fs::remove_file(dir.join("client.exe"));
            let _ = fs::remove_dir(dir);
        }
        let _ = fs::remove_dir(&self.0);
    }
}
struct Expected {
    key: Key,
    path: PathBuf,
    pid: u32,
    connected: bool,
}

struct Truth {
    fresh: Vec<Expected>,
    reused: Vec<Expected>,
}

type Clients = Vec<(PathBuf, process::Child)>;
pub(crate) fn spawn_pair(args: &[String]) -> io::Result<(Workspace, Clients)> {
    spawn_clients(args, None)
}

pub(crate) fn spawn_clients(
    args: &[String],
    second: Option<Command>,
) -> io::Result<(Workspace, Clients)> {
    let exe = env::current_exe()?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let root = exe
        .parent()
        .unwrap()
        .join(format!("bench-{}-{stamp}", process::id()));
    fs::create_dir(&root)?;
    let dir = Workspace(root);
    let mut children = vec![];
    for (name, other) in [("a", None), ("b", second)] {
        let mut command = if let Some(command) = other {
            command
        } else {
            let path = dir.0.join(name).join("client.exe");
            fs::create_dir(path.parent().unwrap())?;
            fs::copy(&exe, &path)?;
            let mut command = Command::new(path);
            command.args(args);
            command
        };
        let path = PathBuf::from(command.get_program());
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        children.push((path, child));
    }
    Ok((dir, children))
}

pub fn external_client() -> io::Result<()> {
    let target: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let sockets = [UdpSocket::bind("0.0.0.0:0")?, UdpSocket::bind("0.0.0.0:0")?];
    for s in &sockets {
        io::stdout().write_all(&s.local_addr()?.port().to_be_bytes())?;
    }
    io::stdout().flush()?;
    io::stdin().read_exact(&mut [0])?;
    for (i, s) in sockets.iter().enumerate() {
        let q = crate::probe::dns_query(s.local_addr()?.port() ^ process::id() as u16);
        s.set_read_timeout(Some(TIMEOUT))?;
        if i == 0 {
            s.connect(target)?;
            s.send(&q)?;
        } else {
            s.send_to(&q, target)?;
        }
        let mut buf = [0; 4096];
        let valid = matches!(s.recv_from(&mut buf),Ok((len,src)) if src==target && crate::probe::valid_dns(&q,&buf[..len]));
        io::stdout().write_all(&[u8::from(valid)])?;
    }
    thread::sleep(Duration::from_millis(150));
    Ok(())
}

pub fn external(report: &mut String) -> io::Result<()> {
    report.push_str("External UDP ownership, two clients, four reserved ports to 1.1.1.1:53\n");
    let (_workspace, mut children) = spawn_pair(&["__dns-client".to_owned()])?;
    let mut keys = vec![];
    let mut ports = [0u16; 4];
    for (path, child) in &mut children {
        for connected in [true, false] {
            let mut bytes = [0; 2];
            child.stdout.as_mut().unwrap().read_exact(&mut bytes)?;
            let src = u16::from_be_bytes(bytes);
            if ports.contains(&src) {
                return Err(io::Error::other("expected distinct source ports"));
            }
            ports[keys.len()] = src;
            keys.push(Expected {
                key: Key {
                    src,
                    proto: 17,
                    v6: false,
                },
                pid: child.id(),
                path: path.clone(),
                connected,
            });
        }
    }
    let capture = Capture::external(&ports)?;
    for (_, child) in &mut children {
        child.stdin.take().unwrap().write_all(&[1])?;
    }
    let mut valid = 0;
    for (_, child) in children {
        let out = child.wait_with_output()?;
        if !out.status.success() || out.stdout.len() != 2 {
            return Err(io::Error::other("external test client failed"));
        }
        valid += out.stdout.iter().filter(|v| **v == 1).count();
    }
    report.push_str(&format!("Direct DNS responses: {valid}/4\n"));
    let (events, freq) = capture.finish()?;
    grade(&keys, events, freq, report)?;
    if valid != 4 {
        return Err(io::Error::other(
            "not all direct DNS queries received responses",
        ));
    }
    Ok(())
}

fn clients(port: u16, n: usize) -> io::Result<Truth> {
    let (_workspace, mut children) =
        spawn_pair(&["__client".to_owned(), port.to_string(), n.to_string()])?;
    let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
    let mut reused = vec![];
    for _ in 0..n {
        for (path, child) in &mut children {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&local.port().to_be_bytes())?;
            let mut ack = [0];
            child.stdout.as_mut().unwrap().read_exact(&mut ack)?;
            if ack != [1] {
                return Err(io::Error::other("missing echo acknowledgement"));
            }
            reused.push(Expected {
                key: Key {
                    src: local.port(),
                    proto: 17,
                    v6: false,
                },
                pid: child.id(),
                path: path.clone(),
                connected: false,
            });
        }
    }
    // Reserve the shared port during the independent fresh-socket run.
    let _guard = UdpSocket::bind(local)?;
    for (_, child) in &mut children {
        child.stdin.take().unwrap().write_all(&[1])?;
    }
    let mut expected = vec![];
    for (path, child) in children {
        let pid = child.id();
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "client: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let values = line
                .split_whitespace()
                .map(str::parse::<u16>)
                .collect::<Result<Vec<_>, _>>()
                .map_err(io::Error::other)?;
            let [family, tcp, udp, connected] = values[..] else {
                return Err(io::Error::other("bad client report"));
            };
            for (proto, src) in [(6, tcp), (17, udp)] {
                expected.push(Expected {
                    key: Key {
                        v6: family != 0,
                        proto,
                        src,
                    },
                    pid,
                    path: path.clone(),
                    connected: connected != 0,
                });
            }
        }
    }
    if expected.len() != 8 * n {
        return Err(io::Error::other("incomplete client report"));
    }
    if expected
        .iter()
        .map(|e| e.key)
        .collect::<std::collections::HashSet<_>>()
        .len()
        != expected.len()
    {
        return Err(io::Error::other("non-unique tuple during fresh-socket run"));
    }
    Ok(Truth {
        fresh: expected,
        reused,
    })
}

#[derive(Default)]
struct Seen {
    first: Option<i64>,
    records: Vec<(Option<Owner>, i64, bool)>,
}
#[derive(Debug, PartialEq)]
enum Verdict {
    Missing,
    Unknown,
    Late,
    Conflict,
    Known(Owner, i64),
}

impl Seen {
    fn decide(&self, frequency: i64) -> Verdict {
        let Some(t) = self.first else {
            return Verdict::Missing;
        };
        let mut candidate: Option<(&Owner, i64)> = None;
        let mut late = false;
        for (owner, ready, _) in &self.records {
            let Some(owner) = owner else { continue };
            let ticks = (*ready - t).max(0);
            if ticks > frequency / 50 {
                late = true;
                continue;
            }
            if let Some((other, time)) = candidate {
                if other != owner {
                    return Verdict::Conflict;
                }
                if time <= ticks {
                    continue;
                }
            }
            candidate = Some((owner, ticks));
        }
        match candidate {
            Some((who, ticks)) => Verdict::Known(who.clone(), ticks * 1_000_000 / frequency),
            None if late => Verdict::Late,
            None => Verdict::Unknown,
        }
    }
}

fn grade_reuse(truth: &[Expected], events: &[Event], freq: i64, out: &mut String) -> bool {
    let target = truth[0].key;
    let mut packets = vec![];
    let mut metadata = vec![];
    for event in events {
        match event {
            Event::Packet(key, t) if *key == target => packets.push(*t),
            Event::Metadata {
                key,
                timestamp,
                owner,
                ready,
                socket: true,
            } if *key == target => {
                metadata.push((*timestamp, owner, *ready));
            }
            _ => {}
        }
    }
    packets.sort_unstable();
    metadata.sort_by_key(|e| e.0);
    if packets.len() != truth.len() {
        out.push_str(&format!(
            "IPv4 UDP reuse: observed {} of {} packets, unreliable sequence\n",
            packets.len(),
            truth.len()
        ));
        return false;
    }
    // Only SOCKET_CONNECT events after the previous packet and no later than
    // the current one are candidates. A stale PID must not cross this boundary.
    let mut pending = metadata.into_iter().peekable();
    let (mut correct, mut wrong, mut late, mut conflict, mut unknown) = (0, 0, 0, 0, 0);
    for (t, e) in packets.into_iter().zip(truth) {
        let mut seen = Seen {
            first: Some(t),
            ..Default::default()
        };
        while let Some((_, owner, ready)) = pending.next_if(|m| m.0 <= t) {
            seen.records.push((owner.clone(), ready, true));
        }
        match seen.decide(freq) {
            Verdict::Known(o, _) if o.pid == e.pid && o.path == e.path => correct += 1,
            Verdict::Known(..) => wrong += 1,
            Verdict::Conflict => conflict += 1,
            Verdict::Late => late += 1,
            _ => unknown += 1,
        }
    }
    out.push_str(&format!(
        "IPv4 UDP alternating port reuse: {correct}/{} correct, unknown={unknown}, late={late}, conflicts={conflict}, wrong={wrong}\n",
        truth.len()
    ));
    correct == truth.len()
}

fn grade(truth: &[Expected], events: Vec<Event>, freq: i64, out: &mut String) -> io::Result<()> {
    let mut seen: HashMap<Key, Seen> = HashMap::new();
    for event in events {
        match event {
            Event::Packet(key, t) => {
                let entry = seen.entry(key).or_default();
                entry.first = Some(entry.first.map_or(t, |before| before.min(t)));
            }
            Event::Metadata {
                key,
                owner,
                ready,
                socket,
                ..
            } => seen
                .entry(key)
                .or_default()
                .records
                .push((owner, ready, socket)),
        }
    }
    let mut total = 0;
    for v6 in [false, true] {
        for (proto, connected, label) in [
            (6, false, "TCP SYN"),
            (17, true, "UDP connect"),
            (17, false, "UDP sendto"),
        ] {
            let (
                mut n,
                mut missing,
                mut unknown,
                mut late,
                mut conflict,
                mut wrong,
                mut socket,
                mut flow,
            ) = (0, 0, 0, 0, 0, 0, 0, 0);
            let mut delays = vec![];
            for e in truth.iter().filter(|e| {
                e.key.proto == proto && e.key.v6 == v6 && (proto == 6 || e.connected == connected)
            }) {
                n += 1;
                let entry = seen.entry(e.key).or_default();
                socket += usize::from(entry.records.iter().any(|r| r.2));
                flow += usize::from(entry.records.iter().any(|r| !r.2));
                match entry.decide(freq) {
                    Verdict::Missing => missing += 1,
                    Verdict::Unknown => unknown += 1,
                    Verdict::Late => late += 1,
                    Verdict::Conflict => conflict += 1,
                    Verdict::Known(o, d) if o.pid == e.pid && o.path == e.path => delays.push(d),
                    Verdict::Known(..) => wrong += 1,
                }
            }
            if n == 0 {
                continue;
            }
            total += delays.len();
            delays.sort_unstable();
            let p95 = delays
                .get((delays.len() * 95).div_ceil(100).saturating_sub(1))
                .map_or("-".to_owned(), i64::to_string);
            out.push_str(&format!(
                "IPv{} {label}: {}/{n} correct, missing={missing}, unknown={unknown}, late={late}, conflicts={conflict}, wrong={wrong}, socket={socket}, flow={flow}, p95_wait_us={p95}\n",
                if v6 {6} else {4},delays.len()
            ));
        }
    }
    out.push_str(&format!(
        "Fresh sockets PID + path: {total}/{} within 20 ms\n",
        truth.len()
    ));
    if total != truth.len() {
        return Err(io::Error::other("owner check failed"));
    }
    Ok(())
}

pub fn run(n: usize, observe: bool, report: &mut String) -> io::Result<()> {
    let server = Servers::start()?;
    report.push_str(&format!(
        "Two client.exe paths, {n} rounds each, IPv4 + IPv6 loopback, WinDivert={observe}\n"
    ));
    let capture = if observe {
        Some(Capture::open(server.port)?)
    } else {
        None
    };
    let truth = clients(server.port, n)?;
    report.push_str(&format!(
        "Verified echo round trips: {}\n",
        truth.fresh.len() + truth.reused.len()
    ));
    if let Some(capture) = capture {
        let (events, freq) = capture.finish()?;
        let reuse_ok = grade_reuse(&truth.reused, &events, freq, report);
        grade(&truth.fresh, events, freq, report)?;
        if !reuse_ok {
            return Err(io::Error::other("port reuse check failed"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reuse_does_not_inherit_the_previous_owner() {
        let key = Key {
            v6: false,
            proto: 17,
            src: 55000,
        };
        let a = Owner {
            pid: 1,
            path: "a/client.exe".into(),
            created: 2,
        };
        let b = Owner {
            pid: 2,
            path: "b/client.exe".into(),
            created: 3,
        };
        let expected = |o: &Owner| Expected {
            key,
            pid: o.pid,
            path: o.path.clone(),
            connected: false,
        };
        let truth = [expected(&a), expected(&b)];
        let meta = |time, owner: Owner| Event::Metadata {
            key,
            timestamp: time,
            owner: Some(owner),
            ready: time + 5,
            socket: true,
        };
        let mut events = vec![
            Event::Packet(key, 100),
            Event::Packet(key, 105),
            meta(99, a),
        ];
        let mut report = String::new();
        assert!(!grade_reuse(&truth, &events, 1000, &mut report));
        assert!(report.contains("unknown=1"));
        events.push(meta(104, b));
        assert!(grade_reuse(&truth, &events, 1000, &mut report));
    }
    #[test]
    fn ambiguous_late_missing_and_reused_pid() {
        let mut seen = Seen::default();
        assert_eq!(seen.decide(1000), Verdict::Missing);
        seen.first = Some(100);
        assert_eq!(seen.decide(1000), Verdict::Unknown);
        let mut owner = Owner {
            path: "a/client.exe".into(),
            pid: 8,
            created: 3,
        };
        seen.records.push((Some(owner.clone()), 121, false));
        assert_eq!(seen.decide(1000), Verdict::Late);
        seen.records.push((Some(owner.clone()), 120, true));
        assert_eq!(seen.decide(1000), Verdict::Known(owner.clone(), 20000));
        owner.created = 4;
        seen.records.push((Some(owner), 100, true));
        assert_eq!(seen.decide(1000), Verdict::Conflict);
    }
}
