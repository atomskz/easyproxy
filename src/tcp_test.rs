//! End-to-end grading of typed client requests against a lower priority
//! WinDivert observation of the external leg and each loopback CONNECT.
use crate::{
    bench,
    divert::tcp::{self, Audit, Leg, Relay},
    split,
    tunnel::Mode,
};
use sha2::{Digest, Sha256};
use socket2::{Domain, Socket, Type};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
    thread,
    time::Duration,
};

const DEST: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 80));
const COUNT: usize = 2;
fn request(port: u16) -> Vec<u8> {
    format!("HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nUser-Agent: easyproxy-test/{port}\r\nConnection: close\r\n\r\n").into_bytes()
}
fn header(bytes: &[u8]) -> Option<&[u8]> {
    let n = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some(&bytes[..n + 4])
}

mod combined;
pub use combined::verify as verify_combined;

pub fn client(combined: bool) -> io::Result<()> {
    let mut sockets = vec![];
    let mut out = io::stdout().lock();
    for _ in 0..COUNT {
        let s = Socket::new(Domain::IPV4, Type::STREAM, None)?;
        s.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())?;
        let port = s.local_addr()?.as_socket().unwrap().port();
        out.write_all(&port.to_be_bytes())?;
        sockets.push((port, s));
    }
    let datagrams = if combined {
        Some(combined::bind_udp(&mut out)?)
    } else {
        None
    };
    out.flush()?;
    for (round, (port, s)) in sockets.into_iter().enumerate() {
        if round == 0 || combined {
            out.flush()?;
            let mut start = [0];
            io::stdin().read_exact(&mut start)?;
            if start != [1] {
                return Err(io::Error::other("missing start signal"));
            }
        }
        let mut sample = [0; 33];
        if let Some(udp) = &datagrams {
            udp.send_to(&crate::probe::dns_query(port), split::DNS)?;
        }
        if s.connect_timeout(&DEST.into(), Duration::from_secs(9))
            .is_ok()
        {
            sample[0] = 2;
            let mut socket = TcpStream::from(s);
            socket.set_nonblocking(false)?;
            socket.set_read_timeout(Some(Duration::from_secs(5)))?;
            socket.set_write_timeout(Some(Duration::from_secs(5)))?;
            if socket.peer_addr()? != DEST {
                return Err(io::Error::other("wrong TCP peer"));
            }
            let mut buf = [0; 16384];
            let mut n = 0;
            if socket.write_all(&request(port)).is_ok() {
                while n < buf.len() {
                    let Ok(got) = socket.read(&mut buf[n..]) else {
                        break;
                    };
                    if got == 0 {
                        break;
                    }
                    n += got;
                    if let Some(head) = header(&buf[..n]) {
                        if head.starts_with(b"HTTP/1.") && matches!(head.get(9), Some(b'2' | b'3'))
                        {
                            sample[0] = 1;
                            sample[1..].copy_from_slice(&Sha256::digest(head));
                        }
                        break;
                    }
                }
            }
        }
        out.write_all(&sample)?;
        if let Some(udp) = &datagrams {
            out.write_all(&combined::receive_dns(udp, port)?)?;
        }
    }
    out.flush()
}

// A single, short, unidirectional test stream. Ignore identical TCP retransmits
// and fail the grade on holes, conflicting retransmits or unbounded input.
#[derive(Default)]
struct Trace {
    packets: usize,
    reset: bool,
    syn: bool,
    chunks: Vec<(u32, Vec<u8>)>,
    size: usize,
}
impl Trace {
    fn push(&mut self, packet: &[u8]) {
        self.packets += 1;
        let Some((_, tcp)) = tcp::parse(packet) else {
            return;
        };
        self.syn |= tcp.syn();
        self.reset |= tcp.rst();
        let data = tcp.payload();
        self.size += data.len();
        if !data.is_empty() && self.size <= 65536 {
            self.chunks.push((tcp.seq_number().0 as u32, data.to_vec()));
        }
    }
    fn bytes(&self) -> Option<Vec<u8>> {
        if self.size > 65536 {
            return None;
        }
        let mut chunks = self.chunks.iter().collect::<Vec<_>>();
        let mut bytes = Vec::new();
        if let Some((base, _)) = chunks.first().copied() {
            chunks.sort_by_key(|(seq, _)| seq.wrapping_sub(*base) as i32);
            let start = chunks[0].0;
            for (seq, data) in chunks {
                let offset = seq.wrapping_sub(start) as usize;
                if offset > bytes.len() {
                    return None;
                }
                let overlap = (bytes.len() - offset).min(data.len());
                if bytes[offset..offset + overlap] != data[..overlap] {
                    return None;
                }
                bytes.extend_from_slice(&data[overlap..]);
            }
        }
        Some(bytes)
    }
}
type Records = HashMap<(u16, Leg), Trace>;

fn observer() -> (Arc<Mutex<Records>>, Audit) {
    let records = Arc::new(Mutex::new(Records::new()));
    let log = records.clone();
    let record: Audit = Arc::new(move |leg, port, raw| {
        log.lock()
            .unwrap()
            .entry((port, leg))
            .or_default()
            .push(raw);
    });
    (records, record)
}

fn check(
    records: &mut Records,
    port: u16,
    mode: Mode,
    selected: bool,
    deny: bool,
    sample: &[u8],
) -> bool {
    let mut take = |leg| records.remove(&(port, leg)).unwrap_or_default();
    let direct = take(Leg::Direct);
    let incoming = take(Leg::ToApp);
    let proxy = take(Leg::ToProxy);
    let returned = take(Leg::FromProxy);
    let req = request(port);
    let response_matches =
        |data: &[u8]| header(data).is_some_and(|h| Sha256::digest(h)[..] == sample[1..]);
    let received =
        sample[0] == 1 && incoming.syn && incoming.bytes().is_some_and(|b| response_matches(&b));
    if !selected {
        return received
            && direct.syn
            && direct.bytes().as_ref() == Some(&req)
            && proxy.packets == 0
            && returned.packets == 0;
    }
    if direct.packets != 0 {
        return false;
    }
    let mut expected = Vec::new();
    if mode == Mode::Socks5 {
        expected.extend([5, 1, 0]);
    }
    expected.extend(mode.request(DEST));
    if !deny {
        expected.extend(req);
    }
    if proxy.bytes().as_ref() != Some(&expected) {
        return false;
    }
    let Some(reply) = returned.bytes() else {
        return false;
    };
    if deny {
        return sample[0] == 0
            && incoming.reset
            && !incoming.syn
            && match mode {
                Mode::Socks5 => reply.starts_with(&[5, 0, 5, 2, 0]),
                Mode::Https => false,
                Mode::Http => reply.starts_with(b"HTTP/1.1 407 "),
            };
    }
    if !received {
        return false;
    }
    match mode {
        Mode::Https => false,
        Mode::Http => {
            let Some(h) = header(&reply) else {
                return false;
            };
            h.starts_with(b"HTTP/1.1 2") && response_matches(&reply[h.len()..])
        }
        Mode::Socks5 => {
            if !reply.starts_with(&[5, 0, 5, 0, 0]) {
                return false;
            }
            let skip = match reply.get(5) {
                Some(1) => 12,
                Some(4) => 24,
                Some(3) => 9 + usize::from(reply.get(6).copied().unwrap_or(0)),
                _ => return false,
            };
            reply.get(skip..).is_some_and(response_matches)
        }
    }
}

fn deny_connect(mut socket: TcpStream, mode: Mode) -> io::Result<()> {
    // On Windows accept inherits the listener's nonblocking mode.
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    if mode == Mode::Socks5 {
        let mut hello = [0; 3];
        socket.read_exact(&mut hello)?;
        if hello != [5, 1, 0] {
            return Err(io::Error::other("invalid greeting"));
        }
        socket.write_all(&[5, 0])?;
    }
    let req = mode.request(DEST);
    let mut buf = vec![0; req.len()];
    socket.read_exact(&mut buf)?;
    if buf != req {
        return Err(io::Error::other("unexpected CONNECT"));
    }
    match mode {
        Mode::Https => Err(io::Error::other("plaintext audit does not support TLS")),
        Mode::Http => socket
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"),
        Mode::Socks5 => socket.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]),
    }
}

fn phase(mode: Mode, selected: usize, deny: bool, out: &mut String) -> io::Result<bool> {
    let mock = if deny {
        Some(TcpListener::bind("127.0.0.1:0")?)
    } else {
        None
    };
    let server = match &mock {
        Some(s) => s.local_addr()?,
        None => mode.default_server(),
    };
    let selected_name = ["Rust", "PowerShell"][selected];
    out.push_str(&format!(
        "\n{mode:?} server={server} selected={selected_name} deny={deny}\n"
    ));
    let other = split::dotnet_client(include_str!("../scripts/tcp-client.ps1"))?;
    let (_workspace, mut children) = bench::spawn_clients(&["__tcp-client".into()], Some(other))?;
    let mut ports = Vec::new();
    for (_, child) in &mut children {
        for _ in 0..COUNT {
            let mut p = [0; 2];
            child.stdout.as_mut().unwrap().read_exact(&mut p)?;
            let port = u16::from_be_bytes(p);
            if port == 0 || ports.contains(&port) {
                return Err(io::Error::other("duplicated source port"));
            }
            ports.push(port);
        }
    }
    let (records, record) = observer();
    let target = children[selected].0.clone();
    let relay = Relay::start(target, mode, server, Some((&ports, DEST, record)))?;
    let refuse = if let Some(mock) = mock {
        mock.set_nonblocking(true)?;
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let task = thread::spawn(move || -> io::Result<()> {
            while matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)) {
                match mock.accept() {
                    Ok((socket, _)) => deny_connect(socket, mode)?,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        });
        Some((tx, task))
    } else {
        None
    };
    for (_, child) in &mut children {
        child.stdin.take().unwrap().write_all(&[1])?;
    }
    let mut samples = vec![];
    for (_, child) in children {
        let data = child.wait_with_output()?;
        if !data.status.success() || data.stdout.len() != 33 * COUNT {
            return Err(io::Error::other(format!(
                "client: {}",
                String::from_utf8_lossy(&data.stderr)
            )));
        }
        samples.push(data.stdout);
    }
    thread::sleep(Duration::from_millis(150));
    let stats = relay.finish()?;
    if let Some((stop, task)) = refuse {
        drop(stop);
        task.join()
            .map_err(|_| io::Error::other("test proxy thread"))??;
    }
    out.push_str(&format!("{}\n", stats.summary()));
    let expected = COUNT as u64;
    let mut ok = stats.direct.load(Relaxed) == expected
        && stats.selected.load(Relaxed) == expected
        && stats.unknown.load(Relaxed) == 0
        && if deny {
            stats.errors.load(Relaxed) == expected
                && stats.refused.load(Relaxed) == expected
                && stats.tunnels.load(Relaxed) == 0
        } else {
            stats.clean() && stats.tunnels.load(Relaxed) == expected
        };
    let mut marks = records.lock().unwrap();
    for (i, samples) in samples.iter().enumerate() {
        let name = ["Rust", "PowerShell"][i];
        let path = if i != selected {
            "DIRECT"
        } else if deny {
            "REFUSED"
        } else {
            "CONNECT"
        };
        let mut good = 0;
        for (j, sample) in samples.as_chunks::<33>().0.iter().enumerate() {
            let port = ports[i * COUNT + j];
            let summary = [Leg::Direct, Leg::ToApp, Leg::ToProxy, Leg::FromProxy].map(|leg| {
                marks
                    .get(&(port, leg))
                    .map(|t| (t.packets, t.size, t.syn, t.reset))
            });
            if check(&mut marks, port, mode, i == selected, deny, sample) {
                good += 1;
            } else {
                out.push_str(&format!(
                    "Mismatch {name} #{j} status={} legs={summary:?}\n",
                    sample[0]
                ));
            }
        }
        out.push_str(&format!("{name} {path} verified={good}/{COUNT}\n"));
        ok &= good == COUNT;
    }
    Ok(ok && marks.is_empty())
}

pub fn verify(out: &mut String) -> io::Result<()> {
    out.push_str(&format!("TCP {DEST}, HTTP HEAD, Rust client.exe and Windows PowerShell .NET\nIndependent checks: direct segments, CONNECT handshake, unique request and response SHA-256, original peer.\n"));
    let mut pass = true;
    for mode in [Mode::Socks5, Mode::Http] {
        for selected in 0..2 {
            pass &= phase(mode, selected, false, out)?;
        }
    }
    for mode in [Mode::Socks5, Mode::Http] {
        pass &= phase(mode, 0, true, out)?;
    }
    if !pass {
        return Err(io::Error::other("TCP split verification failed"));
    }
    out.push_str("PASS\n");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trace_handles_reordering_wrap_and_retransmission() {
        let mut t = Trace::default();
        t.chunks.extend([
            (0, b"cde".to_vec()),
            (u32::MAX - 1, b"abc".to_vec()),
            (1, b"de".to_vec()),
        ]);
        assert_eq!(t.bytes().unwrap(), b"abcde");
        t.chunks.push((0, b"x".to_vec()));
        assert!(t.bytes().is_none());
    }
}
