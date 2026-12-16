//! End-to-end test. Two processes use ordinary UDP sockets. The
//! router receives only a selected path and a sandbox of allowed source ports.
//! The observer grades SHA-256 fingerprints after all handles have drained.
use crate::{
    bench,
    divert::udp::{Audit, Leg, Relay},
    flow::Flow,
    probe,
};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, ToSocketAddrs, UdpSocket},
    os::windows::ffi::OsStringExt,
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

const ATTEMPTS: usize = 5;
pub(crate) const DNS: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53));
type Fingerprint = [u8; 32];
fn digest(msg: &[u8]) -> Fingerprint {
    Sha256::digest(msg).into()
}

fn stun_server() -> io::Result<SocketAddr> {
    ("stun.cloudflare.com", 3478)
        .to_socket_addrs()?
        .find(|a| {
            let std::net::IpAddr::V4(ip) = a.ip() else {
                return false;
            };
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
        })
        .ok_or_else(|| io::Error::other("no public STUN IPv4 address"))
}

pub fn client(block_test: bool) -> io::Result<()> {
    let sockets = [UdpSocket::bind("0.0.0.0:0")?, UdpSocket::bind("0.0.0.0:0")?];
    for s in &sockets {
        io::stdout().write_all(&s.local_addr()?.port().to_be_bytes())?;
    }
    io::stdout().flush()?;
    // Parent sends the address only once both processes have bound their ports.
    let mut ip = [0; 4];
    io::stdin().read_exact(&mut ip)?;
    let stun = SocketAddr::from((ip, 3478));
    let count = if block_test { 1 } else { ATTEMPTS };
    for i in 0..count {
        let socket = &sockets[usize::from(i >= 2)];
        let port = socket.local_addr()?.port();
        let id = (u32::from(port) << 16) | i as u32;
        let (target, q) = if i >= 3 {
            (
                stun,
                probe::stun_request((u128::from(std::process::id()) << 32) | u128::from(id)),
            )
        } else {
            (DNS, probe::dns_query(port.wrapping_add(i as u16)))
        };
        if i == 0 {
            socket.connect(target)?;
        }
        socket.set_read_timeout(Some(Duration::from_secs(if block_test { 2 } else { 4 })))?;
        if i < 2 {
            socket.send(&q)?;
        } else {
            socket.send_to(&q, target)?;
        }
        let mut buf = [0; 4096];
        let (status, reply) = match socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                let body = &buf[..n];
                let valid = src == target
                    && if target == DNS {
                        probe::valid_dns(&q, body)
                    } else {
                        probe::valid_stun(&q, body)
                    };
                (if valid { 1 } else { 2 }, digest(body))
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                (0, [0; 32])
            }
            Err(e) => return Err(e),
        };
        let mut log = io::stdout().lock();
        log.write_all(&[status])?;
        log.write_all(&digest(&q))?;
        log.write_all(&reply)?;
    }
    io::stdout().flush()?;
    thread::sleep(Duration::from_millis(150));
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Mark {
    leg: Leg,
    src: u16,
    remote: SocketAddr,
    hash: Fingerprint,
}

pub(crate) fn observer() -> (Arc<Mutex<Vec<Mark>>>, Audit) {
    let marks = Arc::new(Mutex::new(Vec::new()));
    let log = marks.clone();
    let record: Audit = Arc::new(move |leg, flow: Flow, body| {
        log.lock().unwrap().push(Mark {
            leg,
            src: flow.local.port(),
            remote: flow.remote,
            hash: digest(body),
        });
    });
    (marks, record)
}

pub(crate) fn check(
    actual: &mut Vec<Mark>,
    src: u16,
    remote: SocketAddr,
    proxy: bool,
    query: Fingerprint,
    reply: Fingerprint,
) -> bool {
    let mut take = |leg, hash| {
        let expected = Mark {
            leg,
            src,
            remote,
            hash,
        };
        if let Some(pos) = actual.iter().position(|m| *m == expected) {
            actual.swap_remove(pos);
            true
        } else {
            false
        }
    };
    let sent = if proxy {
        take(Leg::ToRelay, query) & take(Leg::FromRelay, reply)
    } else {
        take(Leg::Direct, query)
    };
    let received = take(Leg::ToApp, reply);
    sent && received
}

pub(crate) fn dotnet_client(source: &'static str) -> io::Result<Command> {
    let mut path = [0; 32768];
    // SAFETY: GetSystemDirectoryW receives the writable capacity in WCHARs.
    let n = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if n == 0 || n >= path.len() {
        return Err(io::Error::last_os_error());
    }
    let system = PathBuf::from(OsString::from_wide(&path[..n]));
    let mut client = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"));
    // Fixed source, no command interpolation or user-provided script path.
    client.args(["-NoProfile", "-NonInteractive", "-Command", source]);
    Ok(client)
}

#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    SameName,
    Dotnet,
    Failure,
}

fn phase(
    selected: usize,
    server: SocketAddr,
    stun: SocketAddr,
    scenario: Scenario,
    out: &mut String,
) -> io::Result<bool> {
    let which = if selected == 0 { "A" } else { "B" };
    let failure = scenario == Scenario::Failure;
    let other = if scenario == Scenario::Dotnet {
        Some(dotnet_client(include_str!("../scripts/dotnet-client.ps1"))?)
    } else {
        None
    };
    let second = if other.is_some() {
        "powershell.exe (.NET)"
    } else {
        "b/client.exe (Rust)"
    };
    out.push_str(&format!(
        "\nA=a/client.exe (Rust), B={second}\nSelected={which}, SOCKS5={server}, unavailable={failure}\n"
    ));
    let cmd = if failure {
        "__split-failure"
    } else {
        "__split-client"
    };
    let (_workspace, mut children) = bench::spawn_clients(&[cmd.into()], other)?;
    let mut ports = vec![];
    for (_, child) in &mut children {
        let mut bytes = [0; 4];
        child.stdout.as_mut().unwrap().read_exact(&mut bytes)?;
        for p in bytes.as_chunks::<2>().0 {
            let port = u16::from_be_bytes([p[0], p[1]]);
            if port == 0 || ports.contains(&port) {
                return Err(io::Error::other("unexpected test port"));
            }
            ports.push(port);
        }
    }
    let (marks, record) = observer();
    let target = children[selected].0.clone();
    let relay = Relay::start(target, server, Some((&ports, record)))?;
    let std::net::IpAddr::V4(ip) = stun.ip() else {
        unreachable!()
    };
    for (_, child) in &mut children {
        child.stdin.take().unwrap().write_all(&ip.octets())?;
    }
    let mut results = vec![];
    let n = if failure { 1 } else { ATTEMPTS };
    for (_, child) in children {
        let reply = child.wait_with_output()?;
        if !reply.status.success() || reply.stdout.len() != 65 * n {
            return Err(io::Error::other(format!(
                "client: {}",
                String::from_utf8_lossy(&reply.stderr)
            )));
        }
        results.push(reply.stdout);
    }
    let stats = relay.finish()?;
    out.push_str(&format!("{}\n", stats.summary()));
    let mut success = if failure {
        stats.failed_closed()
    } else {
        stats.clean()
    };
    let mut actual = marks.lock().unwrap();
    for (app, records) in results.iter().enumerate() {
        let name = if app == 0 { "A" } else { "B" };
        let proxy = app == selected;
        let blocked = proxy && failure;
        let via = if blocked {
            "BLOCK"
        } else if proxy {
            "SOCKS5"
        } else {
            "DIRECT"
        };
        let mut good = 0;
        for (i, sample) in records.as_chunks::<65>().0.iter().enumerate() {
            let src = ports[2 * app + usize::from(i >= 2)];
            let remote = if i >= 3 { stun } else { DNS };
            let query = Fingerprint::try_from(&sample[1..33]).unwrap();
            let reply = Fingerprint::try_from(&sample[33..]).unwrap();
            let ok = if blocked {
                sample[0] == 0
            } else {
                sample[0] == 1 && check(&mut actual, src, remote, proxy, query, reply)
            };
            if ok {
                good += 1
            } else {
                out.push_str(&format!(
                    "MISMATCH client={name} request={i} status={}\n",
                    sample[0]
                ));
            }
        }
        out.push_str(&format!("client {name}: {via}, verified {good}/{n}\n"));
        success &= good == n;
    }
    out.push_str(&format!(
        "Unmatched packets (including duplicates or direct bypass): {}\n",
        actual.len()
    ));
    for m in actual.iter().take(6) {
        out.push_str(&format!("Unexpected {:?} for port {}\n", m.leg, m.src));
    }
    Ok(success && actual.is_empty())
}

pub fn verify(server: SocketAddr, report: &mut String) -> io::Result<()> {
    let stun = stun_server()?;
    report.push_str(&format!(
        "Two simultaneous UDP clients, same endpoints: {DNS} and {stun}\nNormal phase: 3 DNS + 2 STUN per client. Failure phase: 1 DNS per client.\n"
    ));
    let mut ok = true;
    for pair in [Scenario::SameName, Scenario::Dotnet] {
        for selected in 0..2 {
            ok &= phase(selected, server, stun, pair, report)?;
        }
    }
    // No SOCKS server here. The listener deliberately never completes greeting.
    let unavailable = TcpListener::bind("127.0.0.1:0")?;
    let blocked = phase(
        0,
        unavailable.local_addr()?,
        stun,
        Scenario::Failure,
        report,
    )?;
    if ok && blocked {
        report.push_str("PASS\n");
        Ok(())
    } else {
        Err(io::Error::other("split-route verification failed"))
    }
}
