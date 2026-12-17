//! Both test processes own TCP and UDP sockets for the entire joint test.
//! A unique TCP port also serves as the DNS transaction ID for that round.
use super::{COUNT, DEST, Digest, Mode, Sha256, bench, split};
use crate::{
    divert::{
        route::{Relay, Rules, TestScope, matches_exe},
        udp,
    },
    filter::{AddressFilter, AppRule, FilterMode},
    probe,
};
use std::{
    io::{self, Read, Write},
    net::UdpSocket,
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
    thread,
    time::Duration,
};

pub(super) fn bind_udp(out: &mut impl Write) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    out.write_all(&socket.local_addr()?.port().to_be_bytes())?;
    Ok(socket)
}

pub(super) fn receive_dns(socket: &UdpSocket, id: u16) -> io::Result<[u8; 33]> {
    let mut sample = [0; 33];
    let mut buf = [0; 4096];
    match socket.recv_from(&mut buf) {
        Ok((n, peer)) => {
            sample[0] = if peer == split::DNS && probe::valid_dns(&probe::dns_query(id), &buf[..n])
            {
                1
            } else {
                2
            };
            sample[1..].copy_from_slice(&Sha256::digest(&buf[..n]));
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) => {}
        Err(e) => return Err(e),
    }
    Ok(sample)
}

fn read_port(r: &mut impl Read, ports: &mut Vec<u16>) -> io::Result<()> {
    let mut p = [0; 2];
    r.read_exact(&mut p)?;
    let port = u16::from_be_bytes(p);
    if port == 0 || ports.contains(&port) {
        return Err(io::Error::other("unexpected test port"));
    }
    ports.push(port);
    Ok(())
}

const NAMES: [&str; 2] = ["Rust", "PowerShell"];
#[derive(Clone, Copy, PartialEq)]
enum Change {
    None,
    Application,
    Filters,
}

fn phase(mode: Mode, selected: [bool; 2], change: Change, out: &mut String) -> io::Result<bool> {
    let swap = change != Change::None;
    let source = concat!(
        "& {\n",
        include_str!("../../scripts/tcp-client.ps1"),
        "\n} -Combined"
    );
    let other = split::dotnet_client(source)?;
    let (_workspace, mut children) = bench::spawn_clients(&["__route-client".into()], Some(other))?;
    let (mut tcp_ports, mut udp_ports) = (vec![], vec![]);
    let mut paths = Vec::new();
    let mut names = Vec::new();
    // The live phase deliberately selects by image name, independent of folder.
    let rule = |path: &std::path::Path| {
        if swap {
            path.file_name().unwrap().into()
        } else {
            path.to_path_buf()
        }
    };
    for (i, (path, child)) in children.iter_mut().enumerate() {
        let stdout = child.stdout.as_mut().unwrap();
        for _ in 0..COUNT {
            read_port(stdout, &mut tcp_ports)?;
        }
        read_port(stdout, &mut udp_ports)?;
        if selected[i] || change == Change::Filters {
            paths.push(rule(path));
            names.push(NAMES[i]);
        }
    }
    let server = mode.default_server().parse().unwrap();
    out.push_str(&format!(
        "\n{mode:?} server={server} selected={}\n",
        names.join("+")
    ));
    if swap {
        out.push_str("Match by executable name without a path\n");
    }
    // Both clients use the same destination IP for TCP and UDP. Keep both
    // rules enabled and invert only the destination matches between rounds.
    let filtered = |second: bool| -> Vec<AppRule> {
        paths
            .iter()
            .enumerate()
            .map(|(i, path)| {
                let address = match (i, second) {
                    (0, false) => "1.1.1.0/24",
                    (0, true) => "192.0.2.0/24",
                    (_, false) => "1.1.1.1",
                    (_, true) => "192.0.2.1",
                };
                AppRule {
                    path: path.clone(),
                    filter: AddressFilter {
                        mode: if i == 0 {
                            FilterMode::Include
                        } else {
                            FilterMode::Exclude
                        },
                        addresses: vec![address.parse().unwrap()],
                        bypass_private: true,
                    },
                }
            })
            .collect()
    };
    let rules = if change == Change::Filters {
        out.push_str("Both rules enabled. Rust includes a subnet, PowerShell excludes one IP.\n");
        Rules::with_auth(filtered(false), mode, server, None)?
    } else {
        Rules::new(paths.clone(), mode, server)?
    };
    let (traces, tcp_audit) = super::observer();
    let (marks, record) = split::observer();
    // Independently count datagram payload on the SOCKS5 loopback leg.
    let sizes = Arc::new(Mutex::new(std::collections::HashMap::<u16, u64>::new()));
    let udp_sizes = sizes.clone();
    let udp_audit: udp::Audit = Arc::new(move |leg, flow, bytes| {
        if leg == udp::Leg::FromRelay {
            *udp_sizes
                .lock()
                .unwrap()
                .entry(flow.local.port())
                .or_default() += bytes.len() as u64;
        }
        record(leg, flow, bytes);
    });
    let scope = TestScope {
        tcp_ports: &tcp_ports,
        dest: DEST,
        tcp_audit,
        udp_ports: &udp_ports,
        udp_audit,
    };
    let relay = Relay::start(rules, Some(scope))?;
    let mut samples = [[0u8; 66 * COUNT]; 2];
    let mut meters_ok = true;
    for round in 0..COUNT {
        if change == Change::Filters && round == 1 {
            relay.update_rules(filtered(true))?;
            out.push_str("Live filter change on the same UDP sockets and new TCP connections\n");
        } else if swap && round == 1 {
            relay.update(vec![rule(&children[1].0)])?;
            out.push_str("Live update Rust -> PowerShell, same processes, UDP sockets and relay\n");
        }
        for (_, child) in &mut children {
            child.stdin.as_mut().unwrap().write_all(&[1])?;
        }
        for (i, (_, child)) in children.iter_mut().enumerate() {
            child
                .stdout
                .as_mut()
                .unwrap()
                .read_exact(&mut samples[i][round * 66..(round + 1) * 66])?;
        }
    }
    let mut clients = Vec::new();
    for (path, child) in children {
        clients.push(path);
        let data = child.wait_with_output()?;
        if !data.status.success() || !data.stdout.is_empty() {
            return Err(io::Error::other(format!(
                "client: {}",
                String::from_utf8_lossy(&data.stderr)
            )));
        }
    }
    thread::sleep(Duration::from_millis(150));
    let snapshot = relay.snapshot()?;
    let (tcp, udp) = relay.finish()?;
    let mut traces = traces.lock().unwrap();
    let sizes = sizes.lock().unwrap();
    for (i, name) in NAMES.iter().enumerate() {
        let mut expected = 0u64;
        let mut inbound = sizes.get(&udp_ports[i]).copied().unwrap_or_default();
        for round in 0..COUNT {
            if selected[i] ^ (swap && round > 0) {
                let id = tcp_ports[i * COUNT + round];
                expected += super::request(id).len() as u64;
                let data = traces
                    .get(&(id, super::Leg::ToApp))
                    .and_then(super::Trace::bytes)
                    .unwrap_or_default();
                inbound += data.len() as u64;
                if mode == Mode::Socks5 {
                    expected += probe::dns_query(id).len() as u64;
                }
            }
        }
        if expected > 0 {
            let item = snapshot
                .apps
                .iter()
                .find(|a| matches_exe(&a.path, &clients[i]))
                .ok_or_else(|| io::Error::other("missing traffic meter"))?;
            out.push_str(&format!(
                "{name} payload rx={} tx={} expected_rx={inbound} expected_tx={expected}\n",
                item.rx, item.tx
            ));
            meters_ok &= inbound > 0 && item.rx == inbound && item.tx == expected;
        }
    }
    out.push_str(&format!("TCP {}\nUDP {}\n", tcp.summary(), udp.summary()));
    let n = selected.iter().filter(|&&b| b).count() as u64;
    let via = n * COUNT as u64;
    let direct = (2 - n) * COUNT as u64;
    let blocked = if mode == Mode::Http { via } else { 0 };
    let mut pass = meters_ok
        && snapshot.apps.len() == if swap { 2 } else { names.len() }
        && tcp.clean()
        && udp.clean()
        && tcp.direct.load(Relaxed) == direct
        && tcp.selected.load(Relaxed) == via
        && tcp.tunnels.load(Relaxed) == via
        && udp.direct.load(Relaxed) == direct
        && udp.blocked.load(Relaxed) == blocked
        && udp.proxy.load(Relaxed) == via - blocked
        && udp.replies.load(Relaxed) == via - blocked
        && udp.opens.load(Relaxed)
            == if mode == Mode::Http {
                0
            } else if swap {
                2
            } else {
                n
            };
    let mut marks = marks.lock().unwrap();
    for (i, app) in samples.iter().enumerate() {
        let proxy = selected[i];
        let block = proxy && mode == Mode::Http;
        let mut good_tcp = 0;
        let mut good_udp = 0;
        for (j, pair) in app.as_chunks::<66>().0.iter().enumerate() {
            let proxy = selected[i] ^ (swap && j > 0);
            let block = proxy && mode == Mode::Http;
            let id = tcp_ports[i * COUNT + j];
            let (t, u) = pair.split_at(33);
            if super::check(&mut traces, id, mode, proxy, false, t) {
                good_tcp += 1;
            }
            let ok = if block {
                // Require a real receive timeout, a matching block counter
                // and no observed datagram for this port after the router.
                u[0] == 0
            } else {
                u[0] == 1
                    && split::check(
                        &mut marks,
                        udp_ports[i],
                        split::DNS,
                        proxy,
                        Sha256::digest(probe::dns_query(id)).into(),
                        u[1..].try_into().unwrap(),
                    )
            };
            if ok {
                good_udp += 1;
            }
        }
        let tcp_path = if swap {
            if proxy {
                "CONNECT->DIRECT"
            } else {
                "DIRECT->CONNECT"
            }
        } else if proxy {
            "CONNECT"
        } else {
            "DIRECT"
        };
        let udp_path = if swap && mode == Mode::Http {
            if proxy {
                "BLOCK->DIRECT"
            } else {
                "DIRECT->BLOCK"
            }
        } else if swap {
            if proxy {
                "SOCKS5->DIRECT"
            } else {
                "DIRECT->SOCKS5"
            }
        } else if block {
            "BLOCK"
        } else if proxy {
            "SOCKS5"
        } else {
            "DIRECT"
        };
        out.push_str(&format!(
            "{} TCP {tcp_path} {good_tcp}/{COUNT} UDP {udp_path} {good_udp}/{COUNT}\n",
            NAMES[i]
        ));
        pass &= good_tcp == COUNT && good_udp == COUNT;
    }
    out.push_str(&format!(
        "Unmatched TCP streams={} UDP packets={}\n",
        traces.len(),
        marks.len()
    ));
    Ok(pass && traces.is_empty() && marks.is_empty())
}

pub fn verify(out: &mut String, filters_only: bool) -> io::Result<()> {
    out.push_str(&format!("Joint TCP + UDP test. Rust client.exe and Windows PowerShell .NET.\nEach client per phase: {COUNT} HTTP HEAD to {DEST}, {COUNT} DNS example.com to {}.\nVerify CONNECT, UDP relay frames, direct traffic and return bytes against client results.\n",split::DNS));
    let mut success = true;
    for mode in [Mode::Socks5, Mode::Http] {
        success &= phase(mode, [true, false], Change::Filters, out)?;
        if !filters_only {
            for selected in [[true, false], [false, true], [true, true]] {
                success &= phase(mode, selected, Change::None, out)?;
            }
        }
    }
    if !filters_only {
        success &= phase(Mode::Socks5, [true, false], Change::Application, out)?;
    }
    if !success {
        return Err(io::Error::other("joint routing verification failed"));
    }
    out.push_str("PASS\n");
    Ok(())
}
