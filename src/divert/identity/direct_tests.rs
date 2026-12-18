//! Use real Windows UDP owner rows and controlled socket notifications.
//! No traffic leaves the machine and no driver is started.
use super::*;
use crate::{bench, filter::AppRule, tunnel::Mode};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::UdpSocket,
};

const SEND: DirectWindow = DirectWindow {
    start: 100,
    end: 110,
};

fn packet(local: SocketAddr) -> Flow {
    Flow {
        local,
        remote: "198.51.100.2:443".parse().unwrap(),
    }
}

fn system(flow: Flow) -> Address {
    Address {
        protocol: 17,
        flags: 4 << 8,
        pid: 4,
        endpoint: 777,
        timestamp: 105,
        local: [0x7f000001, 0xffff, 0, 0],
        remote: [0xc6336402, 0xffff, 0, 0],
        local_port: flow.local.port(),
        remote_port: flow.remote.port(),
        ..Default::default()
    }
}

fn direct_rules() -> io::Result<Arc<Rules>> {
    Rules::new(
        vec!["other-app.exe".into()],
        Mode::Socks5,
        Mode::Socks5.default_server(),
    )
}

fn binding(owners: &Owners, flow: Flow, rules: &Rules) -> Binding {
    owners.resolve(flow, rules).unwrap()
}

fn unresolved(owners: &Owners, flow: Flow, rules: &Rules) {
    let failure = owners.resolve(flow, rules).unwrap_err();
    assert_eq!(failure.cause, Cause::OwnerMismatch);
    assert_eq!(failure.reason, "UDP table differs from socket PID");
}

#[test]
fn confirms_same_table_owner_for_both_notification_orders() -> io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let f = packet(socket.local_addr()?);
    let rules = direct_rules()?;
    for early in [true, false] {
        let owners = Owners::default();
        let b = binding(&owners, f, &rules);
        assert_eq!((b.socket_event, b.pid), (false, std::process::id()));
        assert!(b.grant.is_none());
        let mut event = system(f);
        if early {
            owners.observe(&event);
        }
        owners.sent_direct(f, &b, SEND);
        if !early {
            event.local = [0; 4];
            owners.observe(&event);
        }
        assert!(!owners.valid(f, &b));
        let confirmed = binding(&owners, f, &rules);
        assert!(!confirmed.socket_event);
        assert!(confirmed.grant.is_none());
        for _ in 0..971 {
            assert!(owners.valid(f, &confirmed));
        }
        // No synthetic hint survives. A later real conflict is still visible.
        assert!(!binding(&owners, f, &rules).socket_event);
        owners.observe(&Address {
            timestamp: 111,
            ..event
        });
        unresolved(&owners, f, &rules);
    }
    Ok(())
}

#[test]
fn successful_local_send_and_timed_notification_allow_a_fresh_lookup() -> io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let peer = UdpSocket::bind("127.0.0.1:0")?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let f = Flow {
        local: socket.local_addr()?,
        remote: peer.local_addr()?,
    };
    let rules = direct_rules()?;
    let owners = Owners::default();
    let b = binding(&owners, f, &rules);
    let sent = DirectWindow::measure(|| {
        assert_eq!(socket.send_to(b"udp", f.remote)?, 3);
        let mut event = Address {
            remote: [0x7f000001, 0xffff, 0, 0],
            remote_port: f.remote.port(),
            ..system(f)
        };
        // SAFETY: the timestamp field is a live i64.
        let read = unsafe { QueryPerformanceCounter(&mut event.timestamp) };
        assert_ne!(read, 0);
        owners.observe(&event);
        Ok(())
    })?;
    owners.sent_direct(f, &b, sent.unwrap());
    let mut bytes = [0; 3];
    assert_eq!(peer.recv_from(&mut bytes)?, (3, f.local));
    assert_eq!(&bytes, b"udp");
    assert!(!binding(&owners, f, &rules).socket_event);
    Ok(())
}

#[test]
fn unrelated_conflicts_and_recycled_processes_keep_the_original_fallback() -> io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let f = packet(socket.local_addr()?);
    let rules = direct_rules()?;
    let b = binding(&Owners::default(), f, &rules);
    let system = system(f);
    for event in [
        Address {
            timestamp: 99,
            ..system
        },
        Address {
            timestamp: 111,
            ..system
        },
        Address {
            timestamp: 0,
            ..system
        },
        Address { pid: 333, ..system },
        Address {
            local: [0x7f000002, 0xffff, 0, 0],
            ..system
        },
    ] {
        let owners = Owners::default();
        owners.sent_direct(f, &b, SEND);
        owners.observe(&event);
        unresolved(&owners, f, &rules);
    }
    for different in [
        Binding {
            pid: b.pid + 1,
            ..b.clone()
        },
        Binding {
            created: b.created + 1,
            ..b.clone()
        },
        Binding {
            grant: Some(Arc::default()),
            ..b.clone()
        },
        Binding {
            socket_event: true,
            ..b.clone()
        },
    ] {
        let owners = Owners::default();
        owners.sent_direct(f, &different, SEND);
        owners.observe(&system);
        unresolved(&owners, f, &rules);
    }
    let owners = Owners::default();
    let mut other = f;
    other.remote.set_port(53);
    owners.sent_direct(other, &b, SEND);
    owners.observe(&system);
    unresolved(&owners, f, &rules);
    Ok(())
}

#[test]
fn close_rebind_or_a_real_owner_change_invalidates_send_history() -> io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let f = packet(socket.local_addr()?);
    let rules = direct_rules()?;
    let b = binding(&Owners::default(), f, &rules);
    let event = system(f);
    for change in [
        Address {
            flags: 3 << 8,
            ..event
        },
        Address {
            flags: 7 << 8,
            ..event
        },
        Address {
            pid: 333,
            endpoint: 234,
            ..event
        },
    ] {
        let owners = Owners::default();
        owners.sent_direct(f, &b, SEND);
        owners.observe(&event);
        owners.observe(&change);
        // A send that finishes after invalidation cannot refresh its old proof.
        owners.sent_direct(f, &b, SEND);
        owners.observe(&event);
        assert!(!owners.valid(f, &b));
        unresolved(&owners, f, &rules);
    }
    Ok(())
}

#[test]
fn udp_recheck_applies_current_rules_for_the_actual_executable() -> io::Result<()> {
    if std::env::current_exe()?.ends_with("client.exe") {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        writeln!(io::stdout(), "\nudp {}", socket.local_addr()?)?;
        return io::stdin().read_exact(&mut [0]);
    }
    let (_workspace, mut clients) =
        bench::spawn_pair(&["udp_recheck_applies_current_rules_for_the_actual_executable".into()])?;
    let before = direct_rules()?;
    let rule = AppRule::from(clients[0].0.clone());
    let build = |rule| {
        Rules::with_auth(
            vec![rule],
            Mode::Socks5,
            Mode::Socks5.default_server(),
            None,
        )
    };
    let after = build(rule.clone())?;
    let mut excluded = rule;
    excluded
        .filter
        .addresses
        .push("198.51.100.2".parse().unwrap());
    let filtered = build(excluded)?;
    for (index, (_, child)) in clients.iter_mut().enumerate() {
        let line = BufReader::new(child.stdout.as_mut().unwrap())
            .lines()
            .find_map(|s| s.ok()?.strip_prefix("udp ").map(str::to_owned))
            .unwrap();
        let f = packet(line.parse().unwrap());
        for (current, proxy) in [(&after, index == 0), (&filtered, false)] {
            let owners = Owners::default();
            let b = binding(&owners, f, &before);
            assert_eq!(b.pid, child.id());
            assert!(b.grant.is_none());
            owners.sent_direct(f, &b, SEND);
            owners.observe(&system(f));
            let next = binding(&owners, f, current);
            assert!(!next.socket_event);
            assert_eq!(next.grant.is_some(), proxy);
        }
        child.stdin.take().unwrap().write_all(&[1])?;
        assert!(child.wait()?.success());
    }
    Ok(())
}
