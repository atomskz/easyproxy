use super::{sockets::Evidence, *};
use crate::{bench, filter::AppRule, tunnel::Mode};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
};

fn flow() -> Flow {
    Flow {
        local: "192.0.2.1:43000".parse().unwrap(),
        remote: "198.51.100.2:443".parse().unwrap(),
    }
}
fn evidence(pid: u32, at: i64) -> Evidence {
    Evidence {
        pid,
        endpoint: 51,
        timestamp: at - 1,
        closed_at: Some(at),
    }
}

#[test]
fn syn_guard_checks_real_owner_rules_and_live_connection() -> io::Result<()> {
    // Two same-name processes in different folders hold local sockets while
    // we test process identity and the final TCP state check without a driver.
    if std::env::current_exe()?.ends_with("client.exe") {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let socket = TcpStream::connect(listener.local_addr()?)?;
        let (_peer, _) = listener.accept()?;
        writeln!(
            io::stdout(),
            "\ntcp {} {}",
            socket.local_addr()?,
            socket.peer_addr()?
        )?;
        return io::stdin().read_exact(&mut [0]);
    }
    let (_workspace, mut clients) =
        bench::spawn_pair(&["syn_guard_checks_real_owner_rules_and_live_connection".into()])?;
    let mut held = Vec::new();
    for (_, child) in &mut clients {
        let line = BufReader::new(child.stdout.as_mut().unwrap())
            .lines()
            .find_map(|s| s.ok()?.strip_prefix("tcp ").map(str::to_owned))
            .unwrap();
        let (local, remote) = line.split_once(' ').unwrap();
        held.push(Flow {
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
        });
    }
    let make = |rule| {
        Rules::with_auth(
            vec![rule],
            Mode::Socks5,
            Mode::Socks5.default_server(),
            None,
        )
    };
    let mut rule = AppRule::from(clients[0].0.clone());
    let live = make(rule.clone())?;
    rule.filter.addresses.push("198.51.100.2".parse().unwrap());
    let filtered = make(rule)?;
    let named = make(AppRule::from(std::path::PathBuf::from("client.exe")))?;
    let pid = clients[0].1.id();
    let other = clients[1].1.id();
    let hz = frequency();
    let at = counter();
    let event = evidence(pid, at);
    for rules in [&live, &named] {
        assert!(is_stale(rules, flow(), at, 0, hz, || Some(event)));
    }
    for (rules, tuple, epoch, pair) in [
        (&live, flow(), 0, None),
        (
            &live,
            flow(),
            0,
            Some(Evidence {
                closed_at: None,
                ..event
            }),
        ),
        (
            &live,
            flow(),
            0,
            Some(Evidence {
                closed_at: Some(at - 1),
                ..event
            }),
        ),
        (
            &live,
            flow(),
            0,
            Some(Evidence {
                closed_at: Some(i64::MAX),
                ..event
            }),
        ),
        (
            &live,
            flow(),
            0,
            Some(Evidence {
                timestamp: 1,
                ..event
            }),
        ),
        (&live, flow(), 0, Some(evidence(other, at))),
        (&live, flow(), 1, Some(event)),
        (&filtered, flow(), 0, Some(event)),
        (&live, held[0], 0, Some(event)),
    ] {
        assert!(!is_stale(rules, tuple, at, epoch, hz, || pair));
    }
    let mut first = Some(event);
    assert!(!is_stale(&live, flow(), at, 0, hz, || first.take()));
    for (_, mut child) in clients {
        child.stdin.take().unwrap().write_all(&[1])?;
        assert!(child.wait()?.success());
    }
    Ok(())
}
