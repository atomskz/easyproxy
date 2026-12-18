use super::*;

#[test]
fn diagnostic_totals_separate_owner_failures_and_count_limits_once() {
    let tcp = tcp::Stats::default();
    let udp = udp::Counters::default();
    for reason in [
        Cause::Idle,
        Cause::Idle,
        Cause::Reset,
        Cause::Capacity,
        Cause::QueueFull,
        Cause::OwnerMissing,
    ] {
        tcp.causes.record(reason);
    }
    for reason in [
        Cause::Handshake,
        Cause::Stale,
        Cause::Capacity,
        Cause::QueueClosed,
        Cause::OwnerMismatch,
        Cause::SocketChanged,
    ] {
        udp.causes.record(reason);
    }
    tcp.selected.store(12, Ordering::Relaxed);
    tcp.tunnels.store(9, Ordering::Relaxed);
    tcp.stale_syn_dropped.store(1, Ordering::Relaxed);
    tcp.stale_syn_repeats.store(3, Ordering::Relaxed);
    udp.blocked.store(10, Ordering::Relaxed);
    udp.attempts.store(4, Ordering::Relaxed);
    udp.opens.store(3, Ordering::Relaxed);
    let d = Diagnostics::sample(&tcp, &udp);
    assert_eq!((d.tcp_attempts, d.tcp_connected), (12, 9));
    assert_eq!((d.stale_syn_dropped, d.stale_syn_repeats), (1, 3));
    assert_eq!((d.udp_attempts, d.udp_opened), (4, 3));
    assert_eq!((d.tcp_errors, d.udp_errors, d.errors()), (5, 4, 9));
    assert_eq!((d.tcp_limited, d.udp_limited), (1, 1));
    assert_eq!((d.unknown, d.blocked), (3, 10));
    assert_eq!((d.tcp[Cause::Idle], d.udp[Cause::Stale]), (2, 1));
    assert_eq!(Diagnostics::sample(&tcp, &udp).errors(), 9);
}

#[test]
fn idle_timeouts_keep_their_raw_total_without_raising_a_routing_error() {
    let tcp = tcp::Stats::default();
    let udp = udp::Counters::default();
    for _ in 0..78 {
        tcp.causes.record(Cause::Idle);
    }
    let d = Diagnostics::sample(&tcp, &udp);
    assert_eq!(
        (d.errors(), d.idle_timeouts(), d.routing_errors()),
        (78, 78, 0)
    );
    for reason in [
        Cause::OpeningTimeout,
        Cause::HandshakeTimeout,
        Cause::Timeout,
    ] {
        tcp.causes.record(reason);
    }
    udp.causes.record(Cause::Timeout);
    tcp.causes.record(Cause::OwnerMissing);
    let d = Diagnostics::sample(&tcp, &udp);
    assert_eq!(
        (d.errors(), d.idle_timeouts(), d.routing_errors()),
        (82, 78, 4)
    );
    assert_eq!((d.tcp_routing_errors(), d.udp_errors, d.unknown), (3, 1, 1));
}

#[test]
fn validate_complete_list_before_activation() -> io::Result<()> {
    let app = std::env::current_exe()?.with_file_name("missing.exe");
    let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join("cmd.exe");
    let server = Mode::Socks5.default_server();
    assert!(Rules::new(vec![system.clone(), app], Mode::Socks5, server).is_err());
    assert!(Rules::new(vec![std::env::current_exe()?], Mode::Socks5, server).is_err());
    assert!(Rules::new(vec![], Mode::Socks5, server).is_err());
    for address in ["192.0.2.1:8080", "[2001:db8::1]:1080"] {
        let remote = Rules::new(vec![system.clone()], Mode::Socks5, address.parse().unwrap())?;
        assert!(!remote.local_proxy);
        identity::check_target(&remote)?;
    }
    for address in ["0.0.0.0:80", "[::]:1080", "224.1.1.1:1080", "192.0.2.1:0"] {
        assert!(Rules::new(vec![system.clone()], Mode::Http, address.parse().unwrap()).is_err());
    }
    let rule = Rules::new(vec![system.clone(), system.clone()], Mode::Socks5, server)?;
    assert_eq!(rule.apps.read().unwrap().active.len(), 1);
    assert!(rule.selects(&system));
    assert!(!rule.active());
    rule.activate();
    assert!(rule.active());
    Ok(())
}

#[test]
fn turning_every_rule_off_preserves_session_and_revokes_both_protocols() -> io::Result<()> {
    let app = Path::new("one.exe");
    let build = || {
        Rules::new(
            vec![app.to_owned()],
            Mode::Http,
            Mode::Http.default_server(),
        )
    };
    let live = build()?;
    live.activate();
    let old = live.grant(app).unwrap();
    old.sent(123);
    old.meter.idle_timeouts.store(4, Ordering::Relaxed);
    live.replace_active(&[]);
    assert_eq!(live.traffic().apps[0].idle_timeouts, 4);
    assert!(live.active() && !live.selects(app));
    assert!(!old.valid() && !old.valid_udp());
    let disabled = live.epoch.load(Ordering::Acquire);
    assert!(disabled > 0);
    live.apply(build()?.as_ref());
    let restored = live.grant(app).unwrap();
    assert!(restored.valid_udp() && !old.valid());
    assert!(restored.resumed_at > disabled);
    assert_eq!(live.traffic().apps[0].tx, 123);
    assert_eq!(live.traffic().apps[0].idle_timeouts, 4);
    assert_eq!(build()?.traffic().apps[0].idle_timeouts, 0);
    Ok(())
}

#[test]
fn reconnect_checks_the_original_client_and_current_filter() -> io::Result<()> {
    use crate::{bench, flow::Flow};
    use identity::{TcpTarget, tcp_target};
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{TcpListener, TcpStream},
    };

    // Two copies of this test binary hold real Windows sockets, without
    // WinDivert or administrator rights. Only the owner lookup sees loopback.
    if std::env::current_exe()?.ends_with("client.exe") {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let socket = TcpStream::connect(listener.local_addr()?)?;
        let (_peer, _) = listener.accept()?;
        writeln!(
            io::stdout(),
            "\nflow {} {}",
            socket.local_addr()?,
            socket.peer_addr()?
        )?;
        return io::stdin().read_exact(&mut [0]);
    }
    let (_workspace, mut clients) =
        bench::spawn_pair(&["reconnect_checks_the_original_client".into()])?;
    let mut flows = vec![];
    for (_, child) in &mut clients {
        let line = BufReader::new(child.stdout.as_mut().unwrap())
            .lines()
            .find_map(|s| s.ok()?.strip_prefix("flow ").map(str::to_owned))
            .expect("client did not report its socket");
        let (local, remote) = line.split_once(' ').unwrap();
        flows.push(Flow {
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
        });
    }
    let a = AppRule::from(clients[0].0.clone());
    let build = |rule| Rules::with_auth(vec![rule], Mode::Http, Mode::Http.default_server(), None);
    let live = build(a.clone())?;
    let pid = clients[0].1.id();
    assert!(matches!(
        tcp_target(pid, &live, flows[0]),
        Ok(TcpTarget::Proxy(..))
    ));
    live.replace_active(&[]);
    let direct = |i: usize| {
        let TcpTarget::Direct(owner) = tcp_target(clients[i].1.id(), &live, flows[i]).unwrap()
        else {
            panic!("expected direct connection");
        };
        owner
    };
    let mut first = direct(0);
    let mut second = direct(1);
    let mut stale = direct(0);
    assert!(!first.reconnect(flows[0], &live));
    live.apply(build(a.clone())?.as_ref());
    assert!(!second.reconnect(flows[1], &live));
    assert!(!stale.reconnect(flows[1], &live));
    assert!(first.reconnect(flows[0], &live));
    assert!(matches!(
        tcp_target(pid, &live, flows[0]),
        Ok(TcpTarget::Proxy(..))
    ));
    live.replace_active(&[]);
    let mut bypass = direct(0);
    let mut filtered = a.clone();
    filtered.filter.addresses.push("127.0.0.1".parse().unwrap());
    live.apply(build(filtered)?.as_ref());
    assert!(!bypass.reconnect(flows[0], &live));
    live.apply(build(a)?.as_ref());
    assert!(!bypass.reconnect(flows[0], &live));
    for (_, mut child) in clients {
        child.stdin.take().unwrap().write_all(&[1])?;
        assert!(child.wait()?.success());
    }
    Ok(())
}

#[test]
fn filter_edits_preserve_tcp_and_meters_and_expire_only_changed_udp_grants() -> io::Result<()> {
    let a = AppRule::from(PathBuf::from("a.exe"));
    let b = AppRule::from(PathBuf::from("b.exe"));
    let server = "127.0.0.1:10808".parse().unwrap();
    let build = |rules| Rules::with_auth(rules, Mode::Http, server, None);
    let live = build(vec![a.clone(), b.clone()])?;
    let ip = "192.168.1.1".parse().unwrap();
    let original = live.grant_for(&a.path, ip).unwrap();
    let other = live.grant_for(&b.path, ip).unwrap();
    original.sent(25);
    let mut changed = a.clone();
    changed.filter.bypass_private = true;
    assert!(build(vec![a.clone(), changed.clone()]).is_err());
    let revision = build(vec![changed.clone(), b.clone()])?;
    live.apply(&revision);
    assert!(original.valid() && !original.valid_udp());
    assert!(live.selects(&a.path) && live.grant_for(&a.path, ip).is_none());
    assert!(other.valid_udp() && Arc::ptr_eq(&other, &live.grant_for(&b.path, ip).unwrap()));
    let updated = live
        .grant_for(&a.path, "192.0.2.3".parse().unwrap())
        .unwrap();
    original.sent(2);
    updated.sent(5);
    assert_eq!(live.traffic().apps[0].tx, 32);
    let without_a = build(vec![b])?;
    live.apply(&without_a);
    assert!(!original.valid() && !updated.valid());
    let restored = build(vec![a])?;
    live.apply(&restored);
    assert!(live.grant_for(&changed.path, ip).unwrap().valid_udp());
    assert!(!original.valid() && !updated.valid_udp());
    Ok(())
}

#[test]
fn list_edits_preserve_unaffected_flows_and_never_revive_revoked_grants() -> io::Result<()> {
    let dir = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
    let (a, b) = (dir.join("cmd.exe"), dir.join("notepad.exe"));
    let rules = |paths| Rules::new(paths, Mode::Socks5, Mode::Socks5.default_server());
    let active = rules(vec![a.clone(), b.clone()])?;
    let first = active.grant(&a).unwrap();
    let other = active.grant(&b).unwrap();
    first.received(500);
    first.sent(300);
    let reduced = rules(vec![b.clone()])?;
    active.apply(&reduced);
    assert!(active.grant(&a).is_none());
    assert!(!first.valid());
    assert!(Arc::ptr_eq(&other, &active.grant(&b).unwrap()));
    let restored = rules(vec![a.clone(), b.clone()])?;
    active.apply(&restored);
    let fresh = active.grant(&a).unwrap();
    assert!(fresh.valid() && !first.valid());
    assert!(Arc::ptr_eq(&other, &active.grant(&b).unwrap()));
    fresh.received(7);
    let stats = active.traffic().apps;
    assert_eq!((stats[0].rx, stats[0].tx), (507, 300));
    assert_eq!(stats.len(), 2);
    Ok(())
}

#[test]
fn name_only_matches_across_versions_and_never_partially() -> io::Result<()> {
    let mode = Mode::Socks5;
    let server = mode.default_server();
    let rules = Rules::new(vec!["Discord.exe".into()], mode, server)?;
    let a = rules.grant(Path::new(r"C:\v1\discord.EXE")).unwrap();
    let b = rules.grant(Path::new(r"D:\v2\Discord.exe")).unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    assert!(!rules.selects(Path::new(r"C:\v1\mydiscord.exe")));
    for bad in [
        "sub/app.exe",
        r"..\app.exe",
        "*.exe",
        "a:b.exe",
        "app.exe/",
        "app.dll",
        "a?.exe",
        ".exe",
    ] {
        assert!(Rules::new(vec![bad.into()], mode, server).is_err());
    }
    let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/cmd.exe");
    assert!(Rules::new(vec!["cmd.exe".into(), cmd], mode, server).is_err());
    let own = std::env::current_exe()?.file_name().unwrap().into();
    assert!(Rules::new(vec![own], mode, server).is_err());
    Ok(())
}
#[test]
fn replacing_many_rules_bounds_history_and_keeps_session_totals() -> io::Result<()> {
    let rules = |i| {
        Rules::new(
            vec![format!("app-{i}.exe").into()],
            Mode::Http,
            Mode::Http.default_server(),
        )
    };
    let live = rules(0)?;
    let first = live.grant(Path::new("app-0.exe")).unwrap();
    first.received(90);
    for i in 1..=300 {
        let next = rules(i)?;
        live.apply(&next);
        live.grant(Path::new(&format!("app-{i}.exe")))
            .unwrap()
            .sent(1);
    }
    assert!(!first.valid());
    first.received(10); // Last in-flight bytes from a retired connection.
    let sample = live.traffic();
    assert!(sample.apps.len() <= 129);
    assert_eq!(sample.archived[0], 100);
    assert_eq!(
        sample.archived[1] + sample.apps.iter().map(|t| t.tx).sum::<u64>(),
        300
    );
    drop(first);
    live.apply(rules(301)?.as_ref());
    assert_eq!(live.traffic().archived[0], 100);
    assert_eq!(live.apps.read().unwrap().active.len(), 1);
    Ok(())
}
