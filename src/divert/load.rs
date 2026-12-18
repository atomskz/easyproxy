//! Opt-in load test with a loopback-only echo proxy and real Windows clients.
//! The low-priority receiver discards and counts anything bypassing the router.
use super::{
    Api,
    packet_io::{self, Listener},
    route::{Relay, Rules},
};
use crate::tunnel::Mode;
use std::{
    env,
    fs::File,
    io::{self, BufRead, BufReader, Write},
    net::Ipv4Addr,
    process::{self, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::*,
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
        Threading::{GetCurrentProcess, GetProcessTimes},
    },
};

async fn echo(
    mut client: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    mode: Mode,
) -> io::Result<()> {
    let mut buf = vec![0; 65535];
    if mode == Mode::Socks5 {
        client.read_exact(&mut buf[..3]).await?;
        if buf[..3] != [5, 1, 0] {
            return Err(io::Error::other("unexpected greeting"));
        }
        client.write_all(&[5, 0]).await?;
        client.read_exact(&mut buf[..10]).await?;
        match buf[..4] {
            [5, 3, 0, 1] => {
                let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let [a, b] = udp.local_addr()?.port().to_be_bytes();
                client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, a, b]).await?;
                let mut control = [0];
                loop {
                    tokio::select! {
                        _ = client.read(&mut control) => return Ok(()),
                        msg = udp.recv_from(&mut buf) => {
                            let (n,peer) = msg?;
                            udp.send_to(&buf[..n],peer).await?;
                        }
                    }
                }
            }
            [5, 1, 0, 1] => client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).await?,
            _ => return Err(io::Error::other("unexpected SOCKS request")),
        }
    } else {
        for i in 0..1024 {
            buf[i] = client.read_u8().await?;
            if buf[..=i].ends_with(b"\r\n\r\n") {
                break;
            }
        }
        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
        client.flush().await?;
    }
    loop {
        let n = client.read(&mut buf).await?;
        if n == 0 {
            return client.shutdown().await;
        }
        client.write_all(&buf[..n]).await?;
        client.flush().await?;
    }
}

fn cpu_ms() -> io::Result<f64> {
    let [mut start, mut end, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: All four time fields are writable for the current process query.
    if unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut start,
            &mut end,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let ticks = |v: FILETIME| ((v.dwHighDateTime as u64) << 32) | v.dwLowDateTime as u64;
    Ok((ticks(kernel) + ticks(user)) as f64 / 10000.)
}

fn resources() -> io::Result<(u32, f64)> {
    let mut mem = PROCESS_MEMORY_COUNTERS_EX::default();
    let mut info = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: The EX structure has the base prefix. The snapshot is owned until closed.
    unsafe {
        if GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&mut mem as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),
            size_of_val(&mem) as u32,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut ok = Process32FirstW(snap, &mut info);
        while ok != 0 && info.th32ProcessID != process::id() {
            ok = Process32NextW(snap, &mut info);
        }
        CloseHandle(snap);
        if ok == 0 {
            return Err(io::Error::other("missing process"));
        }
    }
    Ok((info.cntThreads, mem.PrivateUsage as f64 / 1048576.))
}

fn numbers<const N: usize>(reader: &mut impl BufRead) -> io::Result<[u64; N]> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    line.split_whitespace()
        .map(str::parse)
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?
        .try_into()
        .map_err(|_| io::Error::other("unexpected client report"))
}

#[derive(Clone, Copy)]
struct Batch {
    tcp: u16,
    udp: u16,
    rounds: u16,
}

impl Batch {
    fn new(tcp: u16, udp: u16, rounds: u16) -> Self {
        Self { tcp, udp, rounds }
    }

    fn exercise(
        self,
        exe: &std::path::Path,
        port: u16,
        relay: &Relay,
        mode: Mode,
        log: &mut File,
    ) -> io::Result<bool> {
        let Self { tcp, udp, rounds } = self;
        let mut child = Command::new(exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let opening = Instant::now();
        for v in [port, tcp, udp, rounds] {
            input.write_all(&v.to_be_bytes())?;
        }
        let [tcp_ok, udp_ok] = numbers(&mut output)?;
        let open_ms = opening.elapsed().as_millis();
        thread::sleep(Duration::from_millis(250));
        // The client has received one echo per established flow and keeps
        // all of them open until we release it for the throughput rounds.
        let counts = || -> io::Result<_> {
            let s = relay.snapshot()?;
            Ok((s.active_tcp, s.active_udp))
        };
        let opened = counts()?;
        let (threads, mb) = resources()?;
        let before = cpu_ms()?;
        thread::sleep(Duration::from_secs(1));
        let idle = cpu_ms()? - before;
        let active = cpu_ms()?;
        let begin = Instant::now();
        input.write_all(&[1])?;
        let [t, u, pt, pu] = numbers(&mut output)?;
        let elapsed = begin.elapsed().as_millis();
        let active = cpu_ms()? - active;
        if !child.wait()?.success() {
            return Err(io::Error::other("load client failed"));
        }
        let closing = Instant::now();
        let mut remaining = counts()?;
        while remaining != (0, 0) && closing.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(25));
            remaining = counts()?;
        }

        writeln!(
            log,
            "  tcp={tcp_ok}/{tcp} udp={udp_ok}/{udp} active={opened:?} remaining={remaining:?} open_ms={open_ms} rounds={rounds} echoes={t}+{u} p95_us={pt}/{pu} elapsed_ms={elapsed} threads={threads} private_mib={mb:.1} idle_cpu_ms={idle:.1} active_cpu_ms={active:.1}"
        )?;
        Ok(opened == (tcp_ok, udp_ok)
            && remaining == (0, 0)
            && tcp_ok == u64::from(tcp).min(super::tcp::MAX_ACTIVE as u64)
            && udp_ok
                == if mode.tcp_only() {
                    0
                } else {
                    u64::from(udp).min(super::udp::MAX_SESSIONS as u64)
                }
            && t == tcp_ok * u64::from(rounds)
            && u == udp_ok * u64::from(rounds))
    }
}

fn run(log: &mut File) -> io::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let exe = env::current_exe()?
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples/load-client.exe");
    let api = Api::load()?;
    let mut passed = true;
    let case = Batch::new;
    for (mode, batches) in [
        (Mode::Socks5, vec![case(32, 32, 12)]),
        (Mode::Socks5, vec![case(64, 64, 12)]),
        (Mode::Socks5, vec![case(0, 64, 240)]),
        (Mode::Socks5, vec![case(64, 0, 120)]),
        (Mode::Socks5, vec![case(96, 96, 12)]),
        (Mode::Socks5, vec![case(128, 128, 12)]),
        (Mode::Socks5, vec![case(256, 256, 12)]),
        (
            Mode::Socks5,
            vec![case(272, 272, 12), case(256, 256, 240), case(256, 256, 240)],
        ),
        (Mode::Http, vec![case(128, 0, 12)]),
        (Mode::Http, vec![case(256, 0, 12); 3]),
        (
            Mode::Https,
            vec![case(128, 4, 12), case(256, 0, 12), case(256, 0, 12)],
        ),
    ] {
        let listener = rt.block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
        let server = listener.local_addr()?;
        let port = server.port();
        let mut rules = Rules::new(vec![exe.clone()], mode, server)?;
        let tls = if mode == Mode::Https {
            let (client, config) = crate::tunnel::tls::tests::pair();
            Arc::get_mut(&mut rules).unwrap().tls = Some(Arc::new(client));
            Some(tokio_rustls::TlsAcceptor::from(config))
        } else {
            None
        };
        let proxy = rt.spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let tls = tls.clone();
                tokio::spawn(async move {
                    client.set_nodelay(true)?;
                    if let Some(tls) = tls {
                        echo(tls.accept(client).await?, mode).await
                    } else {
                        echo(client, mode).await
                    }
                });
            }
        });
        Arc::get_mut(&mut rules).unwrap().load_port = Some(port);
        let filter = format!(
            "({}) or ({})",
            rules.capture_filter("tcp"),
            rules.capture_filter("udp")
        );
        let direct = Arc::new(AtomicU64::new(0));
        let dropped = direct.clone();
        let mut guard = Listener::start(
            packet_io::open(&api, &filter, 0, -500, 0)?,
            true,
            move |_, _| {
                dropped.fetch_add(1, Relaxed);
            },
        )?;
        let relay = Relay::start(rules, None)?;
        writeln!(log, "{mode:?}")?;
        let mut tcp_excess = 0;
        let mut udp_excess = 0;
        let mut expected_blocked = 0;
        let mut bytes = 0;
        for batch in batches {
            passed &= batch.exercise(&exe, port, &relay, mode, log)?;
            let tcp = u64::from(batch.tcp).min(super::tcp::MAX_ACTIVE as u64);
            let udp = if mode.tcp_only() {
                expected_blocked += u64::from(batch.udp);
                0
            } else {
                let accepted = u64::from(batch.udp).min(super::udp::MAX_SESSIONS as u64);
                udp_excess += u64::from(batch.udp) - accepted;
                accepted
            };
            tcp_excess += u64::from(batch.tcp) - tcp;
            bytes += (tcp + udp) * (1 + u64::from(batch.rounds)) * 1024;
            let snap = relay.snapshot()?;
            let d = snap.diagnostics;
            if snap.apps[0].rx != bytes
                || snap.apps[0].tx != bytes
                || d.unknown != 0
                || d.tcp_limited < tcp_excess
                || d.udp_limited != udp_excess
                || d.tcp_errors != d.tcp_limited
                || d.udp_errors != d.udp_limited
            {
                writeln!(
                    log,
                    "  unexpected meter: {snap:?}, expected {bytes} per direction"
                )?;
                passed = false;
            }
        }
        let stopping = Instant::now();
        let (tcp_stats, udp_stats) = relay.finish()?;
        let stop_ms = stopping.elapsed().as_millis();
        guard.finish()?;
        proxy.abort();
        let leaked = direct.load(Relaxed);
        writeln!(
            log,
            "  stop_ms={stop_ms} bypass={leaked}\n  {}\n  {}",
            tcp_stats.summary(),
            udp_stats.summary()
        )?;
        // Windows may retry a refused SYN. Only explicit capacity rejections
        // are expected, and only when the corresponding pool is saturated.
        let tcp_denied = tcp_stats.limited.load(Relaxed);
        let udp_denied = udp_stats.limited.load(Relaxed);
        let (tu, te) = tcp_stats.health();
        let (uu, ue, blocked) = udp_stats.health();
        passed &= leaked == 0
            && tu + uu == 0
            && blocked == expected_blocked
            && tcp_denied >= tcp_excess
            && (tcp_excess != 0 || tcp_denied == 0)
            && udp_denied == udp_excess
            && te == tcp_denied
            && ue == udp_denied;
    }
    if !passed {
        return Err(io::Error::other("unexpected load test results"));
    }
    Ok(())
}

#[test]
#[ignore = "requires elevation and the load-client example, run scripts/load-test.ps1"]
fn relay() -> io::Result<()> {
    let mut log = File::create_new(
        env::current_exe()?.with_file_name(format!("load-{}.txt", process::id())),
    )?;
    let result = run(&mut log);
    writeln!(log, "{result:?}")?;
    result
}
