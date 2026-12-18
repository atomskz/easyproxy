//! Explicit opt-in integration test of the window's real UAC and IPC path.
//! --with-driver uses two idle ports. --with-service uses the installed
//! service's regular capture, selecting only the test build's executables.
use easyproxy::ipc::{self, Command, Controller, Event};
use easyproxy::{
    divert::route::TestScope,
    filter::{AppRule, FilterMode},
    tunnel::Mode,
};
use std::io::{Read, Write};
use std::{
    env,
    net::{TcpListener, UdpSocket},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match env::args().nth(1).as_deref() {
        Some("--direct-client") => easyproxy::tcp_test::client(true)?,
        Some("--service-traffic") => traffic()?,
        Some("--https-service") => https_service()?,
        Some("--outdated-service") => {
            use ipc::service::{self, State};
            assert_eq!(service::status()?, State::UpdateRequired);
            for automatic in [false, true] {
                assert_eq!(
                    service::connect(automatic).unwrap_err().to_string(),
                    service::UPDATE_REQUIRED
                );
            }
            println!(
                "PASS incompatible service detected before connecting or requesting elevation"
            );
        }
        Some("--without-service") => {
            assert_eq!(ipc::service::status()?, ipc::service::State::Missing);
            assert!(ipc::service::connect(false)?.is_none());
            let session = Controller::spawn(
                Command::Start(
                    Mode::Socks5,
                    Mode::Socks5.default_server().into(),
                    vec![PathBuf::from(env!("CARGO_BIN_EXE_easyproxy")).into()],
                    None,
                ),
                true,
            );
            assert!(
                matches!(session.events.recv_timeout(Duration::from_secs(5))?,
                Event::Failed(s) if s == ipc::service::REQUIRED)
            );
            println!("PASS automatic start without service refuses elevation");
        }
        Some("--worker") => {
            let parent = env::args().nth(2).unwrap().parse()?;
            let tcp = TcpListener::bind("0.0.0.0:0")?;
            let udp = UdpSocket::bind("0.0.0.0:0")?;
            ipc::worker(
                parent,
                Some(TestScope {
                    tcp_ports: &[tcp.local_addr()?.port()],
                    udp_ports: &[udp.local_addr()?.port()],
                    dest: "192.0.2.1:80".parse()?,
                    tcp_audit: Arc::new(|_, _, _| {}),
                    udp_audit: Arc::new(|_, _, _| {}),
                }),
            )?;
        }
        Some(test @ ("--with-driver" | "--with-service")) => {
            if test == "--with-service" {
                assert_eq!(
                    // SAFETY: IsUserAnAdmin queries the calling thread without pointer arguments.
                    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() },
                    0,
                    "run this test without elevation"
                );
                println!("Desktop client is not elevated");
            } else if ipc::service::status()? != ipc::service::State::Missing {
                return Err("Service installed. Use --with-service instead.".into());
            }
            let paths = [
                PathBuf::from(env!("CARGO_BIN_EXE_easyproxy")),
                PathBuf::from(env!("CARGO_BIN_EXE_easyproxy-gui")),
            ];
            // Exercise the same DPAPI payload that the UI sends over the pipe.
            // Keep the listener alive for the process identity check on Update.
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let endpoint = listener.local_addr()?;
            let server = listener.try_clone()?;
            let fixture = std::thread::spawn(move || -> std::io::Result<()> {
                let (mut client, _) = server.accept()?;
                client.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut hello = [0; 3];
                client.read_exact(&mut hello)?;
                assert_eq!(hello, [5, 1, 2]);
                client.write_all(&[5, 2])?;
                let mut frame = [0; 11];
                client.read_exact(&mut frame)?;
                assert_eq!(&frame, b"\x01\x04test\x04only");
                client.write_all(&[1, 0])?;
                let mut cmd = [0; 10];
                client.read_exact(&mut cmd)?;
                assert_eq!(&cmd[..4], &[5, 3, 0, 1]);
                let relay = UdpSocket::bind("127.0.0.1:0")?;
                let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
                reply.extend(relay.local_addr()?.port().to_be_bytes());
                client.write_all(&reply)
            });
            let c = easyproxy::socks::Credentials {
                username: "test".into(),
                password: "only".into(),
            };
            let locked = ipc::vault::Locked::seal(&c, Mode::Socks5, endpoint)?;
            let mut first = AppRule::from(paths[0].clone());
            first.filter.bypass_private = true;
            first.filter.addresses.push("2001:db8::/32".parse()?);
            let session = Controller::spawn(
                Command::Start(
                    Mode::Socks5,
                    endpoint.into(),
                    vec![first.clone()],
                    Some(locked),
                ),
                test == "--with-service",
            );
            let next = || -> Result<Event, Box<dyn std::error::Error>> {
                match session.events.recv_timeout(Duration::from_secs(60))? {
                    Event::Failed(reason) => Err(reason.into()),
                    event => Ok(event),
                }
            };
            let response = || loop {
                match next()? {
                    Event::Sample(_) => continue,
                    reply => return Ok::<_, Box<dyn std::error::Error>>(reply),
                }
            };
            assert!(matches!(response()?, Event::Applied(s) if s.apps.len()==1));
            assert!(
                matches!(next()?, Event::Sample(s) if s.apps.len()==1 && s.apps[0].path==paths[0]
                    && s.active_tcp == 0 && s.active_udp == 0)
            );
            fixture.join().unwrap()?;
            if test == "--with-service" {
                assert!(
                    ipc::service::connect(true).is_err(),
                    "second controller should be refused"
                );
                session
                    .commands
                    .send(Command::Update(vec![env::current_exe()?.into()]))?;
                assert!(matches!(response()?, Event::Rejected(_)));
                println!("PASS rejected concurrent controller and client self-rule");
            }
            session.commands.send(Command::Update(vec![]))?;
            assert!(matches!(response()?, Event::Applied(s) if s.apps.len() == 1));
            session.commands.send(Command::Update(vec![first]))?;
            assert!(
                matches!(response()?, Event::Applied(s) if s.apps.len() == 1 && s.apps[0].path == paths[0])
            );
            session.commands.send(Command::Update(vec![
                PathBuf::from("a".repeat(512 * 1024)).into(),
            ]))?;
            assert!(matches!(response()?, Event::Rejected(_)));
            let mut second = AppRule::from(paths[1].clone());
            second.filter.mode = FilterMode::Include;
            session
                .commands
                .send(Command::Update(vec![second.clone()]))?;
            assert!(
                matches!(response()?, Event::Rejected(err) if err.contains("at least one address"))
            );
            second.filter.addresses.push("192.0.2.0/24".parse()?);
            session.commands.send(Command::Update(vec![second]))?;
            // The active rule comes first, followed by the retired app's meter.
            let Event::Applied(s) = response()? else {
                return Err("expected filtered update to succeed".into());
            };
            assert_eq!(s.apps.len(), 2);
            assert_eq!(s.apps[0].path, paths[1]);
            assert_eq!(s.apps[1].path, paths[0]);
            session.commands.send(Command::Stop)?;
            assert!(
                matches!(response()?, Event::Stopped(s) if s.diagnostics.errors()==0 && s.apps.len()==2 && s.active_tcp==0 && s.active_udp==0)
            );
            println!(
                "PASS GUI IPC: DPAPI / SOCKS5 authentication / Start / Poll / empty filters rejected / filtered Update / Stop"
            );
        }
        _ => println!(
            "GUI session test skipped. To request UAC use --test gui-session -- --with-driver"
        ),
    }
    Ok(())
}
// Exercise the installed service's real TLS preflight without putting any
// temporary certificates in Windows or allowing a routing session to start.
fn https_service() -> Result<(), Box<dyn std::error::Error>> {
    use easyproxy::{proxy::Endpoint, tunnel::Resolved};
    use tokio_rustls::rustls::{
        self, ServerConfig, ServerConnection, pki_types::PrivatePkcs8KeyDer,
    };
    const HOST: &str = "proxy.example.test";
    let proxy = TcpListener::bind("127.0.0.1:0")?;
    let address = proxy.local_addr()?;
    let endpoint = Endpoint::new(HOST, address.port())?;
    let cert = rcgen::generate_simple_self_signed(vec![HOST.into()])?;
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )?;
    let fixture = std::thread::spawn(move || -> std::io::Result<()> {
        let (mut socket, _) = proxy.accept()?;
        socket.set_read_timeout(Some(Duration::from_secs(8)))?;
        let mut connection = ServerConnection::new(Arc::new(config)).unwrap();
        assert!(connection.complete_io(&mut socket).is_err());
        assert_eq!(connection.server_name(), Some(HOST));
        Ok(())
    });
    let login = ipc::vault::Locked::seal(
        &easyproxy::socks::Credentials {
            username: "test".into(),
            password: "example-secret".into(),
        },
        Mode::Https,
        &endpoint,
    )?;
    let session = Controller::spawn(
        Command::Start(
            Mode::Https,
            Resolved::new(&endpoint, address)?,
            vec![PathBuf::from("easyproxy-test-client.exe").into()],
            Some(login),
        ),
        true,
    );
    match session.events.recv_timeout(Duration::from_secs(15))? {
        Event::Failed(reason) if reason == "Untrusted proxy certificate" => {}
        Event::Failed(reason) => return Err(reason.into()),
        _ => return Err("untrusted proxy accepted".into()),
    }
    fixture.join().unwrap()?;
    println!("PASS service HTTPS preflight preserved SNI and rejected a temporary certificate");
    Ok(())
}

fn traffic() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::{Command as Process, Stdio};
    // SAFETY: IsUserAnAdmin queries the calling thread without pointer arguments.
    assert_eq!(unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() }, 0);
    let path = PathBuf::from(env!("CARGO_BIN_EXE_easyproxy"));
    let session = Controller::spawn(
        Command::Start(
            Mode::Socks5,
            Mode::Socks5.default_server().into(),
            vec![path.clone().into()],
            None,
        ),
        true,
    );
    let next = || -> Result<Event, Box<dyn std::error::Error>> {
        loop {
            match session.events.recv_timeout(Duration::from_secs(30))? {
                Event::Sample(_) => continue,
                Event::Failed(s) | Event::Rejected(s) => return Err(s.into()),
                e => return Ok(e),
            }
        }
    };
    assert!(matches!(next()?, Event::Applied(_)));
    for (binary, arg) in [
        (path, "__route-client"),
        (env::current_exe()?, "--direct-client"),
    ] {
        let mut child = Process::new(binary)
            .arg(arg)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut out = child.stdout.take().unwrap();
        let mut ports = [0u8; 6];
        out.read_exact(&mut ports)?;
        child.stdin.take().unwrap().write_all(&[1, 1])?;
        let mut result = [0u8; 132];
        out.read_exact(&mut result)?;
        assert!(child.wait()?.success());
        assert!(
            result.as_chunks::<33>().0.iter().all(|s| s[0] == 1),
            "invalid HTTP or DNS response"
        );
        println!("{arg}: TCP 2/2 UDP 2/2");
    }
    session.commands.send(Command::Stop)?;
    let Event::Stopped(s) = next()? else {
        return Err("service did not stop".into());
    };
    assert_eq!(s.apps.len(), 1);
    let app = &s.apps[0];
    println!(
        "Proxied payload rx={} tx={} expected_tx=232",
        app.rx, app.tx
    );
    assert_eq!(app.tx, 232);
    assert!(app.rx > 0);
    println!("PASS non-elevated TCP and UDP via service; control app excluded");
    Ok(())
}
