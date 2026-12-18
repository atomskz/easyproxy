//! Ephemeral CA, proxy key and trust anchors. Never install a certificate.
use super::*;
use crate::{socks::Credentials, tunnel::Mode};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, date_time_ymd};
use rustls::{ServerConfig, SupportedProtocolVersion, pki_types::PrivatePkcs8KeyDer, version};
use std::time::Duration;
use tokio::{io::AsyncReadExt, net::TcpListener};
use tokio_rustls::TlsAcceptor;

const HOST: &str = "proxy.example.test";
const DEST: &str = "[2001:db8::1]:8080";
const REQUEST: &[u8] = b"CONNECT [2001:db8::1]:8080 HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\nProxy-Authorization: Basic dGVzdDpvbmx5\r\n\r\n";

fn credentials() -> Credentials {
    Credentials {
        username: "test".into(),
        password: "only".into(),
    }
}

fn fixture(
    version: &'static SupportedProtocolVersion,
    validity: (i32, i32),
) -> (RootCertStore, Arc<ServerConfig>) {
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "Temporary test CA");
    let signing = KeyPair::generate().unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(ca.self_signed(&signing).unwrap().der().clone())
        .unwrap();
    let mut params =
        CertificateParams::new(vec![HOST.into(), "127.0.0.1".into(), "::1".into()]).unwrap();
    params.not_before = date_time_ymd(validity.0, 1, 1);
    params.not_after = date_time_ymd(validity.1, 1, 1);
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &Issuer::new(ca, signing)).unwrap();
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[version])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    (roots, Arc::new(config))
}

pub(crate) fn pair() -> (Proxy, Arc<ServerConfig>) {
    let (roots, config) = fixture(&version::TLS13, (2000, 2100));
    (
        Proxy::with_roots(&Endpoint::new(HOST, 443).unwrap(), roots).unwrap(),
        config,
    )
}

#[tokio::test]
async fn authenticated_connect_ipv4_ipv6_and_dns_with_sni() -> io::Result<()> {
    for version in [&version::TLS12, &version::TLS13] {
        let (roots, config) = fixture(version, (2000, 2100));
        for host in [HOST, "127.0.0.1", "::1"] {
            let listener = TcpListener::bind(if host == "::1" {
                "[::1]:0"
            } else {
                "127.0.0.1:0"
            })
            .await?;
            let address = listener.local_addr()?;
            let name = Endpoint::new(host, address.port())?;
            let resolved = crate::tunnel::Resolved::new(&name, address)?;
            let proxy = Proxy::with_roots(&resolved.endpoint()?, roots.clone())?;
            let acceptor = TlsAcceptor::from(config.clone());
            let mock = tokio::spawn(async move {
                let mut stream = acceptor.accept(listener.accept().await?.0).await?;
                let state = stream.get_ref().1;
                assert_eq!(state.server_name(), (host == HOST).then_some(HOST));
                assert_eq!(state.protocol_version(), Some(version.version));
                assert_eq!(state.alpn_protocol(), Some(b"http/1.1".as_slice()));
                let mut header = vec![0; REQUEST.len()];
                stream.read_exact(&mut header).await?;
                assert!(header == REQUEST);
                for part in [
                    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.".as_slice(),
                    b"1 200 OK\r\n\r",
                    b"\nearly",
                ] {
                    stream.write_all(part).await?;
                    stream.flush().await?;
                }
                let mut data = vec![];
                stream.read_to_end(&mut data).await?;
                assert_eq!(data, b"request");
                stream.write_all(b"response").await?;
                stream.shutdown().await
            });
            let socket = TcpStream::connect(resolved.address).await?;
            let mut stream = proxy
                .establish(socket, DEST.parse().unwrap(), Some(&credentials()))
                .await?;
            stream.write_all(b"request").await?;
            stream.shutdown().await?;
            let mut data = vec![];
            stream.read_to_end(&mut data).await?;
            assert_eq!(data, b"earlyresponse");
            mock.await??;
        }
    }
    Ok(())
}

#[tokio::test]
async fn certificate_failures_stop_before_connect() -> io::Result<()> {
    for (name, validity, trusted, expected) in [
        ("other.example.test", (2000, 2100), true, "does not match"),
        ("127.0.0.2", (2000, 2100), true, "does not match"),
        ("::2", (2000, 2100), true, "does not match"),
        (HOST, (2000, 2001), true, "expired"),
        (HOST, (2099, 2100), true, "not yet valid"),
        (HOST, (2000, 2100), false, "Untrusted"),
    ] {
        let (roots, config) = fixture(&version::TLS13, validity);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mock = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            assert!(TlsAcceptor::from(config).accept(socket).await.is_err());
        });
        let endpoint = Endpoint::new(name, address.port())?;
        let proxy = if trusted {
            Proxy::with_roots(&endpoint, roots)?
        } else {
            Proxy::new(&endpoint)?
        };
        let socket = TcpStream::connect(address).await?;
        let error = proxy
            .establish(socket, DEST.parse().unwrap(), Some(&credentials()))
            .await
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
        assert!(!error.to_string().contains(name));
        mock.await?;
    }
    Ok(())
}

#[tokio::test]
async fn auth_and_policy_denial_do_not_echo_response_text() -> io::Result<()> {
    for (status, kind) in [
        (407, io::ErrorKind::PermissionDenied),
        (403, io::ErrorKind::ConnectionRefused),
    ] {
        let (client, config) = pair();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mock = tokio::spawn(async move {
            let mut s = TlsAcceptor::from(config)
                .accept(listener.accept().await?.0)
                .await?;
            let mut header = vec![0; REQUEST.len()];
            s.read_exact(&mut header).await?;
            assert!(header == REQUEST);
            s.write_all(format!("HTTP/1.1 {status} private-data\r\nX: secret\r\n\r\n").as_bytes())
                .await?;
            s.flush().await
        });
        let error = client
            .establish(
                TcpStream::connect(address).await?,
                DEST.parse().unwrap(),
                Some(&credentials()),
            )
            .await
            .unwrap_err();
        assert_eq!(error.kind(), kind);
        let message = error.to_string();
        assert!(message.contains(&status.to_string()));
        assert!(!message.contains("private") && !message.contains("secret"));
        mock.await??;
    }
    Ok(())
}

#[tokio::test]
async fn plaintext_and_stalled_servers_never_receive_credentials_or_retry() -> io::Result<()> {
    for stall in [false, true] {
        let (client, _) = pair();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mock = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let mut wire = vec![0; 4096];
            let n = socket.read(&mut wire).await?;
            wire.truncate(n);
            assert_eq!(wire.first(), Some(&0x16));
            if !stall {
                socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
            }
            socket.read_to_end(&mut wire).await?;
            for forbidden in [
                b"CONNECT ".as_slice(),
                b"Proxy-Authorization",
                b"dGVzdDpvbmx5",
            ] {
                assert!(!wire.windows(forbidden.len()).any(|w| w == forbidden));
            }
            assert!(
                timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err()
            );
            Ok::<_, io::Error>(())
        });
        let error = client
            .establish(
                TcpStream::connect(address).await?,
                DEST.parse().unwrap(),
                Some(&credentials()),
            )
            .await
            .unwrap_err();
        assert_eq!(error.kind() == io::ErrorKind::TimedOut, stall);
        assert!(error.to_string().contains("TLS"));
        timeout(Duration::from_secs(2), mock).await???;
    }
    Ok(())
}

#[test]
fn raw_tcp_handshake_rejects_https_without_writing() -> io::Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let mut socket = crate::tunnel::dial(listener.local_addr()?)?;
    assert!(
        crate::tunnel::establish_with(
            &mut socket,
            Mode::Https,
            DEST.parse().unwrap(),
            Some(&credentials())
        )
        .is_err()
    );
    drop(socket);
    assert_eq!(std::io::Read::read(&mut listener.accept()?.0, &mut [0])?, 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_tunnels_close_and_reopen_under_backpressure() -> io::Result<()> {
    const COUNT: usize = 64;
    let (client, config) = pair();
    let proxy = Arc::new(client);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(config);
    let server = tokio::spawn(async move {
        let mut jobs = tokio::task::JoinSet::new();
        for _ in 0..COUNT * 2 {
            let (socket, _) = listener.accept().await?;
            let tls = acceptor.clone();
            jobs.spawn(async move {
                let mut stream = tls.accept(socket).await?;
                let request = Mode::Https.request(DEST.parse().unwrap());
                let mut header = vec![0; request.len()];
                stream.read_exact(&mut header).await?;
                assert_eq!(header, request);
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
                stream.flush().await?;
                let mut buf = [0; 4093];
                loop {
                    let n = stream.read(&mut buf).await?;
                    if n == 0 {
                        return stream.shutdown().await;
                    }
                    stream.write_all(&buf[..n]).await?;
                    stream.flush().await?;
                }
            });
        }
        while let Some(done) = jobs.join_next().await {
            done??;
        }
        Ok::<_, io::Error>(())
    });
    timeout(Duration::from_secs(30), async {
        for _ in 0..2 {
            let mut jobs = tokio::task::JoinSet::new();
            let ready = Arc::new(tokio::sync::Barrier::new(COUNT));
            for i in 0..COUNT {
                let proxy = proxy.clone();
                let ready = ready.clone();
                jobs.spawn(async move {
                    let socket = TcpStream::connect(address).await?;
                    let stream = proxy.establish(socket, DEST.parse().unwrap(), None).await?;
                    ready.wait().await;
                    let data = vec![i as u8; 256 * 1024];
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    let mut received = Vec::new();
                    tokio::try_join!(
                        async {
                            writer.write_all(&data).await?;
                            writer.shutdown().await
                        },
                        reader.read_to_end(&mut received)
                    )?;
                    assert!(received == data);
                    Ok::<_, io::Error>(())
                });
            }
            while let Some(done) = jobs.join_next().await {
                done??;
            }
        }
        server.await?
    })
    .await?
}
