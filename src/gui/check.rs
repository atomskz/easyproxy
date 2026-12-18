//! Run the explicit connectivity check independently of profile persistence.
use easyproxy::{ipc::vault::Locked, proxy::Endpoint, tunnel::Mode};
use std::net::SocketAddr;

pub fn probe(mode: Mode, endpoint: Endpoint, locked: Option<Locked>) -> Result<String, String> {
    use easyproxy::{socks::Association, tunnel};
    let auth = locked
        .map(|a| a.open(mode, &endpoint))
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut stream =
        tunnel::dial_endpoint(&endpoint).map_err(|e| format!("Прокси недоступен. {e}"))?;
    let server = stream.peer_addr().map_err(|e| e.to_string())?;
    // A remote proxy cannot reach a listener on the client's loopback.
    // Only the explicit Check button requests this external CONNECT.
    let local;
    let dest = if server.ip().is_loopback() {
        local = std::net::TcpListener::bind(SocketAddr::new(server.ip(), 0))
            .map_err(|e| e.to_string())?;
        local.local_addr().map_err(|e| e.to_string())?
    } else {
        SocketAddr::from(([1, 1, 1, 1], 443))
    };
    if mode == Mode::Https {
        tunnel::tls::check(stream, &endpoint, dest, auth.as_ref())
            .map_err(|e| format!("CONNECT · {e}"))?;
        return Ok("TLS и CONNECT приняты  ·  UDP через прокси блокируется".into());
    }
    let tcp = tunnel::establish_with(&mut stream, mode, dest, auth.as_ref())
        .map_err(|e| format!("CONNECT · {e}"));
    drop(stream);
    if mode == Mode::Http {
        tcp?;
        return Ok("TCP CONNECT принят  ·  UDP через прокси блокируется".into());
    }
    let udp = Association::open_with(server, auth.as_ref());
    match (tcp, udp) {
        (Ok(_), Ok(_)) => Ok("TCP CONNECT и UDP ASSOCIATE приняты".into()),
        (Err(e), Ok(_)) => Err(format!("UDP разрешён. {e}")),
        (Ok(_), Err(e)) => Err(format!("TCP принят. UDP · {e}")),
        (Err(e), Err(_)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Write};
    #[test]
    fn https_check_rejects_plain_http_without_sending_a_login() -> io::Result<()> {
        use std::{io::Read, net::TcpListener, thread, time::Duration};
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let endpoint = Endpoint::Ip(listener.local_addr()?);
        let login = Locked::seal(
            &easyproxy::socks::Credentials {
                username: "test".into(),
                password: "only".into(),
            },
            Mode::Https,
            &endpoint,
        )?;
        let mock = thread::spawn(move || -> io::Result<()> {
            let (mut s, _) = listener.accept()?;
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut hello = [0; 4096];
            assert!(s.read(&mut hello)? > 0);
            assert_eq!(hello[0], 0x16);
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
            let mut tail = vec![];
            s.read_to_end(&mut tail)?;
            assert!(!tail.windows(7).any(|w| w == b"CONNECT"));
            Ok(())
        });
        let error = probe(Mode::Https, endpoint, Some(login)).unwrap_err();
        assert!(error.contains("TLS handshake failed"));
        assert!(!error.contains("only"));
        mock.join().unwrap()
    }

    #[test]
    #[ignore = "requires a non-loopback IPv4 interface"]
    fn non_loopback_connect_and_udp_round_trip() -> io::Result<()> {
        use easyproxy::socks::Association;
        use std::{
            io::Read,
            net::{TcpListener, UdpSocket},
            thread,
            time::Duration,
        };

        // Select the interface without sending a datagram. Both endpoints
        // run on this machine and the mock never forwards a CONNECT request.
        let route = UdpSocket::bind("0.0.0.0:0")?;
        route.connect("192.0.2.1:9")?;
        let ip = route.local_addr()?.ip();
        assert!(!ip.is_loopback());
        let proxy = TcpListener::bind((ip, 0))?;
        let server = proxy.local_addr()?;
        let udp = UdpSocket::bind((ip, 0))?;
        let timeout = Some(Duration::from_secs(5));
        udp.set_read_timeout(timeout)?;
        let mock = thread::spawn(move || -> io::Result<()> {
            let accept = || -> io::Result<_> {
                let (stream, peer) = proxy.accept()?;
                assert_eq!(peer.ip(), ip);
                stream.set_read_timeout(timeout)?;
                Ok(stream)
            };
            let mut http = accept()?;
            let expected = b"CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n";
            let mut header = vec![0; expected.len()];
            http.read_exact(&mut header)?;
            assert_eq!(header, expected);
            http.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
            for (command, echo) in [(1, false), (3, false), (3, true)] {
                let mut stream = accept()?;
                let mut hello = [0; 3];
                stream.read_exact(&mut hello)?;
                assert_eq!(hello, [5, 1, 0]);
                stream.write_all(&[5, 0])?;
                let mut request = [0; 10];
                stream.read_exact(&mut request)?;
                if command == 1 {
                    assert_eq!(request, [5, 1, 0, 1, 1, 1, 1, 1, 1, 187]);
                } else {
                    assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
                }
                let [hi, lo] = udp.local_addr()?.port().to_be_bytes();
                stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, hi, lo])?;
                if echo {
                    let mut packet = [0; 128];
                    let (len, peer) = udp.recv_from(&mut packet)?;
                    assert_eq!(peer.ip(), ip);
                    assert_eq!(
                        &packet[..len],
                        b"\x00\x00\x00\x01\xc0\x00\x02\x02\x23\x28ping"
                    );
                    udp.send_to(&packet[..len], peer)?;
                    assert_eq!(stream.read(&mut [0])?, 0);
                }
            }
            Ok(())
        });
        for mode in [Mode::Http, Mode::Socks5] {
            probe(mode, Endpoint::Ip(server), None).map_err(io::Error::other)?;
        }
        let assoc = Association::open(server)?;
        assoc.request("192.0.2.2:9000".parse().unwrap(), b"ping", |body| {
            body == b"ping"
        })?;
        drop(assoc);
        mock.join().unwrap()
    }
}
