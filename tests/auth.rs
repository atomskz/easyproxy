//! Loopback fixtures with disposable credentials. No installed proxy needed.
use easyproxy::{
    socks::{Association, Credentials},
    tunnel::{self, Mode},
};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    thread,
    time::Duration,
};

fn auth() -> Credentials {
    Credentials {
        username: "user".into(),
        password: "pass".into(),
    }
}
fn expect(stream: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    let mut buf = vec![0; data.len()];
    stream.read_exact(&mut buf)?;
    assert_eq!(buf, data);
    Ok(())
}
fn fixture(
    f: impl FnOnce(&mut TcpStream) -> io::Result<()> + Send + 'static,
    client: impl FnOnce(std::net::SocketAddr) -> io::Result<()>,
) -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let server = listener.local_addr()?;
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        f(&mut socket)
    });
    let result = client(server);
    worker.join().unwrap()?;
    result
}
fn password(s: &mut TcpStream) -> io::Result<()> {
    expect(s, &[5, 1, 2])?;
    s.write_all(&[5, 2])?;
    expect(s, b"\x01\x04user\x04pass")
}

#[test]
fn socks_credentials_for_connect_and_udp_associate() -> io::Result<()> {
    fixture(
        |s| {
            password(s)?;
            s.write_all(&[1, 0])?;
            expect(s, &[5, 1, 0, 1, 192, 0, 2, 1, 0, 80])?;
            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
        },
        |server| {
            tunnel::establish_with(
                &mut tunnel::dial(server)?,
                Mode::Socks5,
                "192.0.2.1:80".parse().unwrap(),
                Some(&auth()),
            )?;
            Ok(())
        },
    )?;
    fixture(
        |s| {
            password(s)?;
            s.write_all(&[1, 0])?;
            expect(s, &[5, 3, 0, 1, 127, 0, 0, 1])?;
            let mut port = [0; 2];
            s.read_exact(&mut port)?;
            let udp = UdpSocket::bind("127.0.0.1:0")?;
            udp.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
            reply.extend(udp.local_addr()?.port().to_be_bytes());
            s.write_all(&reply)?;
            let mut data = [0; 128];
            let (n, from) = udp.recv_from(&mut data)?;
            assert_eq!(&data[10..n], b"ping");
            udp.send_to(&data[..n], from)?;
            assert_eq!(s.read(&mut [0])?, 0);
            Ok(())
        },
        |server| {
            let assoc = Association::open_with(server, Some(&auth()))?;
            assoc.request("192.0.2.1:53".parse().unwrap(), b"ping", |r| r == b"ping")?;
            Ok(())
        },
    )
}
#[test]
fn socks_rejects_bad_password_and_no_auth_downgrade() -> io::Result<()> {
    for downgrade in [false, true] {
        fixture(
            move |s| {
                if downgrade {
                    expect(s, &[5, 1, 2])?;
                    s.write_all(&[5, 0])?;
                } else {
                    password(s)?;
                    s.write_all(&[1, 1])?;
                }
                assert_eq!(s.read(&mut [0])?, 0);
                Ok(())
            },
            |server| {
                assert!(
                    matches!(Association::open_with(server,Some(&auth())),Err(e) if e.kind()==io::ErrorKind::PermissionDenied)
                );
                Ok(())
            },
        )?;
    }
    Ok(())
}
#[test]
fn http_connect_basic_and_denial() -> io::Result<()> {
    for denied in [true, false] {
        fixture(
            move |s| {
                expect(s,b"CONNECT 192.0.2.1:80 HTTP/1.1\r\nHost: 192.0.2.1:80\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n")?;
                if denied {
                    s.write_all(b"HTTP/1.1 407 Denied\r\n\r\n")
                } else {
                    s.write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                }
            },
            |server| {
                let result = tunnel::establish_with(
                    &mut tunnel::dial(server)?,
                    Mode::Http,
                    "192.0.2.1:80".parse().unwrap(),
                    Some(&auth()),
                );
                if denied {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                } else {
                    result?;
                }
                Ok(())
            },
        )?;
    }
    Ok(())
}
#[test]
fn invalid_logins_are_rejected() {
    let mut c = auth();
    c.username = "a:b".into();
    assert!(c.validate(true).is_err());
    c.username = "ю".repeat(128);
    assert!(c.validate(false).is_err());
    c.password.clear();
    assert!(c.validate(false).is_err());
}
