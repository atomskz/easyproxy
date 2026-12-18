//! Drive both TCP endpoints without a driver. The local proxy will not send
//! the main response until the simulated application has closed its write half.
use super::*;
use crate::tunnel::{self, Mode};
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener},
    sync::mpsc,
    thread,
};
use tokio_rustls::rustls::{ServerConnection, StreamOwned};
const TIMEOUT: Duration = Duration::from_secs(10);

fn transfer(mode: Mode, flow: Flow) -> io::Result<()> {
    let mock = TcpListener::bind("127.0.0.1:0")?;
    let server = mock.local_addr()?;
    let (tls, config) = if mode == Mode::Https {
        let (client, config) = tunnel::tls::tests::pair();
        (Some(client), Some(config))
    } else {
        (None, None)
    };
    let data: Vec<_> = (0..1_048_576_u32).map(|i| (i ^ (i >> 11)) as u8).collect();
    let expected = data.clone();
    let proxy = thread::spawn(move || -> io::Result<()> {
        let (mut s, _) = mock.accept()?;
        s.set_read_timeout(Some(TIMEOUT))?;
        s.set_write_timeout(Some(TIMEOUT))?;
        if mode == Mode::Socks5 {
            let mut hello = [0; 3];
            s.read_exact(&mut hello)?;
            assert_eq!(hello, [5, 1, 0]);
            s.write_all(&[5, 0])?;
        }
        let mut secure = config
            .map(|c| StreamOwned::new(ServerConnection::new(c).unwrap(), s.try_clone().unwrap()));
        trait Duplex: Read + Write {}
        impl<S: Read + Write> Duplex for S {}
        let io: &mut dyn Duplex = if let Some(tls) = &mut secure {
            tls
        } else {
            &mut s
        };
        let cmd = mode.request(flow.remote);
        let mut got = vec![0; cmd.len()];
        io.read_exact(&mut got)?;
        assert_eq!(got, cmd);
        let mut reply = match mode {
            Mode::Socks5 => vec![5, 0, 0, 1, 127, 0, 0, 1, 8, 2],
            Mode::Http | Mode::Https => b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
        };
        reply.extend(b"early");
        io.write_all(&reply)?;
        io.flush()?;
        got.clear();
        io.read_to_end(&mut got)?;
        assert_eq!(got.len(), expected.len());
        assert!(got == expected);
        got.reverse();
        io.write_all(&got)?;
        io.flush()?;
        if let Some(mut secure) = secure {
            secure.conn.send_close_notify();
            secure.flush()?;
        }
        s.shutdown(Shutdown::Write)
    });

    let mut app = Stack::new(
        Flow {
            local: flow.remote,
            remote: flow.local,
        },
        Vec::new(),
    );
    app.link.pending.clear();
    app.sockets
        .get_mut::<Socket>(app.handle)
        .connect(app.iface.context(), flow.remote, flow.local)
        .unwrap();
    let (to_relay, mut rx) = crate::divert::tasks::Queue::new(128);
    let (to_app, incoming) = mpsc::channel::<Vec<u8>>();
    let mut emit = |packet: &[u8]| to_relay.push(packet).map_err(io::Error::other);
    app.poll(&mut emit)?;
    let first = rx.try_recv().unwrap().data;
    let relay = thread::spawn(move || -> io::Result<()> {
        let mut stack = Stack::new(flow, first);
        let mut stream = tunnel::dial(server)?;
        let prefix = if tls.is_some() {
            stream.set_nonblocking(true)?;
            vec![]
        } else {
            tunnel::establish(&mut stream, mode, flow.remote)?
        };
        let grant = crate::divert::route::Grant::default();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let socket = tokio::net::TcpStream::from_std(stream)?;
                let socket: Box<dyn super::super::Transport> = match tls {
                    Some(proxy) => Box::new(proxy.establish(socket, flow.remote, None).await?),
                    None => Box::new(socket),
                };
                stack
                    .relay(
                        socket,
                        prefix,
                        rx,
                        &AtomicBool::new(false),
                        &grant,
                        &mut |p| to_app.send(p.to_vec()).map_err(io::Error::other),
                    )
                    .await
            })?;
        assert_eq!(grant.meter.tx.load(Relaxed), 1_048_576);
        assert_eq!(grant.meter.rx.load(Relaxed), 1_048_581);
        Ok(())
    });

    let mut reply = Vec::new();
    let mut written = 0;
    let mut fin = false;
    while app.start.elapsed() < TIMEOUT {
        app.link.pending.extend(incoming.try_iter().take(32));
        app.poll(&mut emit)?;
        let socket = app.socket();
        while socket.can_recv() {
            socket
                .recv(|buf| {
                    reply.extend_from_slice(buf);
                    (buf.len(), ())
                })
                .unwrap();
        }
        if socket.can_send() && !fin {
            written += socket.send_slice(&data[written..]).unwrap();
            if written == data.len() {
                socket.close();
                fin = true;
            }
            continue;
        }
        if matches!(socket.state(), State::Closed | State::TimeWait) {
            break;
        }
        match incoming.recv_timeout(Duration::from_millis(2)) {
            Ok(p) => app.link.pending.push_back(p),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    assert!(
        app.start.elapsed() < TIMEOUT,
        "timeout with {} bytes received",
        reply.len()
    );
    assert_eq!(written, data.len());
    assert_eq!(reply.len(), data.len() + 5);
    assert!(reply.starts_with(b"early"));
    assert!(reply[5..].iter().eq(data.iter().rev()));
    drop(to_relay);
    proxy.join().unwrap()?;
    relay.join().unwrap()
}

#[test]
fn rejecting_direct_activity_closes_the_local_socket_for_both_ip_families() -> io::Result<()> {
    for (local, remote) in [
        ("192.0.2.1:31000", "198.51.100.1:443"),
        ("[2001:db8:1::1]:31000", "[2001:db8:2::1]:443"),
    ] {
        let flow = Flow {
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
        };
        let mut app = Stack::new(
            Flow {
                local: flow.remote,
                remote: flow.local,
            },
            vec![],
        );
        app.link.pending.clear();
        app.sockets
            .get_mut::<Socket>(app.handle)
            .connect(app.iface.context(), flow.remote, flow.local)
            .unwrap();
        let mut syn = vec![];
        app.poll(&mut |packet| {
            syn = packet.to_vec();
            Ok(())
        })?;
        let mut peer = Stack::new(flow, syn);
        peer.socket().listen(flow.remote).unwrap();
        peer.poll(&mut |packet| {
            app.link.pending.push_back(packet.to_vec());
            Ok(())
        })?;
        app.poll(&mut |packet| {
            peer.link.pending.push_back(packet.to_vec());
            Ok(())
        })?;
        peer.poll(&mut |_| Ok(()))?;
        assert_eq!(app.socket().state(), State::Established);
        app.socket().send_slice(b"retry through proxy").unwrap();
        let mut replies = VecDeque::new();
        app.poll(&mut |packet| {
            let (_, tcp) = parse(packet).unwrap();
            assert!(tcp.ack() && !tcp.syn());
            Stack::reject(flow, packet.to_vec(), &mut |reply| {
                let (_, reset) = parse(reply).unwrap();
                assert!(reset.rst());
                assert_eq!(reset.seq_number(), tcp.ack_number());
                replies.push_back(reply.to_vec());
                Ok(())
            })
        })?;
        assert_eq!(replies.len(), 1);
        app.link.pending.extend(replies);
        app.poll(&mut |_| Ok(()))?;
        assert_eq!(app.socket().state(), State::Closed);
    }
    Ok(())
}

#[test]
fn https_half_close_read_ahead_and_plaintext_meters() -> io::Result<()> {
    transfer(
        Mode::Https,
        Flow {
            local: "[2001:db8:1::1]:32000".parse().unwrap(),
            remote: "[2001:db8:2::1]:443".parse().unwrap(),
        },
    )
}

#[test]
fn http_ipv4_half_close_and_large_binary_reply() -> io::Result<()> {
    transfer(
        Mode::Http,
        Flow {
            local: "192.0.2.1:32000".parse().unwrap(),
            remote: "198.51.100.1:443".parse().unwrap(),
        },
    )
}
#[test]
fn socks_ipv6_half_close_and_large_binary_reply() -> io::Result<()> {
    transfer(
        Mode::Socks5,
        Flow {
            local: "[2001:db8:1::1]:32000".parse().unwrap(),
            remote: "[2001:db8:2::1]:443".parse().unwrap(),
        },
    )
}
