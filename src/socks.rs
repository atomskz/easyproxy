//! SOCKS5 (RFC 1928), numeric UDP destinations, optional RFC 1929 authentication.
use std::{
    io::{self, Error, ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket},
    time::{Duration, Instant},
};

use zeroize::{Zeroize, Zeroizing};
#[derive(Default)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}
impl Drop for Credentials {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}
impl Credentials {
    pub fn validate(&self, http: bool) -> io::Result<()> {
        if self.username.is_empty() || self.password.is_empty() {
            return Err(invalid("enter username and password"));
        }
        if http {
            if self.username.contains(':')
                || self
                    .username
                    .chars()
                    .chain(self.password.chars())
                    .any(char::is_control)
            {
                return Err(invalid("invalid HTTP Basic credentials"));
            }
            if self.username.len() + self.password.len() > 4096 {
                return Err(invalid("credentials too long"));
            }
        } else if self.username.len() > 255 || self.password.len() > 255 {
            return Err(invalid("SOCKS5 fields exceed 255 bytes"));
        }
        Ok(())
    }
}
const TIMEOUT: Duration = Duration::from_secs(3);

fn invalid(msg: &str) -> Error {
    Error::new(ErrorKind::InvalidData, msg)
}

pub(crate) fn address(buf: &mut Vec<u8>, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            buf.push(1);
            buf.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            buf.push(4);
            buf.extend(ip.octets());
        }
    }
    buf.extend(addr.port().to_be_bytes());
}

fn read_address(mut r: impl Read) -> io::Result<SocketAddr> {
    let mut tag = [0];
    r.read_exact(&mut tag)?;
    let ip = match tag[0] {
        1 => {
            let mut ip = [0; 4];
            r.read_exact(&mut ip)?;
            IpAddr::V4(Ipv4Addr::from(ip))
        }
        4 => {
            let mut ip = [0; 16];
            r.read_exact(&mut ip)?;
            IpAddr::V6(Ipv6Addr::from(ip))
        }
        _ => return Err(invalid("expected numeric SOCKS5 address")),
    };
    let mut port = [0; 2];
    r.read_exact(&mut port)?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port)))
}

pub(crate) fn unpack(mut buf: &[u8]) -> io::Result<(SocketAddr, &[u8])> {
    buf = buf
        .strip_prefix(&[0, 0, 0])
        .ok_or_else(|| invalid("invalid RSV or fragmented UDP"))?;
    let from = read_address(&mut buf)?;
    Ok((from, buf))
}

pub struct Association {
    // The TCP connection owns the lifetime of the relay.
    control: TcpStream,
    socket: UdpSocket,
}

pub(crate) fn negotiate(control: &mut TcpStream, auth: Option<&Credentials>) -> io::Result<()> {
    let offered = if let Some(c) = auth {
        c.validate(false)?;
        2
    } else {
        0
    };
    control.write_all(&[5, 1, offered])?;
    let mut method = [0; 2];
    control.read_exact(&mut method)?;
    if method != [5, offered] {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "SOCKS5 authentication method rejected",
        ));
    }
    if let Some(c) = auth {
        let mut frame = Zeroizing::new(Vec::with_capacity(3 + c.username.len() + c.password.len()));
        frame.extend([1, c.username.len() as u8]);
        frame.extend_from_slice(c.username.as_bytes());
        frame.push(c.password.len() as u8);
        frame.extend_from_slice(c.password.as_bytes());
        control.write_all(&frame)?;
        let mut status = [0; 2];
        control.read_exact(&mut status)?;
        if status != [1, 0] {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "SOCKS5 authentication failed",
            ));
        }
    }
    Ok(())
}

impl Association {
    pub fn open(server: SocketAddr) -> io::Result<Self> {
        Self::open_with(server, None)
    }
    pub fn open_with(server: SocketAddr, auth: Option<&Credentials>) -> io::Result<Self> {
        if !server.ip().is_loopback() || server.port() == 0 {
            return Err(invalid(
                "the proxy must be a loopback address with a nonzero port",
            ));
        }
        let mut control = TcpStream::connect_timeout(&server, TIMEOUT)?;
        control.set_read_timeout(Some(TIMEOUT))?;
        control.set_write_timeout(Some(TIMEOUT))?;
        negotiate(&mut control, auth)?;
        let socket = UdpSocket::bind(SocketAddr::new(control.local_addr()?.ip(), 0))?;
        let mut cmd = vec![5, 3, 0];
        address(&mut cmd, socket.local_addr()?);
        control.write_all(&cmd)?;
        let mut rep = [0; 3];
        control.read_exact(&mut rep)?;
        if rep != [5, 0, 0] {
            return Err(invalid(&format!("UDP ASSOCIATE refused: {rep:?}")));
        }
        let mut relay = read_address(&control)?;
        if relay.ip().is_unspecified() {
            relay.set_ip(server.ip());
        }
        if !relay.ip().is_loopback() || relay.port() == 0 {
            return Err(invalid("UDP relay outside loopback or invalid port"));
        }
        socket.connect(relay)?;
        control.set_nonblocking(true)?;
        Ok(Self { control, socket })
    }

    pub fn relay(&self) -> io::Result<SocketAddr> {
        self.socket.peer_addr()
    }

    fn check_control(&self) -> io::Result<()> {
        match self.control.peek(&mut [0]) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
            Ok(0) => Err(Error::new(
                ErrorKind::ConnectionAborted,
                "UDP control channel closed",
            )),
            Ok(_) => Err(invalid("unexpected bytes on SOCKS5 control channel")),
        }
    }

    #[cfg(windows)]
    pub fn local(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn send(&self, dest: SocketAddr, payload: &[u8]) -> io::Result<()> {
        self.check_control()?;
        let mut packet = vec![0, 0, 0];
        address(&mut packet, dest);
        packet.extend(payload);
        if self.socket.send(&packet)? != packet.len() {
            return Err(invalid("short UDP send"));
        }
        Ok(())
    }

    #[cfg(windows)]
    pub fn receive<'a>(&self, buf: &'a mut [u8]) -> io::Result<(SocketAddr, &'a [u8])> {
        self.check_control()?;
        self.socket
            .set_read_timeout(Some(Duration::from_millis(100)))?;
        let n = self.socket.recv(buf)?;
        unpack(&buf[..n])
    }

    pub fn request(
        &self,
        dest: SocketAddr,
        payload: &[u8],
        matches: impl Fn(&[u8]) -> bool,
    ) -> io::Result<Duration> {
        let start = Instant::now();
        self.send(dest, payload)?;
        let mut buf = vec![0; 65535];
        let (mut foreign, mut rejected) = (0, 0);
        loop {
            let timeout = || {
                Error::new(
                    ErrorKind::TimedOut,
                    format!("timeout, wrong peer={foreign}, mismatched payload={rejected}"),
                )
            };
            let wait = TIMEOUT.saturating_sub(start.elapsed());
            if wait.is_zero() {
                return Err(timeout());
            }
            self.socket.set_read_timeout(Some(wait))?;
            let n = match self.socket.recv(&mut buf) {
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    return Err(timeout());
                }
                r => r?,
            };
            let (src, body) = unpack(&buf[..n])?;
            if src != dest {
                foreign += 1;
            } else if !matches(body) {
                rejected += 1;
            } else {
                self.check_control()?;
                return Ok(start.elapsed());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    #[test]
    fn refuses_remote_proxy_and_untrusted_relay() -> io::Result<()> {
        assert!(Association::open("192.0.2.1:1080".parse().unwrap()).is_err());
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let proxy = listener.local_addr()?;
        let bg = thread::spawn(move || -> io::Result<()> {
            let (mut tcp, _) = listener.accept()?;
            tcp.set_read_timeout(Some(TIMEOUT))?;
            tcp.read_exact(&mut [0; 3])?;
            tcp.write_all(&[5, 0])?;
            tcp.read_exact(&mut [0; 10])?;
            tcp.write_all(&[5, 0, 0, 1, 192, 0, 2, 1, 0, 53])
        });
        assert!(matches!(Association::open(proxy), Err(e) if e.kind()==ErrorKind::InvalidData));
        bg.join().unwrap()
    }

    #[test]
    fn address_families_and_invalid_frames() {
        for addr in ["127.0.0.1:99", "[2001:db8::1]:443"] {
            let addr = addr.parse().unwrap();
            let mut packet = vec![0; 3];
            address(&mut packet, addr);
            for end in 0..packet.len() {
                assert!(unpack(&packet[..end]).is_err());
            }
            packet.extend([8, 9]);
            assert_eq!(unpack(&packet).unwrap(), (addr, &[8, 9][..]));
            packet[2] = 1;
            assert!(unpack(&packet).is_err());
        }
    }
    #[test]
    fn local_association_ignores_stale_and_wrong_source() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let proxy = listener.local_addr()?;
        let bg = thread::spawn(move || -> io::Result<()> {
            let (mut tcp, _) = listener.accept()?;
            tcp.set_read_timeout(Some(TIMEOUT))?;
            let mut hello = [0; 3];
            tcp.read_exact(&mut hello)?;
            assert_eq!(hello, [5, 1, 0]);
            tcp.write_all(&[5, 0])?;
            tcp.read_exact(&mut hello)?;
            assert_eq!(hello, [5, 3, 0]);
            let client = read_address(&tcp)?;
            let relay = UdpSocket::bind("127.0.0.1:0")?;
            relay.set_read_timeout(Some(TIMEOUT))?;
            let mut response = vec![5, 0, 0];
            address(&mut response, relay.local_addr()?);
            tcp.write_all(&response)?;
            let mut packet = [0; 128];
            let (n, from) = relay.recv_from(&mut packet)?;
            assert_eq!(from, client);
            assert_eq!(unpack(&packet[..n])?.1, b"ping");
            packet[9] ^= 1;
            relay.send_to(&packet[..n], from)?;
            packet[9] ^= 1;
            packet[10] = 0;
            relay.send_to(&packet[..n], from)?;
            packet[10] = b'p';
            relay.send_to(&packet[..n], from)?;
            assert_eq!(tcp.read(&mut [0])?, 0);
            Ok(())
        });
        let session = Association::open(proxy)?;

        let calls = std::cell::Cell::new(0);
        session.request("192.0.2.1:9000".parse().unwrap(), b"ping", |r| {
            calls.set(calls.get() + 1);
            r == b"ping"
        })?;
        assert_eq!(calls.get(), 2);
        drop(session);
        bg.join().unwrap()
    }
}
