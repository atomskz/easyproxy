//! CONNECT handshakes for TCP proxies. Preserve read-ahead data.
pub mod tls;
use crate::{proxy::Endpoint, socks};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const LIMIT: usize = 16 * 1024;
pub(crate) const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, serde::Deserialize,
)]
pub enum Mode {
    Socks5,
    Http,
    Https,
}
impl Mode {
    pub fn tcp_only(self) -> bool {
        matches!(self, Self::Http | Self::Https)
    }

    pub fn default_server(self) -> SocketAddr {
        let port = match self {
            Self::Socks5 => 10808,
            Self::Http => 10809,
            Self::Https => 443,
        };
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port))
    }

    pub fn resolve_server(self, server: Option<&str>) -> io::Result<Resolved> {
        let endpoint = match server {
            Some(value) if self == Self::Https => value
                .parse::<Endpoint>()
                .or_else(|_| Endpoint::new(value, self.default_server().port()))?,
            Some(value) => value.parse::<Endpoint>()?,
            None => Endpoint::Ip(self.default_server()),
        };
        Resolved::new(&endpoint, endpoint.select()?)
    }

    pub fn request(self, dest: SocketAddr) -> Vec<u8> {
        match self {
            Self::Http | Self::Https => {
                format!("CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n").into_bytes()
            }
            Self::Socks5 => {
                let mut cmd = vec![5, 1, 0];
                socks::address(&mut cmd, dest);
                cmd
            }
        }
    }
}

// DNS runs once in the controller. The worker dials only the selected IP.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Resolved {
    pub address: SocketAddr,
    hostname: Option<String>,
}

impl From<SocketAddr> for Resolved {
    fn from(address: SocketAddr) -> Self {
        Self {
            address,
            hostname: None,
        }
    }
}

impl Resolved {
    pub fn new(endpoint: &Endpoint, address: SocketAddr) -> io::Result<Self> {
        let hostname = match endpoint {
            Endpoint::Host(name, port) if *port == address.port() => Some(name.clone()),
            Endpoint::Ip(ip) if *ip == address => None,
            _ => return Err(invalid("proxy credentials do not match endpoint")),
        };
        Ok(Self { address, hostname })
    }

    pub fn endpoint(&self) -> io::Result<Endpoint> {
        crate::proxy::validate(self.address)?;
        match &self.hostname {
            Some(name) => match Endpoint::new(name, self.address.port())? {
                e @ Endpoint::Host(..) => Ok(e),
                _ => Err(invalid("invalid proxy hostname")),
            },
            None => Ok(Endpoint::Ip(self.address)),
        }
    }
}

fn invalid(s: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, s)
}
fn socks_reply(mut r: impl Read) -> io::Result<()> {
    let mut reply = [0; 4];
    r.read_exact(&mut reply)?;
    if reply[0] != 5 || reply[2] != 0 {
        return Err(invalid("invalid SOCKS5 reply"));
    }
    if reply[1] != 0 {
        return Err(io::Error::new(
            ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT refused (REP={})", reply[1]),
        ));
    }
    let len = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut size = [0];
            r.read_exact(&mut size)?;
            if size[0] == 0 {
                return Err(invalid("empty SOCKS5 domain"));
            }
            usize::from(size[0])
        }
        _ => return Err(invalid("invalid SOCKS5 address type")),
    };
    r.read_exact(&mut [0u8; 257][..len + 2])
}

// Count interim responses against the same limit on both transports.
#[derive(Default)]
struct HttpReply {
    header: Vec<u8>,
    bytes: usize,
}
impl HttpReply {
    fn push(&mut self, byte: u8) -> io::Result<bool> {
        self.bytes += 1;
        let header = &mut self.header;
        header.push(byte);
        if !header.ends_with(b"\r\n\r\n") {
            return self.incomplete();
        }
        let first = header.split(|b| *b == b'\r').next().unwrap();
        let mut parts = first.split(|b| *b == b' ');
        if !matches!(parts.next(), Some(b"HTTP/1.0" | b"HTTP/1.1")) {
            return Err(invalid("expected HTTP/1.x CONNECT reply"));
        }
        let status = parts
            .next()
            .filter(|s| s.len() == 3 && s.iter().all(u8::is_ascii_digit))
            .ok_or_else(|| invalid("invalid HTTP status"))?;
        match status {
            b"407" => {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "HTTP 407: proxy authentication required",
                ));
            }
            [b'2', ..] => return Ok(true),
            [b'1', ..] if status != b"101" => header.clear(),
            _ => {
                return Err(io::Error::new(
                    ErrorKind::ConnectionRefused,
                    format!("HTTP CONNECT refused ({})", String::from_utf8_lossy(status)),
                ));
            }
        }
        self.incomplete()
    }
    fn incomplete(&self) -> io::Result<bool> {
        if self.bytes >= LIMIT {
            return Err(invalid("HTTP CONNECT headers exceed 16 KiB"));
        }
        Ok(false)
    }
}

fn http_reply(mut r: impl Read) -> io::Result<()> {
    let mut reply = HttpReply::default();
    loop {
        let mut byte = [0];
        r.read_exact(&mut byte)?;
        if reply.push(byte[0])? {
            return Ok(());
        }
    }
}

pub fn dial(server: SocketAddr) -> io::Result<TcpStream> {
    crate::proxy::validate(server)?;
    prepare(TcpStream::connect_timeout(&server, TIMEOUT)?)
}

pub fn dial_endpoint(endpoint: &crate::proxy::Endpoint) -> io::Result<TcpStream> {
    prepare(endpoint.connect(TIMEOUT)?)
}

fn prepare(stream: TcpStream) -> io::Result<TcpStream> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    Ok(stream)
}

struct Handshake<'a> {
    reader: io::BufReader<&'a TcpStream>,
    start: Instant,
}
impl Read for Handshake<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.reader.buffer().is_empty() {
            let remaining = TIMEOUT.saturating_sub(self.start.elapsed());
            if remaining.is_zero() {
                return Err(io::Error::from(ErrorKind::TimedOut));
            }
            self.reader.get_ref().set_read_timeout(Some(remaining))?;
        }
        self.reader.read(buf)
    }
}

pub fn establish(stream: &mut TcpStream, mode: Mode, dest: SocketAddr) -> io::Result<Vec<u8>> {
    establish_with(stream, mode, dest, None)
}
pub fn establish_with(
    stream: &mut TcpStream,
    mode: Mode,
    dest: SocketAddr,
    auth: Option<&socks::Credentials>,
) -> io::Result<Vec<u8>> {
    let start = Instant::now();
    match mode {
        Mode::Https => return Err(invalid("HTTPS requires a TLS connection")),
        Mode::Socks5 => {
            socks::negotiate(stream, auth)?;
            stream.write_all(&mode.request(dest))?;
        }
        Mode::Http => stream.write_all(&http_request(dest, auth)?)?,
    }
    // BufReader can fetch the first payload together with the reply.
    // Feed the unread suffix into the app socket before polling the stream.
    let mut handshake = Handshake {
        reader: io::BufReader::new(stream),
        start,
    };
    match mode {
        Mode::Socks5 => socks_reply(&mut handshake)?,
        Mode::Http => http_reply(&mut handshake)?,
        Mode::Https => unreachable!(),
    }
    let buffered = handshake.reader.buffer().to_vec();
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    stream.set_nonblocking(true)?;
    Ok(buffered)
}

fn http_request(
    dest: SocketAddr,
    auth: Option<&socks::Credentials>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut req = Zeroizing::new(Mode::Http.request(dest));
    if let Some(c) = auth {
        c.validate(true)?;
        let plain = Zeroizing::new(format!("{}:{}", c.username, c.password));
        let encoded = Zeroizing::new(STANDARD.encode(plain.as_bytes()));
        let end = req.len() - 2;
        req.truncate(end);
        req.reserve(encoded.len() + 32);
        req.extend_from_slice(b"Proxy-Authorization: Basic ");
        req.extend_from_slice(encoded.as_bytes());
        req.extend_from_slice(b"\r\n\r\n");
    }
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn http_status_size_and_early_data() {
        let mut input = &b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 OK\r\nX: v\r\n\r\nextra"[..];
        http_reply(&mut input).unwrap();
        assert_eq!(input, b"extra");
        assert_eq!(
            http_reply(&b"HTTP/1.1 407 Proxy\r\n\r\n"[..])
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        for case in [
            &b"HTTP/1.1 403 Denied\r\n\r\n"[..],
            b"HTTP/1.1 2000\r\n\r\n",
            b"bad 200\r\n\r\n",
            b"HTTP/1.1 200",
        ] {
            assert!(http_reply(case).is_err());
        }
        assert!(http_reply(&vec![1u8; LIMIT][..]).is_err());
        assert_eq!(
            Mode::Http.request("[2001:db8::1]:443".parse().unwrap()),
            b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n"
        );
    }
    #[test]
    fn socks_validates_and_consumes_only_bound_address() {
        for atyp in [1, 3, 4] {
            let mut bytes = vec![5, 0, 0, atyp];
            match atyp {
                1 => bytes.extend([0; 4]),
                3 => bytes.extend([2, b'a', b'b']),
                _ => bytes.extend([0; 16]),
            }
            bytes.extend([0, 80, 123]);
            let mut src = &bytes[..];
            socks_reply(&mut src).unwrap();
            assert_eq!(src, &[123]);
            for i in 0..bytes.len() - 1 {
                assert!(socks_reply(&bytes[..i]).is_err());
            }
        }
        for bad in [[4, 0, 0, 1], [5, 1, 0, 1], [5, 0, 1, 1], [5, 0, 0, 2]] {
            assert!(socks_reply(&bad[..]).is_err());
        }
    }
}
