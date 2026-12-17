//! CONNECT handshakes for TCP proxies. Preserve read-ahead data.
use crate::socks;
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

const LIMIT: usize = 16 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Mode {
    Socks5,
    Http,
}
impl Mode {
    pub fn default_server(self) -> SocketAddr {
        let port = match self {
            Self::Socks5 => 10808,
            Self::Http => 10809,
        };
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port))
    }

    pub fn resolve_server(self, server: Option<&str>) -> io::Result<SocketAddr> {
        match server {
            Some(endpoint) => endpoint.parse::<crate::proxy::Endpoint>()?.select(),
            None => Ok(self.default_server()),
        }
    }

    pub fn request(self, dest: SocketAddr) -> Vec<u8> {
        match self {
            Self::Http => format!("CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n").into_bytes(),
            Self::Socks5 => {
                let mut cmd = vec![5, 1, 0];
                socks::address(&mut cmd, dest);
                cmd
            }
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

// Use a bounded reader. Never discard tunnel bytes delivered with the headers.
fn http_reply(mut r: impl Read) -> io::Result<()> {
    let mut header = Vec::new();
    for _ in 0..LIMIT {
        let mut byte = [0];
        r.read_exact(&mut byte)?;
        header.push(byte[0]);
        if !header.ends_with(b"\r\n\r\n") {
            continue;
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
            [b'2', ..] => return Ok(()),
            [b'1', ..] if status != b"101" => header.clear(),
            _ => {
                return Err(io::Error::new(
                    ErrorKind::ConnectionRefused,
                    format!("HTTP CONNECT refused ({})", String::from_utf8_lossy(status)),
                ));
            }
        }
    }
    Err(invalid("HTTP CONNECT headers exceed 16 KiB"))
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
    use base64::{Engine, engine::general_purpose::STANDARD};
    use zeroize::Zeroizing;
    let start = Instant::now();
    if mode == Mode::Socks5 {
        socks::negotiate(stream, auth)?;
    }
    if let (Mode::Http, Some(c)) = (mode, auth) {
        c.validate(true)?;
        let plain = Zeroizing::new(format!("{}:{}", c.username, c.password));
        let encoded = Zeroizing::new(STANDARD.encode(plain.as_bytes()));
        let mut req = Zeroizing::new(mode.request(dest));
        let end = req.len() - 2;
        req.truncate(end);
        req.extend_from_slice(b"Proxy-Authorization: Basic ");
        req.extend_from_slice(encoded.as_bytes());
        req.extend_from_slice(b"\r\n\r\n");
        stream.write_all(&req)?;
    } else {
        stream.write_all(&mode.request(dest))?;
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
    }
    let buffered = handshake.reader.buffer().to_vec();
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    stream.set_nonblocking(true)?;
    Ok(buffered)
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
