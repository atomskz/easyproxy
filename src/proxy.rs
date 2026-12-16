//! Proxy addresses are validated without DNS. Resolve names only when connecting.
use std::{
    fmt, io,
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    str::FromStr,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Endpoint {
    Ip(SocketAddr),
    Host(String, u16),
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Enter a valid proxy IP address or hostname",
    )
}

pub fn validate(server: SocketAddr) -> io::Result<()> {
    let ip = server.ip().to_canonical();
    if server.port() == 0
        || ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
        return Err(invalid());
    }
    Ok(())
}

impl Endpoint {
    pub fn new(host: &str, port: u16) -> io::Result<Self> {
        let host = host.trim();
        let ip = if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            Some(IpAddr::V6(inner.parse().map_err(|_| invalid())?))
        } else {
            host.parse::<IpAddr>().ok()
        };
        if let Some(ip) = ip {
            let server = SocketAddr::new(ip.to_canonical(), port);
            validate(server)?;
            return Ok(Self::Ip(server));
        }
        let name = host.strip_suffix('.').unwrap_or(host);
        if port == 0
            || name.len() > 253
            || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || name.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(invalid());
        }
        Ok(Self::Host(host.to_ascii_lowercase(), port))
    }

    pub fn resolve(&self) -> io::Result<Vec<SocketAddr>> {
        match self {
            Self::Ip(addr) => {
                validate(*addr)?;
                Ok(vec![*addr])
            }
            Self::Host(host, port) => {
                let addresses: Vec<_> = (host.as_str(), *port)
                    .to_socket_addrs()
                    .map_err(|e| {
                        io::Error::new(e.kind(), format!("Could not resolve proxy hostname. {e}"))
                    })?
                    .map(|s| SocketAddr::new(s.ip().to_canonical(), s.port()))
                    .filter(|s| validate(*s).is_ok())
                    .collect();
                if addresses.is_empty() {
                    return Err(io::Error::other("Could not resolve proxy hostname."));
                }
                Ok(addresses)
            }
        }
    }

    // Keep a single endpoint for the whole session, including UDP associations.
    pub fn select(&self) -> io::Result<SocketAddr> {
        let addresses = self.resolve()?;
        if let [server] = addresses.as_slice() {
            return Ok(*server);
        }
        connect_any(&addresses, Duration::from_secs(5))?.peer_addr()
    }

    pub fn connect(&self, timeout: Duration) -> io::Result<TcpStream> {
        let start = Instant::now();
        let addresses = self.resolve()?;
        connect_any(&addresses, timeout.saturating_sub(start.elapsed()))
    }
}

fn connect_any(addresses: &[SocketAddr], timeout: Duration) -> io::Result<TcpStream> {
    let start = Instant::now();
    let mut last = io::ErrorKind::TimedOut.into();
    for (index, addr) in addresses.iter().enumerate() {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            break;
        }
        // Windows can take seconds to refuse ::1 when localhost is IPv4-only.
        // Leave time for the other addresses returned by the resolver.
        let attempt = if addr.ip().is_loopback() {
            Duration::from_millis(400)
        } else if index + 1 < addresses.len() {
            Duration::from_secs(2)
        } else {
            remaining
        };
        match TcpStream::connect_timeout(addr, remaining.min(attempt)) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(addr) => write!(f, "{addr}"),
            Self::Host(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

impl FromStr for Endpoint {
    type Err = io::Error;
    fn from_str(value: &str) -> io::Result<Self> {
        let (host, port) = value.trim().rsplit_once(':').ok_or_else(invalid)?;
        if host.contains(':') && !host.starts_with('[') {
            return Err(io::Error::other("Use [IPv6]:port for an IPv6 proxy"));
        }
        Self::new(host, port.parse().map_err(|_| invalid())?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_formats_preserve_the_configured_identity() {
        for (input, normalized) in [
            ("127.0.0.1:10808", "127.0.0.1:10808"),
            ("192.0.2.1:8080", "192.0.2.1:8080"),
            ("[2001:db8::1]:1080", "[2001:db8::1]:1080"),
            (" Proxy.Example.org:1080 ", "proxy.example.org:1080"),
        ] {
            assert_eq!(input.parse::<Endpoint>().unwrap().to_string(), normalized);
        }
        assert_eq!(
            Endpoint::new("::1", 1080).unwrap().to_string(),
            "[::1]:1080"
        );
        assert!(
            Endpoint::new("localhost", 1080)
                .unwrap()
                .resolve()
                .unwrap()
                .iter()
                .all(|s| s.ip().is_loopback())
        );
    }

    #[test]
    fn rejects_invalid_hosts_before_dns() {
        for host in [
            "",
            " ",
            "a..b",
            "bad host",
            "-bad",
            "host:80",
            "user:pass@host",
            "http://host",
            "[abc]",
            "10.1.2.999",
            "0.0.0.0",
            "255.255.255.255",
            "224.1.1.1",
            "::",
            "::ffff:0.0.0.0",
            "ff02::1",
        ] {
            assert!(Endpoint::new(host, 1080).is_err(), "{host}");
        }
        for addr in ["localhost:0", "[::1]:65536", "proxy", "2001:db8::1:80"] {
            assert!(addr.parse::<Endpoint>().is_err(), "{addr}");
        }
    }
}
