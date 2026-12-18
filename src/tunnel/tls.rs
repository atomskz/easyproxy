//! Only the connection to the proxy is wrapped in TLS.
use super::{Endpoint, HttpReply, TIMEOUT, http_request, socks};
use schannel::{cert_context::ValidUses, cert_store::CertStoreBuilder};
use std::{fmt, io, net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{self, CertificateError, ClientConfig, RootCertStore, pki_types::ServerName},
};

#[derive(Debug, Clone, Copy)]
pub(crate) enum Failure {
    Untrusted,
    Validity,
    Name,
    Timeout,
    Handshake,
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Untrusted => "Untrusted proxy certificate",
            Self::Validity => "Proxy certificate expired or not yet valid",
            Self::Name => "Proxy certificate does not match the host",
            Self::Timeout => "Proxy TLS handshake timed out",
            Self::Handshake => "Proxy TLS handshake failed",
        })
    }
}
impl std::error::Error for Failure {}

fn handshake_error(error: io::Error) -> io::Error {
    use CertificateError::*;
    let failure = match error
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(cert)) => match cert {
            Expired | ExpiredContext { .. } | NotValidYet | NotValidYetContext { .. } => {
                Failure::Validity
            }
            NotValidForName | NotValidForNameContext { .. } => Failure::Name,
            _ => Failure::Untrusted,
        },
        _ => Failure::Handshake,
    };
    io::Error::new(io::ErrorKind::InvalidData, failure)
}

// Load once per routing session, under the pipe client's identity in the service.
// Use only the Windows logical ROOT store, including machine trust, and honor
// restrictions on root usage. No files or environment overrides are consulted.
fn windows_roots() -> io::Result<RootCertStore> {
    let mut builder = CertStoreBuilder::new();
    builder.read_only();
    let denied = builder
        .open_current_user("Disallowed")?
        .certs()
        .map(|c| c.to_der().to_vec())
        .collect::<std::collections::HashSet<_>>();
    let mut roots = RootCertStore::empty();
    for cert in builder.open_current_user("Root")?.certs() {
        let server_auth = match cert.valid_uses() {
            Ok(ValidUses::All) => true,
            Ok(ValidUses::Oids(uses)) => uses.iter().any(|oid| oid == "1.3.6.1.5.5.7.3.1"),
            Err(_) => false,
        };
        if server_auth && !denied.contains(cert.to_der()) {
            // Some older Windows roots use formats unsupported by webpki.
            let _ = roots.add(cert.to_der().into());
        }
    }
    if roots.is_empty() {
        return Err(io::Error::other("No trusted Windows roots available"));
    }
    Ok(roots)
}

pub(crate) struct Proxy {
    name: ServerName<'static>,
    connector: TlsConnector,
}

impl Proxy {
    pub(crate) fn new(endpoint: &Endpoint) -> io::Result<Self> {
        Self::with_roots(endpoint, windows_roots()?)
    }

    fn with_roots(endpoint: &Endpoint, roots: RootCertStore) -> io::Result<Self> {
        let name = match endpoint {
            Endpoint::Ip(ip) => ServerName::from(ip.ip()),
            Endpoint::Host(host, _) => ServerName::try_from(host.trim_end_matches('.').to_owned())
                .map_err(|_| io::Error::other("Enter a valid proxy IP address or hostname"))?,
        };
        let mut config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            name,
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    async fn handshake(&self, socket: TcpStream) -> io::Result<TlsStream<TcpStream>> {
        timeout(TIMEOUT, self.connector.connect(self.name.clone(), socket))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, Failure::Timeout))?
            .map_err(handshake_error)
    }

    pub(crate) async fn establish(
        &self,
        socket: TcpStream,
        dest: SocketAddr,
        auth: Option<&socks::Credentials>,
    ) -> io::Result<TlsStream<TcpStream>> {
        let mut stream = self.handshake(socket).await?;
        // Never construct the Basic header until the authenticated handshake completes.
        timeout(TIMEOUT, async {
            stream.write_all(&http_request(dest, auth)?).await?;
            stream.flush().await?;
            let mut reply = HttpReply::default();
            loop {
                // Consume only the headers. Any coalesced payload stays in rustls.
                let bytes = stream.fill_buf().await?;
                if bytes.is_empty() {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                for (i, &byte) in bytes.iter().enumerate() {
                    if reply.push(byte)? {
                        stream.consume(i + 1);
                        return Ok(stream);
                    }
                }
                let n = bytes.len();
                stream.consume(n);
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT timed out"))?
    }

    // One-shot probe on the existing setup/check thread, before the relay starts.
    pub(crate) fn probe(
        &self,
        socket: std::net::TcpStream,
        request: Option<(SocketAddr, Option<&socks::Credentials>)>,
    ) -> io::Result<()> {
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)?;
        socket.set_nonblocking(true)?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let socket = TcpStream::from_std(socket)?;
                let mut stream = match request {
                    Some((dest, auth)) => self.establish(socket, dest, auth).await?,
                    None => self.handshake(socket).await?,
                };
                let _ = timeout(TIMEOUT, stream.shutdown()).await;
                Ok(())
            })
    }
}

pub fn check(
    socket: std::net::TcpStream,
    endpoint: &Endpoint,
    dest: SocketAddr,
    auth: Option<&socks::Credentials>,
) -> io::Result<()> {
    Proxy::new(endpoint)?.probe(socket, Some((dest, auth)))
}

#[cfg(test)]
pub(crate) mod tests;
