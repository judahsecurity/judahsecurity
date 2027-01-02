//! Connections David controls byte by byte, for what an HTTP library will not
//! send: races and malformed requests. They go straight to the target, not
//! through an HTTP proxy. Names are resolved with the same block on internal
//! addresses as every other request; the caller has checked the scope.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::net::is_internal;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub const USER_AGENT: &str = concat!(
    "Mozilla/5.0 (compatible; JudahDavid/",
    env!("CARGO_PKG_VERSION"),
    "; authorized security test)"
);

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// The address to connect to.
pub async fn address(
    url: &url::Url,
    host: &str,
    allow_internal: bool,
) -> Result<SocketAddr, String> {
    let port = url.port_or_known_default().ok_or("URL has no port")?;
    match host.parse::<IpAddr>() {
        Ok(ip) if !allow_internal && is_internal(ip) => {
            Err(format!("{ip} is an internal address, which is not allowed"))
        }
        Ok(ip) => Ok(SocketAddr::new(ip, port)),
        Err(_) => tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| format!("lookup of {host} failed: {e}"))?
            .find(|a| allow_internal || !is_internal(a.ip()))
            .ok_or_else(|| {
                format!("{host} resolves only to internal addresses, which are not allowed")
            }),
    }
}

fn tls_config(http2: bool) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_platform_verifier()
        .map_err(|e| e.to_string())?
        .with_no_client_auth();
    if http2 {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(Arc::new(cfg))
}

/// Connects, with TLS for https. With `http2` the server is offered HTTP/2;
/// the result says whether it took it.
pub async fn connect(
    url: &url::Url,
    host: &str,
    addr: SocketAddr,
    http2: bool,
) -> Result<(Box<dyn Io>, bool), String> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connecting to {addr} timed out"))?
        .map_err(|e| format!("connecting to {addr} failed: {e}"))?;
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    if url.scheme() != "https" {
        return Ok((Box::new(tcp), false));
    }
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid TLS name {host}: {e}"))?;
    let shake = tokio_rustls::TlsConnector::from(tls_config(http2)?).connect(name, tcp);
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, shake)
        .await
        .map_err(|_| format!("TLS handshake with {host} timed out"))?
        .map_err(|e| format!("TLS handshake with {host} failed: {e}"))?;
    let took = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    Ok((Box::new(tls), took))
}

/// Host and port as they go into a request.
pub fn authority(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

/// Path and query.
pub fn target(url: &url::Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    }
}
