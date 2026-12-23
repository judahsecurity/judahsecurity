//! Race-condition requests: several copies of one request, released so they
//! reach the server at the same moment.
//!
//! Technique: last-byte synchronisation over HTTP/1.1. One connection per
//! copy is opened (TLS included) and each request is written except its final
//! byte. Once every copy is primed, the final bytes are written together, so
//! the server finishes reading all of them within a very small window and
//! starts processing them concurrently. That is what exposes check-then-act
//! bugs such as a single-use coupon redeemed twice.
//!
//! Connections go straight to the target, not through an HTTP proxy, because
//! the technique needs raw control of each socket. Names are resolved with
//! the same internal-address block as every other request.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use david_core::Exchange;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Barrier;
use tokio::time::Instant;

use crate::net::{BODY_STORE_MAX, is_internal};

pub const MAX_COPIES: usize = 20;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Clone)]
pub struct RaceSpec {
    pub method: String,
    pub url: url::Url,
    pub host: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub copies: usize,
    /// One per copy: `{{canary}}` in the URL, headers and body becomes the
    /// copy's own value, so its effect can be told apart. Empty: identical copies.
    pub canaries: Vec<String>,
}

impl RaceSpec {
    /// The request of copy `i`, with its canary in place.
    pub fn for_copy(&self, i: usize) -> Result<RaceSpec, String> {
        let Some(c) = self.canaries.get(i) else {
            return Ok(RaceSpec {
                canaries: vec![],
                ..self.clone()
            });
        };
        let sub = |s: &str| s.replace("{{canary}}", c);
        Ok(RaceSpec {
            method: self.method.clone(),
            url: url::Url::parse(&sub(self.url.as_str()).replace("%7B%7Bcanary%7D%7D", c))
                .map_err(|e| e.to_string())?,
            host: self.host.clone(),
            headers: self
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), sub(v)))
                .collect(),
            body: self.body.as_deref().map(sub),
            copies: self.copies,
            canaries: vec![],
        })
    }
}

pub struct RaceOutcome {
    pub exchanges: Vec<Exchange>,
    /// Time between the first and the last final byte being written.
    pub release_spread: Duration,
}

/// The request exactly as it goes on the wire.
pub fn build_request(spec: &RaceSpec) -> Result<Vec<u8>, String> {
    let method = spec.method.trim().to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!("invalid HTTP method {:?}", spec.method));
    }
    let mut target = spec.url.path().to_string();
    if let Some(q) = spec.url.query() {
        target.push('?');
        target.push_str(q);
    }
    let host_header = match spec.url.port() {
        Some(p) => format!("{}:{p}", spec.url.host_str().unwrap_or_default()),
        None => spec.url.host_str().unwrap_or_default().to_string(),
    };
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {host_header}\r\n");
    let has = |name: &str| {
        spec.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    };
    for (k, v) in &spec.headers {
        if k.eq_ignore_ascii_case("host") {
            return Err("overriding the Host header is not allowed".into());
        }
        if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            return Err(format!("header {k:?} contains a line break or colon"));
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has("user-agent") {
        req.push_str(concat!(
            "User-Agent: Mozilla/5.0 (compatible; JudahDavid/",
            env!("CARGO_PKG_VERSION"),
            "; authorized security test)\r\n"
        ));
    }
    if !has("accept-encoding") {
        // Plain bodies, so responses can be quoted as evidence.
        req.push_str("Accept-Encoding: identity\r\n");
    }
    let body = spec.body.as_deref().unwrap_or("");
    if !body.is_empty() && !has("content-length") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);
    if req.len() < 2 {
        return Err("request too short to hold back a final byte".into());
    }
    Ok(req.into_bytes())
}

async fn resolve(
    host: &str,
    port: u16,
    allow_internal: bool,
) -> Result<std::net::SocketAddr, String> {
    let addrs: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("lookup of {host} failed: {e}"))?
        .collect();
    addrs
        .iter()
        .find(|a| allow_internal || !is_internal(a.ip()))
        .copied()
        .ok_or_else(|| format!("{host} resolves only to internal addresses, which are not allowed"))
}

/// Trusted roots for tests (a test CA in DER); the platform's otherwise.
#[cfg(test)]
pub static TEST_ROOT: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);

pub(crate) fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    #[cfg(test)]
    if let Some(der) = TEST_ROOT.lock().expect("root poisoned").clone() {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(der))
            .map_err(|e| e.to_string())?;
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        return Ok(Arc::new(cfg));
    }
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_platform_verifier()
        .map_err(|e| e.to_string())?
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

async fn connect(spec: &RaceSpec, addr: std::net::SocketAddr) -> Result<Box<dyn Io>, String> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connecting to {addr} timed out"))?
        .map_err(|e| format!("connecting to {addr} failed: {e}"))?;
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    if spec.url.scheme() == "https" {
        let name = rustls::pki_types::ServerName::try_from(spec.host.clone())
            .map_err(|e| format!("invalid TLS name {}: {e}", spec.host))?;
        let tls = tokio_rustls::TlsConnector::from(tls_config()?)
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS handshake with {} failed: {e}", spec.host))?;
        Ok(Box::new(tls))
    } else {
        Ok(Box::new(tcp))
    }
}

/// The target's address, with the internal-address block applied.
pub(crate) async fn target_addr(
    spec: &RaceSpec,
    allow_internal: bool,
) -> Result<std::net::SocketAddr, String> {
    let port = spec.url.port_or_known_default().ok_or("URL has no port")?;
    match spec.host.parse::<std::net::IpAddr>() {
        Ok(ip) if !allow_internal && is_internal(ip) => {
            Err(format!("{ip} is an internal address, which is not allowed"))
        }
        Ok(ip) => Ok(std::net::SocketAddr::new(ip, port)),
        Err(_) => resolve(&spec.host, port, allow_internal).await,
    }
}

/// Splits a raw response into (status, head, body), de-chunking the body.
pub fn parse_response(raw: &[u8]) -> Option<(u16, String, Vec<u8>)> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let status = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    let mut body = raw[end + 4..].to_vec();
    let chunked = head.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if chunked {
        body = dechunk(&body);
    }
    Some((status, head.replace("\r\n", "\n"), body))
}

/// Decodes a chunked body; stops quietly at anything malformed or cut off.
pub fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(nl) = b.windows(2).position(|w| w == b"\r\n") {
        let size_txt = String::from_utf8_lossy(&b[..nl]);
        let Ok(size) = usize::from_str_radix(size_txt.split(';').next().unwrap_or("").trim(), 16)
        else {
            break;
        };
        b = &b[nl + 2..];
        if size == 0 || b.len() < size {
            out.extend_from_slice(&b[..size.min(b.len())]);
            break;
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size..];
        if b.starts_with(b"\r\n") {
            b = &b[2..];
        }
    }
    out
}

/// Sends `spec.copies` copies with last-byte synchronisation.
pub async fn race(
    spec: &RaceSpec,
    allow_internal: bool,
    intent: Option<usize>,
) -> Result<RaceOutcome, String> {
    if !(2..=MAX_COPIES).contains(&spec.copies) {
        return Err(format!("copies must be between 2 and {MAX_COPIES}"));
    }
    let wires: Vec<Vec<u8>> = (0..spec.copies)
        .map(|i| build_request(&spec.for_copy(i)?))
        .collect::<Result<_, _>>()?;
    let addr = target_addr(spec, allow_internal).await?;

    // Prime every connection with all but the final byte.
    let mut conns = Vec::with_capacity(spec.copies);
    let mut lasts = Vec::with_capacity(spec.copies);
    for wire in &wires {
        let (prefix, last) = wire.split_at(wire.len() - 1);
        lasts.push(last.to_vec());
        let mut c = connect(spec, addr).await?;
        c.write_all(prefix)
            .await
            .map_err(|e| format!("priming failed: {e}"))?;
        c.flush()
            .await
            .map_err(|e| format!("priming failed: {e}"))?;
        conns.push(c);
    }

    let barrier = Arc::new(Barrier::new(spec.copies));
    let mut tasks = Vec::with_capacity(spec.copies);
    for (mut c, last) in conns.into_iter().zip(lasts) {
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let released = Instant::now();
            let sent_at = Utc::now();
            let write = async {
                c.write_all(&last).await?;
                c.flush().await
            }
            .await;
            if let Err(e) = write {
                return (released, sent_at, Err(format!("release failed: {e}")));
            }
            let mut buf = Vec::new();
            let read = tokio::time::timeout(RESPONSE_TIMEOUT, async {
                let mut tmp = [0u8; 16 * 1024];
                loop {
                    match c.read(&mut tmp).await {
                        Ok(0) => break Ok(()),
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.len() >= BODY_STORE_MAX + 64 * 1024 {
                                break Ok(());
                            }
                        }
                        // A TLS peer that closes without close_notify still sent a full answer.
                        Err(e)
                            if !buf.is_empty() && e.kind() == std::io::ErrorKind::UnexpectedEof =>
                        {
                            break Ok(());
                        }
                        Err(e) => break Err(e),
                    }
                }
            })
            .await;
            let res = match read {
                Err(_) if buf.is_empty() => Err("no response before the timeout".to_string()),
                Ok(Err(e)) if buf.is_empty() => Err(format!("reading the response failed: {e}")),
                _ => Ok((buf, released.elapsed())),
            };
            (released, sent_at, res)
        }));
    }

    let mut exchanges = Vec::with_capacity(spec.copies);
    let mut releases = Vec::with_capacity(spec.copies);
    for (t, wire) in tasks.into_iter().zip(&wires) {
        let request_raw = String::from_utf8_lossy(wire).replace("\r\n", "\n");
        let (released, sent_at, res) = t.await.map_err(|e| format!("race task failed: {e}"))?;
        releases.push(released);
        let mut ex = Exchange {
            id: String::new(),
            intent,
            method: spec.method.trim().to_ascii_uppercase(),
            url: spec.url.to_string(),
            host: spec.host.clone(),
            request_raw,
            status: None,
            response_head: String::new(),
            response_body: String::new(),
            body_truncated: false,
            error: None,
            elapsed_ms: 0,
            identity: None,
            replay: None,
            at: sent_at,
        };
        match res {
            Ok((raw, elapsed)) => {
                ex.elapsed_ms = elapsed.as_millis() as u64;
                match parse_response(&raw) {
                    Some((status, head, mut body)) => {
                        ex.status = Some(status);
                        ex.response_head = head;
                        if body.len() > BODY_STORE_MAX {
                            body.truncate(BODY_STORE_MAX);
                            ex.body_truncated = true;
                        }
                        ex.response_body = String::from_utf8_lossy(&body).into_owned();
                    }
                    None => ex.error = Some("the response could not be parsed as HTTP".into()),
                }
            }
            Err(e) => ex.error = Some(e),
        }
        exchanges.push(ex);
    }
    let release_spread = match (releases.iter().min(), releases.iter().max()) {
        (Some(a), Some(b)) => *b - *a,
        _ => Duration::ZERO,
    };
    Ok(RaceOutcome {
        exchanges,
        release_spread,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(method: &str, url: &str, body: Option<&str>) -> RaceSpec {
        let url = url::Url::parse(url).unwrap();
        RaceSpec {
            method: method.into(),
            host: url.host_str().unwrap().into(),
            url,
            headers: vec![("Cookie".into(), "s=1".into())],
            body: body.map(str::to_string),
            copies: 2,
            canaries: vec![],
        }
    }

    #[test]
    fn wire_format() {
        let w = build_request(&spec(
            "post",
            "https://shop.example.com:8443/redeem?x=1",
            Some("code=A"),
        ))
        .unwrap();
        let t = String::from_utf8(w).unwrap();
        assert!(t.starts_with(
            "POST /redeem?x=1 HTTP/1.1\r\nHost: shop.example.com:8443\r\nCookie: s=1\r\n"
        ));
        assert!(t.contains("Content-Length: 6\r\n"));
        assert!(t.contains("Accept-Encoding: identity\r\n"));
        assert!(t.ends_with("Connection: close\r\n\r\ncode=A"));
    }

    #[test]
    fn rejects_injection_and_host_override() {
        let mut s = spec("GET", "http://a.com/", None);
        s.headers = vec![("X".into(), "1\r\nEvil: 2".into())];
        assert!(build_request(&s).is_err());
        s.headers = vec![("Host".into(), "b.com".into())];
        assert!(build_request(&s).is_err());
        assert!(build_request(&spec("G ET", "http://a.com/", None)).is_err());
    }

    #[test]
    fn parses_and_dechunks() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\n\r\n";
        let (status, head, body) = parse_response(raw).unwrap();
        assert_eq!(status, 200);
        assert!(head.contains("Transfer-Encoding: chunked"));
        assert_eq!(body, b"Wikipedia");
        let plain = b"HTTP/1.1 409 Conflict\r\nContent-Length: 4\r\n\r\nused";
        assert_eq!(parse_response(plain).unwrap().2, b"used");
        assert!(parse_response(b"garbage").is_none());
        assert_eq!(dechunk(b"5\r\nabc"), b"abc", "cut off");
    }
}
