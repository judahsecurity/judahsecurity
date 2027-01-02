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
//! Over HTTP/2 the copies share one connection and their last frames go out
//! together, which the network cannot pull apart.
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

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub struct RaceSpec {
    pub method: String,
    pub url: url::Url,
    pub host: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub copies: usize,
    /// Over HTTP/2, over HTTP/1.1, or whichever the server speaks.
    pub http2: Option<bool>,
}

pub struct RaceOutcome {
    pub exchanges: Vec<Exchange>,
    /// Time between the first and the last final byte being written.
    pub release_spread: Duration,
    pub protocol: &'static str,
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
    let body = spec.body.as_deref().unwrap_or_default();
    if !body.is_empty() && !has("content-length") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    let mut req = req.into_bytes();
    req.extend_from_slice(body);
    if req.len() < 2 {
        return Err("request too short to hold back a final byte".into());
    }
    Ok(req)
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

fn tls_config(h2: bool) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_platform_verifier()
        .map_err(|e| e.to_string())?
        .with_no_client_auth();
    if h2 {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(Arc::new(cfg))
}

/// Where to connect for a URL, with the block on internal addresses.
pub async fn address(
    url: &url::Url,
    host: &str,
    allow_internal: bool,
) -> Result<std::net::SocketAddr, String> {
    let port = url.port_or_known_default().ok_or("URL has no port")?;
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) if !allow_internal && is_internal(ip) => {
            Err(format!("{ip} is an internal address, which is not allowed"))
        }
        Ok(ip) => Ok(std::net::SocketAddr::new(ip, port)),
        Err(_) => resolve(host, port, allow_internal).await,
    }
}

pub async fn connect(
    url: &url::Url,
    host: &str,
    addr: std::net::SocketAddr,
) -> Result<Box<dyn Io>, String> {
    Ok(connect_as(url, host, addr, false).await?.0)
}

/// `connect`, offering HTTP/2 if wanted. Says whether the server took it.
async fn connect_as(
    url: &url::Url,
    host: &str,
    addr: std::net::SocketAddr,
    h2: bool,
) -> Result<(Box<dyn Io>, bool), String> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connecting to {addr} timed out"))?
        .map_err(|e| format!("connecting to {addr} failed: {e}"))?;
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    if url.scheme() == "https" {
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| format!("invalid TLS name {}: {e}", host))?;
        let tls = tokio_rustls::TlsConnector::from(tls_config(h2)?)
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS handshake with {} failed: {e}", host))?;
        let took = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok((Box::new(tls), took))
    } else {
        // Without TLS there is nothing to ask; the server is taken at its word.
        Ok((Box::new(tcp), h2))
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

type Copied = (
    Instant,
    chrono::DateTime<Utc>,
    Result<((u16, String, Vec<u8>), Duration), String>,
);

/// Last-byte synchronisation, one connection per copy.
async fn over_http1(
    spec: &RaceSpec,
    addr: std::net::SocketAddr,
    wire: &[u8],
) -> Result<Vec<Copied>, String> {
    // Prime every connection with all but the final byte.
    let (prefix, last) = wire.split_at(wire.len() - 1);
    let mut conns = Vec::with_capacity(spec.copies);
    for _ in 0..spec.copies {
        let mut c = connect(&spec.url, &spec.host, addr).await?;
        c.write_all(prefix)
            .await
            .map_err(|e| format!("priming failed: {e}"))?;
        c.flush()
            .await
            .map_err(|e| format!("priming failed: {e}"))?;
        conns.push(c);
    }

    let barrier = Arc::new(Barrier::new(spec.copies));
    let last = last.to_vec();
    let mut tasks = Vec::with_capacity(spec.copies);
    for mut c in conns {
        let barrier = barrier.clone();
        let last = last.clone();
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
                _ => parse_response(&buf)
                    .map(|r| (r, released.elapsed()))
                    .ok_or_else(|| "the response could not be parsed as HTTP".to_string()),
            };
            (released, sent_at, res)
        }));
    }
    let mut out = Vec::with_capacity(tasks.len());
    for t in tasks {
        out.push(t.await.map_err(|e| format!("race task failed: {e}"))?);
    }
    Ok(out)
}

/// Bodies of all copies together that fit the first flow-control window.
const H2_BODIES_MAX: usize = 60_000;

/// All copies as streams of one HTTP/2 connection. Each is sent but for its
/// last frame, and the last frames go out together, usually in one packet, so
/// the network cannot pull them apart. `None` if the server declines HTTP/2.
async fn over_http2(
    spec: &RaceSpec,
    addr: std::net::SocketAddr,
) -> Result<Option<Vec<Copied>>, String> {
    let body = spec.body.clone().unwrap_or_default();
    if body.len() * spec.copies > H2_BODIES_MAX {
        return Ok(None);
    }
    let (io, h2) = connect_as(&spec.url, &spec.host, addr, true).await?;
    if !h2 {
        return Ok(None);
    }
    let err = |e: h2::Error| format!("HTTP/2 failed: {e}");
    let (mut client, conn) = tokio::time::timeout(CONNECT_TIMEOUT, h2::client::handshake(io))
        .await
        .map_err(|_| "the HTTP/2 handshake timed out")?
        .map_err(err)?;
    let conn = tokio::spawn(conn);
    let _close = Abort(conn.abort_handle());

    let mut req = axum::http::Request::builder()
        .method(spec.method.trim().to_ascii_uppercase().as_str())
        .uri(spec.url.as_str());
    let has = |n: &str| spec.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    for (k, v) in &spec.headers {
        // These belong to one HTTP/1.1 connection.
        let hop = [
            "connection",
            "transfer-encoding",
            "content-length",
            "upgrade",
        ];
        if !hop.iter().any(|h| k.eq_ignore_ascii_case(h)) {
            req = req.header(k.as_str(), v.as_str());
        }
    }
    if !has("user-agent") {
        req = req.header(
            "user-agent",
            concat!(
                "Mozilla/5.0 (compatible; JudahDavid/",
                env!("CARGO_PKG_VERSION"),
                "; authorized security test)"
            ),
        );
    }
    if !has("accept-encoding") {
        req = req.header("accept-encoding", "identity");
    }
    if !body.is_empty() {
        req = req.header("content-length", body.len());
    }
    let req = req.body(()).map_err(|e| format!("invalid request: {e}"))?;

    let split = body.len().saturating_sub(1);
    let mut streams = Vec::with_capacity(spec.copies);
    for _ in 0..spec.copies {
        client = tokio::time::timeout(CONNECT_TIMEOUT, client.ready())
            .await
            .map_err(|_| "the server allows fewer streams at once than copies")?
            .map_err(err)?;
        let (answer, mut stream) = client.send_request(req.clone(), false).map_err(err)?;
        if split > 0 {
            let first = axum::body::Bytes::copy_from_slice(&body[..split]);
            stream.send_data(first, false).map_err(err)?;
        }
        streams.push((answer, stream));
    }
    // Everything but the last frames must have arrived first.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut tasks = Vec::with_capacity(spec.copies);
    let mut released = Vec::with_capacity(spec.copies);
    for (_, stream) in &mut streams {
        let last = axum::body::Bytes::copy_from_slice(&body[split..]);
        released.push((Instant::now(), Utc::now(), stream.send_data(last, true)));
    }
    for ((answer, stream), (at, sent_at, sent)) in streams.into_iter().zip(released) {
        tasks.push(tokio::spawn(async move {
            let _open = stream;
            let read = async {
                sent?;
                let (head, mut data) = answer.await?.into_parts();
                let mut text = format!("HTTP/2 {}", head.status);
                for (k, v) in &head.headers {
                    text.push_str(&format!("\n{k}: {}", String::from_utf8_lossy(v.as_bytes())));
                }
                let mut got = Vec::new();
                while let Some(part) = data.data().await {
                    let part = part?;
                    let _ = data.flow_control().release_capacity(part.len());
                    got.extend_from_slice(&part);
                    if got.len() > BODY_STORE_MAX {
                        break;
                    }
                }
                Ok((head.status.as_u16(), text, got))
            };
            let res = match tokio::time::timeout(RESPONSE_TIMEOUT, read).await {
                Err(_) => Err("no response before the timeout".to_string()),
                Ok(Err(e)) => Err(err(e)),
                Ok(Ok(r)) => Ok((r, at.elapsed())),
            };
            (at, sent_at, res)
        }));
    }
    let mut out = Vec::with_capacity(tasks.len());
    for t in tasks {
        out.push(t.await.map_err(|e| format!("race task failed: {e}"))?);
    }
    Ok(Some(out))
}

/// Ends the connection's task when the race is over, also when it is cut off.
struct Abort(tokio::task::AbortHandle);

impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Sends `spec.copies` copies so they arrive together.
pub async fn race(
    spec: &RaceSpec,
    allow_internal: bool,
    intent: Option<usize>,
) -> Result<RaceOutcome, String> {
    if !(2..=MAX_COPIES).contains(&spec.copies) {
        return Err(format!("copies must be between 2 and {MAX_COPIES}"));
    }
    let wire = build_request(spec)?;
    let addr = address(&spec.url, &spec.host, allow_internal).await?;

    let want_h2 = spec.http2.unwrap_or(spec.url.scheme() == "https");
    let over_h2 = if want_h2 {
        over_http2(spec, addr).await?
    } else {
        None
    };
    if over_h2.is_none() && spec.http2 == Some(true) {
        return Err("the server does not speak HTTP/2".into());
    }
    let (protocol, copies) = match over_h2 {
        Some(c) => ("HTTP/2", c),
        None => ("HTTP/1.1", over_http1(spec, addr, &wire).await?),
    };

    let request_raw = crate::net::recorded(&wire).replace("\r\n", "\n");
    let mut exchanges = Vec::with_capacity(spec.copies);
    let mut releases = Vec::with_capacity(spec.copies);
    for (released, sent_at, res) in copies {
        releases.push(released);
        let mut ex = Exchange {
            id: String::new(),
            intent,
            method: spec.method.trim().to_ascii_uppercase(),
            url: spec.url.to_string(),
            host: spec.host.clone(),
            request_raw: request_raw.clone(),
            status: None,
            response_head: String::new(),
            response_body: String::new(),
            body_truncated: false,
            error: None,
            elapsed_ms: 0,
            identity: None,
            replay: None,
            visit: None,
            callback: None,
            received: None,
            test: None,
            imported: None,
            at: sent_at,
        };
        match res {
            Ok(((status, head, mut body), elapsed)) => {
                ex.elapsed_ms = elapsed.as_millis() as u64;
                ex.status = Some(status);
                ex.response_head = head;
                if body.len() > BODY_STORE_MAX {
                    body.truncate(BODY_STORE_MAX);
                    ex.body_truncated = true;
                }
                ex.response_body = String::from_utf8_lossy(&body).into_owned();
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
        protocol,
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
            body: body.map(|b| b.as_bytes().to_vec()),
            copies: 2,
            http2: None,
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
