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
//! Where an https server speaks HTTP/2, every copy goes over one connection
//! instead, as a stream of its own, and the last frames of all streams leave
//! in one write (the "single-packet" technique). They then arrive together
//! whatever the network does, where separate connections arrive apart by its
//! jitter.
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

pub struct RaceSpec {
    pub method: String,
    pub url: url::Url,
    pub host: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub copies: usize,
}

pub struct RaceOutcome {
    pub exchanges: Vec<Exchange>,
    /// Time between the first and the last final byte being written.
    pub release_spread: Duration,
    pub how: &'static str,
}

const HTTP1: &str = "last-byte synchronisation over HTTP/1.1";
const HTTP2: &str = "one packet over HTTP/2";

/// When a copy was released, and its status, head and body, and how long the
/// answer took.
type Answer = Result<(u16, String, Vec<u8>, Duration), String>;
type Copy = (Instant, chrono::DateTime<Utc>, Answer);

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
        cfg.alpn_protocols = vec![b"h2".to_vec()];
    }
    Ok(Arc::new(cfg))
}

async fn connect(
    spec: &RaceSpec,
    addr: std::net::SocketAddr,
    http2: bool,
) -> Result<Box<dyn Io>, String> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connecting to {addr} timed out"))?
        .map_err(|e| format!("connecting to {addr} failed: {e}"))?;
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    if spec.url.scheme() == "https" {
        let name = rustls::pki_types::ServerName::try_from(spec.host.clone())
            .map_err(|e| format!("invalid TLS name {}: {e}", spec.host))?;
        let tls = tokio_rustls::TlsConnector::from(tls_config(http2)?)
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS handshake with {} failed: {e}", spec.host))?;
        if http2 && tls.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err("the server does not offer HTTP/2".into());
        }
        Ok(Box::new(tls))
    } else {
        Ok(Box::new(tcp))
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
    let wire = build_request(spec)?;
    let port = spec.url.port_or_known_default().ok_or("URL has no port")?;
    let addr = match spec.host.parse::<std::net::IpAddr>() {
        Ok(ip) if !allow_internal && is_internal(ip) => {
            return Err(format!("{ip} is an internal address, which is not allowed"));
        }
        Ok(ip) => std::net::SocketAddr::new(ip, port),
        Err(_) => resolve(&spec.host, port, allow_internal).await?,
    };

    if spec.url.scheme() == "https" {
        // Nothing was released if this fails, so the other way is still open.
        let ready = async { prime_h2(connect(spec, addr, true).await?, spec).await };
        match tokio::time::timeout(CONNECT_TIMEOUT, ready).await {
            Ok(Ok(primed)) => {
                let (copies, spread) = primed.release().await;
                let raw = as_http2(&wire);
                return Ok(outcome(spec, intent, &raw, copies, spread, HTTP2));
            }
            Ok(Err(why)) => tracing::debug!("race without HTTP/2: {why}"),
            Err(_) => tracing::debug!("race without HTTP/2: timed out"),
        }
    }

    // Prime every connection with all but the final byte.
    let (prefix, last) = wire.split_at(wire.len() - 1);
    let mut conns = Vec::with_capacity(spec.copies);
    for _ in 0..spec.copies {
        let mut c = connect(spec, addr, false).await?;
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
                    .map(|(status, head, body)| (status, head, body, released.elapsed()))
                    .ok_or("the response could not be parsed as HTTP".into()),
            };
            (released, sent_at, res)
        }));
    }

    let mut copies = Vec::with_capacity(spec.copies);
    for t in tasks {
        copies.push(t.await.map_err(|e| format!("race task failed: {e}"))?);
    }
    let releases = || copies.iter().map(|(at, _, _): &Copy| *at);
    let spread = match (releases().min(), releases().max()) {
        (Some(a), Some(b)) => b - a,
        _ => Duration::ZERO,
    };
    let raw = String::from_utf8_lossy(&wire).replace("\r\n", "\n");
    Ok(outcome(spec, intent, &raw, copies, spread, HTTP1))
}

fn outcome(
    spec: &RaceSpec,
    intent: Option<usize>,
    request_raw: &str,
    copies: Vec<Copy>,
    release_spread: Duration,
    how: &'static str,
) -> RaceOutcome {
    let exchange = |(_, at, answer): Copy| {
        let mut ex = Exchange {
            id: String::new(),
            intent,
            method: spec.method.trim().to_ascii_uppercase(),
            url: spec.url.to_string(),
            host: spec.host.clone(),
            request_raw: request_raw.into(),
            status: None,
            response_head: String::new(),
            response_body: String::new(),
            body_truncated: false,
            error: None,
            elapsed_ms: 0,
            identity: None,
            replay: None,
            at,
        };
        match answer {
            Ok((status, head, mut body, elapsed)) => {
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
        ex
    };
    RaceOutcome {
        exchanges: copies.into_iter().map(exchange).collect(),
        release_spread,
        how,
    }
}

// ---------- HTTP/2 ----------

/// The recorded request, as sent over HTTP/2.
fn as_http2(wire: &[u8]) -> String {
    String::from_utf8_lossy(wire)
        .replace("\r\n", "\n")
        .replacen(" HTTP/1.1\n", " HTTP/2\n", 1)
        .replacen("Connection: close\n", "", 1)
}

/// Headers that belong to one HTTP/1.1 connection and are refused in HTTP/2.
const CONNECTION_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

fn h2_request(spec: &RaceSpec) -> Result<http::Request<()>, String> {
    // Built and checked once, for both ways of sending.
    let wire = String::from_utf8(build_request(spec)?).map_err(|e| e.to_string())?;
    let head = wire.split("\r\n\r\n").next().unwrap_or_default();
    let mut req = http::Request::builder()
        .version(http::Version::HTTP_2)
        .method(spec.method.trim().to_ascii_uppercase().as_str())
        .uri(spec.url.as_str());
    for (k, v) in head.lines().skip(2).filter_map(|l| l.split_once(": ")) {
        if !CONNECTION_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
            req = req.header(k, v);
        }
    }
    req.body(()).map_err(|e| e.to_string())
}

/// Bytes of all bodies together that fit the window a server grants at the
/// start. More could leave a stream waiting when the others are released.
const H2_BODIES_MAX: usize = 60_000;
/// Time for the first frames to arrive before the last ones are sent.
const SETTLE: Duration = Duration::from_millis(100);

type Conn = h2::client::Connection<Box<dyn Io>, bytes::Bytes>;
type Stream = (h2::client::ResponseFuture, h2::SendStream<bytes::Bytes>);

struct Primed {
    conn: Conn,
    streams: Vec<Stream>,
    last: bytes::Bytes,
}

/// Runs `f` while the connection does its work.
async fn drive<T>(conn: &mut Conn, f: impl Future<Output = T>) -> Result<T, String> {
    tokio::select! {
        r = f => Ok(r),
        end = conn => Err(end.err().map_or("the connection closed".into(), |e| e.to_string())),
    }
}

/// Opens a stream for each copy and sends all of it but the last frame.
async fn prime_h2(io: Box<dyn Io>, spec: &RaceSpec) -> Result<Primed, String> {
    let body = spec.body.clone().unwrap_or_default().into_bytes();
    if body.len() * spec.copies > H2_BODIES_MAX {
        return Err("the bodies are too long to be sent at once".into());
    }
    let request = h2_request(spec)?;
    let mut body = bytes::Bytes::from(body);
    let last = body.split_off(body.len().saturating_sub(1));
    let (mut client, mut conn) = h2::client::Builder::new()
        .initial_window_size(4 << 20)
        .initial_connection_window_size(16 << 20)
        .handshake::<_, bytes::Bytes>(io)
        .await
        .map_err(|e| e.to_string())?;
    // The server says first how many streams it takes.
    drive(&mut conn, tokio::time::sleep(SETTLE)).await?;
    if conn.max_concurrent_send_streams() < spec.copies {
        return Err("the server does not take that many streams".into());
    }
    let mut streams = Vec::with_capacity(spec.copies);
    for _ in 0..spec.copies {
        client = drive(&mut conn, client.ready())
            .await?
            .map_err(|e| e.to_string())?;
        let (answer, mut stream) = client
            .send_request(request.clone(), false)
            .map_err(|e| e.to_string())?;
        if !body.is_empty() {
            stream
                .send_data(body.clone(), false)
                .map_err(|e| e.to_string())?;
        }
        streams.push((answer, stream));
    }
    drive(&mut conn, tokio::time::sleep(SETTLE)).await?;
    Ok(Primed {
        conn,
        streams,
        last,
    })
}

impl Primed {
    /// Queues every last frame before the connection runs again, so they
    /// leave together, and collects the answers.
    async fn release(self) -> (Vec<Copy>, Duration) {
        let Self {
            mut conn,
            streams,
            last,
        } = self;
        let (start, at) = (Instant::now(), Utc::now());
        let mut answers = Vec::with_capacity(streams.len());
        for (answer, mut stream) in streams {
            let sent = stream.send_data(last.clone(), true);
            answers.push((answer, sent.map_err(|e| format!("release failed: {e}"))));
        }
        let spread = start.elapsed();
        let mut tasks = Vec::with_capacity(answers.len());
        for (answer, sent) in answers {
            tasks.push(tokio::spawn(async move {
                sent?;
                tokio::time::timeout(RESPONSE_TIMEOUT, read_h2(answer, start))
                    .await
                    .map_err(|_| "no response before the timeout".to_string())?
            }));
        }
        let all = async {
            let mut out: Vec<Copy> = Vec::new();
            for t in tasks {
                let res = t.await.map_err(|e| format!("race task failed: {e}"));
                out.push((start, at, res.and_then(|r| r)));
            }
            out
        };
        tokio::pin!(all);
        let copies = tokio::select! {
            copies = &mut all => copies,
            // Each stream has its answer or an error by then.
            _ = &mut conn => all.await,
        };
        (copies, spread)
    }
}

async fn read_h2(answer: h2::client::ResponseFuture, start: Instant) -> Answer {
    let failed = |e: h2::Error| format!("reading the response failed: {e}");
    let (parts, mut stream) = answer.await.map_err(failed)?.into_parts();
    let mut head = format!("HTTP/2 {}\n", parts.status);
    for (k, v) in &parts.headers {
        head.push_str(&format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes())));
    }
    let mut body = Vec::new();
    while let Some(chunk) = stream.data().await {
        let chunk = chunk.map_err(failed)?;
        let _ = stream.flow_control().release_capacity(chunk.len());
        body.extend_from_slice(&chunk);
        if body.len() > BODY_STORE_MAX {
            break;
        }
    }
    Ok((parts.status.as_u16(), head, body, start.elapsed()))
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

    /// Notes the size of each write.
    struct Counted {
        io: tokio::io::DuplexStream,
        writes: Arc<std::sync::Mutex<Vec<usize>>>,
    }

    impl AsyncRead for Counted {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Counted {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.writes.lock().unwrap().push(buf.len());
            std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    /// An HTTP/2 server that answers each stream with its number, method,
    /// path, a header and body, once the request is complete.
    async fn h2_server(io: tokio::io::DuplexStream, streams: u32) {
        let mut conn = h2::server::Builder::new()
            .max_concurrent_streams(streams)
            .handshake::<_, bytes::Bytes>(io)
            .await
            .unwrap();
        let mut n = 0;
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            n += 1;
            tokio::spawn(async move {
                let (parts, mut body) = req.into_parts();
                let mut got = Vec::new();
                while let Some(Ok(c)) = body.data().await {
                    got.extend_from_slice(&c);
                }
                let text = format!(
                    "{n} {} {} {:?} {}",
                    parts.method,
                    parts.uri,
                    parts.headers["cookie"],
                    String::from_utf8_lossy(&got)
                );
                let res = http::Response::builder().status(201).body(()).unwrap();
                let mut s = respond.send_response(res, false).unwrap();
                s.send_data(text.into(), true).unwrap();
            });
        }
    }

    #[tokio::test]
    async fn http2_copies_are_released_in_one_write() {
        for body in [Some("code=A"), None] {
            let (client, server) = tokio::io::duplex(1 << 20);
            tokio::spawn(h2_server(server, 100));
            let writes: Arc<std::sync::Mutex<Vec<usize>>> = Arc::default();
            let mut s = spec("POST", "https://a.com/redeem?x=1", body);
            s.copies = 20;
            s.headers.push(("Connection".into(), "close".into()));
            let io = Counted {
                io: client,
                writes: writes.clone(),
            };
            let primed = prime_h2(Box::new(io), &s).await.unwrap();
            writes.lock().unwrap().clear();
            let (copies, spread) = primed.release().await;
            // 20 frames of 9 bytes, and a last byte each if there is a body.
            let want = 20 * (9 + body.map_or(0, |_| 1));
            assert_eq!(writes.lock().unwrap()[0], want);

            let out = outcome(&s, None, "", copies, spread, HTTP2);
            assert_eq!(out.exchanges.len(), 20);
            for ex in &out.exchanges {
                assert_eq!(ex.status, Some(201), "{:?}", ex.error);
                let end = format!(
                    "POST https://a.com/redeem?x=1 \"s=1\" {}",
                    body.unwrap_or_default()
                );
                assert!(ex.response_body.ends_with(&end), "{}", ex.response_body);
            }
        }
    }

    #[tokio::test]
    async fn http2_is_left_alone_where_it_cannot_hold_every_copy() {
        let (client, server) = tokio::io::duplex(1 << 20);
        tokio::spawn(h2_server(server, 1));
        let s = spec("POST", "https://a.com/redeem", Some("code=A"));
        let e = prime_h2(Box::new(client), &s).await.err().unwrap();
        assert!(e.contains("that many streams"), "{e}");
        let raw = as_http2(&build_request(&s).unwrap());
        assert!(raw.starts_with("POST /redeem HTTP/2\nHost: a.com\n"));
        assert!(!raw.contains("Connection"));
    }
}
