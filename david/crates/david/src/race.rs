//! Race-condition requests: several requests released so they reach the server
//! at the same moment. That is what exposes check-then-act bugs such as a
//! single-use coupon redeemed twice.
//!
//! Two ways, chosen by what the server speaks:
//! - HTTP/2: every request is a stream of one connection, sent except for its
//!   last frame. The last frames are collected and written at once, so they
//!   fit one packet and network jitter cannot pull them apart.
//! - HTTP/1.1: one connection per request, each written except for its last
//!   byte; then the last bytes are written together.
//!
//! Connections go straight to the target, not through an HTTP proxy, because
//! the technique needs raw control of each socket. Names are resolved with
//! the same internal-address block as every other request.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use david_core::Exchange;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Barrier;
use tokio::time::Instant;

use crate::identities::Identity;
use crate::net::{BODY_STORE_MAX, is_internal};
use crate::prove::{Sender, settle_identity};

/// Requests released together, whatever mix they are.
pub const MAX_COPIES: usize = 20;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);
/// Bodies of one HTTP/2 burst: they must fit the window a server starts with.
const H2_BODIES_MAX: usize = 48 * 1024;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Clone)]
pub struct RaceSpec {
    pub method: String,
    pub url: url::Url,
    pub host: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

pub struct RaceOutcome {
    /// One per request, in the order given.
    pub exchanges: Vec<Exchange>,
    /// How they were released, for the reader.
    pub how: String,
}

/// What came back for one request.
struct Answer {
    sent_at: DateTime<Utc>,
    elapsed: Duration,
    got: Result<(u16, String, Vec<u8>), String>,
}

/// The method and every header, with those added that a client always sends.
fn prepared(spec: &RaceSpec) -> Result<(String, Vec<(String, String)>), String> {
    let method = spec.method.trim().to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!("invalid HTTP method {:?}", spec.method));
    }
    for (k, v) in &spec.headers {
        if k.eq_ignore_ascii_case("host") {
            return Err("overriding the Host header is not allowed".into());
        }
        if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            return Err(format!("header {k:?} contains a line break or colon"));
        }
    }
    let mut out = spec.headers.clone();
    let mut default = |name: &str, value: String| {
        if !out.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)) {
            out.push((name.into(), value));
        }
    };
    default(
        "User-Agent",
        concat!(
            "Mozilla/5.0 (compatible; JudahDavid/",
            env!("CARGO_PKG_VERSION"),
            "; authorized security test)"
        )
        .into(),
    );
    // Plain bodies, so responses can be quoted as evidence.
    default("Accept-Encoding", "identity".into());
    let body = spec.body.as_deref().unwrap_or_default();
    if !body.is_empty() {
        default("Content-Length", body.len().to_string());
    }
    Ok((method, out))
}

pub fn host_header(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

pub fn path_and_query(url: &url::Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    }
}

/// The request exactly as it goes on the wire over HTTP/1.1.
pub fn build_request(spec: &RaceSpec) -> Result<Vec<u8>, String> {
    let (method, headers) = prepared(spec)?;
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\n",
        path_and_query(&spec.url),
        host_header(&spec.url)
    );
    for (k, v) in &headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    let mut req = req.into_bytes();
    req.extend_from_slice(spec.body.as_deref().unwrap_or_default());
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

fn tls_config() -> Result<rustls::ClientConfig, String> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_platform_verifier()
        .map_err(|e| e.to_string())?
        .with_no_client_auth())
}

/// Where a URL leads, with internal addresses refused unless allowed.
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

/// Opens a connection; `true` if the server chose HTTP/2 on it.
async fn connect_with(
    url: &url::Url,
    host: &str,
    addr: std::net::SocketAddr,
    tls: &rustls::ClientConfig,
    offer_h2: bool,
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
    let mut tls = tls.clone();
    if offer_h2 {
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    let handshake = tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(name, tcp);
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, handshake)
        .await
        .map_err(|_| format!("TLS handshake with {host} timed out"))?
        .map_err(|e| format!("TLS handshake with {host} failed: {e}"))?;
    let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    Ok((Box::new(stream), h2))
}

/// An HTTP/1.1 connection for bytes that no HTTP client would send.
pub async fn connect(
    url: &url::Url,
    host: &str,
    addr: std::net::SocketAddr,
) -> Result<Box<dyn Io>, String> {
    Ok(connect_with(url, host, addr, &tls_config()?, false)
        .await?
        .0)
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

// ---------- HTTP/2, one packet ----------

#[derive(Default)]
struct Held {
    on: bool,
    bytes: Vec<u8>,
    waker: Option<Waker>,
}

impl Held {
    /// Complete frames kept back that end a request.
    fn last_frames(&self) -> usize {
        let (mut at, mut n) = (0, 0);
        while let Some(h) = self.bytes.get(at..at + 9) {
            at += 9 + u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
            // Type 0 is DATA, flag 1 ends the stream.
            if at <= self.bytes.len() && h[3] == 0 && h[4] & 1 == 1 {
                n += 1;
            }
        }
        n
    }
}

/// A connection whose writes can be kept back, then made as a single one.
struct Gate<I> {
    io: I,
    held: Arc<Mutex<Held>>,
}

impl<I: Io> Gate<I> {
    /// Writes what was kept back. Ready once nothing is.
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut held = self.held.lock().expect("gate poisoned");
        while !held.bytes.is_empty() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &held.bytes))?;
            if n == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
            }
            held.bytes.drain(..n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<I: Io> AsyncRead for Gate<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<I: Io> AsyncWrite for Gate<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        {
            let mut held = self.held.lock().expect("gate poisoned");
            if held.on {
                held.bytes.extend_from_slice(buf);
                return Poll::Ready(Ok(buf.len()));
            }
        }
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        {
            let mut held = self.held.lock().expect("gate poisoned");
            if held.on {
                held.waker = Some(cx.waker().clone());
                return Poll::Ready(Ok(()));
            }
        }
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Stops the task that drives a connection when the burst is over.
struct Driver(tokio::task::JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Sends every request over one HTTP/2 connection with all last frames in one
/// write. `Err` means that no request was completed.
async fn single_packet<I: Io + 'static>(io: I, specs: &[RaceSpec]) -> Result<Vec<Answer>, String> {
    let err = |e: h2::Error| format!("HTTP/2: {e}");
    let held = Arc::new(Mutex::new(Held::default()));
    let gate = Gate {
        io,
        held: held.clone(),
    };
    let (mut client, mut conn) = h2::client::Builder::new()
        .enable_push(false)
        .initial_window_size(1 << 20)
        .initial_connection_window_size(1 << 24)
        .handshake::<_, Bytes>(gate)
        .await
        .map_err(err)?;
    let mut ping = conn.ping_pong().ok_or("HTTP/2: no ping")?;
    let _driver = Driver(tokio::spawn(async move {
        let _ = conn.await;
    }));
    // The server's limits have arrived once it answers.
    ping.ping(h2::Ping::opaque()).await.map_err(err)?;
    if client.current_max_send_streams() < specs.len() {
        return Err("HTTP/2: the server allows too few requests at once".into());
    }

    let mut open = Vec::with_capacity(specs.len());
    for spec in specs {
        let (method, headers) = prepared(spec)?;
        let mut req = http::Request::builder()
            .method(method.as_str())
            .uri(spec.url.as_str());
        for (k, v) in &headers {
            let hop = ["connection", "transfer-encoding", "keep-alive", "upgrade"];
            if !hop.iter().any(|h| k.eq_ignore_ascii_case(h)) {
                req = req.header(k, v);
            }
        }
        let req = req.body(()).map_err(|e| e.to_string())?;
        client = client.ready().await.map_err(err)?;
        let (answer, mut stream) = client.send_request(req, false).map_err(err)?;
        let mut body = Bytes::from(spec.body.clone().unwrap_or_default());
        let last = body.split_off(body.len().saturating_sub(1));
        if !body.is_empty() {
            stream.send_data(body, false).map_err(err)?;
        }
        open.push((answer, stream, last));
    }
    // Answered twice, everything sent so far has reached the server.
    for _ in 0..2 {
        ping.ping(h2::Ping::opaque()).await.map_err(err)?;
    }

    held.lock().expect("gate poisoned").on = true;
    let mut answers = Vec::with_capacity(open.len());
    for (answer, mut stream, last) in open {
        stream.send_data(last, true).map_err(err)?;
        // Dropping the stream before it is answered would reset it.
        answers.push((answer, stream));
    }
    let waiting = Instant::now();
    while held.lock().expect("gate poisoned").last_frames() < specs.len() {
        if waiting.elapsed() > Duration::from_secs(5) {
            return Err("HTTP/2: the last frames could not be collected".into());
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let sent_at = Utc::now();
    let released = Instant::now();
    let waker = {
        let mut h = held.lock().expect("gate poisoned");
        h.on = false;
        h.waker.take()
    };
    if let Some(w) = waker {
        w.wake();
    }

    let tasks: Vec<_> = answers
        .into_iter()
        .map(|(answer, stream)| {
            tokio::spawn(async move {
                let _stream = stream;
                let got = tokio::time::timeout(RESPONSE_TIMEOUT, read_h2(answer))
                    .await
                    .unwrap_or_else(|_| Err("no response before the timeout".into()));
                (got, released.elapsed())
            })
        })
        .collect();
    let mut out = Vec::with_capacity(tasks.len());
    for t in tasks {
        let (got, elapsed) = t
            .await
            .unwrap_or_else(|e| (Err(format!("race task failed: {e}")), Duration::ZERO));
        out.push(Answer {
            sent_at,
            elapsed,
            got,
        });
    }
    Ok(out)
}

async fn read_h2(answer: h2::client::ResponseFuture) -> Result<(u16, String, Vec<u8>), String> {
    let res = answer.await.map_err(|e| format!("HTTP/2: {e}"))?;
    let status = res.status();
    let mut head = format!("HTTP/2 {status}\n");
    for (k, v) in res.headers() {
        head.push_str(&format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes())));
    }
    let mut stream = res.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = stream.data().await {
        // What came before a reset is still an answer.
        let Ok(chunk) = chunk else { break };
        let _ = stream.flow_control().release_capacity(chunk.len());
        body.extend_from_slice(&chunk);
        if body.len() > BODY_STORE_MAX {
            break;
        }
    }
    Ok((status.as_u16(), head, body))
}

// ---------- HTTP/1.1, last byte ----------

/// Returns the answers and the time between the first and the last release.
async fn last_byte(
    specs: &[RaceSpec],
    addrs: &[std::net::SocketAddr],
    tls: &rustls::ClientConfig,
) -> Result<(Vec<Answer>, Duration), String> {
    // Prime every connection with all but the final byte.
    let mut conns = Vec::with_capacity(specs.len());
    for (spec, addr) in specs.iter().zip(addrs) {
        let mut wire = build_request(spec)?;
        let last = wire.split_off(wire.len() - 1);
        let (mut c, _) = connect_with(&spec.url, &spec.host, *addr, tls, false).await?;
        c.write_all(&wire)
            .await
            .map_err(|e| format!("priming failed: {e}"))?;
        c.flush()
            .await
            .map_err(|e| format!("priming failed: {e}"))?;
        conns.push((c, last));
    }

    let barrier = Arc::new(Barrier::new(specs.len()));
    let mut tasks = Vec::with_capacity(specs.len());
    for (mut c, last) in conns {
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let (released, sent_at) = (Instant::now(), Utc::now());
            let got = match write_all(&mut c, &last).await {
                Err(e) => Err(format!("release failed: {e}")),
                Ok(()) => read_h1(&mut c, RESPONSE_TIMEOUT).await,
            };
            let elapsed = released.elapsed();
            (
                released,
                Answer {
                    sent_at,
                    elapsed,
                    got,
                },
            )
        }));
    }
    let mut answers = Vec::with_capacity(tasks.len());
    let mut releases = Vec::with_capacity(tasks.len());
    for t in tasks {
        let (released, answer) = t.await.map_err(|e| format!("race task failed: {e}"))?;
        releases.push(released);
        answers.push(answer);
    }
    let spread = match (releases.iter().min(), releases.iter().max()) {
        (Some(a), Some(b)) => *b - *a,
        _ => Duration::ZERO,
    };
    Ok((answers, spread))
}

pub async fn write_all(c: &mut Box<dyn Io>, bytes: &[u8]) -> std::io::Result<()> {
    c.write_all(bytes).await?;
    c.flush().await
}

/// Reads until the server closes the connection.
pub async fn read_h1(
    c: &mut Box<dyn Io>,
    timeout: Duration,
) -> Result<(u16, String, Vec<u8>), String> {
    let mut buf = Vec::new();
    let read = tokio::time::timeout(timeout, async {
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
                Err(e) => break Err(e),
            }
        }
    })
    .await;
    match read {
        Err(_) if buf.is_empty() => Err("no response before the timeout".into()),
        Ok(Err(e)) if buf.is_empty() => Err(format!("reading the response failed: {e}")),
        // A peer that closes without a proper TLS end still sent an answer.
        _ => parse_response(&buf).ok_or("the response could not be parsed as HTTP".into()),
    }
}

/// Sends all requests so that they are complete at the same moment.
pub async fn race(
    specs: &[RaceSpec],
    allow_internal: bool,
    intent: Option<usize>,
) -> Result<RaceOutcome, String> {
    race_with(specs, allow_internal, intent, &tls_config()?).await
}

async fn race_with(
    specs: &[RaceSpec],
    allow_internal: bool,
    intent: Option<usize>,
    tls: &rustls::ClientConfig,
) -> Result<RaceOutcome, String> {
    if !(2..=MAX_COPIES).contains(&specs.len()) {
        return Err(format!(
            "between 2 and {MAX_COPIES} requests can be sent together"
        ));
    }
    let mut addrs = Vec::with_capacity(specs.len());
    for s in specs {
        prepared(s)?;
        let known = specs.iter().zip(&addrs).find(|(p, _)| p.host == s.host);
        let same_port = |a: &std::net::SocketAddr| Some(a.port()) == s.url.port_or_known_default();
        addrs.push(match known {
            Some((_, a)) if same_port(a) => *a,
            _ => address(&s.url, &s.host, allow_internal).await?,
        });
    }

    let first = &specs[0];
    let bodies: usize = specs
        .iter()
        .map(|s| s.body.as_ref().map_or(0, Vec::len))
        .sum();
    let one_origin = specs.iter().all(|s| s.url.origin() == first.url.origin());
    let mut over_h2 = None;
    if first.url.scheme() == "https" && one_origin && bodies <= H2_BODIES_MAX {
        let (io, h2) = connect_with(&first.url, &first.host, addrs[0], tls, true).await?;
        if h2 {
            let sent = tokio::time::timeout(Duration::from_secs(60), single_packet(io, specs));
            match sent.await {
                Ok(Ok(answers)) => over_h2 = Some(answers),
                Ok(Err(why)) => tracing::info!("{why}; racing over HTTP/1.1 instead"),
                // Some may have been completed, so they are not sent again.
                Err(_) => return Err("the HTTP/2 race did not end in time".into()),
            }
        }
    }
    let h2 = over_h2.is_some();
    let (answers, how) = match over_h2 {
        Some(a) => (a, "in one packet over HTTP/2".to_string()),
        None => {
            let (a, spread) = last_byte(specs, &addrs, tls).await?;
            let us = spread.as_micros();
            (a, format!("within {us} us over HTTP/1.1"))
        }
    };

    let mut exchanges = Vec::with_capacity(specs.len());
    for (spec, a) in specs.iter().zip(answers) {
        let mut request_raw = crate::net::recorded(&build_request(spec)?).replace("\r\n", "\n");
        if h2 {
            request_raw = request_raw
                .replacen(" HTTP/1.1\n", " HTTP/2\n", 1)
                .replacen("Connection: close\n", "", 1);
        }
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
            elapsed_ms: a.elapsed.as_millis() as u64,
            identity: None,
            replay: None,
            visit: None,
            probe: None,
            callback: None,
            received: None,
            at: a.sent_at,
        };
        match a.got {
            Ok((status, head, mut body)) => {
                ex.status = Some(status);
                ex.response_head = head;
                ex.body_truncated = body.len() > BODY_STORE_MAX;
                body.truncate(BODY_STORE_MAX);
                ex.response_body = String::from_utf8_lossy(&body).into_owned();
            }
            Err(e) => ex.error = Some(e),
        }
        exchanges.push(ex);
    }
    Ok(RaceOutcome { exchanges, how })
}

/// Races requests, each as its own account, and records every one. The
/// exchanges come back with their ids.
pub async fn burst(
    s: &Sender<'_>,
    mut requests: Vec<(RaceSpec, Option<Arc<Identity>>)>,
) -> Result<RaceOutcome, String> {
    let gov = s.net.governor();
    let mut hosts: Vec<String> = requests.iter().map(|(r, _)| r.host.clone()).collect();
    hosts.sort();
    hosts.dedup();
    // One ticket per host for the burst: it waits out any backoff. The burst
    // itself is the point of the test, so it is not spread out.
    let mut tickets = Vec::new();
    for h in &hosts {
        tickets.push(gov.acquire(h).await?);
    }
    for (spec, id) in &mut requests {
        if let Some(id) = id {
            id.apply(&mut spec.headers);
        }
    }
    let secrets = s.identities.secrets();
    let specs: Vec<RaceSpec> = requests.iter().map(|(r, _)| r.clone()).collect();
    let mut out = race(&specs, s.net.allow_internal(), s.intent).await?;
    for h in &hosts {
        let n = specs.iter().filter(|r| r.host == *h).count() as u64;
        gov.note_burst(h, n - 1);
    }
    for (ex, (_, id)) in out.exchanges.iter_mut().zip(&requests) {
        let scrub = |t: &str| crate::identities::scrub(t, &secrets);
        ex.request_raw = scrub(&ex.request_raw);
        ex.response_head = scrub(&ex.response_head);
        ex.response_body = scrub(&ex.response_body);
        if let Some(id) = id {
            settle_identity(s.identities, id, ex);
        }
        gov.record(&ex.host, ex.status, None);
        ex.id = s.ledger.record(ex.clone());
    }
    Ok(out)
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

    /// An HTTP/2 server with a certificate of its own. It answers with the
    /// path and body, and notes when each request was complete.
    async fn h2_server(streams: u32) -> (String, rustls::ClientConfig, Arc<Mutex<Vec<Instant>>>) {
        let key = rcgen::generate_simple_self_signed(["127.0.0.1".to_string()]).unwrap();
        let provider = || Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![key.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
            )
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(key.cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let done = Arc::new(Mutex::new(Vec::new()));
        let seen = done.clone();
        tokio::spawn(async move {
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (tls, seen) = (tls.clone(), seen.clone());
                tokio::spawn(async move {
                    let Ok(mut io) = tls.accept(tcp).await else {
                        return;
                    };
                    if io.get_ref().1.alpn_protocol() != Some(b"h2") {
                        let _ = io.read(&mut [0; 4096]).await;
                        let _ = io.write_all(b"HTTP/1.1 200 OK\r\n\r\nold").await;
                        let _ = io.shutdown().await;
                        return;
                    }
                    let mut conn = h2::server::Builder::new()
                        .max_concurrent_streams(streams)
                        .handshake::<_, Bytes>(io)
                        .await
                        .unwrap();
                    while let Some(Ok((req, mut reply))) = conn.accept().await {
                        let seen = seen.clone();
                        tokio::spawn(async move {
                            let mut text = format!("{} ", req.uri().path());
                            let mut body = req.into_body();
                            while let Some(Ok(c)) = body.data().await {
                                text.push_str(std::str::from_utf8(&c).unwrap());
                            }
                            seen.lock().unwrap().push(Instant::now());
                            let mut s =
                                reply.send_response(http::Response::new(()), false).unwrap();
                            s.send_data(Bytes::from(text), true).unwrap();
                        });
                    }
                });
            }
        });
        (url, client, done)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn http2_requests_complete_in_one_packet() {
        let (url, tls, done) = h2_server(100).await;
        let mut specs = vec![spec("POST", &format!("{url}/buy"), Some("item=1")); 9];
        specs.push(spec("GET", &format!("{url}/cart"), None));
        let out = race_with(&specs, true, None, &tls).await.unwrap();
        assert_eq!(out.how, "in one packet over HTTP/2");
        let bodies: Vec<&str> = out
            .exchanges
            .iter()
            .map(|e| e.response_body.as_str())
            .collect();
        assert_eq!(bodies[..9], ["/buy item=1"; 9]);
        assert_eq!(bodies[9], "/cart ");
        let ex = &out.exchanges[0];
        assert!(ex.response_head.starts_with("HTTP/2 200"));
        assert!(ex.request_raw.starts_with("POST /buy HTTP/2\nHost: 127"));
        let done = done.lock().unwrap();
        let spread = *done.iter().max().unwrap() - *done.iter().min().unwrap();
        assert!(spread < Duration::from_millis(25), "{spread:?}");
    }

    #[tokio::test]
    async fn a_server_with_few_streams_is_raced_over_http1() {
        let (url, tls, done) = h2_server(3).await;
        let specs = vec![spec("GET", &format!("{url}/x"), None); 5];
        let out = race_with(&specs, true, None, &tls).await.unwrap();
        assert!(out.how.ends_with("over HTTP/1.1"), "{}", out.how);
        assert!(out.exchanges.iter().all(|e| e.response_body == "old"));
        assert!(done.lock().unwrap().is_empty(), "nothing was sent twice");
    }

    #[test]
    fn held_frames_are_counted_whole() {
        let mut h = Held::default();
        let end = [0, 0, 1, 0, 1, 0, 0, 0, 1, b'x'];
        let settings = [0, 0, 0, 4, 1, 0, 0, 0, 0];
        h.bytes = [&end[..], &settings, &end, &end[..9]].concat();
        assert_eq!(h.last_frames(), 2);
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
