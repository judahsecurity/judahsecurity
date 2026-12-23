//! Raw HTTP/1.1: requests sent byte for byte, so framing and header tricks
//! that an HTTP library would normalise reach the target unchanged.
//!
//! Used by `raw_http` (single requests, sequences on one connection, request
//! smuggling probes, WAF comparisons) and by the race tools. The socket always
//! goes to the host of the request's URL, which the caller has checked against
//! the scope. Host headers can name something else, so `check_hosts` holds
//! them to the scope too: a shared front end would otherwise carry a request
//! to somebody else's site.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use david_core::{Exchange, Scope};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::net::{BODY_STORE_MAX, is_internal};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HEAD_MAX: usize = 64 * 1024;
/// Largest request, in bytes.
pub const REQUEST_MAX: usize = 256 * 1024;
/// Requests sent on one connection.
pub const MAX_SEQUENCE: usize = 4;
pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;
pub const MAX_TIMEOUT_MS: u64 = 30_000;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Where a connection goes. `host` has passed the scope check.
#[derive(Debug, Clone)]
pub struct Peer {
    pub host: String,
    pub url: url::Url,
    pub sni: Option<String>,
}

impl Peer {
    pub fn origin(&self) -> (String, String, Option<u16>) {
        (
            self.url.scheme().to_string(),
            self.host.clone(),
            self.url.port_or_known_default(),
        )
    }
}

/// A request as the model describes it.
#[derive(Debug, Clone, Default)]
pub struct Spec {
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// The exact bytes; the other fields are ignored when it is set.
    pub raw: Option<String>,
    /// Refuse conflicting framing and odd header bytes instead of sending them.
    pub strict: bool,
}

/// A request ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub method: String,
    pub bytes: Vec<u8>,
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// The name of a header as a lenient server might read it.
fn loose_name(k: &str) -> String {
    k.trim_matches(|c: char| c.is_whitespace() || c.is_control())
        .to_ascii_lowercase()
}

fn count(headers: &[(String, String)], name: &str) -> usize {
    headers
        .iter()
        .filter(|(k, _)| loose_name(k) == name)
        .count()
}

pub fn host_header(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

fn request_target(url: &url::Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    }
}

/// Assembles a request. Headers keep their order, case and duplicates. A Host
/// header, and a Content-Length for a body, are added only if there is none.
pub fn build(spec: &Spec, url: &url::Url) -> Result<Built, String> {
    if let Some(raw) = spec.raw.as_deref().filter(|r| !r.is_empty()) {
        if raw.len() > REQUEST_MAX {
            return Err(format!("raw_wire is over {REQUEST_MAX} bytes"));
        }
        let method = raw
            .split_whitespace()
            .next()
            .unwrap_or("RAW")
            .chars()
            .take(20)
            .collect();
        return Ok(Built {
            method,
            bytes: raw.as_bytes().to_vec(),
        });
    }
    let method = match spec.method.trim() {
        "" => "GET",
        m => m,
    };
    if !is_token(method) {
        return Err(format!("invalid HTTP method {method:?}"));
    }
    for (k, v) in &spec.headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
            return Err(format!(
                "header {k:?} contains a line break; use raw_wire for that"
            ));
        }
        if spec.strict && (!is_token(k) || v.chars().any(|c| c.is_control() && c != '\t')) {
            return Err(format!("header {k:?} is not a valid header"));
        }
    }
    let lengths = count(&spec.headers, "content-length");
    let encodings = count(&spec.headers, "transfer-encoding");
    if spec.strict {
        let declared = spec
            .headers
            .iter()
            .find(|(k, _)| loose_name(k) == "content-length")
            .map(|(_, v)| v.trim().parse::<usize>());
        if lengths + encodings > 1 || declared.is_some_and(|d| d != Ok(spec.body.len())) {
            return Err("the request's framing is ambiguous".into());
        }
    }
    let mut out = format!("{method} {} HTTP/1.1\r\n", request_target(url));
    if count(&spec.headers, "host") == 0 {
        out.push_str(&format!("Host: {}\r\n", host_header(url)));
    }
    for (k, v) in &spec.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !spec.body.is_empty() && lengths + encodings == 0 {
        out.push_str(&format!("Content-Length: {}\r\n", spec.body.len()));
    }
    out.push_str("\r\n");
    out.push_str(&spec.body);
    if out.len() > REQUEST_MAX {
        return Err(format!("the request is over {REQUEST_MAX} bytes"));
    }
    Ok(Built {
        method: method.to_string(),
        bytes: out.into_bytes(),
    })
}

/// Whether the bytes can only be read as one request that does not change
/// anything: a safe method, no body, no framing headers and one request line.
/// Everything else needs the write policy's leave.
pub fn only_reads(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    let Some(head) = text.strip_suffix("\r\n\r\n") else {
        return false;
    };
    if head.contains("\r\n\r\n") {
        return false;
    }
    let lines: Vec<&str> = head.split("\r\n").collect();
    if lines.iter().any(|l| l.contains(['\r', '\n'])) {
        return false;
    }
    let method = lines[0].split(' ').next().unwrap_or("");
    matches!(method, "GET" | "HEAD" | "OPTIONS")
        && lines[1..].iter().all(|l| {
            let name = loose_name(l.split(':').next().unwrap_or(""));
            !name.starts_with("content-length")
                && !name.starts_with("transfer-encoding")
                && !name.contains("method") // X-HTTP-Method-Override and kin
                && !name.is_empty()
        })
}

/// A name that only means something inside the target's own network.
fn is_private_name(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_internal(ip);
    }
    let last = host.rsplit('.').next().unwrap_or("");
    !host.contains('.')
        || matches!(
            last,
            "local"
                | "localhost"
                | "localdomain"
                | "internal"
                | "intranet"
                | "lan"
                | "corp"
                | "home"
                | "private"
                | "test"
                | "invalid"
        )
}

/// Every host name a server could take from the bytes: Host headers, however
/// they are disguised, and absolute request targets, in the request itself and
/// in anything smuggled inside its body.
fn named_hosts(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    for line in text.split(['\r', '\n']) {
        if let Some((k, v)) = line.split_once(':')
            && loose_name(k) == "host"
        {
            out.push(
                v.trim_matches(|c: char| c.is_whitespace() || c.is_control())
                    .to_string(),
            );
        }
        let mut words = line.split_whitespace();
        if let (Some(method), Some(target)) = (words.next(), words.next())
            && is_token(method)
        {
            let lower = target.to_ascii_lowercase();
            if let Some(rest) = lower
                .strip_prefix("http://")
                .or_else(|| lower.strip_prefix("https://"))
                && line.to_ascii_uppercase().contains("HTTP/")
            {
                out.push(rest.split(['/', '?', '#']).next().unwrap_or("").to_string());
            } else if method.eq_ignore_ascii_case("connect") {
                out.push(target.to_string());
            }
        }
    }
    out
}

fn bare_host(authority: &str) -> String {
    let a = authority.rsplit('@').next().unwrap_or(authority);
    let h = if let Some(v6) = a.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else if a.matches(':').count() == 1 {
        a.split(':').next().unwrap_or("")
    } else {
        a
    };
    h.trim_end_matches('.').to_ascii_lowercase()
}

/// Refuses a request that names a public host outside the scope. Names that
/// exist only inside the target's network (`admin.internal`, `backend`) are
/// allowed, because reaching a hidden virtual host is a thing to test for.
pub fn check_hosts(scope: &Scope, bytes: &[u8]) -> Result<(), String> {
    for raw in named_hosts(bytes) {
        let host = bare_host(&raw);
        if host.is_empty() || scope.allows(&host) || is_private_name(&host) {
            continue;
        }
        return Err(format!(
            "the request names the host {host:?}, which is out of scope. A Host header may be an \
             in-scope host or an internal-only name"
        ));
    }
    Ok(())
}

pub fn tls_config(alpn: &[&[u8]]) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_platform_verifier()
        .map_err(|e| e.to_string())?
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}

/// The address to connect to, never an internal one unless allowed.
pub async fn resolve(peer: &Peer, allow_internal: bool) -> Result<SocketAddr, String> {
    let port = peer.url.port_or_known_default().ok_or("URL has no port")?;
    if let Ok(ip) = peer.host.parse::<IpAddr>() {
        if !allow_internal && is_internal(ip) {
            return Err(format!("{ip} is an internal address, which is not allowed"));
        }
        return Ok(SocketAddr::new(ip, port));
    }
    let host = peer.host.as_str();
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("lookup of {host} failed: {e}"))?
        .find(|a| allow_internal || !is_internal(a.ip()))
        .ok_or_else(|| format!("{host} resolves only to internal addresses, which are not allowed"))
}

pub async fn connect(peer: &Peer, addr: SocketAddr, alpn: &[&[u8]]) -> Result<Box<dyn Io>, String> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connecting to {addr} timed out"))?
        .map_err(|e| format!("connecting to {addr} failed: {e}"))?;
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    if peer.url.scheme() != "https" {
        return Ok(Box::new(tcp));
    }
    let name = peer.sni.as_deref().unwrap_or(&peer.host).to_string();
    let server = rustls::pki_types::ServerName::try_from(name.clone())
        .map_err(|e| format!("invalid TLS name {name}: {e}"))?;
    let handshake = tokio_rustls::TlsConnector::from(tls_config(alpn)?).connect(server, tcp);
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, handshake)
        .await
        .map_err(|_| format!("TLS handshake with {name} timed out"))?
        .map_err(|e| format!("TLS handshake with {name} failed: {e}"))?;
    if let Some(want) = alpn.first()
        && tls.get_ref().1.alpn_protocol() != Some(want)
    {
        return Err(format!(
            "{name} does not speak {} here",
            String::from_utf8_lossy(want)
        ));
    }
    Ok(Box::new(tls))
}

/// One response read from a connection.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    /// Status line and headers, with plain line breaks.
    pub head: String,
    pub body: Vec<u8>,
    pub truncated: bool,
}

/// Reads responses one after another from a connection, by their framing.
pub struct Reader<R> {
    io: R,
    buf: Vec<u8>,
    eof: bool,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub fn new(io: R) -> Self {
        Self {
            io,
            buf: Vec::new(),
            eof: false,
        }
    }

    pub fn io(&mut self) -> &mut R {
        &mut self.io
    }

    /// Bytes received beyond the responses read so far.
    pub fn leftover(&self) -> usize {
        self.buf.len()
    }

    async fn more(&mut self) -> Result<bool, String> {
        if self.eof {
            return Ok(false);
        }
        let mut tmp = [0u8; 16 * 1024];
        match self.io.read(&mut tmp).await {
            Ok(0) => self.eof = true,
            Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
            // A peer that drops the connection still sent what came before.
            Err(_) if !self.buf.is_empty() => self.eof = true,
            Err(e) => return Err(format!("reading the response failed: {e}")),
        }
        Ok(!self.eof)
    }

    async fn line(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            if let Some(p) = self.buf.iter().position(|b| *b == b'\n') {
                return Ok(Some(self.buf.drain(..=p).collect()));
            }
            if self.buf.len() > HEAD_MAX || !self.more().await? {
                return Ok(None);
            }
        }
    }

    /// Takes `n` bytes, or what there is before the connection closes. Stores
    /// at most what the ledger keeps.
    async fn take(&mut self, n: usize, out: &mut Vec<u8>) -> Result<bool, String> {
        let mut left = n;
        while left > 0 {
            if self.buf.is_empty() && !self.more().await? {
                return Ok(false);
            }
            let k = left.min(self.buf.len());
            let room = BODY_STORE_MAX.saturating_sub(out.len()).min(k);
            out.extend_from_slice(&self.buf[..room]);
            self.buf.drain(..k);
            left -= k;
        }
        Ok(true)
    }

    /// The next final response to a request with `method`. Interim 1xx
    /// responses are skipped.
    pub async fn next(&mut self, method: &str) -> Result<Reply, String> {
        loop {
            let mut head = Vec::new();
            loop {
                match self.line().await? {
                    None if head.is_empty() && self.buf.is_empty() => {
                        return Err("the connection was closed without a response".into());
                    }
                    None => {
                        return Err("the response could not be parsed as HTTP".into());
                    }
                    Some(l) => {
                        let end = l == b"\r\n" || l == b"\n";
                        if end && head.is_empty() {
                            continue;
                        }
                        head.extend_from_slice(&l);
                        if end {
                            break;
                        }
                        if head.len() > HEAD_MAX {
                            return Err("the response headers are too large".into());
                        }
                    }
                }
            }
            let head = String::from_utf8_lossy(&head).replace("\r\n", "\n");
            let head = head.trim_end().to_string();
            let status = head
                .lines()
                .next()
                .filter(|l| l.starts_with("HTTP/"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or("the response could not be parsed as HTTP")?;
            if (100..200).contains(&status) && status != 101 {
                continue;
            }
            let value = |name: &str| {
                head.lines().skip(1).find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case(name)
                        .then(|| v.trim().to_ascii_lowercase())
                })
            };
            let mut body = Vec::new();
            let mut truncated = false;
            if method.eq_ignore_ascii_case("HEAD") || matches!(status, 101 | 204 | 304) {
                // No body.
            } else if value("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
                truncated = !self.chunked(&mut body).await?;
            } else if let Some(n) = value("content-length").and_then(|v| v.parse::<usize>().ok()) {
                truncated = !self.take(n, &mut body).await? || n > body.len();
            } else {
                loop {
                    let n = self.buf.len();
                    self.take(n, &mut body).await?;
                    if body.len() >= BODY_STORE_MAX {
                        truncated = true;
                        break;
                    }
                    if !self.more().await? {
                        break;
                    }
                }
            }
            return Ok(Reply {
                status,
                head,
                body,
                truncated,
            });
        }
    }

    /// Reads a chunked body; false if it is malformed or cut off.
    async fn chunked(&mut self, out: &mut Vec<u8>) -> Result<bool, String> {
        loop {
            let Some(l) = self.line().await? else {
                return Ok(false);
            };
            let l = String::from_utf8_lossy(&l).into_owned();
            let Ok(size) = usize::from_str_radix(l.split(';').next().unwrap_or("").trim(), 16)
            else {
                return Ok(false);
            };
            if size == 0 {
                while let Some(t) = self.line().await? {
                    if t == b"\r\n" || t == b"\n" {
                        break;
                    }
                }
                return Ok(out.len() < BODY_STORE_MAX);
            }
            if !self.take(size, out).await? || self.line().await?.is_none() {
                return Ok(false);
            }
        }
    }
}

/// An exchange before its response is known.
pub fn exchange(peer: &Peer, req: &Built, intent: Option<usize>) -> Exchange {
    Exchange {
        id: String::new(),
        intent,
        method: req.method.to_ascii_uppercase(),
        url: peer.url.to_string(),
        host: peer.host.clone(),
        request_raw: String::from_utf8_lossy(&req.bytes).replace("\r\n", "\n"),
        status: None,
        response_head: String::new(),
        response_body: String::new(),
        body_truncated: false,
        error: None,
        elapsed_ms: 0,
        identity: None,
        replay: None,
        at: Utc::now(),
    }
}

pub fn settle(ex: &mut Exchange, res: Result<Reply, String>, elapsed: Duration) {
    ex.elapsed_ms = elapsed.as_millis() as u64;
    match res {
        Ok(r) => {
            ex.status = Some(r.status);
            ex.response_head = r.head;
            ex.response_body = String::from_utf8_lossy(&r.body).into_owned();
            ex.body_truncated = r.truncated;
        }
        Err(e) => ex.error = Some(e),
    }
}

pub struct Sequence {
    pub exchanges: Vec<Exchange>,
    /// Bytes that arrived after the last expected response: a sign that the
    /// server saw more requests than were sent.
    pub leftover: usize,
}

/// Sends the requests back to back on one connection and reads the responses
/// in order. A response that does not arrive in time leaves the later ones
/// unread. Failing to connect is an error; nothing was sent then.
pub async fn sequence(
    peer: &Peer,
    addr: SocketAddr,
    reqs: &[Built],
    timeout: Duration,
    intent: Option<usize>,
) -> Result<Sequence, String> {
    let mut conn = Reader::new(connect(peer, addr, &[]).await?);
    let started = Instant::now();
    let mut exchanges: Vec<Exchange> = reqs.iter().map(|r| exchange(peer, r, intent)).collect();
    let bytes: Vec<u8> = reqs.iter().flat_map(|r| r.bytes.clone()).collect();
    let sent = async {
        conn.io().write_all(&bytes).await?;
        conn.io().flush().await
    };
    let mut failed = match tokio::time::timeout(timeout, sent).await {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(format!("sending failed: {e}")),
        Err(_) => Some("sending timed out".to_string()),
    };
    // Some servers answer and close before they have read everything, so a
    // failed write does not mean there is no response.
    for (k, (req, ex)) in reqs.iter().zip(&mut exchanges).enumerate() {
        let res = match (&failed, k) {
            (Some(e), k) if k > 0 => Err(format!("not read: {e}")),
            _ => match tokio::time::timeout(timeout, conn.next(&req.method)).await {
                Ok(Ok(r)) => Ok(r),
                Ok(Err(e)) => Err(match &failed {
                    Some(sent) => format!("{sent}; {e}"),
                    None => e,
                }),
                Err(_) => Err("no complete response before the timeout".to_string()),
            },
        };
        if let Err(e) = &res {
            failed.get_or_insert(format!("an earlier response failed: {e}"));
        }
        settle(ex, res, started.elapsed());
    }
    if failed.is_none() {
        // Give an unexpected extra response a moment to arrive.
        let _ = tokio::time::timeout(Duration::from_millis(150), conn.more()).await;
    }
    Ok(Sequence {
        exchanges,
        leftover: conn.leftover(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(u: &str) -> url::Url {
        url::Url::parse(u).unwrap()
    }

    fn spec(headers: &[(&str, &str)], body: &str) -> Spec {
        Spec {
            method: "POST".into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.into(),
            ..Spec::default()
        }
    }

    fn text(s: &Spec) -> String {
        String::from_utf8(
            build(s, &url("http://a.example.com:81/x?y=1"))
                .unwrap()
                .bytes,
        )
        .unwrap()
    }

    #[test]
    fn requests_keep_their_exact_shape() {
        assert_eq!(
            text(&spec(&[("X-b", "1"), ("x-A", "2"), ("X-b", "3")], "hi")),
            "POST /x?y=1 HTTP/1.1\r\nHost: a.example.com:81\r\nX-b: 1\r\nx-A: 2\r\nX-b: 3\r\n\
             Content-Length: 2\r\n\r\nhi"
        );
        // Conflicting framing is sent as given, and refused when strict.
        let mut odd = spec(
            &[
                ("Content-Length", "3"),
                ("Transfer-Encoding\u{b}", "chunked"),
            ],
            "0\r\n\r\nG",
        );
        assert!(
            text(&odd).contains("Content-Length: 3\r\nTransfer-Encoding\u{b}: chunked\r\n\r\n0")
        );
        odd.strict = true;
        assert!(build(&odd, &url("http://a.example.com/")).is_err());
        assert!(
            build(
                &spec(&[("A", "1\r\nB: 2")], ""),
                &url("http://a.example.com/")
            )
            .is_err()
        );
        let raw = Spec {
            raw: Some("GET / HTTP/1.1\nHost: x\n\n".into()),
            ..Spec::default()
        };
        assert_eq!(text(&raw), "GET / HTTP/1.1\nHost: x\n\n");
    }

    #[test]
    fn only_a_plain_read_counts_as_one() {
        assert!(only_reads(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
        for bad in [
            "POST / HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\n\r\nDELETE /x HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
            "GET / HTTP/1.1\r\nTransfer-Encoding\u{b}: chunked\r\n\r\n",
            "GET / HTTP/1.1\r\nX-HTTP-Method-Override: DELETE\r\n\r\n",
            "GET / HTTP/1.1\r\nA: b\nDELETE / HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\n",
        ] {
            assert!(!only_reads(bad.as_bytes()), "{bad:?}");
        }
    }

    #[test]
    fn hosts_named_anywhere_are_held_to_the_scope() {
        let scope = Scope::new(["*.example.com"], ["vpn.example.com"]).unwrap();
        let ok = |s: &str| check_hosts(&scope, s.as_bytes()).is_ok();
        assert!(ok("GET / HTTP/1.1\r\nHost: b.example.com:8080\r\n\r\n"));
        assert!(ok("GET / HTTP/1.1\r\nHost: backend.internal\r\n\r\n"));
        assert!(ok(
            "GET / HTTP/1.1\r\nHost: localhost\r\nReferer: http://evil.com/\r\n\r\n"
        ));
        for bad in [
            "GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n",
            "GET / HTTP/1.1\r\n\thOsT\u{b}: evil.com:80\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: vpn.example.com\r\n\r\n",
            "GET http://evil.com/ HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            "CONNECT evil.com:443 HTTP/1.1\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a.example.com\r\n\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: evil.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: 8.8.8.8\r\n\r\n",
        ] {
            assert!(!ok(bad), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn responses_are_split_by_their_framing() {
        let wire: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi\
            HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;x=1\r\nwiki\r\n5\r\npedia\r\n0\r\n\r\n\
            HTTP/1.1 404 No\r\n\r\nrest";
        let mut r = Reader::new(wire);
        assert_eq!(r.next("GET").await.unwrap().body, b"hi");
        assert_eq!(r.next("GET").await.unwrap().body, b"wikipedia");
        let last = r.next("GET").await.unwrap();
        assert_eq!((last.status, last.body.as_slice()), (404, &b"rest"[..]));
        assert!(r.next("GET").await.is_err());
        // Cut-off and oversized chunks do not panic.
        for bad in ["5\r\nab", "zz\r\n", "ffffffffffffffff\r\nx"] {
            let w = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{bad}");
            assert!(
                Reader::new(w.as_bytes())
                    .next("GET")
                    .await
                    .unwrap()
                    .truncated
            );
        }
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n";
        assert!(
            Reader::new(&head[..])
                .next("HEAD")
                .await
                .unwrap()
                .body
                .is_empty()
        );
    }
}
