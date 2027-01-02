//! Race-condition requests: several copies of one request, released so they
//! reach the server at the same moment.
//!
//! Each request is written except its end. Once every copy is primed, the ends
//! are sent together, so the server finishes reading all of them within a very
//! small window and starts processing them concurrently. That is what exposes
//! check-then-act bugs such as a single-use coupon redeemed twice.
//!
//! Over HTTP/2 the copies share a connection and all ends fit into one packet,
//! so the network cannot spread them (single-packet attack). Over HTTP/1.1
//! each copy has its own connection and the last bytes are written at the same
//! moment (last-byte synchronisation), which jitter on the way can spread.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use david_core::Exchange;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Barrier;
use tokio::time::Instant;

use crate::h2::{Conn, DATA, END_HEADERS, END_STREAM, HEADERS, Header, PING, encode, frame};
use crate::net::BODY_STORE_MAX;
use david_core::race::Raced;

use crate::identities::scrub;
use crate::prove::{Sender, settle_identity};
use crate::tools::HttpVersion;
use crate::wire::{USER_AGENT, address, authority, connect, target};

pub const MAX_COPIES: usize = 20;
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone)]
pub struct RaceSpec {
    pub method: String,
    pub url: url::Url,
    pub host: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub copies: usize,
    pub http: HttpVersion,
}

pub struct RaceOutcome {
    pub exchanges: Vec<Exchange>,
    /// How the ends were released.
    pub how: String,
}

/// The request exactly as it goes on the wire.
pub fn build_request(spec: &RaceSpec) -> Result<Vec<u8>, String> {
    let method = spec.method.trim().to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!("invalid HTTP method {:?}", spec.method));
    }
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\n",
        target(&spec.url),
        authority(&spec.url)
    );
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
        req.push_str(&format!("User-Agent: {USER_AGENT}\r\n"));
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

/// The same request for HTTP/2, without the headers that it has no use for.
fn http2_headers(spec: &RaceSpec) -> Vec<Header> {
    const DROPPED: &[&str] = &[
        "connection",
        "content-length",
        "keep-alive",
        "proxy-connection",
        "te",
        "transfer-encoding",
        "upgrade",
    ];
    let pair = |k: &str, v: &str| (k.as_bytes().to_vec(), v.trim().as_bytes().to_vec());
    let mut out = vec![
        pair(":method", &spec.method.trim().to_ascii_uppercase()),
        pair(":scheme", spec.url.scheme()),
        pair(":authority", &authority(&spec.url)),
        pair(":path", &target(&spec.url)),
    ];
    let given: Vec<(String, &String)> = spec
        .headers
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v))
        .filter(|(k, _)| !DROPPED.contains(&k.as_str()))
        .collect();
    let has = |name: &str| given.iter().any(|(k, _)| k == name);
    if !has("user-agent") {
        out.push(pair("user-agent", USER_AGENT));
    }
    if !has("accept-encoding") {
        out.push(pair("accept-encoding", "identity"));
    }
    out.extend(given.iter().map(|(k, v)| pair(k, v)));
    if let Some(b) = spec.body.as_ref().filter(|b| !b.is_empty()) {
        out.push(pair("content-length", &b.len().to_string()));
    }
    out
}

fn blank(spec: &RaceSpec, intent: Option<usize>, request_raw: &str) -> Exchange {
    Exchange {
        id: String::new(),
        intent,
        method: spec.method.trim().to_ascii_uppercase(),
        url: spec.url.to_string(),
        host: spec.host.clone(),
        request_raw: request_raw.to_string(),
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
        timed: None,
        probe: None,
        desync: None,
        race: None,
        received: None,
        at: Utc::now(),
    }
}

/// Sends the copies as a test account and records each one. `mark` is noted on
/// them if they are part of a race test.
pub async fn burst(
    s: &Sender<'_>,
    spec: &RaceSpec,
    identity: Option<&str>,
    mark: Option<&Raced>,
) -> Result<RaceOutcome, String> {
    // One ticket for the burst: it waits out any backoff on the host. The
    // burst itself is the point of the test, so it is not spread out.
    let gov = s.net.governor();
    let _ticket = gov.acquire(&spec.host).await?;
    let identity = s.identities.resolve_name(identity)?;
    let mut spec = spec.clone();
    if let Some(id) = &identity {
        id.apply(&mut spec.headers);
    }
    let mut out = race(&spec, s.net.allow_internal(), s.intent).await?;
    gov.note_burst(&spec.host, out.exchanges.len().saturating_sub(1) as u64);
    let secrets = s.identities.secrets();
    for ex in &mut out.exchanges {
        ex.request_raw = scrub(&ex.request_raw, &secrets);
        ex.response_head = scrub(&ex.response_head, &secrets);
        ex.response_body = scrub(&ex.response_body, &secrets);
        if let Some(id) = &identity {
            settle_identity(s.identities, id, ex);
        }
        gov.record(&spec.host, ex.status, None);
        ex.race = mark.cloned().map(Box::new);
        ex.id = s.ledger.record(ex.clone());
    }
    Ok(out)
}

/// Sends the copies and says how. HTTP/2 is used where the server takes it.
pub async fn race(
    spec: &RaceSpec,
    allow_internal: bool,
    intent: Option<usize>,
) -> Result<RaceOutcome, String> {
    if !(2..=MAX_COPIES).contains(&spec.copies) {
        return Err(format!("copies must be between 2 and {MAX_COPIES}"));
    }
    // Checks the request for both versions.
    build_request(spec)?;
    let https = spec.url.scheme() == "https";
    let mut note = String::new();
    if spec.http == HttpVersion::Two || (spec.http == HttpVersion::Auto && https) {
        // It fails only before the release, so nothing is ever sent twice.
        match race_http2(spec, allow_internal, intent).await {
            Ok(out) => return Ok(out),
            Err(e) if spec.http == HttpVersion::Two => return Err(e),
            Err(e) => note = format!(" (not HTTP/2: {e})"),
        }
    }
    let mut out = race_http1(spec, allow_internal, intent).await?;
    out.how.push_str(&note);
    Ok(out)
}

async fn race_http2(
    spec: &RaceSpec,
    allow_internal: bool,
    intent: Option<usize>,
) -> Result<RaceOutcome, String> {
    let addr = address(&spec.url, &spec.host, allow_internal).await?;
    let (io, took) = connect(&spec.url, &spec.host, addr, true).await?;
    if spec.url.scheme() == "https" && !took {
        return Err("the server does not take it".into());
    }
    let mut c = Conn::open(io).await?;
    if c.max_streams() < spec.copies {
        return Err(format!(
            "the server takes only {} requests at a time",
            c.max_streams()
        ));
    }
    let headers = http2_headers(spec);
    let block = encode(&headers);
    if block.len() > 16_000 {
        return Err("the headers are too long".into());
    }
    let body = spec.body.as_deref().unwrap_or_default();
    c.room(spec.copies, body.len()).await?;
    let streams: Vec<u32> = (0..spec.copies as u32).map(|n| 2 * n + 1).collect();
    let (most, last) = body.split_at(body.len().saturating_sub(1));
    let (mut prime, mut release) = (Vec::new(), Vec::new());
    for s in &streams {
        prime.extend(frame(HEADERS, END_HEADERS, *s, &block));
        for part in most.chunks(16_000) {
            prime.extend(frame(DATA, 0, *s, part));
        }
        release.extend(frame(DATA, END_STREAM, *s, last));
    }
    c.write(&prime).await?;
    // Everything before the ends has to be read and out of the way. The ping
    // wakes the connection, so the release is not held back as its first packet.
    tokio::time::sleep(Duration::from_millis(100)).await;
    c.write(&frame(PING, 0, 0, b"david-go")).await?;
    let at = Utc::now();
    let sent = c.write(&release).await;
    let released = Instant::now();
    let replies = c.collect(&streams, released + RESPONSE_TIMEOUT).await;

    let lines: Vec<String> = headers
        .iter()
        .map(|(k, v)| {
            let (k, v) = (String::from_utf8_lossy(k), String::from_utf8_lossy(v));
            format!("{k}: {v}\n")
        })
        .collect();
    let request_raw = format!(
        "{} {} HTTP/2\n{}\n{}",
        spec.method.trim().to_ascii_uppercase(),
        target(&spec.url),
        lines.concat(),
        crate::net::recorded(body)
    );
    let exchanges = replies
        .into_iter()
        .map(|r| {
            let mut ex = blank(spec, intent, &request_raw);
            ex.at = at;
            ex.status = r.status;
            if let Some(s) = r.status {
                ex.response_head = format!("HTTP/2 {s}\n{}", r.head);
            }
            ex.response_body = String::from_utf8_lossy(&r.body).into_owned();
            ex.body_truncated = r.truncated;
            ex.elapsed_ms = r
                .done
                .map_or_else(
                    || released.elapsed(),
                    |t| t.saturating_duration_since(released),
                )
                .as_millis() as u64;
            ex.error = match &sent {
                Err(e) => Some(e.clone()),
                Ok(()) => r.error,
            };
            ex
        })
        .collect();
    Ok(RaceOutcome {
        exchanges,
        how: format!("in one packet over HTTP/2 ({} bytes)", release.len()),
    })
}

/// Last-byte synchronisation.
async fn race_http1(
    spec: &RaceSpec,
    allow_internal: bool,
    intent: Option<usize>,
) -> Result<RaceOutcome, String> {
    let wire = build_request(spec)?;
    let addr = address(&spec.url, &spec.host, allow_internal).await?;

    // Prime every connection with all but the final byte.
    let (prefix, last) = wire.split_at(wire.len() - 1);
    let mut conns = Vec::with_capacity(spec.copies);
    for _ in 0..spec.copies {
        let (mut c, _) = connect(&spec.url, &spec.host, addr, false).await?;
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
                _ => Ok((buf, released.elapsed())),
            };
            (released, sent_at, res)
        }));
    }

    let request_raw = crate::net::recorded(&wire).replace("\r\n", "\n");
    let mut exchanges = Vec::with_capacity(spec.copies);
    let mut releases = Vec::with_capacity(spec.copies);
    for t in tasks {
        let (released, sent_at, res) = t.await.map_err(|e| format!("race task failed: {e}"))?;
        releases.push(released);
        let mut ex = blank(spec, intent, &request_raw);
        ex.at = sent_at;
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
        how: format!("within {} us over HTTP/1.1", release_spread.as_micros()),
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
            http: HttpVersion::Auto,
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
