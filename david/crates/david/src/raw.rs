//! `raw_request`: bytes a worker wrote by hand, sent as they are over a
//! connection of their own. No HTTP client would send them: doubled or odd
//! headers, two lengths, broken line ends, several requests in one go.
//!
//! What they may do follows the same rules as any request. The connection goes
//! only to an in-scope address, the hosts named in the bytes must be in scope
//! too, since a proxy may route by them, and bytes whose end servers could
//! disagree about count as a request that changes data: what is left of them
//! may be put before the next visitor's request.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use david_core::{Exchange, Replayable, Scope};
use regex::bytes::Regex;
use tokio::io::AsyncReadExt;

use crate::net::BODY_STORE_MAX;
use crate::prove::{Sender, settle_identity};
use crate::run::is_safe_method;

/// Where the account's session headers go.
pub const SESSION: &str = "{{session}}";
const BYTES_MAX: usize = 64 * 1024;
/// How long to wait for the first byte of an answer.
const FIRST: Duration = Duration::from_secs(15);
/// How long the connection may be quiet before the answer counts as complete.
const QUIET: Duration = Duration::from_secs(3);

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid pattern")
}

static REQUEST_LINE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?m)([A-Za-z]{3,20})[ \t]+([^ \t\r\n]+)[ \t]+HTTP/[0-9]"));
static HOST: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?im)^[ \t]*(?:x-forwarded-)?host[ \t]*:[ \t]*([^\s,]+)"));
static LENGTH: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)content-length"));
static ENCODING: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)transfer.encoding"));

/// What the bytes are, as far as the rules need to know.
#[derive(Debug, PartialEq, Eq)]
pub struct Kind {
    pub method: String,
    pub changes_data: bool,
}

/// Names that belong to nobody, for tests of what a server does with a host it
/// does not know.
fn nobodys(host: &str) -> bool {
    ["invalid", "example", "test", "localhost"]
        .iter()
        .any(|t| host == *t || host.ends_with(&format!(".{t}")))
        || host == "127.0.0.1"
}

fn host_only(authority: &str) -> String {
    let a = authority.rsplit('@').next().unwrap_or(authority);
    let host = match a.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => a.split(':').next().unwrap_or(a),
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Checks the bytes against the scope and says what they are.
pub fn kind(bytes: &[u8], scope: &Scope) -> Result<Kind, String> {
    if bytes.is_empty() || bytes.len() > BYTES_MAX {
        return Err(format!("raw must be 1 to {BYTES_MAX} bytes"));
    }
    let text = |m: regex::bytes::Match<'_>| String::from_utf8_lossy(m.as_bytes()).into_owned();
    let lines: Vec<(String, String)> = REQUEST_LINE
        .captures_iter(bytes)
        .map(|c| (text(c.get(1).unwrap()), text(c.get(2).unwrap())))
        .collect();
    let mut named: Vec<String> = HOST
        .captures_iter(bytes)
        .map(|c| text(c.get(1).unwrap()))
        .collect();
    for (method, target) in &lines {
        if let Some((_, rest)) = target.split_once("://") {
            named.push(rest.split(['/', '?', '#']).next().unwrap_or(rest).into());
        } else if method.eq_ignore_ascii_case("CONNECT") {
            named.push(target.clone());
        }
    }
    for n in &named {
        let host = host_only(n);
        if !host.is_empty() && !scope.allows(&host) && !nobodys(&host) {
            return Err(format!(
                "nothing was sent: the bytes name {host}, which is out of scope. Use an in-scope \
                 host, or a name that belongs to nobody such as x.invalid"
            ));
        }
    }
    let lengths = LENGTH.find_iter(bytes).count();
    let encodings = ENCODING.find_iter(bytes).count();
    let plain = lines.len() == 1
        && REQUEST_LINE.find(bytes).is_some_and(|m| m.start() == 0)
        && lines.iter().all(|(m, _)| is_safe_method(m))
        && encodings == 0
        && lengths <= 1;
    Ok(Kind {
        method: lines
            .first()
            .map_or("RAW".into(), |(m, _)| m.to_ascii_uppercase()),
        changes_data: !plain,
    })
}

/// Sends the bytes and records the exchange. The caller has cleared bytes that
/// change data. `SESSION` in them is replaced by the account's headers.
pub async fn send(
    s: &Sender<'_>,
    url: &str,
    bytes: &[u8],
    identity: Option<&str>,
) -> Result<Exchange, String> {
    let (url, host) = s.net.check_url(url)?;
    let Kind { method, .. } = kind(bytes, s.net.scope())?;
    let who = s.identities.resolve_name(identity)?;
    let marked = bytes
        .windows(SESSION.len())
        .position(|w| w == SESSION.as_bytes());
    let wire = match (&who, marked) {
        (Some(id), Some(at)) => {
            let mut headers = Vec::new();
            id.apply(&mut headers);
            let lines: Vec<String> = headers.iter().map(|(k, v)| format!("{k}: {v}")).collect();
            [
                &bytes[..at],
                lines.join("\r\n").as_bytes(),
                &bytes[at + SESSION.len()..],
            ]
            .concat()
        }
        (Some(_), None) => {
            return Err(format!(
                "with as_identity, write {SESSION} on a line of its own where the account's \
                 headers go"
            ));
        }
        (None, Some(_)) => return Err(format!("{SESSION} needs as_identity")),
        (None, None) => bytes.to_vec(),
    };
    // Bytes that carry an operator's session by hand are not kept.
    let secrets = s.identities.configured_secrets();
    let shown = String::from_utf8_lossy(bytes);
    let clean = !secrets.iter().any(|(v, _)| shown.contains(v.as_str()));
    let addr = crate::race::address(&url, &host, s.net.allow_internal()).await?;
    let gov = s.net.governor();
    let _ticket = gov.acquire(&host).await?;
    let (at, started) = (Utc::now(), Instant::now());
    let got = exchange(&url, &host, addr, &wire).await;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let (raw, error) = match got {
        Ok(raw) => (raw, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    // The first answer gives the status; what follows it stays as it came, so
    // a second answer on the connection can be seen.
    let (status, head, body) = match raw.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(end) => {
            let head = String::from_utf8_lossy(&raw[..end]).into_owned();
            let status = head
                .split_whitespace()
                .nth(1)
                .and_then(|x| x.parse::<u16>().ok())
                .filter(|_| head.starts_with("HTTP/"));
            (status, head, raw[end + 4..].to_vec())
        }
        None => (None, String::new(), raw),
    };
    let error = error.or_else(|| {
        status
            .is_none()
            .then(|| "the server answered nothing that is HTTP".to_string())
    });
    gov.record(&host, status, None);
    let all = s.identities.secrets();
    let scrub = |b: &[u8]| crate::identities::scrub(&String::from_utf8_lossy(b), &all);
    let mut ex = Exchange {
        id: String::new(),
        intent: s.intent,
        method,
        url: url.to_string(),
        host,
        request_raw: scrub(&wire),
        status,
        response_head: scrub(head.as_bytes()),
        response_body: scrub(&body),
        body_truncated: body.len() >= BODY_STORE_MAX,
        error,
        elapsed_ms,
        identity: None,
        replay: clean.then(|| Replayable {
            raw_base64: Some(STANDARD.encode(bytes)),
            ..Replayable::default()
        }),
        visit: None,
        probe: None,
        callback: None,
        received: None,
        at,
    };
    if let Some(id) = &who {
        settle_identity(s.identities, id, &mut ex);
    }
    ex.id = s.ledger.record(ex.clone());
    Ok(ex)
}

pub async fn again(s: &Sender<'_>, original: &Exchange, raw: &str) -> Result<Exchange, String> {
    let bytes = STANDARD
        .decode(raw)
        .map_err(|e| format!("the recorded bytes cannot be read: {e}"))?;
    send(s, &original.url, &bytes, original.identity.as_deref()).await
}

/// Reads until the server closes, or is quiet for a while after it answered.
async fn exchange(
    url: &url::Url,
    host: &str,
    addr: std::net::SocketAddr,
    wire: &[u8],
) -> Result<Vec<u8>, String> {
    let mut c = crate::race::connect(url, host, addr).await?;
    crate::race::write_all(&mut c, wire)
        .await
        .map_err(|e| format!("sending failed: {e}"))?;
    let mut out = Vec::new();
    let mut tmp = [0u8; 16 * 1024];
    let end = Instant::now() + FIRST * 2;
    while out.len() < BODY_STORE_MAX && Instant::now() < end {
        let wait = if out.is_empty() { FIRST } else { QUIET };
        match tokio::time::timeout(wait, c.read(&mut tmp)).await {
            Err(_) if out.is_empty() => return Err("no answer before the timeout".into()),
            Err(_) | Ok(Ok(0)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) if out.is_empty() => return Err(format!("reading failed: {e}")),
            Ok(Err(_)) => break,
        }
    }
    if out.is_empty() {
        return Err("the server closed the connection without an answer".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_held_to_the_scope_and_the_write_policy() {
        let none: [&str; 0] = [];
        let scope = Scope::new(["app.shop.com"], none).unwrap();
        let k = |b: &str| kind(b.as_bytes(), &scope);
        let get = "GET / HTTP/1.1\r\nHost: app.shop.com:443\r\n";
        assert_eq!(
            k(&format!("{get}\r\n")).unwrap(),
            Kind {
                method: "GET".into(),
                changes_data: false
            }
        );
        // An odd but single and complete request stays a read.
        assert!(
            !k(&format!("{get}host: x.invalid\r\n\r\n"))
                .unwrap()
                .changes_data
        );
        for risky in [
            "POST / HTTP/1.1\r\nHost: app.shop.com\r\n\r\n".to_string(),
            format!("{get}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            format!("{get}Content-Length: 5\r\nContent-Length: 0\r\n\r\nhello"),
            format!("{get}Content-Length: 9\r\n\r\nx=1DELETE /a HTTP/1.1\r\n\r\n"),
            format!("{get}\r\n{get}\r\n"),
            format!(" {get}\r\n"),
            "nonsense".into(),
        ] {
            assert!(k(&risky).unwrap().changes_data, "{risky:?}");
        }
        for outside in [
            "GET / HTTP/1.1\r\nHost: other.com\r\n\r\n".to_string(),
            "GET http://other.com/ HTTP/1.1\r\nHost: app.shop.com\r\n\r\n".into(),
            "CONNECT other.com:443 HTTP/1.1\r\n\r\n".into(),
            format!("{get}\r\nGET / HTTP/1.1\r\n Host : other.com\r\n\r\n"),
            format!("{get}X-Forwarded-Host: other.com\r\n\r\n"),
        ] {
            assert!(
                k(&outside).unwrap_err().contains("other.com"),
                "{outside:?}"
            );
        }
    }
}
