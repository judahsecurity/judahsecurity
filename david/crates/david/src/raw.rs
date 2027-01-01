//! `raw_request`: bytes sent exactly as given, for what an HTTP library would
//! correct: request smuggling, doubled or broken headers, odd paths.
//!
//! The scope still holds. Every request line and Host header in the text is
//! checked, also one hidden in a body, since a smuggled request is just that.
//! A desynchronised connection can disturb other visitors, so the tool needs
//! leave to write whatever the method.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use david_core::{Exchange, NodeId};
use regex::Regex;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::time::Instant;

use crate::net::BODY_STORE_MAX;
use crate::run::Run;
use crate::tools::RawRequestInput;

pub const REQUESTS_MAX: usize = 4;
const BYTES_MAX: usize = 64 * 1024;
/// Wait for the first byte of an answer. Smuggling shows as a wait.
const ANSWER_WAIT: Duration = Duration::from_secs(12);
/// Quiet time after which an answer counts as complete. Nothing in the bytes
/// can be trusted to say where it ends.
const QUIET: Duration = Duration::from_millis(1_500);
const SHOWN: usize = 1_500;

static REQUEST_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([!-~]+)[ \t\x0b\x0c]+([^\s]+)[ \t\x0b\x0c]+HTTP/\d").expect("valid pattern")
});

fn host_of(authority: &str) -> String {
    let a = authority.rsplit('@').next().unwrap_or(authority).trim();
    match a.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default().to_string(),
        None => a.split(':').next().unwrap_or_default().to_string(),
    }
}

/// Refuses text that asks any server on the way for a host out of scope.
fn check(text: &str, allowed: impl Fn(&str) -> bool) -> Result<(), String> {
    for line in text.split(['\r', '\n']) {
        for m in REQUEST_LINE.captures_iter(line) {
            let (method, target) = (&m[1], &m[2]);
            if method.to_ascii_uppercase().ends_with("CONNECT") {
                return Err("CONNECT is not allowed: it opens a tunnel to another host".into());
            }
            if target.starts_with('/') && !target.starts_with("//") || target == "*" {
                continue;
            }
            let authority = match target.split_once("://") {
                Some((_, rest)) => rest,
                None => target.trim_start_matches('/'),
            };
            let host = host_of(authority.split(['/', '?', '#']).next().unwrap_or_default());
            if !allowed(&host) {
                return Err(format!("the request target {target:?} is out of scope"));
            }
        }
        if let Some((name, value)) = line.split_once(':') {
            let name: String = name.chars().filter(char::is_ascii_graphic).collect();
            if name.eq_ignore_ascii_case("host") && !allowed(&host_of(value)) {
                return Err(format!("the Host {:?} is out of scope", value.trim()));
            }
        }
    }
    Ok(())
}

/// Sends the requests on one connection, each after the answer to the one
/// before. Returns for each what came back and how long the first byte took.
async fn converse(
    url: &url::Url,
    host: &str,
    allow_internal: bool,
    requests: &[String],
) -> Result<Vec<(Vec<u8>, Option<u64>, bool)>, String> {
    let addr = crate::race::address(url, host, allow_internal).await?;
    let mut c = crate::race::connect(url, host, addr).await?;
    let mut out = Vec::new();
    for text in requests {
        let sent = Instant::now();
        let write = async {
            c.write_all(text.as_bytes()).await?;
            c.flush().await
        };
        let (mut got, mut first, mut closed) = (Vec::new(), None, write.await.is_err());
        let mut buf = [0u8; 16 * 1024];
        while !closed && got.len() < BODY_STORE_MAX {
            let wait = if got.is_empty() { ANSWER_WAIT } else { QUIET };
            match tokio::time::timeout(wait, c.read(&mut buf)).await {
                Err(_) => break,
                Ok(Ok(0) | Err(_)) => closed = true,
                Ok(Ok(n)) => {
                    first.get_or_insert(sent.elapsed().as_millis() as u64);
                    got.extend_from_slice(&buf[..n]);
                }
            }
        }
        out.push((got, first, closed));
        if closed {
            break;
        }
    }
    Ok(out)
}

pub async fn send(run: &Arc<Run>, intent: NodeId, i: RawRequestInput) -> Result<String, String> {
    let (url, host) = run.net.check_url(&i.url)?;
    if i.requests.is_empty() || i.requests.len() > REQUESTS_MAX {
        return Err(format!("give 1 to {REQUESTS_MAX} requests"));
    }
    if i.requests.iter().map(String::len).sum::<usize>() > BYTES_MAX {
        return Err(format!("at most {BYTES_MAX} bytes in all"));
    }
    // Together as well: a line may begin in one and end in the next.
    check(&i.requests.concat(), |h| run.scope.allows(h))?;
    for r in &i.requests {
        check(r, |h| run.scope.allows(h))?;
    }
    crate::worker::acquire_mutation_lease(run, intent, &host).await?;
    run.approver
        .approve(format!(
            "worker n{intent}: {} raw request(s) to {url}",
            i.requests.len()
        ))
        .await?;
    let _ticket = run.net.governor().acquire(&host).await?;
    let got = converse(&url, &host, run.net.allow_internal(), &i.requests).await?;
    let gov = run.net.governor();
    gov.note_burst(&host, got.len().saturating_sub(1) as u64);

    let secrets = run.identities.secrets();
    let clean = |t: &str| crate::identities::scrub(t, &secrets);
    let mut shown = String::new();
    for (k, (raw, first, closed)) in got.iter().enumerate() {
        let text = &i.requests[k];
        let mut first_line = text.lines().next().unwrap_or_default().split_whitespace();
        let method = first_line.next().unwrap_or("RAW").to_ascii_uppercase();
        let at = first_line
            .next()
            .filter(|t| t.starts_with('/'))
            .and_then(|t| url.join(t).ok())
            .filter(|u| u.host_str() == url.host_str())
            .unwrap_or_else(|| url.clone());
        let (head, body) = match raw.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(n) => (&raw[..n], &raw[n + 4..]),
            None => (&raw[..0], &raw[..]),
        };
        let head = String::from_utf8_lossy(head).replace("\r\n", "\n");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok());
        let ex = Exchange {
            id: String::new(),
            intent: Some(intent),
            method,
            url: at.to_string(),
            host: host.clone(),
            request_raw: clean(&crate::net::recorded(text.as_bytes())),
            status,
            response_head: clean(&head),
            // As it came, chunk sizes and a second answer included.
            response_body: clean(&String::from_utf8_lossy(body)),
            body_truncated: raw.len() >= BODY_STORE_MAX,
            error: status.is_none().then(|| {
                if raw.is_empty() {
                    "no answer".into()
                } else {
                    "the answer could not be parsed as HTTP".into()
                }
            }),
            elapsed_ms: first.unwrap_or(ANSWER_WAIT.as_millis() as u64),
            identity: None,
            replay: None,
            visit: None,
            callback: None,
            received: None,
            at: chrono::Utc::now(),
        };
        gov.record(&host, ex.status, None);
        let id = run.ledger.record(ex.clone());
        let answers = String::from_utf8_lossy(raw).matches("HTTP/1.").count();
        shown.push_str(&format!(
            "--- {id}: {}, {answers} answer(s){} ---\n{}\n",
            match first {
                Some(ms) => format!("first byte after {ms} ms"),
                None if *closed => "closed without an answer".into(),
                None => format!("no answer in {} s", ANSWER_WAIT.as_secs()),
            },
            if *closed { ", then closed" } else { "" },
            format!("{}\n\n{}", ex.response_head, ex.response_body)
                .chars()
                .take(SHOWN)
                .collect::<String>()
        ));
    }
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&host, Some(intent));
    let mut s = run.boundary.wrap(url.as_str(), &shown);
    if got.len() < i.requests.len() {
        s.push_str(&format!(
            "\nThe connection closed, so {} request(s) were not sent.",
            i.requests.len() - got.len()
        ));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_line_may_name_a_host_out_of_scope() {
        let ok = |t: &str| check(t, |h| h == "a.test").is_ok();
        assert!(ok("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"));
        assert!(ok(
            "GET http://a.test:80/x HTTP/1.1\r\nHost: a.test:80\r\n\r\n"
        ));
        // A URL in a parameter is a payload, not a target.
        assert!(ok(
            "GET /?u=http://b.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n"
        ));
        for bad in [
            "GET / HTTP/1.1\r\nHost: b.test\r\n\r\n",
            "GET / HTTP/1.1\nhost : b.test\n\n",
            "GET / HTTP/1.1\r\nHost:\tb.test\r\n\r\n",
            "GET http://b.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
            "GET http://a.test@b.test/ HTTP/1.1\r\n\r\n",
            "GET @b.test/ HTTP/1.1\r\n\r\n",
            "GET //b.test/ HTTP/1.1\r\n\r\n",
            "CONNECT a.test:22 HTTP/1.1\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 40\r\n\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: b.test\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a.test\r\n\r\n0GET http://b.test/ HTTP/1.1\r\n\r\n",
        ] {
            assert!(!ok(bad), "{bad:?}");
        }
    }
}
