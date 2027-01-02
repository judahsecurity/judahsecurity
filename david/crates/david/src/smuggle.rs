//! `test_smuggling`: whether two servers in a row disagree about where a
//! request ends. What the answers mean is `david_core::desync`; this part
//! writes the requests and sends them.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use david_core::desync::{Desync, ROUNDS, Timed, WAIT_MS, is_slow, judge};
use david_core::proof::Outcome;
use david_core::{Exchange, NodeId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::h2::{Conn, DATA, END_HEADERS, END_STREAM, HEADERS, Header, encode, frame};
use crate::prove::{Sender, replayable};
use crate::run::Run;
use crate::tools::{HttpVersion, TestSmugglingInput};
use crate::wire::{USER_AGENT, address, authority, connect, target};

/// Tests in full before giving up: a probe that waits once is rare.
const FULL_TESTS: usize = 2;

const H2: &[&str] = &[
    "H2.CL",
    "H2.TE",
    "H2.TE after a line break in a header value",
    "H2.TE after a line break in a header name",
];

/// Ways to write a Transfer-Encoding header that one of two servers may miss.
const HIDDEN: &[(&str, &str)] = &[
    ("plain", "Transfer-Encoding: chunked"),
    ("space before the colon", "Transfer-Encoding : chunked"),
    ("tab before the value", "Transfer-Encoding:\tchunked"),
    ("value on its own line", "Transfer-Encoding:\r\n chunked"),
    ("control character", "Transfer-Encoding: \x0bchunked"),
    ("unknown value", "Transfer-Encoding: xchunked"),
    (
        "given twice",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity",
    ),
];

/// CL.TE before TE.CL: on a site open to CL.TE, a TE.CL probe would leave a
/// byte behind that breaks another visitor's request.
fn variants(http: HttpVersion, https: bool) -> Vec<String> {
    let mut out = Vec::new();
    if http == HttpVersion::Two || (http == HttpVersion::Auto && https) {
        out.extend(H2.iter().map(|v| v.to_string()));
    }
    if http != HttpVersion::Two {
        for kind in ["CL.TE", "TE.CL"] {
            out.extend(HIDDEN.iter().map(|(n, _)| format!("{kind}, {n}")));
        }
    }
    out
}

fn is_http2(variant: &str) -> bool {
    variant.starts_with("H2")
}

/// The request in HTTP/1.1. Probe and control differ in Content-Length only.
///
/// CL.TE: a server in front that goes by the length passes on one chunk
/// without its end, and one behind that reads chunks waits for the rest. With
/// the full length it gets a chunk that is invalid and answers at once.
/// TE.CL: a server in front that reads chunks stops at the last one, and one
/// behind that goes by the length waits for one more byte.
fn http1(url: &url::Url, d: &Desync) -> Result<Vec<u8>, String> {
    let unknown = || format!("unknown variant {:?}", d.variant);
    let (kind, how) = d.variant.split_once(", ").ok_or_else(unknown)?;
    let (_, line) = HIDDEN.iter().find(|(n, _)| *n == how).ok_or_else(unknown)?;
    let (body, len) = match (kind, d.probe) {
        ("CL.TE", true) => ("1\r\nZ\r\nQ\r\n\r\n", 4),
        ("CL.TE", false) => ("1\r\nZ\r\nQ\r\n\r\n", 11),
        ("TE.CL", true) => ("0\r\n\r\nX", 6),
        ("TE.CL", false) => ("0\r\n\r\nX", 5),
        _ => return Err(unknown()),
    };
    let mut r = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\n",
        target(url),
        authority(url)
    );
    for (k, v) in &d.headers {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    r.push_str(&format!(
        "Content-Type: application/x-www-form-urlencoded\r\nConnection: close\r\n\
         Content-Length: {len}\r\n{line}\r\n\r\n{body}"
    ));
    Ok(r.into_bytes())
}

/// The request in HTTP/2, where the end of the stream ends the request
/// whatever its headers say. A server in front that passes those headers on in
/// HTTP/1.1 makes the one behind wait for the bytes they promise.
fn http2(url: &url::Url, d: &Desync) -> Result<(Vec<Header>, &'static str), String> {
    let pair = |k: &str, v: &str| (k.as_bytes().to_vec(), v.as_bytes().to_vec());
    let mut h = vec![
        pair(":method", "POST"),
        pair(":scheme", url.scheme()),
        pair(":authority", &authority(url)),
        pair(":path", &target(url)),
        pair("user-agent", USER_AGENT),
        pair("content-type", "application/x-www-form-urlencoded"),
    ];
    for (k, v) in &d.headers {
        h.push(pair(&k.to_ascii_lowercase(), v));
    }
    let chunks = match d.probe {
        true => "1\r\nZ\r\n",
        false => "1\r\nZ\r\n0\r\n\r\n",
    };
    let (header, body) = match H2.iter().position(|v| *v == d.variant) {
        Some(0) => (
            pair("content-length", if d.probe { "6" } else { "3" }),
            "x=1",
        ),
        Some(1) => (pair("transfer-encoding", "chunked"), chunks),
        Some(2) => (pair("x-david", "1\r\ntransfer-encoding: chunked"), chunks),
        Some(3) => (pair("x-david: 1\r\ntransfer-encoding", "chunked"), chunks),
        _ => return Err(format!("unknown variant {:?}", d.variant)),
    };
    h.push(header);
    Ok((h, body))
}

struct Got {
    status: Option<u16>,
    head: String,
    body: Vec<u8>,
    error: Option<String>,
    elapsed: Duration,
}

async fn over_http1(io: &mut dyn crate::wire::Io, wire: &[u8]) -> Result<Got, String> {
    let sent = async {
        io.write_all(wire).await?;
        io.flush().await
    };
    sent.await.map_err(|e| format!("sending failed: {e}"))?;
    let start = Instant::now();
    let mut until = start + Duration::from_millis(WAIT_MS);
    let (mut raw, mut first, mut error) = (Vec::new(), None, None);
    let mut tmp = [0u8; 16 * 1024];
    while raw.len() < crate::net::BODY_STORE_MAX {
        match tokio::time::timeout_at(until, io.read(&mut tmp)).await {
            Err(_) if first.is_none() => {
                error = Some(format!("no answer within {} s", WAIT_MS / 1000));
                break;
            }
            Err(_) | Ok(Ok(0)) => break,
            Ok(Err(e)) => {
                if raw.is_empty() {
                    error = Some(format!("the connection broke: {e}"));
                }
                break;
            }
            Ok(Ok(n)) => {
                raw.extend_from_slice(&tmp[..n]);
                // Only the time to the answer counts; its body is a courtesy.
                if first.is_none() {
                    first = Some(start.elapsed());
                    until = Instant::now() + Duration::from_millis(500);
                }
            }
        }
    }
    let elapsed = first.unwrap_or_else(|| start.elapsed());
    let (status, head, body) = match crate::race::parse_response(&raw) {
        Some((s, h, b)) => (Some(s), h, b),
        None => (None, String::new(), Vec::new()),
    };
    if status.is_none() && error.is_none() {
        error = Some("the server closed the connection without an answer".into());
    }
    Ok(Got {
        status,
        head,
        body,
        error,
        elapsed,
    })
}

async fn over_http2(
    io: Box<dyn crate::wire::Io>,
    headers: &[Header],
    body: &str,
) -> Result<Got, String> {
    let mut c = Conn::open(io).await?;
    let mut out = frame(HEADERS, END_HEADERS, 1, &encode(headers));
    out.extend(frame(DATA, END_STREAM, 1, body.as_bytes()));
    c.write(&out).await?;
    let start = Instant::now();
    let until = start + Duration::from_millis(WAIT_MS);
    let r = c.collect(&[1], until).await.remove(0);
    let elapsed = r.first.map_or_else(|| start.elapsed(), |t| t - start);
    let head = r
        .status
        .map_or(String::new(), |s| format!("HTTP/2 {s}\n{}", r.head));
    Ok(Got {
        status: r.status,
        head,
        body: r.body,
        error: r.error,
        elapsed,
    })
}

/// Sends one request of a test on a connection of its own, and records it.
/// `Err` when nothing can be said about the time, such as no connection.
async fn send(s: &Sender<'_>, raw_url: &str, d: Desync) -> Result<Exchange, String> {
    let (url, host) = s.net.check_url(raw_url)?;
    let _ticket = s.net.governor().acquire(&host).await?;
    let addr = address(&url, &host, s.net.allow_internal()).await?;
    let h2 = is_http2(&d.variant);
    let (mut io, took) = connect(&url, &host, addr, h2).await?;
    if h2 && url.scheme() == "https" && !took {
        return Err("the server does not take HTTP/2".into());
    }
    let at = Utc::now();
    let (got, request_raw) = if h2 {
        let (headers, body) = http2(&url, &d)?;
        // Line breaks inside a header are shown as such.
        let lines: Vec<String> = headers
            .iter()
            .map(|(k, v)| {
                let line = [k.as_slice(), b": ", v.as_slice()].concat();
                String::from_utf8_lossy(&line).replace("\r\n", "\\r\\n")
            })
            .collect();
        let text = format!(
            "POST {} HTTP/2\n{}\n\n{body}",
            target(&url),
            lines.join("\n")
        );
        (over_http2(io, &headers, body).await?, text)
    } else {
        let wire = http1(&url, &d)?;
        let text = crate::net::recorded(&wire).replace("\r\n", "\n");
        (over_http1(&mut *io, &wire).await?, text)
    };
    // A probe that is left waiting is no sign of a server in trouble.
    if got.status.is_some() {
        s.net.governor().record(&host, got.status, None);
    }
    let secrets = s.identities.secrets();
    let scrub = |t: &str| crate::identities::scrub(t, &secrets);
    let mut ex = Exchange {
        id: String::new(),
        intent: s.intent,
        method: "POST".into(),
        url: url.to_string(),
        host,
        request_raw: scrub(&request_raw),
        status: got.status,
        response_head: scrub(&got.head),
        response_body: scrub(&String::from_utf8_lossy(&got.body)),
        body_truncated: false,
        error: got.error,
        elapsed_ms: got.elapsed.as_millis() as u64,
        identity: None,
        replay: None,
        visit: None,
        callback: None,
        received: None,
        timed: None,
        probe: None,
        desync: Some(Box::new(d)),
        race: None,
        at,
    };
    ex.id = s.ledger.record(ex.clone());
    Ok(ex)
}

/// Runs a whole test. Stops when it cannot show anything any more.
pub async fn full(s: &Sender<'_>, url: &str, d: &Desync) -> Vec<Timed> {
    let mut all = Vec::new();
    for probe in ROUNDS {
        let d = Desync { probe, ..d.clone() };
        let repeat = send(s, url, d).await;
        let expected = repeat
            .as_ref()
            .is_ok_and(|e| is_slow(e) == probe && (probe || e.status.is_some()));
        all.push(Timed { probe, repeat });
        if !expected {
            break;
        }
    }
    all
}

pub async fn test_smuggling(
    run: &Arc<Run>,
    intent: NodeId,
    i: TestSmugglingInput,
) -> Result<String, String> {
    let (url, host) = run.net.check_url(&i.url)?;
    let headers: Vec<(String, String)> = i.headers.into_iter().map(|h| (h.name, h.value)).collect();
    for (k, v) in &headers {
        let own = [
            "host",
            "connection",
            "content-length",
            "content-type",
            "transfer-encoding",
        ];
        if own.iter().any(|o| k.trim().eq_ignore_ascii_case(o)) {
            return Err(format!("{k} is set by the test itself"));
        }
        if k.is_empty() || k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            return Err(format!("header {k:?} contains a line break or colon"));
        }
    }
    let secrets = run.identities.configured_secrets();
    if replayable(&secrets, &headers, None).is_none()
        || crate::identities::scrub(&i.url, &secrets) != i.url
    {
        return Err("the request contains a test account's session; send it without".into());
    }
    let https = url.scheme() == "https";
    let todo = variants(i.http, https);
    crate::worker::acquire_mutation_lease(run, intent, &host).await?;
    // No `Write`: a list of permitted writes cannot vet requests this tool varies.
    run.approver
        .approve(format!(
            "worker n{intent}: up to {} x POST {url} with conflicting lengths. On a site that is \
             open to request smuggling this can break single requests of other visitors",
            todo.len() + FULL_TESTS * ROUNDS.len(),
        ), None)
        .await?;
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&host, Some(intent));

    let sender = run.sender(intent);
    let mut lines: Vec<String> = Vec::new();
    let (mut tested, mut full_tests, mut no_http2) = (0, 0, false);
    for variant in &todo {
        if run.control.stopping() {
            return Err("the run is stopping".into());
        }
        if (no_http2 && is_http2(variant)) || full_tests == FULL_TESTS {
            continue;
        }
        if full_tests > 0 && variant.starts_with("TE.CL") {
            lines.push("TE.CL was not tried, because a CL.TE probe was left waiting".into());
            break;
        }
        let d = Desync {
            variant: variant.clone(),
            headers: headers.clone(),
            probe: true,
        };
        let ex = match send(&sender, &i.url, d.clone()).await {
            Ok(ex) => ex,
            Err(e) if is_http2(variant) => {
                no_http2 = true;
                lines.push(format!("HTTP/2 was not tested: {e}"));
                continue;
            }
            Err(e) => {
                return Err(format!("{}\n{variant}: {e}", lines.join("\n"))
                    .trim()
                    .into());
            }
        };
        if matches!(ex.status, Some(429 | 503)) {
            lines.push(format!(
                "stopped: {} answered {}",
                ex.id,
                ex.status.unwrap()
            ));
            break;
        }
        tested += 1;
        if !is_slow(&ex) {
            continue;
        }
        full_tests += 1;
        let all = full(&sender, &i.url, &d).await;
        let (outcome, why) = judge(&all);
        let id = |probe: bool| {
            all.iter()
                .filter(|t| t.probe == probe)
                .find_map(|t| Some(t.repeat.as_ref().ok()?.id.clone()))
        };
        if let (Outcome::Shown, Some(p), Some(c)) = (outcome, id(true), id(false)) {
            return Ok(format!(
                "DISAGREE, {variant}: {why}.\nThe server in front and the one behind it end this \
                 request in different places, which is what request smuggling needs. Nothing was \
                 smuggled, so what an attacker can reach with it is not shown.\nTo record it, use \
                 vuln_type smuggling, cite request_ids [{p:?}], leave quotes empty and give \
                 control_request_id {c:?}; the test is then run again."
            ));
        }
        lines.push(format!("{variant}: UNCLEAR: {why} [{}]", ex.id));
    }
    let head = match (tested, full_tests) {
        (0, _) => "UNCLEAR: nothing could be tested.".to_string(),
        (n, 0) => format!(
            "NO: {n} ways to disagree were tried and no request was left waiting. This is about \
             {} only; another path can lead to another server.",
            url.path()
        ),
        (n, _) => format!("UNCLEAR after {n} ways to disagree."),
    };
    lines.insert(0, head);
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desync(variant: &str, probe: bool) -> Desync {
        Desync {
            variant: variant.into(),
            headers: vec![("X-Env".into(), "a".into())],
            probe,
        }
    }

    #[test]
    fn a_pair_differs_in_one_place() {
        let url = url::Url::parse("https://a.example.com:8443/x?y=1").unwrap();
        for v in variants(HttpVersion::One, true) {
            let [p, c] = [true, false].map(|p| http1(&url, &desync(&v, p)).unwrap());
            let [p, c] = [p, c].map(|w| String::from_utf8(w).unwrap());
            assert!(p.starts_with("POST /x?y=1 HTTP/1.1\r\nHost: a.example.com:8443\r\n"));
            assert!(p.contains("X-Env: a\r\n"));
            let differ: Vec<_> = p.split("\r\n").zip(c.split("\r\n")).collect();
            let differ: Vec<_> = differ.iter().filter(|(a, b)| a != b).collect();
            assert!(differ.len() == 1 && differ[0].0.starts_with("Content-Length"));
            // No second request is hidden in either.
            assert!(!p.split_once("\r\n\r\n").unwrap().1.contains("HTTP/"));
        }
        for v in variants(HttpVersion::Two, true) {
            assert!(http2(&url, &desync(&v, true)).is_ok());
            assert_ne!(
                http2(&url, &desync(&v, true)).unwrap(),
                http2(&url, &desync(&v, false)).unwrap()
            );
        }
        assert!(http1(&url, &desync("CL.TE, other", true)).is_err());
        assert_eq!(variants(HttpVersion::Auto, true).len(), 18);
        assert_eq!(variants(HttpVersion::Auto, false).len(), 14);
    }
}
