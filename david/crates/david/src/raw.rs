//! Requests written byte by byte: `raw_request`, `test_hosts` and
//! `test_refused_path`. What may be sent is `david_core::rawhttp`; every
//! connection goes to the in-scope host of the URL, whatever the bytes say.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use david_core::probe::Shape;
use david_core::rawhttp::{Reading, inner_names, read};
use david_core::{Exchange, NodeId, Replayable};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::prove::{Sender, settle_identity};
use crate::run::{Run, is_safe_method};
use crate::tools::{RawRequestInput, TestHostsInput, TestRefusedPathInput};
use crate::wire::{USER_AGENT, address, authority, connect, target};

const WAIT: Duration = Duration::from_secs(30);
/// Silence after which an answer without a known length is taken as whole.
const QUIET: Duration = Duration::from_secs(5);
const HOSTS_MAX: usize = 20;
const OPENED_MAX: usize = 3;

/// Whether the answer has come in whole, as far as its headers tell.
fn whole(raw: &[u8], head_only: bool) -> bool {
    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let body = &raw[end + 4..];
    let field = |name: &str| {
        head.lines()
            .find_map(|l| Some(l.strip_prefix(name)?.trim().to_string()))
    };
    let status = head.split_whitespace().nth(1).unwrap_or_default();
    if head_only || matches!(status, "204" | "304" | "101") {
        return true;
    }
    if field("transfer-encoding:").is_some_and(|v| v.contains("chunked")) {
        return body.ends_with(b"0\r\n\r\n");
    }
    let len = field("content-length:").and_then(|v| v.parse::<usize>().ok());
    len.is_some_and(|n| body.len() >= n)
}

/// Drops interim answers such as 100 Continue.
fn last_answer(mut raw: &[u8]) -> &[u8] {
    while raw.starts_with(b"HTTP/1.") && raw.get(9) == Some(&b'1') && !raw[9..].starts_with(b"101")
    {
        let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            break;
        };
        raw = &raw[end + 4..];
    }
    raw
}

async fn exchange(
    io: &mut dyn crate::wire::Io,
    wire: &[u8],
    head_only: bool,
) -> (Vec<u8>, Option<String>) {
    let sent = async {
        io.write_all(wire).await?;
        io.flush().await
    };
    if let Err(e) = sent.await {
        return (Vec::new(), Some(format!("sending failed: {e}")));
    }
    let end = Instant::now() + WAIT;
    let mut raw = Vec::new();
    let mut tmp = [0u8; 16 * 1024];
    while raw.len() < crate::net::BODY_STORE_MAX && !whole(last_answer(&raw), head_only) {
        let until = match raw.is_empty() {
            true => end,
            false => end.min(Instant::now() + QUIET),
        };
        match tokio::time::timeout_at(until, io.read(&mut tmp)).await {
            Err(_) if raw.is_empty() => {
                return (raw, Some(format!("no answer within {} s", WAIT.as_secs())));
            }
            Err(_) | Ok(Ok(0)) => break,
            Ok(Err(e)) if raw.is_empty() => {
                return (raw, Some(format!("the connection broke: {e}")));
            }
            // Many servers cut a TLS connection without closing it.
            Ok(Err(_)) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&tmp[..n]),
        }
    }
    (last_answer(&raw).to_vec(), None)
}

/// Reads the bytes and checks every name in them. Nothing is sent.
async fn checked(s: &Sender<'_>, url: &str, wire: &[u8]) -> Result<(Reading, bool), String> {
    let (_, host) = s.net.check_url(url)?;
    let r = read(wire)?;
    let mut foreign = false;
    for name in &r.names {
        s.net.check_name(name, &host).await?;
        foreign |= !s.net.scope().allows(name);
    }
    let secrets = s.identities.configured_secrets();
    let text = String::from_utf8_lossy(wire);
    if crate::identities::scrub(&text, &secrets) != text
        || crate::identities::scrub(url, &secrets) != url
    {
        return Err("the request contains a test account's session; use as_identity".into());
    }
    Ok((r, foreign))
}

/// Sends the bytes to the host of `url` on a connection of their own and
/// records it. The caller has cleared a request that changes data.
pub async fn send(
    s: &Sender<'_>,
    raw_url: &str,
    wire: &[u8],
    identity: Option<&str>,
) -> Result<Exchange, String> {
    let (reading, foreign) = checked(s, raw_url, wire).await?;
    let (url, host) = s.net.check_url(raw_url)?;
    let identity = s.identities.resolve_name(identity)?;
    if foreign && identity.is_some() {
        return Err(
            "an account's session is not sent with a Host that is not in scope; send it as \
             anonymous"
                .into(),
        );
    }
    let mut sent = wire.to_vec();
    if let Some(id) = &identity {
        let mut own = Vec::new();
        id.apply(&mut own);
        let lines: String = own.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
        // Before the first header, after the first line.
        let at = wire.iter().position(|b| *b == b'\n').map_or(0, |n| n + 1);
        sent.splice(at..at, lines.into_bytes());
        read(&sent)?;
    }
    let ticket = s.net.governor().acquire(&host).await?;
    let addr = address(&url, &host, s.net.allow_internal()).await?;
    let (mut io, _) = connect(&url, &host, addr, false).await?;
    let at = Utc::now();
    let started = Instant::now();
    let head_only = reading.method.eq_ignore_ascii_case("HEAD");
    let (raw, mut error) = exchange(&mut *io, &sent, head_only).await;
    drop(ticket);
    let parsed = crate::race::parse_response(&raw);
    if parsed.is_none() && error.is_none() {
        let start: String = String::from_utf8_lossy(&raw).chars().take(200).collect();
        error = Some(match start.is_empty() {
            true => "the server closed the connection without an answer".into(),
            false => format!("the answer is not HTTP: {start:?}"),
        });
    }
    let (status, head, body) = match parsed {
        Some((s, h, b)) => (Some(s), h, b),
        None => (None, String::new(), Vec::new()),
    };
    let retry_after = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, v)| crate::governor::parse_retry_after(v.trim()));
    s.net.governor().record(&host, status, retry_after);

    let secrets = s.identities.secrets();
    let scrub = |t: &str| crate::identities::scrub(t, &secrets);
    // The path that was asked for, where it is one.
    let shown = match reading.target.starts_with('/') {
        true => url.join(&format!(
            "{}{}",
            url.origin().ascii_serialization(),
            reading.target
        )),
        false => Ok(url.clone()),
    };
    let body_sent = &wire[reading.body_at..];
    let mut replay = Replayable::new(
        reading.headers,
        (!body_sent.is_empty()).then_some(body_sent),
    );
    replay.wire = Some(STANDARD.encode(wire));
    let mut ex = Exchange {
        id: String::new(),
        intent: s.intent,
        method: reading.method,
        url: shown.unwrap_or(url).to_string(),
        host,
        request_raw: scrub(&crate::net::recorded(&sent)).replace("\r\n", "\n"),
        status,
        response_head: scrub(&head),
        response_body: scrub(&String::from_utf8_lossy(&body)),
        body_truncated: raw.len() >= crate::net::BODY_STORE_MAX,
        error,
        elapsed_ms: started.elapsed().as_millis() as u64,
        identity: None,
        replay: Some(replay),
        visit: None,
        callback: None,
        received: None,
        timed: None,
        probe: None,
        desync: None,
        race: None,
        at,
    };
    if let Some(id) = &identity {
        id.absorb_set_cookie(&head);
        settle_identity(s.identities, id, &mut ex);
    }
    ex.id = s.ledger.record(ex.clone());
    Ok(ex)
}

/// Sends a recorded request again.
pub async fn again(s: &Sender<'_>, original: &Exchange, wire: &str) -> Result<Exchange, String> {
    let wire = STANDARD
        .decode(wire)
        .map_err(|e| format!("the recorded request cannot be read: {e}"))?;
    send(s, &original.url, &wire, original.identity.as_deref()).await
}

fn touch(run: &Run, intent: NodeId, host: &str) {
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(host, Some(intent));
}

// ---------- raw_request ----------

/// The bytes of the request as given: line breaks of the headers are written
/// as CRLF, and a missing Content-Length is added, unless `exact`.
fn written(i: &RawRequestInput) -> Result<Vec<u8>, String> {
    let extra = match &i.body_base64 {
        Some(b) => STANDARD
            .decode(b)
            .map_err(|e| format!("body_base64 cannot be read: {e}"))?,
        None => Vec::new(),
    };
    if i.exact {
        return Ok([i.request.as_bytes(), &extra].concat());
    }
    let text = i.request.trim_start_matches(['\r', '\n']);
    let ends = ["\r\n\r\n", "\n\n"].map(|e| Some((text.find(e)?, e.len())));
    let (head, body) = match ends.into_iter().flatten().min() {
        Some((at, len)) => (&text[..at], &text[at + len..]),
        None => (text.trim_end_matches(['\r', '\n']), ""),
    };
    let body = [body.as_bytes(), &extra].concat();
    let mut head = head.replace("\r\n", "\n").replace('\n', "\r\n");
    let low = head.to_ascii_lowercase();
    if !body.is_empty() && !low.contains("content-length") && !low.contains("transfer-encoding") {
        head.push_str(&format!("\r\nContent-Length: {}", body.len()));
    }
    Ok([head.as_bytes(), b"\r\n\r\n", &body].concat())
}

pub async fn raw_request(
    run: &Arc<Run>,
    intent: NodeId,
    i: RawRequestInput,
) -> Result<String, String> {
    if i.request.contains("{{password}}") {
        return Err("only log_in puts in {{password}}".into());
    }
    let wire = written(&i)?;
    let sender = run.sender(intent);
    let (reading, _) = checked(&sender, &i.url, &wire).await?;
    let (_, host) = run.net.check_url(&i.url)?;
    if !is_safe_method(&reading.method) {
        crate::worker::acquire_mutation_lease(run, intent, &host).await?;
        // No `Write`: a list of permitted writes cannot vet requests this tool varies.
        run.approver
            .approve(
                format!(
                    "worker n{intent}: raw {} {} to {}",
                    reading.method, reading.target, i.url
                ),
                None,
            )
            .await?;
    }
    let ex = send(&sender, &i.url, &wire, i.as_identity.as_deref()).await?;
    touch(run, intent, &ex.host);
    let summary = format!(
        "request {}: raw {} {} -> {} ({} ms)",
        ex.id,
        ex.method,
        ex.url,
        status(&ex),
        ex.elapsed_ms
    );
    match &ex.error {
        Some(e) if ex.status.is_none() => Err(format!("{summary}: {e}")),
        _ => Ok(crate::worker::show_exchange(run, &ex, &ex.id, summary)),
    }
}

fn status(ex: &Exchange) -> String {
    ex.status.map_or("no answer".into(), |s| s.to_string())
}

fn get(host: &str, target: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    let mut r = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n");
    r.push_str(&format!("User-Agent: {USER_AGENT}\r\nAccept: */*\r\n"));
    for (k, v) in headers {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    r.push_str("Connection: close\r\n\r\n");
    r.into_bytes()
}

/// Whether two answers are one page, apart from what changes by itself.
fn alike(a: &Shape, b: &Shape) -> bool {
    a.status == b.status && a.distance(b) <= (a.len().max(b.len()) / 10).max(4)
}

fn made_up() -> String {
    format!("david{:08x}", rand::random::<u32>())
}

fn limited(ex: &Exchange) -> bool {
    matches!(ex.status, Some(429 | 503))
}

// ---------- test_hosts ----------

pub async fn test_hosts(
    run: &Arc<Run>,
    intent: NodeId,
    i: TestHostsInput,
) -> Result<String, String> {
    let (url, host) = run.net.check_url(&i.url)?;
    let own = authority(&url);
    let path = target(&url);
    let mut names: Vec<String> = i
        .names
        .iter()
        .map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    let mut leaked = BTreeSet::new();
    run.ledger.each(|e| leaked.extend(inner_names(e)));
    names.extend(leaked);
    let mut seen = BTreeSet::new();
    names.retain(|n| !n.is_empty() && *n != host && seen.insert(n.clone()));
    let left_out = names.len().saturating_sub(HOSTS_MAX);
    names.truncate(HOSTS_MAX);
    if names.is_empty() {
        return Err("no inner host name was seen in an answer yet; give names".into());
    }
    let sender = run.sender(intent);
    touch(run, intent, &host);
    let ask = async |name: &str| -> Result<Exchange, String> {
        if run.control.stopping() {
            return Err("the run is stopping".into());
        }
        send(&sender, &i.url, &get(name, &path, &[]), None).await
    };
    let usual = ask(&own).await?;
    let unknown = format!("{}.invalid", made_up());
    let other = ask(&unknown).await?;
    let shape = |ex: &Exchange, name: &str| Shape::of(ex, name, &host);
    let (as_usual, as_other) = (shape(&usual, &host), shape(&other, &unknown));
    let mut lines = Vec::new();
    let mut found = 0;
    for name in &names {
        let ex = match ask(name).await {
            Ok(ex) => ex,
            Err(e) => {
                lines.push(format!("{name}: {e}"));
                continue;
            }
        };
        let s = shape(&ex, name);
        let mut what = "like an unknown name";
        if limited(&ex) {
            lines.push(format!("{} {name}: {}; stopped", ex.id, status(&ex)));
            break;
        } else if ex.status.is_none() {
            what = "no answer";
        } else if alike(&s, &as_usual) {
            what = "the usual site";
        } else if !alike(&s, &as_other) {
            // A server may answer all names of a domain alike.
            let near = match name.split_once('.') {
                Some((_, parent)) => format!("{}.{parent}", made_up()),
                None => made_up(),
            };
            let near_ex = ask(&near).await?;
            if alike(&s, &shape(&near_ex, &near)) {
                what = "like any name of its domain";
            } else {
                found += 1;
                what = "ANOTHER SITE";
            }
        }
        lines.push(format!(
            "{} {name}: {}, {} bytes, {what}",
            ex.id,
            status(&ex),
            ex.response_body.len()
        ));
    }
    let mut out = match found {
        0 => "NO: no name led to another site.".to_string(),
        n => format!(
            "{n} name(s) lead to ANOTHER SITE on this server. Go on there with raw_request and that \
             Host. It is a finding if it shows what should stay inside: quote that, and give \
             control_request_id {:?} (an unknown name).",
            other.id
        ),
    };
    out.push_str(&format!(
        "\nUsual Host: {} [{}]; unknown Host: {} [{}].",
        status(&usual),
        usual.id,
        status(&other),
        other.id
    ));
    if other.contains(&unknown) {
        out.push_str(&format!(
            " The answer to {} repeats the Host it was given. See whether that reaches somebody \
             else: a link in a password-reset mail to your own account, or a cached page.",
            other.id
        ));
    }
    if left_out > 0 {
        lines.push(format!("{left_out} more names were not tried"));
    }
    Ok(format!(
        "{out}\n{}",
        run.boundary.wrap("test_hosts", &lines.join("\n"))
    ))
}

// ---------- test_refused_path ----------

struct Spelling {
    what: &'static str,
    target: String,
    header: Option<(&'static str, String)>,
}

/// Other ways to ask for `path` that a rule in front may not know.
fn spellings(path: &str, query: &str) -> Vec<Spelling> {
    let (dir, last) = path
        .trim_end_matches('/')
        .rsplit_once('/')
        .unwrap_or(("", ""));
    let first = last.chars().next().unwrap_or('a');
    let rest = &last[first.len_utf8().min(last.len())..];
    let coded: String = first
        .to_string()
        .bytes()
        .map(|b| format!("%{b:02X}"))
        .collect();
    let swapped: String = last
        .chars()
        .map(|c| match c.is_ascii_lowercase() {
            true => c.to_ascii_uppercase(),
            false => c.to_ascii_lowercase(),
        })
        .collect();
    let slash = if path.ends_with('/') { "" } else { "/" };
    let p = path.trim_end_matches('/');
    let mut out: Vec<Spelling> = [
        ("a slash at the end changed", format!("{p}{slash}")),
        ("a dot at the end", format!("{p}/.")),
        ("two slashes", format!("{dir}//{last}")),
        ("two slashes in front", format!("/{p}")),
        ("a dot in between", format!("{dir}/./{last}")),
        ("an encoded dot in between", format!("{dir}/%2e/{last}")),
        ("up and down again", format!("{dir}/x/../{last}")),
        ("one letter encoded", format!("{dir}/{coded}{rest}")),
        (
            "one letter encoded twice",
            format!("{dir}/{}{rest}", coded.replace('%', "%25")),
        ),
        ("other case", format!("{dir}/{swapped}")),
        ("a path parameter", format!("{p};x=1")),
        ("a path parameter in between", format!("{dir};x=1/{last}")),
        ("up behind a path parameter", format!("/x/..;{p}")),
        ("a space at the end", format!("{p}%20")),
        ("a tab at the end", format!("{p}%09")),
        ("a line break at the end", format!("{p}%0a")),
        ("a file ending", format!("{p}.json")),
        ("a file ending behind a parameter", format!("{p};.css")),
    ]
    .into_iter()
    .filter(|(_, t)| t != path)
    .map(|(what, t)| Spelling {
        what,
        // Under the root there is no folder to put anything behind.
        target: match t.starts_with('/') {
            true => format!("{t}{query}"),
            false => format!("/{t}{query}"),
        },
        header: None,
    })
    .collect();
    for (what, name) in [
        ("X-Original-URL", "X-Original-URL"),
        ("X-Rewrite-URL", "X-Rewrite-URL"),
    ] {
        out.push(Spelling {
            what,
            target: format!("/{query}"),
            header: Some((name, path.to_string())),
        });
    }
    for (what, name) in [
        ("X-Forwarded-For from inside", "X-Forwarded-For"),
        ("X-Real-IP from inside", "X-Real-IP"),
        (
            "X-Custom-IP-Authorization from inside",
            "X-Custom-IP-Authorization",
        ),
    ] {
        out.push(Spelling {
            what,
            target: format!("{path}{query}"),
            header: Some((name, "127.0.0.1".into())),
        });
    }
    out
}

pub async fn test_refused_path(
    run: &Arc<Run>,
    intent: NodeId,
    i: TestRefusedPathInput,
) -> Result<String, String> {
    let (url, host) = run.net.check_url(&i.url)?;
    let path = url.path();
    let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    if last.is_empty() {
        return Err("give the path that is refused, not the start page".into());
    }
    let query = url.query().map_or(String::new(), |q| format!("?{q}"));
    let own = authority(&url);
    let sender = run.sender(intent);
    touch(run, intent, &host);
    let ask = async |s: &Spelling| -> Result<Exchange, String> {
        if run.control.stopping() {
            return Err("the run is stopping".into());
        }
        let headers: Vec<(&str, &str)> = s.header.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let wire = get(&own, &s.target, &headers);
        send(&sender, &i.url, &wire, i.as_identity.as_deref()).await
    };
    let plain = Spelling {
        what: "",
        target: format!("{path}{query}"),
        header: None,
    };
    let refused = ask(&plain).await?;
    if !matches!(refused.status, Some(300..=499)) || limited(&refused) {
        return Err(format!(
            "the path is answered {} [{}], which is no refusal",
            status(&refused),
            refused.id
        ));
    }
    // The same spelling of a path that does not exist: a site may answer
    // anything it does not know with its start page.
    let nothing = made_up();
    let end = path.rfind(last).unwrap_or_default();
    let twin = format!("{}{nothing}{}", &path[..end], &path[end + last.len()..]);
    let missing = spellings(&twin, &query);
    let (mut lines, mut opened, mut tried) = (Vec::new(), 0, 0);
    for s in spellings(path, &query) {
        let ex = match ask(&s).await {
            Ok(ex) => ex,
            Err(e) => {
                lines.push(format!("{}: {e}", s.what));
                continue;
            }
        };
        tried += 1;
        if limited(&ex) {
            lines.push(format!("{}: {}; stopped", ex.id, status(&ex)));
            break;
        }
        if !matches!(ex.status, Some(200..=299)) || ex.response_body.trim().is_empty() {
            continue;
        }
        let twin = missing.iter().find(|m| m.what == s.what);
        if let Some(twin) = twin {
            let t = ask(twin).await?;
            if alike(&Shape::of(&ex, last, last), &Shape::of(&t, &nothing, last)) {
                lines.push(format!(
                    "{} {}: {}, but so is a path that does not exist [{}]",
                    ex.id,
                    s.what,
                    status(&ex),
                    t.id
                ));
                continue;
            }
        }
        opened += 1;
        let start: String = ex
            .response_body
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(160)
            .collect();
        lines.push(format!(
            "{} OPENED by {}: {}, {} bytes: {start}",
            ex.id,
            s.what,
            status(&ex),
            ex.response_body.len()
        ));
        if opened == OPENED_MAX {
            break;
        }
    }
    let head = match opened {
        0 => format!(
            "NO: {tried} other spellings of the path open nothing. This is about {path} with GET \
             only."
        ),
        _ => format!(
            "OPENED. Read the answer: it is a finding if it shows what the refusal protects. Then \
             use vuln_type access control, cite that request with a quote of the protected \
             content, and control_request_id {:?} (the refusal).",
            refused.id
        ),
    };
    Ok(format!(
        "{head}\nAs it is: {} [{}].\n{}",
        status(&refused),
        refused.id,
        run.boundary.wrap("test_refused_path", &lines.join("\n"))
    ))
}
