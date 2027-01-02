//! Requests from and for other tools, as HAR 1.2 files.
//!
//! An import shows where to look: its requests are read for endpoints and
//! leads. They are never evidence, and never count as tested. The file is a
//! person's browser session, so sessions, tokens and passwords are taken out
//! before anything is kept or shown to a model. An export leaves them out too,
//! unless asked.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, SecondsFormat, Utc};
use david_core::{Exchange, Imported, Replayable};
use regex::Regex;
use serde_json::{Value, json};
use url::Url;

use crate::identities::scrub;
use crate::net::BODY_STORE_MAX;
use crate::run::Run;

const FILE_MAX: u64 = 128 * 1024 * 1024;
const ENTRIES_MAX: usize = 5_000;
/// Stands for a value that was taken out.
pub const REMOVED: &str = "[removed]";

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid pattern")
}

/// Headers, fields and parameters that hold a credential when they are sent.
static CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)pass(?:word|wd|phrase|code)?$|^pwd$|secret|token|^(?:x-)?(?:auth|authorization|proxy-authorization)|api[-_]?key|session|^sid$|jwt|signature|^otp$|^cookie$",
    )
});
/// Fields of a response that give a session out. Other secrets in a response
/// may be a finding, so they stay.
static ISSUED: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)token$|jwt|session(?:_?id|_?key)?$|^sid$"));
/// A value against forged requests comes with a session and is none.
static FORGERY: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)csrf|xsrf|requestverification"));
static JWT: LazyLock<Regex> =
    LazyLock::new(|| re(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"));
static MULTIPART: LazyLock<Regex> =
    LazyLock::new(|| re(r#"name="([^"]{1,100})"[^\r\n]*\r?\n\r?\n([^\r\n]{1,1000})"#));

/// Set by the client for the connection, and wrong in another request.
fn of_the_connection(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with(':')
        || n.starts_with("sec-")
        || matches!(
            n.as_str(),
            "host"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "accept-encoding"
                | "if-none-match"
                | "if-modified-since"
                | "upgrade-insecure-requests"
                | "te"
                | "proxy-connection"
        )
}

type Pairs = Vec<(String, String)>;

/// One request and its answer, as both formats have it.
pub struct Entry {
    at: DateTime<Utc>,
    method: String,
    url: Url,
    headers: Pairs,
    body: Option<Vec<u8>>,
    status: u16,
    status_text: String,
    answer_headers: Pairs,
    answer: String,
    cut: bool,
    elapsed_ms: u64,
}

// ---------- taking sessions out ----------

/// Whether a value is unlikely to be anywhere but where it was issued. A
/// shorter one, such as a language, would be replaced all over the page.
fn telling(v: &str) -> bool {
    v.len() >= 16 || (v.len() >= 8 && v.bytes().any(|b| b.is_ascii_digit()))
}

fn fields(v: &Value, f: &mut impl FnMut(&str, &str)) {
    match v {
        Value::Object(o) => {
            for (k, v) in o {
                match v {
                    Value::String(s) => f(k, s),
                    _ => fields(v, f),
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|v| fields(v, f)),
        _ => {}
    }
}

fn blank_fields(v: &mut Value) -> bool {
    let mut any = false;
    match v {
        Value::Object(o) => {
            for (k, v) in o {
                if CREDENTIAL.is_match(k) && (v.is_string() || v.is_number()) {
                    *v = REMOVED.into();
                    any = true;
                } else {
                    any |= blank_fields(v);
                }
            }
        }
        Value::Array(a) => {
            for v in a {
                any |= blank_fields(v);
            }
        }
        _ => {}
    }
    any
}

fn cookie_pairs(header: &str) -> impl Iterator<Item = (&str, &str)> {
    header
        .split(';')
        .filter_map(|c| c.split_once('='))
        .map(|(k, v)| (k.trim(), v.trim()))
}

/// The values to take out of every entry: a login's answer holds the token
/// that the requests after it carry.
fn secrets(entries: &[Entry]) -> Vec<(String, String)> {
    let mut all: HashSet<String> = HashSet::new();
    let mut keep = |v: &str| {
        // `Bearer x`: the scheme is no secret.
        let v = v.rsplit(' ').next().unwrap_or(v).trim();
        if telling(v) && v != REMOVED {
            all.insert(v.to_string());
        }
    };
    for e in entries {
        for (k, v) in &e.headers {
            if k.eq_ignore_ascii_case("cookie") {
                cookie_pairs(v).for_each(|(_, v)| keep(v));
            } else if CREDENTIAL.is_match(k) {
                keep(v);
            }
        }
        for (k, v) in &e.answer_headers {
            if k.eq_ignore_ascii_case("set-cookie") {
                let first = v.split(';').next().unwrap_or_default();
                cookie_pairs(first).for_each(|(_, v)| keep(v));
            }
        }
        for (k, v) in e.url.query_pairs() {
            if CREDENTIAL.is_match(&k) {
                keep(&v);
            }
        }
        if let Ok(doc) = serde_json::from_str::<Value>(&e.answer) {
            fields(&doc, &mut |k, v| {
                if ISSUED.is_match(k) {
                    keep(v);
                }
            });
        }
        let sent = String::from_utf8_lossy(e.body.as_deref().unwrap_or_default());
        for t in [e.url.as_str(), &e.answer, &sent] {
            JWT.find_iter(t).for_each(|m| keep(m.as_str()));
        }
        if let Ok(doc) = serde_json::from_str::<Value>(&sent) {
            fields(&doc, &mut |k, v| {
                if CREDENTIAL.is_match(k) {
                    keep(v);
                }
            });
        }
    }
    let mut all: Vec<String> = all.into_iter().collect();
    // The longest first, so one is not cut by a part of it.
    all.sort_by_key(|s| std::cmp::Reverse(s.len()));
    all.into_iter().map(|s| (s, REMOVED.into())).collect()
}

fn clean_body(body: &[u8], secrets: &[(String, String)]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(body) else {
        return body.to_vec();
    };
    if let Ok(mut doc) = serde_json::from_str::<Value>(text)
        && blank_fields(&mut doc)
    {
        return scrub(&doc.to_string(), secrets).into_bytes();
    }
    let text = if text.contains("form-data;") {
        MULTIPART
            .replace_all(text, |c: &regex::Captures<'_>| {
                if CREDENTIAL.is_match(&c[1]) {
                    c[0].replace(&c[2], REMOVED)
                } else {
                    c[0].to_string()
                }
            })
            .into_owned()
    } else {
        clean_form(text)
    };
    scrub(&text, secrets).into_bytes()
}

/// Blanks the credentials in `a=1&password=x` and leaves the rest as it is.
fn clean_form(text: &str) -> String {
    if !text.contains('=') || text.contains(['\n', '<', '{']) {
        return text.to_string();
    }
    text.split('&')
        .map(|p| match p.split_once('=') {
            Some((k, _)) if CREDENTIAL.is_match(k) => format!("{k}={REMOVED}"),
            _ => p.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Takes the sessions and passwords out of all entries.
fn hide(entries: &mut [Entry]) {
    let secrets = secrets(entries);
    for e in entries {
        for (k, v) in &mut e.headers {
            if k.eq_ignore_ascii_case("cookie") {
                *v = cookie_pairs(v)
                    .map(|(k, _)| format!("{k}={REMOVED}"))
                    .collect::<Vec<_>>()
                    .join("; ");
            } else if CREDENTIAL.is_match(k) {
                *v = match v.split_once(' ') {
                    Some((scheme, _)) => format!("{scheme} {REMOVED}"),
                    None => REMOVED.into(),
                };
            } else {
                *v = scrub(v, &secrets);
            }
        }
        for (k, v) in &mut e.answer_headers {
            if k.eq_ignore_ascii_case("set-cookie")
                && let Some((name, rest)) = v.split_once('=')
            {
                let attributes = rest.find(';').map_or("", |p| &rest[p..]);
                *v = format!("{name}={REMOVED}{attributes}");
            } else {
                *v = scrub(v, &secrets);
            }
        }
        if let Some(q) = e.url.query() {
            let q = scrub(&clean_form(q), &secrets);
            e.url.set_query(Some(&q));
        }
        let path = scrub(e.url.path(), &secrets);
        e.url.set_path(&path);
        e.body = e.body.take().map(|b| clean_body(&b, &secrets));
        e.answer = scrub(&e.answer, &secrets);
    }
}

/// A request without its sessions and passwords.
pub struct CleanRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// A run's requests and answers, with the sessions and passwords taken out.
pub struct Cleaned {
    requests: std::collections::HashMap<String, CleanRequest>,
    secrets: Vec<(String, String)>,
}

impl Cleaned {
    pub fn new(all: &[Exchange]) -> Self {
        let (ids, mut entries): (Vec<String>, Vec<Entry>) = all
            .iter()
            .filter_map(|e| Some((e.id.clone(), from_exchange(e)?)))
            .unzip();
        let secrets = secrets(&entries);
        hide(&mut entries);
        let requests = entries.into_iter().map(|e| CleanRequest {
            url: e.url.to_string(),
            headers: e.headers,
            body: e.body,
        });
        Self {
            requests: ids.into_iter().zip(requests).collect(),
            secrets,
        }
    }

    pub fn request(&self, id: &str) -> Option<&CleanRequest> {
        self.requests.get(id)
    }

    pub fn text(&self, t: &str) -> String {
        scrub(t, &self.secrets)
    }
}

// ---------- import ----------

pub struct Capture {
    entries: Vec<Entry>,
    /// Entry and what is wrong with it.
    bad: Vec<(usize, String)>,
}

fn pairs(v: &Value) -> Result<Pairs, String> {
    let mut out = Vec::new();
    for h in v.as_array().into_iter().flatten() {
        let (Some(k), Some(v)) = (h["name"].as_str(), h["value"].as_str()) else {
            return Err("a header or cookie has no name or value".into());
        };
        if [k, v].iter().any(|t| t.contains(['\r', '\n', '\0'])) {
            return Err("a header or cookie contains a line break".into());
        }
        if !k.starts_with(':') {
            out.push((k.to_string(), v.to_string()));
        }
    }
    Ok(out)
}

fn has(headers: &Pairs, name: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
}

fn decoded(part: &Value) -> Result<Option<Vec<u8>>, String> {
    let Some(text) = part["text"].as_str() else {
        return Ok(None);
    };
    match part["encoding"].as_str().unwrap_or_default() {
        "" => Ok(Some(text.as_bytes().to_vec())),
        "base64" => STANDARD
            .decode(text.trim())
            .map(Some)
            .map_err(|e| format!("its body is not base64: {e}")),
        other => Err(format!("its body has the unknown encoding {other:?}")),
    }
}

fn entry(v: &Value) -> Result<Entry, String> {
    let (req, resp) = (&v["request"], &v["response"]);
    let at = v["startedDateTime"]
        .as_str()
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .ok_or("startedDateTime is no valid time")?
        .with_timezone(&Utc);
    let mut url = req["url"]
        .as_str()
        .and_then(|u| Url::parse(u).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https") && u.has_host())
        .ok_or("the URL is not http or https")?;
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_fragment(None);
    let method = req["method"].as_str().unwrap_or_default();
    let method = reqwest::Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|_| "the method is not valid")?
        .to_string();
    let status = resp["status"]
        .as_u64()
        .and_then(|s| u16::try_from(s).ok())
        .filter(|s| (100..=599).contains(s))
        .ok_or("it has no answer")?;

    let mut headers = pairs(&req["headers"])?;
    if !has(&headers, "cookie") {
        let c: Vec<String> = pairs(&req["cookies"])?
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        if !c.is_empty() {
            headers.push(("cookie".into(), c.join("; ")));
        }
    }
    let mut answer_headers = pairs(&resp["headers"])?;
    if !has(&answer_headers, "set-cookie") {
        for (k, v) in pairs(&resp["cookies"])? {
            answer_headers.push(("set-cookie".into(), format!("{k}={v}")));
        }
    }
    if !has(&answer_headers, "content-type")
        && let Some(t) = resp["content"]["mimeType"]
            .as_str()
            .filter(|t| !t.is_empty() && !t.contains(['\r', '\n']))
    {
        answer_headers.push(("content-type".into(), t.into()));
    }

    let post = &req["postData"];
    let mut body = decoded(post)?.filter(|b| !b.is_empty());
    if body.is_none()
        && let Some(params) = post["params"].as_array().filter(|p| !p.is_empty())
    {
        let mut f = url::form_urlencoded::Serializer::new(String::new());
        for p in params {
            f.append_pair(
                p["name"].as_str().unwrap_or_default(),
                p["value"].as_str().unwrap_or_default(),
            );
        }
        body = Some(f.finish().into_bytes());
    }
    if body.is_some()
        && !has(&headers, "content-type")
        && let Some(t) = post["mimeType"].as_str().filter(|t| !t.is_empty())
    {
        headers.push(("content-type".into(), t.replace(['\r', '\n'], "")));
    }

    let content = decoded(&resp["content"])?;
    // Developer tools leave a body out that they no longer had.
    let left_out = content.is_none() && resp["content"]["size"].as_i64().unwrap_or(0) > 0;
    let content = content.unwrap_or_default();
    let cut = left_out || content.len() > BODY_STORE_MAX;
    let answer =
        String::from_utf8_lossy(&content[..content.len().min(BODY_STORE_MAX)]).into_owned();
    Ok(Entry {
        at,
        method,
        url,
        headers,
        body,
        status,
        status_text: resp["statusText"]
            .as_str()
            .unwrap_or_default()
            .replace(['\r', '\n'], " "),
        answer_headers,
        answer,
        cut,
        elapsed_ms: v["time"].as_f64().unwrap_or(0.0).max(0.0) as u64,
    })
}

/// Reads a HAR file. Damaged entries are left out and named.
pub fn read(path: &Path) -> Result<Capture> {
    let name = path.display();
    let size = std::fs::metadata(path)
        .with_context(|| format!("reading {name}"))?
        .len();
    if size > FILE_MAX {
        bail!("{name} is larger than {} MB", FILE_MAX / 1024 / 1024);
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {name}"))?;
    parse(&bytes).with_context(|| format!("{name} cannot be imported"))
}

fn parse(bytes: &[u8]) -> Result<Capture> {
    // Some tools write a byte order mark.
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let doc: Value = serde_json::from_slice(bytes).context("it is not JSON")?;
    let log = &doc["log"];
    if log["version"].as_str() != Some("1.2") {
        bail!(
            "it is not a HAR 1.2 file (log.version is {})",
            log["version"]
        );
    }
    let list = log["entries"].as_array().context("it has no log.entries")?;
    if list.len() > ENTRIES_MAX {
        bail!(
            "it has {} entries, at most {ENTRIES_MAX} are read; export fewer",
            list.len()
        );
    }
    let (mut entries, mut bad) = (Vec::new(), Vec::new());
    for (n, v) in list.iter().enumerate() {
        match entry(v) {
            Ok(e) => entries.push(e),
            Err(why) => bad.push((n + 1, why)),
        }
    }
    entries.sort_by_key(|e| e.at);
    Ok(Capture { entries, bad })
}

/// Records the in-scope requests of a capture and learns from them. Returns
/// what was done, in one line.
pub fn import(run: &Run, mut c: Capture) -> String {
    let all = c.entries.len();
    c.entries
        .retain(|e| run.net.check_url(e.url.as_str()).is_ok());
    let outside = all - c.entries.len();
    // The session tells whose request it was, so look before it is removed.
    let who: Vec<Option<String>> = c
        .entries
        .iter()
        .map(|e| {
            run.identities
                .session_in(&e.headers)
                .map(|i| i.name.clone())
        })
        .collect();
    let configured = run.identities.secrets();
    hide(&mut c.entries);

    let mut known: HashSet<(String, String, i64, Option<String>)> = HashSet::new();
    run.ledger.each_from(0, |e| {
        if e.imported.is_some() {
            known.insert((
                e.method.clone(),
                e.url.clone(),
                e.at.timestamp_millis(),
                e.replay.as_ref().and_then(|r| r.body.clone()),
            ));
        }
    });
    let (mut added, mut twice) = (0, 0);
    let mut hosts: BTreeMap<String, usize> = BTreeMap::new();
    for (e, who) in c.entries.into_iter().zip(who) {
        let clean = |t: &str| scrub(t, &configured);
        let session = who.is_none()
            && e.headers
                .iter()
                .any(|(k, _)| CREDENTIAL.is_match(k) && !FORGERY.is_match(k));
        let url = Url::parse(&clean(e.url.as_str())).unwrap_or(e.url);
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        let sent: Pairs = e
            .headers
            .iter()
            .filter(|(k, _)| !of_the_connection(k))
            .map(|(k, v)| (k.clone(), clean(v)))
            .collect();
        let body = e.body.map(|b| match String::from_utf8(b) {
            Ok(t) => clean(&t).into_bytes(),
            Err(b) => b.into_bytes(),
        });
        let listed = |h: &Pairs| {
            h.iter()
                .map(|(k, v)| format!("{k}: {v}\n"))
                .collect::<String>()
        };
        let request_raw = format!(
            "{} {} HTTP/1.1\nhost: {host}\n{}\n{}",
            e.method,
            &url[url::Position::BeforePath..],
            listed(&sent),
            crate::net::recorded(body.as_deref().unwrap_or_default())
        );
        // A repeat takes an account's session from the account.
        let kept: Pairs = sent
            .into_iter()
            .filter(|(k, _)| !CREDENTIAL.is_match(k))
            .collect();
        let replay = Replayable::new(kept, body.as_deref());
        if !known.insert((
            e.method.clone(),
            url.to_string(),
            e.at.timestamp_millis(),
            replay.body.clone(),
        )) {
            twice += 1;
            continue;
        }
        let mut ex = Exchange {
            id: String::new(),
            intent: None,
            method: e.method,
            url: url.to_string(),
            host: host.clone(),
            request_raw,
            status: Some(e.status),
            response_head: clean(&format!(
                "HTTP/1.1 {} {}\n{}",
                e.status,
                e.status_text,
                listed(&e.answer_headers)
            )),
            response_body: clean(&e.answer),
            body_truncated: e.cut,
            error: None,
            elapsed_ms: e.elapsed_ms,
            identity: who,
            replay: Some(replay),
            visit: None,
            callback: None,
            received: None,
            test: None,
            imported: Some(Imported { session }),
            at: e.at,
        };
        ex.id = run.ledger.record(ex.clone());
        crate::mapper::learn_import(run, &ex);
        *hosts.entry(host).or_default() += 1;
        added += 1;
    }
    let mut graph = run.graph.lock().expect("graph poisoned");
    for (host, n) in &hosts {
        graph.discover_asset(host);
        graph.add_fact(
            david_core::ExplorationGraph::GOAL,
            &format!("{n} request(s) a person made on {host} were imported"),
            "They show how the application is really used: search_traffic and read_response read \
             them, and their endpoints and leads are listed with the others. Sessions and \
             passwords were removed. They are no evidence, and nothing they requested counts as \
             tested.",
            Some(host.clone()),
        );
    }
    let mut s = format!("{added} request(s) imported");
    for (n, what) in [
        (outside, "out of scope"),
        (twice, "already there"),
        (c.bad.len(), "not readable"),
    ] {
        if n > 0 {
            s.push_str(&format!(", {n} {what}"));
        }
    }
    for (n, why) in c.bad.iter().take(5) {
        s.push_str(&format!("; entry {n}: {why}"));
    }
    s
}

// ---------- export ----------

#[derive(clap::Args)]
pub struct ExportArgs {
    /// Directory of the run.
    dir: PathBuf,
    /// File to write.
    #[arg(long, short)]
    out: PathBuf,
    /// Only requests to this host.
    #[arg(long)]
    host: Option<String>,
    /// Only requests whose URL contains this.
    #[arg(long)]
    url: Option<String>,
    #[arg(long)]
    method: Option<String>,
    #[arg(long)]
    status: Option<u16>,
    /// Keep the sessions, tokens and passwords that were sent. Without it
    /// they are removed, so the file can be handed on.
    #[arg(long)]
    with_sessions: bool,
}

fn headers_in(raw: &str) -> Pairs {
    raw.lines()
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

fn from_exchange(ex: &Exchange) -> Option<Entry> {
    // A test or a visit is no single request, and a callback was not sent.
    if ex.visit.is_some() || ex.received.is_some() || ex.test.is_some() {
        return None;
    }
    let first = ex.response_head.lines().next().unwrap_or_default();
    Some(Entry {
        at: ex.at,
        method: ex.method.clone(),
        url: Url::parse(&ex.url).ok()?,
        headers: headers_in(&ex.request_raw),
        body: match &ex.replay {
            Some(r) => r.bytes().ok()?,
            None => ex
                .request_raw
                .split_once("\n\n")
                .map(|(_, b)| b.as_bytes().to_vec())
                .filter(|b| !b.is_empty()),
        },
        status: ex.status?,
        status_text: first.splitn(3, ' ').nth(2).unwrap_or_default().into(),
        answer_headers: headers_in(&ex.response_head),
        answer: ex.response_body.clone(),
        cut: ex.body_truncated,
        elapsed_ms: ex.elapsed_ms,
    })
}

fn document(exchanges: &[Exchange], with_sessions: bool) -> (Value, usize) {
    let (ids, mut entries): (Vec<&Exchange>, Vec<Entry>) = exchanges
        .iter()
        .filter_map(|e| Some((e, from_exchange(e)?)))
        .unzip();
    if !with_sessions {
        hide(&mut entries);
    }
    let listed = |h: &Pairs| -> Vec<Value> {
        h.iter()
            .map(|(k, v)| json!({"name": k, "value": v}))
            .collect()
    };
    let header = |h: &Pairs, name: &str| {
        h.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let all: Vec<Value> = ids
        .iter()
        .zip(&entries)
        .map(|(ex, e)| {
            let query: Vec<Value> = e
                .url
                .query_pairs()
                .map(|(k, v)| json!({"name": k, "value": v}))
                .collect();
            let mut request = json!({
                "method": e.method, "url": e.url.as_str(), "httpVersion": "HTTP/1.1",
                "headers": listed(&e.headers), "queryString": query, "cookies": [],
                "headersSize": -1, "bodySize": e.body.as_ref().map_or(0, Vec::len),
            });
            if let Some(b) = &e.body {
                let mime = header(&e.headers, "content-type");
                request["postData"] = match std::str::from_utf8(b) {
                    Ok(t) => json!({"mimeType": mime, "params": [], "text": t}),
                    // HAR has no field for this; the import reads it.
                    Err(_) => json!({"mimeType": mime, "params": [], "encoding": "base64",
                        "text": STANDARD.encode(b)}),
                };
            }
            let mut content = json!({
                "size": e.answer.len(), "mimeType": header(&e.answer_headers, "content-type"),
                "text": e.answer,
            });
            if e.cut {
                content["comment"] = "David kept only the start of this body".into();
            }
            let mut out = json!({
                "startedDateTime": e.at.to_rfc3339_opts(SecondsFormat::Millis, true),
                "time": e.elapsed_ms, "request": request,
                "response": {
                    "status": e.status, "statusText": e.status_text, "httpVersion": "HTTP/1.1",
                    "headers": listed(&e.answer_headers), "cookies": [], "content": content,
                    "redirectURL": header(&e.answer_headers, "location"),
                    "headersSize": -1, "bodySize": -1,
                },
                "cache": {}, "timings": {"send": 0, "wait": e.elapsed_ms, "receive": 0},
                "_davidId": ex.id,
            });
            if let Some(who) = &ex.identity {
                out["_davidIdentity"] = who.as_str().into();
            }
            if ex.imported.is_some() {
                out["_davidImported"] = true.into();
            }
            out
        })
        .collect();
    let n = all.len();
    let doc = json!({"log": {
        "version": "1.2",
        "creator": {"name": "David", "version": env!("CARGO_PKG_VERSION")},
        "entries": all,
    }});
    (doc, n)
}

pub fn export(a: &ExportArgs) -> Result<()> {
    let mut all = crate::checkpoint::traffic(&a.dir)?;
    let total = all.len();
    all.retain(|e| {
        a.host
            .as_ref()
            .is_none_or(|h| e.host.eq_ignore_ascii_case(h))
            && a.url.as_ref().is_none_or(|u| e.url.contains(u))
            && a.method
                .as_ref()
                .is_none_or(|m| e.method.eq_ignore_ascii_case(m))
            && a.status.is_none_or(|s| e.status == Some(s))
    });
    let fit = all.len();
    let (doc, n) = document(&all, a.with_sessions);
    crate::checkpoint::replace(&a.out, &serde_json::to_vec(&doc)?)?;
    println!(
        "{n} request(s) written to {}{}. {total} recorded, {fit} match; browser visits, tests of \
         several requests, callbacks and requests without an answer are left out.",
        a.out.display(),
        if a.with_sessions {
            ", WITH the sessions that were sent"
        } else {
            ", without sessions and passwords"
        }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn har(entries: Value) -> Vec<u8> {
        json!({"log": {"version": "1.2", "entries": entries}})
            .to_string()
            .into_bytes()
    }

    fn one(url: &str) -> Value {
        json!({"startedDateTime": "2026-01-02T03:04:05.006Z", "time": 12.5,
            "request": {"method": "get", "url": url, "headers": []},
            "response": {"status": 200, "statusText": "OK", "headers": [],
                "content": {"size": 2, "mimeType": "text/plain", "text": "hi"}}})
    }

    #[test]
    fn damaged_files_are_refused_and_damaged_entries_named() {
        assert!(parse(b"{").is_err());
        assert!(parse(br#"{"log":{"version":"1.1","entries":[]}}"#).is_err());
        assert!(parse(br#"{"log":{"version":"1.2"}}"#).is_err());
        let mut odd = one("https://h/a");
        odd["request"]["headers"] = json!([{"name": "x", "value": "a\r\nb: c"}]);
        let mut blocked = one("https://h/b");
        blocked["response"]["status"] = 0.into();
        let mut bytes = one("https://u:p@h/c#x");
        bytes["response"]["content"] = json!({"size": 2, "encoding": "base64", "text": "aGk="});
        let mut form = one("https://h/d");
        form["request"]["postData"] = json!({"mimeType": "application/x-www-form-urlencoded", "text": "",
                "params": [{"name": "a", "value": "1 2"}]});
        let c = parse(&har(json!([odd, one("ws://h/"), blocked, bytes, form]))).unwrap();
        let bad: Vec<usize> = c.bad.iter().map(|b| b.0).collect();
        assert_eq!(bad, [1, 2, 3]);
        assert_eq!(c.entries[0].url.as_str(), "https://h/c");
        assert_eq!(c.entries[0].answer, "hi");
        assert_eq!(c.entries[1].body.as_deref(), Some(b"a=1+2".as_slice()));
    }

    #[test]
    fn credentials_are_taken_out_wherever_they_are() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.c2lnbmF0dXJl";
        let mut login = one("https://h/login");
        login["request"]["method"] = "POST".into();
        login["request"]["postData"] = json!({"mimeType": "application/json", "text": r#"{"user":"bob","password":"hunter2"}"#});
        login["response"]["headers"] =
            json!([{"name": "Set-Cookie", "value": "sid=abc123def456; HttpOnly"}]);
        login["response"]["content"]["text"] =
            format!(r#"{{"access_token":"tok-9988776655","id_token":"{jwt}","plan":"pro"}}"#)
                .into();
        let mut next = one("https://h/me?api_key=k-12345678&page=2");
        next["request"]["headers"] = json!([
            {"name": "Authorization", "value": "Bearer tok-9988776655"},
            {"name": "Cookie", "value": "sid=abc123def456; lang=en"},
            {"name": "X-Session-Id", "value": "qqqqwwwweeee1111"}]);
        next["response"]["content"]["text"] =
            "sid abc123def456, lang=en, key AKIAABCDEFGHIJKLMNOP".into();
        let mut c = parse(&har(json!([login, next]))).unwrap();
        hide(&mut c.entries);
        let all: String = c
            .entries
            .iter()
            .map(|e| {
                format!(
                    "{} {:?} {} {:?} {}\n",
                    e.url,
                    e.headers,
                    String::from_utf8_lossy(e.body.as_deref().unwrap_or_default()),
                    e.answer_headers,
                    e.answer
                )
            })
            .collect();
        for gone in [
            "hunter2",
            "abc123def456",
            "9988776655",
            jwt,
            "12345678",
            "qqqqwwww",
        ] {
            assert!(!all.contains(gone), "{gone}\n{all}");
        }
        for kept in [
            "bob",
            "pro",
            "page=2",
            "lang=en",
            "HttpOnly",
            "AKIAABCDEFGHIJKLMNOP",
        ] {
            assert!(all.contains(kept), "{kept}\n{all}");
        }
    }
}
