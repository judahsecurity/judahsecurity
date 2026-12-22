//! Traffic captured outside David (Caido, a browser, Burp, ZAP), imported
//! into a run as recorded evidence before the planner's first round.
//!
//! Formats: HAR (`{"log": {"entries": [...]}}`), which those tools export,
//! and the exchange shape Judah ingests from Caido (`method`, `url`,
//! `response_status`, `request_headers`, `request_body_base64`,
//! `response_body_base64`, `response_content_type`), as a JSON array or one
//! object per line.
//!
//! Only in-scope requests are kept. Credentials (cookies, authorization
//! headers, cookies the target set) are removed before anything is
//! recorded; a request that carried them cannot be sent again by David,
//! because its result would not mean the same without them.

use std::path::Path;

use anyhow::{Context, Result, bail};
use base64::Engine;
use david_core::{Exchange, Replayable};
use serde_json::Value;

use crate::net::BODY_STORE_MAX;
use crate::run::Run;

/// Exchanges kept from one import.
pub const IMPORT_MAX: usize = 5_000;

/// Headers that carry an account's credentials.
const CREDENTIALS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
];

/// One captured request and its response.
#[derive(Debug, Clone, PartialEq)]
pub struct Captured {
    pub method: String,
    pub url: String,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    pub status: Option<u16>,
    pub response_headers: Vec<(String, String)>,
    pub response_body: String,
    pub elapsed_ms: u64,
}

/// What an import did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Imported {
    pub recorded: usize,
    pub out_of_scope: usize,
    pub unreadable: usize,
    pub with_credentials: usize,
}

fn headers(v: &Value) -> Vec<(String, String)> {
    match v {
        // HAR: [{"name": .., "value": ..}]
        Value::Array(a) => a
            .iter()
            .filter_map(|h| {
                Some((
                    h.get("name")?.as_str()?.to_string(),
                    h.get("value")?.as_str()?.to_string(),
                ))
            })
            .collect(),
        // Judah's Caido shape: {"name": "value"}
        Value::Object(o) => o
            .iter()
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
            .collect(),
        _ => Vec::new(),
    }
}

fn b64(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(s).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn har_entry(e: &Value) -> Option<Captured> {
    let req = e.get("request")?;
    let res = e.get("response");
    let content = res.and_then(|r| r.get("content"));
    let text = content
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let body = if content
        .and_then(|c| c.get("encoding"))
        .and_then(Value::as_str)
        == Some("base64")
    {
        b64(content.and_then(|c| c.get("text"))).unwrap_or_default()
    } else {
        text.to_string()
    };
    Some(Captured {
        method: req.get("method")?.as_str()?.to_ascii_uppercase(),
        url: req.get("url")?.as_str()?.to_string(),
        request_headers: headers(req.get("headers").unwrap_or(&Value::Null)),
        request_body: req
            .get("postData")
            .and_then(|p| p.get("text"))
            .and_then(Value::as_str)
            .map(str::to_string),
        // HAR uses 0 for "no response".
        status: res
            .and_then(|r| r.get("status"))
            .and_then(Value::as_u64)
            .filter(|s| (100..600).contains(s))
            .map(|s| s as u16),
        response_headers: headers(res.and_then(|r| r.get("headers")).unwrap_or(&Value::Null)),
        response_body: body,
        elapsed_ms: e
            .get("time")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            .max(0.0) as u64,
    })
}

fn caido_exchange(e: &Value) -> Option<Captured> {
    let mut response_headers = Vec::new();
    if let Some(ct) = e.get("response_content_type").and_then(Value::as_str) {
        response_headers.push(("Content-Type".to_string(), ct.to_string()));
    }
    let mut request_headers = headers(e.get("request_headers").unwrap_or(&Value::Null));
    if let Some(ct) = e.get("request_content_type").and_then(Value::as_str)
        && !request_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        request_headers.push(("Content-Type".to_string(), ct.to_string()));
    }
    Some(Captured {
        method: e.get("method")?.as_str()?.to_ascii_uppercase(),
        url: e.get("url")?.as_str()?.to_string(),
        request_headers,
        request_body: b64(e.get("request_body_base64")).filter(|b| !b.is_empty()),
        status: e
            .get("response_status")
            .and_then(Value::as_u64)
            .filter(|s| (100..600).contains(s))
            .map(|s| s as u16),
        response_headers,
        response_body: b64(e.get("response_body_base64")).unwrap_or_default(),
        elapsed_ms: 0,
    })
}

/// Reads captured traffic. `Err` if the file is neither HAR nor exchanges;
/// entries that cannot be read are counted, not fatal.
pub fn parse(text: &str) -> Result<(Vec<Captured>, usize)> {
    let text = text.trim_start_matches('\u{feff}').trim();
    let items: Vec<Value> = match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(o)) if o.get("log").and_then(|l| l.get("entries")).is_some() => {
            let entries = o["log"]["entries"].as_array().cloned().unwrap_or_default();
            let (ok, bad): (Vec<_>, Vec<_>) =
                entries.iter().map(har_entry).partition(Option::is_some);
            return Ok((ok.into_iter().flatten().collect(), bad.len()));
        }
        Ok(Value::Array(a)) => a,
        Ok(v @ Value::Object(_)) => vec![v],
        Ok(_) => bail!("captured traffic must be a HAR file or exchange objects"),
        // One object per line.
        Err(_) => text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).context("a line is not JSON"))
            .collect::<Result<_>>()?,
    };
    let (ok, bad): (Vec<_>, Vec<_>) = items.iter().map(caido_exchange).partition(Option::is_some);
    Ok((ok.into_iter().flatten().collect(), bad.len()))
}

fn credential(name: &str) -> bool {
    CREDENTIALS
        .iter()
        .any(|c| name.trim().eq_ignore_ascii_case(c))
}

fn clip(s: &str, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s.to_string(), false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

/// The exchange to record, or `None` if its URL is unusable.
pub fn to_exchange(c: &Captured) -> Option<(Exchange, bool)> {
    let url = url::Url::parse(&c.url).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    let had_credentials = c.request_headers.iter().any(|(k, _)| credential(k));
    let kept: Vec<(String, String)> = c
        .request_headers
        .iter()
        .filter(|(k, _)| !credential(k) && !k.starts_with(':'))
        .cloned()
        .collect();
    let target = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let mut request_raw = format!("{} {target} HTTP/1.1\nHost: {host}\n", c.method);
    for (k, v) in kept.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("host")) {
        request_raw.push_str(&format!("{k}: {v}\n"));
    }
    if let Some(b) = &c.request_body {
        request_raw.push('\n');
        request_raw.push_str(b);
    }
    let response_head = c.status.map(|s| {
        let mut h = format!("HTTP/1.1 {s}\n");
        for (k, v) in c
            .response_headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("set-cookie") && !k.starts_with(':'))
        {
            h.push_str(&format!("{k}: {v}\n"));
        }
        h
    });
    let (response_body, body_truncated) = clip(&c.response_body, BODY_STORE_MAX);
    Some((
        Exchange {
            id: String::new(),
            intent: None,
            method: c.method.clone(),
            url: c.url.clone(),
            host,
            request_raw,
            status: c.status,
            response_head: response_head.unwrap_or_default(),
            response_body,
            body_truncated,
            error: c
                .status
                .is_none()
                .then(|| "no response was captured".to_string()),
            elapsed_ms: c.elapsed_ms,
            identity: None,
            // Without its credentials a request would not mean the same.
            replay: (!had_credentials).then(|| Replayable {
                headers: kept
                    .iter()
                    .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
                    .cloned()
                    .collect(),
                body: c.request_body.clone(),
            }),
            at: chrono::Utc::now(),
        },
        had_credentials,
    ))
}

/// Records the in-scope part of `captured` in the run.
pub fn record(run: &Run, captured: &[Captured]) -> Imported {
    let mut out = Imported::default();
    for c in captured.iter().take(IMPORT_MAX) {
        let Some((ex, creds)) = to_exchange(c) else {
            out.unreadable += 1;
            continue;
        };
        if !run.scope.allows(&ex.host) {
            out.out_of_scope += 1;
            continue;
        }
        out.with_credentials += usize::from(creds);
        run.graph
            .lock()
            .expect("graph poisoned")
            .discover_asset(&ex.host);
        run.ledger.record(ex);
        out.recorded += 1;
    }
    out.unreadable += captured.len().saturating_sub(IMPORT_MAX);
    out
}

/// Reads `path` and records it in the run.
pub fn import_file(run: &Run, path: &Path) -> Result<Imported> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading captured traffic from {}", path.display()))?;
    let (captured, unreadable) = parse(&text)?;
    let mut done = record(run, &captured);
    done.unreadable += unreadable;
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn har() -> String {
        json!({ "log": { "version": "1.2", "entries": [
            {
                "time": 42.5,
                "request": {
                    "method": "post", "url": "https://shop.example.com/api/cart?x=1",
                    "headers": [
                        { "name": "Content-Type", "value": "application/json" },
                        { "name": "Cookie", "value": "session=SECRET1" },
                        { "name": ":authority", "value": "shop.example.com" }
                    ],
                    "postData": { "mimeType": "application/json", "text": "{\"sku\":1}" }
                },
                "response": {
                    "status": 200,
                    "headers": [
                        { "name": "Content-Type", "value": "application/json" },
                        { "name": "Set-Cookie", "value": "session=SECRET2" }
                    ],
                    "content": { "mimeType": "application/json", "text": "eyJvayI6dHJ1ZX0=", "encoding": "base64" }
                }
            },
            { "request": { "method": "GET", "url": "https://shop.example.com/" }, "response": { "status": 0 } },
            { "request": { "url": "no method" } }
        ]}})
        .to_string()
    }

    #[test]
    fn har_is_read_and_credentials_are_dropped() {
        let (c, bad) = parse(&har()).unwrap();
        assert_eq!((c.len(), bad), (2, 1));
        assert_eq!(c[0].method, "POST");
        assert_eq!(c[0].response_body, "{\"ok\":true}");
        assert_eq!(c[0].elapsed_ms, 42);
        assert_eq!(c[1].status, None, "status 0 means no response");

        let (ex, creds) = to_exchange(&c[0]).unwrap();
        assert!(creds);
        assert!(
            ex.replay.is_none(),
            "a request with credentials is not replayed"
        );
        for secret in ["SECRET1", "SECRET2", ":authority"] {
            assert!(!ex.request_raw.contains(secret) && !ex.response_head.contains(secret));
        }
        assert!(
            ex.request_raw
                .starts_with("POST /api/cart?x=1 HTTP/1.1\nHost: shop.example.com\n")
        );
        assert!(ex.request_raw.ends_with("\n\n{\"sku\":1}"));
        assert_eq!(ex.host, "shop.example.com");
        let (plain, creds) = to_exchange(&c[1]).unwrap();
        assert!(!creds && plain.replay.is_some());
        assert_eq!(plain.error.as_deref(), Some("no response was captured"));
    }

    #[test]
    fn judahs_caido_shape_as_array_or_lines() {
        let one = json!({
            "method": "GET", "url": "https://shop.example.com/item?id=1",
            "response_status": 500, "response_content_type": "text/html",
            "request_headers": { "Accept": "*/*", "Authorization": "Bearer T" },
            "response_body_base64": "U1FMIHN5bnRheA==",
            "resource_type": "xhr"
        });
        let lines = format!("{one}\n\n{one}\n");
        let (c, bad) = parse(&lines).unwrap();
        assert_eq!((c.len(), bad), (2, 0));
        assert_eq!(c[0].response_body, "SQL syntax");
        let (ex, creds) = to_exchange(&c[0]).unwrap();
        assert!(creds && !ex.request_raw.contains("Bearer"));
        assert!(ex.response_head.contains("Content-Type: text/html"));
        let (c, _) = parse(&json!([one, { "url": "x" }]).to_string()).unwrap();
        assert_eq!(c.len(), 1);
        assert!(parse("[1, 2").is_err());
        assert!(parse("42").is_err());
    }
}
