//! What recorded traffic shows without sending anything more: leads for
//! vulnerabilities, the routes seen, objects passed between accounts, AI
//! endpoints, and comparisons for blind bugs.
//!
//! Everything here is a lead, not a finding: a worker still has to prove it.
//! Values that look like secrets are never put in the output.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::dedup::normalize_endpoint;
use crate::evidence::Exchange;

/// Bytes of a body that are looked at.
const BODY_SCAN: usize = 128 * 1024;
/// Newest exchanges of a host that are looked at.
const EXCHANGES_SCAN: usize = 1_000;

fn re(p: &str) -> Regex {
    Regex::new(p).expect("valid pattern")
}

fn cut(s: &str, max: usize) -> &str {
    let mut e = max.min(s.len());
    while !s.is_char_boundary(e) {
        e -= 1;
    }
    &s[..e]
}

fn body(e: &Exchange) -> &str {
    cut(&e.response_body, BODY_SCAN)
}

fn who(e: &Exchange) -> &str {
    e.identity.as_deref().unwrap_or("anonymous")
}

fn ok(e: &Exchange) -> bool {
    matches!(e.status, Some(200..=299))
}

fn headers(head: &str) -> impl Iterator<Item = (String, &str)> {
    head.lines().skip(1).filter_map(|l| {
        let (k, v) = l.split_once(':')?;
        Some((k.trim().to_ascii_lowercase(), v.trim()))
    })
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    headers(head).find(|(k, _)| k == name).map(|(_, v)| v)
}

fn request_parts(e: &Exchange) -> (&str, &str) {
    e.request_raw
        .split_once("\n\n")
        .unwrap_or((e.request_raw.as_str(), ""))
}

fn route(e: &Exchange) -> String {
    normalize_endpoint(&e.url).unwrap_or_else(|| "/".into())
}

fn json_params(prefix: &str, v: &Value, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let name = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                json_params(&name, x, out);
            }
        }
        Value::Array(a) => a
            .iter()
            .for_each(|x| json_params(&format!("{prefix}[]"), x, out)),
        Value::Null | Value::Bool(_) => {}
        Value::String(s) => out.push((prefix.into(), s.clone())),
        other => out.push((prefix.into(), other.to_string())),
    }
}

/// Query and body parameters of the request.
fn params(e: &Exchange) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = url::Url::parse(&e.url)
        .map(|u| u.query_pairs().into_owned().collect())
        .unwrap_or_default();
    let (_, b) = request_parts(e);
    let b = cut(b, BODY_SCAN);
    if let Ok(v @ (Value::Object(_) | Value::Array(_))) = serde_json::from_str::<Value>(b) {
        json_params("", &v, &mut out);
    } else if !b.contains(['\n', '<']) && b.contains('=') {
        out.extend(url::form_urlencoded::parse(b.as_bytes()).into_owned());
    }
    out
}

fn sensitive(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "pass",
        "secret",
        "token",
        "apikey",
        "api_key",
        "credential",
        "session",
        "otp",
        "auth",
    ]
    .iter()
    .any(|w| n.contains(w))
}

/// The newest exchanges with `host` that got a response, oldest first.
fn of_host<'a>(all: &'a [Exchange], host: &str) -> Vec<&'a Exchange> {
    let host = host.trim().to_ascii_lowercase();
    let mut v: Vec<_> = all
        .iter()
        .rev()
        .filter(|e| e.host == host && e.status.is_some())
        .take(EXCHANGES_SCAN)
        .collect();
    v.reverse();
    v
}

/// A body with its changing parts (numbers, ids, long tokens) replaced, so
/// two renderings of the same page compare equal.
pub fn skeleton(body: &str) -> String {
    static VARYING: LazyLock<Regex> =
        LazyLock::new(|| re(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[A-Za-z0-9_-]{32,}|[0-9]+"));
    VARYING.replace_all(cut(body, BODY_SCAN), "#").into_owned()
}

/// Where in a page some text landed.
fn context(e: &Exchange, at: usize) -> &'static str {
    let b = body(e);
    let kind = header(&e.response_head, "content-type").unwrap_or("");
    if kind.contains("json") {
        return "json_string";
    }
    if !kind.is_empty() && !kind.contains("html") && !kind.contains("svg") {
        return "text";
    }
    let before = &b[..at];
    let lower = before.to_ascii_lowercase();
    if lower.rfind("<script").map_or(-1, |p| p as i64)
        > lower.rfind("</script").map_or(-1, |p| p as i64)
    {
        return "script_block";
    }
    let Some(tag) = before.rfind('<') else {
        return "html_text";
    };
    // An unclosed tag that starts with a letter: inside a tag.
    let inside = &before[tag + 1..];
    if !inside.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return "html_text";
    }
    let mut quote = None;
    for c in inside.chars() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if q == c => quote = None,
            (None, '>') => return "html_text",
            _ => {}
        }
    }
    match quote {
        Some('"') => "html_attr_double",
        Some(_) => "html_attr_single",
        None => "html_tag",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub kind: &'static str,
    /// 3 high, 2 medium, 1 low, 0 info.
    pub rank: u8,
    pub method: String,
    pub route: String,
    pub detail: String,
    pub count: usize,
    pub sample: String,
}

struct Pattern {
    kind: &'static str,
    rank: u8,
    label: &'static str,
    re: Regex,
}

static ERRORS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let p = |kind, rank, label, r| Pattern {
        kind,
        rank,
        label,
        re: re(r),
    };
    vec![
        p(
            "sql_error",
            3,
            "MySQL error",
            r"You have an error in your SQL syntax|valid MySQL result|MySqlException|SQLSTATE\[",
        ),
        p(
            "sql_error",
            3,
            "PostgreSQL error",
            r"PG::SyntaxError|PSQLException|unterminated quoted string at or near|pg_query\(\)",
        ),
        p(
            "sql_error",
            3,
            "SQL Server error",
            r"Unclosed quotation mark after the character string|SqlException \(0x|ODBC SQL Server Driver",
        ),
        p("sql_error", 3, "Oracle error", r"\bORA-\d{5}\b"),
        p(
            "sql_error",
            3,
            "SQLite error",
            r"sqlite3?\.OperationalError|SQLite3::SQLException|SQLITE_ERROR",
        ),
        p(
            "template_error",
            3,
            "template engine error",
            r"jinja2\.exceptions|TemplateSyntaxError|freemarker\.core|Twig\\Error|VelocityException|org\.thymeleaf|SpelEvaluationException",
        ),
        p(
            "stack_trace",
            2,
            "Python traceback",
            r"Traceback \(most recent call last\)",
        ),
        p(
            "stack_trace",
            2,
            "Java stack trace",
            r"(?m)^\s*at [\w$.]+\([\w$]+\.java:\d+\)",
        ),
        p(
            "stack_trace",
            2,
            ".NET stack trace",
            r"(?m)^\s*at [\w.<>`]+\(.*\) in .*:line \d+|Server Error in '/'",
        ),
        p(
            "stack_trace",
            2,
            "PHP error with a path",
            r"(?:Fatal error|Warning|Parse error)(?:</b>)?: .{1,200} in (?:<b>)?/[\w./-]+",
        ),
        p(
            "stack_trace",
            2,
            "Node.js stack trace",
            r"(?m)^\s*at .{1,120} \(?/[\w./@-]+\.js:\d+:\d+\)?",
        ),
        p(
            "secret_leak",
            3,
            "AWS access key",
            r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
        ),
        p(
            "secret_leak",
            3,
            "private key",
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        ),
        p(
            "secret_leak",
            3,
            "GitHub token",
            r"\bgh[pousr]_[A-Za-z0-9]{36}\b",
        ),
        p(
            "secret_leak",
            3,
            "Slack token",
            r"\bxox[abprs]-[A-Za-z0-9-]{20,}",
        ),
        p(
            "secret_leak",
            3,
            "Stripe live key",
            r"\b[sr]k_live_[A-Za-z0-9]{20,}",
        ),
        p(
            "secret_leak",
            2,
            "Google API key",
            r"\bAIza[A-Za-z0-9_-]{35}\b",
        ),
        p(
            "source_map",
            1,
            "source map reference",
            r"//[#@] sourceMappingURL=[^\s*]+\.map",
        ),
    ]
});

static JWT: LazyLock<Regex> =
    LazyLock::new(|| re(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"));

fn base64url(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6 | u32::from(v)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// What is weak about a JWT, from its header and claims alone.
fn weak_jwt(token: &str) -> Vec<String> {
    let mut parts = token.split('.');
    let mut json = || -> Option<Value> { serde_json::from_slice(&base64url(parts.next()?)?).ok() };
    let (Some(h), Some(c)) = (json(), json()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if h["alg"]
        .as_str()
        .is_some_and(|a| a.eq_ignore_ascii_case("none"))
    {
        out.push("a JWT with alg none".to_string());
    }
    for k in ["jku", "x5u", "jwk"] {
        if h.get(k).is_some() {
            out.push(format!("a JWT whose header names its own key ({k})"));
        }
    }
    if h["alg"].as_str().is_some_and(|a| a.starts_with("HS")) {
        out.push("a JWT signed with a shared secret (HS*): check for a guessable key".into());
    }
    if c.is_object() && c.get("exp").is_none() {
        out.push("a JWT without an expiry".into());
    }
    out
}

fn signals_of(e: &Exchange) -> Vec<(&'static str, u8, String)> {
    let mut out: Vec<(&'static str, u8, String)> = Vec::new();
    let b = body(e);
    for p in ERRORS.iter() {
        if p.re.is_match(b) {
            out.push((p.kind, p.rank, p.label.to_string()));
        }
    }
    for (name, value) in params(e) {
        if (6..=256).contains(&value.len())
            && !sensitive(&name)
            && value.chars().any(|c| c.is_alphanumeric())
            && let Some(at) = b.find(&value)
        {
            let ctx = context(e, at);
            let live = value.contains(['<', '"', '\'']) && ctx != "json_string" && ctx != "text";
            out.push((
                "reflected_parameter",
                if live { 3 } else { 1 },
                format!(
                    "parameter {name} comes back in {ctx}{}",
                    if live {
                        " with its special characters unescaped"
                    } else {
                        ""
                    }
                ),
            ));
        }
        if JWT.is_match(&value) {
            out.push((
                "jwt_in_parameter",
                2,
                format!("parameter {name} carries a JWT"),
            ));
        }
    }
    let (req_head, _) = request_parts(e);
    let head = &e.response_head;
    if header(head, "access-control-allow-credentials") == Some("true")
        && let Some(origin) = header(head, "access-control-allow-origin")
    {
        let sent = header(req_head, "origin");
        let own = url::Url::parse(&e.url).map(|u| u.origin().ascii_serialization());
        if origin == "null" || (sent == Some(origin) && own.as_deref() != Ok(origin)) {
            out.push((
                "cors_credentials",
                2,
                format!("answers origin {origin} with Allow-Credentials"),
            ));
        }
    }
    let https = e.url.starts_with("https:");
    for (_, v) in headers(head).filter(|(k, _)| k == "set-cookie") {
        let name = v.split('=').next().unwrap_or("").trim();
        let low = v.to_ascii_lowercase();
        let n = name.to_ascii_lowercase();
        if n.contains("csrf") || n.contains("xsrf") {
            continue;
        }
        if n.contains("sess") || n.contains("auth") || n.contains("token") || n == "sid" {
            let mut miss = Vec::new();
            if !low.contains("httponly") {
                miss.push("HttpOnly");
            }
            if https && !low.contains("secure") {
                miss.push("Secure");
            }
            if !low.contains("samesite") {
                miss.push("SameSite");
            }
            if !miss.is_empty() {
                out.push((
                    "cookie_flags",
                    1,
                    format!("session cookie {name} lacks {}", miss.join(", ")),
                ));
            }
        }
    }
    let tokens: BTreeSet<&str> = [req_head, head.as_str(), b]
        .iter()
        .flat_map(|t| JWT.find_iter(t).map(|m| m.as_str()))
        .take(5)
        .collect();
    for t in tokens {
        out.extend(weak_jwt(t).into_iter().map(|d| ("weak_jwt", 2, d)));
    }
    out
}

/// Ids in a URL's path and parameters: numbers of 2+ digits and UUIDs.
fn object_ids(e: &Exchange) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = params(e)
        .into_iter()
        .filter(|(n, v)| !sensitive(n) && is_object_id(v))
        .map(|(_, v)| v)
        .collect();
    if let Ok(u) = url::Url::parse(&e.url) {
        out.extend(
            u.path_segments()
                .into_iter()
                .flatten()
                .filter(|s| is_object_id(s))
                .map(str::to_string),
        );
    }
    out
}

fn is_object_id(s: &str) -> bool {
    static ID: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(?:[0-9]{2,18}|[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|[a-z]{2,8}_[A-Za-z0-9]{6,40}|[0-9a-f]{24})$",
        )
    });
    ID.is_match(s)
}

/// Leads in the recorded traffic with a host, the strongest first.
pub fn signals(all: &[Exchange], host: &str) -> Vec<Signal> {
    let ex = of_host(all, host);
    let mut found: BTreeMap<(&'static str, String, String, String), Signal> = BTreeMap::new();
    let mut add = |kind, rank, method: &str, route: String, detail: String, sample: &str| {
        found
            .entry((kind, method.to_string(), route.clone(), detail.clone()))
            .and_modify(|s| s.count += 1)
            .or_insert_with(|| Signal {
                kind,
                rank,
                method: method.into(),
                route,
                detail,
                count: 1,
                sample: sample.into(),
            });
    };
    for e in &ex {
        for (kind, rank, detail) in signals_of(e) {
            add(kind, rank, &e.method, route(e), detail, &e.id);
        }
    }

    let mut by_route: BTreeMap<(String, String), Vec<&Exchange>> = BTreeMap::new();
    for e in &ex {
        by_route
            .entry((e.method.clone(), route(e)))
            .or_default()
            .push(e);
    }
    let everyone: BTreeSet<&str> = ex.iter().map(|e| who(e)).collect();
    for ((method, r), v) in &by_route {
        // One answer far slower than the others on the same route.
        let mut times: Vec<u64> = v.iter().map(|e| e.elapsed_ms).collect();
        times.sort_unstable();
        if v.len() >= 4 {
            let median = times[times.len() / 2];
            let slow = v.iter().max_by_key(|e| e.elapsed_ms).expect("not empty");
            if slow.elapsed_ms >= 3_000 && slow.elapsed_ms >= median.max(1) * 5 {
                add(
                    "slow_response",
                    1,
                    method,
                    r.clone(),
                    format!(
                        "one answer took {} ms, the usual is {median} ms",
                        slow.elapsed_ms
                    ),
                    &slow.id,
                );
            }
        }
        if everyone.len() < 2 {
            continue;
        }
        let asked: BTreeSet<&str> = v.iter().map(|e| who(e)).collect();
        let missing: Vec<&str> = everyone.difference(&asked).copied().collect();
        if missing.is_empty() {
            continue;
        }
        if let Some(refused) = v.iter().find(|e| matches!(e.status, Some(401 | 403))) {
            add(
                "access_gap",
                2,
                method,
                r.clone(),
                format!(
                    "refused to {}; never requested as {}",
                    who(refused),
                    missing.join(", ")
                ),
                &refused.id,
            );
        } else if let Some(e) = v.iter().find(|e| ok(e) && !object_ids(e).is_empty())
            && asked.len() == 1
        {
            add(
                "access_gap",
                2,
                method,
                r.clone(),
                format!(
                    "names an object and was answered only to {}; not tried as {}",
                    who(e),
                    missing.join(", ")
                ),
                &e.id,
            );
        }
    }
    let mut out: Vec<Signal> = found.into_values().collect();
    out.sort_by(|a, b| b.rank.cmp(&a.rank).then(b.count.cmp(&a.count)));
    out
}

pub fn show_signals(all: &[Exchange], host: &str, limit: usize) -> String {
    let s = signals(all, host);
    if s.is_empty() {
        return format!("no signals in the recorded traffic with {host}");
    }
    let mut out = format!("{} signal(s):\n", s.len());
    for x in s.iter().take(limit) {
        out.push_str(&format!(
            "- [{}] {} {} {}: {} (x{}, e.g. {})\n",
            ["info", "low", "medium", "high"][usize::from(x.rank.min(3))],
            x.kind,
            x.method,
            x.route,
            x.detail,
            x.count,
            x.sample
        ));
    }
    if s.len() > limit {
        out.push_str(&format!("... and {} weaker ones\n", s.len() - limit));
    }
    out
}

/// The routes seen on a host with their parameters and answers.
pub fn show_surface(all: &[Exchange], host: &str, limit: usize) -> String {
    #[derive(Default)]
    struct Row {
        hits: usize,
        status: BTreeSet<u16>,
        kinds: BTreeSet<String>,
        params: BTreeSet<String>,
        auth: BTreeSet<&'static str>,
        sample: String,
    }
    let mut rows: BTreeMap<(String, String), Row> = BTreeMap::new();
    for e in of_host(all, host) {
        let r = rows.entry((route(e), e.method.clone())).or_default();
        r.hits += 1;
        r.status.extend(e.status);
        if let Some(k) = header(&e.response_head, "content-type") {
            r.kinds
                .insert(k.split(';').next().unwrap_or("").to_string());
        }
        r.params.extend(params(e).into_iter().map(|(k, _)| k));
        for (h, name) in [
            ("authorization", "Authorization"),
            ("cookie", "Cookie"),
            ("x-api-key", "X-API-Key"),
        ] {
            if header(request_parts(e).0, h).is_some() {
                r.auth.insert(name);
            }
        }
        r.sample.clone_from(&e.id);
    }
    if rows.is_empty() {
        return format!("nothing recorded with {host} yet");
    }
    let join = |s: &BTreeSet<String>| s.iter().take(20).cloned().collect::<Vec<_>>().join(", ");
    let total = rows.len();
    let mut out = format!("{total} route(s):\n");
    for ((route, method), r) in rows.into_iter().take(limit) {
        let status: Vec<String> = r.status.iter().map(u16::to_string).collect();
        out.push_str(&format!(
            "- {method} {route} x{} -> {} {}",
            r.hits,
            status.join("/"),
            join(&r.kinds)
        ));
        if !r.params.is_empty() {
            out.push_str(&format!("; params: {}", join(&r.params)));
        }
        if !r.auth.is_empty() {
            let a: Vec<_> = r.auth.into_iter().collect();
            out.push_str(&format!("; sent with: {}", a.join(", ")));
        }
        out.push_str(&format!(" ({})\n", r.sample));
    }
    if total > limit {
        out.push_str(&format!("... and {} more\n", total - limit));
    }
    out
}

/// Objects one account was shown and where their ids are used, for finding
/// requests to try as another account.
pub fn show_object_flow(all: &[Exchange], host: &str, limit: usize) -> String {
    static IN_JSON: LazyLock<Regex> = LazyLock::new(|| {
        re(r#""([A-Za-z0-9_-]*(?:id|Id|ID|uuid|key|number))"\s*:\s*"?([A-Za-z0-9_-]{2,40})"?"#)
    });
    let ex = of_host(all, host);
    // id -> (account first shown it, field, request)
    let mut made: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    for e in ex.iter().filter(|e| ok(e)) {
        let asked = object_ids(e);
        for c in IN_JSON.captures_iter(body(e)) {
            let id = c[2].to_string();
            if is_object_id(&id) && !asked.contains(&id) && !sensitive(&c[1]) {
                made.entry(id)
                    .or_insert_with(|| (who(e).into(), c[1].to_string(), e.id.clone()));
            }
        }
    }
    let everyone: BTreeSet<&str> = ex.iter().map(|e| who(e)).collect();
    let mut crossed = Vec::new();
    let mut untested = Vec::new();
    let mut uses: BTreeMap<(&String, String, String), Vec<&Exchange>> = BTreeMap::new();
    for e in &ex {
        for id in object_ids(e) {
            if let Some((id, _)) = made.get_key_value(&id) {
                uses.entry((id, e.method.clone(), route(e)))
                    .or_default()
                    .push(e);
            }
        }
    }
    for ((id, method, r), v) in uses {
        let (owner, field, source) = &made[id];
        let tail = format!("{method} {r} with {field} {id}, first shown to {owner} in {source}");
        if let Some(e) = v.iter().find(|e| ok(e) && who(e) != owner) {
            crossed.push(format!(
                "CROSSED {tail}: {} also got a 2xx ({})",
                who(e),
                e.id
            ));
            continue;
        }
        let asked: BTreeSet<&str> = v.iter().map(|e| who(e)).collect();
        let left: Vec<&str> = everyone.difference(&asked).copied().collect();
        if !left.is_empty() {
            untested.push(format!("UNTESTED {tail}: not tried as {}", left.join(", ")));
        }
    }
    let n = crossed.len() + untested.len();
    if n == 0 {
        return "no object ids were seen passing from one response into another request".into();
    }
    crossed.extend(untested);
    crossed.truncate(limit);
    format!(
        "{n} object use(s). An object may be public: check who owns it before calling it exposed.\n- {}\n",
        crossed.join("\n- ")
    )
}

/// Endpoints that look like they are backed by a language model.
pub fn show_ai_surface(all: &[Exchange], host: &str, limit: usize) -> String {
    static KINDS: LazyLock<Vec<(&'static str, &'static str, Regex, Regex)>> = LazyLock::new(|| {
        vec![
            (
                "mcp_server",
                "list the tools and call one without a session; look for tools that take URLs or commands",
                re(r"(?i)/(?:mcp|sse)(?:/|$)"),
                re(
                    r#""method"\s*:\s*"(?:tools|resources|prompts)/|"protocolVersion"|"serverInfo""#,
                ),
            ),
            (
                "agent_tools",
                "get a tool to act on another user's data, or outside its purpose",
                re(r"(?i)/(?:agents?|tools?/call|function[_-]?call)(?:/|$)"),
                re(r#""tool_calls?"|"function_call"|"tool_use""#),
            ),
            (
                "rag_ingest",
                "store instructions in a document and see whether an answer follows them; read other users' documents",
                re(r"(?i)/(?:embeddings?|vector[_-]?stores?|knowledge(?:-?base)?|ingest)(?:/|$)"),
                re(r#""embeddings?"|"chunk_id"|"vector_store"|"retrieved_docs"#),
            ),
            (
                "llm_chat",
                "prompt injection, system prompt disclosure, answers rendered as HTML, missing rate limits",
                re(
                    r"(?i)/(?:chat/completions|completions|v1/messages|generate|copilot|assistants?|chatbot)(?:/|$)",
                ),
                re(
                    r#""model"\s*:\s*"[^"]*(?:gpt|claude|llama|gemini|mistral|qwen|deepseek)|"prompt_tokens"|"system_fingerprint"|"stop_reason""#,
                ),
            ),
        ]
    });
    let mut seen: BTreeMap<(String, String), String> = BTreeMap::new();
    for e in of_host(all, host) {
        let path = url::Url::parse(&e.url)
            .map(|u| u.path().to_string())
            .unwrap_or_default();
        let text = format!("{}\n{}", request_parts(e).1, body(e));
        for (kind, checks, by_path, by_body) in KINDS.iter() {
            let sure = by_body.is_match(&text);
            // A path alone counts only if something answers there.
            if !sure && !(by_path.is_match(&path) && !matches!(e.status, Some(404 | 405))) {
                continue;
            }
            let stream = header(&e.response_head, "content-type")
                .is_some_and(|c| c.contains("event-stream"));
            seen.entry((e.method.clone(), route(e))).or_insert_with(|| {
                format!(
                    "{kind}{}{} ({}); check: {checks}",
                    if sure { "" } else { ", by its path only" },
                    if stream { ", streaming" } else { "" },
                    e.id
                )
            });
            break;
        }
    }
    if seen.is_empty() {
        return format!("no AI endpoints in the recorded traffic with {host}");
    }
    let mut out = format!("{} AI endpoint(s):\n", seen.len());
    for ((m, r), d) in seen.into_iter().take(limit) {
        out.push_str(&format!("- {m} {r}: {d}\n"));
    }
    out
}

/// Compares recorded responses for a blind bug: a true and a false condition
/// that answer differently, a delay that only the probes have, and where a
/// canary came back.
pub fn blind_diff(
    baseline: &[Exchange],
    probes: &[Exchange],
    falses: &[Exchange],
    canary: Option<&str>,
) -> Result<String, String> {
    if baseline.is_empty() || probes.is_empty() {
        return Err("give at least one baseline and one probe request".into());
    }
    if let Some(e) = baseline
        .iter()
        .chain(probes)
        .chain(falses)
        .find(|e| e.status.is_none())
    {
        return Err(format!("request {} got no response", e.id));
    }
    let shape = |e: &Exchange| (e.status, skeleton(&e.response_body));
    let mut out = String::new();
    for (name, set) in [("baseline", baseline), ("probe", probes), ("false", falses)] {
        for e in set {
            out.push_str(&format!(
                "{name} {}: {} {} bytes {} ms\n",
                e.id,
                e.status.unwrap_or_default(),
                e.response_body.len(),
                e.elapsed_ms
            ));
        }
    }

    let base = shape(&baseline[0]);
    let cut_off = baseline
        .iter()
        .chain(probes)
        .chain(falses)
        .any(|e| e.body_truncated);
    out.push_str(&if cut_off {
        "BOOLEAN: not compared, a response is longer than the recorder keeps\n".to_string()
    } else if baseline.len() < 2 || falses.is_empty() {
        "BOOLEAN: not judged; it needs 2 or more baseline requests and false_ids\n".to_string()
    } else if baseline.iter().any(|e| shape(e) != base) {
        "BOOLEAN: not judged; the baseline responses differ among themselves\n".to_string()
    } else {
        let same = |set: &[Exchange], want: bool| set.iter().all(|e| (shape(e) == base) == want);
        if (same(probes, true) && same(falses, false))
            || (same(probes, false) && same(falses, true))
        {
            "BOOLEAN ANOMALY: true and false conditions answer differently, and one of them \
             matches the baseline\n"
                .to_string()
        } else {
            "BOOLEAN: no consistent difference between true and false conditions\n".to_string()
        }
    });

    let slowest = baseline.iter().map(|e| e.elapsed_ms).max().unwrap_or(0);
    let fastest = probes.iter().map(|e| e.elapsed_ms).min().unwrap_or(0);
    out.push_str(&if baseline.len() < 2 || probes.len() < 2 {
        "TIMING: not judged; it needs 2 or more baseline and probe requests\n".to_string()
    } else if fastest >= slowest + 1_000 && fastest >= slowest * 2 {
        format!(
            "TIMING ANOMALY: every probe took {fastest} ms or more, every baseline {slowest} ms or less\n"
        )
    } else {
        "TIMING: no consistent delay\n".to_string()
    });

    if let Some(c) = canary.filter(|c| !c.is_empty()) {
        let word_end = c
            .find(|ch: char| !ch.is_ascii_alphanumeric())
            .unwrap_or(c.len());
        let word = &c[..word_end];
        if word.len() < 4 {
            return Err("the canary must start with 4 or more letters or digits".into());
        }
        let mut lines = Vec::new();
        for e in probes {
            for (k, v) in headers(&e.response_head).filter(|(_, v)| v.contains(word)) {
                lines.push(format!(
                    "{}: response header {k}{}",
                    e.id,
                    if v.contains(c) { ", verbatim" } else { "" }
                ));
            }
            let b = body(e);
            for (at, _) in b.match_indices(word).take(10) {
                let how = if b[at..].starts_with(c) {
                    match &c[word_end..] {
                        "" => "verbatim".to_string(),
                        meta => format!("verbatim, {meta} unescaped"),
                    }
                } else {
                    "special characters changed or removed".to_string()
                };
                lines.push(format!("{}: {}, {how}", e.id, context(e, at)));
            }
        }
        lines.sort();
        lines.dedup();
        out.push_str(&if lines.is_empty() {
            "CANARY: not reflected\n".to_string()
        } else {
            format!("CANARY reflected:\n- {}\n", lines.join("\n- "))
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(id: &str, url: &str, who: Option<&str>, status: u16, head: &str, body: &str) -> Exchange {
        let u = url::Url::parse(url).unwrap();
        Exchange {
            id: id.into(),
            intent: None,
            method: "GET".into(),
            url: url.into(),
            host: u.host_str().unwrap().into(),
            request_raw: "GET / HTTP/1.1\norigin: https://evil.test\n\n".into(),
            status: Some(status),
            response_head: format!("HTTP/1.1 {status}\n{head}"),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 20,
            identity: who.map(str::to_string),
            replay: None,
            at: chrono::Utc::now(),
        }
    }

    fn kinds(e: &Exchange) -> Vec<String> {
        signals(std::slice::from_ref(e), "a.com")
            .into_iter()
            .map(|s| format!("{}:{}:{}", s.kind, s.rank, s.detail))
            .collect()
    }

    #[test]
    fn signals_name_the_lead_and_never_the_secret() {
        let html = "content-type: text/html";
        let k = kinds(&ex(
            "r1",
            "https://a.com/s?q=lamp%22%3Ex",
            None,
            200,
            html,
            "<input value=\"lamp\">x\">",
        ));
        assert!(
            k[0].contains("reflected_parameter:3") && k[0].contains("html_attr_double"),
            "{k:?}"
        );
        let k = kinds(&ex(
            "r1",
            "https://a.com/s?q=lamps1",
            None,
            200,
            html,
            "<b>lamps1</b>",
        ));
        assert!(k[0].contains(":1:") && k[0].contains("html_text"), "{k:?}");
        let k = kinds(&ex(
            "r1",
            "https://a.com/s?token=lamps1",
            None,
            200,
            html,
            "<b>lamps1</b>",
        ));
        assert!(k.is_empty(), "{k:?}");
        let k = kinds(&ex(
            "r1",
            "https://a.com/",
            None,
            200,
            "access-control-allow-origin: https://evil.test\naccess-control-allow-credentials: true\n\
             set-cookie: sessionid=s3cr3tvalue; Path=/",
            "AKIAABCDEFGHIJKLMNOP",
        ));
        let all = k.join("\n");
        assert!(
            all.contains("cors_credentials") && all.contains("cookie_flags") && all.contains("AWS")
        );
        assert!(!all.contains("AKIA") && !all.contains("s3cr3tvalue"));
        // {"alg":"none"} . {"sub":"1"}
        let k = kinds(&ex(
            "r1",
            "https://a.com/",
            None,
            200,
            "",
            "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.",
        ));
        assert!(k.iter().any(|s| s.contains("alg none")), "{k:?}");
        assert!(!k.join("").contains("eyJ"));
    }

    #[test]
    fn objects_are_followed_between_accounts() {
        let t = vec![
            ex(
                "r1",
                "https://a.com/orders",
                Some("alice"),
                200,
                "",
                r#"{"orderId": 1001}"#,
            ),
            ex(
                "r2",
                "https://a.com/orders/1001",
                Some("alice"),
                200,
                "",
                "x",
            ),
            ex("r3", "https://a.com/me", Some("bob"), 200, "", "x"),
        ];
        let s = show_object_flow(&t, "a.com", 30);
        assert!(
            s.contains("UNTESTED") && s.contains("not tried as bob"),
            "{s}"
        );
        assert!(show_signals(&t, "a.com", 30).contains("answered only to alice"));
        let mut t = t;
        t.push(ex(
            "r4",
            "https://a.com/orders/1001",
            Some("bob"),
            200,
            "",
            "x",
        ));
        let s = show_object_flow(&t, "a.com", 30);
        assert!(
            s.contains("CROSSED") && s.contains("bob also got a 2xx (r4)"),
            "{s}"
        );
        assert!(show_surface(&t, "a.com", 50).contains("GET /orders/{id} x2 -> 200"));
        assert!(show_surface(&t, "b.com", 50).contains("nothing recorded"));
    }

    #[test]
    fn blind_differences_need_a_stable_baseline() {
        let e = |b: &str, ms| {
            let mut x = ex(
                "r",
                "https://a.com/",
                None,
                200,
                "content-type: text/html",
                b,
            );
            x.elapsed_ms = ms;
            x
        };
        let base = [e("5 items", 20), e("7 items", 40)];
        let (t, f) = ([e("9 items", 20)], [e("no items", 20)]);
        assert!(
            blind_diff(&base, &t, &f, None)
                .unwrap()
                .contains("BOOLEAN ANOMALY")
        );
        assert!(
            !blind_diff(&base, &t, &t, None)
                .unwrap()
                .contains("BOOLEAN ANOMALY")
        );
        let odd = [e("a", 1), e("b", 1)];
        assert!(
            blind_diff(&odd, &t, &f, None)
                .unwrap()
                .contains("differ among")
        );
        let slow = [e("9 items", 5000), e("9 items", 5100)];
        assert!(
            blind_diff(&base, &slow, &[], None)
                .unwrap()
                .contains("TIMING ANOMALY")
        );
        assert!(
            !blind_diff(&base, &[e("", 5000), e("", 30)], &[], None)
                .unwrap()
                .contains("TIMING ANOMALY")
        );
        let c = Some("dvd7'\"<>");
        let r = [e("<p>dvd7'\"<></p><script>x='dvd7&quot;'</script>", 1)];
        let s = blind_diff(&base, &r, &[], c).unwrap();
        assert!(
            s.contains("html_text, verbatim") && s.contains("script_block, special"),
            "{s}"
        );
    }

    #[test]
    fn ai_endpoints() {
        let t = [
            ex(
                "r1",
                "https://a.com/v1/chat/completions",
                None,
                200,
                "",
                r#"{"prompt_tokens":4}"#,
            ),
            ex("r2", "https://a.com/generate", None, 404, "", ""),
        ];
        let s = show_ai_surface(&t, "a.com", 40);
        assert!(
            s.contains("1 AI endpoint") && s.contains("llm_chat (r1)"),
            "{s}"
        );
    }
}
