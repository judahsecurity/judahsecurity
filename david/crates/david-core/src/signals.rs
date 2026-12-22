//! Passive signals: what recorded traffic already says, with no extra request.
//!
//! Every exchange the ledger records is checked by fixed rules. A signal is
//! a lead, not a finding: it names the request, the host and endpoint, and an
//! exact quote from the response (when there is something to quote), so a
//! worker can confirm it and cite the same request and quote in a finding.
//!
//! Rules: SQL errors, stack traces and debug pages, leaked keys, directory
//! listings, internal addresses, version banners, CORS that trusts any origin
//! with credentials, session cookies without HttpOnly or Secure, missing
//! HSTS and framing protection on HTML pages, and request input reflected
//! unencoded into HTML. Each kind is reported once per host and endpoint
//! (and parameter, for reflections).

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::evidence::Exchange;

/// Longest quote kept.
const QUOTE_MAX: usize = 120;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signal {
    /// Short kind, such as sql-error or cors-credentials.
    pub kind: String,
    /// info, low, medium or high: how much it is worth following up.
    pub weight: String,
    pub title: String,
    pub request_id: String,
    pub host: String,
    pub endpoint: String,
    /// Exact text from the response; empty when the signal is an absence.
    pub quote: String,
}

impl Signal {
    pub fn line(&self) -> String {
        let quote = if self.quote.is_empty() {
            String::new()
        } else {
            format!(": \"{}\"", self.quote)
        };
        format!(
            "[{}] {} ({}) {} {}{quote}",
            self.request_id, self.kind, self.weight, self.host, self.endpoint
        )
    }
}

/// Distinct requests in a row that must get the same answer before a host
/// is reported as answering everything alike.
pub const CONSTANT_AFTER: usize = 8;

/// Signals seen so far, each kind once per place.
#[derive(Debug, Default)]
pub struct SignalBook {
    pub signals: Vec<Signal>,
    keys: HashSet<String>,
    /// Per host: the last distinct requests and the shape of their answers.
    recent: std::collections::HashMap<String, Vec<(String, Option<u16>, String)>>,
}

/// A response's shape with what varies per request (digits, long hex or
/// base64 runs such as tokens) taken out.
fn shape(body: &str) -> String {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r"[0-9]+|[A-Za-z0-9+/_-]{16,}").expect("valid"));
    let cut: String = body.chars().take(4_000).collect();
    r.replace_all(&cut, "#").into_owned()
}

impl SignalBook {
    /// Scans one exchange; returns the signals that are new.
    pub fn scan(&mut self, ex: &Exchange) -> Vec<Signal> {
        let mut fresh = Vec::new();
        let mut found = scan(ex);
        if let Some(s) = self.constant(ex) {
            found.push((format!("constant-response|{}", ex.host), s));
        }
        for (key, s) in found {
            if self.keys.insert(key) {
                self.signals.push(s.clone());
                fresh.push(s);
            }
        }
        fresh
    }

    /// A book that has scanned `exchanges` (traffic reloaded on resume).
    pub fn over(exchanges: &[Exchange]) -> Self {
        let mut b = Self::default();
        for e in exchanges {
            b.scan(e);
        }
        b
    }

    pub fn clear(&mut self) {
        self.signals.clear();
        self.keys.clear();
        self.recent.clear();
    }

    /// A host that has answered `CONSTANT_AFTER` different requests in a
    /// row with the same status and body: a catch-all page, a WAF block page
    /// or a login wall, where probing proves nothing.
    fn constant(&mut self, ex: &Exchange) -> Option<Signal> {
        // The same "not found" page for paths that do not exist is normal
        // (content discovery), not a catch-all.
        if matches!(ex.status, None | Some(404)) {
            return None;
        }
        let body_at = ex
            .request_raw
            .find("\n\n")
            .map(|i| &ex.request_raw[i..])
            .unwrap_or("");
        let key = format!("{} {} {}", ex.method, ex.url, body_at);
        let window = self.recent.entry(ex.host.clone()).or_default();
        window.retain(|(k, _, _)| *k != key);
        window.push((key, ex.status, shape(&ex.response_body)));
        if window.len() > CONSTANT_AFTER {
            window.remove(0);
        }
        let (_, status, body) = &window[0];
        let same = window.len() == CONSTANT_AFTER
            && window.iter().all(|(_, s, b)| s == status && b == body);
        if !same {
            return None;
        }
        let first_line = ex
            .response_head
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        Some(Signal {
            kind: "constant-response".into(),
            weight: "medium".into(),
            title: format!(
                "{CONSTANT_AFTER} different requests in a row got the same answer ({} bytes): \
                 probably a catch-all page, a WAF block page or a login wall; a probe's result \
                 here proves nothing until the answer changes",
                ex.response_body.len()
            ),
            request_id: ex.id.clone(),
            host: ex.host.clone(),
            endpoint: "*".into(),
            quote: first_line,
        })
    }
}

fn endpoint(url: &str) -> String {
    crate::dedup::normalize_endpoint(url).unwrap_or_else(|| "/".into())
}

/// `text[pos..]` up to the end of its line, at most `QUOTE_MAX` bytes, on
/// character boundaries.
fn quote_at(text: &str, pos: usize, min_len: usize) -> String {
    let rest = &text[pos..];
    let line_end = rest.find(['\n', '\r']).unwrap_or(rest.len());
    let mut end = line_end.min(QUOTE_MAX).max(min_len.min(line_end));
    while !rest.is_char_boundary(end) {
        end -= 1;
    }
    rest[..end].trim_end().to_string()
}

/// Finds `pat` case-insensitively (ASCII) and quotes the original text.
fn find_ci(text: &str, lower: &str, pat: &str) -> Option<String> {
    let pos = lower.find(pat)?;
    if !text.is_char_boundary(pos) {
        return None;
    }
    Some(quote_at(text, pos, pat.len()))
}

const SQL_ERRORS: &[&str] = &[
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysql_fetch_",
    "mysqli_sql_exception",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "syntax error at or near",
    "pg::syntaxerror",
    "org.postgresql.util.psqlexception",
    "sqlite3::sqlexception",
    "sqlite_error",
    "sqlstate[",
    "microsoft ole db provider for sql server",
    "odbc sql server driver",
    "ora-00933",
    "ora-01756",
    "ora-00921",
    "unterminated quoted string at or near",
];

const STACK_TRACES: &[&str] = &[
    "traceback (most recent call last)",
    "exception in thread \"",
    "at org.springframework.",
    "at java.base/",
    "system.nullreferenceexception",
    "server error in '/' application",
    "fatal error</b>:",
    "php fatal error:",
    "uncaught exception",
    "unhandledpromiserejection",
    "at object.<anonymous>",
];

const DEBUG_PAGES: &[&str] = &[
    "werkzeug debugger",
    "you're seeing this error because you have <code>debug = true</code>",
    "whoops\\run",
    "<title>phpinfo()</title>",
    "laravel_session",
];

fn secret_rules() -> &'static [(&'static str, Regex)] {
    static R: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    R.get_or_init(|| {
        [
            ("AWS access key", r"\bAKIA[0-9A-Z]{16}\b"),
            (
                "private key",
                r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
            ),
            ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
            ("Slack token", r"\bxox[baprs]-[0-9A-Za-z\-]{10,}"),
            ("GitHub token", r"\bgh[pousr]_[0-9A-Za-z]{36}\b"),
            ("Stripe live key", r"\bsk_live_[0-9A-Za-z]{24,}"),
        ]
        .into_iter()
        .map(|(n, p)| (n, Regex::new(p).expect("valid secret rule")))
        .collect()
    })
}

fn internal_ip() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
        )
        .expect("valid ip rule")
    })
}

/// Header lines of a head, as (lowercased name, value).
fn headers(head: &str) -> Vec<(String, &str)> {
    head.lines()
        .skip(1)
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim()))
        })
        .collect()
}

fn header<'a>(hs: &'a [(String, &'a str)], name: &str) -> Option<&'a str> {
    hs.iter().find(|(k, _)| k == name).map(|(_, v)| *v)
}

/// Every signal in one exchange, with its dedup key.
pub fn scan(ex: &Exchange) -> Vec<(String, Signal)> {
    let mut out = Vec::new();
    let Some(status) = ex.status else {
        return out;
    };
    let ep = endpoint(&ex.url);
    let mut push = |kind: &str, weight: &str, title: String, quote: String, key_extra: &str| {
        let key = format!("{kind}|{}|{ep}|{key_extra}", ex.host);
        out.push((
            key,
            Signal {
                kind: kind.into(),
                weight: weight.into(),
                title,
                request_id: ex.id.clone(),
                host: ex.host.clone(),
                endpoint: ep.clone(),
                quote,
            },
        ));
    };
    let body = &ex.response_body;
    let lower = body.to_ascii_lowercase();
    let resp = headers(&ex.response_head);
    let req = headers(&ex.request_raw);
    let content_type = header(&resp, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let html = content_type.contains("html");

    if let Some(q) = SQL_ERRORS.iter().find_map(|p| find_ci(body, &lower, p)) {
        push(
            "sql-error",
            "high",
            "Database error text in the response".into(),
            q,
            "",
        );
    }
    if let Some(q) = DEBUG_PAGES.iter().find_map(|p| find_ci(body, &lower, p)) {
        push(
            "debug-page",
            "medium",
            "A framework debug page or phpinfo".into(),
            q,
            "",
        );
    } else if let Some(q) = STACK_TRACES.iter().find_map(|p| find_ci(body, &lower, p)) {
        push(
            "stack-trace",
            "low",
            "A stack trace or unhandled error".into(),
            q,
            "",
        );
    }
    for (name, re) in secret_rules() {
        if let Some(m) = re.find(body).or_else(|| re.find(&ex.response_head)) {
            push(
                "secret",
                "high",
                format!("What looks like a {name} in the response"),
                m.as_str().to_string(),
                name,
            );
        }
    }
    if let Some(q) = [
        "<title>index of /",
        "<h1>index of /",
        "directory listing for /",
    ]
    .iter()
    .find_map(|p| find_ci(body, &lower, p))
    {
        push(
            "directory-listing",
            "medium",
            "A directory listing".into(),
            q,
            "",
        );
    }
    if !ex
        .host
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| match ip {
            std::net::IpAddr::V4(v4) => v4.is_private(),
            _ => false,
        })
        && let Some(m) = internal_ip()
            .find(body)
            .or_else(|| internal_ip().find(&ex.response_head))
    {
        push(
            "internal-address",
            "low",
            "An internal IP address in the response".into(),
            m.as_str().to_string(),
            "",
        );
    }
    for name in ["server", "x-powered-by", "x-aspnet-version"] {
        if let Some(v) = header(&resp, name)
            && v.chars().any(|c| c.is_ascii_digit())
            && v.contains(['/', '.'])
        {
            push(
                "version-banner",
                "info",
                format!("{name} names a version"),
                v.chars().take(QUOTE_MAX).collect(),
                "",
            );
        }
    }

    // CORS: an allowed origin echoed from the request, with credentials.
    let acao = header(&resp, "access-control-allow-origin");
    let acac = header(&resp, "access-control-allow-credentials")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if let Some(acao) = acao
        && acac
    {
        let origin = header(&req, "origin");
        if acao == "null" || origin.is_some_and(|o| o == acao && !o.contains(&ex.host)) {
            push(
                "cors-credentials",
                "medium",
                "CORS allows a foreign or null origin with credentials".into(),
                acao.to_string(),
                "",
            );
        }
    }

    // Session cookies without HttpOnly, or without Secure over HTTPS.
    let https = ex.url.starts_with("https://");
    for (k, v) in &resp {
        if k != "set-cookie" {
            continue;
        }
        let name = v
            .split('=')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let session = ["sess", "sid", "token", "auth", "jwt", "login"]
            .iter()
            .any(|s| name.contains(s));
        let attrs = v.to_ascii_lowercase();
        let missing: Vec<&str> = [
            (!attrs.contains("httponly")).then_some("HttpOnly"),
            (https && !attrs.contains("secure")).then_some("Secure"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if session && !missing.is_empty() {
            push(
                "cookie-flags",
                "low",
                format!("Session cookie {name} without {}", missing.join(" or ")),
                v.chars().take(QUOTE_MAX).collect(),
                &name,
            );
        }
    }

    // Missing protections on a successful HTML page (once per host).
    if html && (200..300).contains(&status) {
        let ep_all = "*";
        if https && header(&resp, "strict-transport-security").is_none() {
            out.push((
                format!("no-hsts|{}|{ep_all}", ex.host),
                Signal {
                    kind: "no-hsts".into(),
                    weight: "info".into(),
                    title: "HTML over HTTPS without Strict-Transport-Security".into(),
                    request_id: ex.id.clone(),
                    host: ex.host.clone(),
                    endpoint: ep.clone(),
                    quote: String::new(),
                },
            ));
        }
        let frames = header(&resp, "x-frame-options").is_some()
            || header(&resp, "content-security-policy")
                .is_some_and(|c| c.to_ascii_lowercase().contains("frame-ancestors"));
        if !frames {
            out.push((
                format!("no-frame-protection|{}|{ep_all}", ex.host),
                Signal {
                    kind: "no-frame-protection".into(),
                    weight: "info".into(),
                    title: "HTML page without X-Frame-Options or frame-ancestors (clickjacking)"
                        .into(),
                    request_id: ex.id.clone(),
                    host: ex.host.clone(),
                    endpoint: ep.clone(),
                    quote: String::new(),
                },
            ));
        }
    }

    // Input reflected unencoded into HTML: query parameters carrying markup
    // characters that come back verbatim.
    if html && let Ok(u) = url::Url::parse(&ex.url) {
        for (k, v) in u.query_pairs() {
            if v.len() >= 4 && v.contains(['<', '>', '"']) && body.contains(v.as_ref()) {
                let q: String = v.chars().take(QUOTE_MAX).collect();
                out.push((
                    format!("reflected-unencoded|{}|{ep}|{k}", ex.host),
                    Signal {
                        kind: "reflected-unencoded".into(),
                        weight: "medium".into(),
                        title: format!("Parameter {k} is reflected without encoding"),
                        request_id: ex.id.clone(),
                        host: ex.host.clone(),
                        endpoint: ep.clone(),
                        quote: q,
                    },
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(url: &str, req: &str, head: &str, body: &str) -> Exchange {
        let host = url::Url::parse(url)
            .unwrap()
            .host_str()
            .unwrap()
            .to_string();
        Exchange {
            id: "r7".into(),
            intent: None,
            method: "GET".into(),
            url: url.into(),
            host,
            request_raw: req.into(),
            status: head.split_whitespace().nth(1).and_then(|s| s.parse().ok()),
            response_head: head.into(),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 5,
            identity: None,
            at: chrono::Utc::now(),
            replay: None,
        }
    }

    fn kinds(e: &Exchange) -> Vec<String> {
        scan(e).into_iter().map(|(_, s)| s.kind).collect()
    }

    #[test]
    fn errors_secrets_and_listings_are_quoted_exactly() {
        let body = "<b>Warning</b>: You have an error in your SQL syntax; check the manual near '1''\n\
                    Traceback (most recent call last):\nkey=AKIAABCDEFGHIJKLMNOP\n\
                    backend at 10.0.3.17:8080";
        let e = ex(
            "https://shop.example.com/item/42?id=1'",
            "GET /item/42 HTTP/1.1\n",
            "HTTP/1.1 500 Internal Server Error\ncontent-type: text/plain\nserver: Apache/2.4.29 (Ubuntu)",
            body,
        );
        let s: Vec<Signal> = scan(&e).into_iter().map(|(_, s)| s).collect();
        let by = |k: &str| s.iter().find(|x| x.kind == k).unwrap().clone();
        assert_eq!(
            by("sql-error").quote,
            "You have an error in your SQL syntax; check the manual near '1''"
        );
        assert!(body.contains(&by("sql-error").quote));
        assert_eq!(by("sql-error").endpoint, "/item/{id}");
        assert_eq!(
            by("stack-trace").quote,
            "Traceback (most recent call last):"
        );
        assert_eq!(by("secret").quote, "AKIAABCDEFGHIJKLMNOP");
        assert_eq!(by("internal-address").quote, "10.0.3.17");
        assert_eq!(by("version-banner").quote, "Apache/2.4.29 (Ubuntu)");
        // An internal lab host is not flagged for its own neighbours.
        let lab = ex("http://10.0.0.5/", "", "HTTP/1.1 200 OK\n", "peer 10.0.0.6");
        assert!(!kinds(&lab).contains(&"internal-address".to_string()));
    }

    #[test]
    fn cors_cookies_and_headers() {
        let e = ex(
            "https://api.example.com/me",
            "GET /me HTTP/1.1\nOrigin: https://evil.example.net\n",
            "HTTP/1.1 200 OK\ncontent-type: text/html\naccess-control-allow-origin: https://evil.example.net\n\
             access-control-allow-credentials: true\nset-cookie: sessionid=[alice: cookie sessionid]; Path=/\n\
             set-cookie: theme=dark; Path=/",
            "<html>hi</html>",
        );
        let k = kinds(&e);
        for want in [
            "cors-credentials",
            "cookie-flags",
            "no-hsts",
            "no-frame-protection",
        ] {
            assert!(k.contains(&want.to_string()), "{want} in {k:?}");
        }
        assert_eq!(
            k.iter().filter(|x| *x == "cookie-flags").count(),
            1,
            "theme is not a session"
        );
        // Same origin, or no credentials: nothing to say.
        let ok = ex(
            "https://api.example.com/me",
            "GET /me HTTP/1.1\nOrigin: https://api.example.com\n",
            "HTTP/1.1 200 OK\ncontent-type: application/json\naccess-control-allow-origin: https://api.example.com\n\
             access-control-allow-credentials: true\nset-cookie: sid=x; HttpOnly; Secure",
            "{}",
        );
        assert!(kinds(&ok).is_empty(), "{:?}", kinds(&ok));
    }

    #[test]
    fn unencoded_reflection_only() {
        let hit = ex(
            "https://a.example.com/search?q=%3Cb%3Ezz%3C%2Fb%3E&x=1",
            "",
            "HTTP/1.1 200 OK\ncontent-type: text/html\nx-frame-options: DENY\nstrict-transport-security: max-age=1",
            "Results for <b>zz</b>",
        );
        let s: Vec<Signal> = scan(&hit).into_iter().map(|(_, s)| s).collect();
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].kind, "reflected-unencoded");
        assert_eq!(s[0].quote, "<b>zz</b>");
        let encoded = ex(
            "https://a.example.com/search?q=%3Cb%3Ezz%3C%2Fb%3E",
            "",
            "HTTP/1.1 200 OK\ncontent-type: text/html\nx-frame-options: DENY\nstrict-transport-security: max-age=1",
            "Results for &lt;b&gt;zz&lt;/b&gt;",
        );
        assert!(kinds(&encoded).is_empty());
    }

    #[test]
    fn each_kind_once_per_place() {
        let mut book = SignalBook::default();
        let a = ex(
            "https://a.example.com/item/1?id=1'",
            "",
            "HTTP/1.1 500 x\n",
            "You have an error in your SQL syntax",
        );
        let b = ex(
            "https://a.example.com/item/2?id=2'",
            "",
            "HTTP/1.1 500 x\n",
            "You have an error in your SQL syntax",
        );
        let c = ex(
            "https://a.example.com/search?q='",
            "",
            "HTTP/1.1 500 x\n",
            "You have an error in your SQL syntax",
        );
        assert_eq!(book.scan(&a).len(), 1);
        assert_eq!(book.scan(&b).len(), 0, "same endpoint");
        assert_eq!(book.scan(&c).len(), 1, "another endpoint");
        assert_eq!(book.signals.len(), 2);
    }
}

#[cfg(test)]
mod constant_tests {
    use super::*;

    fn ex(id: usize, path: &str, status: u16, body: &str) -> Exchange {
        Exchange {
            id: format!("r{id}"),
            intent: None,
            method: "GET".into(),
            url: format!("https://shop.example.com{path}"),
            host: "shop.example.com".into(),
            request_raw: format!("GET {path} HTTP/1.1\n\n"),
            status: Some(status),
            response_head: format!("HTTP/1.1 {status} OK\ncontent-type: text/plain"),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: None,
            at: chrono::Utc::now(),
            replay: None,
        }
    }

    #[test]
    fn a_host_answering_everything_alike_is_flagged_once() {
        let mut book = SignalBook::default();
        let mut flagged = Vec::new();
        for i in 1..=10 {
            // A per-request id and timestamp do not make answers differ.
            let body = format!("Access denied. Request id {i}{i}{i}, at 12:00:0{i}");
            let page = format!("/probe{i}?q=%27");
            flagged.extend(
                book.scan(&ex(i, &page, 403, &body))
                    .into_iter()
                    .filter(|s| s.kind == "constant-response"),
            );
        }
        assert_eq!(flagged.len(), 1, "once per host");
        assert_eq!(flagged[0].request_id, "r8");
        assert_eq!(flagged[0].quote, "HTTP/1.1 403 OK");
    }

    #[test]
    fn varied_answers_or_repeats_are_not_constant() {
        let mut book = SignalBook::default();
        for i in 1..=12 {
            let s = book.scan(&ex(
                i,
                &format!("/item/{i}"),
                200,
                &format!("Item named {}", ["mug", "pen", "cap"][i % 3]),
            ));
            assert!(s.iter().all(|x| x.kind != "constant-response"));
        }
        // Not-found pages for paths that do not exist are expected.
        let mut book = SignalBook::default();
        for i in 1..=12 {
            let s = book.scan(&ex(i, &format!("/guess{i}"), 404, "Not Found"));
            assert!(s.iter().all(|x| x.kind != "constant-response"));
        }
        // The same request twelve times is one distinct request, not eight.
        let mut book = SignalBook::default();
        for i in 1..=12 {
            let s = book.scan(&ex(i, "/same", 403, "denied"));
            assert!(s.iter().all(|x| x.kind != "constant-response"));
        }
    }
}
