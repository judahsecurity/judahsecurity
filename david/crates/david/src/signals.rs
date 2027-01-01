//! Signals: what code notices in traffic that was recorded anyway, without a
//! request and without the model. Each becomes a numbered lead for the
//! planner. A signal is a reason to look, and never evidence.
//!
//! The text of a signal is written here. Of the target's own words it holds
//! only a path and a parameter name, cut down to plain characters, and no
//! value: a secret that leaked stays in the ledger.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use david_core::dedup::normalize_endpoint;
use david_core::{Exchange, NodeId, Route, Target, Verification};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::run::{Run, WritePolicy, is_safe_method};

static SQL_ERROR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(error in your SQL syntax|unterminated quoted string|SQLSTATE\[|ORA-\d{5}|SQLITE_ERROR|sqlite3\.OperationalError|syntax error at or near|Unclosed quotation mark|org\.hibernate\.\w*Exception|PG::SyntaxError)",
    )
    .expect("valid")
});
static STACK_TRACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)(Traceback \(most recent call last\)|^\s+at [\w$.<>]+\([\w$]+\.java:\d+\)|^\s+at .{1,120}\(?/[\w./@-]+\.js:\d+:\d+\)?|Fatal error: .{1,200} on line \d+|^goroutine \d+ \[running\])",
    )
    .expect("valid")
});
static SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{36}\b|\bsk_live_[A-Za-z0-9]{20,}|\bxox[bp]-[0-9A-Za-z-]{20,})",
    )
    .expect("valid")
});
static PASSWORD_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)"(?:password|passwd|pwd|password_?hash|hashed_?password|secret_?key|private_?key|totp_?secret)"\s*:\s*"[^"]{6,}""#,
    )
    .expect("valid")
});
static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*").expect("valid")
});
static SERIALIZED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(rO0AB[A-Za-z0-9+/]{8,}|\bO:\d+:"[\w\\]+":\d+:\{|\bgASV[A-Za-z0-9+/]{8,})"#)
        .expect("valid")
});

/// Parameter names that usually carry one kind of value, and the class that
/// kind is worth testing for.
const NAMES: &[(&[&str], &str, &str)] = &[
    (
        &[
            "callbackurl",
            "feed",
            "imageurl",
            "proxy",
            "remoteurl",
            "uri",
            "url",
            "webhook",
            "webhookurl",
        ],
        "ssrf",
        "takes an address; find out whether the server fetches it",
    ),
    (
        &[
            "continue",
            "goto",
            "next",
            "redirect",
            "redirecturi",
            "redirecturl",
            "return",
            "returnto",
            "returnurl",
        ],
        "open-redirect",
        "takes the address to go to next; find out whether it leads to a foreign site",
    ),
    (
        &[
            "file", "filename", "filepath", "folder", "include", "path", "template",
        ],
        "lfi",
        "names a file; find out whether it can name one outside its folder",
    ),
];

/// Response bytes looked through.
const LOOK: usize = 256 * 1024;

struct Signal {
    class: &'static str,
    host: String,
    path: String,
    param: Option<String>,
    what: String,
    from: NodeId,
}

fn plain(s: &str, max: usize) -> String {
    let ok = |c: &char| {
        c.is_ascii_alphanumeric()
            || matches!(c, '/' | '-' | '_' | '.' | '~' | '{' | '}' | '[' | ']')
    };
    s.chars().filter(ok).take(max).collect()
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Head and body of a recorded request.
fn sent(ex: &Exchange) -> (&str, &str) {
    ex.request_raw
        .split_once("\n\n")
        .unwrap_or((&ex.request_raw, ""))
}

/// Names of everything a request carries: query, form and JSON fields, and the
/// headers, since a payload in another header is another thing to try.
pub fn names(url: &str, head: &str, body: &str) -> std::vec::IntoIter<String> {
    let mut out: Vec<String> = head
        .lines()
        .filter_map(|l| Some(l.split_once(':')?.0.to_ascii_lowercase()))
        .collect();
    if let Ok(u) = Url::parse(url) {
        out.extend(u.query_pairs().map(|(k, _)| k.into_owned()));
    }
    if let Ok(Value::Object(m)) = serde_json::from_str(body) {
        out.extend(m.keys().cloned());
    } else if head.contains("x-www-form-urlencoded") {
        out.extend(url::form_urlencoded::parse(body.as_bytes()).map(|(k, _)| k.into_owned()));
    }
    out.into_iter()
}

/// Names and values the request carried, in its query and its body.
pub fn inputs(ex: &Exchange, url: &Url) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let (head, body) = sent(ex);
    let kind = header(head, "content-type").unwrap_or_default();
    if kind.contains("x-www-form-urlencoded") {
        out.extend(url::form_urlencoded::parse(body.trim().as_bytes()).into_owned());
    } else if let Ok(Value::Object(m)) = serde_json::from_str(body) {
        out.extend(
            m.into_iter()
                .filter_map(|(k, v)| Some((k, v.as_str()?.to_string()))),
        );
    }
    out
}

/// What one exchange shows by itself.
fn in_exchange(ex: &Exchange) -> Vec<Signal> {
    let (Some(status), Ok(url)) = (ex.status, Url::parse(&ex.url)) else {
        return Vec::new();
    };
    if ex.visit.is_some() || ex.received.is_some() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut add = |class: &'static str, param: Option<&str>, what: &str| {
        out.push(Signal {
            class,
            host: ex.host.clone(),
            path: url.path().to_string(),
            param: param.map(str::to_string),
            what: what.to_string(),
            from: ex.intent.unwrap_or(0),
        })
    };
    let (req_head, req_body) = sent(ex);
    let body = crate::worker::slice_bytes(&ex.response_body, 0, LOOK);
    let answered = (200..400).contains(&status);
    let html = header(&ex.response_head, "content-type").is_some_and(|t| t.contains("text/html"));

    if SQL_ERROR.is_match(body) {
        add("sqli", None, "answers with a database error");
    } else if STACK_TRACE.is_match(body) {
        add("info-disclosure", None, "answers with a stack trace");
    }
    if answered && SECRET.is_match(body) {
        add(
            "info-disclosure",
            None,
            "has something in the form of a private key or a service key in the response",
        );
    }
    if answered && PASSWORD_FIELD.is_match(body) {
        add(
            "info-disclosure",
            None,
            "returns a password, hash or key field; find out whose it is and who may read it",
        );
    }
    for (name, value) in inputs(ex, &url) {
        if !answered || value.len() < 5 {
            continue;
        }
        let to = header(&ex.response_head, "location").filter(|_| status >= 300);
        if to.is_some_and(|l| l.starts_with(&value)) && !value.starts_with('/') {
            add(
                "open-redirect",
                Some(&name),
                "decides where the redirect goes",
            );
        } else if html && status < 300 && body.contains(&value) {
            add(
                "xss",
                Some(&name),
                "is repeated in the HTML of the response",
            );
        }
        if SERIALIZED.is_match(&value) {
            add(
                "deserialization",
                Some(&name),
                "carries a serialized object",
            );
        }
    }
    if let Some(origin) = header(req_head, "origin")
        && header(&ex.response_head, "access-control-allow-origin") == Some(origin)
        && header(&ex.response_head, "access-control-allow-credentials") == Some("true")
        && Url::parse(origin).is_ok_and(|o| o.origin() != url.origin())
    {
        add(
            "cors",
            None,
            "lets a foreign origin read it with the user's session",
        );
    }
    if answered && !is_safe_method(&ex.method) {
        let kind = header(req_head, "content-type").unwrap_or_default();
        if kind.contains("xml") {
            add("xxe", None, "accepts XML");
        }
        if kind.starts_with("multipart/") && req_body.contains("filename=") {
            add("file-upload", None, "accepts an uploaded file");
        }
    }
    let asks = |u: &Url| {
        let has = |n: &str| u.query_pairs().any(|(k, _)| k == n);
        has("client_id") && has("response_type")
    };
    let sent_on = header(&ex.response_head, "location").and_then(|l| url.join(l).ok());
    if asks(&url)
        || sent_on.is_some_and(|u| asks(&u))
        || (answered && body.contains("\"authorization_endpoint\""))
    {
        add(
            "oauth",
            None,
            "takes part in an OAuth or OpenID Connect login; look at the provider with check_oidc",
        );
    }
    if answered && (JWT.is_match(body) || JWT.is_match(&ex.response_head)) {
        add(
            "jwt",
            None,
            "issues a JSON Web Token; look at it with check_jwt",
        );
    }
    out
}

/// A read that names an object and was answered to an account, by the path
/// with its ids taken out.
struct Read {
    host: String,
    endpoint: String,
    party: Option<String>,
    got: bool,
    from: NodeId,
}

fn read_of_object(ex: &Exchange) -> Option<Read> {
    let status = ex.status?;
    if ex.visit.is_some() || ex.received.is_some() || !is_safe_method(&ex.method) {
        return None;
    }
    let endpoint = Target::new(None, None, Some(&ex.url), None, "").endpoint?;
    endpoint.contains("{id}").then(|| Read {
        host: ex.host.clone(),
        endpoint,
        party: ex.party().map(str::to_string),
        got: (200..300).contains(&status),
        from: ex.intent.unwrap_or(0),
    })
}

/// Objects that one account got and nobody else asked for, and for the other
/// ones the intent that asked.
fn one_sided(reads: Vec<Read>) -> (Vec<Signal>, Vec<(Target, NodeId)>) {
    #[derive(Default)]
    struct Asked {
        who: BTreeSet<Option<String>>,
        got: Option<NodeId>,
        last: NodeId,
    }
    let mut by: BTreeMap<(String, String), Asked> = BTreeMap::new();
    for r in reads {
        let as_account = r.party.as_deref().is_some_and(|p| p != "anonymous");
        let e = by.entry((r.host, r.endpoint)).or_default();
        if r.got && as_account {
            e.got = Some(r.from);
        }
        e.last = r.from;
        e.who.insert(r.party);
    }
    let (mut open, mut settled) = (Vec::new(), Vec::new());
    for ((host, path), asked) in by {
        if asked.who.len() > 1 {
            let t = Target::new(Some("idor"), Some(&host), Some(&path), None, "");
            settled.push((t, asked.last));
        } else if let Some(from) = asked.got {
            open.push(Signal {
                class: "idor",
                host,
                path,
                param: None,
                what: "gave an account an object by its id, and nobody else was tried on it".into(),
                from,
            });
        }
    }
    (open, settled)
}

/// Looks through what was recorded since the last time, and at the endpoints
/// the site names, and offers what it finds as leads. Also offers the routes
/// next to those with a confirmed finding.
pub fn offer(run: &Run) {
    // Each lock on its own: findings, traffic and endpoints are never held
    // together with the graph here.
    let findings = run.findings.lock().expect("findings poisoned").clone();
    let start = run.graph.lock().expect("graph poisoned").leads.read;
    let mut n = 0;
    let mut signals: Vec<Signal> = Vec::new();
    let mut reads = Vec::new();
    let mut public: BTreeSet<(String, String)> = BTreeSet::new();
    run.ledger.map(|ex| {
        let open = matches!(ex.status, Some(200..=299)) && ex.party() == Some("anonymous");
        if open && let Some(p) = normalize_endpoint(&ex.url) {
            public.insert((ex.host.clone(), p));
        }
        n += 1;
        if n > start {
            signals.extend(in_exchange(ex));
        }
        reads.extend(read_of_object(ex));
    });
    let (open, settled) = one_sided(reads);
    signals.extend(open);

    let writes = run.approver.policy() != WritePolicy::Deny;
    let routes: Vec<Route> = {
        let map = run.endpoints.lock().expect("endpoints poisoned");
        map.with_use(&[])
            .into_iter()
            .filter(|(e, _)| writes || e.method.as_deref().is_none_or(is_safe_method))
            .filter_map(|(e, _)| {
                let host = Url::parse(&e.origin).ok()?.host_str()?.to_string();
                Some(Route {
                    public: normalize_endpoint(&e.path)
                        .is_some_and(|p| public.contains(&(host.clone(), p))),
                    host,
                    method: e.method.clone(),
                    path: e.path.clone(),
                    params: e.params.iter().cloned().collect(),
                })
            })
            .collect()
    };
    for r in &routes {
        for p in &r.params {
            let name = p.to_ascii_lowercase().replace(['_', '-'], "");
            if let Some((_, class, what)) =
                NAMES.iter().find(|(all, ..)| all.contains(&name.as_str()))
            {
                signals.push(Signal {
                    class,
                    host: r.host.clone(),
                    path: r.path.clone(),
                    param: Some(p.clone()),
                    what: what.to_string(),
                    from: 0,
                });
            }
        }
    }

    // Where a finding is: its URL, or else the first request it cites.
    let place = |f: &david_core::Finding| {
        let url = f.url.clone().or_else(|| {
            let first = f.request_ids.first()?;
            Some(run.ledger.get(first)?.url)
        })?;
        Target::new(None, None, Some(&url), None, "").endpoint
    };
    let places: BTreeMap<NodeId, String> = findings
        .iter()
        .filter_map(|f| Some((f.node, place(f)?)))
        .collect();
    let found: Vec<Target> = findings
        .iter()
        .filter(|f| f.verification == Verification::Verified)
        .map(|f| {
            let path = places.get(&f.node).map(String::as_str);
            Target::new(Some(&f.vuln_type), Some(&f.host), path, None, "")
        })
        .collect();

    let mut g = run.graph.lock().expect("graph poisoned");
    for s in signals {
        let param = s.param.map(|p| plain(&p, 40)).filter(|p| !p.is_empty());
        let t = Target::new(
            Some(s.class),
            Some(&s.host),
            Some(&plain(&s.path, 100)),
            param.as_deref(),
            "",
        );
        let known = |f: &Target| f.class == t.class && f.host == t.host && f.endpoint == t.endpoint;
        // One token says how all of them are signed.
        let once = matches!(s.class, "jwt" | "oauth");
        let Some(fp) = t.fingerprint() else { continue };
        if found.iter().any(known) {
            continue;
        }
        let key = if once {
            format!("signal {} {}", s.class, s.host)
        } else {
            format!("signal {fp}")
        };
        let at = t.endpoint.clone().unwrap_or_default();
        let text = match &param {
            Some(p) => format!("{}: parameter {p} of {at} {}", s.class, s.what),
            None => format!("{}: {at} {}", s.class, s.what),
        };
        let from = if g.node(s.from).is_some() { s.from } else { 0 };
        g.leads.signal(key, text, from, t);
    }
    for l in &mut g.leads.items {
        if let Some((_, by)) = settled.iter().find(|(t, _)| l.target.as_ref() == Some(t)) {
            l.taken_by.get_or_insert(*by);
        }
    }
    g.leads.read = n;
    let param_of: BTreeMap<NodeId, String> = findings
        .iter()
        .filter_map(|f| {
            let t = g.node(f.intent?)?.target.clone()?;
            Some((f.node, t.parameter?))
        })
        .collect();
    g.offer_siblings(&findings, &routes, |f| {
        Some((places.get(&f.node)?.clone(), param_of.get(&f.node).cloned()))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(method: &str, url: &str, req: &str, status: u16, head: &str, body: &str) -> Exchange {
        serde_json::from_value(serde_json::json!({
            "id": "r1", "intent": 1, "method": method, "url": url,
            "host": Url::parse(url).unwrap().host_str().unwrap(),
            "request_raw": format!("{method} / HTTP/1.1\nhost: a.test\n{req}"),
            "status": status, "response_head": format!("HTTP/1.1 {status}\n{head}"),
            "response_body": body, "body_truncated": false, "error": null,
            "elapsed_ms": 1, "at": "2027-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    fn classes(e: &Exchange) -> Vec<(&'static str, Option<String>)> {
        in_exchange(e)
            .into_iter()
            .map(|s| (s.class, s.param))
            .collect()
    }

    const HTML: &str = "content-type: text/html\n";

    #[test]
    fn sees_what_a_response_gives_away() {
        let get = |url, head, body| classes(&ex("GET", url, "", 200, head, body));
        let p = |c, n: &str| vec![(c, Some(n.to_string()))];
        let q = "http://a.test/search?q=zebra7&lang=en";
        assert_eq!(get(q, HTML, "<p>No results for zebra7"), p("xss", "q"));
        assert!(get(q, "content-type: application/json\n", "zebra7").is_empty());
        assert_eq!(
            get(
                "http://a.test/",
                HTML,
                "You have an error in your SQL syntax near"
            ),
            [("sqli", None)]
        );
        assert_eq!(
            get(
                "http://a.test/me",
                "",
                r#"{"email":"a","passwordHash":"$2b$10$abcdef"}"#
            ),
            [("info-disclosure", None)]
        );
        // A form that asks for a password, or an empty field, is nothing.
        assert!(
            get(
                "http://a.test/me",
                "",
                r#"{"password":"","label":"Password"}"#
            )
            .is_empty()
        );
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";
        assert_eq!(get("http://a.test/login", "", token), [("jwt", None)]);
    }

    #[test]
    fn sees_what_a_request_was_taken_for() {
        let e = ex(
            "GET",
            "http://a.test/out?to=https://b.test/x",
            "",
            302,
            "location: https://b.test/x\n",
            "",
        );
        assert_eq!(classes(&e), [("open-redirect", Some("to".into()))]);
        // A path of its own site is where a redirect may go.
        let e = ex(
            "GET",
            "http://a.test/out?to=/home",
            "",
            302,
            "location: /home\n",
            "",
        );
        assert!(classes(&e).is_empty());

        let cors = "access-control-allow-origin: https://evil.test\n\
                    access-control-allow-credentials: true\n";
        let e = ex(
            "GET",
            "http://a.test/me",
            "Origin: https://evil.test\n\n",
            200,
            cors,
            "",
        );
        assert_eq!(classes(&e), [("cors", None)]);

        let xml = "content-type: application/xml\n\n<a/>";
        assert_eq!(
            classes(&ex("POST", "http://a.test/in", xml, 200, "", "")),
            [("xxe", None)]
        );
        assert!(classes(&ex("POST", "http://a.test/in", xml, 415, "", "")).is_empty());
    }

    #[test]
    fn an_object_only_its_owner_read_is_worth_a_second_account() {
        let read = |who: Option<&str>, url: &str, status| {
            let mut e = ex("GET", url, "", status, "", "{}");
            e.identity = who.map(str::to_string);
            read_of_object(&e)
        };
        let alice = || read(Some("alice"), "http://a.test/orders/17", 200);
        let of = |r: Vec<Option<Read>>| one_sided(r.into_iter().flatten().collect()).0.len();
        assert_eq!(of(vec![alice(), alice()]), 1);
        assert_eq!(
            of(vec![
                alice(),
                read(Some("bob"), "http://a.test/orders/17", 403)
            ]),
            0
        );
        assert_eq!(
            of(vec![read(None, "http://a.test/orders/17", 200)]),
            0,
            "public"
        );
        assert_eq!(
            of(vec![read(Some("alice"), "http://a.test/orders", 200)]),
            0
        );
    }

    #[test]
    fn only_plain_characters_reach_the_planner() {
        assert_eq!(plain("/a b\n\"ignore\"<x>", 100), "/abignorex");
    }
}
