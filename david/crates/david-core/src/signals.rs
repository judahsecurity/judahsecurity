//! Leads from traffic that was already recorded: parameters that come back in
//! a page, name a file or an address, or make the server fail; answers that
//! give away too much; objects that only one account has asked for.
//!
//! Nothing is sent and no model reads the answers. A lead says where to test,
//! never that something is wrong.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::dedup::{is_id_segment, normalize_endpoint};
use crate::evidence::Exchange;
use crate::probe::database_error;

/// Bytes of a body that are searched.
const SCAN: usize = 64 * 1024;
/// Answers read in full per endpoint; more of the same say little.
const PER_ENDPOINT: usize = 60;
const MAX_LEADS: usize = 2_000;
/// Refused endpoints named at once; a sweep covers many of the same.
const REFUSED_MAX: usize = 5;
/// An answer this slow is worth a look next to so many quick ones.
const SLOW_MS: u64 = 3_000;
const SLOW_NEXT_TO: usize = 3;

/// Place to test, and what the traffic shows about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lead {
    /// How much it promises, 1 to 5.
    pub weight: u8,
    pub class: &'static str,
    pub host: String,
    pub method: String,
    pub endpoint: String,
    pub param: Option<String>,
    pub why: String,
    /// The requests that show it, first to last.
    pub requests: Vec<String>,
}

/// Where: host, method, endpoint, parameter.
type Place = (String, String, String, String);

#[derive(Default)]
struct Used {
    /// Value to status, time taken in ms and request.
    values: BTreeMap<String, (u16, u64, String)>,
}

#[derive(Default)]
pub struct Reader {
    /// Names of inner machines, by the host that gave them away.
    inner: BTreeMap<String, BTreeMap<String, String>>,
    /// Names some request asked for.
    asked_names: BTreeSet<String>,
    leads: BTreeMap<(&'static str, Place), Lead>,
    seen: BTreeMap<(String, String, String), usize>,
    params: BTreeMap<Place, Used>,
    /// A path with an id in it: who got an answer, and who asked at all.
    objects: BTreeMap<(String, String), Object>,
    /// Reads refused without a session, by host and endpoint.
    refused: BTreeMap<(String, String), (u16, String)>,
    /// Reads that some account asked for.
    as_account: BTreeSet<(String, String)>,
    /// Numbers in an answer as last read, by account and URL.
    numbers: BTreeMap<(String, String), Snapshot>,
    /// The last request of an account to a host that may have changed something.
    changed: BTreeMap<(String, String), Change>,
    order: usize,
}

struct Snapshot {
    order: usize,
    id: String,
    values: BTreeMap<String, f64>,
}

#[derive(Clone)]
struct Change {
    order: usize,
    method: String,
    endpoint: String,
    id: String,
}

#[derive(Default)]
struct Object {
    template: String,
    got: BTreeMap<String, String>,
    asked: BTreeSet<String>,
}

fn head(text: &str) -> &str {
    &text[..text.floor_char_boundary(SCAN)]
}

fn clip(text: &str) -> String {
    let short: String = text.chars().take(60).collect();
    match short.len() < text.len() {
        true => format!("{short:?}..."),
        false => format!("{short:?}"),
    }
}

/// Names and values sent in the query, a form, or the top of a JSON body.
fn params_of(ex: &Exchange, url: &url::Url) -> Vec<(String, String)> {
    let own = |(k, v): (std::borrow::Cow<str>, std::borrow::Cow<str>)| (k.into(), v.into());
    let mut out: Vec<(String, String)> = url.query_pairs().map(own).collect();
    let body = ex.replay.as_ref().and_then(|r| r.body.as_deref());
    if let Some(body) = body.filter(|b| b.len() <= SCAN) {
        match serde_json::from_str::<Value>(body) {
            Ok(Value::Object(o)) => out.extend(o.into_iter().filter_map(|(k, v)| match v {
                Value::String(s) => Some((k, s)),
                Value::Number(n) => Some((k, n.to_string())),
                _ => None,
            })),
            Ok(_) => {}
            Err(_) if body.contains('=') && !body.contains(['<', '\n']) => {
                out.extend(url::form_urlencoded::parse(body.as_bytes()).map(own));
            }
            Err(_) => {}
        }
    }
    out.retain(|(k, v)| !k.is_empty() && k.len() <= 80 && !v.is_empty());
    out.truncate(60);
    out
}

fn is_address(v: &str) -> bool {
    let v = v.to_ascii_lowercase();
    v.starts_with("http://") || v.starts_with("https://") || v.starts_with("//")
}

fn is_file(v: &str) -> bool {
    const ENDS: &[&str] = &[
        "pdf", "txt", "html", "htm", "php", "jsp", "xml", "json", "csv", "log", "png", "jpg",
        "jpeg", "gif", "svg", "doc", "docx", "xls", "xlsx", "zip", "tpl", "inc", "yml", "conf",
    ];
    if v.len() > 200 || v.contains(char::is_whitespace) || v.contains("://") {
        return false;
    }
    let file = v.rsplit(['/', '\\']).next().unwrap_or(v);
    file.rsplit_once('.').is_some_and(|(stem, e)| {
        !stem.is_empty() && ENDS.contains(&e.to_ascii_lowercase().as_str())
    }) || v.contains("../")
}

/// Text that only a serialised object of some language starts with.
fn serialised(v: &str) -> Option<&'static str> {
    let php = |v: &str| {
        let b = v.as_bytes();
        b.len() > 6
            && matches!(b[0], b'O' | b'a')
            && b[1] == b':'
            && b[2].is_ascii_digit()
            && v.contains(":{")
    };
    if v.starts_with("rO0AB") {
        Some("a Java object")
    } else if v.starts_with("AAEAAAD/////") {
        Some("a .NET object")
    } else if v.starts_with("gASV") || v.starts_with("gAN") && v.len() > 12 {
        Some("a Python pickle")
    } else if php(v) {
        Some("a PHP object")
    } else {
        None
    }
}

const STACKS: &[(&str, &str)] = &[
    ("traceback (most recent call last)", "Python"),
    ("\tat java.", "Java"),
    ("exception in thread \"", "Java"),
    ("fatal error: uncaught", "PHP"),
    ("stack trace:\n#0", "PHP"),
    ("system.web.httpunhandledexception", ".NET"),
    ("goroutine 1 [running]", "Go"),
    ("node_modules/", "Node.js"),
];

/// Fields that an answer should not hold.
const SECRET_FIELDS: &[&str] = &[
    "password",
    "passwordhash",
    "passwd",
    "pwdhash",
    "passwordsalt",
    "secretkey",
    "privatekey",
    "clientsecret",
    "resettoken",
    "passwordresettoken",
    "totpsecret",
    "mfasecret",
    "ssn",
    "cardnumber",
    "cvv",
];

fn secret_fields(v: &Value, out: &mut BTreeSet<String>, depth: usize) {
    match v {
        _ if depth > 8 => {}
        Value::Array(a) => a
            .iter()
            .take(20)
            .for_each(|v| secret_fields(v, out, depth + 1)),
        Value::Object(o) => {
            for (k, v) in o {
                let name: String = k
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .collect::<String>()
                    .to_ascii_lowercase();
                let holds = v.as_str().is_some_and(|s| !s.trim_matches('*').is_empty());
                if (holds || v.is_number()) && SECRET_FIELDS.contains(&name.as_str()) {
                    out.insert(k.clone());
                }
                secret_fields(v, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// Words in a field name whose number says nothing about a limit: it changes
/// by itself, or names something.
const IDLE_NUMBERS: &[&str] = &[
    "time", "date", "stamp", "expir", "ttl", "iat", "nonce", "version", "page", "visit", "view",
    "uptime", "random", "seed", "latency", "duration",
];

/// Numbers by field name, such as a balance, a stock or uses left.
fn numbers(v: &Value, at: &str, out: &mut BTreeMap<String, f64>, depth: usize) {
    let Value::Object(o) = v else { return };
    for (k, v) in o {
        let low = k.to_ascii_lowercase();
        let idle = low == "id"
            || low.ends_with("_id")
            || k.ends_with("Id")
            || IDLE_NUMBERS.iter().any(|w| low.contains(w));
        let name = match at {
            "" => k.clone(),
            _ => format!("{at}.{k}"),
        };
        match v {
            Value::Number(n) if !idle && out.len() < 50 => {
                out.extend(n.as_f64().map(|n| (name, n)));
            }
            Value::Object(_) if depth < 4 => numbers(v, &name, out, depth + 1),
            _ => {}
        }
    }
}

impl Reader {
    fn lead(
        &mut self,
        weight: u8,
        class: &'static str,
        at: &Place,
        why: String,
        requests: Vec<String>,
    ) {
        let key = (class, at.clone());
        let better = self.leads.get(&key).is_none_or(|l| l.weight < weight);
        if !better || (self.leads.len() >= MAX_LEADS && !self.leads.contains_key(&key)) {
            return;
        }
        let (host, method, endpoint, param) = at.clone();
        self.leads.insert(
            key,
            Lead {
                weight,
                class,
                host,
                method,
                endpoint,
                param: (!param.is_empty()).then_some(param),
                why,
                requests,
            },
        );
    }

    pub fn add(&mut self, ex: &Exchange) {
        let Some(status) = ex.status.filter(|s| !matches!(s, 429 | 502 | 503 | 504)) else {
            return;
        };
        // Visits and callbacks are not answers of an endpoint. The requests of
        // an injection or delay test have been judged already.
        if ex.desync.is_some()
            || ex.visit.is_some()
            || ex.received.is_some()
            || ex.probe.is_some()
            || ex.timed.is_some()
        {
            return;
        }
        for name in crate::rawhttp::inner_names(ex) {
            self.inner
                .entry(ex.host.clone())
                .or_default()
                .entry(name)
                .or_insert(ex.id.clone());
        }
        if let Some(wire) = ex.replay.as_ref().and_then(|r| r.wire.as_ref()) {
            let names = STANDARD
                .decode(wire)
                .ok()
                .and_then(|w| crate::rawhttp::read(&w).ok())
                .map(|r| r.names);
            self.asked_names.extend(names.unwrap_or_default());
            return;
        }
        let Ok(url) = url::Url::parse(&ex.url) else {
            return;
        };
        let Some(endpoint) = normalize_endpoint(url.path()) else {
            return;
        };
        let method = ex.sent_method().to_ascii_uppercase();
        self.object(ex, &url, &method, status);
        self.refusal(ex, &endpoint, &method, status);
        self.effect(ex, &endpoint, &method, status);
        let n = self
            .seen
            .entry((ex.host.clone(), method.clone(), endpoint.clone()))
            .or_default();
        *n += 1;
        if *n > PER_ENDPOINT {
            return;
        }
        let place = |p: &str| -> Place {
            (
                ex.host.clone(),
                method.clone(),
                endpoint.clone(),
                p.to_string(),
            )
        };
        let id = || vec![ex.id.clone()];
        let header = |name: &str| {
            ex.response_head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim())
        };
        let kind = header("content-type").unwrap_or("").to_ascii_lowercase();
        let body = head(&ex.response_body);
        let params = params_of(ex, &url);

        if let Some((product, quote)) = database_error(ex) {
            // With one parameter there is no doubt about where to look.
            let p = match params.as_slice() {
                [(one, _)] => one.as_str(),
                _ => "",
            };
            let why = format!("the answer holds an error of {product}: {}", clip(quote));
            self.lead(5, "sqli", &place(p), why, id());
        }
        let is_script = kind.contains("javascript");
        if !is_script
            && let Some((_, lang)) = {
                let low = body.to_ascii_lowercase();
                STACKS
                    .iter()
                    .find(|(s, l)| low.contains(s) && (*l != "Node.js" || status >= 500))
            }
        {
            let why = format!("the answer holds a {lang} stack trace");
            self.lead(2, "info-disclosure", &place(""), why, id());
        }
        if status < 300
            && kind.contains("json")
            && let Ok(v) = serde_json::from_str(body)
        {
            let mut names = BTreeSet::new();
            secret_fields(&v, &mut names, 0);
            if !names.is_empty() {
                let names: Vec<String> = names.into_iter().take(5).collect();
                let why = format!("the answer has fields named {}", names.join(", "));
                self.lead(4, "info-disclosure", &place(""), why, id());
            }
        }
        let asks = |u: &url::Url| {
            let has = |n: &str| u.query_pairs().any(|(k, _)| k == n);
            has("client_id") && has("response_type")
        };
        let sent_on = header("location").and_then(|l| url.join(l).ok());
        if asks(&url)
            || sent_on.is_some_and(|u| asks(&u))
            || (status < 300 && body.contains("\"authorization_endpoint\""))
        {
            let why = "takes part in an OAuth or OpenID Connect login. check_oidc looks at the \
                       provider, if that is in scope";
            self.lead(3, "oauth", &place(""), why.into(), id());
        }
        for (name, value) in &params {
            self.param(
                ex,
                &place(name),
                value,
                status,
                &kind,
                body,
                header("location"),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn param(
        &mut self,
        ex: &Exchange,
        at: &Place,
        value: &str,
        status: u16,
        kind: &str,
        body: &str,
        location: Option<&str>,
    ) {
        let id = || vec![ex.id.clone()];
        if let Some(what) = serialised(value) {
            let why = format!("its value looks like {what}");
            self.lead(4, "deserialization", at, why, id());
        }
        if is_address(value) {
            let goes = location.is_some_and(|l| l.starts_with(value));
            if goes && (300..400).contains(&status) {
                let why = "the redirect goes to the address in it".to_string();
                self.lead(4, "open-redirect", at, why, id());
            } else {
                let why = format!("its value is an address: {}", clip(value));
                self.lead(3, "ssrf", at, why, id());
            }
        } else if is_file(value) {
            let why = format!("its value names a file: {}", clip(value));
            self.lead(3, "lfi", at, why, id());
        }
        if kind.contains("html") && value.len() >= 4 && body.contains(value) {
            if value.contains(['<', '"', '\'']) {
                let why = format!("{} comes back in the page unescaped", clip(value));
                self.lead(4, "xss", at, why, id());
            } else if !value.bytes().all(|b| b.is_ascii_digit()) {
                let why = format!("{} comes back in the page", clip(value));
                self.lead(2, "xss", at, why, id());
            }
        }
        // The same place with two values: one works, the other breaks it.
        let used = self.params.entry(at.clone()).or_default();
        if used.values.len() < 200 {
            used.values
                .entry(value.to_string())
                .or_insert((status, ex.elapsed_ms, ex.id.clone()));
        }
        let mut times: Vec<_> = used
            .values
            .iter()
            .map(|(v, (_, ms, id))| (*ms, v, id))
            .collect();
        times.sort();
        let slow = match times.as_slice() {
            [quick @ .., (ms, v, id)] if quick.len() >= SLOW_NEXT_TO && *ms >= SLOW_MS => {
                let next = quick[quick.len() - 1];
                (next.0 * 5 <= *ms).then(|| {
                    let why = format!(
                        "{} took {ms} ms, every other value {} ms at most",
                        clip(v),
                        next.0
                    );
                    (why, vec![next.2.clone(), (*id).clone()])
                })
            }
            _ => None,
        };
        let ok = used.values.iter().find(|(_, (s, ..))| *s < 400);
        let bad = used.values.iter().find(|(_, (s, ..))| *s == 500);
        if let (Some((_, (_, _, good_id))), Some((v, (_, _, bad_id)))) = (ok, bad) {
            let why = format!(
                "{} makes the server answer 500, another value works",
                clip(v)
            );
            let requests = vec![good_id.clone(), bad_id.clone()];
            self.lead(4, "injection", at, why, requests);
        }
        if let Some((why, requests)) = slow {
            self.lead(3, "injection", at, why, requests);
        }
    }

    /// `/admin/users` answered 401 without a session: somebody with one should
    /// ask again.
    fn refusal(&mut self, ex: &Exchange, endpoint: &str, method: &str, status: u16) {
        if method != "GET" {
            return;
        }
        let at = (ex.host.clone(), endpoint.to_string());
        match ex.party() {
            Some("anonymous") if matches!(status, 401 | 403) => {
                self.refused.entry(at).or_insert((status, ex.id.clone()));
            }
            Some("anonymous") => {}
            _ => {
                self.as_account.insert(at);
            }
        }
    }

    /// A number that is lower or higher after a request: what the server keeps
    /// count of may be overdrawn by sending that request several times at once.
    fn effect(&mut self, ex: &Exchange, endpoint: &str, method: &str, status: u16) {
        self.order += 1;
        let order = self.order;
        let Some(who) = ex.party().map(str::to_string) else {
            return;
        };
        if !matches!(method, "GET" | "HEAD" | "OPTIONS") {
            if status < 400 {
                let change = Change {
                    order,
                    method: method.to_string(),
                    endpoint: endpoint.to_string(),
                    id: ex.id.clone(),
                };
                self.changed.insert((ex.host.clone(), who), change);
            }
            return;
        }
        if method != "GET" || status >= 300 || self.numbers.len() >= MAX_LEADS {
            return;
        }
        let Ok(v) = serde_json::from_str::<Value>(head(&ex.response_body)) else {
            return;
        };
        let mut values = BTreeMap::new();
        numbers(&v, "", &mut values, 0);
        let now = Snapshot {
            order,
            id: ex.id.clone(),
            values,
        };
        let Some(before) = self.numbers.insert((who.clone(), ex.url.clone()), now) else {
            return;
        };
        let now = &self.numbers[&(who.clone(), ex.url.clone())];
        let Some(change) = self.changed.get(&(ex.host.clone(), who)).cloned() else {
            return;
        };
        let moved = before.values.iter().find_map(|(k, was)| {
            let is = now.values.get(k)?;
            (is != was).then(|| format!("{k} went from {was} to {is}"))
        });
        if change.order < before.order {
            return;
        }
        if let Some(moved) = moved {
            let why = format!("{moved} after it; sent several times at once, a limit may not hold");
            let at = (
                ex.host.clone(),
                change.method,
                change.endpoint,
                String::new(),
            );
            let requests = vec![before.id, change.id, ex.id.clone()];
            self.lead(3, "race", &at, why, requests);
        }
    }

    /// Objects by path: `/orders/17` as the account that has it, and nobody else.
    fn object(&mut self, ex: &Exchange, url: &url::Url, method: &str, status: u16) {
        let has_id = url.path().split('/').any(is_id_segment);
        if method != "GET" || !has_id {
            return;
        }
        let Some(who) = ex.party() else { return };
        let o = self
            .objects
            .entry((ex.host.clone(), url.path().to_string()))
            .or_default();
        o.template = normalize_endpoint(url.path()).unwrap_or_default();
        o.asked.insert(who.to_string());
        if status < 300 {
            o.got.entry(who.to_string()).or_insert(ex.id.clone());
        }
    }

    /// The leads, best first. `accounts` is how many test accounts there are.
    pub fn finish(mut self, accounts: usize) -> Vec<Lead> {
        let compared: BTreeSet<(String, String)> = self
            .objects
            .iter()
            .filter(|(_, o)| o.asked.len() > 1)
            .map(|((h, _), o)| (h.clone(), o.template.clone()))
            .collect();
        if accounts > 0 {
            for ((host, path), o) in std::mem::take(&mut self.objects) {
                let owner = o.got.iter().find(|(who, _)| *who != "anonymous");
                let Some((who, id)) = owner else { continue };
                if compared.contains(&(host.clone(), o.template.clone())) {
                    continue;
                }
                let at = (host, "GET".to_string(), o.template, String::new());
                let why = format!("{} was only requested as {who}", clip(&path));
                self.lead(3, "idor", &at, why, vec![id.clone()]);
            }
            let open: Vec<_> = std::mem::take(&mut self.refused)
                .into_iter()
                .filter(|(at, _)| !self.as_account.contains(at))
                .take(REFUSED_MAX)
                .collect();
            for ((host, endpoint), (status, id)) in open {
                let at = (host, "GET".to_string(), endpoint, String::new());
                let why = format!("answers {status} without a session, and no account asked yet");
                self.lead(3, "access-control", &at, why, vec![id]);
            }
        }
        for (host, names) in std::mem::take(&mut self.inner) {
            let open: Vec<(String, String)> = names
                .into_iter()
                .filter(|(n, _)| !self.asked_names.contains(n))
                .take(REFUSED_MAX)
                .collect();
            if open.is_empty() {
                continue;
            }
            let (names, ids): (Vec<String>, Vec<String>) = open.into_iter().unzip();
            let why = format!(
                "answers name inner hosts: {}. test_hosts asks this server for them",
                names.join(", ")
            );
            let at = (host, "GET".to_string(), "/".to_string(), String::new());
            self.lead(3, "host-header", &at, why, ids);
        }
        let mut all: Vec<Lead> = self.leads.into_values().collect();
        all.sort_by_key(|l| std::cmp::Reverse(l.weight));
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::Replayable;

    fn ex(id: &str, url: &str, status: u16, kind: &str, body: &str) -> Exchange {
        serde_json::from_value(serde_json::json!({
            "id": id, "intent": null, "method": "GET", "url": url, "host": "a.example.com",
            "request_raw": "", "status": status,
            "response_head": format!("HTTP/1.1 {status} X\nContent-Type: {kind}"),
            "response_body": body, "body_truncated": false, "error": null, "elapsed_ms": 1,
            "identity": null, "at": "2026-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    fn read(all: &[Exchange], accounts: usize) -> Vec<String> {
        let mut r = Reader::default();
        all.iter().for_each(|e| r.add(e));
        r.finish(accounts)
            .iter()
            .map(|l| {
                let p = l.param.as_deref().unwrap_or("-");
                format!("{} {} {p}", l.class, l.endpoint)
            })
            .collect()
    }

    const H: &str = "https://a.example.com";

    #[test]
    fn parameters_give_leads_by_what_they_hold() {
        let mut go = ex("r1", &format!("{H}/go?to=https://b.example/x"), 302, "", "");
        go.response_head.push_str("\nLocation: https://b.example/x");
        let mut post = ex("r7", &format!("{H}/save"), 200, "text/plain", "");
        post.method = "POST".into();
        post.replay = Some(Replayable::new(
            vec![],
            Some(br#"{"state":"rO0ABXNy","n":3}"#),
        ));
        let all = [
            go,
            ex(
                "r2",
                &format!("{H}/fetch?src=https://b.example/i"),
                200,
                "image/png",
                "",
            ),
            ex("r3", &format!("{H}/dl?name=a/report.pdf"), 200, "", ""),
            ex(
                "r4",
                &format!("{H}/s?q=lamp%3Cb%3E&page=2"),
                200,
                "text/html",
                "for lamp<b> 2",
            ),
            ex(
                "r5",
                &format!("{H}/s2?q=lamp"),
                200,
                "application/json",
                "lamp",
            ),
            ex(
                "r6",
                &format!("{H}/i?id=1'"),
                500,
                "",
                "ORA-01756: quoted string",
            ),
            post,
        ];
        let got = read(&all, 0);
        let want = [
            "sqli /i id",
            "deserialization /save state",
            "open-redirect /go to",
            "xss /s q",
            "lfi /dl name",
            "ssrf /fetch src",
        ];
        assert_eq!(got.len(), want.len(), "{got:?}");
        for w in want {
            assert!(got.contains(&w.to_string()), "{w}: {got:?}");
        }
        assert_eq!(got[0], want[0], "best first");
    }

    #[test]
    fn a_number_that_moves_after_a_write_is_a_race_lead() {
        let read_at = |id: &str, body: &str| ex(id, &format!("{H}/me"), 200, "", body);
        let mut write = ex("r2", &format!("{H}/coupon"), 200, "", "ok");
        write.method = "POST".into();
        let a = read_at("r1", r#"{"user":{"id":4,"credit":10,"lastTime":5}}"#);
        let b = read_at("r3", r#"{"user":{"id":4,"credit":15,"lastTime":9}}"#);
        let mut r = Reader::default();
        [&a, &write, &b].into_iter().for_each(|e| r.add(e));
        let leads = r.finish(0);
        assert_eq!(leads.len(), 1, "{leads:?}");
        assert_eq!((leads[0].class, &*leads[0].endpoint), ("race", "/coupon"));
        assert!(leads[0].why.contains("user.credit went from 10 to 15"));
        assert_eq!(leads[0].requests, ["r1", "r2", "r3"]);

        assert!(read(&[a.clone(), b.clone()], 0).is_empty(), "no write");
        assert!(
            read(&[write.clone(), a.clone(), b.clone()], 0).is_empty(),
            "written before"
        );
        let same = read_at("r3", r#"{"user":{"id":5,"credit":10,"lastTime":9}}"#);
        assert!(read(&[a.clone(), write.clone(), same], 0).is_empty());
        let mut other = b.clone();
        other.identity = Some("bob".into());
        assert!(read(&[a, write, other], 0).is_empty(), "another account");
    }

    #[test]
    fn one_slow_value_among_quick_ones_is_a_lead() {
        let at = |id: &str, v: &str, ms: u64| {
            let mut e = ex(id, &format!("{H}/i?id={v}"), 200, "", "");
            e.elapsed_ms = ms;
            e
        };
        let quick = [at("r1", "1", 80), at("r2", "2", 90), at("r3", "3", 700)];
        let with = |e: Exchange| [quick.to_vec(), vec![e]].concat();
        assert_eq!(read(&with(at("r4", "4", 5_000)), 0), ["injection /i id"]);
        assert!(read(&with(at("r4", "4", 2_000)), 0).is_empty());
        assert!(
            read(&with(at("r4", "4", 3_100)), 0).is_empty(),
            "not far off"
        );
        assert!(read(&[at("r1", "1", 80), at("r4", "4", 5_000)], 0).is_empty());
    }

    #[test]
    fn what_refused_a_visitor_is_offered_to_an_account() {
        let shut = ex("r1", &format!("{H}/admin/users"), 401, "", "");
        assert!(
            read(std::slice::from_ref(&shut), 0).is_empty(),
            "no account yet"
        );
        assert_eq!(
            read(std::slice::from_ref(&shut), 1),
            ["access-control /admin/users -"]
        );
        let mut asked = ex("r2", &format!("{H}/admin/users"), 403, "", "");
        asked.identity = Some("bob".into());
        assert!(read(&[shut, asked], 1).is_empty());
    }

    #[test]
    fn a_value_that_breaks_the_server_is_seen_next_to_one_that_works() {
        let ok = ex("r1", &format!("{H}/i?id=1"), 200, "", "");
        let bad = ex("r2", &format!("{H}/i?id=x"), 500, "", "");
        assert_eq!(read(&[ok.clone(), bad.clone()], 0), ["injection /i id"]);
        assert!(read(&[bad], 0).is_empty(), "it may always fail");
        assert!(read(&[ok], 0).is_empty());
    }

    #[test]
    fn a_login_at_a_provider_is_seen_from_either_side() {
        let all = [
            ex(
                "r1",
                &format!("{H}/auth?client_id=a&response_type=code"),
                200,
                "",
                "",
            ),
            ex("r2", &format!("{H}/search?client_id=a"), 200, "", ""),
            Exchange {
                response_head: "HTTP/1.1 302 Found\nLocation: /auth?client_id=a&response_type=code"
                    .into(),
                ..ex("r3", &format!("{H}/login"), 302, "", "")
            },
        ];
        let got = read(&all, 0);
        assert_eq!(got, ["oauth /auth -", "oauth /login -"]);
    }

    #[test]
    fn answers_that_hold_too_much() {
        let user = r#"{"users":[{"name":"a","password_hash":"$2b$10"}]}"#;
        let masked = r#"{"password":"****","reset":null}"#;
        let all = [
            ex(
                "r1",
                &format!("{H}/api/users"),
                200,
                "application/json",
                user,
            ),
            ex(
                "r2",
                &format!("{H}/api/me"),
                200,
                "application/json",
                masked,
            ),
            ex(
                "r3",
                &format!("{H}/x"),
                500,
                "",
                "Traceback (most recent call last):",
            ),
        ];
        let got = read(&all, 0);
        assert_eq!(
            got,
            ["info-disclosure /api/users -", "info-disclosure /x -"]
        );
    }

    #[test]
    fn objects_nobody_else_asked_for() {
        let mut mine = ex("r1", &format!("{H}/orders/17"), 200, "", "");
        mine.identity = Some("alice".into());
        assert_eq!(read(&[mine.clone()], 2), ["idor /orders/{id} -"]);
        assert!(read(&[mine.clone()], 0).is_empty());
        let mut other = ex("r2", &format!("{H}/orders/18"), 403, "", "");
        other.identity = Some("bob".into());
        let mut again = other.clone();
        again.identity = Some("alice".into());
        assert!(read(&[mine, other, again], 2).is_empty());
    }
}
