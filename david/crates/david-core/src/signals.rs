//! Leads from traffic that was already recorded: parameters that come back in
//! a page, name a file or an address, or make the server fail; answers that
//! give away too much; objects that only one account has asked for.
//!
//! Nothing is sent and no model reads the answers. A lead says where to test,
//! never that something is wrong.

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
    /// Value to status and request.
    values: BTreeMap<String, (u16, String)>,
}

#[derive(Default)]
pub struct Reader {
    leads: BTreeMap<(&'static str, Place), Lead>,
    seen: BTreeMap<(String, String, String), usize>,
    params: BTreeMap<Place, Used>,
    /// A path with an id in it: who got an answer, and who asked at all.
    objects: BTreeMap<(String, String), Object>,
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
        let Ok(url) = url::Url::parse(&ex.url) else {
            return;
        };
        let Some(endpoint) = normalize_endpoint(url.path()) else {
            return;
        };
        let method = ex.sent_method().to_ascii_uppercase();
        self.object(ex, &url, &method, status);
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
                .or_insert((status, ex.id.clone()));
        }
        let ok = used.values.iter().find(|(_, (s, _))| *s < 400);
        let bad = used.values.iter().find(|(_, (s, _))| *s == 500);
        if let (Some((_, (_, good_id))), Some((v, (_, bad_id)))) = (ok, bad) {
            let why = format!(
                "{} makes the server answer 500, another value works",
                clip(v)
            );
            let requests = vec![good_id.clone(), bad_id.clone()];
            self.lead(4, "injection", at, why, requests);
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
    fn a_value_that_breaks_the_server_is_seen_next_to_one_that_works() {
        let ok = ex("r1", &format!("{H}/i?id=1"), 200, "", "");
        let bad = ex("r2", &format!("{H}/i?id=x"), 500, "", "");
        assert_eq!(read(&[ok.clone(), bad.clone()], 0), ["injection /i id"]);
        assert!(read(&[bad], 0).is_empty(), "it may always fail");
        assert!(read(&[ok], 0).is_empty());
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
