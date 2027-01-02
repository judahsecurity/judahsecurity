//! Which inputs of the target were tested for what, and which were not.
//!
//! The checklist is worked out from the recorded traffic, never from what a
//! model says it tested, so nothing has to be kept or resumed. Each input is
//! paired with the vulnerability classes that fit it, by its name and by how
//! the target treats it. A pair counts as tested when enough different values
//! of that class were sent and answered. That says what was tried, not that
//! the input is safe.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::LazyLock;

use david_core::dedup::normalize_class;
use david_core::fingerprint::template;
use david_core::probe::{database_error, unusable};
use david_core::{Exchange, Finding, IntentStatus, Scope, Target, TrafficLedger, Verification};
use regex::Regex;
use serde::Serialize;
use url::Url;

use crate::endpoints::{Endpoint, EndpointMap, HOLE, Requested, clean, naming};
use crate::inputs::{self, Input, Place, words};
use crate::run::Run;

const INPUTS_MAX: usize = 3_000;
/// Values and request ids kept for one check.
const SHOWN: usize = 5;
/// Inputs listed in the report.
const LINES: usize = 60;
/// Bytes of one answer in which names are looked for.
const READ: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// A confirmed finding.
    Found,
    Tested,
    /// Something was sent, but too little or without a clear answer.
    Inconclusive,
    /// Everything sent was refused, so it says nothing about the application.
    Blocked,
    Untested,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub state: State,
    /// Different values of this class that were sent, and some of them.
    pub sent: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tried: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<String>,
    /// Who sent them.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub sent_as: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// An answer looks as if a value worked, and no finding says so.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub sign: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    /// `None` when the site's code names the path without the call.
    pub method: Option<String>,
    pub url: String,
    pub place: Place,
    pub name: String,
    /// A harmless value it was sent with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normal: Option<String>,
    pub checks: BTreeMap<String, Check>,
    /// Whether the endpoint ever gave a normal answer.
    pub works: bool,
    /// A harmless request with it that got an answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Checklist {
    pub inputs: Vec<Entry>,
    /// Inputs that only David named and nothing of the site confirms. They
    /// are not counted.
    pub guessed: Vec<String>,
    /// There were more inputs than are kept.
    pub cut: bool,
}

// ---------- what fits an input ----------

static OPAQUE: LazyLock<Regex> = LazyLock::new(|| re(r"^[\w.%=+/:-]+$"));

/// Names of values that belong to a session or a form and not to the user.
fn is_token(i: &Input) -> bool {
    let w = words(&i.name);
    let any = |list: &[&str]| w.iter().any(|w| list.contains(&w.as_str()));
    let squeezed = w.concat();
    if any(&[
        "csrf",
        "xsrf",
        "nonce",
        "captcha",
        "recaptcha",
        "signature",
        "jwt",
        "utm",
    ]) || [
        "viewstate",
        "authenticitytoken",
        "requestverificationtoken",
        "accesstoken",
    ]
    .iter()
    .any(|t| squeezed.contains(t))
        || matches!(squeezed.as_str(), "token" | "" | "cb")
    {
        return true;
    }
    match i.place {
        // Session ids and what analytics scripts set.
        Place::Cookie => {
            any(&["session", "sess", "sid", "sessid", "auth", "ga", "gid"])
                || squeezed.contains("sess")
                || (i.value.len() >= 32 && OPAQUE.is_match(&i.value))
        }
        // Only a site's own headers, and none that a proxy or a login sets.
        Place::Header => {
            !i.name.starts_with("x-")
                || any(&[
                    "forwarded",
                    "real",
                    "key",
                    "auth",
                    "token",
                    "requested",
                    "original",
                ])
        }
        _ => false,
    }
}

pub fn is_secret(name: &str) -> bool {
    let w = words(name).concat();
    [
        "pass", "pwd", "secret", "token", "apikey", "pin", "otp", "cvv", "card",
    ]
    .iter()
    .any(|s| w.contains(s))
}

/// Whether a request carries a password, so that a 401 is an answer to what was
/// sent and not a closed door.
pub fn signs_in(ex: &Exchange) -> bool {
    let names = |i: &Input| words(&i.name).concat().contains("passw");
    Url::parse(&ex.url).is_ok_and(|u| inputs::of(ex, &u).iter().any(names))
}

/// How the target treats an input.
#[derive(Debug, Clone, Default)]
struct Treats {
    /// The endpoint answers with pages; `None` if it was never asked.
    html: Option<bool>,
    /// A value came back in the answer.
    echoes: bool,
    /// A value came back in a redirect.
    redirects: bool,
    /// A value looks like an id, a URL, a file.
    id: bool,
    url: bool,
    file: bool,
    text: bool,
}

fn fitting(
    method: Option<&str>,
    path: &str,
    i: (Place, &str),
    t: &Treats,
) -> BTreeSet<&'static str> {
    let (place, name) = i;
    let mut out = BTreeSet::new();
    match place {
        Place::File => return BTreeSet::from(["file-upload"]),
        Place::Xml => return BTreeSet::from(["xxe"]),
        _ => out.insert("sqli"),
    };
    let w = words(name);
    let any = |list: &[&str]| w.iter().any(|w| list.contains(&w.as_str()));
    let low = path.to_ascii_lowercase();
    let api = low.contains("/api/") || low.contains("graphql");
    let writes = method.is_some_and(|m| !matches!(m, "GET" | "HEAD"));
    // What is stored may be shown on a page elsewhere.
    let page = t.html.unwrap_or(!api) && matches!(place, Place::Query | Place::Path | Place::Form);
    let stored = writes && (t.text || t.html.is_none()) && !t.id && !is_secret(name);
    if page || stored || (t.echoes && t.html == Some(true)) {
        out.insert("xss");
    }
    if matches!(place, Place::Cookie | Place::Header) {
        return out;
    }
    if place == Place::Json {
        out.insert("nosqli");
    }
    if t.id
        || any(&[
            "id", "ids", "uid", "uuid", "guid", "userid", "account", "owner",
        ])
    {
        out.insert("idor");
    }
    if t.echoes || any(&["template", "preview", "subject", "greeting"]) {
        out.insert("ssti");
    }
    let link = any(&[
        "url",
        "uri",
        "link",
        "href",
        "dest",
        "destination",
        "redirect",
    ]);
    if t.url
        || link
        || any(&[
            "host", "hostname", "webhook", "callback", "feed", "proxy", "endpoint", "domain",
        ])
    {
        out.insert("ssrf");
    }
    let next = any(&[
        "next", "return", "returnto", "goto", "continue", "back", "forward",
    ]);
    if t.redirects || (matches!(place, Place::Query | Place::Form) && (link || next)) {
        out.insert("open-redirect");
    }
    if t.file
        || any(&[
            "file",
            "filename",
            "filepath",
            "path",
            "folder",
            "dir",
            "directory",
            "document",
            "doc",
            "download",
            "include",
            "page",
            "template",
            "theme",
            "lang",
            "locale",
            "image",
        ])
    {
        out.insert("lfi");
    }
    if any(&[
        "cmd", "command", "exec", "ip", "host", "hostname", "ping", "domain", "process",
    ]) {
        out.insert("rce");
    }
    out
}

// ---------- what a value tests ----------

/// Different answered values that make a pair count as tested.
fn enough(class: &str) -> usize {
    match class {
        "nosqli" | "ssti" | "open-redirect" | "xxe" => 2,
        _ => 3,
    }
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid pattern")
}

static SQL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)['"]|\b(?:and|or)\b\s+\(?['"\d]|\b(?:sleep|benchmark|pg_sleep|randomblob)\s*\(|waitfor\s+delay|\bunion\b.*\bselect\b|\border\s+by\s+\d|(?:--|#)\s*-?$|/\*"#,
    )
});
static HTML: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?i)<\s*[a-z/!]|\bon[a-z]{3,}\s*=|javascript:|["']\s*>"#));
static TEMPLATE: LazyLock<Regex> = LazyLock::new(|| re(r"\{\{|\$\{|<%|#\{|\{%|\*\{|@\("));
static FILE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)\.\.[/\\]|%2e%2e|%252e|/etc/|/proc/|win\.ini|^file:|^php:|^[a-z]:\\|%00")
});
static COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)[;|&\n]\s*(?:/bin/|/usr/)?(?:id|whoami|sleep|ping|cat|echo|ls|dir|type|set|curl|wget|nslookup|uname|expr|printf|timeout|sh|bash|cmd|powershell|hostname)(?:[\s$<;|&#]|$)|`[^`]+`|\$\(",
    )
});
static OPERATOR: LazyLock<Regex> =
    LazyLock::new(|| re(r#"^\[\$|^\{\s*"\$[a-z]+"|\|\|\s*['"]?\w+['"]?\s*==|'\s*;\s*return"#));
static INSIDE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^(?:[a-z]+:)?//(?:[^/@]*@)?(?:localhost|127\.|0\.0\.0\.0|0x7f|2130706433|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|\[|metadata)|^(?:file|gopher|dict|ftp):|^(?:localhost|127\.|169\.254\.)",
    )
});
static ELSEWHERE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)^\s*(?:https?:)?[/\\]{2}[^/\\]+|^\s*[/\\]\\|^\s*(?:javascript|data):")
});
static ENTITY: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)<!ENTITY|<!DOCTYPE|xi:include"));
static ACTIVE_FILE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\.(?:php\d?|phtml|phar|jspx?|aspx?|ashx|cgi|pl|py|sh|svg|x?html?|htaccess|config|zip|xml)\b|\.\.[/\\]|%00",
    )
});

/// The classes a value is a test for.
fn tests(place: Place, value: &str, host: &str) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    if place == Place::File {
        if ACTIVE_FILE.is_match(value) {
            out.insert("file-upload");
        }
        return out;
    }
    if place == Place::Xml {
        if ENTITY.is_match(value) {
            out.insert("xxe");
        }
        return out;
    }
    // Encoded once more than its place needs, for a filter's sake.
    let decoded = decode(value);
    for v in [value, decoded.as_str()] {
        let command = COMMAND.is_match(v) && !SQL_WORDS.is_match(v);
        let html = HTML.is_match(v);
        let operator = OPERATOR.is_match(v);
        let template = TEMPLATE.is_match(v);
        for (class, yes) in [
            ("xss", html),
            (
                "sqli",
                !html && !operator && !template && !command && SQL.is_match(v),
            ),
            ("ssti", template),
            ("lfi", FILE.is_match(v)),
            ("rce", !html && command),
            ("nosqli", operator),
            ("ssrf", INSIDE.is_match(v) && !leads_to(v, host)),
            ("open-redirect", ELSEWHERE.is_match(v) && !leads_to(v, host)),
        ] {
            if yes {
                out.insert(class);
            }
        }
    }
    out
}

static SQL_WORDS: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(?:select|waitfor|union|drop\s+table)\b"));

fn decode(v: &str) -> String {
    if !v.contains('%') {
        return v.to_string();
    }
    // A plus is a plus here.
    let q = format!("v={}", v.replace('+', "%2B").replace('&', "%26"));
    url::form_urlencoded::parse(q.as_bytes())
        .next()
        .map_or_else(String::new, |(_, v)| v.into_owned())
}

fn leads_to(v: &str, host: &str) -> bool {
    Url::parse("http://base.invalid/")
        .and_then(|b| b.join(v.trim()))
        .is_ok_and(|u| u.host_str() == Some(host))
}

// ---------- collecting ----------

/// Origin, method, path, place and name.
type Key = (String, Option<String>, String, Place, String);

#[derive(Default)]
struct Sent {
    /// Value -> whether the application answered it.
    values: BTreeMap<String, bool>,
    requests: BTreeSet<String>,
    sent_as: BTreeSet<String>,
    /// A callback address was in it, so an unseen effect would have shown.
    callback: bool,
    /// The first request whose answer looks as if it worked.
    sign: Option<String>,
    /// A page that shows nothing of what was sent has no reflected XSS.
    not_shown: bool,
}

#[derive(Default)]
struct Row {
    treats: Treats,
    normal: Option<String>,
    /// Whether it got a normal answer, and the request.
    base: Option<(bool, String)>,
    named: bool,
    by_class: BTreeMap<&'static str, Sent>,
    /// Harmless value -> the accounts that sent it, each with a request.
    asked_by: BTreeMap<String, BTreeMap<String, String>>,
    /// The rest of the request -> value -> the different answers to it.
    answers: HashMap<u64, BTreeMap<String, BTreeSet<u64>>>,
}

impl Row {
    /// Whether another value alone gave another answer, so that the target
    /// does read the input, though nothing of the site names it.
    fn matters(&self) -> bool {
        self.answers.values().any(|by| {
            let steady = by.values().all(|a| a.len() == 1);
            steady && by.values().collect::<BTreeSet<_>>().len() > 1
        })
    }
}

fn hash(parts: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}

/// Origin, method and path of an endpoint.
type At = (String, Option<String>, String);

/// What is known of an endpoint.
#[derive(Default)]
struct Spot {
    works: bool,
    /// Whether it answers with pages.
    html: Option<bool>,
    /// It takes a password, so a 401 is an answer to what was sent.
    login: bool,
}

fn header<'a>(ex: &'a Exchange, name: &str) -> Option<&'a str> {
    ex.response_head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

/// Finds the endpoint a request went to: one the site names, or one that
/// answered before. A payload in the path does not make a new endpoint.
struct Paths<'a> {
    named: Vec<&'a Endpoint>,
    seen: BTreeMap<At, Endpoint>,
    known: HashMap<(String, String, String), Option<Endpoint>>,
}

impl<'a> Paths<'a> {
    fn new(map: &'a EndpointMap) -> Self {
        Self {
            named: map.with_use(&[]).into_iter().map(|(e, _)| e).collect(),
            seen: BTreeMap::new(),
            known: HashMap::new(),
        }
    }

    /// Takes the path of a request as an endpoint if it is a plain one.
    fn see(&mut self, ex: &Exchange, url: &Url) {
        let path = url.path();
        let plain = path == "/" || (!path.contains('%') && clean(path).is_some());
        if plain && ex.status.is_some_and(|s| s != 404) {
            let origin = url.origin().ascii_serialization();
            let at = (origin, Some(method(ex)), template(path));
            self.seen.entry(at).or_insert_with_key(|k| Endpoint {
                origin: k.0.clone(),
                method: k.1.clone(),
                path: k.2.clone(),
                params: BTreeSet::new(),
                source: String::new(),
            });
        }
    }

    fn of(&mut self, method: &str, url: &Url) -> Option<Endpoint> {
        let r = Requested::new(method, url.as_str())?;
        let key = (r.origin.clone(), r.method.clone(), r.path.clone());
        if let Some(e) = self.known.get(&key) {
            return e.clone();
        }
        let at = (r.origin.clone(), Some(r.method.clone()), template(&r.path));
        let found = naming(&self.named, &r)
            .or_else(|| self.seen.get(&at))
            .or_else(|| naming(&self.seen.values().collect::<Vec<_>>(), &r));
        let found = found.map(|e| Endpoint {
            method: Some(r.method.clone()),
            ..e.clone()
        });
        self.known.insert(key, found.clone());
        found
    }
}

fn method(ex: &Exchange) -> String {
    match ex.sent_method() {
        david_core::VISIT => "GET".into(),
        m => m.to_ascii_uppercase(),
    }
}

/// The values that stand where the endpoint's path has a hole.
fn in_path(e: &Endpoint, url: &Url) -> Vec<Input> {
    let at: Vec<&str> = url.path().split('/').filter(|s| !s.is_empty()).collect();
    let holes = inputs::holes(&e.path).into_iter();
    holes
        .map(|(n, name)| Input {
            place: Place::Path,
            name,
            value: at.get(n).map(|v| decode(v)).unwrap_or_default(),
        })
        .collect()
}

/// Whether the answer looks as if the value did what it was sent to do.
pub fn worked(class: &str, value: &str, ex: &Exchange) -> bool {
    static PRODUCT: LazyLock<Regex> = LazyLock::new(|| re(r"(\d{3,9})\s*\*\s*(\d{3,9})"));
    match class {
        "sqli" => database_error(ex).is_some(),
        "xss" => {
            header(ex, "content-type").is_some_and(|t| t.contains("html"))
                && value.contains('<')
                && ex.response_body.contains(value)
        }
        "ssti" | "rce" => PRODUCT.captures(value).is_some_and(|c| {
            let n = |i: usize| c[i].parse::<u64>().unwrap_or(0);
            ex.response_body.contains(&(n(1) * n(2)).to_string())
        }),
        "lfi" | "xxe" => SYSTEM_FILE.is_match(&ex.response_body),
        "open-redirect" => {
            let to = |t: &str| Url::parse(&ex.url).ok()?.join(t.trim()).ok();
            let host = |t: &str| Some(to(t)?.host_str()?.to_string());
            matches!(ex.status, Some(300..=399))
                && header(ex, "location")
                    .and_then(host)
                    .is_some_and(|h| host(value) == Some(h))
        }
        _ => false,
    }
}

static SYSTEM_FILE: LazyLock<Regex> =
    LazyLock::new(|| re(r"root:[^:\s]*:0:0:|(?i); for 16-bit app support"));

/// Whether the answer to a tag with a word of its own does not have that word.
fn not_shown(value: &str, ex: &Exchange) -> bool {
    let word = value
        .split(|c: char| !c.is_ascii_alphanumeric())
        .max_by_key(|w| w.len())
        .unwrap_or("");
    word.len() >= 6
        && word.bytes().any(|b| b.is_ascii_digit())
        && ex.status.is_some_and(|s| s < 400)
        && !ex.body_truncated
        && !ex.contains(word)
}

fn look(t: &mut Treats, i: &Input, ex: &Exchange) {
    let v = i.value.trim();
    static ID: LazyLock<Regex> = LazyLock::new(|| re(r"^[\w\-]+$"));
    static NAME: LazyLock<Regex> = LazyLock::new(|| re(r"^[\w\-/]+\.[a-zA-Z]{2,5}$"));
    let number = v.parse::<f64>().is_ok();
    // A bare number is an id in a path; elsewhere its name has to say so.
    t.id |=
        (!number || i.place == Place::Path) && ID.is_match(v) && template(v) == format!("/{HOLE}");
    t.url |= v.starts_with("http://") || v.starts_with("https://") || v.starts_with("//");
    t.file |= !number && NAME.is_match(v);
    t.text |= !number && v.len() >= 2 && !matches!(v, "true" | "false" | "null");
    let telling = !number && v.len() >= 4 && !matches!(v, "true" | "false" | "null");
    if telling {
        t.echoes |= ex.response_body.contains(v);
        t.redirects |= matches!(ex.status, Some(300..=399))
            && header(ex, "location").is_some_and(|l| l.contains(v) || decode(l).contains(v));
    }
}

/// Names that answers of the site contain without having been asked for.
fn said(ledger: &TrafficLedger, wanted: &BTreeSet<(String, String)>) -> HashSet<(String, String)> {
    let mut by_origin: HashMap<&str, HashSet<&str>> = HashMap::new();
    for (origin, name) in wanted {
        by_origin.entry(origin).or_default().insert(name);
    }
    let mut out = HashSet::new();
    ledger.each(|ex| {
        let Ok(url) = Url::parse(&ex.url) else { return };
        let origin = url.origin().ascii_serialization();
        let Some(open) = by_origin.get_mut(origin.as_str()) else {
            return;
        };
        if open.is_empty() {
            return;
        }
        let body = &ex.response_body[..ex.response_body.floor_char_boundary(READ)];
        let word = |c: char| !(c.is_alphanumeric() || c == '_' || c == '-');
        let hits: HashSet<&str> = body
            .split(word)
            .filter_map(|w| open.get(w).copied())
            .collect();
        for name in hits {
            if !ex.request_raw.contains(name) {
                open.remove(name);
                out.insert((origin.clone(), name.to_string()));
            }
        }
    });
    out
}

/// The last part of a nested name, as a page or script would write it.
fn leaf(name: &str) -> &str {
    let last = name.rsplit('.').next().unwrap_or(name);
    last.trim_end_matches("[]")
}

pub fn collect(
    ledger: &TrafficLedger,
    map: &EndpointMap,
    findings: &[Finding],
    scope: &Scope,
) -> Checklist {
    let usable = |ex: &Exchange| -> Option<Url> {
        let skip = ex.received.is_some() || ex.desync.is_some() || ex.is_raw();
        let url = Url::parse(&ex.url).ok()?;
        (!skip && url.host_str().is_some_and(|h| scope.allows(h))).then_some(url)
    };
    let mut paths = Paths::new(map);
    let mut by_page: HashSet<String> = HashSet::new();
    // Requests whose callback address something contacted.
    let mut contacted: HashSet<String> = HashSet::new();
    ledger.each(|ex| {
        if let Some(v) = &ex.visit {
            by_page.extend(v.requests.iter().cloned());
        }
        if let Some(r) = &ex.received {
            contacted.insert(r.request.clone());
        }
        if let Some(url) = usable(ex) {
            paths.see(ex, &url);
        }
    });
    let cited: HashSet<&str> = findings
        .iter()
        .flat_map(|f| f.request_ids.iter().map(String::as_str))
        .collect();
    let mut rows: BTreeMap<Key, Row> = BTreeMap::new();
    let mut spots: HashMap<At, Spot> = HashMap::new();
    let mut sent: HashMap<String, Vec<(Key, Input)>> = HashMap::new();
    let mut cut = false;

    ledger.each(|ex| {
        let Some(url) = usable(ex) else { return };
        let method = method(ex);
        if matches!(method.as_str(), "OPTIONS" | "TRACE") {
            return;
        }
        let Some(e) = paths.of(&method, &url) else {
            return;
        };
        let key = |i: &Input| -> Key {
            let (origin, method, path) = (e.origin.clone(), e.method.clone(), e.path.clone());
            (origin, method, path, i.place, i.name.clone())
        };
        let mut found = in_path(&e, &url);
        found.extend(inputs::of(ex, &url));
        found.retain(|i| !is_token(i));
        if cited.contains(ex.id.as_str()) {
            let about = found.iter().map(|i| (key(i), i.clone())).collect();
            sent.insert(ex.id.clone(), about);
        }
        // The page's own requests are recorded one by one.
        if ex.visit.is_some() {
            return;
        }
        let here: At = (e.origin.clone(), e.method.clone(), e.path.clone());
        let spot = spots.entry(here).or_default();
        let answered = unusable(ex).is_none();
        spot.login |= answered
            && ex.status != Some(404)
            && found
                .iter()
                .any(|i| words(&i.name).concat().contains("passw"));
        let refused = !answered
            || matches!(ex.status, Some(403 | 406))
            || (ex.status == Some(401) && !spot.login);
        if ex.status.is_some_and(|s| s < 400) {
            spot.works = true;
            let html = header(ex, "content-type").is_some_and(|t| t.contains("html"));
            spot.html = Some(html || spot.html == Some(true));
        }
        let host = url.host_str().unwrap_or_default();
        let who = ex.party();
        let got = (!refused).then(|| match url.query() {
            // A page that repeats its own address read nothing.
            Some(q) => hash((ex.status, ex.response_body.replace(q, ""))),
            None => hash((ex.status, &ex.response_body)),
        });
        for (n, i) in found.iter().enumerate() {
            let key = key(i);
            if rows.len() >= INPUTS_MAX && !rows.contains_key(&key) {
                cut = true;
                continue;
            }
            let row = rows.entry(key).or_default();
            row.named |= i.place == Place::Path
                || by_page.contains(&ex.id)
                || e.params.contains(&i.name)
                || e.params.contains(leaf(&i.name));
            if let Some(got) = got.filter(|_| !row.named) {
                let mut rest = DefaultHasher::new();
                (url.path(), who).hash(&mut rest);
                for (_, o) in found.iter().enumerate().filter(|(m, _)| *m != n) {
                    (&o.name, &o.value).hash(&mut rest);
                }
                let by = row.answers.entry(rest.finish()).or_default();
                by.entry(short(&i.value)).or_default().insert(got);
            }
            let mut classes = tests(i.place, &i.value, host);
            let callback = ex.callback.as_ref().is_some_and(|c| {
                i.value.contains(&c.url) || c.host.as_ref().is_some_and(|h| i.value.contains(h))
            });
            if callback {
                classes.insert("ssrf");
            }
            // Any link of another site is a test for a redirect as well.
            if classes.iter().all(|c| *c == "open-redirect") {
                let fine = ex.status.is_some_and(|s| s < 400);
                let plain = ex.probe.is_none() && ex.timed.is_none() && ex.callback.is_none();
                if answered && plain && row.base.as_ref().is_none_or(|(ok, _)| !ok && fine) {
                    row.base = Some((fine, ex.id.clone()));
                }
                look(&mut row.treats, i, ex);
                if row.normal.is_none() && !i.value.is_empty() && !is_secret(&i.name) {
                    row.normal = Some(short(&i.value));
                }
                if let Some(who) = who.filter(|_| answered && !is_secret(&i.name)) {
                    let by = row.asked_by.entry(short(&i.value)).or_default();
                    by.entry(who.to_string()).or_insert_with(|| ex.id.clone());
                }
            }
            for class in classes {
                let s = row.by_class.entry(class).or_default();
                *s.values.entry(short(&i.value)).or_default() |= !refused;
                s.requests.insert(ex.id.clone());
                s.sent_as
                    .insert(who.unwrap_or("a session set by hand").to_string());
                s.callback |= callback && !refused;
                let called = class == "ssrf" && contacted.contains(&ex.id);
                let shown = map.is_sign(&ex.id) || worked(class, &i.value, ex);
                s.not_shown |= class == "xss" && method == "GET" && not_shown(&i.value, ex);
                if s.sign.is_none() && (called || shown) {
                    s.sign = Some(ex.id.clone());
                }
            }
        }
    });

    from_map(&mut rows, map, &mut cut);
    let unsure: BTreeSet<(String, String)> = rows
        .iter()
        .filter(|(_, r)| !r.named)
        .map(|(k, _)| (k.0.clone(), leaf(&k.4).to_string()))
        .collect();
    let said = said(ledger, &unsure);

    let shown = from_findings(findings, &sent);
    let mut out = Checklist {
        cut,
        ..Checklist::default()
    };
    let nothing = Spot::default();
    for (key, row) in rows {
        let named =
            row.named || row.matters() || said.contains(&(key.0.clone(), leaf(&key.4).to_string()));
        let mut marks: BTreeMap<String, (State, &Finding)> = BTreeMap::new();
        for (class, state, f) in shown.get(&key).into_iter().flatten() {
            let mark = marks.entry(class.clone()).or_insert((*state, *f));
            if *state < mark.0 {
                *mark = (*state, *f);
            }
        }
        let (origin, method, path, place, name) = key;
        if !named && marks.is_empty() {
            out.guessed.push(format!(
                "{} {origin}{path} {name} ({place})",
                method.as_deref().unwrap_or("?")
            ));
            continue;
        }
        let there = spots
            .get(&(origin.clone(), method.clone(), path.clone()))
            .unwrap_or(&nothing);
        let treats = Treats {
            html: there.html,
            ..row.treats.clone()
        };
        let works = there.works || there.login;
        let fits = fitting(method.as_deref(), &path, (place, name.as_str()), &treats);
        let mut classes: BTreeSet<String> = fits.into_iter().map(str::to_string).collect();
        classes.extend(marks.keys().cloned());
        // Tried although nothing suggested it: worth telling if it was enough.
        classes.extend(row.by_class.iter().filter_map(|(class, s)| {
            let c = by_values(class, Some(s), works);
            (c.state == State::Tested || s.sign.is_some()).then(|| class.to_string())
        }));
        let checks = classes.into_iter().map(|class| {
            let mut c = match class.as_str() {
                "idor" => by_accounts(&row),
                _ => by_values(&class, row.by_class.get(class.as_str()), works),
            };
            if let Some((state, f)) = marks.get(&class) {
                c.state = *state;
                c.sign = false;
                c.note = Some(match state {
                    State::Found => f.title.clone(),
                    _ => format!("suspected, not confirmed: {}", f.title),
                });
            }
            (class, c)
        });
        let checks = checks.collect();
        out.inputs.push(Entry {
            method,
            url: format!("{origin}{path}"),
            place,
            name,
            normal: row.normal,
            checks,
            works,
            request: row.base.map(|(_, id)| id),
        });
    }
    out.inputs
        .sort_by(|a, b| (&a.url, &a.method).cmp(&(&b.url, &b.method)));
    out
}

fn short(v: &str) -> String {
    v.chars().take(100).collect()
}

/// Inputs the site's own code names and nobody has sent.
fn from_map(rows: &mut BTreeMap<Key, Row>, map: &EndpointMap, cut: &mut bool) {
    for (e, _) in map.with_use(&[]) {
        let same =
            |k: &Key| k.0 == e.origin && k.2 == e.path && (e.method.is_none() || k.1 == e.method);
        let known: BTreeSet<String> = rows
            .keys()
            .filter(|k| same(k))
            .flat_map(|k| k.4.split('.').chain([k.4.as_str()]))
            .map(|n| n.trim_end_matches("[]").to_string())
            .collect();
        let reads = e
            .method
            .as_deref()
            .is_none_or(|m| matches!(m, "GET" | "HEAD"));
        let place = if reads { Place::Query } else { Place::Body };
        let named = e.params.iter().map(|p| Input {
            place,
            name: inputs::tidy(p),
            value: String::new(),
        });
        // Any URL: only the names matter.
        let blank = Url::parse("http://base.invalid/").expect("valid URL");
        for i in in_path(e, &blank).into_iter().chain(named) {
            if known.contains(&i.name) || is_token(&i) {
                continue;
            }
            if rows.len() >= INPUTS_MAX {
                *cut = true;
                return;
            }
            let key = (
                e.origin.clone(),
                e.method.clone(),
                e.path.clone(),
                i.place,
                i.name,
            );
            rows.entry(key).or_default().named = true;
        }
    }
}

type Marks<'a> = HashMap<Key, Vec<(String, State, &'a Finding)>>;

/// The inputs that findings are about, by the requests they cite.
fn from_findings<'a>(
    findings: &'a [Finding],
    sent: &HashMap<String, Vec<(Key, Input)>>,
) -> Marks<'a> {
    let mut out = Marks::new();
    for f in findings {
        let class = match normalize_class(&f.vuln_type).as_deref() {
            Some("access-control") => "idor".to_string(),
            Some(c) => c.to_string(),
            None => continue,
        };
        let state = match f.verification {
            Verification::Verified if f.doubt.is_none() => State::Found,
            _ => State::Inconclusive,
        };
        for id in &f.request_ids {
            let Some(inputs) = sent.get(id.as_str()) else {
                continue;
            };
            let host = f.host.as_str();
            // A number in the body is the object only when the path names none.
            let by_path = inputs.iter().any(|(_, i)| i.place == Place::Path);
            let is_id = |i: &Input| {
                template(&i.value) == format!("/{HOLE}") && (!by_path || i.place == Place::Path)
            };
            let about: Vec<&(Key, Input)> = inputs
                .iter()
                .filter(|(_, i)| match class.as_str() {
                    "idor" => is_id(i),
                    c => tests(i.place, &i.value, host).contains(c),
                })
                .collect();
            let about = match (about.is_empty(), inputs.as_slice()) {
                // No other input can be meant, if the class is about one.
                (true, [one]) if BY_VALUE.contains(&class.as_str()) => vec![one],
                _ => about,
            };
            for (key, _) in about {
                let marks = out.entry(key.clone()).or_default();
                marks.push((class.clone(), state, f));
            }
        }
    }
    out
}

/// Classes that are about the value of one input.
const BY_VALUE: &[&str] = &[
    "sqli",
    "nosqli",
    "xss",
    "ssrf",
    "lfi",
    "rce",
    "ssti",
    "xxe",
    "open-redirect",
    "file-upload",
];

fn by_values(class: &str, sent: Option<&Sent>, works: bool) -> Check {
    let mut c = Check {
        state: State::Untested,
        sent: 0,
        tried: Vec::new(),
        requests: Vec::new(),
        sent_as: BTreeSet::new(),
        note: None,
        sign: false,
    };
    let Some(s) = sent else { return c };
    let answered = s.values.values().filter(|a| **a).count();
    c.sent = s.values.len();
    c.tried = s.values.keys().take(SHOWN).cloned().collect();
    c.requests = s.requests.iter().take(SHOWN).cloned().collect();
    c.sent_as = s.sent_as.clone();
    c.sign = s.sign.is_some();
    (c.state, c.note) = if let Some(id) = &s.sign {
        let why = format!("the answer to {id} looks as if it worked, but no finding was recorded");
        (State::Inconclusive, Some(why))
    } else if answered == 0 {
        let why = "every value was refused or got no answer";
        (State::Blocked, Some(why.into()))
    } else if !works {
        let why = "the endpoint never gave a normal answer, so the values may not have been read";
        (State::Inconclusive, Some(why.into()))
    } else if answered >= enough(class) && 2 * answered <= c.sent {
        let why = format!(
            "{} of {} values were refused, so a filter may stand in front",
            c.sent - answered,
            c.sent
        );
        (State::Inconclusive, Some(why))
    } else if answered >= enough(class) || (class == "ssrf" && s.callback) || s.not_shown {
        (State::Tested, None)
    } else {
        let why = format!(
            "{answered} answered value(s); {} count as a test",
            enough(class)
        );
        (State::Inconclusive, Some(why))
    };
    c
}

/// Whether two accounts asked for the same object.
fn by_accounts(row: &Row) -> Check {
    let accounts = |by: &BTreeMap<String, String>| by.keys().filter(|w| *w != "anonymous").count();
    let best = row
        .asked_by
        .iter()
        .filter(|(v, by)| !v.is_empty() && by.len() >= 2)
        .max_by_key(|(_, by)| (accounts(by), by.len()));
    let Some((value, by)) = best else {
        return by_values("idor", None, true);
    };
    let two = accounts(by) >= 2;
    Check {
        state: if two {
            State::Tested
        } else {
            State::Inconclusive
        },
        sent: 1,
        tried: vec![value.clone()],
        requests: by.values().take(SHOWN).cloned().collect(),
        sent_as: by.keys().cloned().collect(),
        sign: false,
        note: (!two).then(|| "compared with a visitor, not with a second account".into()),
    }
}

// ---------- what is worth testing next ----------

/// How much a class is worth when it is there.
fn weight(class: &str) -> u32 {
    match class {
        "rce" => 6,
        "sqli" | "ssti" | "ssrf" | "lfi" | "xxe" | "file-upload" => 5,
        "idor" | "nosqli" => 4,
        "xss" => 2,
        _ => 1,
    }
}

/// Classes from this weight on are asked about before a run ends.
const SERIOUS: u32 = 4;

/// An input with what is open on it, most valuable first.
pub struct Gap<'a> {
    pub input: &'a Entry,
    pub open: Vec<(&'a str, &'a Check)>,
}

impl Entry {
    fn host(&self) -> Option<String> {
        Some(Url::parse(&self.url).ok()?.host_str()?.to_string())
    }

    /// The endpoint's path, holes included.
    pub fn path(&self) -> &str {
        let after = self.url.split_once("://").map_or("", |(_, r)| r);
        after.find('/').map_or("/", |i| &after[i..])
    }
}

impl Gap<'_> {
    fn signs(&self) -> bool {
        self.open.iter().any(|(_, c)| c.sign)
    }

    fn serious(&self) -> bool {
        let never = |c: &Check| c.state == State::Untested;
        self.input.works
            && self
                .open
                .iter()
                .any(|(k, c)| weight(k) >= SERIOUS && never(c))
    }

    fn worth(&self) -> u32 {
        let best = self.open.iter().map(|(k, _)| weight(k)).max().unwrap_or(0);
        let e = self.input;
        let fresh = e.checks.values().all(|c| c.state == State::Untested);
        best + 100 * u32::from(self.signs()) + 10 * u32::from(e.works) + u32::from(fresh)
    }
}

/// The run's checklist as it stands.
pub fn of(run: &Run) -> Checklist {
    let map = run.endpoints.lock().expect("endpoints poisoned").clone();
    let findings = run.findings.lock().expect("findings poisoned").clone();
    collect(&run.ledger, &map, &findings, &run.scope)
}

/// What is open and no intent has dealt with, most valuable first.
pub fn gaps<'a>(run: &Run, list: &'a Checklist) -> Vec<Gap<'a>> {
    // One account's view alone cannot show access to another's data.
    let accounts = run.identities.names().len() >= 2;
    let g = run.graph.lock().expect("graph poisoned");
    let mut dealt: HashSet<String> = HashSet::new();
    for n in &g.nodes {
        // What was cut off is still to do.
        let lost = matches!(n.status, Some(IntentStatus::Failed | IntentStatus::Skipped));
        if let Some(t) = n.target.as_ref().filter(|_| !lost) {
            let t = Target {
                identity: None,
                ..t.clone()
            };
            dealt.extend(t.fingerprint());
        }
    }
    let taken = |e: &Entry, class: &str| {
        let host = e.host();
        let last = e.name.rsplit('/').next().unwrap_or("");
        let id = last.trim_matches(['{', '}']);
        [e.name.as_str(), leaf(&e.name), id].iter().any(|name| {
            let (host, name) = (host.as_deref(), Some(*name));
            let t = Target::new(Some(class), host, Some(e.path()), name, "");
            t.fingerprint().is_some_and(|f| dealt.contains(&f))
                || g.dead_ends.matching(&t).is_some()
        })
    };
    let mut out: Vec<Gap<'a>> = Vec::new();
    for e in &list.inputs {
        let open = |(class, c): &(&'a str, &'a Check)| {
            (c.sign || matches!(c.state, State::Untested | State::Blocked))
                && (accounts || *class != "idor")
                && !taken(e, class)
        };
        let all = e.checks.iter().map(|(k, c)| (k.as_str(), c));
        let mut open: Vec<_> = all.filter(open).collect();
        open.sort_by_key(|(k, c)| std::cmp::Reverse((c.sign, weight(k))));
        if !open.is_empty() {
            out.push(Gap { input: e, open });
        }
    }
    drop(g);
    // The same name on every page is one idea: the first few speak for it.
    out.sort_by_key(|g| std::cmp::Reverse(g.worth()));
    let mut seen: HashMap<&str, usize> = HashMap::new();
    let mut ranked: Vec<(bool, Gap<'a>)> = Vec::new();
    for g in out {
        let n = seen.entry(g.input.name.as_str()).or_default();
        *n += 1;
        ranked.push((*n > SAME_NAME && !g.signs(), g));
    }
    ranked.sort_by_key(|(often, _)| *often);
    ranked.into_iter().map(|(_, g)| g).collect()
}

/// Inputs of one name that rank by their worth alone.
const SAME_NAME: usize = 3;
/// Gaps shown to the planner each round.
const GAP_LINES: usize = 25;
/// Inputs one `list_inputs` call returns.
const LIST_LINES: usize = 150;

fn gap_line(g: &Gap<'_>) -> String {
    let open: Vec<String> = g
        .open
        .iter()
        .map(|(class, c)| match (&c.note, c.state) {
            (Some(note), _) if c.sign => format!("{class} ({note})"),
            (_, State::Blocked) => format!("{class} (blocked)"),
            _ => class.to_string(),
        })
        .collect();
    let e = g.input;
    let method = e.method.as_deref().unwrap_or("?");
    let base = match &e.request {
        Some(id) => format!(" [{id}]"),
        None => String::new(),
    };
    format!(
        "- {method} {} {} ({}){base}: {}",
        e.url,
        e.name,
        e.place,
        open.join(", ")
    )
}

/// The planner's block for a round.
pub fn for_planner(run: &Run) -> Option<String> {
    let list = of(run);
    let sum = list.summary()?;
    let gaps = gaps(run, &list);
    if gaps.is_empty() {
        return Some(format!("INPUTS. {sum}"));
    }
    let lines: Vec<String> = gaps.iter().take(GAP_LINES).map(gap_line).collect();
    let more = match gaps.len() - lines.len() {
        0 => String::new(),
        n => format!("\n{n} more; list_inputs shows them."),
    };
    let forms = match never_submitted(run, &gaps) {
        f if f.is_empty() => String::new(),
        f => format!(
            "\nNever submitted, so no test has a request to start from. Have a worker submit each \
             once with ordinary values, several in one intent:\n{}",
            run.boundary.wrap("forms of the target", &f.join("\n"))
        ),
    };
    Some(format!(
        "INPUTS. {sum}\nMost valuable gaps, each with a request that works and the classes that were \
         not tested on it:\n{}{more}{forms}",
        run.boundary.wrap("inputs of the target", &lines.join("\n"))
    ))
}

/// Calls shown that only the site's code names.
const FORM_LINES: usize = 12;

/// Calls with a body that the site's code names and nobody has made, with
/// their fields. A sweep cannot make them up.
fn never_submitted(run: &Run, gaps: &[Gap<'_>]) -> Vec<String> {
    if run.approver.policy() == crate::run::WritePolicy::Deny {
        return Vec::new();
    }
    let mut calls: Vec<(String, Vec<&str>)> = Vec::new();
    for e in gaps.iter().map(|g| g.input) {
        let Some(method) = e.method.as_deref() else {
            continue;
        };
        if e.request.is_some() || !matches!(method, "POST" | "PUT" | "PATCH") {
            continue;
        }
        let call = format!("{method} {}", e.url);
        match calls.iter_mut().find(|(c, _)| *c == call) {
            Some((_, names)) => names.push(&e.name),
            None => calls.push((call, vec![&e.name])),
        }
    }
    let more = calls.len().saturating_sub(FORM_LINES);
    let mut out: Vec<String> = calls
        .iter()
        .take(FORM_LINES)
        .map(|(call, names)| format!("- {call}: {}", names.join(", ")))
        .collect();
    if more > 0 {
        out.push(format!("{more} more; list_inputs shows them"));
    }
    out
}

/// What the run should not end without: at most two points, so that inputs
/// do not crowd out the rest.
pub fn open_work(run: &Run) -> Vec<String> {
    let list = of(run);
    let gaps = gaps(run, &list);
    let name = |g: &&Gap<'_>| {
        let e = g.input;
        format!(
            "{} of {} {}",
            e.name,
            e.method.as_deref().unwrap_or("?"),
            e.path()
        )
    };
    let examples = |of: &[&Gap<'_>]| of.iter().take(5).map(name).collect::<Vec<_>>().join("; ");
    let (signs, rest): (Vec<&Gap<'_>>, Vec<&Gap<'_>>) = gaps.iter().partition(|g| g.signs());
    let serious: Vec<&Gap<'_>> = rest.into_iter().filter(|g| g.serious()).collect();
    let mut out = Vec::new();
    if !signs.is_empty() {
        out.push(format!(
            "{} input(s) gave an answer that looks like a hit, and no finding or dead end says what \
             it was: {}",
            signs.len(),
            examples(&signs)
        ));
    }
    if !serious.is_empty() {
        out.push(format!(
            "{} input(s) of working endpoints were never tested for a serious class that fits them \
             (sweep_inputs tries most at once), such as {}",
            serious.len(),
            examples(&serious)
        ));
    }
    out
}

/// The `list_inputs` tool.
pub fn list(run: &Run, filter: Option<&str>, open_only: bool) -> String {
    let list = of(run);
    let want = filter.unwrap_or_default().trim().to_ascii_lowercase();
    let open = [State::Untested, State::Blocked, State::Inconclusive];
    let lines: Vec<String> = list
        .inputs
        .iter()
        .filter(|e| !open_only || e.checks.values().any(|c| open.contains(&c.state)))
        .map(|e| {
            let checks = e.checks.iter().map(|(k, c)| {
                let state = format!("{:?}", c.state).to_lowercase();
                match &c.note {
                    Some(n) => format!("{k} {state} ({n})"),
                    None => format!("{k} {state}"),
                }
            });
            let method = e.method.as_deref().unwrap_or("?");
            let base = e
                .request
                .as_deref()
                .map_or(String::new(), |r| format!(" [{r}]"));
            let checks: Vec<String> = checks.collect();
            format!(
                "{method} {} {} ({}){base}: {}",
                e.url,
                e.name,
                e.place,
                checks.join(", ")
            )
        })
        .filter(|l| l.to_ascii_lowercase().contains(&want))
        .collect();
    if lines.is_empty() {
        return format!("no input matches ({} known)", list.inputs.len());
    }
    let first = &lines[..lines.len().min(LIST_LINES)];
    let mut s = format!(
        "{} input(s), with a request that works in brackets. The state is worked out from the \
         recorded traffic.\n{}",
        lines.len(),
        run.boundary.wrap("inputs of the target", &first.join("\n"))
    );
    if lines.len() > first.len() {
        s.push_str(&format!(
            "\n{} more; give filter to narrow the list.",
            lines.len() - first.len()
        ));
    }
    s
}

// ---------- showing it ----------

impl Checklist {
    fn count(&self, state: State) -> usize {
        let checks = self.inputs.iter().flat_map(|e| e.checks.values());
        checks.filter(|c| c.state == state).count()
    }

    /// One line for the end of the answer, or `None` if there is no input.
    pub fn summary(&self) -> Option<String> {
        if self.inputs.is_empty() {
            return None;
        }
        let never = self
            .inputs
            .iter()
            .filter(|e| e.checks.values().all(|c| c.state == State::Untested))
            .count();
        let checks: usize = self.inputs.iter().map(|e| e.checks.len()).sum();
        Some(format!(
            "Inputs tested, by the recorded traffic: {} inputs, {checks} checks that fit them. \
             {} found something, {} were tested without a finding, {} are inconclusive, {} were \
             blocked and {} were not tested. {never} inputs were not tested for anything.",
            self.inputs.len(),
            self.count(State::Found),
            self.count(State::Tested),
            self.count(State::Inconclusive),
            self.count(State::Blocked),
            self.count(State::Untested),
        ))
    }

    /// `GET https://x/api/orders/{id} orders/{id} (path)`.
    fn title(e: &Entry) -> String {
        let method = e.method.as_deref().unwrap_or("?");
        format!("`{method} {}` **{}** ({})", e.url, e.name, e.place)
    }

    fn in_state<'a>(e: &'a Entry, states: &[State]) -> Vec<(&'a str, &'a Check)> {
        let all = e.checks.iter().map(|(k, c)| (k.as_str(), c));
        all.filter(|(_, c)| states.contains(&c.state)).collect()
    }

    /// The report's section.
    pub fn report(&self) -> Option<String> {
        let mut s = format!("{}\n\n", self.summary()?);
        s.push_str(
            "Tested means that several values of that kind were sent and answered. It does not \
             mean that the input is safe. The full list, with the values and request ids, is in \
             coverage.json.\n\n",
        );
        let mut by_class: BTreeMap<&str, [usize; 5]> = BTreeMap::new();
        for (class, c) in self.inputs.iter().flat_map(|e| &e.checks) {
            by_class.entry(class).or_default()[c.state as usize] += 1;
        }
        s.push_str("| Class | Found | Tested | Inconclusive | Blocked | Not tested |\n|---|---|---|---|---|---|\n");
        for (class, n) in by_class {
            let _ = writeln!(
                s,
                "| {class} | {} | {} | {} | {} | {} |",
                n[0], n[1], n[2], n[3], n[4]
            );
        }

        let mut open: Vec<(&Entry, Vec<(&str, &Check)>)> = self
            .inputs
            .iter()
            .map(|e| {
                (
                    e,
                    Self::in_state(e, &[State::Inconclusive, State::Blocked, State::Untested]),
                )
            })
            .filter(|(_, c)| !c.is_empty())
            .collect();
        // Inputs of working endpoints that nobody looked at come first.
        open.sort_by_key(|(e, c)| {
            (
                !e.works,
                c.len() < e.checks.len(),
                std::cmp::Reverse(c.len()),
            )
        });
        if !open.is_empty() {
            s.push_str("\n### Still open\n\n");
        }
        for (e, checks) in open.iter().take(LINES) {
            let list: Vec<String> = checks
                .iter()
                .map(|(class, c)| match c.state {
                    State::Blocked => format!("{class} (blocked)"),
                    State::Inconclusive => format!("{class} (inconclusive)"),
                    _ => class.to_string(),
                })
                .collect();
            let _ = writeln!(s, "- {}: {}", Self::title(e), list.join(", "));
        }
        if open.len() > LINES {
            let _ = writeln!(s, "- {} more in coverage.json", open.len() - LINES);
        }

        let done: Vec<_> = self
            .inputs
            .iter()
            .map(|e| (e, Self::in_state(e, &[State::Found, State::Tested])))
            .filter(|(_, c)| !c.is_empty())
            .collect();
        if !done.is_empty() {
            s.push_str("\n### Tested\n\n");
        }
        for (e, checks) in done.iter().take(LINES) {
            let list: Vec<String> = checks
                .iter()
                .map(|(class, c)| match c.state {
                    State::Found => format!("{class} (found)"),
                    _ if *class == "idor" => format!("{class} (two accounts)"),
                    _ => format!("{class} ({} values)", c.sent),
                })
                .collect();
            let _ = writeln!(s, "- {}: {}", Self::title(e), list.join(", "));
        }
        if done.len() > LINES {
            let _ = writeln!(s, "- {} more in coverage.json", done.len() - LINES);
        }
        if self.cut {
            let _ = writeln!(
                s,
                "\nThere were more than {INPUTS_MAX} inputs; the rest is not listed."
            );
        }
        Some(s)
    }
}

#[cfg(test)]
#[path = "coverage_tests.rs"]
mod tests;
