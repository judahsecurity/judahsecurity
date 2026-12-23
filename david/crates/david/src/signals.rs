//! What recorded traffic shows without sending anything.
//!
//! Every exchange is read once after it is recorded, whoever made it: a
//! worker, a sandboxed tool or a page in the browser. Two kinds of result:
//!
//! - **Leads**: signs of a vulnerability class at one endpoint, such as a
//!   database error or input that comes back unescaped. The worker that caused
//!   one is told at once; the planner is shown those that no intent has taken
//!   up. A lead is never evidence.
//! - **Constant answers**: many paths, or many different requests to one
//!   endpoint, that all get the same answer. They tell a worker to stop, since
//!   a catch-all or block page answers whatever is asked.
//!
//! Everything here follows from the ledger, so nothing is saved for a resume.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::LazyLock;

use david_core::dedup::normalize_endpoint;
use david_core::{Exchange, ExplorationGraph, IntentStatus, NodeId, TrafficLedger};
use regex::{Regex, RegexSet};

/// Bytes of a body that are read.
pub const SCAN_MAX: usize = 128 * 1024;
/// Different paths with one answer before it counts as a catch-all.
const SAME_PATHS: usize = 5;
/// Different requests in a row to one endpoint, all answered the same.
const SAME_STREAK: usize = 8;
/// Shortest body that says something when it repeats: `[]` does not.
const SAME_MIN: usize = 12;
const NOTICES_MAX: usize = 6;
const LEADS_SHOWN: usize = 25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lead {
    pub class: &'static str,
    pub host: String,
    /// Path with ids collapsed.
    pub endpoint: String,
    pub parameter: Option<String>,
    pub what: &'static str,
    /// The first request that showed it.
    pub request: String,
}

impl Lead {
    fn line(&self) -> String {
        let param = self.parameter.as_deref().unwrap_or_default();
        let param = match param {
            "" => String::new(),
            p => format!(" parameter {}", tidy(p)),
        };
        format!(
            "{} at {}{}{param}: {} ({})",
            self.class,
            self.host,
            tidy(&self.endpoint),
            self.what,
            self.request
        )
    }

    /// Whether an intent or a dead end is about this already.
    fn taken(&self, g: &ExplorationGraph) -> bool {
        let same = |c: &Option<String>, v: &str| c.as_deref() == Some(v);
        let prefix = format!("{}|{}|{}|", self.class, self.host, self.endpoint);
        g.dead_ends
            .live()
            .any(|d| d.fingerprint.starts_with(&prefix))
            || g.nodes.iter().any(|n| {
                n.status.is_some_and(|s| s != IntentStatus::Skipped)
                    && n.target.as_ref().is_some_and(|t| {
                        same(&t.class, self.class)
                            && same(&t.host, &self.host)
                            && same(&t.endpoint, &self.endpoint)
                    })
            })
    }
}

/// Not an entry that stands for several requests, such as a browser visit.
pub fn is_request(ex: &Exchange) -> bool {
    !matches!(
        ex.method.as_str(),
        crate::browser::METHOD | crate::blind::METHOD | crate::race_proof::METHOD
    )
}

/// Text the target chose, kept to one short line.
pub fn tidy(s: &str) -> String {
    let one: String = s.chars().filter(|c| !c.is_control()).take(100).collect();
    one
}

#[derive(Default)]
struct Streak {
    answer: u64,
    requests: HashSet<u64>,
}

#[derive(Default)]
pub struct Signals {
    scanned: usize,
    leads: Vec<Lead>,
    /// (host, answer) -> endpoints that gave it.
    pages: HashMap<(String, u64), BTreeSet<String>>,
    streaks: HashMap<(Option<NodeId>, String), Streak>,
    /// Hosts that answer unknown paths alike, with the request that showed it.
    catch_all: BTreeMap<String, String>,
    notices: HashMap<NodeId, Vec<String>>,
}

impl Signals {
    /// Reads what was recorded since the last call.
    pub fn refresh(&mut self, ledger: &TrafficLedger) {
        let new = ledger.since(self.scanned);
        self.scanned += new.len();
        for ex in &new {
            self.read(ex);
        }
    }

    /// What `intent`'s own traffic showed since it was last asked.
    pub fn take(&mut self, intent: NodeId) -> Vec<String> {
        let mut all = self.notices.remove(&intent).unwrap_or_default();
        let more = all.len().saturating_sub(NOTICES_MAX);
        all.truncate(NOTICES_MAX);
        if more > 0 {
            all.push(format!("and {more} more, which the planner will see"));
        }
        all
    }

    /// Leads nobody has followed, newest last, then hosts with a catch-all.
    /// Empty if there are none.
    pub fn open(&self, g: &ExplorationGraph) -> String {
        let open: Vec<&Lead> = self.leads.iter().filter(|l| !l.taken(g)).collect();
        let hidden = open.len().saturating_sub(LEADS_SHOWN);
        let mut s = String::new();
        if hidden > 0 {
            s.push_str(&format!("({hidden} older ones left out)\n"));
        }
        for l in &open[hidden..] {
            s.push_str(&format!("- {}\n", l.line()));
        }
        for (host, id) in &self.catch_all {
            s.push_str(&format!(
                "- {host} gives one answer to many different paths ({id}), so an answer alone \
                 does not show that a path exists\n"
            ));
        }
        s
    }

    fn notice(&mut self, ex: &Exchange, text: String) {
        if let Some(n) = ex.intent {
            self.notices.entry(n).or_default().push(text);
        }
    }

    fn read(&mut self, ex: &Exchange) {
        let Some(status) = ex.status else { return };
        let Ok(url) = url::Url::parse(&ex.url) else {
            return;
        };
        if !is_request(ex) {
            return;
        }
        let endpoint = normalize_endpoint(&ex.url).unwrap_or_else(|| "/".into());
        let inputs = inputs(ex, &url);
        let body = clip(&ex.response_body);
        for (class, parameter, what) in leads(ex, &url, &inputs, body) {
            let l = Lead {
                class,
                host: ex.host.clone(),
                endpoint: endpoint.clone(),
                parameter,
                what,
                request: ex.id.clone(),
            };
            let known = self.leads.iter().any(|k| {
                (k.class, k.what, &k.host, &k.endpoint, &k.parameter)
                    == (l.class, l.what, &l.host, &l.endpoint, &l.parameter)
            });
            if !known {
                self.notice(ex, l.line());
                self.leads.push(l);
            }
        }
        self.compare(ex, status, &url, &endpoint, &inputs, body);
    }

    fn compare(
        &mut self,
        ex: &Exchange,
        status: u16,
        url: &url::Url,
        endpoint: &str,
        inputs: &[(String, String)],
        body: &str,
    ) {
        // Without what was asked, a page that repeats it is the same page.
        let mut text = body.replace(url.path(), "");
        for (_, v) in inputs.iter().filter(|(_, v)| v.len() >= 3) {
            text = text.replace(v.as_str(), "").replace(&escape(v), "");
        }
        if text.trim().len() < SAME_MIN {
            return;
        }

        // Only answers that look like a page or a block are misleading.
        if matches!(status, 200..=299 | 403) && ex.method == "GET" {
            static VARYING: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"[0-9a-fA-F-]{8,}|\d+").expect("valid"));
            let key = (
                ex.host.clone(),
                hash(&(status, VARYING.replace_all(&text, "#"))),
            );
            let paths = self.pages.entry(key).or_default();
            let grew = paths.insert(endpoint.to_string());
            if grew && paths.len() == SAME_PATHS && !self.catch_all.contains_key(&ex.host) {
                self.catch_all.insert(ex.host.clone(), ex.id.clone());
                self.notice(
                    ex,
                    format!(
                        "{SAME_PATHS} different paths on {} gave this same answer ({status}, {}): \
                         it is probably a catch-all or block page, not a sign that they exist",
                        ex.host, ex.id
                    ),
                );
            }
        }

        let key = (ex.intent, format!("{} {}{endpoint}", ex.method, ex.host));
        let answer = hash(&(status, &text));
        let streak = self.streaks.entry(key).or_default();
        if streak.answer != answer {
            *streak = Streak {
                answer,
                requests: HashSet::new(),
            };
        }
        let grew = streak.requests.insert(hash(&(&ex.url, &ex.request_raw)));
        let n = streak.requests.len();
        if grew && n.is_multiple_of(SAME_STREAK) {
            self.notice(
                ex,
                format!(
                    "{n} different requests in a row to {} {} gave the same answer ({status}). \
                     What you vary has no visible effect there: change the approach, or record \
                     the dead end",
                    ex.method,
                    tidy(endpoint)
                ),
            );
        }
    }
}

pub fn hash(v: &impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

fn clip(s: &str) -> &str {
    let mut end = s.len().min(SCAN_MAX);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Header of a recorded head, by lowercase name.
pub fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// The request's parameters: query, form body, and top-level JSON text.
pub fn inputs(ex: &Exchange, url: &url::Url) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let body = ex.request_raw.split_once("\n\n").map_or("", |(_, b)| b);
    if let Ok(serde_json::Value::Object(o)) = serde_json::from_str(body) {
        out.extend(
            o.into_iter()
                .filter_map(|(k, v)| Some((k, v.as_str()?.to_string()))),
        );
    } else if body.contains('=') && !body.contains(['\n', '<']) {
        out.extend(url::form_urlencoded::parse(body.as_bytes()).into_owned());
    }
    out
}

/// Error texts of database engines and drivers.
static DB_ERROR: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"You have an error in your SQL syntax",
        r"SQLSTATE\[\w+\]",
        r"(?i)unclosed quotation mark after the character string",
        r"ORA-\d{5}:",
        r"(?i)pg_query\(\)|PSQLException|syntax error at or near",
        r"(?i)sqlite3?[.:_ ](?:OperationalError|Exception|error)|SQLITE_ERROR",
        r"(?i)near \W{1,3}\w*\W{1,3}: syntax error",
        r"(?i)unterminated quoted string",
        r"MongoServerError|MongoError",
    ])
    .expect("valid patterns")
});

static TRACE: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"Traceback \(most recent call last\)",
        r"\bat [\w.$<>]+\([\w$]+\.(?:java|kt|scala):\d+\)",
        r"(?i)(?:fatal error|warning|notice)(?:</b>)?: .{1,300} in (?:<b>)?/\S+\.php",
        r"\bat [^\n]{1,200} in [A-Z]:\\[^\n]{1,200}:line \d+",
        r"\bat [^\n(]{1,120} \(/[^\n)]{1,200}\.js:\d+:\d+\)",
    ])
    .expect("valid patterns")
});

static SECRET: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bgh[pousr]_[A-Za-z0-9]{36}\b",
        r"\bsk_live_[A-Za-z0-9]{16,}\b",
        r"\bxox[abprs]-[A-Za-z0-9-]{20,}\b",
    ])
    .expect("valid patterns")
});

type Sign = (&'static str, Option<String>, &'static str);

fn leads(ex: &Exchange, url: &url::Url, inputs: &[(String, String)], body: &str) -> Vec<Sign> {
    let mut out: Vec<Sign> = Vec::new();
    let status = ex.status.unwrap_or_default();
    let kind = header(&ex.response_head, "content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    // Scripts and documentation quote error messages.
    let code = kind.contains("javascript") || kind.contains("css") || kind.contains("markdown");
    if !code && DB_ERROR.is_match(body) {
        out.push(("sqli", None, "the response holds a database error"));
    }
    if !code && TRACE.is_match(body) {
        out.push(("info-disclosure", None, "the response holds a stack trace"));
    }
    if SECRET.is_match(body) {
        let what = "the response holds what looks like a key or token; do not use or copy it";
        out.push(("info-disclosure", None, what));
    }
    if body.contains("<title>Index of /") || body.contains("<title>Directory listing for") {
        out.push(("info-disclosure", None, "the response lists a directory"));
    }

    let redirect = matches!(status, 300..=399)
        .then(|| header(&ex.response_head, "location"))
        .flatten();
    for (name, value) in inputs {
        let mut add = |class, what| out.push((class, Some(name.to_ascii_lowercase()), what));
        // An apostrophe is harmless in most places it can come back.
        let markup = value.contains(['<', '"']);
        let long = value.len() >= if markup { 4 } else { 6 };
        if kind.contains("html") && long && body.contains(value.as_str()) {
            if markup {
                add("xss", "its value comes back in the page unescaped");
            } else if !value.contains(' ') {
                add("xss", "its value comes back in the page");
            }
        }
        let absolute = ["http://", "https://", "//"]
            .iter()
            .any(|p| value.starts_with(p));
        if absolute && redirect.is_some_and(|to| to.starts_with(value.as_str())) {
            add(
                "open-redirect",
                "its value is where the response redirects to",
            );
        } else if absolute && redirect.is_none() && !value.starts_with("//") {
            add("ssrf", "it takes a URL");
        }
        let lower = name.to_ascii_lowercase();
        let names_file = ["file", "path", "template", "document", "include"];
        let looks_file = value.contains('.') || value.contains('/');
        if !absolute && looks_file && names_file.iter().any(|w| lower.contains(w)) {
            add("lfi", "it takes a file name");
        }
    }

    let origin = header(&ex.request_raw, "origin");
    let own = url.origin().ascii_serialization();
    if origin.is_some_and(|o| o != own)
        && header(&ex.response_head, "access-control-allow-origin") == origin
        && header(&ex.response_head, "access-control-allow-credentials") == Some("true")
    {
        let what = "it allows a foreign origin together with credentials";
        out.push(("cors", None, what));
    }

    // Only as an account: what everyone may read is not anyone's.
    let normal = normalize_endpoint(&ex.url).unwrap_or_default();
    if ex.identity.is_some() && status == 200 && normal.contains("{id}") {
        out.push((
            "idor",
            None,
            "it names an object by id, read as a test account",
        ));
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use chrono::Utc;
    use david_core::Target;

    pub fn ex(url: &str, status: u16, head: &str, body: &str) -> Exchange {
        let parsed = url::Url::parse(url).unwrap();
        Exchange {
            id: String::new(),
            intent: Some(1),
            method: "GET".into(),
            url: url.into(),
            host: parsed.host_str().unwrap().into(),
            request_raw: format!("GET {} HTTP/1.1\nhost: a.com\n\n", parsed.path()),
            status: Some(status),
            response_head: format!("HTTP/1.1 {status}\n{head}\n"),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: None,
            replay: None,
            at: Utc::now(),
        }
    }

    fn scan(all: Vec<Exchange>) -> Signals {
        let ledger = TrafficLedger::new();
        for e in all {
            ledger.record(e);
        }
        let mut s = Signals::default();
        s.refresh(&ledger);
        s
    }

    const HTML: &str = "content-type: text/html";

    #[test]
    fn each_sign_and_its_harmless_twin() {
        let one = |e: Exchange| -> Vec<(&str, String)> {
            let leads = scan(vec![e]).leads;
            let found = leads.into_iter();
            found
                .map(|l| (l.class, l.parameter.unwrap_or_default()))
                .collect()
        };
        let has = |e: Exchange, class: &str, p: &str| {
            assert_eq!(one(e), [(class, p.to_string())]);
        };
        let none = |e: Exchange| assert_eq!(one(e), []);

        let sql = "You have an error in your SQL syntax near";
        has(ex("http://a.com/i?id=1'", 500, HTML, sql), "sqli", "");
        none(ex(
            "http://a.com/a.js",
            200,
            "content-type: text/javascript",
            sql,
        ));

        let reflected = "http://a.com/s?q=%3Cb%3Ezz";
        has(ex(reflected, 200, HTML, "<p><b>zz</p> <b>zz1"), "xss", "q");
        none(ex(reflected, 200, HTML, "&lt;b&gt;zz"));
        none(ex(
            reflected,
            200,
            "content-type: application/json",
            "<b>zz",
        ));

        let go = "http://a.com/go?to=https://example.com/";
        has(
            ex(go, 302, "location: https://example.com/", ""),
            "open-redirect",
            "to",
        );
        none(ex(go, 302, "location: /home", ""));
        has(ex(go, 200, HTML, "ok"), "ssrf", "to");
        has(
            ex("http://a.com/d?file=a.pdf", 200, HTML, "x"),
            "lfi",
            "file",
        );

        let allow = "access-control-allow-origin: https://evil.example\n\
                     access-control-allow-credentials: true";
        let mut cors = ex("http://a.com/me", 200, allow, "{}");
        none(cors.clone());
        cors.request_raw = "GET /me HTTP/1.1\nOrigin: https://evil.example\n\n".into();
        has(cors, "cors", "");

        let mut order = ex("http://a.com/orders/17", 200, HTML, "x");
        none(order.clone());
        order.identity = Some("alice".into());
        has(order, "idor", "");
    }

    #[test]
    fn a_secret_is_named_but_never_shown() {
        let key = "AKIAABCDEFGHIJKLMNOP";
        let mut s = scan(vec![ex("http://a.com/.env", 200, "", &format!("k={key}"))]);
        let text = s.take(1).join("\n") + &s.open(&ExplorationGraph::new("g"));
        assert!(text.contains("looks like a key") && !text.contains(key));
    }

    #[test]
    fn a_lead_is_told_once_and_goes_when_taken_up() {
        let e = |id: u32| {
            let url = format!("http://a.com/item/{id}?q=1'");
            ex(&url, 500, HTML, "SQLSTATE[42000] error")
        };
        let mut s = scan(vec![e(1), e(2)]);
        assert_eq!(s.take(1).len(), 1);
        assert!(s.take(1).is_empty());
        let mut g = ExplorationGraph::new("g");
        assert!(s.open(&g).contains("sqli at a.com/item/{id}"));
        let n = g.add_intent(0, "t", "r", None).unwrap();
        let other = Target::new(Some("xss"), Some("a.com"), Some("/item/3"), None, "");
        g.set_target(n, other);
        assert!(!s.open(&g).is_empty());
        let same = Target::new(Some("sqli"), Some("a.com"), Some("/item/3"), None, "");
        g.set_target(n, same);
        assert!(s.open(&g).is_empty());
    }

    #[test]
    fn a_catch_all_is_seen_and_real_pages_are_not() {
        let paths = ["admin", "backup", "config", "debug", "env"];
        let page = |p: &str, body: String| ex(&format!("http://a.com/{p}"), 200, HTML, &body);
        // The page repeats the path and carries a changing token.
        let same = paths.iter().enumerate();
        let same = same.map(|(i, p)| page(p, format!("Welcome /{p} token 8f3a9c{i}1 shop")));
        let mut s = scan(same.collect());
        assert!(s.take(1)[0].contains("5 different paths"));
        assert!(s.open(&ExplorationGraph::new("g")).contains("one answer"));

        let real = paths
            .iter()
            .map(|p| page(p, format!("The {p} area of the shop")));
        assert!(scan(real.collect()).take(1).is_empty());
        let missing = paths.iter().map(|p| {
            let url = format!("http://a.com/{p}");
            ex(&url, 404, HTML, "This page was not found")
        });
        assert!(
            scan(missing.collect()).take(1).is_empty(),
            "a 404 misleads nobody"
        );
    }

    #[test]
    fn requests_that_change_nothing_are_pointed_out() {
        let ask = |v: usize, body: &str| {
            let url = format!("http://a.com/s?id={v}");
            ex(&url, 200, HTML, body)
        };
        let same: Vec<_> = (100..108).map(|i| ask(i, "No results for you")).collect();
        assert!(scan(same.clone()).take(1)[0].contains("8 different requests in a row"));
        let repeated = (0..20).map(|_| ask(1, "No results for you")).collect();
        assert!(scan(repeated).take(1).is_empty(), "one request, many times");
        let mut mixed = same;
        mixed[4] = ask(104, "One result for you");
        assert!(scan(mixed).take(1).is_empty());
    }
}
