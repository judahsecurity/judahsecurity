//! The part of the target David has seen but not tested.
//!
//! Recorded answers name more of an application than anyone has asked for:
//! links, forms, paths in scripts, `robots.txt`, a sitemap, an OpenAPI file.
//! This list is kept from the ledger alone, so it does not depend on a worker
//! having thought of recording it. The planner sees what is open each round,
//! and `prove_goal` is refused once while something is (`planner.rs`).
//!
//! "Tested" is a low bar, on purpose the kind that code can check: an endpoint
//! was asked for, and each of its parameters was sent with two different
//! values. Below that bar nobody has tested it, whatever a summary says.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use david_core::dedup::normalize_endpoint;
use david_core::{Exchange, Scope, TrafficLedger};
use regex::Regex;
use serde_json::Value;

use crate::signals::{SCAN_MAX, hash, header, inputs, is_request, tidy};

/// Endpoints kept. A site with more has them in families that look alike.
const FOUND_MAX: usize = 2_000;
const PATH_MAX: usize = 200;

type Place = (String, String);

#[derive(Default)]
struct Found {
    /// The answer that named it first.
    request: String,
    /// Parameter -> whether it is only sent by a request that changes data.
    params: BTreeMap<String, bool>,
    /// Only named as the target of a request that changes data.
    writes: bool,
}

#[derive(Default)]
pub struct Surface {
    scanned: usize,
    found: BTreeMap<Place, Found>,
    /// Endpoints asked for, and whether any answer said that they exist.
    asked: HashMap<Place, bool>,
    /// Values sent, by endpoint and parameter.
    sent: HashMap<(Place, String), HashSet<u64>>,
}

/// What is left, for the planner and the report.
#[derive(Default)]
pub struct Open {
    pub lines: Vec<String>,
    /// Input points left out because this run may not change data.
    pub need_writes: usize,
    pub known: usize,
}

impl Open {
    pub fn list(&self, max: usize) -> String {
        let mut s: String = self
            .lines
            .iter()
            .take(max)
            .map(|l| format!("- {l}\n"))
            .collect();
        if self.lines.len() > max {
            s.push_str(&format!("- ... and {} more\n", self.lines.len() - max));
        }
        s
    }
}

impl Surface {
    /// Reads what was recorded since the last call.
    pub fn refresh(&mut self, ledger: &TrafficLedger, scope: &Scope) {
        let new = ledger.since(self.scanned);
        self.scanned += new.len();
        for ex in new.iter().filter(|e| is_request(e)) {
            self.read(ex, scope);
        }
    }

    fn read(&mut self, ex: &Exchange, scope: &Scope) {
        let (Some(status), Ok(url)) = (ex.status, url::Url::parse(&ex.url)) else {
            return;
        };
        let place = place(&url);
        let exists = !matches!(status, 404 | 410);
        *self.asked.entry(place.clone()).or_default() |= exists;
        for (name, value) in inputs(ex, &url) {
            let key = (place.clone(), name);
            self.sent.entry(key).or_default().insert(hash(&value));
        }
        for l in links(ex, status, &url) {
            let host = l.url.host_str().unwrap_or_default();
            if !scope.allows(host) || !worth_testing(&l.url) {
                continue;
            }
            let key = self::place(&l.url);
            if self.found.len() >= FOUND_MAX && !self.found.contains_key(&key) {
                continue;
            }
            let f = self.found.entry(key).or_insert_with(|| Found {
                request: ex.id.clone(),
                writes: true,
                ..Found::default()
            });
            f.writes &= l.writes;
            for p in l.params.into_iter().filter(|p| !is_token(p)) {
                let only_writes = f.params.entry(p).or_insert(true);
                *only_writes &= l.writes;
            }
        }
    }

    /// What nobody has tested, input points first.
    pub fn open(&self, may_write: bool) -> Open {
        let mut out = Open {
            known: self.found.len(),
            ..Open::default()
        };
        let (mut with_input, mut pages) = (Vec::new(), Vec::new());
        for (place, f) in &self.found {
            let asked = self.asked.get(place);
            if asked == Some(&false) {
                continue; // it does not exist
            }
            let allowed = |writes: bool| may_write || !writes;
            let values = |p: &String| self.sent.get(&(place.clone(), p.clone()));
            let missing: Vec<&String> = f
                .params
                .iter()
                .filter(|(p, _)| values(p).is_none_or(|v| v.len() < 2))
                .filter(|(_, writes)| {
                    let ok = allowed(**writes);
                    out.need_writes += usize::from(!ok);
                    ok
                })
                .map(|(p, _)| p)
                .collect();
            let name = format!("{}{}", place.0, tidy(&place.1));
            let seen = &f.request;
            if !missing.is_empty() {
                let list: Vec<String> = missing.iter().take(12).map(|p| tidy(p)).collect();
                with_input.push(format!(
                    "{name} (named in {seen}): never tried with two values: {}",
                    list.join(", ")
                ));
            } else if asked.is_none() && f.params.is_empty() {
                match allowed(f.writes) {
                    true => pages.push(format!("{name} (named in {seen}): never requested")),
                    false => out.need_writes += 1,
                }
            }
        }
        with_input.append(&mut pages);
        out.lines = with_input;
        out
    }
}

fn place(url: &url::Url) -> Place {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    // A placeholder in an API file ("{order}", ":order") stands for an id.
    static SLOT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)/(?:%7B[^/]*%7D|:[a-z]\w*)").expect("valid"));
    let path = SLOT.replace_all(url.path(), "/{id}");
    let path = normalize_endpoint(&path).unwrap_or_else(|| "/".into());
    (host, path)
}

/// Not files that hold no logic, nor links that would end a session.
fn worth_testing(url: &url::Url) -> bool {
    static SKIP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp[34]|webm)$|(?:log|sign)[-_]?(?:out|off)\b",
        )
        .expect("valid")
    });
    let path = url.path();
    matches!(url.scheme(), "http" | "https") && path.len() <= PATH_MAX && !SKIP.is_match(path)
}

/// Fields the application fills in to protect the form.
fn is_token(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "csrf",
        "xsrf",
        "authenticity_token",
        "__viewstate",
        "__eventvalidation",
    ]
    .iter()
    .any(|t| n.contains(t))
}

struct Link {
    url: url::Url,
    params: BTreeSet<String>,
    writes: bool,
}

fn link(base: &url::Url, raw: &str, writes: bool) -> Option<Link> {
    let raw = raw.trim().replace("&amp;", "&");
    if raw.is_empty() || raw.contains(['<', '>', '"', '\'', '\\', ' ', '`', '$', '\n']) {
        return None;
    }
    let url = base.join(&raw).ok()?;
    let params = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
    Some(Link {
        url,
        params,
        writes,
    })
}

/// Everything an answer names.
fn links(ex: &Exchange, status: u16, base: &url::Url) -> Vec<Link> {
    let mut out: Vec<Link> = header(&ex.response_head, "location")
        .and_then(|l| link(base, l, false))
        .into_iter()
        .collect();
    let kind = header(&ex.response_head, "content-type").unwrap_or_default();
    let kind = kind.to_ascii_lowercase();
    let is = |k: &str| kind.contains(k);
    if !(200..300).contains(&status) {
        return out;
    }
    let mut end = ex.response_body.len().min(SCAN_MAX * 4);
    while !ex.response_body.is_char_boundary(end) {
        end -= 1;
    }
    let body = &ex.response_body[..end];
    if is("json") || is("yaml") {
        out.extend(openapi(base, &ex.response_body));
        return out;
    }
    if base.path().ends_with("/robots.txt") {
        static RULE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?im)^\s*(?:dis)?allow:\s*(/[^\s*$?]*)").expect("valid"));
        out.extend(
            RULE.captures_iter(body)
                .filter_map(|c| link(base, &c[1], false)),
        );
        return out;
    }
    if is("xml") && !is("xhtml") {
        static LOC: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"<loc>\s*([^<]{1,500}?)\s*</loc>").expect("valid"));
        out.extend(
            LOC.captures_iter(body)
                .filter_map(|c| link(base, &c[1], false)),
        );
        return out;
    }
    let script = is("javascript") || base.path().ends_with(".js");
    if !script && !is("html") {
        return out;
    }
    static IN_SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"["'`](/[A-Za-z0-9_][A-Za-z0-9_\-./]{1,190}(?:\?[A-Za-z0-9_=&\-]{1,100})?)["'`]"#,
        )
        .expect("valid")
    });
    if script {
        // A script's paths are relative to the page, which shares its origin.
        out.extend(
            IN_SCRIPT
                .captures_iter(body)
                .filter_map(|c| link(base, &c[1], false)),
        );
        return out;
    }
    static FORM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<form\b([^>]*)>(.*?)(?:</form>|\z)").expect("valid"));
    static ATTR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)\b(action|method|name)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))"#)
            .expect("valid")
    });
    static FIELD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)<(?:input|select|textarea)\b[^>]*>").expect("valid"));
    static HREF: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)<(?:a|area|iframe|frame|link|script)\b[^>]*?\b(?:href|src)\s*=\s*["']([^"']{1,500})["']"#)
            .expect("valid")
    });
    static INLINE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<script\b[^>]*>(.*?)</script>").expect("valid"));
    let attr = |tag: &str, name: &str| {
        ATTR.captures_iter(tag)
            .find(|c| c[1].eq_ignore_ascii_case(name))
            .and_then(|c| c.get(2).or(c.get(3)).or(c.get(4)))
            .map(|m| m.as_str().to_string())
    };
    for c in FORM.captures_iter(body) {
        let writes = attr(&c[1], "method").is_some_and(|m| m.eq_ignore_ascii_case("post"));
        let action = attr(&c[1], "action").filter(|a| !a.trim().is_empty());
        let action = action.unwrap_or_else(|| base.path().to_string());
        if let Some(mut l) = link(base, &action, writes) {
            let fields = FIELD.find_iter(&c[2]);
            l.params
                .extend(fields.filter_map(|f| attr(f.as_str(), "name")));
            l.params.retain(|p| !p.is_empty() && p.len() <= 80);
            out.push(l);
        }
    }
    out.extend(
        HREF.captures_iter(body)
            .filter_map(|c| link(base, &c[1], false)),
    );
    for c in INLINE.captures_iter(body) {
        out.extend(
            IN_SCRIPT
                .captures_iter(&c[1])
                .filter_map(|c| link(base, &c[1], false)),
        );
    }
    out
}

/// The operations of an OpenAPI or Swagger file in JSON.
fn openapi(base: &url::Url, body: &str) -> Vec<Link> {
    let Ok(doc) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    let Some(paths) = doc["paths"].as_object() else {
        return Vec::new();
    };
    if doc.get("openapi").or(doc.get("swagger")).is_none() {
        return Vec::new();
    }
    let prefix = doc["basePath"]
        .as_str()
        .or(doc["servers"][0]["url"].as_str())
        .unwrap_or_default()
        .trim_end_matches('/');
    let mut out = Vec::new();
    for (path, item) in paths {
        let shared = item["parameters"].as_array();
        for (method, op) in item.as_object().into_iter().flatten() {
            let method = method.to_ascii_uppercase();
            if !["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].contains(&method.as_str()) {
                continue;
            }
            let writes = !matches!(method.as_str(), "GET" | "HEAD");
            let Some(mut l) = link(base, &format!("{prefix}{path}"), writes) else {
                continue;
            };
            let params = op["parameters"].as_array().into_iter().chain(shared);
            for p in params.flatten() {
                if matches!(p["in"].as_str(), Some("query" | "formData")) {
                    l.params.extend(p["name"].as_str().map(str::to_string));
                }
            }
            let content = op["requestBody"]["content"].as_object();
            for media in content.into_iter().flat_map(|c| c.values()) {
                let mut schema = &media["schema"];
                if let Some(r) = schema["$ref"].as_str().and_then(|r| r.strip_prefix('#')) {
                    schema = doc.pointer(r).unwrap_or(&Value::Null);
                }
                let fields = schema["properties"].as_object();
                l.params
                    .extend(fields.into_iter().flat_map(|f| f.keys().cloned()));
            }
            out.push(l);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(ledger: &TrafficLedger, req: &str, status: u16, kind: &str, body: &str) {
        let (method, rest) = req.split_once(' ').unwrap();
        let path = rest;
        let mut ex =
            crate::signals::tests::ex(&format!("https://app.test{path}"), status, "", body);
        ex.method = method.into();
        ex.response_head = format!("HTTP/1.1 {status}\ncontent-type: {kind}\n");
        ledger.record(ex);
    }

    fn open(ledger: &TrafficLedger, may_write: bool) -> Open {
        let mut s = Surface::default();
        s.refresh(ledger, &Scope::new(["app.test"], [""; 0]).unwrap());
        s.open(may_write)
    }

    const HOME: &str = r#"<a href="/catalog/product?productId=1&amp;x=2">p</a>
        <a href='/about'>a</a><a href="https://other.test/x">o</a><a href="/logout">bye</a>
        <link href="/s.css"><form action="/login" method=POST><input name="user">
        <input type=hidden name="csrf_token"></form>
        <form><input name='q'><select name="sort"></select></form>
        <script>fetch("/api/v1/stock?item=3"); var a = "/";</script>"#;

    #[test]
    fn what_an_answer_names_is_open_until_it_is_tried() {
        let l = TrafficLedger::new();
        exchange(&l, "GET /", 200, "text/html", HOME);
        let o = open(&l, false);
        let all = o.list(20);
        for want in [
            "app.test/catalog/product (named in r1): never tried with two values: productId, x",
            "app.test/ (named in r1): never tried with two values: q, sort",
            "app.test/api/v1/stock (named in r1): never tried with two values: item",
            "app.test/about (named in r1): never requested",
        ] {
            assert!(all.contains(want), "{want}\n{all}");
        }
        assert_eq!((o.lines.len(), o.need_writes), (4, 1), "{all}");
        assert!(
            open(&l, true)
                .list(9)
                .contains("/login (named in r1): never tried with two values: user\n")
        );

        exchange(&l, "GET /about", 404, "text/html", "");
        exchange(&l, "GET /?q=a&sort=b", 200, "text/html", "");
        exchange(&l, "GET /?q=b'&sort=b", 200, "text/html", "");
        for v in ["1", "2"] {
            exchange(
                &l,
                &format!("GET /api/v1/stock?item={v}"),
                200,
                "application/json",
                "{}",
            );
            exchange(
                &l,
                &format!("GET /catalog/product?productId={v}&x={v}"),
                200,
                "text/html",
                "",
            );
        }
        let left = open(&l, false);
        assert_eq!(left.lines.len(), 1, "{}", left.list(9));
        assert!(left.lines[0].ends_with("two values: sort"));
    }

    #[test]
    fn api_files_robots_and_sitemaps_are_read() {
        let l = TrafficLedger::new();
        let api = r##"{"openapi":"3.0.0","servers":[{"url":"/v2"}],"paths":{
            "/orders/{id}":{"parameters":[{"in":"query","name":"full"}],"get":{}},
            "/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/c/O"}}}}}}},
            "c":{"O":{"properties":{"sku":{}}}}}"##;
        exchange(&l, "GET /openapi.json", 200, "application/json", api);
        exchange(
            &l,
            "GET /robots.txt",
            200,
            "text/plain",
            "User-agent: *\nDisallow: /hidden\n",
        );
        exchange(
            &l,
            "GET /sitemap.xml",
            200,
            "text/xml",
            "<loc>https://app.test/map</loc>",
        );
        exchange(&l, "GET /old", 302, "text/html", HOME);
        let all = open(&l, true).list(20);
        for want in [
            "/v2/orders/{id} (named in r1): never tried with two values: full",
            "/v2/orders (named in r1): never tried with two values: sku",
            "/hidden (named in r2)",
            "/map (named in r3)",
        ] {
            assert!(all.contains(want), "{want}\n{all}");
        }
        assert!(!all.contains("/about"), "a redirect's body is not a page");
    }

    #[test]
    fn a_workers_own_guesses_are_not_surface() {
        let l = TrafficLedger::new();
        exchange(&l, "GET /?debug=1", 200, "text/html", "plain");
        exchange(&l, "GET /admin", 200, "text/html", "plain");
        assert_eq!(open(&l, true).lines.len(), 0);
    }
}
