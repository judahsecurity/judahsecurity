//! Published vulnerabilities (CVEs) of the products a target runs.
//!
//! This part has no network. It recognises products with their versions in
//! recorded traffic, reads the records of the US National Vulnerability
//! Database (NVD), and decides by comparing versions which ones apply.
//!
//! A version that matches is a lead and not a finding: the server can claim
//! any version, a Linux distribution fixes bugs without raising it, and the
//! feature with the bug may not be in use.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::evidence::Exchange;

const DESCRIPTION: usize = 1_500;
/// Bytes of a page and of a script that are searched for versions.
const PAGE: usize = 64 * 1024;
const BANNER: usize = 600;

// ---------- products ----------

/// A product whose versions can be read from traffic.
#[derive(Debug, PartialEq, Eq)]
pub struct Product {
    pub name: &'static str,
    /// How headers, pages, scripts and scanners write it, in lower case.
    names: &'static [&'static str],
    /// `vendor:product` in NVD.
    pub cpes: &'static [&'static str],
    /// Numbers a version needs before it says which release it is.
    parts: usize,
    /// A library that runs in the visitor's browser.
    pub script: bool,
}

const fn server(
    name: &'static str,
    names: &'static [&'static str],
    cpes: &'static [&'static str],
    parts: usize,
) -> Product {
    Product {
        name,
        names,
        cpes,
        parts,
        script: false,
    }
}

const fn script(
    name: &'static str,
    names: &'static [&'static str],
    cpes: &'static [&'static str],
) -> Product {
    Product {
        name,
        names,
        cpes,
        parts: 3,
        script: true,
    }
}

pub const PRODUCTS: &[Product] = &[
    server(
        "Apache httpd",
        &["apache", "apache httpd", "apache http server", "httpd"],
        &["apache:http_server"],
        3,
    ),
    server("nginx", &["nginx"], &["f5:nginx", "nginx:nginx"], 3),
    server("OpenResty", &["openresty"], &["openresty:openresty"], 3),
    server(
        "Apache Tomcat",
        &["apache tomcat", "tomcat"],
        &["apache:tomcat"],
        3,
    ),
    server(
        "Microsoft IIS",
        &[
            "microsoft-iis",
            "microsoft iis",
            "iis",
            "microsoft iis httpd",
        ],
        &[
            "microsoft:internet_information_services",
            "microsoft:internet_information_server",
        ],
        2,
    ),
    server("lighttpd", &["lighttpd"], &["lighttpd:lighttpd"], 3),
    server(
        "Jetty",
        &["jetty", "eclipse jetty"],
        &["eclipse:jetty", "mortbay:jetty"],
        3,
    ),
    server("PHP", &["php"], &["php:php"], 3),
    server("OpenSSL", &["openssl"], &["openssl:openssl"], 3),
    server("Werkzeug", &["werkzeug"], &["palletsprojects:werkzeug"], 3),
    server("Gunicorn", &["gunicorn"], &["gunicorn:gunicorn"], 3),
    server(
        "Tornado",
        &["tornadoserver", "tornado"],
        &["tornadoweb:tornado"],
        2,
    ),
    server("aiohttp", &["aiohttp"], &["aiohttp:aiohttp"], 3),
    server("Puma", &["puma"], &["puma:puma"], 3),
    server(
        "Phusion Passenger",
        &["phusion_passenger", "phusion passenger"],
        &["phusion:passenger"],
        3,
    ),
    server("WordPress", &["wordpress"], &["wordpress:wordpress"], 2),
    server("Drupal", &["drupal"], &["drupal:drupal"], 2),
    server("Joomla", &["joomla", "joomla!"], &["joomla:joomla\\!"], 3),
    server("TYPO3", &["typo3", "typo3 cms"], &["typo3:typo3"], 3),
    server("Jenkins", &["jenkins"], &["jenkins:jenkins"], 2),
    server("Grafana", &["grafana"], &["grafana:grafana"], 3),
    script(
        "jQuery",
        &["jquery", "jquery javascript library"],
        &["jquery:jquery"],
    ),
    script(
        "jQuery UI",
        &["jquery-ui", "jquery ui", "jqueryui"],
        &["jqueryui:jquery_ui", "jquery:jquery_ui"],
    ),
    script(
        "Bootstrap",
        &["bootstrap", "twitter-bootstrap"],
        &["getbootstrap:bootstrap"],
    ),
    script(
        "AngularJS",
        &["angularjs", "angular", "angular.js"],
        &["angularjs:angular.js", "angularjs:angularjs"],
    ),
    script("Lodash", &["lodash", "lodash.js"], &["lodash:lodash"]),
    script("Moment.js", &["moment", "moment.js"], &["momentjs:moment"]),
    script(
        "Handlebars",
        &["handlebars", "handlebars.js"],
        &["handlebarsjs:handlebars"],
    ),
    script("DOMPurify", &["dompurify"], &["cure53:dompurify"]),
    script("Axios", &["axios"], &["axios:axios"]),
    script(
        "Swagger UI",
        &["swagger-ui", "swagger-ui-dist", "swagger ui"],
        &["smartbear:swagger_ui"],
    ),
];

/// Letters and digits only, to compare names written in different ways.
fn plain(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

impl Product {
    /// By the name a scanner or a model gives it.
    pub fn named(name: &str) -> Option<&'static Product> {
        let want = plain(name);
        PRODUCTS
            .iter()
            .find(|p| plain(p.name) == want || p.names.iter().any(|n| plain(n) == want))
    }

    /// Whether a version says which release it is.
    pub fn precise(&self, version: &str) -> bool {
        let numbers = version
            .split('.')
            .take_while(|p| p.starts_with(|c: char| c.is_ascii_digit()))
            .count();
        // Angular from version 2 on is another product.
        numbers >= self.parts && (self.name != "AngularJS" || version.starts_with("1."))
    }
}

// ---------- versions ----------

#[derive(Debug, PartialEq, Eq)]
enum Part<'a> {
    Number(u64),
    Word(&'a str),
}

fn parts(v: &str) -> Vec<Part<'_>> {
    let mut out = Vec::new();
    for piece in v.split(|c: char| !c.is_ascii_alphanumeric()) {
        let mut rest = piece;
        while let Some(first) = rest.chars().next() {
            let digit = first.is_ascii_digit();
            let end = rest
                .find(|c: char| c.is_ascii_digit() != digit)
                .unwrap_or(rest.len());
            let (now, next) = rest.split_at(end);
            out.push(if digit {
                Part::Number(now.parse().unwrap_or(u64::MAX))
            } else {
                Part::Word(now)
            });
            // `9.0.0.M1` and `1.0b2`, unlike OpenSSL's `1.0.2m`.
            if let Some(Part::Word(w)) = out.last_mut()
                && next.starts_with(|c: char| c.is_ascii_digit())
            {
                match *w {
                    "m" | "M" => *w = "milestone",
                    "b" => *w = "beta",
                    _ => {}
                }
            }
            rest = next;
        }
    }
    out
}

/// `1.0-rc1` comes before `1.0`, but `1.1.1k` after `1.1.1`.
fn before_release(word: &str) -> bool {
    [
        "alpha",
        "beta",
        "rc",
        "milestone",
        "dev",
        "pre",
        "preview",
        "snapshot",
    ]
    .iter()
    .any(|w| word.eq_ignore_ascii_case(w))
}

/// Compares two versions by their numbers and letters.
pub fn compare(a: &str, b: &str) -> Ordering {
    let (a, b) = (parts(a), parts(b));
    // What a version that has ended counts as against one that goes on.
    let against_end = |p: &Part| match p {
        Part::Number(0) => Ordering::Equal,
        Part::Number(_) => Ordering::Greater,
        Part::Word(w) if before_release(w) => Ordering::Less,
        Part::Word(_) => Ordering::Greater,
    };
    for i in 0..a.len().max(b.len()) {
        let o = match (a.get(i), b.get(i)) {
            (Some(Part::Number(x)), Some(Part::Number(y))) => x.cmp(y),
            (Some(Part::Word(x)), Some(Part::Word(y))) => {
                match (before_release(x), before_release(y)) {
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    _ => x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase()),
                }
            }
            (Some(Part::Word(x)), Some(Part::Number(_))) if !before_release(x) => Ordering::Less,
            (Some(Part::Number(_)), Some(Part::Word(y))) if !before_release(y) => Ordering::Greater,
            (Some(Part::Word(_)), Some(Part::Number(_))) => Ordering::Less,
            (Some(Part::Number(_)), Some(Part::Word(_))) => Ordering::Greater,
            (Some(x), None) => against_end(x),
            (None, Some(y)) => against_end(y).reverse(),
            (None, None) => Ordering::Equal,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

// ---------- recognising ----------

/// A product and its version as something in the traffic showed them.
#[derive(Debug, Clone)]
pub struct Seen {
    pub product: &'static Product,
    pub version: String,
    pub host: String,
    pub shown_by: String,
    /// The request, such as `r4`.
    pub request: String,
    /// The answer names a Linux distribution, whose version numbers do not
    /// show which bugs are fixed.
    pub distribution: bool,
}

#[derive(Debug, Default)]
pub struct Versions(BTreeMap<(String, &'static str, String), Seen>);

/// The version at the start of `s`, such as `2.4.49` of `2.4.49 (Unix)`.
pub fn leading_version(s: &str) -> Option<&str> {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
        .unwrap_or(s.len())
        .min(30);
    let mut v = s.get(..end)?;
    // `3.4.1.min.js` and `3.4.1.js` in file names.
    for tail in [".js", ".css", ".min", ".slim", ".bundle", "-dist"] {
        v = v.split(tail).next().unwrap_or(v);
    }
    let v = v.trim_end_matches(['.', '-', '_']);
    v.starts_with(|c: char| c.is_ascii_digit()).then_some(v)
}

/// Versions written right after a product's name in lower-case text.
fn after_name(text: &str, script: bool) -> Vec<(&'static Product, String)> {
    let mut out = Vec::new();
    for p in PRODUCTS.iter().filter(|p| p.script == script) {
        for name in p.names {
            for (at, _) in text.match_indices(name) {
                // `react-bootstrap` is not Bootstrap.
                let joined = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
                if text[..at].ends_with(joined) {
                    continue;
                }
                let rest = &text[at + name.len()..];
                let version = [" - v", "/v", "@v", "-v", " v", "/", "@", "-", " "]
                    .iter()
                    .find_map(|sep| leading_version(rest.strip_prefix(sep)?));
                if let Some(v) = version.filter(|v| p.precise(v)) {
                    out.push((p, v.to_string()));
                }
            }
        }
    }
    out
}

/// Values of an attribute in lower-case HTML.
fn attribute<'a>(html: &'a str, name: &str) -> impl Iterator<Item = &'a str> {
    let open = format!("{name}=");
    let at: Vec<usize> = html
        .match_indices(&open)
        .map(|(i, _)| i + open.len())
        .collect();
    at.into_iter().filter_map(|i| {
        let rest = &html[i..];
        let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        rest[1..].split(quote).next()
    })
}

fn head(s: &str, max: usize) -> String {
    s[..s.floor_char_boundary(max)].to_ascii_lowercase()
}

impl Versions {
    pub fn add(&mut self, ex: &Exchange) {
        let Some(status) = ex.status else {
            return;
        };
        if ex.received.is_some() || ex.visit.is_some() {
            return;
        }
        let sent = ex.request_raw.to_ascii_lowercase();
        let mut found: Vec<(&'static Product, String, &str)> = Vec::new();
        let mut kind = String::new();
        let mut distribution = false;
        for line in ex.response_head.lines().skip(1) {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase());
            match k.as_str() {
                "server" | "x-powered-by" | "x-generator" => {
                    distribution |= [
                        "ubuntu", "debian", "centos", "red hat", "rhel", "fedora", "amazon",
                        "suse", "alpine",
                    ]
                    .iter()
                    .any(|d| v.contains(d));
                    found.extend(
                        after_name(&v, false)
                            .into_iter()
                            .map(|(p, v)| (p, v, "a header")),
                    );
                }
                "x-jenkins" => {
                    if let (Some(p), Some(v)) = (Product::named("jenkins"), leading_version(&v)) {
                        found.push((p, v.to_string(), "a header"));
                    }
                }
                "content-type" => kind = v,
                _ => {}
            }
        }
        if kind.contains("html") {
            let page = head(&ex.response_body, PAGE);
            for tag in page.split("<meta").skip(1) {
                let tag = tag.split('>').next().unwrap_or("");
                if attribute(tag, "name").any(|n| n == "generator") {
                    for c in attribute(tag, "content") {
                        let by = "the page's generator tag";
                        found.extend(after_name(c, false).into_iter().map(|(p, v)| (p, v, by)));
                    }
                }
            }
            for url in attribute(&page, "src").chain(attribute(&page, "href")) {
                let by = "a script the page loads";
                found.extend(after_name(url, true).into_iter().map(|(p, v)| (p, v, by)));
            }
            // Tomcat signs its error pages.
            if status >= 400 {
                let own = after_name(&page, false);
                let own = own.into_iter().filter(|(p, _)| p.name == "Apache Tomcat");
                found.extend(own.map(|(p, v)| (p, v, "the error page")));
            }
        } else if kind.contains("javascript") && status == 200 {
            let banner = head(&ex.response_body, BANNER);
            let first = after_name(&banner, true).into_iter().next();
            found.extend(first.map(|(p, v)| (p, v, "the script's own header")));
        }
        for (product, version, by) in found {
            // What was sent and came back says nothing about the server.
            if kind.contains("html") && by != "a header" && sent.contains(&version) {
                continue;
            }
            let key = (ex.host.clone(), product.name, version.clone());
            self.0.entry(key).or_insert_with(|| Seen {
                product,
                version,
                host: ex.host.clone(),
                shown_by: by.into(),
                request: ex.id.clone(),
                distribution: distribution && by == "a header",
            });
        }
    }

    pub fn finish(self) -> Vec<Seen> {
        self.0.into_values().collect()
    }
}

// ---------- NVD records ----------

/// Versions of one product that a CVE is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Affected {
    /// `vendor:product`
    pub cpe: String,
    /// One version, with its update such as `rc1`. Otherwise the bounds count.
    exact: Option<String>,
    from: Option<(String, bool)>,
    to: Option<(String, bool)>,
    /// What else has to be there, such as an operating system.
    pub with: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Cve {
    pub id: String,
    pub description: String,
    pub score: Option<f64>,
    pub vector: String,
    pub cwes: BTreeSet<String>,
    /// In CISA's catalog of vulnerabilities exploited in attacks.
    pub exploited: bool,
    /// A reference is marked as an exploit.
    pub public_exploit: bool,
    pub references: Vec<String>,
    pub affected: Vec<Affected>,
}

fn split_cpe(s: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut escaped = false;
    for c in s.chars() {
        if c == ':' && !escaped {
            out.push(String::new());
        } else {
            out.last_mut().expect("never empty").push(c);
        }
        escaped = c == '\\' && !escaped;
    }
    out
}

impl Affected {
    fn read(m: &Value) -> Option<Self> {
        let c = split_cpe(m["criteria"].as_str()?);
        let (vendor, product, version) = (c.get(3)?, c.get(4)?, c.get(5)?);
        let bound = |with: &str, without: &str| {
            let get = |k: &str| m[k].as_str().map(str::to_string);
            get(with)
                .map(|v| (v, true))
                .or_else(|| get(without).map(|v| (v, false)))
        };
        let update = c.get(6).filter(|u| !matches!(u.as_str(), "*" | "-" | ""));
        Some(Self {
            cpe: format!("{vendor}:{product}"),
            exact: (version != "*").then(|| match update {
                Some(u) => format!("{version}-{u}"),
                None => version.clone(),
            }),
            from: bound("versionStartIncluding", "versionStartExcluding"),
            to: bound("versionEndIncluding", "versionEndExcluding"),
            with: BTreeSet::new(),
        })
    }

    pub fn covers(&self, version: &str) -> bool {
        if let Some(e) = &self.exact {
            // `-` stands for a record without a version.
            return e != "-" && compare(version, e) == Ordering::Equal;
        }
        // Without any bound a record is about a product of unknown versions.
        if self.from.is_none() && self.to.is_none() {
            return false;
        }
        let after = self.from.as_ref().is_none_or(|(v, with)| {
            let o = compare(version, v);
            o == Ordering::Greater || (*with && o == Ordering::Equal)
        });
        let before = self.to.as_ref().is_none_or(|(v, with)| {
            let o = compare(version, v);
            o == Ordering::Less || (*with && o == Ordering::Equal)
        });
        after && before
    }

    /// `2.4.0 up to 2.4.50`
    pub fn versions(&self) -> String {
        if let Some(e) = &self.exact {
            return if e == "-" {
                "no version given".into()
            } else {
                e.clone()
            };
        }
        match (&self.from, &self.to) {
            (None, None) => "all versions".into(),
            (from, to) => {
                let from = from
                    .as_ref()
                    .map(|(v, with)| format!("{}{v}", if *with { "from " } else { "after " }));
                let to = to
                    .as_ref()
                    .map(|(v, with)| format!("{}{v}", if *with { "up to " } else { "before " }));
                [from, to]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        }
    }
}

/// Part of a CVSS vector, such as `N` for `AV`.
fn metric<'a>(vector: &'a str, name: &str) -> Option<&'a str> {
    vector
        .split('/')
        .find_map(|p| p.split_once(':').filter(|(k, _)| *k == name))
        .map(|(_, v)| v)
}

impl Cve {
    /// One entry of an NVD answer. `None` if it was rejected or has no id.
    pub fn read(entry: &Value) -> Option<Self> {
        let c = &entry["cve"];
        let id = c["id"].as_str().filter(|i| is_cve_id(i))?;
        if c["vulnStatus"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("rejected"))
        {
            return None;
        }
        let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
        let english = |v: &Value| {
            list(v)
                .iter()
                .find(|d| d["lang"] == "en")
                .and_then(|d| d["value"].as_str().map(str::to_string))
        };
        let text = english(&c["descriptions"]).unwrap_or_default();
        let words: Vec<&str> = text.split_whitespace().collect();
        let metric_of = |k: &str| {
            let rows = list(&c["metrics"][k]);
            let primary = rows.iter().find(|r| r["type"] == "Primary");
            primary
                .or(rows.first())
                .map(|r| r["cvssData"].clone())
                .filter(|d| d["baseScore"].is_number())
        };
        let cvss = [
            "cvssMetricV31",
            "cvssMetricV30",
            "cvssMetricV40",
            "cvssMetricV2",
        ]
        .into_iter()
        .find_map(metric_of)
        .unwrap_or(Value::Null);
        let refs = list(&c["references"]);
        let marked = |r: &Value| list(&r["tags"]).iter().any(|t| t == "Exploit");
        let mut affected = Vec::new();
        for config in list(&c["configurations"]) {
            let nodes: Vec<Vec<Value>> = list(&config["nodes"])
                .iter()
                .map(|n| list(&n["cpeMatch"]))
                .collect();
            let all = config["operator"] == "AND";
            for (i, node) in nodes.iter().enumerate() {
                let with: BTreeSet<String> = nodes
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| all && *j != i)
                    .flat_map(|(_, other)| other.iter().filter_map(Affected::read))
                    .map(|a| a.cpe.split_once(':').map_or("", |x| x.1).replace('_', " "))
                    .take(4)
                    .collect();
                for m in node.iter().filter(|m| m["vulnerable"] == true) {
                    affected.extend(Affected::read(m).map(|a| Affected {
                        with: with.clone(),
                        ..a
                    }));
                }
            }
        }
        Some(Self {
            id: id.into(),
            description: words.join(" ").chars().take(DESCRIPTION).collect(),
            score: cvss["baseScore"].as_f64(),
            vector: cvss["vectorString"].as_str().unwrap_or("").into(),
            cwes: list(&c["weaknesses"])
                .iter()
                .flat_map(|w| list(&w["description"]))
                .filter_map(|d| d["value"].as_str().map(str::to_string))
                .filter(|w| w.starts_with("CWE-"))
                .collect(),
            exploited: c["cisaExploitAdd"].is_string(),
            public_exploit: refs.iter().any(marked),
            references: {
                let mut refs = refs;
                refs.sort_by_key(|r| !marked(r));
                refs.iter()
                    .filter_map(|r| r["url"].as_str().map(str::to_string))
                    .take(8)
                    .collect()
            },
            affected,
        })
    }

    /// The entry that covers this version of one of these products.
    pub fn applies(&self, cpes: &[String], version: &str) -> Option<&Affected> {
        let fits = |a: &&Affected| cpes.contains(&a.cpe) && a.covers(version);
        // One that needs nothing else says more.
        let found = || self.affected.iter().filter(fits);
        found().find(|a| a.with.is_empty()).or(found().next())
    }

    pub fn over_network(&self) -> bool {
        metric(&self.vector, "AV") == Some("N")
    }

    /// It only stops the service, which David never tries.
    pub fn only_stops(&self) -> bool {
        let none =
            |a: &str, b: &str| metric(&self.vector, a).or(metric(&self.vector, b)) == Some("N");
        none("C", "VC") && none("I", "VI")
    }

    /// Worth an intent of its own if the version is right.
    pub fn notable(&self) -> bool {
        !self.only_stops()
            && (self.exploited || (self.over_network() && self.score.is_some_and(|s| s >= 7.0)))
    }

    /// Orders the ones to look at first to the front.
    pub fn rank(&self) -> impl Ord + use<> {
        let score = (self.score.unwrap_or(0.0) * 10.0) as i64;
        std::cmp::Reverse((
            self.notable(),
            self.exploited,
            self.over_network(),
            score,
            self.public_exploit,
        ))
    }
}

/// `CVE-2021-41773`
pub fn is_cve_id(s: &str) -> bool {
    let mut p = s.split('-');
    let digits = |x: Option<&str>, from: usize, to: usize| {
        x.is_some_and(|x| (from..=to).contains(&x.len()) && x.bytes().all(|b| b.is_ascii_digit()))
    };
    p.next() == Some("CVE")
        && digits(p.next(), 4, 4)
        && digits(p.next(), 4, 9)
        && p.next().is_none()
}

#[cfg(test)]
#[path = "cve_tests.rs"]
mod tests;
