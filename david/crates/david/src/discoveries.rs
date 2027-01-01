//! What a run found out about its hosts, for Judah's inventory: hosts that
//! answered, where they listen, endpoints, products, login pages, and other
//! host names they gave away.
//!
//! Read from recorded traffic and the endpoint map; nothing is sent. David
//! asks for many things that are not there, so what he only guessed is left
//! out: an endpoint has to be named by the site's own pages and scripts, or
//! answer unlike everything else on the host. Query values, ids in paths and
//! anything longer that looks like a token stay behind.
//!
//! The backend decides which organization this belongs to and checks every
//! host against the run's scope again.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::LazyLock;

use david_core::cve::{Product, Versions, compare};
use david_core::fingerprint::{Collector, Trust, template};
use david_core::login_form::asks_password;
use david_core::scope::normalize_host;
use david_core::{Exchange, Scope, TrafficLedger};
use regex::Regex;
use serde::Serialize;
use url::Url;

use crate::endpoints::{self, EndpointMap, HOLE, Requested, clean, naming};

const HOSTS: usize = 100;
const ENDPOINTS: usize = 1_000;
const PER_HOST: usize = 400;
const LOGINS: usize = 10;
const NAMES: usize = 100;
/// Bytes of an answer that are searched for host names.
const READ: usize = 256 * 1024;
/// So many paths with one and the same answer: the server says it to anything.
const SAME_ANSWER: usize = 3;
/// So many guessed paths refused alike: a rule in front refuses anything.
const SAME_REFUSAL: usize = 9;

#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Discoveries {
    pub hosts: Vec<Host>,
    /// Names under the same domains that nobody has contacted.
    pub named_hosts: Vec<String>,
}

#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Host {
    pub host: String,
    /// Scheme, host and port that answered.
    pub origins: BTreeSet<String>,
    pub technologies: Vec<Technology>,
    pub endpoints: Vec<Endpoint>,
    pub login_pages: Vec<String>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Technology {
    pub name: String,
    pub version: Option<String>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Endpoint {
    /// `None` if the site names the path without showing the call.
    pub method: Option<String>,
    pub url: String,
    pub params: BTreeSet<String>,
    /// What a visitor without an account got.
    pub status: Option<u16>,
}

impl Discoveries {
    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty() && self.named_hosts.is_empty()
    }
}

/// Ids and whatever may be a token or an address become `{id}`.
fn general(path: &str) -> String {
    let secret = |s: &str| {
        s.contains('@') || (s.len() >= 20 && s.bytes().any(|b| b.is_ascii_digit())) || s.len() > 60
    };
    let segs = template(path);
    let segs = segs.split('/').map(|s| if secret(s) { HOLE } else { s });
    segs.collect::<Vec<_>>().join("/")
}

/// The path of a request as an endpoint, or `None` if it is a file or a payload.
fn asked(path: &str) -> Option<String> {
    if path == "/" {
        return Some(path.into());
    }
    if path.contains('%') || path.contains("//") {
        return None;
    }
    clean(path).map(|(p, _)| general(&p))
}

/// One answer to a request that says something about the endpoint.
struct Answer {
    origin: String,
    method: String,
    path: String,
    status: u16,
    anonymous: bool,
    /// The endpoint of the site's own code that this is.
    named: Option<(Option<String>, String)>,
    same: u64,
}

fn answer(ex: &Exchange, status: u16, url: &Url, map: &[&endpoints::Endpoint]) -> Option<Answer> {
    // A test's own values are no part of the site.
    if ex.probe.is_some() || ex.timed.is_some() || ex.desync.is_some() {
        return None;
    }
    if matches!(ex.method.as_str(), "OPTIONS" | "HEAD" | "TRACE") {
        return None;
    }
    let path = asked(url.path())?;
    let r = Requested::new(&ex.method, &ex.url)?;
    let named = naming(map, &r).map(|e| (e.method.clone(), e.path.clone()));
    let mut h = DefaultHasher::new();
    if status < 400 {
        ex.response_body.replace(url.path(), "").hash(&mut h);
    }
    Some(Answer {
        origin: r.origin,
        method: r.method,
        path,
        status,
        anonymous: ex.party() == Some("anonymous"),
        named,
        same: h.finish(),
    })
}

/// Whether a path nobody named is really there.
fn is_there(a: &Answer, alike: &HashMap<(&str, u16, u64), BTreeSet<&str>>) -> bool {
    let paths = alike.get(&(a.origin.as_str(), a.status, a.same));
    let paths = paths.map_or(0, BTreeSet::len);
    match a.status {
        _ if a.path == "/" => a.status != 404,
        200..=399 => paths < SAME_ANSWER,
        401 | 403 | 405 => paths < SAME_REFUSAL,
        _ => false,
    }
}

/// Method and path of an endpoint: its parameters, and what a visitor got.
type Found = BTreeMap<(String, Option<String>, String), (BTreeSet<String>, Option<u16>)>;

fn endpoints(answers: &[Answer], map: &[&endpoints::Endpoint]) -> Found {
    let mut alike: HashMap<(&str, u16, u64), BTreeSet<&str>> = HashMap::new();
    for a in answers {
        if a.status < 400 || a.named.is_none() {
            let key = (a.origin.as_str(), a.status, a.same);
            alike.entry(key).or_default().insert(&a.path);
        }
    }
    let mut out = Found::new();
    // Paths the site names and that never gave anything but 404.
    let mut missing = BTreeSet::new();
    let mut there = BTreeSet::new();
    for a in answers {
        let path = match &a.named {
            Some((method, path)) => {
                let named = (a.origin.clone(), method.clone(), path.clone());
                if a.status == 404 {
                    missing.insert(named);
                    continue;
                }
                there.insert(named);
                general(path)
            }
            None if is_there(a, &alike) => a.path.clone(),
            None => continue,
        };
        let key = (a.origin.clone(), Some(a.method.clone()), path);
        let (_, status) = out.entry(key).or_default();
        if a.anonymous {
            *status = Some(status.map_or(a.status, |s| s.min(a.status)));
        }
    }
    for e in map {
        let id = (e.origin.clone(), e.method.clone(), e.path.clone());
        // An id David made up is often just not there.
        let gone = missing.contains(&id) && !there.contains(&id) && !e.path.contains(HOLE);
        let path = general(&e.path);
        let mut known = false;
        for ((origin, method, at), (params, _)) in &mut out {
            let same = *origin == e.origin && *at == path;
            if same && (e.method.is_none() || e.method == *method) {
                params.extend(e.params.iter().cloned());
                known = true;
            }
        }
        let told = [crate::inventory::SOURCE, crate::endpoints::REMEMBERED];
        if !known && !gone && !told.contains(&e.source.as_str()) {
            let key = (e.origin.clone(), e.method.clone(), path);
            out.entry(key)
                .or_default()
                .0
                .extend(e.params.iter().cloned());
        }
    }
    out
}

/// The product a sign stands for, by a name an inventory can use.
fn products(name: &str, shown_by: &str) -> Vec<String> {
    // The server's own words: only names that are known.
    if shown_by.split_once(": ").is_some_and(|(_, v)| v == name) || name.ends_with("...") {
        return name
            .split_whitespace()
            .filter_map(|t| Product::named(t.split('/').next()?))
            .map(|p| p.name.to_string())
            .collect();
    }
    let name = name.split(" (").next().unwrap_or(name);
    let vague = [" or ", "service", "debug", " with ", "development"];
    if vague.iter().any(|v| name.contains(v)) {
        return Vec::new();
    }
    vec![name.to_string()]
}

fn technologies(ledger: &TrafficLedger) -> BTreeMap<String, BTreeMap<String, Option<String>>> {
    let (mut signs, mut versions) = (Collector::default(), Versions::default());
    ledger.each(|ex| {
        signs.add(ex);
        versions.add(ex);
    });
    let mut out: BTreeMap<String, BTreeMap<String, Option<String>>> = BTreeMap::new();
    for s in versions.finish() {
        let host = out.entry(normalize_host(&s.host)).or_default();
        let known = host.entry(s.product.name.into()).or_default();
        // Of two versions the older one matters more.
        if known
            .as_ref()
            .is_none_or(|k| compare(&s.version, k).is_lt())
        {
            *known = Some(s.version);
        }
    }
    for (at, service) in signs.finish() {
        let host = Url::parse(&format!("http://{at}/"))
            .ok()
            .and_then(|u| u.host_str().map(normalize_host))
            .unwrap_or(at);
        let host = out.entry(host).or_default();
        for (name, sign) in service.products.iter().filter(|p| p.1.trust > Trust::Hint) {
            for name in products(name, &sign.shown_by) {
                host.entry(name).or_default();
            }
        }
    }
    out
}

/// Names in addresses of an answer that end in one of `parents`.
fn names(ex: &Exchange, parents: &BTreeSet<String>, out: &mut BTreeSet<String>) {
    static ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:/|\\/)(?:/|\\/)([a-z0-9](?:[a-z0-9-]*\.)+[a-z][a-z0-9-]+)")
            .expect("valid pattern")
    });
    let body = &ex.response_body[..ex.response_body.floor_char_boundary(READ)];
    for text in [ex.response_head.as_str(), body] {
        for m in ADDRESS.captures_iter(text) {
            let name = m[1].to_ascii_lowercase();
            let under = |p: &String| {
                name.strip_suffix(p.as_str())
                    .is_some_and(|r| r.ends_with('.'))
            };
            let fits = name.len() <= 200 && name.split('.').all(|l| !l.is_empty() && l.len() <= 63);
            // What was sent and came back says nothing about the site.
            if fits
                && out.len() < NAMES
                && parents.iter().any(under)
                && !out.contains(&name)
                && !ex.request_raw.to_ascii_lowercase().contains(&name)
            {
                out.insert(name);
            }
        }
    }
}

pub fn collect(ledger: &TrafficLedger, map: &EndpointMap, scope: &Scope) -> Discoveries {
    let mut hosts: BTreeMap<String, Host> = BTreeMap::new();
    let mut answers = Vec::new();
    let map: Vec<_> = map.with_use(&[]).into_iter().map(|(e, _)| e).collect();
    let mut forms = BTreeSet::new();
    ledger.each(|ex| {
        let (Some(status), None, None) = (ex.status, &ex.received, &ex.visit) else {
            return;
        };
        let Ok(url) = Url::parse(&ex.url) else { return };
        let Some(host) = url.host_str().map(normalize_host) else {
            return;
        };
        if ex.is_raw() || !scope.allows(&host) || hosts.len() >= HOSTS && !hosts.contains_key(&host)
        {
            return;
        }
        let h = hosts.entry(host.clone()).or_default();
        h.host = host;
        let origin = url.origin().ascii_serialization();
        h.origins.insert(origin.clone());
        let Some(a) = answer(ex, status, &url, &map) else {
            return;
        };
        // One page shown for every path is one login page.
        if status == 200
            && a.anonymous
            && ex.method == "GET"
            && h.login_pages.len() < LOGINS
            && asks_password(&ex.response_body)
            && forms.insert((origin.clone(), a.same))
        {
            h.login_pages.push(format!("{origin}{}", a.path));
        }
        answers.push(a);
    });

    for (host, found) in technologies(ledger) {
        if let Some(h) = hosts.get_mut(&host) {
            let all = found.into_iter();
            h.technologies = all
                .map(|(name, version)| Technology { name, version })
                .collect();
        }
    }

    // Those that answered first: the list is limited.
    let mut found: Vec<_> = endpoints(&answers, &map).into_iter().collect();
    let asked: BTreeSet<_> = answers.iter().map(|a| (&a.origin, &a.path)).collect();
    found.sort_by_key(|((origin, _, path), (_, status))| {
        (status.is_none(), !asked.contains(&(origin, path)))
    });
    let mut room = ENDPOINTS;
    for ((origin, method, path), (params, status)) in found {
        let host = Url::parse(&origin)
            .ok()
            .and_then(|u| u.host_str().map(normalize_host));
        // A host that never answered is only a name.
        let Some(h) = host.and_then(|h| hosts.get_mut(&h)) else {
            continue;
        };
        if room == 0 || h.endpoints.len() >= PER_HOST {
            continue;
        }
        room -= 1;
        h.endpoints.push(Endpoint {
            method,
            url: format!("{origin}{path}"),
            params,
            status,
        });
    }

    // The backend knows which domains are the organization's.
    let parents: BTreeSet<String> = hosts
        .keys()
        .filter(|h| h.parse::<std::net::IpAddr>().is_err())
        .filter_map(|h| {
            let (rest, end) = h.rsplit_once('.')?;
            Some(format!("{}.{end}", rest.rsplit('.').next()?))
        })
        .collect();
    let mut named = BTreeSet::new();
    if !parents.is_empty() {
        ledger.each(|ex| names(ex, &parents, &mut named));
    }
    named.retain(|n| !hosts.contains_key(n));
    Discoveries {
        hosts: hosts.into_values().collect(),
        named_hosts: named.into_iter().collect(),
    }
}

#[cfg(test)]
#[path = "discoveries_tests.rs"]
mod tests;
