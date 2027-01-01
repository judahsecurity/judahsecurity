//! Memory across runs: Judah's graph of each asset, shared with the
//! platform's own agent.
//!
//! In service mode the backend sends what is known of the hosts in scope when
//! it starts a run. The planner and the workers see it as leads: it may be out
//! of date, so it is never evidence and an old dead end refuses nothing. While
//! the run goes on, `memory` events carry back what it learned: endpoints,
//! the status each account got, what was tested and with what outcome.
//!
//! What goes back holds no values: paths with their ids taken out, parameter
//! names and statuses. Paths a payload was put in, and paths nothing answers
//! on, are left out.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use david_core::dedup::{normalize_class, normalize_endpoint};
use david_core::{Exchange, NodeId, Verification};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::endpoints::{Found, HOLE, REMEMBERED};
use crate::inputs::Place;
use crate::run::Run;

/// What Judah knows about one host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HostMemory {
    pub host: String,
    pub endpoints: Vec<KnownEndpoint>,
    pub tests: Vec<PastTest>,
    pub facts: Vec<String>,
    pub findings: Vec<PastFinding>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct KnownEndpoint {
    pub method: Option<String>,
    pub path: String,
    pub parameters: Vec<String>,
    /// Account -> the last status it got.
    pub statuses: BTreeMap<String, u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PastTest {
    pub method: String,
    pub path: String,
    pub test: String,
    pub parameter: String,
    pub outcome: String,
    pub identity: String,
    pub at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PastFinding {
    pub title: String,
    pub severity: String,
    pub status: String,
    pub endpoint: String,
}

/// A run's memory: what it was given, and what it has reported.
#[derive(Default)]
pub struct Memory {
    pub known: Vec<HostMemory>,
    /// Entries as last reported, to send only what changed.
    reported: Mutex<BTreeMap<String, String>>,
}

impl Memory {
    pub fn new(known: Vec<HostMemory>) -> Self {
        Self {
            known,
            ..Self::default()
        }
    }
}

/// Lines shown to the planner each round.
const ENDPOINTS_SHOWN: usize = 60;
const TESTS_SHOWN: usize = 40;
const FACTS_SHOWN: usize = 12;
const FINDINGS_SHOWN: usize = 20;
/// Longest line; the text comes from targets.
const LINE_MAX: usize = 300;
/// Endpoints reported per host.
const NODES_MAX: usize = 1_500;

fn cut(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    s.chars().take(LINE_MAX).collect()
}

fn test_line(host: &str, t: &PastTest) -> String {
    let on = match t.parameter.as_str() {
        "" | "endpoint" => String::new(),
        p => format!(" parameter {p}"),
    };
    let who = match t.identity.as_str() {
        "" => String::new(),
        w => format!(" as {w}"),
    };
    let day = t.at.get(..10).unwrap_or("date unknown");
    cut(&format!(
        "- {} on {} {host}{}{on}{who}: {} ({day})",
        t.test, t.method, t.path, t.outcome
    ))
}

/// Puts remembered endpoints on the endpoint map once a host has answered: the
/// graph does not say which scheme and port it is served on.
fn place(run: &Run) {
    for h in &run.memory.known {
        let mut base: Option<url::Url> = None;
        run.ledger.each(|e| {
            if base.is_none() && e.status.is_some() && e.received.is_none() && e.host == h.host {
                base = url::Url::parse(&e.url).ok();
            }
        });
        let Some(base) = base else { continue };
        let found = h.endpoints.iter().filter_map(|e| {
            let method = e.method.as_ref().map(|m| m.to_ascii_uppercase());
            let named = |m: &String| !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase());
            // A path and never the address of another host.
            let here = e.path.starts_with('/') && !e.path.starts_with("//");
            (here && method.as_ref().is_none_or(named)).then(|| Found {
                method,
                url: e.path.clone(),
                params: e.parameters.iter().cloned().collect(),
            })
        });
        run.endpoints.lock().expect("endpoints poisoned").add_from(
            &base,
            found.collect(),
            |_| false,
            REMEMBERED,
        );
    }
}

/// What the planner sees of earlier runs. Endpoints of a host that answered
/// are on the endpoint map instead.
pub fn for_planner(run: &Run) -> Option<String> {
    if run.memory.known.is_empty() {
        return None;
    }
    place(run);
    let placed: BTreeSet<String> = run
        .ledger
        .map(|e| e.status.map(|_| e.host.clone()))
        .into_iter()
        .flatten()
        .collect();
    let mut s = String::new();
    let mut part = |title: &str, all: Vec<String>, most: usize| {
        if all.is_empty() {
            return;
        }
        s.push_str(&format!(
            "{title}:\n{}\n",
            all[..all.len().min(most)].join("\n")
        ));
        if all.len() > most {
            s.push_str(&format!("... {} more\n", all.len() - most));
        }
    };
    let known = &run.memory.known;
    part(
        "Tests done",
        known
            .iter()
            .flat_map(|h| h.tests.iter().map(|t| test_line(&h.host, t)))
            .collect(),
        TESTS_SHOWN,
    );
    part(
        "Findings already on file",
        known
            .iter()
            .flat_map(|h| {
                h.findings.iter().map(|f| {
                    cut(&format!(
                        "- [{}, {}] {} on {}{}",
                        f.severity, f.status, f.title, h.host, f.endpoint
                    ))
                })
            })
            .collect(),
        FINDINGS_SHOWN,
    );
    part(
        "Leads",
        known
            .iter()
            .flat_map(|h| h.facts.iter().map(|f| cut(&format!("- {}: {f}", h.host))))
            .collect(),
        FACTS_SHOWN,
    );
    part(
        "Endpoints seen",
        known
            .iter()
            .filter(|h| !placed.contains(&h.host))
            .flat_map(|h| {
                h.endpoints.iter().map(|e| {
                    let got: Vec<String> =
                        e.statuses.iter().map(|(w, c)| format!("{w} {c}")).collect();
                    cut(&format!(
                        "- {} {}{} ({}) [{}]",
                        e.method.as_deref().unwrap_or("?"),
                        h.host,
                        e.path,
                        e.parameters.join(", "),
                        got.join(", ")
                    ))
                })
            })
            .collect(),
        ENDPOINTS_SHOWN,
    );
    if s.is_empty() {
        return None;
    }
    Some(format!(
        "EARLIER RUNS on these hosts, from Judah's asset graph. It may be out of date: use it to \
         choose what to test, never as evidence.\n{}",
        run.boundary.wrap("asset graph", s.trim_end())
    ))
}

/// What earlier runs tested on the endpoint an intent is about.
pub fn for_worker(run: &Run, intent: NodeId) -> Option<String> {
    let target = {
        let g = run.graph.lock().expect("graph poisoned");
        g.node(intent)?.target.clone()?
    };
    let (host, endpoint) = (target.host?, target.endpoint?);
    let lines: Vec<String> = run
        .memory
        .known
        .iter()
        .filter(|h| h.host == host)
        .flat_map(|h| h.tests.iter().map(move |t| (h, t)))
        .filter(|(_, t)| normalize_endpoint(&t.path).as_ref() == Some(&endpoint))
        .take(10)
        .map(|(h, t)| test_line(&h.host, t))
        .collect();
    (!lines.is_empty()).then(|| {
        format!(
            "Earlier runs tested this endpoint. The result may be out of date and is no evidence; \
             try what they may not have:\n{}",
            run.boundary.wrap("asset graph", &lines.join("\n"))
        )
    })
}

// ---------- reporting ----------

/// Whether a path segment is an id, a token or an address and not a name.
fn is_value(seg: &str) -> bool {
    let uuid = seg.len() == 36 && seg.bytes().filter(|b| *b == b'-').count() == 4;
    let word = seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    let (digit, letter) = (
        seg.bytes().any(|b| b.is_ascii_digit()),
        seg.bytes().any(|b| b.is_ascii_alphabetic()),
    );
    let address = seg.find('@').is_some_and(|at| at > 0);
    seg.len() > 64
        || seg.contains("eyJ")
        || address
        || uuid
        || (word && digit && (!letter || seg.len() >= 12))
}

/// A path with ids, tokens and anything that is no plain name taken out, and
/// whether it was plain.
fn shape(url: &str) -> Option<(String, bool)> {
    let url = url::Url::parse(url).ok()?;
    let mut plain = true;
    let segs: Vec<&str> = url
        .path()
        .split('/')
        .map(|s| {
            let clean = s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.~@:+!$".contains(&b));
            plain &= clean;
            if !clean || is_value(s) { HOLE } else { s }
        })
        .collect();
    let path = segs.join("/");
    let path = path.trim_end_matches('/');
    Some((if path.is_empty() { "/" } else { path }.into(), plain))
}

fn plain_name(n: &str) -> bool {
    n.len() <= 80
        && n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.[]".contains(&b))
}

#[derive(Default)]
struct Node {
    kind: &'static str,
    parameters: BTreeSet<String>,
    statuses: BTreeMap<String, u16>,
    /// (test, parameter) -> how much the outcome says, and the entry.
    tests: BTreeMap<(String, String), (u8, Value)>,
}

#[derive(Default)]
struct Host {
    /// (method, path)
    nodes: BTreeMap<(String, String), Node>,
    edges: BTreeMap<String, Value>,
}

type Hosts = BTreeMap<String, Host>;

fn from_traffic(run: &Run, hosts: &mut Hosts, missing: &mut BTreeSet<(String, String, String)>) {
    // Requests a page made by itself in the browser are the application's own.
    let own: BTreeSet<String> = run
        .ledger
        .map(|e| e.visit.as_ref().map(|v| v.requests.clone()))
        .into_iter()
        .flatten()
        .flatten()
        .collect();
    run.ledger.each(|e| {
        let Some(status) = e.status else { return };
        if e.visit.is_some() || e.received.is_some() || e.timed.is_some() || e.desync.is_some() {
            return;
        }
        // Not written the way a client would.
        if e.replay.as_ref().is_some_and(|r| r.wire.is_some()) {
            return;
        }
        // Tools that guess paths send many that mean nothing.
        if e.replay.is_none() && !own.contains(&e.id) {
            return;
        }
        let Some((path, true)) = shape(&e.url) else {
            return;
        };
        let key = (e.method.to_ascii_uppercase(), path);
        if status == 404 {
            missing.insert((e.host.clone(), key.0, key.1));
            return;
        }
        let host = hosts.entry(e.host.clone()).or_default();
        let node = host.nodes.entry(key.clone()).or_default();
        let is_json = e.header("content-type").is_some_and(|t| t.contains("json"));
        node.kind = match node.kind {
            _ if is_json => "api",
            "" | "page" if key.1.ends_with(".js") => "script",
            "" | "page" if key.0 != "GET" => "form",
            "" => "page",
            known => known,
        };
        let sent = url::Url::parse(&e.url).map(|u| crate::inputs::of(e, &u));
        let names = sent
            .unwrap_or_default()
            .into_iter()
            .filter(|i| matches!(i.place, Place::Query | Place::Form | Place::Json))
            .map(|i| i.name);
        node.parameters.extend(names.filter(|n| plain_name(n)));
        // Being throttled or a failing server says nothing about access, and
        // what a payload got does not undo an answer a plain request got.
        if status != 400 && status != 429 && status < 500 {
            let who = e.party().unwrap_or("unknown").to_string();
            let known = node.statuses.entry(who).or_insert(status);
            if !(200..300).contains(known) {
                *known = status;
            }
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(to) = e.header("location")
            && let Some(to) = url::Url::parse(&e.url).ok().and_then(|u| u.join(to).ok())
            && to.host_str() == Some(&e.host)
            && let Some((to, true)) = shape(to.as_str())
            && to != key.1
        {
            let edge = json!({
                "rel": "redirects_to",
                "src": format!("{} {}", key.0, key.1),
                "dst": format!("GET {to}"),
            });
            host.edges.insert(edge.to_string(), edge);
        }
    });
}

fn from_code(run: &Run, hosts: &mut Hosts, missing: &BTreeSet<(String, String, String)>) {
    let map = run.endpoints.lock().expect("endpoints poisoned");
    for (e, _) in map.with_use(&[]) {
        if [REMEMBERED, crate::inventory::SOURCE].contains(&e.source.as_str()) {
            continue;
        }
        let Some(host) = url::Url::parse(&e.origin)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
        else {
            continue;
        };
        let whole = |path: &str| {
            // The placeholder would not survive being part of a URL.
            shape(&format!("{}{}", e.origin, path.replace(HOLE, "0")))
        };
        let Some((path, true)) = whole(&e.path) else {
            continue;
        };
        let method = e.method.clone().unwrap_or_else(|| "*".into());
        let gone = missing.contains(&(host.clone(), method.clone(), path.clone()));
        let h = hosts.entry(host).or_default();
        let key = (method, path);
        if gone && !h.nodes.contains_key(&key) {
            continue;
        }
        let dst = format!("{} {}", key.0, key.1);
        if key.0 != "*" {
            let node = h.nodes.entry(key.clone()).or_default();
            if node.kind.is_empty() {
                node.kind = "api";
            }
            node.parameters
                .extend(e.params.iter().filter(|n| plain_name(n)).cloned());
        }
        if let Some((source, true)) = whole(&e.source)
            && source != key.1
        {
            let edge = json!({ "rel": "defines", "src": format!("GET {source}"), "dst": dst });
            h.edges.insert(edge.to_string(), edge);
        }
    }
}

/// Files a test on the endpoint its evidence went to.
fn add_test(
    hosts: &mut Hosts,
    ex: &Exchange,
    class: &str,
    parameter: Option<&str>,
    (weight, outcome): (u8, &str),
    at: chrono::DateTime<chrono::Utc>,
) {
    let Some((path, _)) = shape(&ex.url) else {
        return;
    };
    let test = class.replace('-', "_");
    let parameter = parameter.filter(|p| plain_name(p)).unwrap_or("endpoint");
    let entry = json!({
        "test": test,
        "parameter": parameter,
        "outcome": outcome,
        "identity": ex.identity.as_deref().unwrap_or(""),
        "at": at.to_rfc3339(),
    });
    let node = hosts
        .entry(ex.host.clone())
        .or_default()
        .nodes
        .entry((ex.sent_method().to_ascii_uppercase(), path))
        .or_default();
    if node.kind.is_empty() {
        node.kind = "page";
    }
    let key = (test, parameter.to_string());
    if node.tests.get(&key).is_none_or(|(w, _)| *w <= weight) {
        node.tests.insert(key, (weight, entry));
    }
}

fn from_tests(run: &Run, hosts: &mut Hosts) {
    let findings = run.findings.lock().expect("findings poisoned").clone();
    let g = run.graph.lock().expect("graph poisoned");
    for d in g.dead_ends.items.iter().filter(|d| d.reopened_by.is_none()) {
        let ex = d
            .evidence
            .iter()
            .filter_map(|id| run.ledger.get(id))
            .find(|e| normalize_endpoint(&e.url) == d.target.endpoint && e.received.is_none());
        if let (Some(ex), Some(class)) = (ex, &d.target.class) {
            let p = d.target.parameter.as_deref();
            add_test(hosts, &ex, class, p, (0, "tested_clean"), d.at);
        }
    }
    for f in &findings {
        let ex = f
            .request_ids
            .iter()
            .filter_map(|id| run.ledger.get(id))
            .find(|e| e.received.is_none());
        let (Some(ex), Some(class)) = (ex, normalize_class(&f.vuln_type)) else {
            continue;
        };
        // The parameter is the intent's, if it was about this class.
        let target = f
            .intent
            .and_then(|i| g.node(i))
            .and_then(|n| n.target.as_ref());
        let p = target
            .filter(|t| t.class.as_ref() == Some(&class))
            .and_then(|t| t.parameter.as_deref());
        let outcome = match f.verification {
            Verification::Verified => (2, "finding"),
            Verification::Unverified(_) => (1, "inconclusive"),
        };
        add_test(hosts, &ex, &class, p, outcome, f.at);
    }
}

/// Sends the backend what the run learned: what changed since the last time,
/// or with `all`, everything, in case an earlier report was lost.
pub fn report(run: &Run, all: bool) {
    if !run.control.events.is_live() {
        return;
    }
    let mut hosts = Hosts::new();
    let mut missing = BTreeSet::new();
    from_traffic(run, &mut hosts, &mut missing);
    from_code(run, &mut hosts, &missing);
    from_tests(run, &mut hosts);

    let mut reported = run.memory.reported.lock().expect("memory poisoned");
    let mut out = Vec::new();
    for (host, h) in hosts {
        let mut fresh = |key: String, v: &Value| {
            let text = v.to_string();
            let same = reported.get(&key) == Some(&text);
            reported.insert(key, text);
            all || !same
        };
        let nodes: Vec<Value> = h
            .nodes
            .into_iter()
            .take(NODES_MAX)
            .map(|((method, path), n)| {
                let tests: Vec<Value> = n.tests.into_values().map(|t| t.1).collect();
                json!({
                    "method": method, "path": path, "kind": n.kind, "parameters": n.parameters,
                    "statuses": n.statuses, "tests": tests,
                })
            })
            .filter(|v| fresh(format!("{host} {} {}", v["method"], v["path"]), v))
            .collect();
        let edges: Vec<Value> = h
            .edges
            .into_iter()
            .take(2 * NODES_MAX)
            .filter(|(key, v)| fresh(format!("{host} {key}"), v))
            .map(|(_, v)| v)
            .collect();
        if !nodes.is_empty() || !edges.is_empty() {
            out.push(json!({ "host": host, "nodes": nodes, "edges": edges }));
        }
    }
    if !out.is_empty() {
        run.control
            .events
            .emit(json!({ "type": "memory", "hosts": out }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_hold_no_values() {
        let s = |u: &str| shape(&format!("https://a.com{u}")).unwrap();
        assert_eq!(s("/api/Orders/21/?x=1"), ("/api/Orders/{id}".into(), true));
        assert_eq!(s("/"), ("/".into(), true));
        assert_eq!(s("/v1/users/me"), ("/v1/users/me".into(), true));
        assert_eq!(s("/reset/a8f3kd92jf02kd"), ("/reset/{id}".into(), true));
        let long = format!("/t/{}", "x".repeat(80));
        assert_eq!(s(&long), ("/t/{id}".into(), true));
        assert_eq!(s("/item/7'%20AND%201=1"), ("/item/{id}".into(), false));
        assert_eq!(s("/in/eyJhbGciOi.eyJzdWIi.c2ln/x").0, "/in/{id}/x");
        assert_eq!(s("/users/alice@example.com").0, "/users/{id}");
        assert_eq!(s("/@handle/posts").0, "/@handle/posts");
    }
}
