//! What a finding asks for next, decided by code.
//!
//! A confirmed flaw is seldom the end: it opens the next step of an attack,
//! and the same mistake is often made in the endpoints next to it. A finding
//! that could not be confirmed needs somebody to prove or drop it. Left to the
//! planner, these are forgotten as the graph grows, so each is listed under an
//! id until an intent takes it on.

use std::collections::{BTreeMap, BTreeSet};

use crate::dedup::{Target, normalize_class, normalize_endpoint};
use crate::finding::{Finding, Severity, Verification};
use crate::graph::{ExplorationGraph, IntentStatus, NodeId};

/// Failed intents after which a follow-up is given up.
const TRIES: usize = 2;
/// Endpoints one sweep names.
const SIBLINGS: usize = 5;

/// An endpoint of the target.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    pub host: String,
    /// As `normalize_endpoint` gives it.
    pub endpoint: String,
    pub params: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowUp {
    /// `prove:n7`, `chain:n7` or `sweep:n7`.
    pub id: String,
    pub finding: NodeId,
    pub text: String,
}

/// What a confirmed flaw of a class usually leads to, as the next thing to
/// test. Each stays within what a harmless demonstration needs.
const NEXT: &[(&str, &str)] = &[
    (
        "sqli",
        "find out what the injection gives beyond an error: whether a login can be passed with it, \
         and which tables it can read. Read one row at most, preferably of your own test account",
    ),
    (
        "nosqli",
        "find out whether the same operator injection passes the login or returns other users' records",
    ),
    (
        "xss",
        "find out who sees the page and what script there can do as them: whether session cookies \
         are readable, and which state-changing requests it could send",
    ),
    (
        "idor",
        "find out whether the same object can also be changed or deleted, on your own second \
         account's object, and whether the exposed fields (tokens, e-mails, reset codes) open \
         another account",
    ),
    (
        "access-control",
        "find out what the wrongly allowed function gives: whether it reaches an administrator's \
         functions or changes a role",
    ),
    (
        "auth-bypass",
        "act with the access it gives, save it as an identity, and list what is reachable now that \
         was refused before",
    ),
    (
        "jwt",
        "forge a token for an ordinary test account and for an administrator role, and find out \
         which protected functions accept it",
    ),
    (
        "ssrf",
        "find out what the server can reach: its own loopback services, internal names and, on a \
         cloud host, whether the metadata address answers. Read no credentials",
    ),
    (
        "lfi",
        "find out which files are readable: application configuration and source that name \
         secrets, keys or further endpoints",
    ),
    (
        "ssti",
        "find out whether the template engine reaches the operating system, with a harmless \
         calculation or the current user's name",
    ),
    (
        "xxe",
        "find out whether it reads local files or makes requests to internal hosts",
    ),
    (
        "file-upload",
        "find out where the file is served from and whether it is run, as a script on the server \
         or as HTML in a visitor's browser",
    ),
    (
        "open-redirect",
        "find out whether a login or OAuth flow accepts the redirecting address, so that a code or \
         token is sent on",
    ),
    (
        "cors",
        "find out which endpoint returns private data to the wrongly trusted origin with \
         credentials",
    ),
    (
        "graphql",
        "find out which operations in the schema lack an access check, as anonymous and as an \
         ordinary account",
    ),
    (
        "info-disclosure",
        "use what was disclosed: try exposed keys, addresses, accounts and paths against the \
         in-scope application only",
    ),
];

/// Classes that are about the whole server, so there is no copy to look for.
const SERVER_WIDE: &[&str] = &[
    "misconfig",
    "cors",
    "smuggling",
    "jwt",
    "info-disclosure",
    "cache-poisoning",
];

/// First path segments that say nothing about what an endpoint belongs to.
fn is_generic(segment: &str) -> bool {
    matches!(segment, "api" | "rest" | "ajax" | "public" | "{id}")
        || segment
            .strip_prefix('v')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn meaningful(endpoint: &str) -> Vec<&str> {
    endpoint
        .split('/')
        .filter(|s| !s.is_empty())
        .skip_while(|s| is_generic(s))
        .collect()
}

/// How closely two endpoints are related: two for each parameter they share,
/// one for each leading path segment that means something. 0 is not related.
fn kinship(a: &Place, b: &Place) -> usize {
    let (x, y) = (meaningful(&a.endpoint), meaningful(&b.endpoint));
    let path = x.iter().zip(&y).take_while(|(p, q)| p == q).count();
    2 * a.params.intersection(&b.params).count() + path
}

/// The place a finding is about, from its URL and the known places.
fn place_of(f: &Finding, places: &[Place]) -> Option<Place> {
    let raw = f.url.as_deref()?;
    let endpoint = normalize_endpoint(raw)?;
    let mut params: BTreeSet<String> = raw
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(""))
        .into_iter()
        .flat_map(|q| q.split('&'))
        .filter_map(|p| p.split('=').next())
        .filter(|p| !p.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    // Without a query, the parameters the finding's own text names.
    if params.is_empty() {
        let text = format!("{} {}", f.title, f.description).to_ascii_lowercase();
        let words: BTreeSet<&str> = text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .collect();
        for p in places
            .iter()
            .filter(|p| p.host == f.host && p.endpoint == endpoint)
        {
            params.extend(
                p.params
                    .iter()
                    .filter(|n| words.contains(n.as_str()))
                    .cloned(),
            );
        }
    }
    Some(Place {
        host: f.host.clone(),
        endpoint,
        params,
    })
}

/// Whether anybody worked on this class at this endpoint, whatever parameter.
fn tried(g: &ExplorationGraph, class: &str, place: &Place) -> bool {
    let here = |t: &Target| {
        t.class.as_deref() == Some(class)
            && t.host.as_deref() == Some(&place.host)
            && t.endpoint.as_deref() == Some(&place.endpoint)
    };
    g.nodes.iter().any(|n| n.target.as_ref().is_some_and(here))
        || g.dead_ends.live().any(|d| here(&d.target))
}

/// Whether an intent took a follow-up on, or enough of them failed at it.
fn taken(g: &ExplorationGraph, id: &str) -> bool {
    let of = g
        .nodes
        .iter()
        .filter(|n| n.follow_up.as_deref() == Some(id));
    let (failed, other): (Vec<_>, Vec<_>) =
        of.partition(|n| matches!(n.status, Some(IntentStatus::Failed)));
    !other.is_empty() || failed.len() >= TRIES
}

/// Everything the findings ask for that nobody took on yet, most severe first.
pub fn follow_ups(findings: &[Finding], g: &ExplorationGraph, places: &[Place]) -> Vec<FollowUp> {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by_key(|f| (std::cmp::Reverse(f.severity), f.node));
    let mut out = Vec::new();
    let mut add = |kind: &str, f: &Finding, text: String| {
        let id = format!("{kind}:n{}", f.node);
        if !taken(g, &id) {
            out.push(FollowUp {
                id,
                finding: f.node,
                text,
            });
        }
    };

    for f in &sorted {
        let open = match (&f.verification, &f.doubt) {
            (Verification::Unverified(why), _) if f.severity > Severity::Info => {
                format!("it is not confirmed: {why}. Prove it, or record the dead end")
            }
            (Verification::Verified, Some(why)) => {
                format!(
                    "a second look doubts it: {why}. Show what the evidence leaves open, or \
                         correct the finding"
                )
            }
            _ => continue,
        };
        add("prove", f, format!("\"{}\": {open}", f.title));
    }

    // One flaw of a class on a host stands for the others: they lead to the
    // same next step. An earlier choice holds once an intent refers to it.
    let mut groups: BTreeMap<(String, &str), Vec<&Finding>> = BTreeMap::new();
    let solid = |f: &&&Finding| f.verification == Verification::Verified && f.doubt.is_none();
    let mut order = Vec::new();
    for f in sorted.iter().filter(solid) {
        let Some(class) = normalize_class(&f.vuln_type) else {
            continue;
        };
        let key = (class, f.host.as_str());
        let group = groups.entry(key.clone()).or_default();
        if group.is_empty() {
            order.push(key);
        }
        group.push(f);
    }
    for key in &order {
        let (class, host) = key;
        let group = &groups[key];
        let used = |kind: &str| {
            group
                .iter()
                .any(|f| taken(g, &format!("{kind}:n{}", f.node)))
        };
        let first = group[0];
        if !used("chain")
            && let Some((_, next)) = NEXT.iter().find(|(c, _)| c == class)
        {
            add("chain", first, format!("\"{}\": {next}", first.title));
        }
        if used("sweep") || SERVER_WIDE.contains(&class.as_str()) {
            continue;
        }
        let known: Vec<Place> = group.iter().filter_map(|f| place_of(f, places)).collect();
        let mut near: Vec<(usize, &Place)> = places
            .iter()
            .filter(|p| p.host == *host && !known.iter().any(|k| k.endpoint == p.endpoint))
            .filter(|p| !tried(g, class, p))
            .map(|p| (known.iter().map(|k| kinship(k, p)).max().unwrap_or(0), p))
            .filter(|(score, _)| *score > 0)
            .collect();
        near.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
        near.dedup_by(|a, b| a.1.endpoint == b.1.endpoint);
        if near.is_empty() {
            continue;
        }
        let list: Vec<&str> = near
            .iter()
            .take(SIBLINGS)
            .map(|(_, p)| p.endpoint.as_str())
            .collect();
        let text = format!(
            "\"{}\": the same mistake is likely nearby. Test {class} on {}",
            first.title,
            list.join(", ")
        );
        add("sweep", first, text);
    }
    out
}

#[cfg(test)]
#[path = "follow_tests.rs"]
mod tests;
