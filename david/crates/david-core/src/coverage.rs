//! Which kinds of weakness a host was tested for.
//!
//! A run that follows one good lead easily forgets whole areas. The planner is
//! shown, per host, the areas no intent, finding or dead end names. Naming is
//! all that counts: an intent that only mapped the site covers none of them.

use std::collections::{BTreeMap, BTreeSet};

use crate::dedup::{infer_class, normalize_class};
use crate::graph::{ExplorationGraph, IntentStatus, NodeKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Domain {
    Authentication,
    AccessControl,
    Injection,
    ClientSide,
    ServerSideRequests,
    FilesAndParsing,
    BusinessLogic,
    Exposure,
    ServiceSurface,
}

impl Domain {
    pub const ALL: [Domain; 9] = [
        Domain::Authentication,
        Domain::AccessControl,
        Domain::Injection,
        Domain::ClientSide,
        Domain::ServerSideRequests,
        Domain::FilesAndParsing,
        Domain::BusinessLogic,
        Domain::Exposure,
        Domain::ServiceSurface,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Domain::Authentication => "authentication and sessions",
            Domain::AccessControl => "access control",
            Domain::Injection => "injection",
            Domain::ClientSide => "client side (XSS, CSRF, redirects)",
            Domain::ServerSideRequests => "server-side requests",
            Domain::FilesAndParsing => "files and parsing",
            Domain::BusinessLogic => "business logic and races",
            Domain::Exposure => "exposed data and secrets",
            Domain::ServiceSurface => "server and protocol setup",
        }
    }

    pub fn of_class(class: &str) -> Option<Domain> {
        Some(match class {
            "auth-bypass" | "jwt" | "weak-credentials" | "session" | "authentication" => {
                Domain::Authentication
            }
            "idor" | "access-control" | "mass-assignment" => Domain::AccessControl,
            "sqli" | "nosqli" | "rce" | "ssti" | "ldap-injection" | "xpath-injection" => {
                Domain::Injection
            }
            "xss" | "csrf" | "open-redirect" | "prototype-pollution" | "clickjacking" => {
                Domain::ClientSide
            }
            "ssrf" => Domain::ServerSideRequests,
            "lfi" | "xxe" | "file-upload" | "deserialization" => Domain::FilesAndParsing,
            "race" | "business-logic" | "logic" => Domain::BusinessLogic,
            "info-disclosure" | "secrets" => Domain::Exposure,
            "misconfig" | "cors" | "smuggling" | "cache-poisoning" | "graphql" => {
                Domain::ServiceSurface
            }
            _ => return None,
        })
    }
}

fn domain(class: Option<&str>, title: &str) -> Option<Domain> {
    class
        .and_then(normalize_class)
        .or_else(|| infer_class(title))
        .and_then(|c| Domain::of_class(&c))
}

/// The areas already covered on each host, from intents that ran or are under
/// way, dead ends and findings.
pub fn covered(g: &ExplorationGraph) -> BTreeMap<String, BTreeSet<Domain>> {
    let mut out: BTreeMap<String, BTreeSet<Domain>> = BTreeMap::new();
    let mut add = |host: Option<&str>, d: Option<Domain>| {
        if let (Some(h), Some(d)) = (host, d) {
            out.entry(h.to_string()).or_default().insert(d);
        }
    };
    for n in &g.nodes {
        let counts = match n.kind {
            NodeKind::Intent => {
                !matches!(n.status, Some(IntentStatus::Failed | IntentStatus::Skipped))
            }
            NodeKind::Finding | NodeKind::Fact => true,
            NodeKind::Goal => false,
        };
        if counts {
            let class = n.target.as_ref().and_then(|t| t.class.as_deref());
            add(n.asset.as_deref(), domain(class, &n.title));
        }
    }
    for d in g.dead_ends.live() {
        add(
            d.target.host.as_deref(),
            domain(d.target.class.as_deref(), &d.claim),
        );
    }
    out
}

/// The areas nobody has covered on a host.
pub fn open(covered: &BTreeMap<String, BTreeSet<Domain>>, host: &str) -> Vec<Domain> {
    let done = covered.get(host);
    Domain::ALL
        .into_iter()
        .filter(|d| done.is_none_or(|s| !s.contains(d)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dedup::Target;

    #[test]
    fn only_named_areas_count() {
        let h = "a.example.com";
        let mut g = ExplorationGraph::new("goal");
        let map = g.add_intent(0, "Map the site", "", Some(h.into())).unwrap();
        g.set_status(map, IntentStatus::Done);
        assert_eq!(open(&covered(&g), h).len(), 9);

        let i = g.add_intent(0, "Try the id", "", Some(h.into())).unwrap();
        g.set_target(
            i,
            Target::new(Some("sqli"), Some(h), Some("/x"), Some("id"), ""),
        );
        g.add_finding(i, "Stored XSS in the comment", Some(h.into()));
        let open_now = open(&covered(&g), h);
        assert!(!open_now.contains(&Domain::Injection));
        assert!(!open_now.contains(&Domain::ClientSide));
        assert_eq!(open_now.len(), 7);
        assert_eq!(open(&covered(&g), "b.example.com").len(), 9);

        g.set_status(i, IntentStatus::Failed);
        assert!(open(&covered(&g), h).contains(&Domain::Injection));
    }
}
