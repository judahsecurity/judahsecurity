//! The coverage frontier: what the engagement has seen but not yet tested.
//!
//! Every endpoint that answered in the recorded traffic (anything but a
//! 404, static files left out) is part of the surface. An endpoint is
//! covered once an intent or a dead end names it. The rest is the frontier,
//! which the planner sees each round, and which (with hosts nothing was
//! ever done to) stops the engagement from concluding until the planner
//! tests it or says why it does not need testing.

use std::collections::{BTreeMap, BTreeSet};

use crate::dedup::normalize_endpoint;
use crate::evidence::Exchange;
use crate::graph::{ExplorationGraph, IntentStatus, NodeKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontierEntry {
    pub host: String,
    pub endpoint: String,
    pub methods: BTreeSet<String>,
    pub statuses: BTreeSet<u16>,
    /// The first request that showed it.
    pub request_id: String,
}

impl FrontierEntry {
    pub fn line(&self) -> String {
        format!(
            "{} {}{} ({}; first {})",
            self.methods.iter().cloned().collect::<Vec<_>>().join("/"),
            self.host,
            self.endpoint,
            self.statuses
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
                .join("/"),
            self.request_id
        )
    }
}

fn is_static(url: &str) -> bool {
    let path = url
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    [
        ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff",
        ".woff2", ".ttf", ".otf", ".map",
    ]
    .iter()
    .any(|ext| path.ends_with(ext))
}

/// Endpoints seen in traffic that no intent or dead end covers, in the
/// order they were first seen.
pub fn frontier(graph: &ExplorationGraph, exchanges: &[Exchange]) -> Vec<FrontierEntry> {
    let mut covered: BTreeSet<(String, String)> = BTreeSet::new();
    for n in graph.nodes.iter().filter(|n| n.kind == NodeKind::Intent) {
        if let Some(t) = &n.target
            && let Some(ep) = t.endpoint.as_deref().and_then(normalize_endpoint)
        {
            let host = t
                .host
                .clone()
                .or_else(|| n.asset.clone())
                .unwrap_or_default();
            covered.insert((host, ep));
        }
    }
    for d in &graph.dead_ends.items {
        if let (Some(h), Some(ep)) = (
            &d.target.host,
            d.target.endpoint.as_deref().and_then(normalize_endpoint),
        ) {
            covered.insert((h.clone(), ep));
        }
    }
    let mut seen: BTreeMap<(String, String), FrontierEntry> = BTreeMap::new();
    let mut order = Vec::new();
    for e in exchanges {
        let Some(status) = e.status else { continue };
        if status == 404 || is_static(&e.url) {
            continue;
        }
        let Some(ep) = normalize_endpoint(&e.url) else {
            continue;
        };
        let key = (e.host.clone(), ep.clone());
        if covered.contains(&key) {
            continue;
        }
        let entry = seen.entry(key.clone()).or_insert_with(|| {
            order.push(key.clone());
            FrontierEntry {
                host: e.host.clone(),
                endpoint: ep,
                methods: BTreeSet::new(),
                statuses: BTreeSet::new(),
                request_id: e.id.clone(),
            }
        });
        entry.methods.insert(e.method.clone());
        entry.statuses.insert(status);
    }
    order.into_iter().filter_map(|k| seen.remove(&k)).collect()
}

/// In-scope hosts nothing has been done to: no request, no finished intent.
pub fn untested_hosts(graph: &ExplorationGraph) -> Vec<String> {
    let worked: BTreeSet<&str> = graph
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Intent && n.status == Some(IntentStatus::Done))
        .filter_map(|n| n.asset.as_deref())
        .collect();
    graph
        .assets
        .iter()
        .filter(|(h, c)| c.tested_by.is_empty() && !worked.contains(h.as_str()))
        .map(|(h, _)| h.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dedup::Target;

    fn ex(id: &str, method: &str, url: &str, status: u16) -> Exchange {
        Exchange {
            id: id.into(),
            intent: None,
            method: method.into(),
            url: url.into(),
            host: url::Url::parse(url).unwrap().host_str().unwrap().into(),
            request_raw: String::new(),
            status: Some(status),
            response_head: String::new(),
            response_body: String::new(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: None,
            at: chrono::Utc::now(),
            replay: None,
        }
    }

    #[test]
    fn frontier_is_what_answered_and_nothing_tested() {
        let mut g = ExplorationGraph::new("goal");
        g.discover_asset("shop.example.com");
        g.discover_asset("admin.example.com");
        let n = g
            .add_intent(
                ExplorationGraph::GOAL,
                "sqli in orders",
                "",
                Some("shop.example.com".into()),
            )
            .unwrap();
        g.set_target(
            n,
            Target::new(
                Some("sqli"),
                Some("shop.example.com"),
                Some("/api/orders/7"),
                None,
                "x",
            ),
        );
        let traffic = vec![
            ex("r1", "GET", "https://shop.example.com/api/orders/1", 200),
            ex("r2", "GET", "https://shop.example.com/api/cart", 401),
            ex("r3", "POST", "https://shop.example.com/api/cart", 200),
            ex("r4", "GET", "https://shop.example.com/nope", 404),
            ex("r5", "GET", "https://shop.example.com/app.js", 200),
            ex(
                "r6",
                "GET",
                "https://shop.example.com/api/users/42/avatar",
                200,
            ),
        ];
        let f = frontier(&g, &traffic);
        let lines: Vec<String> = f.iter().map(|e| e.line()).collect();
        assert_eq!(
            lines,
            vec![
                "GET/POST shop.example.com/api/cart (200/401; first r2)".to_string(),
                "GET shop.example.com/api/users/{id}/avatar (200; first r6)".to_string(),
            ]
        );
        // Nothing was done to admin; shop has an intent, but not a finished one.
        assert_eq!(
            untested_hosts(&g),
            vec!["admin.example.com", "shop.example.com"]
        );
        g.set_status(n, IntentStatus::Done);
        assert_eq!(untested_hosts(&g), vec!["admin.example.com"]);
    }
}
