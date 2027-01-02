//! Follow-ups that come from how the run went rather than from a finding: an
//! intent whose worker was cut off, and hosts nobody searched for paths that
//! no page or script names.

use std::collections::{BTreeMap, BTreeSet};

use david_core::follow::{FollowUp, taken};
use david_core::{ExplorationGraph, NodeId};
use url::Url;

use crate::run::Run;

/// Requests of a cut-off worker that are listed for the next one.
const REQUESTS: usize = 30;
/// Hosts whose search is asked for at once.
const HOSTS: usize = 5;
/// A host was searched once so many different paths were requested, some of
/// them those that every path list tries.
const PATHS: usize = 60;
const GUESSES: usize = 4;
const LISTED: &[&str] = &[
    "/.env",
    "/.git/config",
    "/.git",
    "/.DS_Store",
    "/.htaccess",
    "/actuator",
    "/actuator/health",
    "/backup",
    "/backup.zip",
    "/console",
    "/debug",
    "/dump.sql",
    "/old",
    "/phpinfo.php",
    "/phpmyadmin",
    "/server-status",
    "/web.config",
    "/wp-login.php",
];
const FINISH: &str = "finish:n";
const DISCOVER: &str = "discover:";

/// Hosts that answered and were not searched yet.
fn unsearched(run: &Run) -> Vec<String> {
    if run.sandbox.is_none() {
        // Guessing paths one request at a time costs too many turns.
        return Vec::new();
    }
    let mut paths: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    run.ledger.each(|e| {
        if e.status.is_some()
            && e.received.is_none()
            && let Ok(url) = Url::parse(&e.url)
        {
            let of = paths.entry(e.host.clone()).or_default();
            of.insert(url.path().trim_end_matches('/').to_string());
        }
    });
    let searched = |p: &BTreeSet<String>| {
        p.len() >= PATHS && LISTED.iter().filter(|l| p.contains(**l)).count() >= GUESSES
    };
    let left = paths.into_iter().filter(|(_, p)| !searched(p));
    left.map(|(host, _)| host).collect()
}

pub fn follow_ups(run: &Run, g: &ExplorationGraph) -> Vec<FollowUp> {
    let mut out = Vec::new();
    for n in g.nodes.iter().filter(|n| n.cut_off) {
        let id = format!("{FINISH}{}", n.id);
        // One that took on a follow-up is offered again as that follow-up.
        if n.follow_up.is_some() || taken(g, &id) {
            continue;
        }
        let text = format!(
            "\"{}\" was cut off ({}). If it is still worth it, have it finished; the worker gets \
             what was done",
            n.title,
            n.outcome.as_deref().unwrap_or("no summary")
        );
        out.push(FollowUp { id, text });
    }
    let hosts = unsearched(run)
        .into_iter()
        .map(|h| (format!("{DISCOVER}{h}"), h));
    for (id, host) in hosts.filter(|(id, _)| !taken(g, id)).take(HOSTS) {
        let text = format!(
            "nobody searched {host} for paths that its pages and scripts do not name, such as \
             admin areas, backups and API descriptions"
        );
        out.push(FollowUp { id, text });
    }
    out
}

/// What the worker that takes one on has to know.
pub fn brief(run: &Run, follow_up: &str) -> Option<String> {
    if let Some(host) = follow_up.strip_prefix(DISCOVER) {
        return Some(format!(
            "This intent searches {host} for what its pages and scripts do not name. Run ffuf with \
             the word list in the sandbox, once at the root and once under each area that turns up \
             (such as /api/v1 or /admin). First request a path that cannot exist: a site that \
             answers everything alike needs a filter on size or status (-fs, -fc). For the \
             endpoints it finds, see which methods they allow and which parameters they take. \
             Record what is there as facts and test nothing further; name in left_open what you \
             did not search."
        ));
    }
    let node: NodeId = follow_up.strip_prefix(FINISH)?.parse().ok()?;
    let mut text = {
        let g = run.graph.lock().expect("graph poisoned");
        let n = g.node(node)?;
        let made: Vec<NodeId> = g
            .edges
            .iter()
            .filter(|e| e.from == node)
            .map(|e| e.to)
            .collect();
        let mut text = format!(
            "{}\nRationale: {}\nEnded: {}\n",
            n.title,
            n.detail,
            n.outcome.as_deref().unwrap_or("(no summary)")
        );
        if !made.is_empty() {
            text.push_str(&format!("It recorded:\n{}\n", g.node_detail(&made)));
        }
        text
    };
    let mut sent = Vec::new();
    run.ledger.each(|e| {
        if e.intent == Some(node) {
            let status = e.status.map_or("no answer".into(), |s| s.to_string());
            let who = e.identity.as_deref().unwrap_or("anonymous");
            sent.push(format!(
                "{} {} {} as {who}: {status}",
                e.id, e.method, e.url
            ));
        }
    });
    let from = sent.len().saturating_sub(REQUESTS);
    text.push_str(&format!(
        "Its last requests, {} in all:\n{}",
        sent.len(),
        sent[from..].join("\n")
    ));
    Some(format!(
        "This intent finishes the work of n{node}, whose worker was cut off. Read what it got \
         (read_response) instead of sending it again, go on where it stopped, and conclude:\n{}",
        run.boundary.wrap("work of an earlier worker", &text)
    ))
}
