//! What code tells the planner each round beyond the graph itself: open
//! objectives, what the findings ask for next, what workers left untested,
//! what does not work, and where the effort went. The same list decides
//! whether the run may conclude.

use std::collections::{BTreeMap, BTreeSet};

use david_core::dedup::normalize_endpoint;
use david_core::follow::{FollowUp, Place, follow_ups};
use david_core::objectives::Evidence;
use david_core::{ExplorationGraph, NodeId, NodeKind, Verification};
use url::Url;

use crate::run::Run;

/// Follow-ups shown in a round.
const FOLLOW_UPS: usize = 12;
/// Untested parts shown in a round, newest first.
const LEFT_OPEN: usize = 12;
/// Requests in a row without any answer after which a host counts as silent.
const SILENT_AFTER: usize = 4;
/// The same failure this often in a row means that the tool does not work.
const BROKEN_AFTER: u32 = 3;
/// Requests a host must have had before its share is judged.
const EFFORT_FROM: u32 = 50;

/// Endpoints of the target, from its code and from answered requests.
pub fn places(run: &Run) -> Vec<Place> {
    let mut all: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    {
        let map = run.endpoints.lock().expect("endpoints poisoned");
        for (e, _) in map.with_use(&[]) {
            let host = Url::parse(&e.origin)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string));
            if let (Some(host), Some(path)) = (host, normalize_endpoint(&e.path)) {
                let params = e.params.iter().map(|p| p.to_ascii_lowercase());
                all.entry((host, path)).or_default().extend(params);
            }
        }
    }
    run.ledger.each(|e| {
        let exists = e.status.is_some_and(|s| s != 404 && s != 405);
        if !exists || e.visit.is_some() || e.received.is_some() {
            return;
        }
        // A test value in the path does not make another endpoint.
        let payload = |u: &Url| u.path().contains('%') || u.path().contains("//");
        if let (Ok(u), Some(path)) = (Url::parse(&e.url), normalize_endpoint(&e.url)) {
            if payload(&u) {
                return;
            }
            let params = u.query_pairs().map(|(k, _)| k.to_ascii_lowercase());
            all.entry((e.host.clone(), path))
                .or_default()
                .extend(params);
        }
    });
    all.into_iter()
        .map(|((host, endpoint), params)| Place {
            host,
            endpoint,
            params,
        })
        .collect()
}

pub fn open_follow_ups(run: &Run) -> Vec<FollowUp> {
    let places = places(run);
    let findings = run.findings.lock().expect("findings poisoned").clone();
    let g = run.graph.lock().expect("graph poisoned");
    let mut all = follow_ups(&findings, &g, &places);
    all.extend(crate::cves::follow_ups(run, &g));
    all.extend(run.inventory.iter().flat_map(|i| i.follow_ups(&g)));
    all.extend(crate::approach::follow_ups(run, &g));
    all
}

/// What an id cited for an objective is.
pub fn evidence(run: &Run, id: &str) -> Option<Evidence> {
    let node: NodeId = id.trim().strip_prefix('n')?.parse().ok()?;
    let kind = run.graph.lock().expect("graph poisoned").node(node)?.kind;
    match kind {
        NodeKind::Fact => Some(Evidence::Fact),
        NodeKind::Finding => {
            let findings = run.findings.lock().expect("findings poisoned");
            let ok = findings.iter().any(|f| {
                f.node == node && f.verification == Verification::Verified && f.doubt.is_none()
            });
            Some(if ok {
                Evidence::ConfirmedFinding
            } else {
                Evidence::OtherFinding
            })
        }
        _ => None,
    }
}

/// Hosts that stopped answering and tools that keep failing.
pub fn trouble(run: &Run) -> Vec<String> {
    let mut silent: BTreeMap<String, usize> = BTreeMap::new();
    run.ledger.each(|e| {
        if e.received.is_some() || e.visit.is_some() {
            return;
        }
        let n = silent.entry(e.host.clone()).or_default();
        *n = if e.status.is_some() { 0 } else { *n + 1 };
    });
    let hosts = silent
        .into_iter()
        .filter(|(_, n)| *n >= SILENT_AFTER)
        .map(|(h, n)| {
            format!(
                "{h} did not answer the last {n} requests. Send one plain request to see whether it \
             is back before testing it"
            )
        });
    let tools = run.trouble.lock().expect("trouble poisoned");
    let tools = tools
        .iter()
        .filter(|(_, (_, n))| *n >= BROKEN_AFTER)
        .map(|(tool, (why, n))| {
            format!("{tool} failed {n} times in a row with: {why}. Work without it")
        });
    hosts.chain(tools).collect()
}

/// Keeps count of a tool's failures across all workers.
pub fn note_tool(run: &Run, tool: &str, ok: bool, result: &str) {
    if !matches!(tool, "run_command" | "open_in_browser") {
        return;
    }
    let mut all = run.trouble.lock().expect("trouble poisoned");
    if ok {
        all.remove(tool);
        return;
    }
    let why: String = result
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(200)
        .collect();
    let entry = all.entry(tool.to_string()).or_default();
    entry.1 = if entry.0 == why { entry.1 + 1 } else { 1 };
    entry.0 = why;
}

/// Requests and results per host, with a word on hosts that took most of the
/// effort and gave little for it. `None` with fewer than two tested hosts.
fn effort(g: &ExplorationGraph) -> Option<String> {
    let tested: Vec<(&String, u32)> = g
        .assets
        .iter()
        .filter(|(_, a)| a.requests > 0)
        .map(|(h, a)| (h, a.requests))
        .collect();
    if tested.len() < 2 {
        return None;
    }
    let results = |host: &str| {
        let of = |n: &&david_core::graph::Node| {
            matches!(n.kind, NodeKind::Fact | NodeKind::Finding) && n.asset.as_deref() == Some(host)
        };
        g.nodes.iter().filter(of).count()
    };
    let all_requests: u32 = tested.iter().map(|t| t.1).sum();
    let all_results: usize = tested.iter().map(|t| results(t.0)).sum();
    let heavy: Vec<String> = tested
        .iter()
        .filter_map(|(host, requests)| {
            let got = results(host);
            let share = f64::from(*requests) / f64::from(all_requests);
            // One more result everywhere, so that a new host is not judged by none.
            let gave = (got + 1) as f64 / (all_results + tested.len()) as f64;
            (*requests >= EFFORT_FROM && share > 0.5 && share > 2.0 * gave).then(|| {
                format!(
                    "- {host} took {:.0}% of all requests and gave {got} of {all_results} facts and \
                     findings. Prefer another host unless something there is promising.",
                    share * 100.0
                )
            })
        })
        .collect();
    (!heavy.is_empty()).then(|| format!("EFFORT:\n{}", heavy.join("\n")))
}

/// The planner's block for a round.
pub fn for_planner(run: &Run) -> String {
    let follow = open_follow_ups(run);
    let trouble = trouble(run);
    let mut parts = Vec::new();
    let g = run.graph.lock().expect("graph poisoned");

    parts.push(if g.objectives.items.is_empty() {
        "OBJECTIVES: none yet. Split the goal with set_objectives before you dispatch.".to_string()
    } else {
        format!("OBJECTIVES:\n{}", g.objectives.lines().join("\n"))
    });

    if !follow.is_empty() {
        let lines: Vec<String> = follow
            .iter()
            .take(FOLLOW_UPS)
            .map(|f| format!("- [{}] {}", f.id, f.text))
            .collect();
        let more = match follow.len() - lines.len() {
            0 => String::new(),
            n => format!("\n{n} more come up as these are taken on."),
        };
        parts.push(format!(
            "FOLLOW-UPS that the run so far asks for, worked out by code, most urgent first. Take one \
             on by giving its id as follow_up when you dispatch an intent; the worker then gets \
             what is known about it:\n{}{more}",
            run.boundary.wrap("follow-ups", &lines.join("\n"))
        ));
    }

    let open: Vec<String> = g
        .nodes
        .iter()
        .rev()
        .flat_map(|n| n.left_open.iter().map(move |t| format!("- n{}: {t}", n.id)))
        .take(LEFT_OPEN)
        .collect();
    if !open.is_empty() {
        parts.push(format!(
            "LEFT UNTESTED by workers, newest first:\n{}",
            run.boundary
                .wrap("closing notes of workers", &open.join("\n"))
        ));
    }
    if !trouble.is_empty() {
        parts.push(format!(
            "NOT WORKING:\n{}",
            run.boundary
                .wrap("failures seen in this run", &trouble.join("\n"))
        ));
    }
    parts.extend(effort(&g));
    parts.join("\n\n")
}

/// What is still open when the planner wants to conclude.
pub fn open_work(run: &Run) -> Vec<String> {
    let mut out: Vec<String> = {
        let g = run.graph.lock().expect("graph poisoned");
        g.objectives
            .open()
            .map(|(n, o)| format!("objective {n} is open: {}", o.text))
            .collect()
    };
    out.extend(
        open_follow_ups(run)
            .into_iter()
            .map(|f| format!("follow-up {}: {}", f.id, f.text)),
    );
    let untouched = crate::mapper::untouched(run);
    if untouched > 0 {
        out.push(format!(
            "{untouched} endpoints known were never requested, not even in a sweep"
        ));
    }
    out.extend(crate::coverage::open_work(run));
    out
}

/// The finding an intent follows up, for its worker.
pub fn brief(run: &Run, follow_up: &str) -> Option<String> {
    if let Some(known) = crate::inventory::brief(run, follow_up) {
        return Some(known);
    }
    if let Some(cves) = crate::cves::brief(run, follow_up) {
        return Some(cves);
    }
    if let Some(rest) = crate::approach::brief(run, follow_up) {
        return Some(rest);
    }
    let node: NodeId = follow_up.split_once(":n")?.1.parse().ok()?;
    let findings = run.findings.lock().expect("findings poisoned");
    let f = findings.iter().find(|f| f.node == node)?;
    let state = match (&f.verification, &f.doubt) {
        (Verification::Unverified(why), _) => format!("not confirmed: {why}"),
        (_, Some(why)) => format!("confirmed, but doubted: {why}"),
        _ => "confirmed".into(),
    };
    let text = format!(
        "{}\nClass: {}\nURL: {}\nState: {state}\nDescription: {}\nReproduction: {}\nRequests: {}\n\
         Control: {}",
        f.title,
        f.vuln_type,
        f.url.as_deref().unwrap_or("(none)"),
        f.description,
        f.reproduction,
        f.request_ids.join(", "),
        f.control_id.as_deref().unwrap_or("(none)"),
    );
    Some(format!(
        "This intent follows up finding n{node}. Start from its recorded requests (read_response) \
         instead of finding it again:\n{}",
        run.boundary.wrap("a finding of this run", &text)
    ))
}
