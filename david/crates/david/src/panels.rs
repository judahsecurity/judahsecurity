//! What the /agent page's panels show of a run: each intent with what it
//! tested, what came of it, and the requests behind it.
//!
//! David sends the whole picture each time something changes, not the change:
//! the backend then needs no memory of the run, and a resumed run shows the
//! part from before the interruption too. Text is clipped here; the backend
//! redacts it before storing.

use std::collections::HashMap;

use david_core::{EdgeKind, IntentStatus, NodeId, NodeKind, Verification};
use serde_json::{Value, json};

use crate::events::clip;
use crate::run::Run;

/// Newest intents sent. A run rarely has more than a few dozen.
const INTENTS_MAX: usize = 300;
const REQUESTS_MAX: usize = 16;
const FACTS_MAX: usize = 6;

/// Sends the current picture, in service mode only.
pub fn publish(run: &Run) {
    if run.control.events.is_live() {
        run.control.events.emit(snapshot(run));
    }
}

fn snapshot(run: &Run) -> Value {
    let mut requests: HashMap<NodeId, Vec<String>> = HashMap::new();
    for (intent, id) in run.ledger.ids() {
        if let Some(n) = intent {
            requests.entry(n).or_default().push(id);
        }
    }
    let findings = run.findings.lock().expect("findings poisoned").clone();
    let g = run.graph.lock().expect("graph poisoned");
    let intents: Vec<_> = g
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Intent)
        .collect();
    let skip = intents.len().saturating_sub(INTENTS_MAX);
    let intents: Vec<Value> = intents[skip..]
        .iter()
        .map(|n| {
            let sent = requests.remove(&n.id).unwrap_or_default();
            // The last requests are the ones that settled it.
            let last = sent.len().saturating_sub(REQUESTS_MAX);
            let facts: Vec<String> = g
                .edges
                .iter()
                .filter(|e| e.from == n.id && e.kind == EdgeKind::Yields)
                .filter_map(|e| g.node(e.to))
                .take(FACTS_MAX)
                .map(|f| clip(&f.title, 200))
                .collect();
            let proved: Vec<Value> = findings
                .iter()
                .filter(|f| f.intent == Some(n.id))
                .map(|f| {
                    json!({
                        "id": format!("n{}", f.node),
                        "title": clip(&f.title, 200),
                        "severity": f.severity.as_str(),
                        "class": f.vuln_type,
                        "verified": f.verification == Verification::Verified,
                        "url": f.url.as_deref().map(|u| clip(u, 500)),
                        "requests": f.request_ids,
                    })
                })
                .collect();
            let dead: Vec<Value> = g
                .dead_ends
                .items
                .iter()
                .filter(|d| d.intent == n.id)
                .map(|d| json!({ "claim": clip(&d.claim, 200), "requests": d.evidence }))
                .collect();
            let t = n.target.clone().unwrap_or_default();
            json!({
                "id": format!("n{}", n.id),
                "title": clip(&n.title, 240),
                "why": clip(&n.detail, 300),
                "specialist": n.specialist.as_deref().unwrap_or("general"),
                "status": status(n.status),
                "outcome": n.outcome.as_deref().map(|o| clip(o, 600)),
                "class": t.class,
                "host": t.host.or_else(|| n.asset.clone()),
                "endpoint": t.endpoint,
                "requests_sent": sent.len(),
                "requests": sent[last..],
                "facts": facts,
                "findings": proved,
                "dead_ends": dead,
            })
        })
        .collect();
    json!({
        "type": "graph",
        "target": run.target,
        "goal": g.node(0).map(|n| clip(&n.title, 300)),
        "concluded": g.goal_proved.is_some(),
        "intents": intents,
    })
}

fn status(s: Option<IntentStatus>) -> &'static str {
    match s {
        Some(IntentStatus::Queued) | None => "queued",
        Some(IntentStatus::Running) => "running",
        Some(IntentStatus::Done) => "done",
        Some(IntentStatus::Failed) => "failed",
        Some(IntentStatus::Skipped) => "skipped",
    }
}
