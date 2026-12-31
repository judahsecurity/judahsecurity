//! What is still untouched when a run is about to end.
//!
//! The planner is good at finding the next promising step and poor at
//! noticing what it never looked at. So before a run ends, code compares what
//! is known about the target with the recorded traffic and hands back what
//! nobody touched. In goal mode each item keeps the run from ending once; in
//! coverage mode, until it is tested or the planner says why it is not.

use std::collections::BTreeSet;

use david_core::{ExplorationGraph, GoalKind, LeadKind};

use crate::endpoints::{Endpoint, Requested, line, line_id};
use crate::run::{Mode, Run, WritePolicy, is_safe_method};

/// Items handed back at once.
const LINES: usize = 60;

pub struct Open {
    pub key: String,
    pub text: String,
}

/// What nobody touched, and what the write policy keeps closed.
pub fn open(run: &Run) -> (Vec<Open>, Vec<String>) {
    let mut open = Vec::new();
    let item = |kind: &str, what: String, why: &str| Open {
        key: format!("{kind} {what}"),
        text: format!("{what}: {why}"),
    };
    {
        let g = run.graph.lock().expect("graph poisoned");
        for goal in g.objectives.unproven() {
            open.push(Open {
                key: format!("goal g{}", goal.id),
                text: format!("g{} is not proven: {}", goal.id, goal.text),
            });
        }
        let aimed_at = |host: &str| g.nodes.iter().any(|n| n.asset.as_deref() == Some(host));
        for (host, seen) in &g.assets {
            if seen.requests == 0 && !aimed_at(host) {
                open.push(item("host", host.clone(), "no request was sent to it"));
            }
        }
        // A confirmed finding's next step that nobody followed.
        for (n, l) in g.open_leads() {
            if l.kind == LeadKind::Chain {
                open.push(Open {
                    key: format!("lead {}", l.key),
                    text: format!(
                        "a confirmed result opens this, nobody followed it (l{n}): {}",
                        l.text
                    ),
                });
            }
        }
    }

    // Everything that was answered, and the part of it that shows more than
    // a refusal to somebody without a session.
    let (mut sent, mut got_in) = (Vec::new(), Vec::new());
    for (method, url, refused) in run
        .ledger
        .map(|e| {
            let refused = matches!(e.status, Some(401 | 403)) && e.party() == Some("anonymous");
            (e.status.is_some() && e.visit.is_none() && e.received.is_none())
                .then(|| (e.method.clone(), e.url.clone(), refused))
        })
        .into_iter()
        .flatten()
    {
        if !refused {
            got_in.extend(Requested::new(&method, &url));
        }
        sent.extend(Requested::new(&method, &url));
    }
    if run.cfg.mode == Mode::Coverage {
        // A sweep only looks at an endpoint; that is not a test.
        sent = crate::mapper::requested(run);
    }
    let accounts = !run.identities.names().is_empty();
    let no_writes = run.approver.policy() == WritePolicy::Deny;
    let map = run.endpoints.lock().expect("endpoints poisoned");
    let ids = |of: Vec<(&Endpoint, bool)>| -> BTreeSet<String> {
        of.into_iter()
            .filter(|(_, used)| *used)
            .map(|(e, _)| line_id(e))
            .collect()
    };
    let got_in = ids(map.with_use(&got_in));
    let mut closed = Vec::new();
    for (e, used) in map.with_use(&sent) {
        let id = line_id(e);
        if !used {
            if no_writes && e.method.as_deref().is_some_and(|m| !is_safe_method(m)) {
                closed.push(line(e, true));
            } else {
                let why = match map.sweep_of(e) {
                    Some(_) => "only swept, never tested",
                    None => "never requested",
                };
                open.push(item("endpoint", id, why));
            }
        } else if accounts && !got_in.contains(&id) {
            open.push(item(
                "account",
                id,
                "refused without a session, and never tried as an account",
            ));
        }
    }
    (open, closed)
}

/// Why the run may not end yet, if so, as text for the planner.
pub fn hold(run: &Run) -> Option<String> {
    if run.budget.in_reserve() || run.budget.exhausted() || run.control.stopping() {
        return None;
    }
    let every = run.cfg.mode == Mode::Coverage;
    let done = |g: &ExplorationGraph| !every && g.objectives.all_proven();
    if done(&run.graph.lock().expect("graph poisoned")) {
        return None;
    }
    let (open, _) = open(run);
    let keys: Vec<String> = open.iter().map(|o| o.key.clone()).collect();
    let held = run
        .graph
        .lock()
        .expect("graph poisoned")
        .holds
        .hold(&keys, every, LINES);
    if held.is_empty() {
        return None;
    }
    tracing::info!("{} untouched item(s) keep the run from ending", held.len());
    let lines: Vec<String> = held
        .iter()
        .filter_map(|(n, key)| {
            let o = open.iter().find(|o| o.key == *key)?;
            Some(format!("[u{n}] {}", o.text))
        })
        .collect();
    Some(format!(
        "The run does not end yet: this was never touched.\n{}\n{} The operator's rules still hold: \
         leave out what they forbid.",
        // The target wrote the names of its endpoints.
        run.boundary.wrap("untouched surface", &lines.join("\n")),
        if every {
            "Dispatch intents that test these, related ones together. Leave one out only for a \
             reason, such as that it does not exist or would end a session: name it in left_out \
             when you call conclude."
        } else {
            "Dispatch intents for what matters here, related ones together. What you judge not \
             worth testing needs nothing: call conclude again, and say in the summary what stays \
             untested."
        }
    ))
}

/// Goals and what stayed untested, for the report.
pub fn report(run: &Run) -> String {
    let (open, closed) = open(run);
    let g = run.graph.lock().expect("graph poisoned");
    let mut s = String::new();
    if !g.objectives.goals.is_empty() {
        s.push_str("## Goals\n\n");
        for goal in &g.objectives.goals {
            let state = match (&goal.proof, goal.kind) {
                (Some(p), _) => format!("**proven** by {}: {}", p.evidence.join(", "), p.reason),
                (None, GoalKind::Outcome) => "**not proven**".into(),
                (None, GoalKind::Survey) => "open-ended, see the findings".into(),
            };
            s.push_str(&format!("- g{} {}: {state}\n", goal.id, goal.text));
        }
        for r in &g.objectives.rules {
            s.push_str(&format!("- Rule: {r}\n"));
        }
        s.push('\n');
    }
    s.push_str("## Left untested\n\n");
    let quiet = |t: &str| t.replace(['`', '\n', '\r'], " ");
    let listed = |o: &&Open| !o.key.starts_with("goal ") && !o.key.starts_with("lead ");
    for o in open.iter().filter(listed) {
        let why = g.holds.reason(&o.key);
        let why = why.map(|w| format!(" ({w})")).unwrap_or_default();
        s.push_str(&format!("- `{}`{why}\n", quiet(&o.text)));
    }
    for c in &closed {
        s.push_str(&format!("- `{}`: writes were not allowed\n", quiet(c)));
    }
    if closed.is_empty() && !open.iter().any(|o| listed(&o)) {
        s.push_str("Nothing that is known.\n");
    }
    s.push('\n');
    s
}

/// One line for the answer on the page.
pub fn untested(run: &Run) -> Option<String> {
    let (open, closed) = open(run);
    let left = open
        .iter()
        .filter(|o| !o.key.starts_with("goal ") && !o.key.starts_with("lead "))
        .count();
    let mut parts = Vec::new();
    if left > 0 {
        parts.push(format!(
            "{left} known hosts or endpoints were left untested"
        ));
    }
    if !closed.is_empty() {
        parts.push(format!(
            "{} endpoints change data and were not tested, because writes were not allowed",
            closed.len()
        ));
    }
    (!parts.is_empty()).then(|| format!("{}.", parts.join("; ")))
}
