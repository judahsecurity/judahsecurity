//! Ideas that are neither shown nor ruled out yet, and who follows them.
//!
//! Several workers may follow one idea from different angles at once. Settling
//! it ends the work of the others, so a stuck idea costs no more than it must.

use david_core::{Hypothesis, IntentStatus, Judgement, NodeId, Verification};

use crate::run::Run;
use crate::tools::{OpenHypothesisInput, SettleHypothesisInput};

const OPEN_MAX: usize = 12;
/// Workers on one idea at the same time.
const ANGLES_MAX: usize = 3;
/// Ended intents after which an idea counts as stuck.
const STUCK: usize = 3;

fn number(id: &str) -> Result<usize, String> {
    let t = id.trim();
    t.strip_prefix(['h', 'H'])
        .unwrap_or(t)
        .parse()
        .map_err(|_| format!("{id:?} is not a hypothesis such as h1"))
}

pub fn open(run: &Run, i: OpenHypothesisInput) -> Result<String, String> {
    let (statement, test) = (i.statement.trim(), i.test.trim());
    if statement.len() < 10 || test.len() < 10 {
        return Err("give a statement that can be wrong, and the test that would decide it".into());
    }
    let mut g = run.graph.lock().expect("graph poisoned");
    if let Some((n, h)) = g
        .hypotheses
        .iter()
        .enumerate()
        .find(|(_, h)| david_core::dedup::title_similarity(&h.statement, statement) >= 0.85)
    {
        return Err(format!("that is h{} already, which is {}", n + 1, state(h)));
    }
    if g.hypotheses.iter().filter(|h| h.verdict.is_none()).count() >= OPEN_MAX {
        return Err(format!(
            "{OPEN_MAX} are open already: settle or drop one first"
        ));
    }
    g.hypotheses.push(Hypothesis {
        statement: statement.into(),
        test: test.into(),
        ..Default::default()
    });
    Ok(format!(
        "opened as h{}; name it in dispatch_intent",
        g.hypotheses.len()
    ))
}

fn state(h: &Hypothesis) -> String {
    match h.verdict {
        None => "open".into(),
        Some(v) => format!("{}: {}", v.as_str(), h.why),
    }
}

/// Checks that an intent may follow a hypothesis. Returns its index.
pub fn to_follow(g: &david_core::ExplorationGraph, id: &str) -> Result<usize, String> {
    let n = number(id)?;
    let h = n
        .checked_sub(1)
        .and_then(|n| g.hypotheses.get(n))
        .ok_or_else(|| format!("there is no hypothesis h{n}"))?;
    if h.verdict.is_some() {
        return Err(format!(
            "h{n} is settled as {}. What is new needs a hypothesis of its own",
            state(h)
        ));
    }
    let busy = h.intents.iter().filter(|i| live(g, **i)).count();
    if busy >= ANGLES_MAX {
        return Err(format!("{busy} workers follow h{n} already"));
    }
    Ok(n - 1)
}

fn live(g: &david_core::ExplorationGraph, i: NodeId) -> bool {
    matches!(
        g.node(i).and_then(|n| n.status),
        Some(IntentStatus::Queued | IntentStatus::Running)
    )
}

/// The `settle_hypothesis` tool. `by` is the worker that calls it.
pub fn settle(run: &Run, by: Option<NodeId>, i: SettleHypothesisInput) -> Result<String, String> {
    let n = number(&i.hypothesis)?;
    let why = i.why.trim();
    if why.len() < 10 {
        return Err("say in why what decides it".into());
    }
    let verdict = match i.verdict.trim().to_ascii_lowercase().as_str() {
        "supported" => Judgement::Supported,
        "refuted" => Judgement::Refuted,
        "dropped" => Judgement::Dropped,
        other => {
            return Err(format!(
                "verdict is supported, refuted or dropped, not {other:?}"
            ));
        }
    };
    let (mut requests, mut findings) = (Vec::new(), 0);
    for e in &i.evidence {
        let e = e.trim();
        let node = e.strip_prefix('n').and_then(|n| n.parse::<NodeId>().ok());
        let Some(node) = node else {
            requests.push(e.to_string());
            continue;
        };
        let all = run.findings.lock().expect("findings poisoned");
        let confirmed = all
            .iter()
            .any(|f| f.node == node && f.verification == Verification::Verified);
        if !confirmed {
            return Err(format!(
                "{e} is no confirmed finding; cite the requests behind a fact"
            ));
        }
        findings += 1;
    }
    match verdict {
        Judgement::Dropped => {}
        Judgement::Supported if findings > 0 && requests.is_empty() => {}
        // A refusal can support an idea, such as one about a filter.
        Judgement::Supported => {
            crate::coverage::audit(run, Some("access-control"), None, &requests)?;
        }
        Judgement::Refuted => {
            crate::coverage::audit(run, None, None, &requests)?;
        }
    }
    let mut g = run.graph.lock().expect("graph poisoned");
    let h = n
        .checked_sub(1)
        .and_then(|n| g.hypotheses.get_mut(n))
        .ok_or_else(|| format!("there is no hypothesis h{n}"))?;
    if h.verdict.is_some() {
        return Err(format!("h{n} is settled already as {}", state(h)));
    }
    if by.is_some_and(|b| !h.intents.contains(&b)) {
        return Err(format!(
            "your intent does not follow h{n}; tell the planner in a fact"
        ));
    }
    h.verdict = Some(verdict);
    h.why = why.chars().take(500).collect();
    h.evidence = i.evidence.iter().map(|e| e.trim().to_string()).collect();
    let others: Vec<NodeId> = h
        .intents
        .iter()
        .copied()
        .filter(|i| Some(*i) != by)
        .collect();
    let why = format!("h{n} was settled as {} by other work", verdict.as_str());
    let mut ended = 0;
    for o in others {
        match g.node(o).and_then(|x| x.status) {
            Some(IntentStatus::Queued) => {
                g.set_status(o, IntentStatus::Skipped);
                g.set_outcome(o, &why);
            }
            Some(IntentStatus::Running) => run.control.stop_intent(o, why.clone()),
            _ => continue,
        }
        ended += 1;
    }
    Ok(format!(
        "h{n} is {}{}",
        verdict.as_str(),
        if ended > 0 {
            format!("; {ended} other intent(s) on it end")
        } else {
            String::new()
        }
    ))
}

/// What a worker is told about the idea its intent follows.
pub fn for_worker(g: &david_core::ExplorationGraph, intent: NodeId) -> String {
    g.hypotheses
        .iter()
        .enumerate()
        .find(|(_, h)| h.intents.contains(&intent))
        .map(|(n, h)| {
            format!(
                "Your intent follows hypothesis h{}: {}\nWhat would decide it: {}\nOthers may try \
                 it from another angle; keep to yours. When your requests decide it, call \
                 settle_hypothesis.\n",
                n + 1,
                h.statement,
                h.test
            )
        })
        .unwrap_or_default()
}

pub fn for_planner(g: &david_core::ExplorationGraph) -> String {
    if g.hypotheses.is_empty() {
        return String::new();
    }
    let mut s = String::from("\nHYPOTHESES:\n");
    for (n, h) in g.hypotheses.iter().enumerate() {
        let busy = h.intents.iter().filter(|i| live(g, **i)).count();
        let ended = h.intents.len() - busy;
        s.push_str(&format!("- h{}: {} [{}]", n + 1, h.statement, state(h)));
        if h.verdict.is_none() {
            s.push_str(&format!(
                " Decided by: {}. {busy} intent(s) on it, {ended} ended.",
                h.test
            ));
            if ended >= STUCK && busy == 0 {
                s.push_str(&format!(
                    " STUCK: settle it, drop it, or send up to {ANGLES_MAX} workers at once from \
                     angles not tried yet."
                ));
            }
        }
        s.push('\n');
    }
    s
}

pub fn open_ones(g: &david_core::ExplorationGraph) -> Vec<String> {
    g.hypotheses
        .iter()
        .enumerate()
        .filter(|(_, h)| h.verdict.is_none())
        .map(|(n, h)| format!("hypothesis h{} is not settled: {}", n + 1, h.statement))
        .collect()
}
