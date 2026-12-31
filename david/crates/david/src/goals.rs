//! Splits the operator's request into goals before planning starts, and
//! checks the evidence when the planner says that one is met.
//!
//! The model proposes, code decides: a rule counts only if the operator's own
//! words are quoted for it, and a goal is proven only by a confirmed finding,
//! or by a fact together with quotes that stand in recorded responses.

use std::sync::Arc;

use anthropic::types::beta::messages::{
    BetaEffortLevel, BetaMessageParam, BetaStopReason, BetaToolResultBlockParam,
};
use anyhow::{Result, bail};
use david_core::{GoalKind, GoalProof, NodeKind, Verification};

use crate::run::Run;
use crate::tools::{ProveGoalInput, SetGoalsInput, goal_tools};

const GOALS_MAX: usize = 8;
const RULES_MAX: usize = 20;
const TURNS_MAX: u32 = 3;

type Split = (Vec<(GoalKind, String, Option<String>)>, Vec<String>);

/// Splits the request, once per run. A run never fails over this: if the model
/// gives nothing usable, the request as a whole is one open-ended goal, and
/// planner and workers still read it word for word.
pub async fn settle(run: &Arc<Run>) {
    let request = {
        let g = run.graph.lock().expect("graph poisoned");
        if !g.objectives.pending {
            return;
        }
        g.nodes[david_core::ExplorationGraph::GOAL].title.clone()
    };
    let split = tokio::select! {
        r = ask(run, &request) => r,
        // Still pending, so a resumed run does it.
        _ = run.control.stopped() => return,
    };
    let (goals, rules) = split.unwrap_or_else(|e| {
        tracing::warn!("the request was not split into goals: {e:#}");
        (vec![(GoalKind::Survey, request, None)], Vec::new())
    });
    let shown = {
        let mut g = run.graph.lock().expect("graph poisoned");
        g.objectives.set(goals, rules);
        g.objectives.describe()
    };
    run.control.events.thinking("planning", &shown);
    crate::checkpoint::save(run).await;
}

async fn ask(run: &Run, request: &str) -> Result<Split> {
    let mut params = run.llm.start(
        &crate::prompts::goals(),
        goal_tools(),
        format!(
            "Target: {}\nIn scope: {}\n\nThe operator's request:\n{request}",
            run.target, run.scope_text
        ),
        BetaEffortLevel::Medium,
    );
    let mut affinity = run.llm.planner_affinity();
    for _ in 0..TURNS_MAX {
        if run.budget.exhausted() {
            bail!("the budget is used up");
        }
        let (reply, _) = run.llm.turn(&params, &run.budget, &mut affinity).await?;
        if reply.stop_reason != Some(BetaStopReason::ToolUse) {
            bail!("the model did not set goals: {:?}", reply.stop_reason);
        }
        let mut results: Vec<BetaToolResultBlockParam> = Vec::new();
        for call in reply.tool_uses() {
            let split = call
                .parse_input::<SetGoalsInput>()
                .map_err(|e| format!("invalid input: {e}"))
                .and_then(|i| check(i, request));
            match split {
                Ok(s) => return Ok(s),
                Err(e) => results.push(call.error_result(e)),
            }
        }
        params = params
            .add_message(reply)
            .add_message(BetaMessageParam::user(results));
    }
    bail!("no usable goals after {TURNS_MAX} tries")
}

fn check(i: SetGoalsInput, request: &str) -> Result<Split, String> {
    if i.goals.is_empty() || i.goals.len() > GOALS_MAX {
        return Err(format!("give 1 to {GOALS_MAX} goals"));
    }
    if i.goals.iter().any(|g| g.text.trim().is_empty()) {
        return Err("a goal has no text".into());
    }
    if i.rules.len() > RULES_MAX {
        return Err(format!("give at most {RULES_MAX} rules"));
    }
    let plain = |s: &str| {
        s.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    let said = plain(request);
    for r in &i.rules {
        let quote = plain(&r.quote);
        if r.text.trim().is_empty() || quote.is_empty() || !said.contains(&quote) {
            return Err(format!(
                "the rule {:?} needs a quote copied exactly from the operator's request; leave \
                 out rules the operator did not give",
                r.text
            ));
        }
    }
    let goals = i.goals.into_iter().map(|g| {
        let kind = if g.open_ended {
            GoalKind::Survey
        } else {
            GoalKind::Outcome
        };
        (kind, g.text, g.vuln_class.filter(|_| !g.open_ended))
    });
    Ok((
        goals.collect(),
        i.rules.into_iter().map(|r| r.text).collect(),
    ))
}

/// The `prove_goal` tool. `Err` says what is missing.
pub fn prove(run: &Run, i: ProveGoalInput) -> Result<String, String> {
    if i.reason.trim().is_empty() {
        return Err("say in reason how the evidence meets the goal".into());
    }
    let findings = run.findings.lock().expect("findings poisoned").clone();
    let mut g = run.graph.lock().expect("graph poisoned");
    let mut goal = g
        .objectives
        .get_mut(&i.goal)
        .ok_or_else(|| format!("there is no goal {}", i.goal))?
        .clone();
    let name = format!("g{}", goal.id);
    if goal.kind == GoalKind::Survey {
        return Err(format!(
            "{name} is open-ended, so no single result proves it. Go on testing, and call \
             conclude when the surface is worked through"
        ));
    }
    if goal.proof.is_some() {
        return Err(format!("{name} is already proven"));
    }

    let (mut evidence, mut confirmed, mut facts) = (Vec::new(), Vec::new(), 0);
    for id in &i.evidence {
        let node = id
            .trim()
            .trim_start_matches(['n', 'N'])
            .parse::<usize>()
            .ok()
            .and_then(|n| g.node(n))
            .ok_or_else(|| format!("{id} is not a finding or fact"))?;
        match node.kind {
            NodeKind::Finding => {
                let f = findings.iter().find(|f| f.node == node.id).ok_or_else(|| {
                    format!("{id} was merged into another finding; cite that one")
                })?;
                if let Verification::Unverified(why) = &f.verification {
                    return Err(format!(
                        "finding n{} is not confirmed ({why}), so it proves nothing yet. Dispatch \
                         an intent to confirm it, or conclude and say that the goal is not proven",
                        node.id
                    ));
                }
                confirmed.push(f);
            }
            NodeKind::Fact => facts += 1,
            _ => return Err(format!("{id} is not a finding or fact")),
        }
        evidence.push(format!("n{}", node.id));
    }
    if evidence.is_empty() {
        return Err("cite the finding or facts that meet the goal, such as n7".into());
    }
    if let Some(class) = &goal.vuln_class {
        if !confirmed.iter().any(|f| goal.fits(&f.vuln_type, &f.title)) {
            return Err(format!(
                "{name} is about {class}: only a confirmed finding of that kind proves it"
            ));
        }
    } else if confirmed.is_empty() && facts > 0 {
        // A fact is a worker's word. What the target answered is not.
        if let Verification::Unverified(why) = run.ledger.verify(&i.request_ids, &i.quotes) {
            return Err(format!(
                "a fact alone does not prove a goal: also give request_ids and quotes copied \
                 exactly from those responses ({why})"
            ));
        }
        evidence.extend(i.request_ids.iter().map(|r| r.trim().to_string()));
    }

    goal.proof = Some(GoalProof {
        evidence,
        reason: i.reason.trim().to_string(),
        at: chrono::Utc::now(),
    });
    *g.objectives.get_mut(&i.goal).expect("found above") = goal;
    let mut said = format!("{name} is proven.");
    if g.objectives.all_proven() {
        said.push_str(" Every goal is proven now: call conclude with the final summary.");
    }
    Ok(said)
}
