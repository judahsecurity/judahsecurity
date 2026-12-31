//! One planner round: read the graph, dispatch zero or more intents, maybe
//! conclude. Each round is a fresh, short conversation.

use std::sync::Arc;

use anthropic::types::beta::messages::{
    BetaMessageParam, BetaStopReason, BetaToolResultBlockParam,
};
use anyhow::{Result, bail};
use david_core::{DeadEnds, IntentStatus, NodeKind, Target};

use crate::run::Run;
use crate::tools::*;

const MAX_TURNS_PER_ROUND: u32 = 8;
const MAX_DISPATCH_PER_ROUND: usize = 6;

pub struct RoundResult {
    pub dispatched: usize,
    pub proved: bool,
}

pub async fn round(run: &Arc<Run>, number: u32) -> Result<RoundResult> {
    // Decided once: the round either plans or concludes.
    let concluding = run.budget.in_reserve();
    // Read before any lock below is taken: a lock held while waiting for
    // another can stop the run for good.
    let earlier = crate::memory::for_planner(run);
    let endpoints = crate::mapper::for_planner(run);
    let late = run.callbacks.as_ref().map(|c| {
        c.news(&run.ledger, &run.identities, |intent| {
            let g = run.graph.lock().expect("graph poisoned");
            g.node(intent)
                .is_some_and(|n| n.status == Some(IntentStatus::Running))
        })
    });
    let leads = {
        let mut signals = run.signals.lock().expect("signals poisoned");
        signals.read(&run.ledger);
        let mut covered = run.graph.lock().expect("graph poisoned").targets();
        covered.extend(
            run.findings
                .lock()
                .expect("findings poisoned")
                .iter()
                .map(|f| david_core::signals::target_of(&f.vuln_type, &f.host, f.url.as_deref())),
        );
        signals.open(&covered)
    };
    let steps = next_steps(run);
    let situation = {
        let g = run.graph.lock().expect("graph poisoned");
        let mut s = format!(
            "Planner round {number}.\nBudget used: {}.\nIntents queued: {}, running: {}. Up to {} \
             workers run at once.\n",
            run.budget.summary(),
            g.count_status(IntentStatus::Queued),
            g.count_status(IntentStatus::Running),
            run.cfg.max_workers,
        );
        if concluding {
            s.push_str(
                "\nThe budget is in its wrap-up reserve: no new worker can start. Call prove_goal \
                 now with your final summary: what was established, and what was left untested.\n",
            );
        }
        let steering = run.control.steering.lock().expect("steering poisoned");
        if !steering.is_empty() {
            s.push_str(
                "\nOPERATOR STEERING (from the person running this engagement, most recent last; \
                 follow it within the scope and rules):\n",
            );
            for m in steering.iter().rev().take(10).rev() {
                s.push_str(&format!("- {m}\n"));
            }
        }
        s.push('\n');
        s.push_str(&g.overview());
        if let Some(earlier) = earlier.filter(|_| !concluding) {
            s.push_str(&format!("\n\n{earlier}"));
        }
        if let Some(endpoints) = endpoints {
            s.push_str(&format!("\n\n{endpoints}"));
        }
        if !leads.is_empty() && !concluding {
            let lines: Vec<String> = leads.iter().take(SIGNALS_SHOWN).map(|l| l.line()).collect();
            let more = leads.len().saturating_sub(lines.len());
            s.push_str(&format!(
                "\n\nSIGNALS in the recorded traffic that no intent covers yet (found by fixed \
                 rules, strongest first; leads to test, not findings){}:\n{}",
                if more > 0 {
                    format!(", {more} more follow once these are dealt with")
                } else {
                    String::new()
                },
                run.boundary
                    .wrap("signals from recorded traffic", &lines.join("\n"))
            ));
        }
        if !steps.is_empty() && !concluding {
            let lines: Vec<String> = steps.iter().take(STEPS_SHOWN).map(|c| c.line()).collect();
            s.push_str(&format!(
                "\n\nNEXT STEPS that confirmed findings open (to take one, name it as chain in \
                 dispatch_intent):\n{}",
                lines.join("\n")
            ));
        }
        if let Some(late) = late.filter(|l| !l.is_empty()) {
            let lines: Vec<String> = late.iter().map(crate::callbacks::line).collect();
            s.push_str(&format!(
                "\n\nCallbacks that came after their worker had finished. Each shows that the \
                 target acted on that request; dispatch an intent to work out why and prove it, \
                 naming the request ids:\n{}",
                run.boundary.wrap("callback server", &lines.join("\n"))
            ));
        }
        let saved = run.identities.describe_saved();
        if !saved.is_empty() {
            s.push_str(&format!(
                "\n\nAccounts workers logged into:\n{}",
                run.boundary.wrap("accounts saved in this run", &saved)
            ));
        }
        s
    };
    run.control
        .events
        .thinking("planning", &format!("Planner round {number}"));

    let system = crate::prompts::planner(&run.prompt_context());
    let mut params = run.llm.start(
        &system,
        if concluding {
            concluding_tools()
        } else {
            planner_tools()
        },
        situation,
        run.cfg.planner_effort.clone(),
    );
    let mut dispatched = 0usize;
    let mut cut = 0;
    let mut affinity = run.llm.planner_affinity();

    for _ in 0..MAX_TURNS_PER_ROUND {
        if run.budget.exhausted() {
            break;
        }
        let (reply, _) = run.llm.turn(&params, &run.budget, &mut affinity).await?;
        let said = reply.text();
        if !said.trim().is_empty() {
            run.control.events.thinking("planning", &said);
        }
        match reply.stop_reason {
            Some(BetaStopReason::ToolUse) => {
                let mut results: Vec<BetaToolResultBlockParam> = Vec::new();
                let mut proved = false;
                for call in reply.tool_uses() {
                    let (text, ok) = match call.name.as_str() {
                        "dispatch_intent" => match call.parse_input::<DispatchIntentInput>() {
                            Ok(i) if dispatched >= MAX_DISPATCH_PER_ROUND => (
                                format!(
                                    "not queued: at most {MAX_DISPATCH_PER_ROUND} intents per round ({})",
                                    i.title
                                ),
                                false,
                            ),
                            Ok(i) => match dispatch(run, i).await {
                                Ok(msg) => {
                                    dispatched += 1;
                                    (msg, true)
                                }
                                Err(e) => (e, false),
                            },
                            Err(e) => (format!("invalid input: {e}"), false),
                        },
                        "search_graph" => match call.parse_input::<SearchGraphInput>() {
                            Ok(i) => (
                                run.graph
                                    .lock()
                                    .expect("graph poisoned")
                                    .search(&i.query, 20),
                                true,
                            ),
                            Err(e) => (format!("invalid input: {e}"), false),
                        },
                        "graph_detail" => match call.parse_input::<GraphDetailInput>() {
                            Ok(i) => {
                                let ids: Vec<_> = i.node_ids.into_iter().take(10).collect();
                                (
                                    run.graph.lock().expect("graph poisoned").node_detail(&ids),
                                    true,
                                )
                            }
                            Err(e) => (format!("invalid input: {e}"), false),
                        },
                        "list_endpoints" => match call.parse_input::<ListEndpointsInput>() {
                            Ok(i) => (
                                crate::mapper::list(run, i.filter.as_deref(), i.never_requested),
                                true,
                            ),
                            Err(e) => (format!("invalid input: {e}"), false),
                        },
                        "update_plan" => match call.parse_input::<UpdatePlanInput>() {
                            Ok(i) => {
                                run.graph.lock().expect("graph poisoned").plan = i.notes;
                                ("plan notes saved".into(), true)
                            }
                            Err(e) => (format!("invalid input: {e}"), false),
                        },
                        "prove_goal" => match call.parse_input::<ProveGoalInput>() {
                            Ok(i) => {
                                run.graph.lock().expect("graph poisoned").goal_proved =
                                    Some(i.summary);
                                proved = true;
                                ("engagement concluded".into(), true)
                            }
                            Err(e) => (format!("invalid input: {e}"), false),
                        },
                        other => (format!("unknown tool {other}"), false),
                    };
                    run.control.events.thinking(
                        "planning",
                        &format!("{}: {}", call.name, text.lines().next().unwrap_or("")),
                    );
                    results.push(if ok {
                        call.result(text)
                    } else {
                        call.error_result(text)
                    });
                }
                if proved {
                    return Ok(RoundResult {
                        dispatched,
                        proved: true,
                    });
                }
                params = params
                    .add_message(reply)
                    .add_message(BetaMessageParam::user(results));
                crate::checkpoint::save(run).await;
            }
            Some(BetaStopReason::PauseTurn) => params = params.add_message(reply),
            Some(BetaStopReason::EndTurn) if concluding && !said.trim().is_empty() => {
                // The summary, only not in the tool call.
                run.graph.lock().expect("graph poisoned").goal_proved = Some(said);
                return Ok(RoundResult {
                    dispatched,
                    proved: true,
                });
            }
            Some(BetaStopReason::EndTurn) => break,
            Some(BetaStopReason::Refusal) => {
                bail!("the model declined to plan: {:?}", reply.stop_details)
            }
            Some(BetaStopReason::MaxTokens) if cut < crate::worker::CUT_REPLIES => {
                cut += 1;
                tracing::warn!("a planner reply hit the length limit and is asked for again");
                params = crate::worker::after_cut_reply(params);
            }
            other => bail!("planner stopped: {other:?}"),
        }
    }
    Ok(RoundResult {
        dispatched,
        proved: false,
    })
}

/// Signals and attack-chain steps shown per round.
const SIGNALS_SHOWN: usize = 12;
const STEPS_SHOWN: usize = 10;

/// What the confirmed findings open up, given what else the run knows.
fn next_steps(run: &Run) -> Vec<david_core::chains::Chain> {
    let findings = run.findings.lock().expect("findings poisoned").clone();
    if findings.is_empty() {
        return Vec::new();
    }
    let mut text = crate::mapper::list(run, None, false);
    let taken = {
        let g = run.graph.lock().expect("graph poisoned");
        for n in g.nodes.iter().filter(|n| n.kind == NodeKind::Fact) {
            text.push_str(&format!("\n{} {}", n.title, n.detail));
        }
        g.chains_taken()
    };
    let known = david_core::chains::Known {
        text,
        accounts: run.identities.names().len(),
        writes: run.approver.policy() != crate::run::WritePolicy::Deny,
        browser: run.sandbox.is_some(),
    };
    david_core::chains::next_steps(&findings, &known, &taken)
}

/// Titles at least this similar, on the same host, are worth asking the
/// decision model about when the deterministic rules cannot decide.
const BORDERLINE_MIN: f64 = 0.5;
/// Most borderline intents compared per dispatch.
const BORDERLINE_ASKS: usize = 3;

async fn dispatch(run: &Run, mut i: DispatchIntentInput) -> Result<String, String> {
    let chain = match i.chain.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        Some(id) => {
            let step = next_steps(run)
                .into_iter()
                .find(|c| c.id == id)
                .ok_or_else(|| format!("not queued: {id} is not one of the open next steps"))?;
            i.from_node = step.from;
            Some(step.id)
        }
        None => None,
    };
    let host = match i
        .host
        .as_deref()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
    {
        Some(h) => {
            run.scope.check(&h).map_err(|e| e.to_string())?;
            Some(h)
        }
        None => None,
    };
    run.identities.resolve_name(i.identity.as_deref())?;
    let target = Target::new(
        i.vuln_class.as_deref(),
        host.as_deref(),
        i.endpoint.as_deref(),
        i.parameter.as_deref(),
        &i.title,
    )
    .with_identity(i.identity.as_deref());

    // Borderline cases first, outside the graph lock: the decision model
    // settles what fingerprints and wording cannot.
    if let Some(decider) = &run.decider {
        let candidates = {
            let g = run.graph.lock().expect("graph poisoned");
            if g.in_flight_duplicate(&target, &i.title).is_some() {
                Vec::new()
            } else {
                g.in_flight_borderline(&target, &i.title, BORDERLINE_MIN)
            }
        };
        for (id, title, rationale) in candidates.into_iter().take(BORDERLINE_ASKS) {
            let verdict = decider
                .same_work(
                    &run.llm,
                    &run.budget,
                    (&i.title, &i.rationale),
                    (&title, &rationale),
                    target.host.as_deref(),
                )
                .await;
            if let Some(v) = verdict.filter(|v| v.same) {
                return Err(format!(
                    "not queued: judged the same work as intent n{id} ({title}): {}",
                    v.reason
                ));
            }
        }
    }

    let mut g = run.graph.lock().expect("graph poisoned");
    let from = g
        .node(i.from_node)
        .ok_or_else(|| format!("node n{} does not exist", i.from_node))?;
    if from.kind == NodeKind::Intent {
        return Err(format!(
            "intents spawn from the goal (n0), a fact or a finding; n{} is an intent",
            i.from_node
        ));
    }

    if let Some(dup) = g.in_flight_duplicate(&target, &i.title) {
        let status = g
            .node(dup)
            .and_then(|n| n.status)
            .map(|s| format!("{s:?}").to_lowercase())
            .unwrap_or_default();
        return Err(format!(
            "not queued: intent n{dup} ({status}) already does this work"
        ));
    }

    let mut reopened = None;
    if let Some(dead) = g.dead_ends.matching(&target).cloned() {
        let exists = |id: &str| evidence_exists(run, &g, id);
        DeadEnds::check_reopen(&dead, i.reopen_reason.as_deref(), &i.new_evidence, exists)
            .map_err(|e| format!("not queued: {e}"))?;
        reopened = Some(dead.id);
    }

    let id = g
        .add_intent(i.from_node, &i.title, &i.rationale, host)
        .ok_or("could not add intent")?;
    g.set_target(id, target);
    if let Some(c) = chain {
        g.set_chain(id, &c);
    }
    let note = match reopened {
        Some(d) => {
            g.dead_ends.mark_reopened(d, id);
            format!(" (reopens dead end d{d})")
        }
        None => String::new(),
    };
    drop(g);
    run.intent_ready.notify_one();
    tracing::info!(intent = id, "dispatched: {}{note}", i.title);
    Ok(format!("queued intent n{id}{note}"))
}

/// Whether `id` names evidence that exists: a request with a response (`r12`)
/// or a fact or finding node (`n7`).
fn evidence_exists(run: &Run, g: &david_core::ExplorationGraph, id: &str) -> bool {
    let id = id.trim();
    if id.starts_with('r') {
        return run.ledger.get(id).is_some_and(|e| e.status.is_some());
    }
    id.strip_prefix('n')
        .and_then(|n| n.parse::<usize>().ok())
        .and_then(|n| g.node(n))
        .is_some_and(|n| matches!(n.kind, NodeKind::Fact | NodeKind::Finding))
}
