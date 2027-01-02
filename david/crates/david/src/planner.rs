//! One planner round: read the graph, dispatch zero or more intents, maybe
//! conclude. Each round is a fresh, short conversation.

use std::sync::Arc;

use anthropic::types::beta::messages::{
    BetaMessageParam, BetaStopReason, BetaToolResultBlockParam,
};
use anyhow::{Result, bail};
use david_core::{DeadEnds, IntentStatus, NodeKind, Target};

use crate::run::{Mode, Run, WritePolicy};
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
    let endpoints = crate::mapper::for_planner(run);
    let alike = run.sameness.describe();
    let late = run.callbacks.as_ref().map(|c| {
        c.news(&run.ledger, &run.identities, |intent| {
            let g = run.graph.lock().expect("graph poisoned");
            g.node(intent)
                .is_some_and(|n| n.status == Some(IntentStatus::Running))
        })
    });
    // Chains are worked out from the confirmed findings and the facts that
    // give something; findings are read before the graph is locked.
    crate::signals::offer(run);
    let findings_now = run.findings.lock().expect("findings poisoned").clone();
    let writes_open = run.approver.policy() != WritePolicy::Deny;
    let situation = {
        let mut g = run.graph.lock().expect("graph poisoned");
        g.offer_chains(&findings_now, writes_open);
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
                "\nThe budget is in its wrap-up reserve: no new worker can start. Call conclude \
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
        if let Some(note) = g.holds.note.take().filter(|_| !concluding) {
            s.push_str(&format!(
                "\nYou queued nothing more, so the run was about to end.\n{note}\n"
            ));
        }
        s.push('\n');
        s.push_str(&g.overview());
        let leads = g.describe_leads();
        if !leads.is_empty() {
            s.push_str(&format!(
                "\n{}\nTo follow one, dispatch an intent and name it in `lead`; it is then not \
                 offered again. Leave one for a reason by not taking it.\n",
                leads.trim_end()
            ));
        }
        if let Some(endpoints) = endpoints {
            s.push_str(&format!("\n\n{endpoints}"));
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
        if !alike.is_empty() {
            s.push_str(&format!("\n\nAnswers that mean little:\n{alike}"));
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
                        "lookup_cve" => match call.parse_input::<LookupCveInput>() {
                            Ok(i) => match crate::cve::lookup_cve(run, &i.id).await {
                                Ok(text) => (text, true),
                                Err(e) => (e, false),
                            },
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
                            Ok(i) => match crate::goals::prove(run, i) {
                                Ok(msg) => (msg, true),
                                Err(e) => (format!("not proven: {e}"), false),
                            },
                            Err(e) => (format!("invalid input: {e}"), false),
                        },
                        "conclude" => match call.parse_input::<ConcludeInput>() {
                            Ok(i) => match conclude(run, i, number) {
                                Ok(()) => {
                                    proved = true;
                                    ("engagement concluded".into(), true)
                                }
                                Err(e) => (e, false),
                            },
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
            Some(BetaStopReason::EndTurn) => {
                // Every goal is proven, which ends a run in goal mode.
                let mut g = run.graph.lock().expect("graph poisoned");
                let proved = run.cfg.mode == Mode::Goal && g.objectives.all_proven();
                if proved {
                    g.goal_proved = Some(match said.trim() {
                        "" => g.objectives.describe(),
                        said => said.to_string(),
                    });
                }
                return Ok(RoundResult { dispatched, proved });
            }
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

/// Ends the engagement, unless something known was never touched.
fn conclude(run: &Run, i: ConcludeInput, round: u32) -> Result<(), String> {
    let mut wrong = Vec::new();
    {
        let mut g = run.graph.lock().expect("graph poisoned");
        for out in &i.left_out {
            for id in &out.items {
                wrong.extend(g.holds.leave_out(id, &out.reason).err());
            }
        }
    }
    // After the last round nobody could act on what is held up.
    if round < run.cfg.max_planner_rounds
        && let Some(held) = crate::gate::hold(run)
    {
        wrong.push(held);
        return Err(wrong.join("\n"));
    }
    run.graph.lock().expect("graph poisoned").goal_proved = Some(i.summary);
    Ok(())
}

/// Titles at least this similar, on the same host, are worth asking the
/// decision model about when the deterministic rules cannot decide.
const BORDERLINE_MIN: f64 = 0.5;
/// Most borderline intents compared per dispatch.
const BORDERLINE_ASKS: usize = 3;

async fn dispatch(run: &Run, i: DispatchIntentInput) -> Result<String, String> {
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

    // A lead must exist and still be open before it is taken.
    if let Some(lead) = i.lead.as_deref().map(str::trim).filter(|l| !l.is_empty()) {
        let g = run.graph.lock().expect("graph poisoned");
        if g.leads.get(lead).is_none() {
            return Err(format!("not queued: no lead {lead}"));
        }
    }
    // A named skill must be one the run offers.
    let skill = match i.skill.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            let skills = crate::skills::current();
            let known = skills.names(run.sandbox.is_some());
            if !known.contains(&s) {
                return Err(format!(
                    "not queued: no skill {s}; the skills are: {}",
                    known.join(", ")
                ));
            }
            Some(s.to_string())
        }
        None => None,
    };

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
    if let Some(skill) = skill {
        g.set_skills(id, vec![skill]);
    }
    if let Some(lead) = i.lead.as_deref().map(str::trim).filter(|l| !l.is_empty()) {
        g.leads.take(lead, id);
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
