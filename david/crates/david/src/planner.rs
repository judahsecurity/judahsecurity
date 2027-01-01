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
    if !concluding {
        crate::cves::refresh(run).await;
    }
    // Read before any lock below is taken: a lock held while waiting for
    // another can stop the run for good.
    let earlier = crate::memory::for_planner(run);
    let endpoints = crate::mapper::for_planner(run);
    let inputs = crate::coverage::for_planner(run);
    let leads = crate::leads::for_planner(run);
    let steer = crate::steer::for_planner(run);
    let known = crate::inventory::for_planner(run);
    let cves = crate::cves::for_planner(run);
    let honeypots = run.honeypot_lines();
    let late = run.callbacks.as_ref().map(|c| {
        c.news(&run.ledger, &run.identities, |intent| {
            let g = run.graph.lock().expect("graph poisoned");
            g.node(intent)
                .is_some_and(|n| n.status == Some(IntentStatus::Running))
        })
    });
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
        if !concluding && run.budget.late() {
            s.push_str(
                "\nLATE: three quarters of the budget are used. Open no new ground. Dispatch only \
                 what proves a finding, finishes a chain or closes an objective.\n",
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
        if let Some(known) = known {
            s.push_str(&format!("\n\n{known}"));
        }
        if let Some(earlier) = earlier.filter(|_| !concluding) {
            s.push_str(&format!("\n\n{earlier}"));
        }
        s.push_str(&format!("\n\n{steer}"));
        if let Some(endpoints) = endpoints {
            s.push_str(&format!("\n\n{endpoints}"));
        }
        if let Some(inputs) = inputs {
            s.push_str(&format!("\n\n{inputs}"));
        }
        if let Some(leads) = leads {
            s.push_str(&format!("\n\n{leads}"));
        }
        if let Some(cves) = cves {
            s.push_str(&format!("\n\n{cves}"));
        }
        if let Some(hosts) = honeypots {
            s.push_str(&format!(
                "\n\nPOSSIBLE HONEYPOTS, judged by David's code from the recorded traffic. A trap \
                 may be built to waste the run or to attack whoever tests it: spend little more \
                 on these hosts, prefer other hosts in scope, tell a worker you send there not \
                 to run files or code taken from them, and name them in your conclusion.\n{hosts}"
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
        let logins = run.identities.sign_ins();
        if !logins.is_empty() {
            s.push_str(&format!(
                "\n\nTest accounts with a password:\n{}",
                run.boundary.wrap("state of the sign-ins", &logins)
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
    let mut reminded = false;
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
                        "list_inputs" => match call.parse_input::<ListInputsInput>() {
                            Ok(i) => (
                                crate::coverage::list(run, i.filter.as_deref(), i.open_only),
                                true,
                            ),
                            Err(e) => (format!("invalid input: {e}"), false),
                        },
                        "set_objectives" => match call.parse_input::<SetObjectivesInput>() {
                            Ok(i) => {
                                let mut g = run.graph.lock().expect("graph poisoned");
                                match g.objectives.add(&i.objectives) {
                                    Ok(_) => (g.objectives.lines().join("\n"), true),
                                    Err(e) => (e, false),
                                }
                            }
                            Err(e) => (format!("invalid input: {e}"), false),
                        },
                        "close_objective" => match call.parse_input::<CloseObjectiveInput>() {
                            Ok(i) => match close_objective(run, i) {
                                Ok(m) => (m, true),
                                Err(e) => (format!("not closed: {e}"), false),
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
                        "record_case" => match call.parse_input::<RecordCaseInput>() {
                            Ok(i) => match crate::worker::record_case(run, i) {
                                Ok(t) => (t, true),
                                Err(e) => (e, false),
                            },
                            Err(e) => (format!("invalid input: {e}"), false),
                        },
                        "prove_goal"
                            if !concluding
                                && !reminded
                                && call.input.get("leave_open").is_none()
                                && has_open_cases(run) =>
                        {
                            reminded = true;
                            let mut note = open_cases_note(run);
                            // Everything that is open at once, not one gate after the other.
                            if let Ok(i) = call.parse_input::<ProveGoalInput>()
                                && let Err(why) = conclusion(run, i, concluding)
                            {
                                note.push_str("\n\n");
                                note.push_str(&why);
                            }
                            (note, false)
                        }
                        "prove_goal" => match call.parse_input::<ProveGoalInput>() {
                            Ok(i) => match conclusion(run, i, concluding) {
                                Ok(summary) => {
                                    run.graph.lock().expect("graph poisoned").goal_proved =
                                        Some(summary);
                                    proved = true;
                                    ("engagement concluded".into(), true)
                                }
                                Err(why) => (why, false),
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

fn close_objective(run: &Run, i: CloseObjectiveInput) -> Result<String, String> {
    // Looked up first: it needs the locks taken below.
    let ids: Vec<String> = i.evidence.iter().map(|e| e.trim().to_string()).collect();
    let kinds: std::collections::HashMap<String, _> = ids
        .iter()
        .filter_map(|id| Some((id.clone(), crate::steer::evidence(run, id)?)))
        .collect();
    let mut g = run.graph.lock().expect("graph poisoned");
    g.objectives.close(i.objective, i.met, ids, &i.note, |id| {
        kinds.get(id).copied()
    })?;
    Ok(g.objectives.lines().join("\n"))
}

/// Shortest reason that counts for ending with work open.
const REASON_MIN: usize = 20;
/// Open points listed when a conclusion is refused.
const OPEN_LISTED: usize = 15;

/// The final summary, or why the run may not end yet. With the budget in its
/// reserve no more work can start, so then what is open is only noted.
fn conclusion(run: &Run, i: ProveGoalInput, last: bool) -> Result<String, String> {
    let open = crate::steer::open_work(run);
    if open.is_empty() {
        return Ok(i.summary);
    }
    let reason = i.leave_open.as_deref().map(str::trim).unwrap_or("");
    if !last && reason.len() < REASON_MIN {
        let shown: Vec<String> = open
            .iter()
            .take(OPEN_LISTED)
            .map(|o| format!("- {o}"))
            .collect();
        let more = match open.len() - shown.len() {
            0 => String::new(),
            n => format!("\n- and {n} more"),
        };
        return Err(format!(
            "not concluded: {} point(s) are open:\n{}{more}\nDispatch intents for what is worth \
             it and close the objectives. To end without the rest, call prove_goal again and say \
             in leave_open why it is not worth testing.",
            open.len(),
            run.boundary.wrap("open work", &shown.join("\n"))
        ));
    }
    let mut summary = i.summary;
    summary.push_str("\n\n**Left open:**\n");
    if !reason.is_empty() {
        summary.push_str(&format!("{reason}\n"));
    }
    for o in open.iter().take(OPEN_LISTED) {
        summary.push_str(&format!("\n- {o}"));
    }
    if open.len() > OPEN_LISTED {
        summary.push_str(&format!("\n- and {} more", open.len() - OPEN_LISTED));
    }
    Ok(summary)
}

fn has_open_cases(run: &Run) -> bool {
    let g = run.graph.lock().expect("graph poisoned");
    !g.open_cases().is_empty()
}

/// Open cases named when the planner wants to conclude.
const CASES_LISTED: usize = 30;

fn open_cases_note(run: &Run) -> String {
    let g = run.graph.lock().expect("graph poisoned");
    let open = g.open_cases();
    let lines: Vec<String> = open
        .iter()
        .take(CASES_LISTED)
        .map(|c| {
            let status = c
                .intents
                .last()
                .and_then(|&i| g.node(i))
                .and_then(|n| n.status)
                .map_or("no intent yet".into(), |s| {
                    format!("intent {}", format!("{s:?}").to_lowercase())
                });
            format!("- c{}: {} ({status})", c.id, c.title)
        })
        .collect();
    format!(
        "not concluded: {} case(s) have no outcome:\n{}\nDispatch those that can be tested, \
         record_case with a blocked_reason those that cannot, and leave those with a queued or \
         running intent to finish: end your turn and you are woken again. To conclude anyway, call \
         prove_goal again: they are then reported as not finished, and queued intents do not run.",
        open.len(),
        lines.join("\n")
    )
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
    run.identities.known(i.identity.as_deref())?;
    let target = Target::new(
        i.vuln_class.as_deref(),
        host.as_deref(),
        i.endpoint.as_deref(),
        i.parameter.as_deref(),
        &i.title,
    )
    .with_identity(i.identity.as_deref());

    let follow_up = match i.follow_up.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(id) => {
            let open = crate::steer::open_follow_ups(run);
            if !open.iter().any(|f| f.id == id) {
                return Err(format!(
                    "not queued: {id:?} is not an open follow-up; it was taken on already or never \
                     existed. Leave follow_up empty for other work"
                ));
            }
            Some(id.to_string())
        }
    };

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
    if !matches!(from.kind, NodeKind::Goal | NodeKind::Fact) {
        return Err(format!(
            "intents spawn from the goal (n0) or a fact; n{} is neither",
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
    if let Some(case) = g.coverage.case_for(&i.title, &target) {
        g.coverage.dispatched(case, id);
    }
    g.set_target(id, target);
    g.nodes[id].follow_up = follow_up;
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
