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

/// The files the operator uploaded, asked for each round because one may
/// arrive during the run. Nothing when there are none or they cannot be read.
async fn uploads_overview(run: &Run) -> String {
    let Some(backend) = &run.backend else {
        return String::new();
    };
    match backend.uploads().await {
        Ok(up) if !up.is_empty() => format!(
            "\nUPLOADED FILES (from the operator; specialist android-surface reads a file of kind \
             apk, ghidra one of kind binary):\n{}\n",
            run.boundary
                .wrap("uploads", &crate::backend::upload_lines(&up))
        ),
        Ok(_) => String::new(),
        Err(e) => {
            tracing::debug!("listing uploads failed: {e}");
            String::new()
        }
    }
}

pub struct RoundResult {
    pub dispatched: usize,
    pub proved: bool,
}

pub async fn round(run: &Arc<Run>, number: u32) -> Result<RoundResult> {
    let uploads = uploads_overview(run).await;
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
        if run.budget.in_reserve() {
            s.push_str(
                "\nThe budget is in its wrap-up reserve: no new worker can start. Call prove_goal \
                 now with your final summary.\n",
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
        s.push_str(&signals_overview(run));
        s.push_str(&frontier_overview(run, &g));
        s.push_str(&app_checks_overview(run, &g));
        s.push_str(&uploads);
        let down = run.tools_down();
        if !down.is_empty() {
            s.push_str(&format!(
                "\nTOOLS OFF FOR THIS RUN (their environment failed; plan without them):\n{}\n",
                down.join("\n")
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
        planner_tools(),
        situation,
        run.cfg.planner_effort.clone(),
    );
    let mut dispatched = 0usize;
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
                        "update_plan" => match call.parse_input::<UpdatePlanInput>() {
                            Ok(i) => {
                                run.graph.lock().expect("graph poisoned").plan = i.notes;
                                ("plan notes saved".into(), true)
                            }
                            Err(e) => (format!("invalid input: {e}"), false),
                        },
                        "prove_goal" => match call.parse_input::<ProveGoalInput>() {
                            Ok(i) => match conclusion(run, i) {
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
            Some(BetaStopReason::EndTurn) => break,
            Some(BetaStopReason::Refusal) => {
                bail!("the model declined to plan: {:?}", reply.stop_details)
            }
            other => bail!("planner stopped: {other:?}"),
        }
    }
    Ok(RoundResult {
        dispatched,
        proved: false,
    })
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
    let specialist = run
        .specialists
        .choose(i.specialist.as_deref(), target.class.as_deref())?
        .map(|s| s.name.clone());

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
    g.set_target(id, target);
    g.set_specialist(id, specialist.clone());
    let mut note = match reopened {
        Some(d) => {
            g.dead_ends.mark_reopened(d, id);
            format!(" (reopens dead end d{d})")
        }
        None => String::new(),
    };
    note.push_str(&match &specialist {
        Some(s) => format!(", specialist {s}"),
        None => ", general worker".into(),
    });
    drop(g);
    run.intent_ready.notify_one();
    tracing::info!(intent = id, "dispatched: {}{note}", i.title);
    Ok(format!("queued intent n{id}{note}"))
}

/// Whether `id` names evidence that exists: a request with a response (`r12`)
/// or a fact or finding node (`n7`).
pub(crate) fn evidence_exists(run: &Run, g: &david_core::ExplorationGraph, id: &str) -> bool {
    let id = id.trim();
    if id.starts_with('r') {
        return run.ledger.get(id).is_some_and(|e| e.status.is_some());
    }
    id.strip_prefix('n')
        .and_then(|n| n.parse::<usize>().ok())
        .and_then(|n| g.node(n))
        .is_some_and(|n| matches!(n.kind, NodeKind::Fact | NodeKind::Finding))
}

/// Signals shown to the planner each round: the weightiest, newest first,
/// bounded so the prompt stays small.
pub const PLANNER_SIGNALS: usize = 12;

fn signals_overview(run: &Run) -> String {
    let all = run.ledger.signals();
    if all.is_empty() {
        return String::new();
    }
    let rank = |w: &str| match w {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    };
    let mut ordered: Vec<(usize, &david_core::Signal)> = all.iter().enumerate().collect();
    ordered.sort_by_key(|(i, s)| (rank(&s.weight), std::cmp::Reverse(*i)));
    let shown: Vec<String> = ordered
        .iter()
        .take(PLANNER_SIGNALS)
        .map(|(_, s)| format!("- {} - {}", s.line(), s.title))
        .collect();
    let more = all.len().saturating_sub(shown.len());
    format!(
        "\nPASSIVE SIGNALS ({} found in recorded traffic, no extra requests; leads, not findings):\n{}{}\n",
        all.len(),
        run.boundary.wrap("signals", &shown.join("\n")),
        if more > 0 {
            format!("\n({more} lower-weight signals not shown)")
        } else {
            String::new()
        }
    )
}

/// Frontier entries shown to the planner each round.
pub const PLANNER_FRONTIER: usize = 15;

/// `g` is the graph the round already holds locked.
fn frontier_overview(run: &Run, g: &david_core::ExplorationGraph) -> String {
    let f = david_core::coverage::frontier(g, &run.ledger.all());
    if f.is_empty() {
        return String::new();
    }
    let shown: Vec<String> = f
        .iter()
        .take(PLANNER_FRONTIER)
        .map(|e| format!("- {}", e.line()))
        .collect();
    format!(
        "\nCOVERAGE FRONTIER ({} endpoints answered in recorded traffic but no intent or dead end \
         covers them; give an intent's endpoint to cover one):\n{}{}\n",
        f.len(),
        shown.join("\n"),
        if f.len() > PLANNER_FRONTIER {
            format!("\n- ... and {} more", f.len() - PLANNER_FRONTIER)
        } else {
            String::new()
        }
    )
}

/// Open app checks shown to the planner each round.
pub const PLANNER_CHECKS: usize = 25;

fn app_checks_overview(run: &Run, g: &david_core::ExplorationGraph) -> String {
    let all = g.app_checks.all().len();
    if all == 0 {
        return String::new();
    }
    let open: Vec<String> = g
        .app_checks
        .open()
        .map(|c| format!("- {}", c.line()))
        .collect();
    let mut s = format!(
        "\nAPP CHECKS ({} of {all} open; {} more need a device, which David does not have). Give a \
         worker the ids it should settle: specialist android-surface for the app itself, the \
         matching one for a backend host:\n",
        open.len(),
        g.app_checks.need_device().count(),
    );
    if !open.is_empty() {
        s.push_str(&run.boundary.wrap(
            "app-checks",
            &open[..open.len().min(PLANNER_CHECKS)].join("\n"),
        ));
        if open.len() > PLANNER_CHECKS {
            s.push_str(&format!("\n... and {} more", open.len() - PLANNER_CHECKS));
        }
        s.push('\n');
    }
    s
}

/// The conclusion, if the engagement may end: no in-scope host left
/// untouched, no app check left open and no endpoint left on the frontier, unless the planner says
/// why they need no testing or the budget is in its reserve.
fn conclusion(run: &Run, i: ProveGoalInput) -> Result<String, String> {
    let (hosts, frontier, checks) = {
        let g = run.graph.lock().expect("graph poisoned");
        (
            david_core::coverage::untested_hosts(&g),
            david_core::coverage::frontier(&g, &run.ledger.all()),
            g.app_checks.open().map(|c| c.line()).collect::<Vec<_>>(),
        )
    };
    if !run.cfg.coverage_gate || (hosts.is_empty() && frontier.is_empty() && checks.is_empty()) {
        return Ok(i.summary);
    }
    let left = || {
        let mut parts = Vec::new();
        if !hosts.is_empty() {
            parts.push(format!(
                "{} in-scope host(s) never tested: {}",
                hosts.len(),
                hosts.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        if !checks.is_empty() {
            parts.push(format!(
                "{} check(s) of the uploaded app still open: {}",
                checks.len(),
                checks[..checks.len().min(5)].join("; ")
            ));
        }
        if !frontier.is_empty() {
            parts.push(format!(
                "{} endpoint(s) seen in traffic but never tested: {}",
                frontier.len(),
                frontier
                    .iter()
                    .take(5)
                    .map(|e| e.line())
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        parts.join("; ")
    };
    if let Some(reason) = i
        .override_reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        return Ok(format!(
            "{}\n\nLeft untested on purpose ({reason}): {}.",
            i.summary,
            left()
        ));
    }
    if run.budget.in_reserve() {
        return Ok(format!(
            "{}\n\nLeft untested when the budget ran out: {}.",
            i.summary,
            left()
        ));
    }
    Err(format!(
        "not concluded: {}. Dispatch intents for them, or call prove_goal again with override_reason \
         saying why they need no testing (it goes into the conclusion).",
        left()
    ))
}
