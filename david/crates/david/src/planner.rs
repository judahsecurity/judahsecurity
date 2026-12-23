//! One planner round: read the graph, dispatch zero or more intents, maybe
//! conclude. Each round is a fresh, short conversation.

use std::sync::Arc;

use anthropic::types::beta::messages::{
    BetaMessageParam, BetaStopReason, BetaToolResultBlockParam,
};
use anyhow::{Result, bail};
use chrono::Utc;
use david_core::{
    ChainSpec, ChainStep, DeadEnds, Finding, IntentStatus, NodeId, NodeKind, Severity, Target,
    Verification,
};

use crate::run::Run;
use crate::tools::*;

const MAX_TURNS_PER_ROUND: u32 = 8;
const MAX_DISPATCH_PER_ROUND: usize = 6;

pub struct RoundResult {
    pub dispatched: usize,
    pub proved: bool,
}

pub async fn round(run: &Arc<Run>, number: u32) -> Result<RoundResult> {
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
        s.push_str(&escalations_section(run, &g));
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
                        "analyze_traffic" => match call.parse_input::<AnalyzeTrafficInput>() {
                            Ok(i) => match crate::arsenal::analyze_traffic(run, i, &run.target) {
                                Ok(t) => (t, true),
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
                        "record_chain" => match call.parse_input::<RecordChainInput>() {
                            Ok(i) => match record_chain(run, i).await {
                                Ok(msg) => (msg, true),
                                Err(e) => (e, false),
                            },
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

/// Chain steps that confirmed findings open and the planner has not yet
/// pursued. Each confirmed finding whose class maps to a capability, and that
/// has no escalation intent off it yet, contributes its steps, named with the
/// finding's node so the planner can dispatch_intent from it. Empty (so
/// nothing is added to the situation) when there is nothing to chain.
fn escalations_section(run: &Run, g: &david_core::ExplorationGraph) -> String {
    let findings = run.findings.lock().expect("findings poisoned");
    let mut lines = Vec::new();
    for f in findings
        .iter()
        .filter(|f| f.verification == david_core::Verification::Verified)
        .filter(|f| !g.escalated(f.node))
    {
        for e in david_core::capability::escalations(&f.vuln_type) {
            lines.push(format!(
                "- from n{} ({} on {}): {} [{}]",
                f.node, f.vuln_type, f.host, e.attempt, e.name
            ));
        }
    }
    if lines.is_empty() {
        return String::new();
    }
    format!(
        "\nESCALATIONS AVAILABLE (confirmed capabilities you can chain into higher impact; \
         dispatch_intent from the finding's node to pursue one, and each new step is proved on \
         its own like any finding; skip any that is out of scope or not worth the budget):\n{}\n",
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
    if !matches!(
        from.kind,
        NodeKind::Goal | NodeKind::Fact | NodeKind::Finding
    ) {
        return Err(format!(
            "intents spawn from the goal (n0), a fact, or a confirmed finding to chain it; n{} is \
             none of those",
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

/// Records or updates an attack chain, then refreshes the finding that carries
/// it to Judah.
async fn record_chain(run: &Run, i: RecordChainInput) -> Result<String, String> {
    let severity = Severity::parse(&i.severity).ok_or_else(|| {
        format!(
            "unknown severity {:?}; use info, low, medium, high or critical",
            i.severity
        )
    })?;
    let steps: Vec<ChainStep> = i
        .steps
        .into_iter()
        .map(|s| ChainStep {
            node: s.node,
            does: s.does.trim().to_string(),
            yields: s.yields.trim().to_string(),
        })
        .collect();
    let (chain_id, created) = {
        let mut g = run.graph.lock().expect("graph poisoned");
        g.upsert_chain(ChainSpec {
            title: i.title.clone(),
            impact: i.impact.clone(),
            severity,
            steps,
            demonstrated_by: i.demonstrated_by,
        })?
    };
    let status = sync_chain_finding(run, chain_id);
    let verb = if created { "recorded" } else { "updated" };
    Ok(format!("chain c{chain_id} {verb}. {status}"))
}

/// Builds or refreshes the `attack-chain` finding for a chain and queues it for
/// Judah. The chain is confirmed only when a worker demonstrated it end to end
/// with a finding that is itself confirmed; otherwise it is reported as a lead,
/// with a reason naming the links that are not confirmed. Returns a short
/// status line for the planner.
fn sync_chain_finding(run: &Run, chain_id: usize) -> String {
    let findings = run.findings.lock().expect("findings poisoned").clone();
    let find = |node: NodeId| findings.iter().find(|f| f.node == node).cloned();

    // Snapshot the chain and ensure it has a backing finding node, taking the
    // host from the capabilities it cites.
    let (chain, finding_node, steps_text) = {
        let mut g = run.graph.lock().expect("graph poisoned");
        let chain = g.chain(chain_id).expect("chain exists").clone();
        let host = chain
            .demonstrated_by
            .and_then(find)
            .map(|f| f.host.clone())
            .or_else(|| {
                chain
                    .steps
                    .iter()
                    .find_map(|s| find(s.node).map(|f| f.host.clone()))
            })
            .or_else(|| {
                chain
                    .steps
                    .iter()
                    .find_map(|s| g.node(s.node).and_then(|n| n.asset.clone()))
            })
            .unwrap_or_else(|| run.target.clone());
        let finding_node = match chain.finding_node {
            Some(n) => n,
            None => {
                let n = g.add_chain_finding(&chain.title, Some(host.clone()));
                g.set_chain_finding_node(chain_id, n);
                n
            }
        };
        let steps_text = chain
            .steps
            .iter()
            .enumerate()
            .map(|(k, s)| {
                let what = g
                    .node(s.node)
                    .map(|n| format!("{} n{}", format!("{:?}", n.kind).to_lowercase(), s.node))
                    .unwrap_or_else(|| format!("n{} (missing)", s.node));
                format!("{}. {} ({what}) → yields {}", k + 1, s.does, s.yields)
            })
            .collect::<Vec<_>>()
            .join("\n");
        (chain, finding_node, steps_text)
    };
    let host = run
        .graph
        .lock()
        .expect("graph poisoned")
        .node(finding_node)
        .and_then(|n| n.asset.clone())
        .unwrap_or_else(|| run.target.clone());

    let demonstrated = chain.demonstrated_by.and_then(find);
    let demonstrated_ok = demonstrated
        .as_ref()
        .is_some_and(|f| f.verification == Verification::Verified);

    // Count how each step's capability stands, for the reason and the summary.
    let (mut confirmed, mut unconfirmed, mut facts) = (0usize, 0usize, 0usize);
    for s in &chain.steps {
        match find(s.node) {
            Some(f) if f.verification == Verification::Verified => confirmed += 1,
            Some(_) => unconfirmed += 1,
            None => facts += 1,
        }
    }
    let parts = format!(
        "{} confirmed finding(s), {} unconfirmed finding(s), {} fact(s)",
        confirmed, unconfirmed, facts
    );

    let (verification, proof, request_ids) = if let Some(f) =
        demonstrated.filter(|_| demonstrated_ok)
    {
        (
            Verification::Verified,
            f.proof.clone(),
            f.request_ids.clone(),
        )
    } else {
        let mut ids: Vec<String> = Vec::new();
        for s in &chain.steps {
            if let Some(f) = find(s.node) {
                for r in &f.request_ids {
                    if !ids.contains(r) {
                        ids.push(r.clone());
                    }
                }
            }
        }
        let reason = match chain.demonstrated_by {
            Some(d) => format!(
                "composed from {parts}, but the end-to-end demonstration (finding n{d}) is itself \
                 unverified"
            ),
            None => format!(
                "composed from {parts}; not demonstrated end to end by a single verified finding"
            ),
        };
        (Verification::Unverified(reason), None, ids)
    };

    let status = match &verification {
        Verification::Verified => "confirmed end to end".to_string(),
        Verification::Unverified(why) => why.clone(),
    };

    let description = if chain.impact.is_empty() {
        format!("Attack chain.\n\nSteps:\n{steps_text}")
    } else {
        format!("{}\n\nSteps:\n{steps_text}", chain.impact)
    };
    let finding = Finding {
        node: finding_node,
        intent: None,
        title: chain.title.clone(),
        severity: chain.severity,
        vuln_type: "attack-chain".into(),
        cwe_id: None,
        host,
        url: None,
        description,
        reproduction: steps_text,
        remediation: None,
        request_ids,
        quotes: Vec::new(),
        control_id: None,
        verification,
        proof,
        retests: Vec::new(),
        at: Utc::now(),
    };
    {
        let mut all = run.findings.lock().expect("findings poisoned");
        if let Some(slot) = all.iter_mut().find(|f| f.node == finding_node) {
            *slot = finding.clone();
        } else {
            all.push(finding.clone());
        }
    }
    {
        let mut out = run.outbox.lock().expect("outbox poisoned");
        out.retain(|f| f.node != finding_node);
        out.push(finding);
    }
    format!(
        "{} step(s), {parts}. Status: {status}. Reported as finding n{finding_node}.",
        chain.steps.len()
    )
}
