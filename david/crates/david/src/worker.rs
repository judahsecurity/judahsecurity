//! A worker claims one intent and runs it to the end in its own conversation.

use std::sync::Arc;

use anthropic::types::beta::messages::{
    BetaClearToolUses20250919Edit, BetaClearToolUses20250919EditKeep,
    BetaClearToolUses20250919EditTrigger, BetaContextManagementConfig, BetaInputTokensClearAtLeast,
    BetaMessageParam, BetaStopReason, BetaToolResultBlockParam, BetaToolUseBlock,
};
use chrono::Utc;
use david_core::{
    ExplorationGraph, Finding, IntentStatus, LoopGuard, NodeId, Severity, Target, Verdict,
};
use serde_json::Value;

use crate::checkpoint::{self, PendingCall, WorkerState};
use crate::decide::FindingBrief;
use crate::llm::Affinity;
use crate::net::HttpCall;
use crate::prove::{replayable, settle_identity};
use crate::run::{Run, WritePolicy, WriteRequest, is_safe_method};
use crate::tools::*;

/// Characters of a response body shown to the model.
/// Bytes of a response body shown with the request. The rest stays in the
/// ledger, where `read_response` can page through or search it.
const BODY_PREVIEW: usize = 4_000;
/// Largest slice `read_response` returns at once.
const READ_MAX: usize = 12_000;
/// Matches `read_response` returns for a search.
const FIND_MAX: usize = 20;
/// Bytes of context on each side of a match.
const FIND_CONTEXT: usize = 160;

/// Server-side clearing of old tool results in a worker's conversation:
/// once input passes `CLEAR_TRIGGER` tokens, all but the newest `CLEAR_KEEP`
/// tool results are cleared, in steps of at least `CLEAR_AT_LEAST` tokens so
/// the prompt cache is not invalidated for small gains. Small records are
/// never cleared. Responses stay in the ledger for `read_response`.
const CLEAR_TRIGGER: i64 = 60_000;
const CLEAR_KEEP: i64 = 6;
const CLEAR_AT_LEAST: i64 = 15_000;
const NEVER_CLEARED: &[&str] = &[
    "record_fact",
    "record_dead_end",
    "record_finding",
    "finish_intent",
    "graph_detail",
];

pub struct WorkerOutcome {
    pub intent: NodeId,
    pub status: IntentStatus,
    pub summary: String,
}

enum Step {
    Continue,
    Finish {
        status: IntentStatus,
        summary: String,
    },
}

/// `s[start..start+len]`, moved inward to character boundaries.
fn slice_bytes(s: &str, start: usize, len: usize) -> &str {
    let mut a = start.min(s.len());
    while !s.is_char_boundary(a) {
        a += 1;
    }
    let mut b = a.saturating_add(len).min(s.len());
    while !s.is_char_boundary(b) {
        b -= 1;
    }
    &s[a..b]
}

pub(crate) fn parse_severity(s: &str) -> Option<Severity> {
    Some(match s.trim().to_ascii_lowercase().as_str() {
        "info" | "informational" => Severity::Info,
        "low" => Severity::Low,
        "medium" | "moderate" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => return None,
    })
}

/// What `intent` recorded from the given points on: its requests, facts,
/// findings and dead ends, one per line.
fn recorded_since(
    run: &Run,
    g: &ExplorationGraph,
    intent: NodeId,
    requests: usize,
    nodes: usize,
    dead_ends: usize,
) -> Vec<String> {
    let mut out: Vec<String> = run
        .ledger
        .all()
        .iter()
        .skip(requests)
        .filter(|e| e.intent == Some(intent))
        .map(|e| {
            let status = e.status.map_or("no response".into(), |s| s.to_string());
            format!("{}: {} {} -> {status}", e.id, e.method, e.url)
        })
        .collect();
    out.extend(
        g.yields_of(intent)
            .filter(|n| n.id >= nodes)
            .map(|n| format!("n{} ({:?}): {}", n.id, n.kind, n.title)),
    );
    out.extend(
        g.dead_ends
            .items
            .iter()
            .skip(dead_ends)
            .filter(|d| d.intent == intent)
            .map(|d| format!("d{} (dead end): {}", d.id, d.claim)),
    );
    out
}

/// Lines of recorded work shown after a restart; the newest matter most.
const RECOVERED_LISTED: usize = 40;

fn list_recovered(run: &Run, lines: &[String]) -> String {
    if lines.is_empty() {
        return "Nothing they did was recorded.".into();
    }
    let skipped = lines.len().saturating_sub(RECOVERED_LISTED);
    let mut s = String::new();
    if skipped > 0 {
        s.push_str(&format!("({skipped} earlier ones left out)\n"));
    }
    s.push_str(&lines[skipped..].join("\n"));
    // URLs and titles can carry text the target chose.
    format!("Recorded:\n{}", run.boundary.wrap("before the restart", &s))
}

/// Results for calls that were cut off by a restart. The calls are not run
/// again here: one of them may have changed state on the target, and only the
/// model can judge whether repeating it is safe.
fn interrupted_results(
    run: &Run,
    intent: NodeId,
    w: &WorkerState,
) -> Vec<BetaToolResultBlockParam> {
    let lines = {
        let g = run.graph.lock().expect("graph poisoned");
        recorded_since(
            run,
            &g,
            intent,
            w.requests_before,
            w.nodes_before,
            w.dead_ends_before,
        )
    };
    let what = list_recovered(run, &lines);
    w.pending
        .iter()
        .enumerate()
        .map(|(k, call)| {
            let text = if k == 0 {
                format!(
                    "David was restarted while this turn's {} tool call(s) were running, so \
                     their results are lost. Each may have run fully, partly or not at all. \
                     {what}\nUse what is recorded instead of repeating it. Before repeating a \
                     request that changes state on the target, check with a read-only request \
                     whether it already took effect.",
                    w.pending.len()
                )
            } else {
                format!("Interrupted by the same restart ({}).", call.name)
            };
            BetaToolResultBlockParam::new(call.id.clone())
                .add_block(anthropic::types::beta::messages::BetaTextBlockParam::new(
                    text,
                ))
                .is_error(true)
        })
        .collect()
}

/// Runs a claimed intent to its end. `saved` is the conversation of a worker
/// that was cut off; `resumed` is true for such a worker even if its
/// conversation could not be read back.
pub async fn run_intent(
    run: Arc<Run>,
    intent: NodeId,
    mut affinity: Affinity,
    saved: Option<WorkerState>,
    resumed: bool,
) -> WorkerOutcome {
    let (title, rationale, asset, acting_as, specialist_name) = {
        let g = run.graph.lock().expect("graph poisoned");
        let n = g.node(intent).expect("claimed intent exists");
        (
            n.title.clone(),
            n.detail.clone(),
            n.asset.clone(),
            n.target.as_ref().and_then(|t| t.identity.clone()),
            n.specialist.clone(),
        )
    };
    // A specialist missing now (a resumed run without its pack) leaves the
    // general worker.
    let specialist = specialist_name.as_deref().and_then(|n| {
        let s = run.specialists.get(n);
        if s.is_none() {
            tracing::warn!(
                intent,
                "specialist {n} is not loaded; the general worker takes it"
            );
        }
        s
    });
    let verb = if resumed { "resumed" } else { "started" };
    tracing::info!(intent, "worker {verb}: {title}");
    run.control
        .events
        .thinking("testing", &format!("Worker n{intent} {verb}: {title}"));

    let brief = {
        let g = run.graph.lock().expect("graph poisoned");
        let mut brief = format!(
            "Your intent [n{intent}]: {title}\nRationale: {rationale}\nHost: {}\n{}\n\
             What the engagement knows so far:\n{}",
            asset.as_deref().unwrap_or("(any in scope)"),
            acting_as
                .as_deref()
                .map(|a| format!("Act as identity: {a} (pass as_identity on your requests)\n"))
                .unwrap_or_default(),
            g.overview()
        );
        if resumed {
            let lines = recorded_since(&run, &g, intent, 0, 0, 0);
            brief.push_str(&format!(
                "\n\nAn earlier worker began this intent and was cut off by a restart. Continue \
                 from its work rather than repeating it. {}",
                list_recovered(&run, &lines)
            ));
        }
        brief
    };

    // Every worker of the run gets the same system prompt and tools, so the
    // cached prefix is shared. What differs (the specialist's method, the
    // intent) comes after it; tool limits are enforced when a tool is called.
    let system = crate::prompts::worker(&run.prompt_context());
    let tools = worker_tools(
        run.sandbox.is_some(),
        !run.identities.is_empty(),
        run.identities.any_login(),
        run.backend.is_some(),
    );
    let brief = match specialist {
        Some(sp) => format!(
            "You are the {} specialist. Your methodology (it applies within every rule of \
             the system prompt):\n\n{}\n\nYour tools: {}.\n\n{brief}",
            sp.name,
            sp.skill,
            sp.tool_names()
        ),
        None => brief,
    };
    let down = run.tools_down();
    let brief = if down.is_empty() {
        brief
    } else {
        format!(
            "{brief}\n\nTools off for this run (their environment failed; work without them):\n{}",
            down.join("\n")
        )
    };
    let mut params = run
        .llm
        .start(&system, tools, brief, run.cfg.worker_effort.clone())
        .add_beta("context-management-2025-06-27")
        .context_management(
            BetaContextManagementConfig::new().add_edit(
                BetaClearToolUses20250919Edit::new()
                    .trigger(BetaClearToolUses20250919EditTrigger::input_tokens(
                        CLEAR_TRIGGER,
                    ))
                    .keep(BetaClearToolUses20250919EditKeep::tool_uses(CLEAR_KEEP))
                    .clear_at_least(BetaInputTokensClearAtLeast::new(CLEAR_AT_LEAST))
                    .exclude_tools(
                        NEVER_CLEARED
                            .iter()
                            .map(|t| t.to_string())
                            .collect::<Vec<_>>(),
                    ),
            ),
        );
    let limits = run.budget.limits();
    let mut guard = LoopGuard::default();
    let mut spent = 0u64;
    let mut first_turn = 0u64;
    if let Some(mut w) = saved {
        if !w.pending.is_empty() {
            let results = interrupted_results(&run, intent, &w);
            w.messages.push(BetaMessageParam::user(results));
        }
        params.messages = w.messages;
        guard = w.guard;
        spent = w.spent;
        first_turn = w.turn;
    }

    for turn in first_turn..limits.intent_turns {
        if run.budget.exhausted() {
            return finish(
                &run,
                intent,
                IntentStatus::Failed,
                "run budget exhausted".into(),
            );
        }
        if spent >= limits.intent_tokens {
            return finish(
                &run,
                intent,
                IntentStatus::Failed,
                format!(
                    "intent token budget ({}) used up after {turn} turns",
                    limits.intent_tokens
                ),
            );
        }
        let (reply, tokens) = match run.llm.turn(&params, &run.budget, &mut affinity).await {
            Ok(r) => r,
            Err(e) => {
                return finish(
                    &run,
                    intent,
                    IntentStatus::Failed,
                    format!("model call failed: {e}"),
                );
            }
        };
        spent += tokens;

        match reply.stop_reason {
            Some(BetaStopReason::ToolUse) => {
                let calls: Vec<BetaToolUseBlock> = reply.tool_uses().cloned().collect();
                run.transcripts.said(intent, &reply.text());
                // Saved before any call runs, so a restart knows they may have.
                params = params.add_message(reply);
                let mut state = {
                    let g = run.graph.lock().expect("graph poisoned");
                    WorkerState {
                        messages: params.messages.clone(),
                        guard: guard.clone(),
                        turn: turn + 1,
                        spent,
                        pending: calls
                            .iter()
                            .map(|c| PendingCall {
                                id: c.id.clone(),
                                name: c.name.clone(),
                            })
                            .collect(),
                        requests_before: run.ledger.len(),
                        nodes_before: g.nodes.len(),
                        dead_ends_before: g.dead_ends.items.len(),
                    }
                };
                checkpoint::save_worker(&run, intent, state.clone()).await;
                let mut results: Vec<BetaToolResultBlockParam> = Vec::new();
                let mut finished = None;
                for call in &calls {
                    let (result, step) = run_tool(&run, intent, call, &mut guard).await;
                    results.push(result);
                    if let Step::Finish { status, summary } = step {
                        finished = Some((status, summary));
                    }
                }
                if let Some((status, summary)) = finished {
                    return finish(&run, intent, status, summary);
                }
                params = params.add_message(BetaMessageParam::user(results));
                // The state first: the results name facts and findings in it.
                checkpoint::save(&run).await;
                state.messages.clone_from(&params.messages);
                state.guard = guard.clone();
                state.pending.clear();
                checkpoint::save_worker(&run, intent, state).await;
            }
            Some(BetaStopReason::PauseTurn) => params = params.add_message(reply),
            Some(BetaStopReason::EndTurn) => {
                let text = reply.text();
                let summary = if text.trim().is_empty() {
                    "worker ended without a summary".into()
                } else {
                    text
                };
                return finish(&run, intent, IntentStatus::Done, summary);
            }
            Some(BetaStopReason::Refusal) => {
                return finish(
                    &run,
                    intent,
                    IntentStatus::Failed,
                    format!("the model declined this intent: {:?}", reply.stop_details),
                );
            }
            other => {
                return finish(
                    &run,
                    intent,
                    IntentStatus::Failed,
                    format!("worker stopped: {other:?}"),
                );
            }
        }
    }
    finish(
        &run,
        intent,
        IntentStatus::Failed,
        format!("no conclusion after {} turns", limits.intent_turns),
    )
}

/// Takes `host`'s mutation lease for `intent`, waiting up to `lease_wait`
/// for another intent to release it.
/// The host's write lock, for other modules.
pub(crate) async fn acquire_lease(
    run: &Arc<Run>,
    intent: NodeId,
    host: &str,
) -> Result<(), String> {
    acquire_mutation_lease(run, intent, host).await
}

/// An identity's exchange settled (cookies absorbed, secrets scrubbed), for other modules.
pub(crate) fn settle(run: &Run, id: &crate::identities::Identity, ex: &mut david_core::Exchange) {
    settle_identity(&run.identities, id, ex)
}

pub(crate) async fn acquire_mutation_lease(
    run: &Arc<Run>,
    intent: NodeId,
    host: &str,
) -> Result<(), String> {
    let held = {
        let leases = run.leases.lock().expect("leases poisoned");
        leases.holder(host) == Some(intent)
    };
    let deadline = tokio::time::Instant::now() + run.cfg.lease_wait;
    loop {
        // Register for the release signal before checking, so a release
        // between the check and the wait is not missed.
        let released = run.lease_released.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        let taken = run
            .leases
            .lock()
            .expect("leases poisoned")
            .try_acquire(host, intent);
        let holder = match taken {
            Ok(()) => {
                // Saved before the request goes out, so after a restart no
                // other intent changes this host while the outcome is unknown.
                if !held {
                    checkpoint::save(run).await;
                }
                return Ok(());
            }
            Err(h) => h,
        };
        if tokio::time::timeout_at(deadline, released).await.is_err() {
            return Err(format!(
                "intent n{holder} is changing state on {host}; only one intent may do that at a \
                 time. Continue with read-only requests, or finish and leave the write for later"
            ));
        }
    }
}

fn finish(run: &Run, intent: NodeId, status: IntentStatus, summary: String) -> WorkerOutcome {
    if run
        .leases
        .lock()
        .expect("leases poisoned")
        .release_all(intent)
    {
        run.lease_released.notify_waiters();
    }
    {
        let mut g = run.graph.lock().expect("graph poisoned");
        g.set_status(intent, status);
        g.set_outcome(intent, &summary);
    }
    tracing::info!(
        intent,
        ?status,
        "worker end: {}",
        summary.lines().next().unwrap_or("")
    );
    run.control.events.thinking(
        "testing",
        &format!(
            "Worker n{intent} {}: {}",
            format!("{status:?}").to_lowercase(),
            summary.lines().next().unwrap_or("")
        ),
    );
    WorkerOutcome {
        intent,
        status,
        summary,
    }
}

async fn run_tool(
    run: &Arc<Run>,
    intent: NodeId,
    call: &BetaToolUseBlock,
    guard: &mut LoopGuard,
) -> (BetaToolResultBlockParam, Step) {
    let input: Value = serde_json::to_value(&call.input).unwrap_or(Value::Null);
    if let Some(why) = not_for_this_worker(run, intent, &call.name) {
        return (call.error_result(why), Step::Continue);
    }
    match guard.check(&call.name, &input) {
        Verdict::Allow => {}
        Verdict::Refuse(why) => return (call.error_result(why), Step::Continue),
        Verdict::Stop(why) => {
            return (
                call.error_result(why.clone()),
                Step::Finish {
                    status: IntentStatus::Failed,
                    summary: why,
                },
            );
        }
    }
    let who = format!("n{intent}");
    run.control.events.tool_start(&who, &call.name, &input);
    let recorded_before = run.ledger.len();
    let (mut result, ok, step) = dispatch(run, intent, call).await;
    result.push_str(&signal_note(run, intent, recorded_before));
    run.control
        .events
        .tool_complete(&who, &call.name, ok, &result);
    guard.record(&call.name, &input, ok);
    run.transcripts
        .tool(intent, &call.name, &input, &result, ok);
    let block = if ok {
        call.result(result)
    } else {
        call.error_result(result)
    };
    (block, step)
}

/// Why this worker may not call `tool`: its specialist's method leaves it out.
fn not_for_this_worker(run: &Run, intent: NodeId, tool: &str) -> Option<String> {
    let name = run
        .graph
        .lock()
        .expect("graph poisoned")
        .node(intent)
        .and_then(|n| n.specialist.clone())?;
    let sp = run.specialists.get(&name)?;
    (!sp.allows(tool)).then(|| {
        format!(
            "{tool} is not one of the {name} specialist's tools ({})",
            sp.tool_names()
        )
    })
}

/// Passive signals in the requests this intent just made, for its tool
/// result. Quotes are the target's words, so they sit inside the boundary.
fn signal_note(run: &Run, intent: NodeId, recorded_before: usize) -> String {
    let mine: Vec<String> = run
        .ledger
        .recorded_after(recorded_before)
        .into_iter()
        .filter(|(_, i)| *i == Some(intent))
        .map(|(id, _)| id)
        .collect();
    if mine.is_empty() {
        return String::new();
    }
    let fresh: Vec<String> = run
        .ledger
        .signals()
        .into_iter()
        .filter(|s| mine.contains(&s.request_id))
        .take(8)
        .map(|s| format!("{} - {}", s.line(), s.title))
        .collect();
    if fresh.is_empty() {
        return String::new();
    }
    format!(
        "\nPassive signals (leads from the responses, not findings; confirm before recording):\n{}",
        run.boundary.wrap("signals", &fresh.join("\n"))
    )
}

async fn dispatch(run: &Arc<Run>, intent: NodeId, call: &BetaToolUseBlock) -> (String, bool, Step) {
    macro_rules! input {
        ($t:ty) => {
            match call.parse_input::<$t>() {
                Ok(v) => v,
                Err(e) => return (format!("invalid input: {e}"), false, Step::Continue),
            }
        };
    }
    match call.name.as_str() {
        "http_request" => {
            let i = input!(HttpRequestInput);
            let r = http_request(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "run_command" => {
            let i = input!(RunCommandInput);
            let r = run_command(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "race_probe" => {
            let i = input!(RaceProbeInput);
            let r = crate::probe::race_probe(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "blind_diff" => {
            let i = input!(BlindDiffInput);
            let r = blind_diff(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "relogin" => {
            let i = input!(ReloginInput);
            let r = match run.identities.resolve_name(Some(&i.identity)) {
                Ok(Some(id)) => crate::login::login(run, id, Some(intent)).await,
                Ok(None) => Err("anonymous has no session to renew".into()),
                Err(e) => Err(e),
            };
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "browse" => {
            let i = input!(BrowseInput);
            let r = browse(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "compare_identities" => {
            let i = input!(CompareIdentitiesInput);
            let r = compare_identities(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "race_requests" => {
            let i = input!(RaceRequestsInput);
            let r = race_requests(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        crate::backend::LIST => {
            let r = crate::backend::list_uploads(run).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        crate::backend::APK => {
            let i = input!(AnalyzeApkInput);
            let r = crate::backend::analyze_apk(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        crate::backend::BINARY => {
            let i = input!(AnalyzeBinaryInput);
            let r = crate::backend::analyze_binary(run, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        crate::backend::INSPECT => {
            let i = input!(InspectBinaryInput);
            let r = crate::backend::inspect_binary(run, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        crate::backend::APP_CHECK => {
            let i = input!(RecordAppCheckInput);
            let r = crate::backend::record_app_check(run, i);
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        crate::backend::BBOT => {
            let i = input!(BbotReconInput);
            let r = crate::backend::bbot_recon(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        crate::backend::SUBDOMAINS => {
            let i = input!(FindSubdomainsInput);
            let r = crate::backend::find_subdomains(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        crate::backend::APP_RISK => {
            let i = input!(RecordAppRiskInput);
            let r = crate::backend::record_app_risk(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "read_response" => {
            let i = input!(ReadResponseInput);
            let r = read_response(run, i);
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "search_transcripts" => {
            let i = input!(SearchTranscriptsInput);
            let hits = run.transcripts.search(&i.query, intent, i.intent);
            let out = if hits.is_empty() {
                format!(
                    "nothing in other workers' transcripts matches {:?}",
                    i.query
                )
            } else {
                // Tool results quote the target, so the hits sit inside the boundary.
                run.boundary.wrap("transcripts", &hits.join("\n"))
            };
            (out, true, Step::Continue)
        }
        "search_graph" => {
            let i = input!(SearchGraphInput);
            let out = run
                .graph
                .lock()
                .expect("graph poisoned")
                .search(&i.query, 20);
            (out, true, Step::Continue)
        }
        "graph_detail" => {
            let i = input!(GraphDetailInput);
            let ids: Vec<_> = i.node_ids.into_iter().take(10).collect();
            let out = run.graph.lock().expect("graph poisoned").node_detail(&ids);
            (out, true, Step::Continue)
        }
        "dns_lookup" => {
            let i = input!(DnsLookupInput);
            match run.net.resolve(&i.host).await {
                Ok(ips) => {
                    run.graph
                        .lock()
                        .expect("graph poisoned")
                        .discover_asset(&i.host.to_ascii_lowercase());
                    let lines: Vec<String> = ips
                        .iter()
                        .map(|(ip, internal)| {
                            if *internal {
                                format!("{ip} (internal: requests to it are refused)")
                            } else {
                                ip.to_string()
                            }
                        })
                        .collect();
                    (
                        format!("{} resolves to:\n{}", i.host, lines.join("\n")),
                        true,
                        Step::Continue,
                    )
                }
                Err(e) => (e, false, Step::Continue),
            }
        }
        "record_fact" => {
            let i = input!(RecordFactInput);
            let host = i.host.map(|h| h.to_ascii_lowercase());
            let mut g = run.graph.lock().expect("graph poisoned");
            if let Some(h) = &host
                && run.scope.allows(h)
            {
                g.discover_asset(h);
            }
            let id = g.add_fact(intent, &i.title, &i.detail, host);
            (format!("recorded fact n{id}"), true, Step::Continue)
        }
        "record_finding" => {
            let i = input!(RecordFindingInput);
            record_finding(run, intent, i).await
        }
        "record_dead_end" => {
            let i = input!(RecordDeadEndInput);
            record_dead_end(run, intent, i)
        }
        "finish_intent" => {
            let i = input!(FinishIntentInput);
            let status = if i.status.trim().eq_ignore_ascii_case("failed") {
                IntentStatus::Failed
            } else {
                IntentStatus::Done
            };
            (
                "intent closed".into(),
                true,
                Step::Finish {
                    status,
                    summary: i.summary,
                },
            )
        }
        other => (format!("unknown tool {other}"), false, Step::Continue),
    }
}

async fn http_request(
    run: &Arc<Run>,
    intent: NodeId,
    i: HttpRequestInput,
) -> Result<String, String> {
    // Scope first, so an out-of-scope write never reaches the operator.
    let (_, host) = run.net.check_url(&i.url)?;
    if !is_safe_method(&i.method) {
        acquire_mutation_lease(run, intent, &host).await?;
        run.approver
            .approve(WriteRequest {
                intent,
                tool: "http_request",
                method: &i.method,
                url: &i.url,
                host: &host,
                requests: 1,
            })
            .await?;
    }
    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    let mut headers: Vec<(String, String)> =
        i.headers.into_iter().map(|h| (h.name, h.value)).collect();
    let replay = replayable(&run.identities, &headers, i.body.as_deref());
    if let Some(id) = identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: i.method,
        url: i.url,
        headers,
        body: i.body,
        redact: run.identities.secrets(),
    };

    // A repeated identical read within the cache window is answered from the
    // earlier recorded exchange, which keeps its own request id as evidence.
    let cache_key = cache_key(&call);
    if let Some(key) = &cache_key {
        let hit = run
            .get_cache
            .lock()
            .expect("cache poisoned")
            .get(key)
            .filter(|(_, at)| at.elapsed() <= run.cfg.get_cache_ttl)
            .map(|(id, at)| (id.clone(), at.elapsed()));
        if let Some((id, age)) = hit
            && let Some(ex) = run.ledger.get(&id)
        {
            let note = format!(
                "request {id} (cached: the same {} was answered {:.1}s ago; nothing was sent \
                     now) {} {} -> {}",
                ex.method,
                age.as_secs_f64(),
                ex.method,
                ex.url,
                ex.status.unwrap_or_default()
            );
            return Ok(show_exchange(run, &ex, &id, note));
        }
    }

    let mut ex = run.net.send(&call, Some(intent)).await?;
    ex.replay = replay;
    if let Some(id) = identity {
        settle_identity(&run.identities, id, &mut ex);
    }
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    let id = run.ledger.record(ex.clone());

    let as_who = ex
        .identity
        .as_deref()
        .map(|i| format!(" as {i}"))
        .unwrap_or_default();
    let summary = match (ex.status, &ex.error) {
        (Some(s), _) => format!(
            "request {id}{as_who}: {} {} -> {s} ({} ms)",
            ex.method, ex.url, ex.elapsed_ms
        ),
        (None, Some(e)) => format!("request {id}: {} {} failed: {e}", ex.method, ex.url),
        (None, None) => format!("request {id}: {} {} got no response", ex.method, ex.url),
    };
    let Some(status) = ex.status else {
        return Err(summary);
    };
    if let Some(key) = cache_key
        && !run.cfg.get_cache_ttl.is_zero()
        && status != 429
        && status < 500
    {
        run.get_cache
            .lock()
            .expect("cache poisoned")
            .insert(key, (id.clone(), std::time::Instant::now()));
    }
    Ok(show_exchange(run, &ex, &id, summary))
}

/// Cache key for a request that only reads: method, URL and every header, so
/// requests made as different users never share an answer. `None` when the
/// request must always be sent.
fn cache_key(call: &HttpCall) -> Option<String> {
    let method = call.method.trim().to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "HEAD")
        || call.body.as_deref().is_some_and(|b| !b.is_empty())
    {
        return None;
    }
    let mut headers: Vec<String> = call
        .headers
        .iter()
        .map(|(k, v)| format!("{}:{}", k.trim().to_ascii_lowercase(), v.trim()))
        .collect();
    headers.sort();
    Some(format!(
        "{method} {}\n{}",
        call.url.trim(),
        headers.join("\n")
    ))
}

/// The tool result for an exchange: a summary line, then the head and a
/// preview of the body, framed as untrusted.
fn show_exchange(run: &Run, ex: &david_core::Exchange, id: &str, summary: String) -> String {
    let body = slice_bytes(&ex.response_body, 0, BODY_PREVIEW);
    let mut shown = format!("{}\n{body}", ex.response_head);
    if body.len() < ex.response_body.len() {
        shown.push_str(&format!(
            "\n[showing bytes 0..{} of {}; read_response request_id={id} with offset or find \
             for the rest]",
            body.len(),
            ex.response_body.len()
        ));
    }
    if ex.body_truncated {
        shown.push_str("\n[the response was longer than the recorder keeps]");
    }
    format!("{summary}\n{}", run.boundary.wrap(&ex.url, &shown))
}

/// Lines of command output and recorded requests shown to the model.
const COMMAND_OUTPUT_MAX: usize = 6_000;
const COMMAND_STDERR_MAX: usize = 1_500;
const COMMAND_REQUESTS_LISTED: usize = 25;

async fn run_command(run: &Arc<Run>, intent: NodeId, i: RunCommandInput) -> Result<String, String> {
    let sandbox = run
        .sandbox
        .as_ref()
        .ok_or("the sandbox is not configured for this run")?;
    if let Some(why) = run.tool_down("run_command") {
        return Err(format!(
            "run_command is off for the rest of this run ({why}); use http_request instead"
        ));
    }
    let violations = crate::sandbox::command_violations(&i.command);
    if !violations.is_empty() {
        return Err(format!("command refused: {}", violations.join("; ")));
    }
    // The account's session, put on every request by the sandbox's proxy.
    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    let session = identity.map(|id| {
        let mut applied = Vec::new();
        id.apply(&mut applied);
        let (mut headers, mut cookies) = (Vec::new(), Vec::new());
        for (k, v) in applied {
            if k.eq_ignore_ascii_case("cookie") {
                cookies.extend(v.split(';').filter_map(|p| {
                    let (a, b) = p.trim().split_once('=')?;
                    Some(serde_json::json!([a.trim(), b.trim()]))
                }));
            } else {
                headers.push(serde_json::json!([k, v]));
            }
        }
        serde_json::json!({ "headers": headers, "cookies": cookies })
    });

    // The host the intent is about, for the write lock and backoff.
    let host = run
        .graph
        .lock()
        .expect("graph poisoned")
        .node(intent)
        .and_then(|n| n.asset.clone())
        .unwrap_or_else(|| run.target.clone());

    let (allow_writes, note) = run
        .approver
        .approve_job(intent, "run_command", &host, &i.command)
        .await;
    if allow_writes {
        acquire_mutation_lease(run, intent, &host).await?;
    }
    // Waits out any backoff the host asked for before the tool starts; the
    // tool's requests are counted as they come back recorded.
    run.net.governor().wait_until_clear(&host).await?;

    let workspace = format!("dv-{}-{intent}", run.sandbox_nonce);
    let rules = run.scope.sandbox_rules();
    let job = crate::sandbox::Job {
        command: &i.command,
        script: None,
        browser: false,
        session: session.clone(),
        rules: &rules,
        allow_writes,
        timeout_secs: i.timeout_sec.unwrap_or(60.0),
        workspace: &workspace,
    };
    let res = sandbox.run(&job).await;
    run.note_tool(
        "run_command",
        res.as_ref().map(|_| ()).map_err(String::as_str),
    );
    let res = res?;

    // Every exchange the sandbox recorded becomes citable evidence.
    let gov = run.net.governor();
    let mut recorded = Vec::new();
    let mut job_writes: Vec<(String, String)> = Vec::new();
    let secrets = run.identities.secrets();
    for raw in &res.exchanges {
        let Some(mut ex) = crate::sandbox::to_exchange(raw, Some(intent)) else {
            continue;
        };
        match identity {
            Some(id) => settle_identity(&run.identities, id, &mut ex),
            None => {
                ex.request_raw = crate::identities::scrub(&ex.request_raw, &secrets);
                ex.response_head = crate::identities::scrub(&ex.response_head, &secrets);
                ex.response_body = crate::identities::scrub(&ex.response_body, &secrets);
            }
        }
        gov.note_burst(&ex.host, 1);
        gov.record(&ex.host, ex.status, None);
        run.graph
            .lock()
            .expect("graph poisoned")
            .touch_asset(&ex.host, Some(intent));
        let line = format!(
            "{} {} -> {}",
            ex.method,
            ex.url,
            ex.status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "no response".into())
        );
        if !is_safe_method(&ex.method) {
            job_writes.push((ex.method.clone(), ex.url.clone()));
        }
        let id = run.ledger.record(ex);
        recorded.push(format!("{id}: {line}"));
    }

    let mut out = note;
    if let Some(id) = identity {
        out.push_str(&format!(
            "Ran as {} (the sandbox's proxy put its session on every request).\n",
            id.name
        ));
    }
    out.push_str(&format!(
        "exit code {}{}\n",
        res.exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "none".into()),
        if res.timed_out { " (timed out)" } else { "" }
    ));
    if let Some(e) = res.error.as_deref().filter(|e| !e.is_empty()) {
        out.push_str(&format!("sandbox error: {e}\n"));
    }
    run.approver
        .charge_job(intent, "run_command", &host, &job_writes);
    // Tools print the cookies and tokens they used: never show them.
    let secrets = run.identities.secrets();
    let stdout = crate::identities::scrub(&res.stdout, &secrets);
    let stderr = crate::identities::scrub(&res.stderr, &secrets);
    let mut shown = format!(
        "--- stdout ---\n{}",
        slice_bytes(&stdout, 0, COMMAND_OUTPUT_MAX)
    );
    if stdout.len() > COMMAND_OUTPUT_MAX {
        shown.push_str("\n[stdout truncated]");
    }
    if !stderr.trim().is_empty() {
        shown.push_str(&format!(
            "\n--- stderr ---\n{}",
            slice_bytes(&stderr, 0, COMMAND_STDERR_MAX)
        ));
    }
    out.push_str(&run.boundary.wrap("sandbox", &shown));
    out.push_str(&format!(
        "\n{} HTTP request(s) recorded{}:\n",
        recorded.len(),
        if res.exchanges_dropped > 0 {
            format!(" ({} more sent but not recorded)", res.exchanges_dropped)
        } else {
            String::new()
        }
    ));
    for line in recorded.iter().take(COMMAND_REQUESTS_LISTED) {
        out.push_str(&format!("- {line}\n"));
    }
    if recorded.len() > COMMAND_REQUESTS_LISTED {
        let rest: Vec<&str> = recorded[COMMAND_REQUESTS_LISTED..]
            .iter()
            .filter_map(|l| l.split(':').next())
            .collect();
        out.push_str(&format!(
            "- ... and {} more ({}); read_response reads any of them\n",
            rest.len(),
            rest.join(", ")
        ));
    }
    if let Some(sent) = res.requests_sent
        && sent as usize != recorded.len()
    {
        out.push_str(&format!(
            "The sandbox sent {sent} HTTP request(s) in all.\n"
        ));
    }
    let tcp_total = res
        .tcp
        .get("connections")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if tcp_total > 0 {
        let dests: Vec<String> = res.tcp["destinations"]
            .as_array()
            .map(|a| {
                a.iter()
                    .take(10)
                    .map(|d| {
                        format!(
                            "{}:{} x{}{}",
                            d["host"].as_str().unwrap_or("?"),
                            d["port"],
                            d["count"],
                            if d["allowed"].as_bool() == Some(false) {
                                " (refused)"
                            } else {
                                ""
                            }
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push_str(&format!(
            "{tcp_total} raw TCP connection(s): {}\n",
            dests.join(", ")
        ));
    }
    if !res.ok && res.error.is_some() && res.exit_code.is_none() {
        return Err(out);
    }
    Ok(out)
}

/// After a request sent as `id`: takes any new session cookies into its jar,
/// marks the exchange with the identity, and scrubs the exchange again with
/// the updated secrets, so a session cookie the target just issued is not
/// shown to the model either.
/// The in-scope host of a URL the browser is told to open.
fn browse_host(run: &Run, url: &str) -> Result<String, String> {
    let u = url::Url::parse(url).map_err(|e| format!("bad URL {url:?}: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!("{url} is not an http(s) URL"));
    }
    let host = u
        .host_str()
        .ok_or_else(|| format!("{url} has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if !run.scope.allows(&host) {
        return Err(format!("{host} is out of scope ({})", run.scope_text));
    }
    Ok(host)
}

async fn browse(run: &Arc<Run>, intent: NodeId, i: BrowseInput) -> Result<String, String> {
    let sandbox = run
        .sandbox
        .as_ref()
        .ok_or("the browser runs in the sandbox, which is not configured for this run")?;
    if let Some(why) = run.tool_down("browse") {
        return Err(format!(
            "browse is off for the rest of this run ({why}); use http_request instead"
        ));
    }
    if i.actions.len() > crate::browser::MAX_ACTIONS {
        return Err(format!(
            "at most {} actions per call",
            crate::browser::MAX_ACTIONS
        ));
    }
    let host = browse_host(run, &i.url)?;
    for a in &i.actions {
        if a.action.trim().eq_ignore_ascii_case("goto") {
            browse_host(run, a.url.as_deref().ok_or("goto needs a url")?)?;
        }
    }
    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;

    // Clicking and typing can submit forms: that is a write.
    let mut note = String::new();
    let allow_writes = if crate::browser::may_write(&i.actions) {
        if run.approver.policy() == WritePolicy::Deny {
            note.push_str(
                "Writes are denied: requests other than GET and HEAD are refused at the proxy.\n",
            );
            false
        } else {
            let (ok, why) = run
                .approver
                .approve_job(
                    intent,
                    "browse",
                    &host,
                    &format!("browse {} with clicks or typing", i.url),
                )
                .await;
            note.push_str(&why);
            ok
        }
    } else {
        false
    };
    if allow_writes {
        acquire_mutation_lease(run, intent, &host).await?;
    }
    run.net.governor().wait_until_clear(&host).await?;

    // The account's session: cookies into the browser's jar, other session
    // headers on every request.
    let (mut headers, mut cookies) = (Vec::new(), Vec::new());
    if let Some(id) = identity {
        let mut applied = Vec::new();
        id.apply(&mut applied);
        for (k, v) in applied {
            if k.eq_ignore_ascii_case("cookie") {
                cookies.extend(v.split(';').filter_map(|pair| {
                    let (n, val) = pair.trim().split_once('=')?;
                    Some((n.trim().to_string(), val.trim().to_string()))
                }));
            } else {
                headers.push((k, v));
            }
        }
    }
    let script = crate::browser::script(&crate::browser::Params {
        url: &i.url,
        actions: &i.actions,
        headers,
        cookies,
        settle_ms: 3_000,
        dump_cookies: false,
        storage_key: None,
    });
    let rules = run.scope.sandbox_rules();
    let job = crate::sandbox::Job {
        command: "",
        script: Some(&script),
        browser: true,
        session: None,
        rules: &rules,
        allow_writes,
        timeout_secs: i
            .timeout_sec
            .unwrap_or(60.0)
            .clamp(10.0, crate::sandbox::MAX_TIMEOUT_SECS),
        workspace: "",
    };
    let res = sandbox.run(&job).await;
    run.note_tool("browse", res.as_ref().map(|_| ()).map_err(String::as_str));
    let res = res?;
    let secrets = run.identities.secrets();

    // Every request the page made becomes citable evidence.
    let gov = run.net.governor();
    let (mut api, mut assets) = (Vec::new(), 0usize);
    let mut job_writes: Vec<(String, String)> = Vec::new();
    let mut total = 0usize;
    for raw in &res.exchanges {
        let Some(mut ex) = crate::sandbox::to_exchange(raw, Some(intent)) else {
            continue;
        };
        match identity {
            Some(id) => settle_identity(&run.identities, id, &mut ex),
            None => {
                ex.request_raw = crate::identities::scrub(&ex.request_raw, &secrets);
                ex.response_head = crate::identities::scrub(&ex.response_head, &secrets);
                ex.response_body = crate::identities::scrub(&ex.response_body, &secrets);
            }
        }
        gov.note_burst(&ex.host, 1);
        gov.record(&ex.host, ex.status, None);
        run.graph
            .lock()
            .expect("graph poisoned")
            .touch_asset(&ex.host, Some(intent));
        let line = format!(
            "{} {} -> {}",
            ex.method,
            ex.url,
            ex.status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "no response".into())
        );
        if !is_safe_method(&ex.method) {
            job_writes.push((ex.method.clone(), ex.url.clone()));
        }
        let is_asset = ex.method == "GET" && crate::browser::is_static(&ex.url);
        let id = run.ledger.record(ex);
        total += 1;
        if is_asset {
            assets += 1;
        } else if api.len() < 60 {
            api.push(format!("{id}: {line}"));
        }
    }

    run.approver
        .charge_job(intent, "browse", &host, &job_writes);
    let stdout = crate::identities::scrub(&res.stdout, &secrets);
    let mut out = note;
    let Some(page) = crate::browser::parse(&stdout) else {
        out.push_str("The browser did not report the page");
        if let Some(e) = res.error.as_deref().filter(|e| !e.is_empty()) {
            out.push_str(&format!(" (sandbox error: {e})"));
        }
        if res.timed_out {
            out.push_str(" (timed out)");
        }
        let tail = crate::identities::scrub(&res.stderr, &secrets);
        let tail: String = tail
            .chars()
            .rev()
            .take(1_500)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        out.push_str(".\n");
        out.push_str(&run.boundary.wrap("sandbox", &tail));
        out.push_str(&format!("\n{total} request(s) recorded.\n"));
        for l in &api {
            out.push_str(l);
            out.push('\n');
        }
        return Ok(out);
    };

    // Links: in-scope ones are listed, the rest counted; new in-scope hosts
    // join the graph's assets.
    let mut links: Vec<String> = Vec::new();
    let mut outside = 0usize;
    for l in &page.links {
        let Ok(u) = url::Url::parse(l) else { continue };
        let Some(h) = u.host_str().map(|h| h.to_ascii_lowercase()) else {
            continue;
        };
        if !run.scope.allows(&h) {
            outside += 1;
            continue;
        }
        run.graph.lock().expect("graph poisoned").discover_asset(&h);
        let mut u = u.clone();
        u.set_fragment(None);
        let s = u.to_string();
        if !links.contains(&s) && links.len() < 40 {
            links.push(s);
        }
    }
    let mut shown = format!("Final URL: {}\nTitle: {}\n", page.final_url, page.title);
    if let Some(e) = &page.error {
        shown.push_str(&format!("Browser error: {e}\n"));
    }
    if !page.steps.is_empty() {
        shown.push_str(&format!("Steps:\n{}\n", page.steps.join("\n")));
    }
    if !page.dialogs.is_empty() {
        shown.push_str(&format!("Dialogs: {}\n", page.dialogs.join(" | ")));
    }
    if !page.console.is_empty() {
        shown.push_str(&format!("Console:\n{}\n", page.console.join("\n")));
    }
    for f in &page.forms {
        let fields: Vec<String> = f
            .inputs
            .iter()
            .map(|x| format!("{} ({})", x.name, x.kind))
            .collect();
        shown.push_str(&format!(
            "Form: {} {} [{}]\n",
            f.method,
            f.action,
            fields.join(", ")
        ));
    }
    if !links.is_empty() {
        shown.push_str(&format!("In-scope links:\n{}\n", links.join("\n")));
    }
    if outside > 0 {
        shown.push_str(&format!(
            "({outside} links to out-of-scope hosts not listed)\n"
        ));
    }
    shown.push_str(&format!("Visible text:\n{}", page.text));
    out.push_str(&run.boundary.wrap("page", &shown));
    out.push_str(&format!(
        "\n{total} request(s) recorded{}{}:\n",
        if assets > 0 {
            format!(", {assets} of them static assets not listed")
        } else {
            String::new()
        },
        if res.exchanges_dropped > 0 {
            format!(" ({} more sent but not recorded)", res.exchanges_dropped)
        } else {
            String::new()
        }
    ));
    for l in &api {
        out.push_str(l);
        out.push('\n');
    }
    if let Some(id) = identity {
        out.push_str(&format!("Browsed as {}.\n", id.name));
    }
    Ok(out)
}

/// Most requests one blind_diff may send.
const BLIND_MAX_REQUESTS: usize = 25;

async fn blind_diff(run: &Arc<Run>, intent: NodeId, i: BlindDiffInput) -> Result<String, String> {
    if !i.url.contains("{{p}}") && !i.body.as_deref().is_some_and(|b| b.contains("{{p}}")) {
        return Err("put {{p}} in the url or body where the payload goes".into());
    }
    if i.variants.is_empty() || i.variants.len() > 6 {
        return Err("give one to six variants".into());
    }
    let repeat = i.repeat.unwrap_or(2).clamp(1, 3) as usize;
    let base_n = (repeat + 1).max(2);
    if base_n + repeat * i.variants.len() > BLIND_MAX_REQUESTS {
        return Err(format!(
            "that is more than {BLIND_MAX_REQUESTS} requests; fewer variants or repeats"
        ));
    }
    // Every URL must stay in scope whatever the payload.
    let mut host = String::new();
    for p in std::iter::once(&i.baseline).chain(i.variants.iter().map(|v| &v.payload)) {
        let (_, h) = run.net.check_url(&crate::blind::fill(&i.url, p))?;
        if !host.is_empty() && h != host {
            return Err("the payload must not change the host".into());
        }
        host = h;
    }
    if !is_safe_method(&i.method) {
        acquire_mutation_lease(run, intent, &host).await?;
        run.approver
            .approve(WriteRequest {
                intent,
                tool: "blind_diff",
                method: &i.method,
                url: &i.url,
                host: &host,
                requests: (base_n + repeat * i.variants.len()) as u32,
            })
            .await?;
    }
    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    let headers: Vec<(String, String)> = i.headers.into_iter().map(|h| (h.name, h.value)).collect();

    let send = |payload: String| {
        let mut headers = headers.clone();
        if let Some(id) = identity {
            id.apply(&mut headers);
        }
        let call = HttpCall {
            method: i.method.clone(),
            url: crate::blind::fill(&i.url, &payload),
            headers,
            body: i.body.as_deref().map(|b| crate::blind::fill(b, &payload)),
            redact: run.identities.secrets(),
        };
        async move {
            let mut ex = run.net.send(&call, Some(intent)).await?;
            if let Some(id) = identity {
                settle_identity(&run.identities, id, &mut ex);
            }
            run.graph
                .lock()
                .expect("graph poisoned")
                .touch_asset(&ex.host, Some(intent));
            let sample = crate::blind::Sample {
                request_id: String::new(),
                status: ex.status,
                body: ex.response_body.clone(),
                elapsed_ms: ex.elapsed_ms,
            };
            let id = run.ledger.record(ex);
            Ok::<_, String>(crate::blind::Sample {
                request_id: id,
                ..sample
            })
        }
    };
    // Sent one after another, interleaved, so drift in the server affects
    // baseline and variants alike.
    let mut base = Vec::new();
    let mut per_variant: Vec<(String, Vec<crate::blind::Sample>)> = i
        .variants
        .iter()
        .map(|v| (v.label.clone(), Vec::new()))
        .collect();
    for round in 0..base_n {
        base.push(send(i.baseline.clone()).await?);
        if round < repeat {
            for (k, v) in i.variants.iter().enumerate() {
                per_variant[k].1.push(send(v.payload.clone()).await?);
            }
        }
    }
    let (noise, verdicts) = crate::blind::analyze(&base, &per_variant);
    Ok(crate::blind::report(&base, &noise, &verdicts))
}

/// Identities compared in one call.
const COMPARE_MAX: usize = 6;
/// Similarity at which two responses count as the same content.
const SAME_CONTENT: f64 = 0.95;

async fn compare_identities(
    run: &Arc<Run>,
    intent: NodeId,
    i: CompareIdentitiesInput,
) -> Result<String, String> {
    if run.identities.is_empty() {
        return Err("no test accounts are configured for this run".into());
    }
    let names: Vec<String> = i
        .identities
        .iter()
        .map(|n| n.trim().to_ascii_lowercase())
        .filter(|n| !n.is_empty())
        .fold(Vec::new(), |mut v, n| {
            if !v.contains(&n) {
                v.push(n);
            }
            v
        });
    if names.len() < 2 || names.len() > COMPARE_MAX {
        return Err(format!("give 2 to {COMPARE_MAX} different identities"));
    }
    let mut resolved = Vec::new();
    for n in &names {
        resolved.push((n.clone(), run.identities.resolve_name(Some(n))?));
    }
    let owner = i
        .owner
        .as_deref()
        .map(|o| o.trim().to_ascii_lowercase())
        .unwrap_or_else(|| names[0].clone());
    if !names.contains(&owner) {
        return Err(format!(
            "owner {owner} is not one of the identities compared"
        ));
    }

    let (_, host) = run.net.check_url(&i.url)?;
    if !is_safe_method(&i.method) {
        acquire_mutation_lease(run, intent, &host).await?;
        run.approver
            .approve(WriteRequest {
                intent,
                tool: "compare_identities",
                method: &i.method,
                url: &i.url,
                host: &host,
                requests: names.len() as u32,
            })
            .await?;
    }

    let base: Vec<(String, String)> = i.headers.into_iter().map(|h| (h.name, h.value)).collect();
    let secrets = run.identities.secrets();
    // (name, request id, exchange)
    let mut rows: Vec<(String, String, david_core::Exchange)> = Vec::new();
    for (name, identity) in &resolved {
        let mut headers = base.clone();
        if identity.is_none() {
            headers.retain(|(k, _)| {
                !k.eq_ignore_ascii_case("cookie") && !k.eq_ignore_ascii_case("authorization")
            });
        }
        let replay = replayable(&run.identities, &headers, i.body.as_deref());
        if let Some(id) = identity {
            id.apply(&mut headers);
        }
        let call = HttpCall {
            method: i.method.clone(),
            url: i.url.clone(),
            headers,
            body: i.body.clone(),
            redact: secrets.clone(),
        };
        let mut ex = run.net.send(&call, Some(intent)).await?;
        ex.replay = replay;
        if let Some(id) = identity {
            settle_identity(&run.identities, id, &mut ex);
        }
        run.graph
            .lock()
            .expect("graph poisoned")
            .touch_asset(&ex.host, Some(intent));
        let rid = run.ledger.record(ex.clone());
        rows.push((name.clone(), rid, ex));
    }

    let (owner_rid, owner_ex) = rows
        .iter()
        .find(|(n, _, _)| *n == owner)
        .map(|(_, r, e)| (r.clone(), e.clone()))
        .expect("owner is compared");
    let markers: Vec<String> = run
        .identities
        .get(&owner)
        .map(|o| o.markers.clone())
        .unwrap_or_default();

    let mut out = format!(
        "{} {} as {}; owner {owner} ({owner_rid}):\n",
        i.method.to_ascii_uppercase(),
        i.url,
        names.join(", ")
    );
    let mut signals = Vec::new();
    for (name, rid, ex) in &rows {
        let status = ex
            .status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "no response".into());
        out.push_str(&format!(
            "- {name}: {rid} -> {status}, {} bytes",
            ex.response_body.len()
        ));
        if *name == owner {
            out.push_str(" (owner)\n");
            continue;
        }
        let sim = crate::identities::similarity(&owner_ex.response_body, &ex.response_body);
        let found: Vec<&String> = markers
            .iter()
            .filter(|m| {
                ex.response_body.contains(m.as_str()) || ex.response_head.contains(m.as_str())
            })
            .collect();
        out.push_str(&format!(", similarity to owner {sim:.2}"));
        if !found.is_empty() {
            out.push_str(&format!(
                ", owner's markers present: {}",
                found
                    .iter()
                    .map(|m| m.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        out.push('\n');
        let ok = matches!(ex.status, Some(200..=299));
        let owner_ok = matches!(owner_ex.status, Some(200..=299));
        if ok && !found.is_empty() {
            signals.push(format!(
                "EXPOSED: {name} received {owner}'s marker {:?} ({rid}); cite {owner_rid} and {rid} \
                 and quote the marker",
                found[0]
            ));
        } else if ok && owner_ok && sim >= SAME_CONTENT {
            signals.push(format!(
                "SAME CONTENT: {name} got what {owner} got (similarity {sim:.2}, {rid} vs {owner_rid}); \
                 check whether it is {owner}'s own data"
            ));
        } else if matches!(ex.status, Some(401 | 403 | 404)) {
            signals.push(format!("DENIED: {name} was refused ({status}, {rid})"));
        }
    }
    if signals.is_empty() {
        signals.push("No exposure seen: responses differ from the owner's.".into());
    }
    out.push_str("Signals:\n");
    for s in &signals {
        out.push_str(&format!("- {s}\n"));
    }
    let previews: String = rows
        .iter()
        .map(|(n, r, e)| {
            format!(
                "--- {n} ({r}) ---\n{}\n",
                slice_bytes(&e.response_body, 0, 400)
            )
        })
        .collect();
    out.push_str(&run.boundary.wrap(&i.url, &previews));
    Ok(out)
}

async fn race_requests(
    run: &Arc<Run>,
    intent: NodeId,
    i: RaceRequestsInput,
) -> Result<String, String> {
    let (url, host) = run.net.check_url(&i.url)?;
    if !(2..=crate::race::MAX_COPIES).contains(&i.copies) {
        return Err(format!(
            "copies must be between 2 and {}",
            crate::race::MAX_COPIES
        ));
    }
    if !is_safe_method(&i.method) {
        acquire_mutation_lease(run, intent, &host).await?;
        run.approver
            .approve(WriteRequest {
                intent,
                tool: "race_requests",
                method: &i.method,
                url: &i.url,
                host: &host,
                requests: i.copies as u32,
            })
            .await?;
    }
    // One ticket for the burst: it waits out any backoff on the host. The
    // burst itself is the point of the test, so it is not spread out.
    let _ticket = run.net.governor().acquire(&host).await?;
    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    let mut headers: Vec<(String, String)> =
        i.headers.into_iter().map(|h| (h.name, h.value)).collect();
    if let Some(id) = identity {
        id.apply(&mut headers);
    }
    let secrets = run.identities.secrets();
    let spec = crate::race::RaceSpec {
        method: i.method,
        url,
        host: host.clone(),
        headers,
        body: i.body,
        copies: i.copies,
        canaries: vec![],
    };
    let out = match i
        .mode
        .as_deref()
        .map(|m| m.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("") | Some("last_byte") => {
            crate::race::race(&spec, run.net.allow_internal(), Some(intent)).await?
        }
        Some("single_packet") => {
            crate::h2race::race_h2(&spec, run.net.allow_internal(), Some(intent)).await?
        }
        Some(m) => return Err(format!("mode {m:?} must be last_byte or single_packet")),
    };
    let gov = run.net.governor();
    gov.note_burst(&host, out.exchanges.len().saturating_sub(1) as u64);

    // Record every copy, then group identical outcomes.
    let mut groups: Vec<(Option<u16>, String, Vec<String>)> = Vec::new();
    let mut previews: Vec<(String, String)> = Vec::new();
    for mut ex in out.exchanges {
        if !secrets.is_empty() {
            ex.request_raw = crate::identities::scrub(&ex.request_raw, &secrets);
            ex.response_head = crate::identities::scrub(&ex.response_head, &secrets);
            ex.response_body = crate::identities::scrub(&ex.response_body, &secrets);
        }
        if let Some(id) = identity {
            settle_identity(&run.identities, id, &mut ex);
        }
        gov.record(&host, ex.status, None);
        run.graph
            .lock()
            .expect("graph poisoned")
            .touch_asset(&host, Some(intent));
        let key = ex.error.clone().unwrap_or_else(|| ex.response_body.clone());
        let id = run.ledger.record(ex.clone());
        match groups
            .iter_mut()
            .find(|(st, k, _)| *st == ex.status && *k == key)
        {
            Some(g) => g.2.push(id),
            None => {
                let preview = match &ex.error {
                    Some(e) => format!("error: {e}"),
                    None => format!(
                        "{}\n{}",
                        ex.response_head.lines().next().unwrap_or(""),
                        slice_bytes(&ex.response_body, 0, 600)
                    ),
                };
                previews.push((id.clone(), preview));
                groups.push((ex.status, key, vec![id]));
            }
        }
    }
    let mut s = format!(
        "race: {} copies of {} {} released within {} us; {} distinct outcome(s):\n",
        groups.iter().map(|g| g.2.len()).sum::<usize>(),
        spec.method.to_ascii_uppercase(),
        spec.url,
        out.release_spread.as_micros(),
        groups.len()
    );
    for (status, _, ids) in &groups {
        let st = status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "no response".into());
        s.push_str(&format!("- {} x {st}: {}\n", ids.len(), ids.join(", ")));
    }
    let shown: String = previews
        .iter()
        .map(|(id, p)| format!("--- {id} ---\n{p}\n"))
        .collect();
    s.push_str(&run.boundary.wrap(spec.url.as_str(), &shown));
    s.push_str("\nread_response reads any copy in full.");
    Ok(s)
}

fn read_response(run: &Run, i: ReadResponseInput) -> Result<String, String> {
    let id = i.request_id.trim();
    let ex = run
        .ledger
        .get(id)
        .ok_or_else(|| format!("request {id} does not exist"))?;
    let mut out = format!(
        "request {id}: {} {} -> {}\n",
        ex.method,
        ex.url,
        ex.status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "no response".into())
    );
    if i.include_request {
        out.push_str(&format!(
            "--- request ---\n{}\n",
            slice_bytes(&ex.request_raw, 0, 4_000)
        ));
    }
    let text = format!("{}\n{}", ex.response_head, ex.response_body);
    let shown = if let Some(find) = i.find.as_deref().map(str::trim).filter(|f| !f.is_empty()) {
        let hay = text.to_ascii_lowercase();
        let needle = find.to_ascii_lowercase();
        let mut hits = Vec::new();
        let mut from = 0;
        while let Some(pos) = hay[from..].find(&needle) {
            let at = from + pos;
            hits.push(at);
            from = at + needle.len().max(1);
            if hits.len() > FIND_MAX {
                break;
            }
        }
        if hits.is_empty() {
            format!("{find:?} does not appear in the response")
        } else {
            let mut s = format!(
                "{}{} matches of {find:?} (byte offsets into headers + body):\n",
                hits.len().min(FIND_MAX),
                if hits.len() > FIND_MAX { "+" } else { "" }
            );
            for at in hits.iter().take(FIND_MAX) {
                let start = at.saturating_sub(FIND_CONTEXT);
                let ctx = slice_bytes(&text, start, FIND_CONTEXT * 2 + needle.len());
                s.push_str(&format!("@{at}: ...{}...\n", ctx.replace('\n', " ")));
            }
            s
        }
    } else {
        let offset = i.offset.unwrap_or(0);
        let len = i.length.unwrap_or(BODY_PREVIEW).clamp(1, READ_MAX);
        let body = &ex.response_body;
        if offset >= body.len() {
            format!(
                "offset {offset} is past the end of the body ({} bytes)",
                body.len()
            )
        } else {
            let part = slice_bytes(body, offset, len);
            let end = offset + part.len();
            let mut s = format!("body bytes {offset}..{end} of {}:\n{part}", body.len());
            if end < body.len() {
                s.push_str(&format!("\n[more from offset {end}]"));
            }
            s
        }
    };
    out.push_str(&run.boundary.wrap(&ex.url, &shown));
    Ok(out)
}

/// Sends a finding's proof and its control again and judges the responses.
/// `Err` says why the finding's own citations do not allow that.
async fn prove(
    run: &Arc<Run>,
    intent: NodeId,
    i: &RecordFindingInput,
) -> Result<david_core::Receipt, String> {
    let plan = david_core::Plan::for_citations(
        &run.ledger,
        &i.request_ids,
        &i.quotes,
        i.control_request_id.as_deref(),
        &i.baseline_request_ids,
        david_core::dedup::is_access_control(&i.vuln_type),
    )?;
    // A repeat that changes data needs the same leave as the first time.
    for ex in plan.requests().filter(|e| !is_safe_method(&e.method)) {
        acquire_mutation_lease(run, intent, &ex.host).await?;
        run.approver
            .approve(WriteRequest {
                intent,
                tool: "confirm",
                method: &ex.method,
                url: &ex.url,
                host: &ex.host,
                requests: 1,
            })
            .await
            .map_err(|e| format!("request {} was not sent again: {e}", ex.id))?;
    }
    let receipt =
        crate::prove::check(&run.net, &run.identities, &run.ledger, Some(intent), &plan).await;
    let mut g = run.graph.lock().expect("graph poisoned");
    for (ex, _) in plan
        .requests()
        .zip(&receipt.checks)
        .filter(|(_, c)| c.repeat.is_some())
    {
        g.touch_asset(&ex.host, Some(intent));
    }
    Ok(receipt)
}

async fn record_finding(
    run: &Arc<Run>,
    intent: NodeId,
    i: RecordFindingInput,
) -> (String, bool, Step) {
    let Some(severity) = parse_severity(&i.severity) else {
        return (
            format!(
                "unknown severity {:?}; use info, low, medium, high or critical",
                i.severity
            ),
            false,
            Step::Continue,
        );
    };
    let host = i.host.trim().to_ascii_lowercase();
    if !run.scope.allows(&host) {
        return (
            format!("{host} is out of scope; findings must be about in-scope hosts"),
            false,
            Step::Continue,
        );
    }
    let (verification, proof) = match prove(run, intent, &i).await {
        Ok(r) if r.verdict == david_core::proof::Verdict::Reproduced => {
            (david_core::Verification::Verified, Some(r))
        }
        // "Fixed" would be an odd word for a result that came up once.
        Ok(r) if r.verdict == david_core::proof::Verdict::Fixed => (
            david_core::Verification::Unverified(format!(
                "it did not happen again when the proof was repeated: {}",
                r.reason
            )),
            Some(r),
        ),
        Ok(r) => (
            david_core::Verification::Unverified(r.reason.clone()),
            Some(r),
        ),
        Err(why) => (david_core::Verification::Unverified(why), None),
    };

    // A retry under the same title replaces the earlier attempt. Otherwise the
    // decision model may judge it the same vulnerability as a finding of the
    // same class on the same host, so Judah is not sent a duplicate.
    let same_title = |f: &Finding| f.host == host && f.title.eq_ignore_ascii_case(i.title.trim());
    let mut merge_note = String::new();
    let mut merge_into: Option<NodeId> = run
        .findings
        .lock()
        .expect("findings poisoned")
        .iter()
        .find(|f| same_title(f))
        .map(|f| f.node);
    if merge_into.is_none()
        && let Some(decider) = &run.decider
    {
        let class = david_core::dedup::normalize_class(&i.vuln_type);
        let candidates: Vec<Finding> = run
            .findings
            .lock()
            .expect("findings poisoned")
            .iter()
            .filter(|f| f.host == host && david_core::dedup::normalize_class(&f.vuln_type) == class)
            .take(3)
            .cloned()
            .collect();
        let new = FindingBrief {
            title: &i.title,
            vuln_type: &i.vuln_type,
            host: &host,
            url: i.url.as_deref(),
            description: &i.description,
        };
        for c in &candidates {
            let old = FindingBrief {
                title: &c.title,
                vuln_type: &c.vuln_type,
                host: &c.host,
                url: c.url.as_deref(),
                description: &c.description,
            };
            if let Some(v) = decider
                .same_finding(&run.llm, &run.budget, &new, &old)
                .await
                .filter(|v| v.same)
            {
                if c.verification == david_core::Verification::Verified
                    && verification != david_core::Verification::Verified
                {
                    return (
                        format!(
                            "not recorded: judged the same vulnerability as finding n{} ({}), \
                                 which is already confirmed: {}",
                            c.node, c.title, v.reason
                        ),
                        true,
                        Step::Continue,
                    );
                }
                merge_into = Some(c.node);
                merge_note = format!(
                    " (merged into n{}: judged the same vulnerability as \"{}\": {})",
                    c.node, c.title, v.reason
                );
                break;
            }
        }
    }

    let mut findings = run.findings.lock().expect("findings poisoned");
    // A confirmed finding is not lost to a later attempt with worse evidence.
    if let david_core::Verification::Unverified(why) = &verification
        && let Some(f) = findings.iter().find(|f| {
            Some(f.node) == merge_into && f.verification == david_core::Verification::Verified
        })
    {
        return (
            format!(
                "not recorded: finding n{} is already confirmed, and this attempt was not: {why}",
                f.node
            ),
            true,
            Step::Continue,
        );
    }
    let existing = merge_into.and_then(|n| findings.iter().position(|f| f.node == n));
    let node = match existing {
        Some(idx) => findings[idx].node,
        None => run.graph.lock().expect("graph poisoned").add_finding(
            intent,
            &i.title,
            Some(host.clone()),
        ),
    };
    let finding = Finding {
        node,
        intent: Some(intent),
        title: i.title.trim().to_string(),
        severity,
        vuln_type: i.vuln_type,
        cwe_id: i.cwe_id,
        host,
        url: i.url,
        description: i.description,
        reproduction: i.reproduction,
        remediation: i.remediation,
        request_ids: i.request_ids,
        quotes: i.quotes,
        control_id: i.control_request_id,
        baseline_ids: i.baseline_request_ids,
        verification: verification.clone(),
        proof,
        retests: Vec::new(),
        at: Utc::now(),
    };
    match existing {
        Some(idx) => findings[idx] = finding.clone(),
        None => findings.push(finding.clone()),
    }
    drop(findings);
    {
        let mut out = run.outbox.lock().expect("outbox poisoned");
        out.retain(|f| f.node != node);
        out.push(finding.clone());
    }

    let msg = match verification {
        david_core::Verification::Verified => format!(
            "finding n{node} recorded as CONFIRMED: {}{merge_note}",
            finding
                .proof
                .as_ref()
                .map(|r| r.reason.as_str())
                .unwrap_or_default()
        ),
        david_core::Verification::Unverified(why) => format!(
            "finding n{node} recorded as UNVERIFIED: {why}{merge_note}. Record it again with the same title to replace it once the evidence checks out."
        ),
    };
    (msg, true, Step::Continue)
}

fn record_dead_end(run: &Run, intent: NodeId, i: RecordDeadEndInput) -> (String, bool, Step) {
    let host = i.host.trim().to_ascii_lowercase();
    if !run.scope.allows(&host) {
        return (format!("{host} is out of scope"), false, Step::Continue);
    }
    if let Err(e) = run.identities.resolve_name(i.identity.as_deref()) {
        return (e, false, Step::Continue);
    }
    let target = Target::new(
        Some(&i.vuln_class),
        Some(&host),
        Some(&i.endpoint),
        i.parameter.as_deref(),
        &i.claim,
    )
    .with_identity(i.identity.as_deref());
    let evidence_ok = |id: &str, host: &str| {
        run.ledger
            .get(id)
            .is_some_and(|e| e.status.is_some() && e.host == host)
    };
    let cited: Vec<david_core::Exchange> = i
        .request_ids
        .iter()
        .filter_map(|id| run.ledger.get(id))
        .filter(|e| e.status.is_some())
        .collect();
    // A record without a full fingerprint is refused by the graph, with its own reason.
    if target.fingerprint().is_some()
        && let Err(e) = david_core::audit::audit_dead_end(&target, &i.claim, &cited)
    {
        return (format!("not recorded: {e}"), false, Step::Continue);
    }
    let mut g = run.graph.lock().expect("graph poisoned");
    match g.dead_ends.record(
        target,
        &i.claim,
        &i.reason,
        i.request_ids,
        intent,
        evidence_ok,
    ) {
        Ok(d) => (
            format!(
                "recorded dead end d{} ({}); intents repeating it will be refused",
                d.id, d.fingerprint
            ),
            true,
            Step::Continue,
        ),
        Err(e) => (format!("not recorded: {e}"), false, Step::Continue),
    }
}
