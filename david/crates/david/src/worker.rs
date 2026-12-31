//! A worker claims one intent and runs it to the end in its own conversation.

use std::sync::Arc;

use anthropic::types::beta::messages::{
    BetaClearToolUses20250919Edit, BetaClearToolUses20250919EditKeep,
    BetaClearToolUses20250919EditTrigger, BetaContextManagementConfig, BetaInputTokensClearAtLeast,
    BetaMessageContentParam, BetaMessageParam, BetaStopReason, BetaTextBlockParam,
    BetaToolResultBlockParam, BetaToolUseBlock, MessageCreateParams,
};
use chrono::Utc;
use david_core::budget::WRAP_UP_TURNS;
use david_core::{
    ExplorationGraph, Finding, Handoff, IntentStatus, Lead, LeadKind, LoopGuard, NodeId, Noted,
    Severity, Target, Verdict,
};
use serde_json::Value;

use crate::checkpoint::{self, PendingCall, WorkerState};
use crate::decide::FindingBrief;
use crate::llm::Affinity;
use crate::net::HttpCall;
use crate::prove::{replayable, settle_identity};
use crate::run::{Run, WritePolicy, changes_data, is_safe_method};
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
    "save_identity",
    "load_skill",
];

/// Keeps only the request ids that name a real exchange, and caps how many
/// items a worker's handoff may carry. Over the cap, the earliest are kept.
fn clean_notes(run: &Run, notes: Vec<NoteInput>) -> Vec<Noted> {
    const MAX_ITEMS: usize = 8;
    notes
        .into_iter()
        .filter(|n| !n.text.trim().is_empty())
        .take(MAX_ITEMS)
        .map(|n| Noted {
            text: n.text,
            requests: n
                .request_ids
                .into_iter()
                .filter(|r| run.ledger.get(r.trim()).is_some())
                .collect(),
        })
        .collect()
}

/// Stores what a worker handed over, and turns each follow-up idea into a lead
/// the planner sees. Holds the findings lock only to read the host, never
/// while the graph lock is held.
fn record_handoff(
    run: &Run,
    intent: NodeId,
    ruled_out: Vec<NoteInput>,
    noticed: Vec<NoteInput>,
    next: Vec<NoteInput>,
) {
    let handoff = Handoff {
        ruled_out: clean_notes(run, ruled_out),
        noticed: clean_notes(run, noticed),
    };
    let ideas = clean_notes(run, next);
    let mut g = run.graph.lock().expect("graph poisoned");
    let host = g.node(intent).and_then(|n| n.asset.clone());
    if !handoff.is_empty() {
        g.set_handoff(intent, handoff);
    }
    for (k, idea) in ideas.into_iter().enumerate() {
        g.leads.offer(Lead {
            kind: LeadKind::Idea,
            key: format!("idea n{intent} {k}"),
            text: idea.text,
            from: vec![intent],
            host: host.clone(),
            taken_by: None,
        });
    }
}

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

fn parse_severity(s: &str) -> Option<Severity> {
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
                .add_block(BetaTextBlockParam::new(text))
                .is_error(true)
        })
        .collect()
}

/// Runs a claimed intent to its end. `saved` is the conversation of a worker
/// that was cut off; `resumed` is true for such a worker even if its
/// conversation could not be read back.
/// The parent fact or finding of an intent, in full, with the handoff of the
/// intent that produced it, so a worker starts from what came before.
fn builds_on(g: &ExplorationGraph, findings: &[Finding], intent: NodeId) -> String {
    use david_core::NodeKind;
    let Some(parent) = g.parent_of(intent) else {
        return String::new();
    };
    let mut s = String::new();
    match parent.kind {
        NodeKind::Fact => {
            s.push_str(&format!(
                "\n\nThis intent builds on fact n{}: {}\n{}",
                parent.id, parent.title, parent.detail
            ));
        }
        NodeKind::Finding => {
            if let Some(f) = findings.iter().find(|f| f.node == parent.id) {
                s.push_str(&format!(
                    "\n\nThis intent follows up finding n{} ({}): {}\nReproduction: {}\nProof \
                     requests: {}",
                    parent.id,
                    f.vuln_type,
                    f.description,
                    f.reproduction,
                    f.request_ids.join(", ")
                ));
            }
        }
        _ => {}
    }
    if matches!(parent.kind, NodeKind::Fact | NodeKind::Finding)
        && let Some(producer) = g.produced_by(parent.id)
        && !producer.handoff.is_empty()
    {
        let lines = producer.handoff.lines(200).join("\n");
        s.push_str(&format!(
            "\nThe worker that found it also left (n{}):\n{lines}",
            producer.id
        ));
    }
    s
}

/// The bodies of the skills a planner named on an intent, each labelled, so
/// they land in the worker's first message.
fn load_named_skills(run: &Run, names: &[String]) -> String {
    if names.is_empty() {
        return String::new();
    }
    let skills = crate::skills::current();
    let sandbox = run.sandbox.is_some();
    let mut s = String::new();
    for name in names {
        if let Ok(body) = crate::skills::load(&skills, name, sandbox) {
            s.push_str(&format!(
                "\n\n--- Skill the planner chose for you ---\n{body}"
            ));
        }
    }
    s
}

pub async fn run_intent(
    run: Arc<Run>,
    intent: NodeId,
    mut affinity: Affinity,
    saved: Option<WorkerState>,
    resumed: bool,
) -> WorkerOutcome {
    let (title, rationale, asset, acting_as) = {
        let g = run.graph.lock().expect("graph poisoned");
        let n = g.node(intent).expect("claimed intent exists");
        (
            n.title.clone(),
            n.detail.clone(),
            n.asset.clone(),
            n.target.as_ref().and_then(|t| t.identity.clone()),
        )
    };
    let verb = if resumed { "resumed" } else { "started" };
    tracing::info!(intent, "worker {verb}: {title}");
    run.control
        .events
        .thinking("testing", &format!("Worker n{intent} {verb}: {title}"));

    // What this intent builds on: its parent fact or finding in full, and the
    // handoff of the intent that produced it. Findings are read before the
    // graph is locked, to keep the lock order record_finding uses.
    let findings_now = run.findings.lock().expect("findings poisoned").clone();
    let (builds_on, skill_names) = {
        let g = run.graph.lock().expect("graph poisoned");
        (
            builds_on(&g, &findings_now, intent),
            g.node(intent).map(|n| n.skills.clone()).unwrap_or_default(),
        )
    };
    let skills_text = load_named_skills(&run, &skill_names);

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
        brief.push_str(&builds_on);
        let saved = run.identities.describe_saved();
        if !saved.is_empty() {
            // Names and notes were written from what the target showed.
            brief.push_str(&format!(
                "\n\nAccounts logged into earlier in this run (use as_identity):\n{}",
                run.boundary.wrap("accounts saved in this run", &saved)
            ));
        }
        if resumed {
            let lines = recorded_since(&run, &g, intent, 0, 0, 0);
            brief.push_str(&format!(
                "\n\nAn earlier worker began this intent and was cut off by a restart. Continue \
                 from its work rather than repeating it. {}",
                list_recovered(&run, &lines)
            ));
        }
        brief.push_str(&skills_text);
        brief
    };

    let system = crate::prompts::worker(&run.prompt_context());
    let mut params = run
        .llm
        .start(
            &system,
            worker_tools(
                run.sandbox.is_some(),
                run.accounts(),
                run.callbacks.is_some(),
            ),
            brief,
            run.cfg.worker_effort.clone(),
        )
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
    let mut warned = false;
    let mut cut = 0;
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
        // The reserve is the planner's, for the conclusion.
        if run.budget.in_reserve() {
            return finish(
                &run,
                intent,
                IntentStatus::Failed,
                format!("stopped after {turn} turns: the run's budget is nearly used up"),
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
                cut = 0;
                let calls: Vec<BetaToolUseBlock> = reply.tool_uses().cloned().collect();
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
                    let (mut result, step) = run_tool(&run, intent, call, &mut guard).await;
                    if let Some(news) = lease_news(&run, intent) {
                        result = result.add_block(BetaTextBlockParam::new(news));
                    }
                    results.push(result);
                    if let Step::Finish { status, summary } = step {
                        finished = Some((status, summary));
                    }
                }
                if let Some((status, summary)) = finished {
                    return finish(&run, intent, status, summary);
                }
                end_lease_turn(&run, intent);
                if !warned && let Some(note) = wrap_up_note(&run, turn + 1, spent) {
                    warned = true;
                    if let Some(last) = results.pop() {
                        results.push(last.add_block(BetaTextBlockParam::new(note)));
                    }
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
            Some(BetaStopReason::MaxTokens) if cut < CUT_REPLIES => {
                cut += 1;
                tracing::warn!(
                    intent,
                    "a reply hit the length limit and is asked for again"
                );
                params = after_cut_reply(params);
            }
            Some(BetaStopReason::MaxTokens) => {
                return finish(
                    &run,
                    intent,
                    IntentStatus::Failed,
                    format!("{} replies in a row hit the length limit", cut + 1),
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

/// Replies in a row that may hit the length limit before a role gives up.
pub const CUT_REPLIES: u32 = 2;

/// Asks again after a reply that was cut off at the length limit. The reply is
/// left out: a tool call in it may be incomplete.
pub fn after_cut_reply(mut params: MessageCreateParams) -> MessageCreateParams {
    let note = BetaTextBlockParam::new(
        "[David: your last reply reached the length limit before it was complete, so it was \
         dropped and none of its tool calls ran. Do not work through long material in your head. \
         Take one small step now: make the next tool call, or record what you have and finish.]",
    );
    // Added to the last message, as two user messages in a row are not
    // accepted everywhere.
    match params.messages.last_mut() {
        Some(BetaMessageParam::User(m)) => {
            if let BetaMessageContentParam::Text(t) = &m.content {
                let first = BetaTextBlockParam::new(t.clone());
                m.content = BetaMessageContentParam::Blocks(vec![first.into()]);
            }
            if let BetaMessageContentParam::Blocks(b) = &mut m.content {
                b.push(note.into());
            }
        }
        _ => params.messages.push(BetaMessageParam::user(vec![note])),
    }
    params
}

/// Tells a worker that it is about to be stopped, while it can still record
/// what it has. `turns` and `spent` are what the intent has used.
fn wrap_up_note(run: &Run, turns: u64, spent: u64) -> Option<String> {
    let limits = run.budget.limits();
    let left = limits.intent_turns.saturating_sub(turns);
    let why = if left <= WRAP_UP_TURNS {
        format!("{left} turns are left for this intent")
    } else if spent >= limits.intent_tokens / 8 * 7 {
        "this intent's token budget is nearly used up".into()
    } else if run.budget.nearly_in_reserve(run.cfg.max_workers as u64) {
        "the run's budget is nearly used up".into()
    } else {
        return None;
    };
    Some(format!(
        "[David: {why}. Start nothing new. Record what you showed or ruled out (record_finding, \
         record_dead_end, record_fact), several calls in one turn, then call finish_intent and \
         say what is left open.]"
    ))
}

/// Takes an intent out of a lease queue when it stops waiting, also when the
/// worker is cancelled, so it never holds up the intents behind it.
struct Queued<'a> {
    run: &'a Run,
    intent: NodeId,
    host: &'a str,
}

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        if let Ok(mut l) = self.run.leases.lock() {
            l.stop_waiting(self.host, self.intent);
        }
        self.run.lease_released.notify_waiters();
    }
}

/// Takes `host`'s mutation lease for a write by `intent`, waiting its turn
/// for up to `lease_wait`. [`end_lease_turn`] gives it back.
async fn acquire_mutation_lease(run: &Arc<Run>, intent: NodeId, host: &str) -> Result<(), String> {
    let gave_way = run
        .leases
        .lock()
        .expect("leases poisoned")
        .give_way(host, intent);
    let _queued = Queued { run, intent, host };
    let deadline = tokio::time::Instant::now() + run.cfg.lease_wait;
    let mut told = false;
    loop {
        // Register for the release signal before checking, so a release
        // between the check and the wait is not missed.
        let released = run.lease_released.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        let lease = run
            .leases
            .lock()
            .expect("leases poisoned")
            .acquire(host, intent);
        let ahead = match lease {
            david_core::Lease::Wait(ahead) => ahead,
            taken => {
                // What was read before this write no longer describes the host.
                run.get_cache.lock().expect("cache poisoned").clear();
                // Saved before the request goes out, so after a restart no
                // other intent changes this host while the outcome is unknown.
                if taken == david_core::Lease::Taken {
                    checkpoint::save(run).await;
                }
                return Ok(());
            }
        };
        if !told {
            told = true;
            tracing::info!(intent, "waits for n{ahead} to change state on {host}");
            // Only now that this intent is in the queue behind the others.
            if gave_way {
                run.lease_released.notify_waiters();
                continue;
            }
        }
        if tokio::time::timeout_at(deadline, released).await.is_err() {
            return Err(format!(
                "nothing was sent: intent n{ahead} is changing state on {host}, one intent may do \
                 that at a time, and your turn did not come within {} s. Go on with read-only \
                 requests and try this one again after them",
                run.cfg.lease_wait.as_secs()
            ));
        }
    }
}

/// Ends the leases a finished turn no longer needs; see
/// [`david_core::MutationLeases`].
fn end_lease_turn(run: &Run, intent: NodeId) {
    let ended = run.leases.lock().expect("leases poisoned").end_turn(intent);
    if ended {
        run.lease_released.notify_waiters();
    }
}

/// Tells a worker that got a host back that others may have changed it.
fn lease_news(run: &Run, intent: NodeId) -> Option<String> {
    let (host, by) = run
        .leases
        .lock()
        .expect("leases poisoned")
        .take_news(intent)?;
    Some(format!(
        "[David: intent n{by} could change state on {host} since your last write there. Check \
         again anything you rely on from before.]"
    ))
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
    let (result, ok, step) = dispatch(run, intent, call).await;
    run.control
        .events
        .tool_complete(&who, &call.name, ok, &result);
    guard.record(&call.name, &input, ok);
    let block = if ok {
        call.result(result)
    } else {
        call.error_result(result)
    };
    (block, step)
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
    // Only http_request fills in an address; elsewhere the text would be sent.
    if matches!(
        call.name.as_str(),
        "race_requests"
            | "compare_identities"
            | "run_command"
            | "open_in_browser"
            | "scan_known_issues"
            | "discover_paths"
            | "check_graphql"
            | "check_fields"
    ) && david_core::callback::wanted(&serde_json::to_string(&call.input).unwrap_or_default())
    {
        let why = "nothing was sent: only http_request can carry a callback address";
        return (why.into(), false, Step::Continue);
    }
    match call.name.as_str() {
        "http_request" => {
            let i = input!(HttpRequestInput);
            let r = http_request(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "check_callbacks" => {
            let i = input!(CheckCallbacksInput);
            let r = check_callbacks(run, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "open_in_browser" => {
            let i = input!(OpenInBrowserInput);
            let r = open_in_browser(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "run_command" => {
            let i = input!(RunCommandInput);
            let r = run_command(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "scan_known_issues" => {
            let i = input!(ScanKnownIssuesInput);
            let r = scan_known_issues(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "discover_paths" => {
            let i = input!(DiscoverPathsInput);
            let r = discover_paths(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "check_jwt" => {
            let i = input!(CheckJwtInput);
            let r = check_jwt(run, i);
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "check_graphql" => {
            let i = input!(CheckGraphqlInput);
            let r = check_graphql(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "check_fields" => {
            let i = input!(CheckFieldsInput);
            let r = check_fields(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "load_skill" => {
            let i = input!(LoadSkillInput);
            let r = crate::skills::load(&crate::skills::current(), &i.name, run.sandbox.is_some());
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "save_identity" => {
            let i = input!(SaveIdentityInput);
            let r = save_identity(run, i);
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
        "read_response" => {
            let i = input!(ReadResponseInput);
            let r = read_response(run, i);
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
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
        "list_endpoints" => {
            let i = input!(ListEndpointsInput);
            let out = crate::mapper::list(run, i.filter.as_deref(), i.never_requested);
            (out, true, Step::Continue)
        }
        "sweep_endpoints" => {
            let i = input!(SweepEndpointsInput);
            let r = crate::sweep::sweep(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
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
            let gives = match i.gives.as_deref().map(str::trim).filter(|g| !g.is_empty()) {
                Some(g) if david_core::leads::GIVES.contains(&g) => Some(g.to_string()),
                Some(g) => {
                    return (
                        format!(
                            "unknown gives {g:?}; use one of: {}",
                            david_core::leads::GIVES.join(", ")
                        ),
                        false,
                        Step::Continue,
                    );
                }
                None => None,
            };
            let mut g = run.graph.lock().expect("graph poisoned");
            if let Some(h) = &host
                && run.scope.allows(h)
            {
                g.discover_asset(h);
            }
            let id = g.add_fact(intent, &i.title, &i.detail, host);
            g.set_gives(id, gives);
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
            record_handoff(run, intent, i.ruled_out, i.noticed, i.next);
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
    mut i: HttpRequestInput,
) -> Result<String, String> {
    let address = place_address(run, &mut i)?;
    // Scope first, so an out-of-scope write never reaches the operator.
    let (_, host) = run.net.check_url(&i.url)?;
    let headers = i.headers.into_iter().map(|h| (h.name, h.value)).collect();
    let crate::forms::Built {
        mut headers,
        body,
        files,
    } = crate::forms::request(headers, i.body, &i.form)?;
    if !is_safe_method(&i.method) {
        acquire_mutation_lease(run, intent, &host).await?;
        run.approver
            .approve(format!(
                "worker n{intent}: {} {}{files}",
                i.method.to_ascii_uppercase(),
                i.url
            ))
            .await?;
    }
    let mut identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    // A saved account's token pasted in by hand is still that account.
    if identity.is_none() && i.as_identity.is_none() {
        identity = run.identities.holder_of(&headers);
    }
    let replay = replayable(&run.identities, &headers, body.as_deref());
    if let Some(id) = &identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: i.method,
        url: i.url,
        headers,
        body,
        redact: run.identities.secrets(),
    };

    // A repeated identical read within the cache window is answered from the
    // earlier recorded exchange, which keeps its own request id as evidence.
    let cache_key = cache_key(&call, identity.as_ref().map(|i| i.name.as_str()));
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
    ex.callback = address;
    if let Some(id) = &identity {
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
    let came = match &ex.callback {
        Some(_) => {
            ex.id = id.clone();
            format!("\n{}", after_planting(run, &ex).await)
        }
        None => String::new(),
    };
    let Some(status) = ex.status else {
        return Err(summary + &came);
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
    let mut shown = show_exchange(run, &ex, &id, summary) + &came;
    if identity.is_none()
        && run.accounts()
        && !is_safe_method(&ex.method)
        && crate::sessions::issues_session(&ex)
    {
        shown.push_str(&format!(
            "\n[David: this response issued a session. To act as this account, call save_identity \
             with request_id {id}, then use as_identity instead of copying the token.]"
        ));
    }
    if let Some(note) = crate::mapper::learn(run, intent, &ex, identity.as_deref()).await {
        shown.push_str(&format!("\n{note}"));
    }
    Ok(shown)
}

/// How long a request with a callback address waits for the callback. Most
/// come before the response; `check_callbacks` waits for slower ones.
const CALLBACK_LOOK: std::time::Duration = std::time::Duration::from_secs(2);
const CALLBACK_WAIT_MAX: u64 = 60;

/// Puts a callback address made for this request where the model asked for one.
fn place_address(
    run: &Run,
    i: &mut HttpRequestInput,
) -> Result<Option<david_core::callback::Address>, String> {
    let texts = std::iter::once(&mut i.url)
        .chain(i.headers.iter_mut().map(|h| &mut h.value))
        .chain(&mut i.body)
        .chain(i.form.iter_mut().flat_map(|p| {
            p.value
                .iter_mut()
                .chain(&mut p.filename)
                .chain(p.zip.iter_mut().map(|z| &mut z.value))
        }));
    let texts: Vec<&mut String> = texts.filter(|t| david_core::callback::wanted(t)).collect();
    if texts.is_empty() {
        return Ok(None);
    }
    let address = run.callbacks.as_ref().ok_or(NO_CALLBACKS)?.address();
    for t in texts {
        *t = address.fill(t)?;
    }
    Ok(Some(address))
}

const NO_CALLBACKS: &str = "this run has no callback server, so {{callback_url}} cannot be used";

/// What came to the address of a request that was just recorded.
async fn after_planting(run: &Run, ex: &david_core::Exchange) -> String {
    let (Some(callbacks), Some(address)) = (&run.callbacks, &ex.callback) else {
        return String::new();
    };
    callbacks.plant(ex);
    let came = callbacks
        .look(&address.token, CALLBACK_LOOK, &run.ledger, &run.identities)
        .await;
    if came.is_empty() {
        return format!(
            "[David: no callback to {} so far. check_callbacks with request_id {} waits longer.]",
            address.url, ex.id
        );
    }
    show_callbacks(run, &came)
}

fn show_callbacks(run: &Run, came: &[david_core::Exchange]) -> String {
    if let Some(c) = &run.callbacks {
        c.shown(came);
    }
    let mut out = String::from("CALLBACK RECEIVED:");
    for ex in came {
        out.push_str(&format!(
            "\n{}\n{}",
            crate::callbacks::line(ex),
            run.boundary.wrap(
                "sent to the callback server",
                slice_bytes(&ex.response_body, 0, 1500)
            )
        ));
    }
    out
}

async fn check_callbacks(run: &Run, i: CheckCallbacksInput) -> Result<String, String> {
    let callbacks = run.callbacks.as_ref().ok_or(NO_CALLBACKS)?;
    let rid = i.request_id.trim();
    let ex = run
        .ledger
        .get(rid)
        .ok_or_else(|| format!("request {rid} does not exist"))?;
    let address = ex
        .callback
        .ok_or_else(|| format!("request {rid} carried no callback address"))?;
    let wait = std::time::Duration::from_secs(i.wait_seconds.unwrap_or(10).min(CALLBACK_WAIT_MAX));
    let came = callbacks
        .look(&address.token, wait, &run.ledger, &run.identities)
        .await;
    Ok(if came.is_empty() {
        format!(
            "no callback for {rid}, sent {} s ago",
            (chrono::Utc::now() - ex.at).num_seconds()
        )
    } else {
        show_callbacks(run, &came)
    })
}

/// Keeps the session of a recorded login, so the account can be used by name.
fn save_identity(run: &Run, i: SaveIdentityInput) -> Result<String, String> {
    let rid = i.request_id.trim();
    let ex = run
        .ledger
        .get(rid)
        .ok_or_else(|| format!("request {rid} does not exist"))?;
    let wanted = i.name.trim().to_ascii_lowercase();
    let name = run.identities.save(
        &ex,
        crate::identities::Login {
            name: &i.name,
            account: &i.account,
            token: i.token.as_deref(),
            header: i.header_name.as_deref(),
            cookie: i.cookie_name.as_deref(),
            notes: i.notes.as_deref().unwrap_or_default(),
            markers: i.markers,
        },
        |value| run.ledger.issued(value),
    )?;
    let note = if name == wanted {
        String::new()
    } else {
        format!(" That account was already saved as {name}, so it keeps that name.")
    };
    Ok(format!(
        "saved the session from {rid} as {name}.{note} Use as_identity {name:?} on your requests. \
         Accounts now: {}",
        run.identities.names().join(", ")
    ))
}

/// Cache key for a request that only reads: method, URL, the account and every
/// header, so requests made as different users never share an answer. `None`
/// when the request must always be sent.
fn cache_key(call: &HttpCall, identity: Option<&str>) -> Option<String> {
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
        "{method} {} as {}\n{}",
        call.url.trim(),
        identity.unwrap_or(crate::identities::ANONYMOUS),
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

async fn open_in_browser(
    run: &Arc<Run>,
    intent: NodeId,
    i: OpenInBrowserInput,
) -> Result<String, String> {
    let url = i.url.trim().to_string();
    let changes = i.changes_data;
    let identity = i.as_identity.clone();
    let recipe = crate::browser::recipe(i, crate::browser::calculation(&run.id))?;
    if changes {
        let host = url::Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .ok_or("url is not valid")?;
        run.approver
            .approve(format!(
                "worker n{intent}: open {url} in a browser, with requests that change data"
            ))
            .await?;
        acquire_mutation_lease(run, intent, &host).await?;
    }
    let (id, seen) = crate::browser::open(
        &run.sender(intent),
        &url,
        identity.as_deref(),
        &recipe,
        changes,
    )
    .await?;
    let ex = run.ledger.get(&id).ok_or("the visit was not recorded")?;
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    Ok(format!("visit {id}\n{}", run.boundary.wrap(&ex.url, &seen)))
}

async fn run_command(run: &Arc<Run>, intent: NodeId, i: RunCommandInput) -> Result<String, String> {
    let sandbox = run
        .sandbox
        .as_ref()
        .ok_or("the sandbox is not configured for this run")?;
    let violations = crate::sandbox::command_violations(&i.command);
    if !violations.is_empty() {
        return Err(format!("command refused: {}", violations.join("; ")));
    }

    // The host the intent is about, for the write lock and backoff.
    let host = run
        .graph
        .lock()
        .expect("graph poisoned")
        .node(intent)
        .and_then(|n| n.asset.clone())
        .unwrap_or_else(|| run.target.clone());

    let mut note = String::new();
    let allow_writes = match run.approver.policy() {
        WritePolicy::Deny => false,
        WritePolicy::Allow => true,
        WritePolicy::Ask => match run
            .approver
            .approve(format!(
                "worker n{intent}: run_command may send state-changing requests: {}",
                i.command
            ))
            .await
        {
            Ok(()) => true,
            Err(why) => {
                note = format!("Ran read-only ({why}): only GET and HEAD were let out.\n");
                false
            }
        },
    };
    if allow_writes {
        acquire_mutation_lease(run, intent, &host).await?;
    }
    // Waits out any backoff the host asked for before the tool starts; the
    // tool's requests are counted as they come back recorded.
    run.net.governor().wait_until_clear(&host).await?;

    let workspace = format!("dv-{}-{intent}", run.sandbox_nonce);
    let rules = run.scope.sandbox_rules();
    let job = crate::sandbox::Job {
        work: crate::sandbox::Work::Command(&i.command),
        rules: &rules,
        allow_writes,
        timeout_secs: i.timeout_sec.unwrap_or(60.0),
        workspace: &workspace,
    };
    let res = sandbox.run(&job).await?;

    // Every exchange the sandbox recorded becomes citable evidence.
    let gov = run.net.governor();
    let mut recorded = Vec::new();
    for raw in &res.exchanges {
        let Some(ex) = crate::sandbox::to_exchange(raw, Some(intent)) else {
            continue;
        };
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
        let id = run.ledger.record(ex);
        recorded.push(format!("{id}: {line}"));
    }

    let mut out = note;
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
    let mut shown = format!(
        "--- stdout ---\n{}",
        slice_bytes(&res.stdout, 0, COMMAND_OUTPUT_MAX)
    );
    if res.stdout.len() > COMMAND_OUTPUT_MAX {
        shown.push_str("\n[stdout truncated]");
    }
    if !res.stderr.trim().is_empty() {
        shown.push_str(&format!(
            "\n--- stderr ---\n{}",
            slice_bytes(&res.stderr, 0, COMMAND_STDERR_MAX)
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

/// The built-in content-discovery list.
const COMMON_PATHS: &str = include_str!("../wordlists/common-paths.txt");
/// Paths discover_paths requests in all, including the operator's extras.
const DISCOVER_MAX: usize = 200;

/// One recorded request made by a coded check, with what it returned.
struct Probe {
    id: String,
    status: Option<u16>,
    body: String,
}

/// Sends one request and records it, as David's own traffic. Mirrors
/// http_request without the model-facing formatting. Does not gate writes;
/// a caller that sends a write gates it first.
async fn probe(
    run: &Arc<Run>,
    intent: NodeId,
    method: &str,
    url: &str,
    mut headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    identity: Option<&str>,
) -> Result<Probe, String> {
    url::Url::parse(url).map_err(|_| format!("not a URL: {url}"))?;
    let identity = run.identities.resolve_name(identity)?;
    let replay = replayable(&run.identities, &headers, body.as_deref());
    if let Some(id) = &identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: method.to_ascii_uppercase(),
        url: url.to_string(),
        headers,
        body,
        redact: run.identities.secrets(),
    };
    let mut ex = run.net.send(&call, Some(intent)).await?;
    ex.replay = replay;
    if let Some(id) = &identity {
        settle_identity(&run.identities, id, &mut ex);
    }
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    let (status, body) = (ex.status, ex.response_body.clone());
    let id = run.ledger.record(ex);
    Ok(Probe { id, status, body })
}

/// nuclei tags: lowercase letters, digits, hyphen and underscore, joined by
/// commas. Anything else is refused so the tag list cannot carry shell syntax.
fn clean_tags(tags: &[String]) -> Result<String, String> {
    if tags.is_empty() {
        return Ok("exposure,misconfiguration".into());
    }
    let mut out = Vec::new();
    for t in tags {
        let t = t.trim().to_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        if !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("tag {t:?} has characters that are not allowed"));
        }
        out.push(t);
    }
    if out.is_empty() {
        return Err("no usable tags".into());
    }
    Ok(out.join(","))
}

async fn scan_known_issues(
    run: &Arc<Run>,
    intent: NodeId,
    i: ScanKnownIssuesInput,
) -> Result<String, String> {
    let sandbox = run
        .sandbox
        .as_ref()
        .ok_or("the sandbox is not configured for this run")?;
    let url = url::Url::parse(&i.url).map_err(|_| format!("not a URL: {}", i.url))?;
    let host = url
        .host_str()
        .ok_or("the URL has no host")?
        .to_ascii_lowercase();
    run.scope.check(&host).map_err(|e| e.to_string())?;
    if url.as_str().contains('\'') {
        return Err("the URL may not contain a single quote".into());
    }
    let tags = clean_tags(&i.tags)?;
    let timeout = i.timeout_sec.unwrap_or(120.0).clamp(30.0, 300.0);
    // Offline templates only, harmless severities, and the dangerous template
    // groups excluded. The relay still holds the scan to scope and read-only.
    let command = format!(
        "nuclei -duc -ud /opt/nuclei-templates -t http/ -ni -u '{}' -tags {tags} \
         -severity low,medium,high,critical -etags dos,intrusive,fuzz,bruteforce,brute-force \
         -pt http -jsonl -or -ot -silent -nh -retries 0 -timeout 8 -c 10 -bs 5 -rl 100 \
         -proxy \"$HTTPS_PROXY\"",
        url.as_str()
    );
    run.net.governor().wait_until_clear(&host).await?;
    let workspace = format!("dv-{}-{intent}", run.sandbox_nonce);
    let rules = run.scope.sandbox_rules();
    let job = crate::sandbox::Job {
        work: crate::sandbox::Work::Scanner(&command),
        rules: &rules,
        allow_writes: false,
        timeout_secs: timeout,
        workspace: &workspace,
    };
    let res = sandbox.run(&job).await?;

    let gov = run.net.governor();
    let mut recorded = Vec::new();
    for raw in &res.exchanges {
        let Some(ex) = crate::sandbox::to_exchange(raw, Some(intent)) else {
            continue;
        };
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
                .unwrap_or_else(|| "-".into())
        );
        let id = run.ledger.record(ex);
        recorded.push((id, line));
    }

    // Each JSONL line nuclei printed is one template match.
    let mut matches = Vec::new();
    for line in res
        .stdout
        .lines()
        .filter(|l| l.trim_start().starts_with('{'))
    {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let id = v["template-id"].as_str().unwrap_or("?");
        let name = v["info"]["name"].as_str().unwrap_or(id);
        let sev = v["info"]["severity"].as_str().unwrap_or("unknown");
        let at = v["matched-at"]
            .as_str()
            .or(v["host"].as_str())
            .unwrap_or("");
        matches.push(format!("- [{sev}] {name} ({id}) at {at}"));
    }

    let mut out = format!(
        "nuclei finished (exit {}){}. {} template match(es); {} request(s) recorded.\n",
        res.exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "none".into()),
        if res.timed_out { ", timed out" } else { "" },
        matches.len(),
        recorded.len(),
    );
    if matches.is_empty() {
        out.push_str(
            "No template matched. That is not proof of safety; it only means these known-issue \
             templates found nothing.\n",
        );
    } else {
        out.push_str(
            "Each match is a lead, not a finding. Reproduce it with http_request, read the \
             response, judge the real impact on this target, then record_finding citing your own \
             reproduction and a control:\n",
        );
        out.push_str(&run.boundary.wrap("nuclei matches", &matches.join("\n")));
        out.push('\n');
    }
    if let Some(e) = res.error.as_deref().filter(|e| !e.is_empty()) {
        out.push_str(&format!("sandbox error: {e}\n"));
    }
    if !res.stderr.trim().is_empty() {
        out.push_str(&format!(
            "stderr: {}\n",
            slice_bytes(res.stderr.trim(), 0, 600)
        ));
    }
    Ok(out)
}

async fn discover_paths(
    run: &Arc<Run>,
    intent: NodeId,
    i: DiscoverPathsInput,
) -> Result<String, String> {
    let mut base =
        url::Url::parse(&i.base_url).map_err(|_| format!("not a URL: {}", i.base_url))?;
    let host = base
        .host_str()
        .ok_or("the base URL has no host")?
        .to_ascii_lowercase();
    run.scope.check(&host).map_err(|e| e.to_string())?;
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    let name = i.as_identity.as_deref();

    // Calibrate: a path that should not exist shows how the site answers a
    // miss, so a catch-all that returns 200 to everything is not read as hits.
    let probe_miss = format!("david-{:x}-notreal", rand::random::<u64>());
    let miss = probe(
        run,
        intent,
        "GET",
        base.join(&probe_miss).map_err(|e| e.to_string())?.as_str(),
        Vec::new(),
        None,
        name,
    )
    .await?;
    let baseline_status = miss.status;
    let baseline_body = miss.body.clone();

    let mut candidates: Vec<String> = COMMON_PATHS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect();
    for extra in &i.extra {
        let e = extra.trim().trim_start_matches('/');
        if !e.is_empty() && e.len() < 128 {
            candidates.push(e.to_string());
        }
    }
    candidates.truncate(DISCOVER_MAX);

    // Statuses that mean the path is there, even if guarded.
    let found_status = |s: u16| {
        matches!(
            s,
            200 | 201 | 202 | 204 | 206 | 301 | 302 | 307 | 308 | 401 | 403 | 405 | 500
        )
    };
    let mut hits: Vec<crate::endpoints::Found> = Vec::new();
    let mut lines = Vec::new();
    let mut requested = 1usize;
    for path in &candidates {
        let Ok(url) = base.join(path) else {
            continue;
        };
        if url.host_str().map(|h| h.to_ascii_lowercase()).as_deref() != Some(host.as_str()) {
            continue;
        }
        let p = match probe(run, intent, "GET", url.as_str(), Vec::new(), None, name).await {
            Ok(p) => p,
            Err(_) => continue,
        };
        requested += 1;
        let Some(status) = p.status else { continue };
        // A hit differs from the calibration miss: a different status, or the
        // same 200 with clearly different content (not the same catch-all page).
        let differs = Some(status) != baseline_status
            || (status == 200
                && baseline_status == Some(200)
                && crate::identities::similarity(&p.body, &baseline_body) < 0.9);
        if found_status(status) && differs {
            let shown: String = p.body.split_whitespace().collect::<Vec<_>>().join(" ");
            lines.push(format!(
                "/{path}: {status} ({}) {}",
                p.id,
                shown.chars().take(80).collect::<String>()
            ));
            hits.push(crate::endpoints::Found {
                method: Some("GET".into()),
                url: format!("/{path}"),
                params: Default::default(),
            });
        }
    }

    let added = !hits.is_empty();
    if added {
        run.endpoints
            .lock()
            .expect("endpoints poisoned")
            .add(&base, hits, |h| run.scope.allows(h));
    }
    let mut out = format!(
        "Tried {requested} path(s) under {base} (the miss calibration answered {}). {} look real:\n",
        baseline_status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "no response".into()),
        lines.len()
    );
    if lines.is_empty() {
        out.push_str("none beyond what the calibration already returns.\n");
    } else {
        out.push_str(&run.boundary.wrap("discovered paths", &lines.join("\n")));
        out.push_str(
            "\nThese are now in the endpoint map. Test each as its nature suggests; an exposed \
             source file, backup or secret is itself a finding once reproduced with a control.\n",
        );
    }
    Ok(out)
}

fn check_jwt(run: &Run, i: CheckJwtInput) -> Result<String, String> {
    let token = match (i.token, i.request_id) {
        (Some(t), _) if !t.trim().is_empty() => t,
        (_, Some(r)) => {
            let ex = run
                .ledger
                .get(r.trim())
                .ok_or_else(|| format!("no request {r}"))?;
            crate::sessions::token_in(&ex.response_body)
                .or_else(|| crate::sessions::token_in(&ex.response_head))
                .ok_or("no JWT found in that response")?
        }
        _ => return Err("give a token or a request_id".into()),
    };
    let r = crate::jwt::read(&token).ok_or("that is not a JWT (needs header.payload.signature)")?;
    let mut out = format!(
        "algorithm: {}\nheader: {}\nclaims: {}\n\nWorth testing (nothing here is proof — confirm \
         with http_request and a control):\n",
        r.alg,
        serde_json::to_string(&r.header).unwrap_or_default(),
        serde_json::to_string(&r.claims).unwrap_or_default(),
    );
    for lead in &r.leads {
        out.push_str(&format!("- {lead}\n"));
    }
    if let Some(secret) = &r.weak_secret {
        out.push_str(&format!(
            "\nThe HS256 secret appears to be {secret:?}: a token can be forged locally and \
             tested with http_request.\n"
        ));
    }
    if r.leads.is_empty() {
        out.push_str("- nothing obvious; the token looks conventionally signed.\n");
    }
    Ok(out)
}

async fn check_graphql(
    run: &Arc<Run>,
    intent: NodeId,
    i: CheckGraphqlInput,
) -> Result<String, String> {
    let url = url::Url::parse(&i.url).map_err(|_| format!("not a URL: {}", i.url))?;
    let host = url
        .host_str()
        .ok_or("the URL has no host")?
        .to_ascii_lowercase();
    run.scope.check(&host).map_err(|e| e.to_string())?;
    let name = i.as_identity.as_deref();
    let json_headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    let answered = |p: &Probe| p.status == Some(200) && p.body.contains("\"data\"");

    let mut lines = Vec::new();

    // Introspection.
    let intro = probe(
        run,
        intent,
        "POST",
        url.as_str(),
        json_headers.clone(),
        Some(br#"{"query":"query{__schema{queryType{name} types{name}}}"}"#.to_vec()),
        name,
    )
    .await?;
    let introspection = intro.body.contains("__schema") || intro.body.contains("queryType");
    lines.push(format!(
        "introspection: {} ({})",
        if introspection {
            "ON — the whole schema is readable"
        } else {
            "off or refused"
        },
        intro.id
    ));

    // GET queries.
    let mut get_url = url.clone();
    get_url.set_query(Some("query={__typename}"));
    let get = probe(run, intent, "GET", get_url.as_str(), Vec::new(), None, name).await?;
    lines.push(format!(
        "GET queries: {} ({})",
        if answered(&get) {
            "accepted — widens CSRF and cache questions"
        } else {
            "not accepted"
        },
        get.id
    ));

    // Batching and aliases in one request.
    let batch = probe(
        run,
        intent,
        "POST",
        url.as_str(),
        json_headers.clone(),
        Some(br#"[{"query":"{__typename}"},{"query":"{__typename}"}]"#.to_vec()),
        name,
    )
    .await?;
    let batched =
        batch.body.matches("__typename").count() >= 2 || batch.body.trim_start().starts_with('[');
    lines.push(format!(
        "query batching: {} ({})",
        if batched {
            "accepted — multiplies any rate-limited or brute-force action"
        } else {
            "not accepted"
        },
        batch.id
    ));

    let mut out = String::from("GraphQL probe (each request recorded and citable):\n");
    for l in &lines {
        out.push_str(&format!("- {l}\n"));
    }
    out.push_str(
        "\nNow test the operations themselves: an id argument is an access-control test across \
         identities; a mutation no page calls is worth reaching as an ordinary account; arguments \
         reach resolvers, so test them for injection. Record findings from those, not from this \
         probe.\n",
    );
    Ok(out)
}

async fn check_fields(
    run: &Arc<Run>,
    intent: NodeId,
    i: CheckFieldsInput,
) -> Result<String, String> {
    if is_safe_method(&i.method) {
        return Err("mass assignment needs a writing method, such as POST or PATCH".into());
    }
    let url = url::Url::parse(&i.url).map_err(|_| format!("not a URL: {}", i.url))?;
    let host = url
        .host_str()
        .ok_or("the URL has no host")?
        .to_ascii_lowercase();
    run.scope.check(&host).map_err(|e| e.to_string())?;
    let base: Value =
        serde_json::from_str(&i.body).map_err(|e| format!("body is not JSON: {e}"))?;
    if !base.is_object() {
        return Err("body must be a JSON object".into());
    }
    let fields: Vec<String> = i
        .fields
        .iter()
        .map(|f| f.trim().to_string())
        .filter(|f| !f.is_empty())
        .collect();
    if fields.is_empty() {
        return Err("name at least one field to try".into());
    }

    // Writes are gated once for the whole check.
    acquire_mutation_lease(run, intent, &host).await?;
    run.approver
        .approve(format!(
            "worker n{intent}: check_fields sends {} write(s) to {}",
            fields.len() + 2,
            i.url
        ))
        .await?;

    let mut headers: Vec<(String, String)> =
        i.headers.into_iter().map(|h| (h.name, h.value)).collect();
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        headers.push(("Content-Type".into(), "application/json".into()));
    }
    let name = i.as_identity.as_deref();
    let with = |field: Option<&str>| {
        let mut b = base.clone();
        if let (Some(f), Some(o)) = (field, b.as_object_mut()) {
            o.insert(f.to_string(), Value::Bool(true));
        }
        b.to_string().into_bytes()
    };
    let send = |body: Vec<u8>| {
        probe(
            run,
            intent,
            &i.method,
            url.as_str(),
            headers.clone(),
            Some(body),
            name,
        )
    };

    let plain = send(with(None)).await?;
    let control_field = format!("david_{:x}", rand::random::<u32>());
    let control = send(with(Some(&control_field))).await?;
    let same_as_control = |p: &Probe| {
        p.status == control.status && crate::identities::similarity(&p.body, &control.body) >= 0.95
    };

    let mut lines = vec![format!(
        "baseline ({}) -> {}; random-name control ({}) -> {}",
        plain.id,
        plain.status.map(|s| s.to_string()).unwrap_or_default(),
        control.id,
        control.status.map(|s| s.to_string()).unwrap_or_default(),
    )];
    for field in &fields {
        let p = send(with(Some(field))).await?;
        let reads = !same_as_control(&p);
        lines.push(format!(
            "{field}: {} ({}) -> {}",
            if reads {
                "server reacts differently from the control — it reads this field"
            } else {
                "same as the control — no sign it is read"
            },
            p.id,
            p.status.map(|s| s.to_string()).unwrap_or_default(),
        ));
    }
    let mut out = String::from(
        "Mass-assignment probe: each extra field compared against a random-named control.\n",
    );
    for l in &lines {
        out.push_str(&format!("- {l}\n"));
    }
    out.push_str(
        "\nA field the server reads is only mass assignment if it changes something it should \
         not (a role, an owner, a price). Confirm the effect — read the object back as the owner — \
         and record it citing the write and the control.\n",
    );
    Ok(out)
}

/// After a request sent as `id`: takes any new session cookies into its jar,
/// marks the exchange with the identity, and scrubs the exchange again with
/// the updated secrets, so a session cookie the target just issued is not
/// shown to the model either.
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
        return Err(
            "no accounts yet: log in or register, then keep each session with save_identity".into(),
        );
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
    let headers = i.headers.into_iter().map(|h| (h.name, h.value)).collect();
    let crate::forms::Built {
        headers: base,
        body,
        files,
    } = crate::forms::request(headers, i.body, &i.form)?;
    if !is_safe_method(&i.method) {
        acquire_mutation_lease(run, intent, &host).await?;
        run.approver
            .approve(format!(
                "worker n{intent}: {} {}{files} as {}",
                i.method.to_ascii_uppercase(),
                i.url,
                names.join(", ")
            ))
            .await?;
    }

    let secrets = run.identities.secrets();
    // (name, request id, exchange)
    let mut rows: Vec<(String, String, david_core::Exchange)> = Vec::new();
    for (name, identity) in resolved {
        let mut headers = base.clone();
        if identity.is_none() {
            headers.retain(|(k, _)| {
                !k.eq_ignore_ascii_case("cookie") && !k.eq_ignore_ascii_case("authorization")
            });
        }
        let replay = replayable(&run.identities, &headers, body.as_deref());
        if let Some(id) = &identity {
            id.apply(&mut headers);
        }
        let call = HttpCall {
            method: i.method.clone(),
            url: i.url.clone(),
            headers,
            body: body.clone(),
            redact: secrets.clone(),
        };
        let mut ex = run.net.send(&call, Some(intent)).await?;
        ex.replay = replay;
        if let Some(id) = &identity {
            settle_identity(&run.identities, id, &mut ex);
        }
        run.graph
            .lock()
            .expect("graph poisoned")
            .touch_asset(&ex.host, Some(intent));
        let rid = run.ledger.record(ex.clone());
        rows.push((name, rid, ex));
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
    let headers = i.headers.into_iter().map(|h| (h.name, h.value)).collect();
    let crate::forms::Built {
        mut headers,
        body,
        files,
    } = crate::forms::request(headers, i.body, &i.form)?;
    if !is_safe_method(&i.method) {
        acquire_mutation_lease(run, intent, &host).await?;
        run.approver
            .approve(format!(
                "worker n{intent}: race of {} x {} {}{files}",
                i.copies,
                i.method.to_ascii_uppercase(),
                i.url
            ))
            .await?;
    }
    // One ticket for the burst: it waits out any backoff on the host. The
    // burst itself is the point of the test, so it is not spread out.
    let _ticket = run.net.governor().acquire(&host).await?;
    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    if let Some(id) = &identity {
        id.apply(&mut headers);
    }
    let secrets = run.identities.secrets();
    let spec = crate::race::RaceSpec {
        method: i.method,
        url,
        host: host.clone(),
        headers,
        body,
        copies: i.copies,
    };
    let out = crate::race::race(&spec, run.net.allow_internal(), Some(intent)).await?;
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
        if let Some(id) = &identity {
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
    let plan = david_core::Plan::for_class(
        &run.ledger,
        &i.request_ids,
        &i.quotes,
        i.control_request_id.as_deref(),
        &i.vuln_type,
    )?;
    // A repeat that changes data needs the same leave as the first time.
    for ex in plan.requests().filter(|e| changes_data(e)) {
        acquire_mutation_lease(run, intent, &ex.host).await?;
        let what = format!(
            "worker n{intent}: repeat {} {} {}",
            ex.id,
            ex.sent_method(),
            ex.url
        );
        run.approver
            .approve(what)
            .await
            .map_err(|e| format!("request {} was not sent again: {e}", ex.id))?;
    }
    let receipt = crate::prove::check(&run.sender(intent), &plan).await;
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
