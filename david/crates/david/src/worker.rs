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
    ExplorationGraph, Finding, IntentStatus, LoopGuard, NodeId, Severity, Target, Verdict,
};
use serde_json::Value;

use crate::checkpoint::{self, PendingCall, WorkerState};
use crate::decide::FindingBrief;
use crate::identities::scrub;
use crate::llm::Affinity;
use crate::net::HttpCall;
use crate::prove::{replayable, settle_identity};
use crate::run::{Run, Write, WritePolicy, changes_data, is_safe_method};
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
    "log_in",
];

/// Untested parts one worker may name.
const LEFT_OPEN_MAX: usize = 5;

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
pub fn slice_bytes(s: &str, start: usize, len: usize) -> &str {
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
pub async fn run_intent(
    run: Arc<Run>,
    intent: NodeId,
    mut affinity: Affinity,
    saved: Option<WorkerState>,
    resumed: bool,
) -> WorkerOutcome {
    let (title, rationale, asset, acting_as, class, follow_up) = {
        let g = run.graph.lock().expect("graph poisoned");
        let n = g.node(intent).expect("claimed intent exists");
        (
            n.title.clone(),
            n.detail.clone(),
            n.asset.clone(),
            n.target.as_ref().and_then(|t| t.identity.clone()),
            n.target.as_ref().and_then(|t| t.class.clone()),
            n.follow_up.clone(),
        )
    };
    // Each reads other state, so before the graph is locked below.
    let mut extra = String::new();
    if let Some(text) = follow_up.and_then(|f| crate::steer::brief(&run, &f)) {
        extra.push_str(&format!("\n\n{text}"));
    }
    if let Some(known) = asset
        .as_deref()
        .and_then(|h| crate::inventory::for_worker(&run, h))
    {
        extra.push_str(&format!("\n\n{known}"));
    }
    if let Some(book) = class.as_deref().and_then(crate::playbooks::of_class) {
        extra.push_str(&format!("\n\nPLAYBOOK for this class: {}", book.trim_end()));
    }
    if let Some(earlier) = crate::memory::for_worker(&run, intent) {
        extra.push_str(&format!("\n\n{earlier}"));
    }
    let trouble = crate::steer::trouble(&run);
    if !trouble.is_empty() {
        extra.push_str(&format!(
            "\n\nNot working at the moment:\n{}",
            run.boundary
                .wrap("failures seen in this run", &trouble.join("\n"))
        ));
    }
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
        brief.push_str(&extra);
        let logins = run.identities.sign_ins();
        if !logins.is_empty() {
            brief.push_str(&format!(
                "\n\nAccounts with a password (log_in):\n{}",
                run.boundary.wrap("state of the sign-ins", &logins)
            ));
        }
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
                run.identities.has_logins(),
                crate::takeover::possible(&run) && !run.identities.configured().is_empty(),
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
            return cut_off(
                &run,
                intent,
                format!("stopped after {turn} turns: the run's budget is nearly used up"),
            );
        }
        if spent >= limits.intent_tokens {
            return cut_off(
                &run,
                intent,
                format!(
                    "intent token budget ({}) used up after {turn} turns",
                    limits.intent_tokens
                ),
            );
        }
        let (reply, tokens) = match run.llm.turn(&params, &run.budget, &mut affinity).await {
            Ok(r) => r,
            Err(e) => {
                return cut_off(&run, intent, format!("model call failed: {e}"));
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
                return cut_off(
                    &run,
                    intent,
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
    cut_off(
        &run,
        intent,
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

/// How a write is refused whose turn did not come.
pub const NOT_ITS_TURN: &str = "nothing was sent";

/// Takes `host`'s mutation lease for a write by `intent`, waiting its turn
/// for up to `lease_wait`. [`end_lease_turn`] gives it back.
pub async fn acquire_mutation_lease(
    run: &Arc<Run>,
    intent: NodeId,
    host: &str,
) -> Result<(), String> {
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
                "{NOT_ITS_TURN}: intent n{ahead} is changing state on {host}, one intent may do \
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

/// Ends an intent whose worker could not get to a conclusion, so that another
/// one is offered the rest; see `approach`.
fn cut_off(run: &Run, intent: NodeId, why: String) -> WorkerOutcome {
    run.graph.lock().expect("graph poisoned").nodes[intent].cut_off = true;
    finish(run, intent, IntentStatus::Failed, why)
}

/// Lets others change state on every host `intent` held.
pub fn give_back_leases(run: &Run, intent: NodeId) {
    let held = run
        .leases
        .lock()
        .expect("leases poisoned")
        .release_all(intent);
    if held {
        run.lease_released.notify_waiters();
    }
}

pub fn finish(run: &Run, intent: NodeId, status: IntentStatus, summary: String) -> WorkerOutcome {
    give_back_leases(run, intent);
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

/// Reports the end of a tool call that is cancelled with its worker, so the
/// page does not show it as running for ever.
struct Started<'a> {
    run: &'a Run,
    who: &'a str,
    tool: &'a str,
    ended: bool,
}

impl Drop for Started<'_> {
    fn drop(&mut self) {
        if !self.ended {
            self.run.control.events.tool_complete(
                self.who,
                self.tool,
                false,
                "cut off: the worker was stopped",
            );
        }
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
    let mut started = Started {
        run,
        who: &who,
        tool: &call.name,
        ended: false,
    };
    let work = dispatch(run, intent, call);
    let (result, ok, step) = if run.approver.policy() == WritePolicy::Ask {
        // An operator may take any time to answer.
        work.await
    } else {
        match tokio::time::timeout(run.cfg.tool_time, work).await {
            Ok(done) => done,
            Err(_) => {
                tracing::warn!(intent, tool = %call.name, "a tool call took too long");
                let why = format!(
                    "{} gave no result within {} s and was abandoned. What it sent may have taken \
                     effect: check with a read-only request before you repeat it.",
                    call.name,
                    run.cfg.tool_time.as_secs()
                );
                (why, false, Step::Continue)
            }
        }
    };
    started.ended = true;
    run.control
        .events
        .tool_complete(&who, &call.name, ok, &result);
    guard.record(&call.name, &input, ok);
    crate::steer::note_tool(run, &call.name, ok, &result);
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
            | "raw_request"
            | "check_graphql"
            | "discover_paths"
            | "scan_known_issues"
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
        "test_delay" => {
            let i = input!(TestDelayInput);
            let r = crate::delay::test_delay(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "test_injection" => {
            let i = input!(TestInjectionInput);
            let r = crate::inject::test_injection(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "try_values" => {
            let i = input!(TryValuesInput);
            let r = crate::inject::try_values(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "probe_body" => {
            let i = input!(ProbeBodyInput);
            let r = crate::inject::probe_body(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "try_variants" => {
            let i = input!(TryVariantsInput);
            let r = crate::variants::try_variants(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "raw_request" => {
            let i = input!(RawRequestInput);
            let r = crate::raw::raw_request(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "test_hosts" => {
            let i = input!(TestHostsInput);
            let r = crate::raw::test_hosts(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "test_refused_path" => {
            let i = input!(TestRefusedPathInput);
            let r = crate::raw::test_refused_path(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "test_smuggling" => {
            let i = input!(TestSmugglingInput);
            let r = crate::smuggle::test_smuggling(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "check_jwt" => {
            let i = input!(CheckJwtInput);
            let r = crate::checks::jwt::check(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "check_graphql" => {
            let i = input!(CheckGraphqlInput);
            let r = crate::checks::graphql::check(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "discover_paths" => {
            let i = input!(DiscoverPathsInput);
            let r = crate::checks::paths::discover(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "scan_known_issues" => {
            let i = input!(ScanKnownIssuesInput);
            let r = crate::checks::known::scan(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "map_javascript" => {
            let i = input!(MapJavascriptInput);
            let r = crate::jsmap::map_javascript(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "fingerprint_api" => {
            let i = input!(FingerprintApiInput);
            let r = crate::fingerprint::fingerprint_api(run, i);
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "lookup_cve" => {
            let i = input!(LookupCveInput);
            let r = crate::cves::lookup(run, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "log_in" => {
            let i = input!(LogInInput);
            match crate::logins::log_in(run, intent, i).await {
                Ok(told) => {
                    let mut text = told.text;
                    if !told.seen.is_empty() {
                        text.push('\n');
                        text.push_str(&run.boundary.wrap("the page after signing in", &told.seen));
                    }
                    (text, told.ok, Step::Continue)
                }
                Err(e) => (e, false, Step::Continue),
            }
        }
        "ask_to_sign_in" => {
            let i = input!(AskToSignInInput);
            let r = crate::takeover::ask_to_sign_in(run, i).await;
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
        "list_inputs" => {
            let i = input!(ListInputsInput);
            let out = crate::coverage::list(run, i.filter.as_deref(), i.open_only);
            (out, true, Step::Continue)
        }
        "sweep_inputs" => {
            let i = input!(SweepInputsInput);
            let r = crate::sweep_inputs::sweep(run, intent, i).await;
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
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
        "read_playbook" => {
            let i = input!(ReadPlaybookInput);
            let r = crate::playbooks::read(&i.name);
            let ok = r.is_ok();
            (r.unwrap_or_else(|e| e), ok, Step::Continue)
        }
        "record_fact" => {
            let i = input!(RecordFactInput);
            if let Some(class) = david_core::claims::overbroad(&i.title) {
                let why = format!(
                    "not recorded: \"{}\" rules out {class} for more than was tested, and the \
                     planner would drop it everywhere. Name the endpoint and parameter in the \
                     title, or use record_dead_end for each place you tested",
                    i.title
                );
                return (why, false, Step::Continue);
            }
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
        "record_case" => {
            let i = input!(RecordCaseInput);
            let (text, ok) = match record_case(run, i) {
                Ok(t) => (t, true),
                Err(e) => (e, false),
            };
            (text, ok, Step::Continue)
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
            if status == IntentStatus::Done
                && let Some(ask) = crate::report::ask_for_result(run, intent)
            {
                return (ask, false, Step::Continue);
            }
            let mut summary = i.summary;
            if let Some(class) = david_core::claims::overbroad(&summary) {
                summary.push_str(&format!(
                    "\n[David: this rules out {class} only for what the intent requested.]"
                ));
            }
            let left = i
                .left_open
                .iter()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty());
            let left = left
                .take(LEFT_OPEN_MAX)
                .map(|l| l.chars().take(200).collect());
            run.graph.lock().expect("graph poisoned").nodes[intent].left_open = left.collect();
            (
                "intent closed".into(),
                true,
                Step::Finish { status, summary },
            )
        }
        other => (format!("unknown tool {other}"), false, Step::Continue),
    }
}

/// Asks for leave to send a state-changing request. A refusal is kept for the
/// coverage report: what the request would have tested is blocked, not absent.
async fn approve_write(
    run: &Run,
    intent: NodeId,
    write: &Write<'_>,
    what: String,
) -> Result<(), String> {
    let refused = run.approver.approve(what, Some(write)).await;
    if refused.is_err()
        && let Ok(u) = url::Url::parse(write.url)
        && let Some(host) = u.host_str()
        // A listed request refused for how it was written can be sent properly.
        && (run.approver.policy() != WritePolicy::Listed
            || run.approver.rules_out(write.method, host, u.path()))
    {
        run.graph
            .lock()
            .expect("graph poisoned")
            .coverage
            .write_refused(intent, write.method, host, u.path());
    }
    refused
}

pub async fn http_request(
    run: &Arc<Run>,
    intent: NodeId,
    mut i: HttpRequestInput,
) -> Result<String, String> {
    if i.body
        .as_deref()
        .is_some_and(|b| b.contains("{{password}}"))
    {
        return Err("only log_in puts in {{password}}".into());
    }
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
        let what = format!(
            "worker n{intent}: {} {}{files}",
            i.method.to_ascii_uppercase(),
            i.url
        );
        let write = Write {
            method: &i.method,
            url: &i.url,
            headers: &headers,
            body: body.as_deref(),
        };
        approve_write(run, intent, &write, what).await?;
    }
    let mut identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    // A saved account's token pasted in by hand is still that account.
    if identity.is_none() && i.as_identity.is_none() {
        identity = run.identities.holder_of(&headers);
    }
    let replay = replayable(
        &run.identities.configured_secrets(),
        &headers,
        body.as_deref(),
    );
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

    let mut ex = crate::logins::send(&run.sender(intent), identity.as_ref(), call).await?;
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
    let mut watch = david_core::ignored::Watch::new(&ex);
    run.ledger.each(|e| watch.add(e));
    if let Some(n) = watch.told() {
        shown.push_str(&format!(
            "\n[David: {n} different inputs to this endpoint got exactly the same answer. What you \
             send does not show here: something in front may answer (a login wall, a filter, a \
             catch-all page), or the value is not used. Do not try more payloads this way. Send \
             one plainly valid request: if its answer is the same too, test once for a blind effect \
             or move on.]"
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
pub fn show_exchange(run: &Run, ex: &david_core::Exchange, id: &str, summary: String) -> String {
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
            .approve(
                format!(
                    "worker n{intent}: open {url} in a browser, with requests that change data"
                ),
                None,
            )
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

/// Records what a sandbox job sent, each request citable. One line for each.
pub fn record_sandbox(run: &Run, intent: NodeId, res: &crate::sandbox::RelayResult) -> Vec<String> {
    let secrets = run.identities.secrets();
    let configured = run.identities.configured_secrets();

    // Every exchange the sandbox recorded becomes citable evidence.
    let gov = run.net.governor();
    let mut recorded = Vec::new();
    for raw in &res.exchanges {
        let Some(mut ex) = crate::sandbox::to_exchange(raw, Some(intent)) else {
            continue;
        };
        ex.replay = ex.replay.and_then(|r| {
            replayable(
                &configured,
                &r.headers,
                r.body.as_deref().map(str::as_bytes),
            )
        });
        for part in [
            &mut ex.url,
            &mut ex.request_raw,
            &mut ex.response_head,
            &mut ex.response_body,
        ] {
            *part = scrub(part, &secrets);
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
        let id = run.ledger.record(ex);
        recorded.push(format!("{id}: {line}"));
    }
    recorded
}

async fn run_command(run: &Arc<Run>, intent: NodeId, i: RunCommandInput) -> Result<String, String> {
    let violations = crate::sandbox::command_violations(&i.command);
    if !violations.is_empty() {
        return Err(format!("command refused: {}", violations.join("; ")));
    }
    let sandbox = run
        .sandbox
        .as_ref()
        .ok_or("the sandbox is not configured for this run")?;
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
        WritePolicy::Deny | WritePolicy::Listed => false,
        WritePolicy::Allow => true,
        WritePolicy::Ask => match run
            .approver
            .approve(
                format!(
                    "worker n{intent}: run_command may send state-changing requests: {}",
                    i.command
                ),
                None,
            )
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
    let recorded = record_sandbox(run, intent, &res);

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
        "--- stdout ---\n{}{}",
        slice_bytes(&res.stdout, 0, COMMAND_OUTPUT_MAX),
        if res.stdout.len() > COMMAND_OUTPUT_MAX {
            "\n[stdout truncated]"
        } else {
            ""
        }
    );
    if !res.stderr.trim().is_empty() {
        shown.push_str(&format!(
            "\n--- stderr ---\n{}",
            slice_bytes(&res.stderr, 0, COMMAND_STDERR_MAX)
        ));
    }
    let shown = scrub(&shown, &run.identities.secrets());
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
    let refused = res.refused_over_limit();
    if refused > 0 {
        out.push_str(&format!(
            "The limit of requests per job was reached and {refused} later request(s) were \
             refused, so this result is partial: finding nothing does not rule anything out. \
             Narrow the selection or split it over several runs.\n"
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
        let what = format!(
            "worker n{intent}: {} {}{files} as {}",
            i.method.to_ascii_uppercase(),
            i.url,
            names.join(", ")
        );
        let write = Write {
            method: &i.method,
            url: &i.url,
            headers: &base,
            body: body.as_deref(),
        };
        approve_write(run, intent, &write, what).await?;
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
        let replay = replayable(
            &run.identities.configured_secrets(),
            &headers,
            body.as_deref(),
        );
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
        let mut ex = crate::logins::send(&run.sender(intent), identity.as_ref(), call).await?;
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
        let what = format!(
            "worker n{intent}: race of {} x {} {}{files}",
            i.copies,
            i.method.to_ascii_uppercase(),
            i.url
        );
        let write = Write {
            method: &i.method,
            url: &i.url,
            headers: &headers,
            body: body.as_deref(),
        };
        approve_write(run, intent, &write, what).await?;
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
        http: i.http,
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
        "race: {} copies of {} {} released {}; {} distinct outcome(s):\n",
        groups.iter().map(|g| g.2.len()).sum::<usize>(),
        spec.method.to_ascii_uppercase(),
        spec.url,
        out.how,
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
    let plan = david_core::delay::AnyPlan::new(
        &run.ledger,
        &i.request_ids,
        &i.quotes,
        i.control_request_id.as_deref(),
        &i.vuln_type,
    )?;
    // A repeat that changes data needs the same leave as the first time.
    for ex in plan.requests().into_iter().filter(|e| changes_data(e)) {
        acquire_mutation_lease(run, intent, &ex.host).await?;
        let what = format!(
            "worker n{intent}: repeat {} {} {}",
            ex.id,
            ex.sent_method(),
            ex.url
        );
        crate::run::approve_repeat(&run.approver, ex, what)
            .await
            .map_err(|e| format!("request {} was not sent again: {e}", ex.id))?;
    }
    let receipt = crate::prove::check(&run.sender(intent), &plan).await;
    let mut g = run.graph.lock().expect("graph poisoned");
    for c in &receipt.checks {
        if let Some(ex) = c.repeat.as_ref().and_then(|id| run.ledger.get(id)) {
            g.touch_asset(&ex.host, Some(intent));
        }
    }
    Ok(receipt)
}

/// A case whose attempt was taken for a finding confirmed elsewhere.
fn not_proved_here(node: NodeId) -> String {
    format!("it was judged the same as confirmed finding n{node}, and not proved separately")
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

    // Code has shown that it repeats. Whether that means what the finding says
    // is a question of judgement, so a model that did not find it is asked.
    let doubt = match (&verification, &proof) {
        (david_core::Verification::Verified, Some(r)) => second_look(run, &i, &host, r).await,
        _ => None,
    };
    let repair = match (&verification, &proof) {
        (david_core::Verification::Unverified(_), Some(r)) => repair_note(run, &i, r),
        _ => None,
    };

    let file = |node: NodeId, unproven: Option<&str>| {
        run.graph.lock().expect("graph poisoned").coverage.found(
            node,
            intent,
            (&i.title, &i.vuln_type, &host, i.url.as_deref()),
            i.case_id,
            unproven,
        );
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
                    file(c.node, Some(&not_proved_here(c.node)));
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
        file(f.node, Some(&not_proved_here(f.node)));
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
    file(
        node,
        match &verification {
            david_core::Verification::Verified => None,
            david_core::Verification::Unverified(why) => Some(why),
        },
    );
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
        doubt: doubt.clone(),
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

    let mut msg = match verification {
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
    if let Some(why) = repair {
        msg.push_str(&format!("\nWhat to fix: {why}."));
    }
    if let Some(why) = doubt {
        msg.push_str(&format!(
            "\nA second look is not convinced: {why}\nShow what is missing and record it again \
             with the same title, or correct its class or severity."
        ));
    }
    (msg, true, Step::Continue)
}

/// Why the proof failed on being sent again, if the two answers tell.
fn repair_note(run: &Run, i: &RecordFindingInput, receipt: &david_core::Receipt) -> Option<String> {
    receipt
        .checks
        .iter()
        .filter(|c| c.role == david_core::proof::Role::Proof)
        .find_map(|c| {
            let original = run.ledger.get(&c.request)?;
            let repeat = run.ledger.get(c.repeat.as_deref()?)?;
            // A quote belongs to the cited request that shows it.
            let quotes: Vec<String> = i
                .quotes
                .iter()
                .filter(|q| original.contains(q))
                .cloned()
                .collect();
            david_core::repair::why_not(&original, &repeat, &quotes)
        })
}

/// Asks the decision model whether the evidence shows what a confirmed finding
/// claims. Returns its doubt. Tests that code judges by an effect, such as a
/// delay or a callback, need no reader.
async fn second_look(
    run: &Run,
    i: &RecordFindingInput,
    host: &str,
    receipt: &david_core::Receipt,
) -> Option<String> {
    let decider = run.decider.as_ref()?;
    let mut shown = String::new();
    for c in &receipt.checks {
        let ex = run.ledger.get(c.repeat.as_deref().unwrap_or(&c.request))?;
        if ex.visit.is_some()
            || ex.callback.is_some()
            || ex.received.is_some()
            || ex.timed.is_some()
            || ex.probe.is_some()
            || ex.desync.is_some()
        {
            return None;
        }
        let text = format!("{}\n{}", ex.response_head, ex.response_body);
        let at = i.quotes.iter().find_map(|q| text.find(q.as_str()));
        shown.push_str(&format!(
            "--- {:?} request, sent as {} ---\n{}\n--- its response ---\n{}\n",
            c.role,
            ex.identity.as_deref().unwrap_or("anonymous"),
            slice_bytes(&ex.request_raw, 0, 900),
            slice_bytes(&ex.response_head, 0, 400),
        ));
        shown.push_str(slice_bytes(
            &ex.response_body,
            at.unwrap_or(0).saturating_sub(ex.response_head.len() + 400),
            1_200,
        ));
        shown.push('\n');
    }
    let brief = FindingBrief {
        title: &i.title,
        vuln_type: &i.vuln_type,
        host,
        url: i.url.as_deref(),
        description: &i.description,
    };
    let v = decider
        .second_look(
            &run.llm,
            &run.budget,
            &brief,
            &i.severity,
            &i.quotes,
            &shown,
        )
        .await?;
    (!v.shown).then(|| v.reason.trim().chars().take(400).collect())
}

/// Notes a case, or that one is blocked. Used by workers and the planner.
pub fn record_case(run: &Run, i: RecordCaseInput) -> Result<String, String> {
    let host = i.host.trim().to_ascii_lowercase();
    if !run.scope.allows(&host) {
        return Err(format!("{host} is out of scope"));
    }
    let target = Target::new(
        Some(&i.vuln_class),
        Some(&host),
        Some(&i.endpoint),
        i.parameter.as_deref(),
        &i.title,
    );
    let mut g = run.graph.lock().expect("graph poisoned");
    let before = g.coverage.cases.len();
    let id = g
        .coverage
        .case_for(&i.title, &target)
        .ok_or("not recorded: a case names a vuln_class, a host and an endpoint")?;
    let blocked = i.blocked_reason.as_deref().map(str::trim);
    if let Some(why) = blocked {
        if why.len() < 10 {
            return Err("blocked_reason must say what is missing".into());
        }
        g.coverage.block(id, david_core::Cause::Missing, why);
        return Ok(format!("case c{id} recorded as blocked"));
    }
    Ok(if id > before {
        format!("recorded case c{id}")
    } else {
        format!("case c{id} was known already")
    })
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
    let refused = |id: &str| {
        run.ledger
            .get(id)
            .is_some_and(|e| matches!(e.status, Some(401 | 403 | 405)))
    };
    let mut g = run.graph.lock().expect("graph poisoned");
    match g.dead_ends.record(
        target,
        &i.claim,
        &i.reason,
        i.request_ids,
        intent,
        evidence_ok,
        refused,
    ) {
        Ok(d) => {
            let (id, fingerprint, target) = (d.id, d.fingerprint.clone(), d.target.clone());
            g.coverage.ruled_out(id, &i.claim, &target, i.case_id);
            (
                format!(
                    "recorded dead end d{id} ({fingerprint}); intents repeating it will be refused"
                ),
                true,
                Step::Continue,
            )
        }
        Err(e) => (format!("not recorded: {e}"), false, Step::Continue),
    }
}
