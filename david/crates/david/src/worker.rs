//! A worker claims one intent and runs it to the end in its own conversation.

use std::sync::Arc;

use anthropic::types::beta::messages::{
    BetaMessageParam, BetaStopReason, BetaToolResultBlockParam, BetaToolUseBlock,
};
use chrono::Utc;
use david_core::{Finding, IntentStatus, LoopGuard, NodeId, Severity, Target, Verdict};
use serde_json::Value;

use crate::net::HttpCall;
use crate::run::{Run, is_safe_method};
use crate::tools::*;

/// Characters of a response body shown to the model.
const BODY_SHOW_MAX: usize = 12_000;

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

fn clip_chars(s: &str, max: usize) -> (String, bool) {
    if s.chars().count() <= max {
        (s.to_string(), false)
    } else {
        (s.chars().take(max).collect(), true)
    }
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

pub async fn run_intent(run: Arc<Run>, intent: NodeId) -> WorkerOutcome {
    let (title, rationale, asset) = {
        let g = run.graph.lock().expect("graph poisoned");
        let n = g.node(intent).expect("claimed intent exists");
        (n.title.clone(), n.detail.clone(), n.asset.clone())
    };
    tracing::info!(intent, "worker start: {title}");

    let brief = {
        let g = run.graph.lock().expect("graph poisoned");
        format!(
            "Your intent [n{intent}]: {title}\nRationale: {rationale}\nHost: {}\n\n\
             What the engagement knows so far:\n{}",
            asset.as_deref().unwrap_or("(any in scope)"),
            g.overview()
        )
    };

    let system = crate::prompts::worker(&run.prompt_context());
    let mut params = run.llm.start(
        &system,
        worker_tools(),
        brief,
        run.cfg.worker_effort.clone(),
    );
    let limits = run.budget.limits();
    let mut guard = LoopGuard::default();
    let mut spent = 0u64;

    for turn in 0..limits.intent_turns {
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
        let (reply, tokens) = match run.llm.turn(&params, &run.budget).await {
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
                params = params
                    .add_message(reply)
                    .add_message(BetaMessageParam::user(results));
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
async fn acquire_mutation_lease(run: &Run, intent: NodeId, host: &str) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + run.cfg.lease_wait;
    loop {
        // Register for the release signal before checking, so a release
        // between the check and the wait is not missed.
        let released = run.lease_released.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        let holder = match run
            .leases
            .lock()
            .expect("leases poisoned")
            .try_acquire(host, intent)
        {
            Ok(()) => return Ok(()),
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
    WorkerOutcome {
        intent,
        status,
        summary,
    }
}

async fn run_tool(
    run: &Run,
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
    let (result, ok, step) = dispatch(run, intent, call).await;
    guard.record(&call.name, &input, ok);
    let block = if ok {
        call.result(result)
    } else {
        call.error_result(result)
    };
    (block, step)
}

async fn dispatch(run: &Run, intent: NodeId, call: &BetaToolUseBlock) -> (String, bool, Step) {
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
            record_finding(run, intent, i)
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

async fn http_request(run: &Run, intent: NodeId, i: HttpRequestInput) -> Result<String, String> {
    // Scope first, so an out-of-scope write never reaches the operator.
    let (_, host) = run.net.check_url(&i.url)?;
    if !is_safe_method(&i.method) {
        acquire_mutation_lease(run, intent, &host).await?;
        run.approver
            .approve(format!(
                "worker n{intent}: {} {}",
                i.method.to_ascii_uppercase(),
                i.url
            ))
            .await?;
    }
    let call = HttpCall {
        method: i.method,
        url: i.url,
        headers: i.headers.into_iter().map(|h| (h.name, h.value)).collect(),
        body: i.body,
    };
    let ex = run.net.send(&call, Some(intent)).await?;
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    let id = run.ledger.record(ex.clone());

    let summary = match (ex.status, &ex.error) {
        (Some(s), _) => format!(
            "request {id}: {} {} -> {s} ({} ms)",
            ex.method, ex.url, ex.elapsed_ms
        ),
        (None, Some(e)) => format!("request {id}: {} {} failed: {e}", ex.method, ex.url),
        (None, None) => format!("request {id}: {} {} got no response", ex.method, ex.url),
    };
    if ex.status.is_none() {
        return Err(summary);
    }
    let (body, cut) = clip_chars(&ex.response_body, BODY_SHOW_MAX);
    let mut shown = format!("{}\n{body}", ex.response_head);
    if cut || ex.body_truncated {
        shown.push_str("\n[body truncated]");
    }
    Ok(format!("{summary}\n{}", run.boundary.wrap(&ex.url, &shown)))
}

fn record_finding(run: &Run, intent: NodeId, i: RecordFindingInput) -> (String, bool, Step) {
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
    let verification = run.ledger.verify(&i.request_ids, &i.quotes);

    let mut findings = run.findings.lock().expect("findings poisoned");
    // A retry of the same finding replaces the earlier attempt.
    let existing = findings
        .iter()
        .position(|f| f.host == host && f.title.eq_ignore_ascii_case(i.title.trim()));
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
        verification: verification.clone(),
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
        out.push(finding);
    }

    let msg = match verification {
        david_core::Verification::Verified => format!(
            "finding n{node} recorded as CONFIRMED: every quote appears in a cited response"
        ),
        david_core::Verification::Unverified(why) => format!(
            "finding n{node} recorded as UNVERIFIED: {why}. Record it again with the same title to replace it once the evidence checks out."
        ),
    };
    (msg, true, Step::Continue)
}

fn record_dead_end(run: &Run, intent: NodeId, i: RecordDeadEndInput) -> (String, bool, Step) {
    let host = i.host.trim().to_ascii_lowercase();
    if !run.scope.allows(&host) {
        return (format!("{host} is out of scope"), false, Step::Continue);
    }
    let target = Target::new(
        Some(&i.vuln_class),
        Some(&host),
        Some(&i.endpoint),
        i.parameter.as_deref(),
        &i.claim,
    );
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
