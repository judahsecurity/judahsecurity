//! The run loop. The planner runs as its own task and never blocks workers:
//! a worker claims a queued intent as soon as a slot is free, including while
//! a planner round is in progress. Finished workers wake the planner through
//! the debounced `Scheduler`. Findings go to Judah as they appear.

use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use david_core::{ExplorationGraph, IntentStatus, Severity, Verification};
use tokio::io::AsyncWriteExt;
use tokio::task::{JoinHandle, JoinSet};

use crate::checkpoint::{self, Status};
use crate::planner::RoundResult;
use crate::run::Run;
use crate::scheduler::{Idle, Scheduler};
use crate::worker::{WorkerOutcome, run_intent};

fn queued(run: &Run) -> usize {
    run.graph
        .lock()
        .expect("graph poisoned")
        .count_status(IntentStatus::Queued)
}

pub async fn execute(run: Arc<Run>) -> Result<()> {
    let (debounce, max_rounds) = (run.cfg.planner_debounce, run.cfg.max_planner_rounds);
    let rounds_done = run.checkpoint.as_ref().map_or(0, |c| {
        c.progress.lock().expect("progress poisoned").planner_rounds
    });
    let concluded = {
        let g = run.graph.lock().expect("graph poisoned");
        g.goal_proved.is_some()
    };
    let mut sched =
        Scheduler::resumed(debounce, max_rounds, Instant::now(), rounds_done, concluded);
    // Test accounts with a password log in before anything else, on every
    // start (a resumed run's sessions are fresh too).
    if let Err(why) = crate::login::login_all(&run).await {
        tracing::error!("{why}");
        run.control.fail(&why);
        if let Some(cp) = &run.checkpoint {
            cp.set_status(Status::Failed);
        }
        checkpoint::save(&run).await;
        return Ok(());
    }
    let mut workers: JoinSet<WorkerOutcome> = JoinSet::new();
    // Workers that a restart cut off go on from their last saved turn.
    if let Some(cp) = &run.checkpoint {
        let cut_off = std::mem::take(&mut *cp.interrupted.lock().expect("interrupted poisoned"));
        for (intent, saved) in cut_off {
            let affinity = run.llm.next_worker_affinity();
            workers.spawn(run_intent(run.clone(), intent, affinity, saved, true));
        }
    }
    flush(&run).await;
    checkpoint::save(&run).await;
    let mut planner: Option<JoinHandle<Result<RoundResult>>> = None;

    loop {
        if run.control.stopping() {
            tracing::warn!("stop requested by the operator");
            run.control.events.thinking(
                "planning",
                "Stopped by the operator: no further model or tool calls.",
            );
            workers.abort_all();
            if let Some(p) = planner.take() {
                p.abort();
            }
            break;
        }
        let now = Instant::now();
        let exhausted = run.budget.exhausted();
        if exhausted {
            tracing::warn!("run budget exhausted: {}", run.budget.summary());
        }

        // Fill free worker slots first, whatever the planner is doing.
        if sched.may_claim() && !exhausted {
            while workers.len() < run.cfg.max_workers && run.budget.can_start_worker() {
                let Some(intent) = run.graph.lock().expect("graph poisoned").claim_next() else {
                    break;
                };
                let affinity = run.llm.next_worker_affinity();
                workers.spawn(run_intent(run.clone(), intent, affinity, None, false));
            }
        }

        if sched.should_start_planner(now, !exhausted) {
            let round = sched.planner_started();
            let r = run.clone();
            planner = Some(tokio::spawn(async move {
                crate::planner::round(&r, round).await
            }));
        }

        let can_start = sched.may_claim() && !exhausted && run.budget.can_start_worker();
        match sched.idle(workers.len(), queued(&run), can_start) {
            Idle::Finish => break,
            Idle::WakePlanner if !exhausted => {
                sched.wake_now(now);
                continue;
            }
            Idle::WakePlanner => break,
            Idle::Wait => {}
        }

        let wake = sched.next_wake();
        tokio::select! {
            Some(res) = workers.join_next(), if !workers.is_empty() => {
                let mut ended = None;
                match res {
                    Ok(o) => {
                        ended = Some(o.intent);
                        tracing::info!(
                        intent = o.intent,
                        status = ?o.status,
                        "intent n{} finished: {}",
                        o.intent,
                        o.summary.lines().next().unwrap_or("")
                        );
                    }
                    Err(e) => tracing::error!("worker task failed: {e}"),
                }
                flush(&run).await;
                run.control.events.cost(run.llm.costs.lock().expect("costs poisoned").total_usd());
                sched.on_event(Instant::now());
                checkpoint::save(&run).await;
                if let Some(intent) = ended {
                    checkpoint::forget_worker(&run, intent).await;
                }
            }
            res = async { planner.as_mut().expect("guarded").await }, if planner.is_some() => {
                planner = None;
                match res {
                    Ok(Ok(r)) => {
                        tracing::info!(round = sched.rounds(), dispatched = r.dispatched, proved = r.proved, "planner round done");
                        sched.planner_finished(true, r.proved);
                    }
                    Ok(Err(e)) => {
                        tracing::error!("planner round {} failed: {e:#}", sched.rounds());
                        sched.planner_finished(false, false);
                    }
                    Err(e) => {
                        tracing::error!("planner task failed: {e}");
                        sched.planner_finished(false, false);
                    }
                }
                keep_rounds(&run, &sched);
                checkpoint::save(&run).await;
            }
            // The planner queued an intent mid-round: claim it now.
            _ = run.intent_ready.notified() => {}
            _ = tokio::time::sleep_until(wake.unwrap_or(now).into()), if wake.is_some() => {}
            // The operator steered: the planner looks again now.
            _ = run.control.wake_planner.notified() => sched.wake_now(Instant::now()),
            _ = run.control.stopped() => {}
        }
    }
    // Workers aborted by a stop never reach their own cleanup.
    while workers.join_next().await.is_some() {}

    tracing::info!(
        rounds = sched.rounds(),
        concluded = sched.concluded(),
        "run loop finished"
    );

    let status = if run.control.stopping() {
        Status::Stopped
    } else if sched.gave_up() {
        Status::Failed
    } else {
        Status::Finished
    };
    // Intents that never ran are recorded as skipped. A stopped run keeps
    // them queued, because it can be resumed.
    if status == Status::Finished {
        let mut g = run.graph.lock().expect("graph poisoned");
        let left: Vec<_> = g
            .nodes
            .iter()
            .filter(|n| n.status == Some(IntentStatus::Queued))
            .map(|n| n.id)
            .collect();
        for id in left {
            g.set_status(id, IntentStatus::Skipped);
            g.set_outcome(id, "not run: the engagement ended first");
        }
    }
    flush(&run).await;
    keep_rounds(&run, &sched);
    if let Some(cp) = &run.checkpoint {
        cp.set_status(status);
    }
    checkpoint::save(&run).await;
    Ok(())
}

fn keep_rounds(run: &Run, sched: &Scheduler) {
    if let Some(cp) = &run.checkpoint {
        cp.set_rounds(sched.rounds_to_keep());
    }
}

/// Sends findings not yet reported to Judah. On failure they stay queued.
pub async fn flush(run: &Run) {
    let batch: Vec<_> = std::mem::take(&mut *run.outbox.lock().expect("outbox poisoned"));
    if batch.is_empty() {
        return;
    }
    // In service mode the backend that started the run ingests findings
    // under the session's organization.
    if run.control.events.is_live() {
        let unified: Vec<_> = batch
            .iter()
            .map(|f| david_judah::to_unified(f, &run.target, &|id| run.ledger.get(id), &run.id))
            .collect();
        run.control
            .events
            .findings(batch.iter().map(|f| f.node).collect(), unified);
        for f in &batch {
            run.control.events.thinking(
                "testing",
                &format!(
                    "Finding n{}: [{}] {} ({})",
                    f.node,
                    f.severity.as_str(),
                    f.title,
                    f.confidence().as_str()
                ),
            );
        }
    }
    match run
        .judah
        .submit(&batch, &run.target, |id| run.ledger.get(id), &run.id)
        .await
    {
        Ok(r) => tracing::info!(count = batch.len(), "reported findings: {r}"),
        Err(e) => {
            tracing::error!("reporting to Judah failed, will retry: {e:#}");
            let mut out = run.outbox.lock().expect("outbox poisoned");
            for f in batch {
                if !out.iter().any(|o| o.node == f.node) {
                    out.push(f);
                }
            }
        }
    }
}

/// One line on what a repeat of a finding's proof showed.
pub fn receipt_line(r: &david_core::Receipt) -> String {
    let sent: Vec<String> = r
        .checks
        .iter()
        .filter_map(|c| c.repeat.as_ref().map(|id| format!("{} as {id}", c.request)))
        .collect();
    let sent = if sent.is_empty() {
        "nothing was sent".to_string()
    } else {
        sent.join(", ")
    };
    format!("{}: {} ({sent})", r.verdict.as_str(), r.reason)
}

/// Writes the run's graph, traffic, findings and a short report to its directory.
pub async fn write_artifacts(run: &Run) -> Result<()> {
    let dir = &run.cfg.out_dir;
    tokio::fs::create_dir_all(dir).await?;

    let graph: ExplorationGraph = run.graph.lock().expect("graph poisoned").clone();
    let mut findings = run.findings.lock().expect("findings poisoned").clone();
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));

    tokio::fs::write(dir.join("graph.json"), serde_json::to_vec_pretty(&graph)?).await?;
    tokio::fs::write(
        dir.join("findings.json"),
        serde_json::to_vec_pretty(&findings)?,
    )
    .await?;
    // A checkpointed run has been writing this file all along.
    if !run.checkpoint.as_ref().is_some_and(|c| c.intact()) {
        let mut traffic = tokio::fs::File::create(dir.join("traffic.jsonl")).await?;
        for ex in run.ledger.all() {
            traffic
                .write_all(format!("{}\n", serde_json::to_string(&ex)?).as_bytes())
                .await?;
        }
    }

    // The write ledger: every governance decision on a state-changing request.
    let decisions = run.approver.decisions();
    tokio::fs::write(
        dir.join("writes.json"),
        serde_json::to_vec_pretty(&decisions)?,
    )
    .await?;
    let signals = run.ledger.signals();
    tokio::fs::write(
        dir.join("signals.json"),
        serde_json::to_vec_pretty(&signals)?,
    )
    .await?;

    let mut md = format!(
        "# David run {}\n\n- Target: {}\n- Scope: {}\n- Authorized by: {}\n- Model: {}\n- Budget used: {}\n- Requests sent: {}\n\n",
        run.id,
        run.target,
        run.scope_text,
        run.authorized_by,
        run.llm.model(),
        run.budget.summary(),
        run.ledger.len(),
    );
    if let Some(cp) = &run.checkpoint {
        for r in &cp.progress.lock().expect("progress poisoned").resumes {
            md.push_str(&format!("- Resumed: {} by {}\n", r.at.to_rfc3339(), r.by));
        }
        md.push('\n');
    }
    md.push_str("## Summary\n\n");
    md.push_str(
        graph
            .goal_proved
            .as_deref()
            .unwrap_or("The planner did not conclude the engagement."),
    );
    md.push_str("\n\n## Findings\n\n");
    if findings.is_empty() {
        md.push_str("None.\n");
    }
    for f in &findings {
        let status = match &f.verification {
            Verification::Verified => "confirmed".to_string(),
            Verification::Unverified(why) => format!("unverified: {why}"),
        };
        md.push_str(&format!(
            "### [{}] {}\n\n- Host: {}\n- Type: {}{}\n- Evidence: {} ({})\n{}\n{}\n\n**Reproduction**\n\n{}\n\n",
            sev_label(f.severity),
            f.title,
            f.host,
            f.vuln_type,
            f.cwe_id.as_deref().map(|c| format!(" ({c})")).unwrap_or_default(),
            status,
            f.request_ids.join(", "),
            f.proof
                .as_ref()
                .map(|r| format!("- Repeated: {}\n", receipt_line(r)))
                .unwrap_or_default(),
            f.description,
            f.reproduction,
        ));
    }
    {
        let l = run.approver.limits();
        md.push_str(&format!(
            "## Writes\n\nPolicy: {}. Limits: {} state-changing requests in all, {} per host, \
             DELETE {}. Used: {}.\n\n",
            run.approver.policy().describe(),
            l.max_writes,
            l.max_per_host,
            if l.allow_delete { "allowed" } else { "refused" },
            run.approver.writes_used(),
        ));
        if decisions.is_empty() {
            md.push_str("No state-changing request was asked for.\n\n");
        } else {
            md.push_str("| When | Intent | Tool | Request | Count | Decision | By | Reason |\n|---|---|---|---|---|---|---|---|\n");
            for d in &decisions {
                md.push_str(&format!(
                    "| {} | n{} | {} | {} {} | {} | {} | {} | {} |\n",
                    d.at.format("%H:%M:%S"),
                    d.intent,
                    d.tool,
                    d.method,
                    d.url.replace('|', "\\|"),
                    d.requests,
                    if d.allowed { "allowed" } else { "refused" },
                    d.by,
                    d.reason.replace('|', "\\|"),
                ));
            }
            md.push('\n');
        }
    }
    if !graph.app_checks.all().is_empty() {
        md.push_str(
            "## Uploaded app\n\nA check marked as needing a device was not tested.\n\n\
             | Check | About | Where | Result | Evidence | Note |\n|---|---|---|---|---|---|\n",
        );
        for c in graph.app_checks.all() {
            let result = match c.result {
                Some(r) => r.label(),
                None if c.needs_device => "NOT TESTED, needs a device",
                None => "OPEN",
            };
            md.push_str(&format!(
                "| {} | {} | {} | {result} | {} | {} |\n",
                c.id,
                c.area,
                c.surface.replace('|', "\\|"),
                c.evidence.join(", "),
                c.note.replace('|', "\\|").replace('\n', " "),
            ));
        }
        md.push('\n');
    }
    md.push_str("## Passive signals\n\n");
    if signals.is_empty() {
        md.push_str("None.\n\n");
    } else {
        md.push_str(
            "Leads found in recorded traffic without extra requests; not findings unless a \
             finding above confirms them.\n\n| Request | Kind | Weight | Where | Quote |\n|---|---|---|---|---|\n",
        );
        for s in &signals {
            md.push_str(&format!(
                "| {} | {} | {} | {} {} | {} |\n",
                s.request_id,
                s.kind,
                s.weight,
                s.host,
                s.endpoint,
                s.quote.replace('|', "\\|").replace('`', "'"),
            ));
        }
        md.push('\n');
    }
    md.push_str("## Model usage\n\n");
    {
        let costs = run.llm.costs.lock().expect("costs poisoned");
        if costs.by_model.is_empty() {
            md.push_str("No model calls.\n\n");
        } else {
            md.push_str("| Model | Calls | Input | Output | Cache read | Cache write | Cost (list price) |\n|---|---|---|---|---|---|---|\n");
            for (model, u) in &costs.by_model {
                md.push_str(&format!(
                    "| {model} | {} | {} | {} | {} | {} | {} |\n",
                    u.calls,
                    u.input,
                    u.output,
                    u.cache_read,
                    u.cache_write,
                    u.usd
                        .map(|d| format!("${d:.2}"))
                        .unwrap_or_else(|| "unknown".into())
                ));
            }
            md.push_str(&format!(
                "\nTotal: {}. Profiles: {}.{}\n\n",
                costs
                    .total_usd()
                    .map(|d| format!("${d:.2}"))
                    .unwrap_or_else(|| "unknown (a model's price is not in the table)".into()),
                run.llm.profile_names().join(", "),
                match run.llm.paused_profiles() {
                    p if p.is_empty() => String::new(),
                    p => format!(" Paused at the end: {}.", p.join(", ")),
                }
            ));
        }
    }
    md.push_str("## Traffic per host\n\n");
    let traffic = run.net.governor().all_stats();
    if traffic.is_empty() {
        md.push_str("No requests were sent.\n\n");
    } else {
        md.push_str("| Host | Requests | Throttled (429/503) |\n|---|---|---|\n");
        for (host, st) in traffic {
            md.push_str(&format!("| {host} | {} | {} |\n", st.sent, st.throttled));
        }
        md.push('\n');
    }
    md.push_str("## Intents\n\n");
    for n in graph.nodes.iter().filter(|n| n.status.is_some()) {
        md.push_str(&format!(
            "- n{} ({:?}) {}: {}\n",
            n.id,
            n.status.unwrap(),
            n.title,
            n.outcome
                .as_deref()
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("")
        ));
    }
    tokio::fs::write(dir.join("report.md"), md).await?;
    Ok(())
}

fn sev_label(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}
