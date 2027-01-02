//! The run loop. The planner runs as its own task and never blocks workers:
//! a worker claims a queued intent as soon as a slot is free, including while
//! a planner round is in progress. Finished workers wake the planner through
//! the debounced `Scheduler`. Findings go to Judah as they appear.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use david_core::{ExplorationGraph, IntentStatus, NodeId, Severity, Verification};
use tokio::io::AsyncWriteExt;
use tokio::task::{JoinHandle, JoinSet};

use crate::checkpoint::{self, Status};
use crate::planner::RoundResult;
use crate::run::Run;
use crate::scheduler::{Idle, Scheduler};
use crate::sweep_inputs::{self, Went};
use crate::worker::{WorkerOutcome, finish, run_intent};

/// How long sweeps by code leave a target alone that limited the rate.
const SWEEP_PAUSE: std::time::Duration = std::time::Duration::from_secs(120);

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
    if !concluded && !run.control.stopping() {
        let sender = crate::prove::Sender {
            intent: None,
            ..run.sender(0)
        };
        crate::logins::at_start(&sender).await;
        crate::takeover::offer_missing(&run);
    }
    let mut sched =
        Scheduler::resumed(debounce, max_rounds, Instant::now(), rounds_done, concluded);
    let mut workers: JoinSet<WorkerOutcome> = JoinSet::new();
    // Which task runs which intent, for one that panics.
    let mut running: HashMap<tokio::task::Id, NodeId> = HashMap::new();
    // Workers that a restart cut off go on from their last saved turn.
    if let Some(cp) = &run.checkpoint {
        let cut_off = std::mem::take(&mut *cp.interrupted.lock().expect("interrupted poisoned"));
        let by_code = |id: usize| {
            let g = run.graph.lock().expect("graph poisoned");
            g.node(id).is_some_and(|n| n.title == sweep_inputs::BY_CODE)
        };
        for (intent, saved) in cut_off {
            if by_code(intent) {
                sweep_inputs::settle(&run);
                continue;
            }
            let affinity = run.llm.next_worker_affinity();
            let t = workers.spawn(run_intent(run.clone(), intent, affinity, saved, true));
            running.insert(t.id(), intent);
        }
    }
    flush(&run).await;
    checkpoint::save(&run).await;
    let mut planner: Option<JoinHandle<Result<RoundResult>>> = None;
    // Code runs the first tests on new inputs beside the workers. Each worker
    // that ends may have brought some.
    let mut sweeping: Option<JoinHandle<Option<Went>>> = None;
    let mut sweep_due = rounds_done > 0;
    let mut sweep_from = Instant::now();
    let mut told_exhausted = false;
    let mut planned_in_reserve = false;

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
            if let Some(s) = sweeping.take() {
                s.abort();
                let _ = s.await;
                sweep_inputs::settle(&run);
            }
            break;
        }
        let now = Instant::now();
        let exhausted = run.budget.exhausted();
        if exhausted {
            if !std::mem::replace(&mut told_exhausted, true) {
                tracing::warn!("run budget exhausted: {}", run.budget.summary());
            }
            // A round that is due can no longer start; waiting for it would
            // never end.
            sched.cancel_wake();
        }

        // Fill free worker slots first, whatever the planner is doing.
        if sched.may_claim() && !exhausted {
            while workers.len() < run.cfg.max_workers && run.budget.can_start_worker() {
                let Some(intent) = run.graph.lock().expect("graph poisoned").claim_next() else {
                    break;
                };
                let affinity = run.llm.next_worker_affinity();
                let t = workers.spawn(run_intent(run.clone(), intent, affinity, None, false));
                running.insert(t.id(), intent);
            }
        }

        if sweep_due && sweeping.is_none() && now >= sweep_from && sweep_inputs::may_start(&run) {
            sweep_due = false;
            let r = run.clone();
            sweeping = Some(tokio::spawn(async move { sweep_inputs::by_code(&r).await }));
        }
        let busy = workers.len() + usize::from(sweeping.is_some());

        // The last round concludes, so it waits for what the workers still
        // record on their way out.
        let hold_planner = run.budget.in_reserve() && busy > 0;
        if sched.should_start_planner(now, !exhausted && !hold_planner) {
            planned_in_reserve = run.budget.in_reserve();
            let round = sched.planner_started();
            let r = run.clone();
            planner = Some(tokio::spawn(async move {
                crate::planner::round(&r, round).await
            }));
        }

        let can_start = sched.may_claim() && !exhausted && run.budget.can_start_worker();
        match sched.idle(busy, queued(&run), can_start) {
            Idle::Finish => break,
            Idle::WakePlanner if !exhausted => {
                sched.wake_now(now);
                continue;
            }
            Idle::WakePlanner => break,
            Idle::Wait => {}
        }

        let wake = sched.next_wake().filter(|_| !hold_planner);
        tokio::select! {
            Some(res) = workers.join_next_with_id(), if !workers.is_empty() => {
                let mut ended = None;
                match res {
                    Ok((task, o)) => {
                        running.remove(&task);
                        ended = Some(o.intent);
                        tracing::info!(
                        intent = o.intent,
                        status = ?o.status,
                        "intent n{} finished: {}",
                        o.intent,
                        o.summary.lines().next().unwrap_or("")
                        );
                    }
                    Err(e) => {
                        tracing::error!("worker task failed: {e}");
                        if let Some(intent) = running.remove(&e.id()) {
                            let why = "an internal error ended the worker";
                            finish(&run, intent, IntentStatus::Failed, why.into());
                            ended = Some(intent);
                        }
                    }
                }
                flush(&run).await;
                crate::memory::report(&run, false);
                run.control.events.cost(run.llm.costs.lock().expect("costs poisoned").total_usd());
                sched.on_event(Instant::now());
                sweep_due = true;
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
                        // The budget ran low during a round that did not
                        // know it: one more round concludes.
                        if !r.proved && !planned_in_reserve && run.budget.in_reserve() {
                            sched.wake_now(Instant::now());
                        }
                    }
                    Ok(Err(e)) => {
                        tracing::error!("planner round {} failed: {e:#}", sched.rounds());
                        sched.planner_finished(false, false);
                        // Planned again, or the run would end here without
                        // a conclusion.
                        sched.on_event(Instant::now());
                    }
                    Err(e) => {
                        tracing::error!("planner task failed: {e}");
                        sched.planner_finished(false, false);
                        // Planned again, or the run would end here without
                        // a conclusion.
                        sched.on_event(Instant::now());
                    }
                }
                keep_rounds(&run, &sched);
                checkpoint::save(&run).await;
            }
            res = async { sweeping.as_mut().expect("guarded").await }, if sweeping.is_some() => {
                sweeping = None;
                match res {
                    Ok(Some(went)) => {
                        sweep_due |= went.more || went.limited;
                        if went.limited {
                            sweep_from = Instant::now() + SWEEP_PAUSE;
                        }
                        // Without a worker the planner may be waiting for this.
                        if went.hits || workers.is_empty() {
                            sched.on_event(Instant::now());
                        }
                        checkpoint::save(&run).await;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::error!("the sweep of inputs failed: {e}");
                        sweep_inputs::settle(&run);
                    }
                }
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
    crate::memory::report(&run, true);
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

/// What the files of a run hold that others need as well.
pub struct Artifacts {
    pub discoveries: crate::discoveries::Discoveries,
    /// One line on which inputs were tested.
    pub coverage: Option<String>,
}

/// Writes the run's graph, traffic, findings and a short report to its
/// directory, with what it discovered and which inputs it tested.
pub async fn write_artifacts(run: &Run) -> Result<Artifacts> {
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
    let cases = crate::report::coverage(run, &graph);
    tokio::fs::write(dir.join("cases.json"), serde_json::to_vec_pretty(&cases)?).await?;
    // A checkpointed run has been writing this file all along.
    if !run.checkpoint.as_ref().is_some_and(|c| c.intact()) {
        let mut traffic = tokio::fs::File::create(dir.join("traffic.jsonl")).await?;
        for ex in run.ledger.all() {
            traffic
                .write_all(format!("{}\n", serde_json::to_string(&ex)?).as_bytes())
                .await?;
        }
        traffic.flush().await?;
    }

    let map = run.endpoints.lock().expect("endpoints poisoned").clone();
    let found = crate::discoveries::collect(&run.ledger, &map, &run.scope);
    let coverage = crate::coverage::collect(&run.ledger, &map, &findings, &run.scope);
    tokio::fs::write(
        dir.join("coverage.json"),
        serde_json::to_vec_pretty(&coverage)?,
    )
    .await?;
    tokio::fs::write(
        dir.join("discoveries.json"),
        serde_json::to_vec_pretty(&found)?,
    )
    .await?;

    let mut md = format!(
        "# David run {}\n\n- Target: {}\n- Scope: {}\n- Authorized by: {}\n- Writes: {}\n- Model: {}\n- Budget used: {}\n- Requests sent: {}\n\n",
        run.id,
        run.target,
        run.scope_text,
        run.authorized_by,
        run.approver.describe(),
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
    if !graph.objectives.items.is_empty() {
        md.push_str("\n\n## Objectives\n\n");
        md.push_str(&graph.objectives.lines().join("\n"));
    }
    if let Some(hosts) = run.honeypot_lines() {
        md.push_str(&format!(
            "\n\n## Possible honeypots\n\nFindings on these hosts may be bait.\n\n{hosts}"
        ));
    }
    md.push_str("\n\n");
    md.push_str(&crate::report::as_table(&cases));
    md.push_str("## Findings\n\n");
    if findings.is_empty() {
        md.push_str("None.\n");
    }
    for f in &findings {
        let status = match &f.verification {
            Verification::Verified => match &f.doubt {
                Some(why) => format!("confirmed, but a second look doubts it: {why}"),
                None => "confirmed".to_string(),
            },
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
    if let Some(s) = coverage.report() {
        md.push_str(&format!("## Inputs tested\n\n{s}\n"));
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
    if !found.is_empty() {
        md.push_str("## Discovered\n\nIn full in discoveries.json.\n\n");
        for h in &found.hosts {
            let runs: Vec<String> = h
                .technologies
                .iter()
                .map(|t| match &t.version {
                    Some(v) => format!("{} {v}", t.name),
                    None => t.name.clone(),
                })
                .collect();
            md.push_str(&format!(
                "- {}: {} endpoints{}\n",
                h.host,
                h.endpoints.len(),
                if runs.is_empty() {
                    String::new()
                } else {
                    format!("; runs {}", runs.join(", "))
                }
            ));
        }
        if !found.named_hosts.is_empty() {
            let names = found.named_hosts.join(", ");
            md.push_str(&format!("- Named but not contacted: {names}\n"));
        }
        md.push('\n');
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
    Ok(Artifacts {
        discoveries: found,
        coverage: coverage.summary(),
    })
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
