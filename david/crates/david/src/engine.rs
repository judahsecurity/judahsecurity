//! The run loop: planner rounds wake on every finished worker, workers claim
//! queued intents, findings go to Judah as they appear.

use std::sync::Arc;

use anyhow::Result;
use david_core::{ExplorationGraph, IntentStatus, Severity, Verification};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinSet;

use crate::run::Run;
use crate::worker::{WorkerOutcome, run_intent};

pub async fn execute(run: Arc<Run>) -> Result<()> {
    let mut workers: JoinSet<WorkerOutcome> = JoinSet::new();
    let mut rounds = 0u32;

    loop {
        if run.budget.exhausted() {
            tracing::warn!("run budget exhausted: {}", run.budget.summary());
            break;
        }

        // Every pass is a wake-up: the first one, or a worker just finished.
        if rounds < run.cfg.max_planner_rounds {
            rounds += 1;
            let r = match crate::planner::round(&run, rounds).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!("planner round {rounds} failed: {e:#}");
                    if workers.is_empty() {
                        break;
                    }
                    crate::planner::RoundResult {
                        dispatched: 0,
                        proved: false,
                    }
                }
            };
            if r.proved {
                tracing::info!("planner concluded the engagement");
                break;
            }
            let queued = run
                .graph
                .lock()
                .expect("graph poisoned")
                .count_status(IntentStatus::Queued);
            if r.dispatched == 0 && queued == 0 && workers.is_empty() {
                tracing::info!("planner has no new direction; finishing");
                break;
            }
        }

        while workers.len() < run.cfg.max_workers && run.budget.can_start_worker() {
            let Some(intent) = run.graph.lock().expect("graph poisoned").claim_next() else {
                break;
            };
            workers.spawn(run_intent(run.clone(), intent));
        }

        if workers.is_empty() {
            // Nothing can run: either the budget is in reserve or no intent is queued.
            if rounds >= run.cfg.max_planner_rounds {
                break;
            }
            continue;
        }

        match workers.join_next().await {
            Some(Ok(o)) => tracing::info!(
                intent = o.intent,
                status = ?o.status,
                "intent n{} finished: {}",
                o.intent,
                o.summary.lines().next().unwrap_or("")
            ),
            Some(Err(e)) => tracing::error!("worker task failed: {e}"),
            None => {}
        }
        flush(&run).await;
        if rounds >= run.cfg.max_planner_rounds && workers.is_empty() {
            let queued = run
                .graph
                .lock()
                .expect("graph poisoned")
                .count_status(IntentStatus::Queued);
            if queued == 0 || !run.budget.can_start_worker() {
                break;
            }
        }
    }

    // A worker still running when the loop ends is allowed to finish.
    while let Some(res) = workers.join_next().await {
        if let Err(e) = res {
            tracing::error!("worker task failed: {e}");
        }
        flush(&run).await;
    }
    flush(&run).await;
    Ok(())
}

/// Sends findings not yet reported to Judah. On failure they stay queued.
pub async fn flush(run: &Run) {
    let batch: Vec<_> = std::mem::take(&mut *run.outbox.lock().expect("outbox poisoned"));
    if batch.is_empty() {
        return;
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
    let mut traffic = tokio::fs::File::create(dir.join("traffic.jsonl")).await?;
    for ex in run.ledger.all() {
        traffic
            .write_all(format!("{}\n", serde_json::to_string(&ex)?).as_bytes())
            .await?;
    }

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
            "### [{}] {}\n\n- Host: {}\n- Type: {}{}\n- Evidence: {} ({})\n\n{}\n\n**Reproduction**\n\n{}\n\n",
            sev_label(f.severity),
            f.title,
            f.host,
            f.vuln_type,
            f.cwe_id.as_deref().map(|c| format!(" ({c})")).unwrap_or_default(),
            status,
            f.request_ids.join(", "),
            f.description,
            f.reproduction,
        ));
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
