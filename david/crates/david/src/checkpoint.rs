//! Saving a run so it can carry on after David restarts.
//!
//! After every finished intent and planner round the engine writes the run's
//! whole state to `checkpoint.json` in its directory: the graph, the recorded
//! traffic, the findings (and those not yet sent), budget and planner rounds
//! used, operator notes and costs. The write is atomic (a temporary file, then
//! a rename) and the file is readable by its owner only.
//!
//! What is not saved:
//! - test accounts' sessions. Only their names are kept; a resumed run needs
//!   the accounts given again (`david resume --identities`). The service
//!   cannot be given them again, so it does not resume such a run and tells
//!   the page to start it again;
//! - workers' conversations. An intent that was running when the process
//!   stopped is queued again and starts over, with everything the graph
//!   already knows. Requests it made after the last checkpoint are made again.
//!
//! A run that keeps failing is not resumed forever: after `MAX_RESUMES` it is
//! abandoned.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use david_core::{BudgetLimits, Exchange, ExplorationGraph, Finding, IntentStatus};
use serde::{Deserialize, Serialize};

use crate::governor::NoiseProfile;
use crate::pricing::Usage;
use crate::run::{Run, WritePolicy};
use crate::setup::RunParams;

pub const FILE: &str = "checkpoint.json";
pub const VERSION: u32 = 1;
pub const MAX_RESUMES: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The run had not finished when this was written: resume it.
    Running,
    Finished,
    /// It could not be resumed; kept for the record.
    Abandoned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedCallback {
    pub url: String,
    pub token: String,
}

/// The parameters needed to rebuild the run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SavedParams {
    pub id: String,
    pub target: String,
    pub scope: Vec<String>,
    pub exclude: Vec<String>,
    pub authorized_by: String,
    pub writes: String,
    pub noise: String,
    pub allow_internal: bool,
    pub max_workers: usize,
    pub max_planner_rounds: u32,
    pub planner_debounce_ms: u64,
    pub lease_wait_ms: u64,
    pub get_cache_ttl_ms: u64,
    pub planner_effort: String,
    pub worker_effort: String,
    pub limits: BudgetLimits,
    /// Whether the run had the probe sandbox.
    pub sandbox: bool,
    /// Test account names only, never their sessions.
    pub identities: Vec<String>,
    /// For a service run: where its events go.
    pub callback: Option<SavedCallback>,
    /// How many times it has been resumed.
    pub resumes: u32,
    #[serde(default)]
    pub write_limits: crate::run::WriteLimits,
}

impl SavedParams {
    pub fn from_params(p: &RunParams) -> Self {
        Self {
            id: p.id.clone(),
            target: p.target.clone(),
            scope: p.scope.clone(),
            exclude: p.exclude.clone(),
            authorized_by: p.authorized_by.clone(),
            writes: write_name(p.writes).into(),
            noise: noise_name(p.noise).into(),
            allow_internal: p.allow_internal,
            max_workers: p.max_workers,
            max_planner_rounds: p.max_planner_rounds,
            planner_debounce_ms: p.planner_debounce.as_millis() as u64,
            lease_wait_ms: p.lease_wait.as_millis() as u64,
            get_cache_ttl_ms: p.get_cache_ttl.as_millis() as u64,
            planner_effort: crate::llm::effort_name(&p.planner_effort).into(),
            worker_effort: crate::llm::effort_name(&p.worker_effort).into(),
            limits: p.limits,
            sandbox: p.sandbox.is_some(),
            identities: p.identities.names(),
            callback: None,
            resumes: 0,
            write_limits: p.write_limits,
        }
    }
}

fn write_name(w: WritePolicy) -> &'static str {
    match w {
        WritePolicy::Deny => "deny",
        WritePolicy::Ask => "ask",
        WritePolicy::Allow => "allow",
    }
}

fn noise_name(n: NoiseProfile) -> &'static str {
    match n {
        NoiseProfile::Quiet => "quiet",
        NoiseProfile::Balanced => "balanced",
        NoiseProfile::Aggressive => "aggressive",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub version: u32,
    pub state: State,
    pub saved_at: DateTime<Utc>,
    pub params: SavedParams,
    pub graph: ExplorationGraph,
    pub exchanges: Vec<Exchange>,
    pub findings: Vec<Finding>,
    pub outbox: Vec<Finding>,
    pub tokens_used: u64,
    pub turns_used: u64,
    pub planner_rounds: u32,
    pub steering: Vec<String>,
    pub costs: BTreeMap<String, Usage>,
}

pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// The run's state now.
pub fn snapshot(run: &Run, state: State) -> Checkpoint {
    Checkpoint {
        version: VERSION,
        state,
        saved_at: Utc::now(),
        params: run.saved.lock().expect("saved poisoned").clone(),
        graph: run.graph.lock().expect("graph poisoned").clone(),
        exchanges: run.ledger.all(),
        findings: run.findings.lock().expect("findings poisoned").clone(),
        outbox: run.outbox.lock().expect("outbox poisoned").clone(),
        tokens_used: run.budget.tokens_used(),
        turns_used: run.budget.turns_used(),
        planner_rounds: run.planner_rounds.load(std::sync::atomic::Ordering::SeqCst),
        steering: run
            .control
            .steering
            .lock()
            .expect("steering poisoned")
            .clone(),
        costs: run
            .llm
            .costs
            .lock()
            .expect("costs poisoned")
            .by_model
            .clone(),
    }
}

/// Writes the checkpoint atomically, readable by its owner only. Retests are
/// not saved: they are short and their caller retries.
pub async fn save(run: &Run, state: State) {
    if run.retest.is_some() {
        return;
    }
    let cp = snapshot(run, state);
    if let Err(e) = write(&run.cfg.out_dir, &cp).await {
        tracing::warn!(run = %run.id, "saving the checkpoint failed: {e:#}");
    }
}

pub async fn write(dir: &Path, cp: &Checkpoint) -> Result<()> {
    let bytes = serde_json::to_vec(cp)?;
    tokio::fs::create_dir_all(dir).await?;
    let tmp = dir.join(format!(".{FILE}.{:016x}.tmp", rand::random::<u64>()));
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    {
        use tokio::io::AsyncWriteExt;
        let mut f = opts.open(&tmp).await.context("creating the checkpoint")?;
        f.write_all(&bytes).await?;
        f.sync_all().await?;
    }
    if let Err(e) = tokio::fs::rename(&tmp, path(dir)).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e.into());
    }
    Ok(())
}

pub fn load(dir: &Path) -> Result<Checkpoint> {
    let p = path(dir);
    let text = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
    let cp: Checkpoint =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", p.display()))?;
    if cp.version != VERSION {
        bail!(
            "{} was written by another version of David ({}, this one reads {VERSION})",
            p.display(),
            cp.version
        );
    }
    Ok(cp)
}

/// Rebuilds the run's parameters. The caller supplies what is not saved:
/// the sandbox and the test accounts, which must have the saved names.
pub fn params(
    cp: &Checkpoint,
    out_dir: PathBuf,
    sandbox: Option<crate::sandbox::SandboxClient>,
    identities: crate::identities::Identities,
    specialists: std::sync::Arc<crate::specialists::Specialists>,
) -> Result<RunParams> {
    let p = &cp.params;
    if p.resumes >= MAX_RESUMES {
        bail!(
            "run {} was already resumed {} times; it is not resumed again",
            p.id,
            p.resumes
        );
    }
    let mut want = p.identities.clone();
    want.sort();
    let mut have = identities.names();
    have.sort();
    if want != have {
        if want.is_empty() {
            bail!("this run had no test accounts; do not give any");
        }
        bail!(
            "this run used the test accounts {}; their sessions are never saved, so give the \
             same accounts again (given: {})",
            want.join(", "),
            if have.is_empty() {
                "none".into()
            } else {
                have.join(", ")
            }
        );
    }
    if p.sandbox && sandbox.is_none() {
        tracing::warn!(run = %p.id, "the run had the probe sandbox; it resumes without run_command");
    }
    let effort = |s: &str| {
        crate::llm::effort_from_str(s)
            .with_context(|| format!("unknown effort {s:?} in the checkpoint"))
    };
    Ok(RunParams {
        id: p.id.clone(),
        target: p.target.clone(),
        scope: p.scope.clone(),
        exclude: p.exclude.clone(),
        authorized_by: p.authorized_by.clone(),
        goal: Some(
            cp.graph
                .node(ExplorationGraph::GOAL)
                .map(|n| n.title.clone())
                .unwrap_or_default(),
        ),
        writes: match p.writes.as_str() {
            "deny" => WritePolicy::Deny,
            "ask" => WritePolicy::Ask,
            "allow" => WritePolicy::Allow,
            w => bail!("unknown write policy {w:?} in the checkpoint"),
        },
        noise: match p.noise.as_str() {
            "quiet" => NoiseProfile::Quiet,
            "balanced" => NoiseProfile::Balanced,
            "aggressive" => NoiseProfile::Aggressive,
            n => bail!("unknown noise profile {n:?} in the checkpoint"),
        },
        allow_internal: p.allow_internal,
        max_workers: p.max_workers,
        max_planner_rounds: p.max_planner_rounds,
        planner_debounce: Duration::from_millis(p.planner_debounce_ms),
        lease_wait: Duration::from_millis(p.lease_wait_ms),
        get_cache_ttl: Duration::from_millis(p.get_cache_ttl_ms),
        planner_effort: effort(&p.planner_effort)?,
        worker_effort: effort(&p.worker_effort)?,
        limits: p.limits,
        out_dir,
        sandbox,
        identities,
        retest: None,
        specialists,
        write_limits: p.write_limits,
    })
}

/// Puts the saved state into a freshly built run. Intents that were running
/// are queued again. Returns how many.
pub fn apply(run: &Run, cp: Checkpoint) -> usize {
    let mut graph = cp.graph;
    let interrupted: Vec<_> = graph
        .nodes
        .iter()
        .filter(|n| n.status == Some(IntentStatus::Running))
        .map(|n| n.id)
        .collect();
    for &id in &interrupted {
        graph.set_status(id, IntentStatus::Queued);
        graph.set_outcome(id, "interrupted by a restart; queued again");
    }
    *run.graph.lock().expect("graph poisoned") = graph;
    run.ledger.restore(cp.exchanges);
    *run.findings.lock().expect("findings poisoned") = cp.findings;
    *run.outbox.lock().expect("outbox poisoned") = cp.outbox;
    run.budget.restore(cp.tokens_used, cp.turns_used);
    run.planner_rounds
        .store(cp.planner_rounds, std::sync::atomic::Ordering::SeqCst);
    *run.control.steering.lock().expect("steering poisoned") = cp.steering;
    run.llm.costs.lock().expect("costs poisoned").by_model = cp.costs;
    {
        let mut saved = run.saved.lock().expect("saved poisoned");
        saved.resumes = cp.params.resumes + 1;
        saved.callback = cp.params.callback;
    }
    interrupted.len()
}

/// Run directories under `root` whose checkpoint says the run had not finished.
pub fn unfinished(root: &Path) -> Vec<(PathBuf, Result<Checkpoint>)> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return vec![];
    };
    let mut out = Vec::new();
    for e in entries.flatten() {
        let dir = e.path();
        if !path(&dir).is_file() {
            continue;
        }
        match load(&dir) {
            Ok(cp) if cp.state != State::Running => {}
            other => out.push((dir, other)),
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Marks a checkpoint abandoned, keeping its contents.
pub async fn abandon(dir: &Path, mut cp: Checkpoint) {
    cp.state = State::Abandoned;
    cp.saved_at = Utc::now();
    if let Err(e) = write(dir, &cp).await {
        tracing::warn!("marking {} abandoned failed: {e:#}", dir.display());
    }
}
