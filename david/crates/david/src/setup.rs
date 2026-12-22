//! Builds a run from its parameters. Shared by the CLI and the service.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anthropic::types::beta::messages::BetaEffortLevel;
use anyhow::{Result, bail};
use david_core::{
    Boundary, Budget, BudgetLimits, ExplorationGraph, MutationLeases, Scope, TrafficLedger,
};
use david_judah::JudahClient;

use crate::decide::Decider;
use crate::events::Events;
use crate::governor::NoiseProfile;
use crate::llm::Llm;
use crate::net::Net;
use crate::run::{Approver, Control, Run, RunConfig, WritePolicy};

pub struct RunParams {
    pub id: String,
    pub target: String,
    pub scope: Vec<String>,
    pub exclude: Vec<String>,
    pub authorized_by: String,
    pub goal: Option<String>,
    pub writes: WritePolicy,
    pub noise: NoiseProfile,
    pub allow_internal: bool,
    pub max_workers: usize,
    pub max_planner_rounds: u32,
    pub planner_debounce: Duration,
    pub lease_wait: Duration,
    pub get_cache_ttl: Duration,
    pub planner_effort: BetaEffortLevel,
    pub worker_effort: BetaEffortLevel,
    pub limits: BudgetLimits,
    pub out_dir: PathBuf,
    pub sandbox: Option<crate::sandbox::SandboxClient>,
    pub identities: crate::identities::Identities,
    /// Makes this a retest of one finding instead of an engagement.
    pub retest: Option<crate::retest::RetestFinding>,
    /// Skill packs for specialist workers.
    pub specialists: Arc<crate::specialists::Specialists>,
    /// Autonomy limits on writes.
    pub write_limits: crate::run::WriteLimits,
}

/// Validates the parameters and assembles the run. `out_dir` is created.
pub async fn build_run(
    p: RunParams,
    llm: Llm,
    decider: Option<Decider>,
    judah: JudahClient,
    events: Events,
) -> Result<Arc<Run>> {
    if p.authorized_by.trim().is_empty() {
        bail!("the run must record who authorized it");
    }
    if p.max_workers == 0 {
        bail!("max_workers must be at least 1");
    }
    let scope = Arc::new(Scope::new(&p.scope, &p.exclude)?);
    let target = p.target.trim().to_ascii_lowercase();
    if !scope.allows(&target) {
        bail!(
            "target {target} is not inside the scope ({})",
            scope.describe()
        );
    }
    tokio::fs::create_dir_all(&p.out_dir).await?;
    let saved = crate::checkpoint::SavedParams::from_params(&p);

    let goal = p.goal.filter(|g| !g.trim().is_empty()).unwrap_or_else(|| {
        format!("Find and prove exploitable vulnerabilities on {target} and the rest of the scope.")
    });
    let mut graph = ExplorationGraph::new(&goal);
    graph.discover_asset(&target);
    let boundary = Boundary::new();

    Ok(Arc::new(Run {
        id: p.id,
        target,
        authorized_by: p.authorized_by,
        scope_text: scope.describe(),
        boundary_text: boundary.instruction(),
        boundary,
        budget: Budget::new(p.limits),
        graph: Mutex::new(graph),
        ledger: TrafficLedger::new(),
        findings: Mutex::new(Vec::new()),
        outbox: Mutex::new(Vec::new()),
        intent_ready: tokio::sync::Notify::new(),
        leases: Mutex::new(MutationLeases::default()),
        lease_released: tokio::sync::Notify::new(),
        get_cache: Mutex::new(Default::default()),
        net: Net::new(scope.clone(), p.allow_internal, p.noise.limits())?,
        llm,
        decider,
        sandbox: p.sandbox,
        identities: p.identities,
        retest: p.retest.map(|finding| crate::run::RetestContext {
            finding,
            outcome: Mutex::new(None),
        }),
        sandbox_nonce: format!("{:016x}", rand::random::<u64>()),
        judah,
        approver: {
            let a = Approver::with_limits(p.writes, p.write_limits);
            // In service mode `ask` goes to the /agent page.
            if p.writes == WritePolicy::Ask && events.is_live() {
                a.with_page(events.clone(), std::time::Duration::from_secs(300))
            } else {
                a
            }
        },
        cfg: RunConfig {
            max_workers: p.max_workers,
            max_planner_rounds: p.max_planner_rounds,
            planner_debounce: p.planner_debounce,
            lease_wait: p.lease_wait,
            get_cache_ttl: p.get_cache_ttl,
            planner_effort: p.planner_effort,
            worker_effort: p.worker_effort,
            out_dir: p.out_dir,
        },
        control: Control::with_events(events),
        planner_rounds: std::sync::atomic::AtomicU32::new(0),
        specialists: p.specialists,
        tool_health: Default::default(),
        saved: Mutex::new(saved),
        scope,
    }))
}

/// The run's answer for the page: the planner's conclusion, the findings and
/// what it cost.
pub fn final_answer(run: &Run) -> String {
    let g = run.graph.lock().expect("graph poisoned");
    let mut s = String::new();
    if let Some(why) = run
        .control
        .failure
        .lock()
        .expect("failure poisoned")
        .as_ref()
    {
        s.push_str(&format!("**Could not start:** {why}\n\n"));
    }
    if run.control.stopping() {
        s.push_str("**Stopped by the operator.**\n\n");
    }
    s.push_str(
        g.goal_proved
            .as_deref()
            .unwrap_or("The planner did not write a conclusion."),
    );
    let mut findings = run.findings.lock().expect("findings poisoned").clone();
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    s.push_str(&format!("\n\n**Findings ({})**\n", findings.len()));
    if findings.is_empty() {
        s.push_str("\nNone.\n");
    }
    for f in &findings {
        s.push_str(&format!(
            "\n- [{}] {} on {} ({}, evidence {})",
            f.severity.as_str().to_uppercase(),
            f.title,
            f.host,
            f.confidence().as_str(),
            f.request_ids.join(", ")
        ));
    }
    let cost = run.llm.costs.lock().expect("costs poisoned").total_usd();
    s.push_str(&format!(
        "\n\n{} requests sent; {}; model cost {}.",
        run.ledger.len(),
        run.budget.summary(),
        cost.map(|c| format!("${c:.2}"))
            .unwrap_or_else(|| "unknown".into())
    ));
    s
}

/// Parses a write policy name.
pub fn write_policy(s: &str) -> Option<WritePolicy> {
    match s.trim().to_ascii_lowercase().as_str() {
        "deny" => Some(WritePolicy::Deny),
        "allow" => Some(WritePolicy::Allow),
        "ask" => Some(WritePolicy::Ask),
        _ => None,
    }
}

/// Parameters for a retest of one finding: the finding's host is the whole
/// scope, one worker, a smaller budget.
#[allow(clippy::too_many_arguments)]
pub fn retest_params(
    id: String,
    finding: crate::retest::RetestFinding,
    authorized_by: String,
    writes: WritePolicy,
    identities: crate::identities::Identities,
    sandbox: Option<crate::sandbox::SandboxClient>,
    allow_internal: bool,
    out_dir: PathBuf,
) -> Result<RunParams> {
    let Some(host) = finding.host() else {
        bail!("the finding's target {:?} has no host", finding.target);
    };
    Ok(RunParams {
        id,
        target: host.clone(),
        scope: vec![host],
        exclude: vec![],
        authorized_by,
        goal: Some(format!("Retest: {}", finding.title)),
        writes,
        noise: NoiseProfile::Balanced,
        allow_internal,
        max_workers: 1,
        max_planner_rounds: 1,
        planner_debounce: Duration::from_millis(0),
        lease_wait: Duration::from_secs(30),
        get_cache_ttl: Duration::from_secs(0),
        planner_effort: crate::llm::effort_from_str("high").expect("valid"),
        worker_effort: crate::llm::effort_from_str("high").expect("valid"),
        limits: BudgetLimits {
            run_tokens: 600_000,
            run_turns: 40,
            intent_tokens: 500_000,
            intent_turns: 30,
            reserve_tokens: 20_000,
        },
        out_dir,
        sandbox,
        identities,
        retest: Some(finding),
        specialists: Arc::new(crate::specialists::Specialists::builtin()),
        write_limits: Default::default(),
    })
}
