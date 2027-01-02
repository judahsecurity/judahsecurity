//! Builds a run from its parameters. Shared by the CLI and the service.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anthropic::types::beta::messages::BetaEffortLevel;
use anyhow::{Result, bail};
use david_core::{
    Boundary, Budget, BudgetLimits, ExplorationGraph, Finding, GoalKind, IntentStatus,
    MutationLeases, Scope, TrafficLedger,
};
use david_judah::JudahClient;

use crate::checkpoint::{Checkpoint, Saved};
use crate::decide::Decider;
use crate::events::Events;
use crate::governor::NoiseProfile;
use crate::identities::Identities;
use crate::llm::Llm;
use crate::net::Net;
use crate::run::{Approver, Control, Mode, Run, RunConfig, WritePolicy};

/// Saved with the run, so a resumed run keeps the scope, write policy and
/// budget it was authorized with. Secrets do not belong here.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct RunParams {
    pub id: String,
    pub target: String,
    pub scope: Vec<String>,
    pub exclude: Vec<String>,
    pub authorized_by: String,
    pub goal: Option<String>,
    #[serde(default)]
    pub mode: Mode,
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
    #[serde(skip)]
    pub out_dir: PathBuf,
    #[serde(skip)]
    pub sandbox: Option<crate::sandbox::SandboxClient>,
    #[serde(skip)]
    pub callbacks: Option<Arc<crate::callbacks::CallbackServer>>,
    /// The session values are never saved; a resume has to supply them again.
    #[serde(skip)]
    pub identities: crate::identities::Identities,
}

/// Validates the parameters and assembles a new run. `out_dir` is created.
pub async fn build_run(
    p: RunParams,
    llm: Llm,
    decider: Option<Decider>,
    judah: JudahClient,
    events: Events,
) -> Result<Arc<Run>> {
    let scope = check(&p)?;
    let checkpoint = Checkpoint::create(&p)?;
    let asked = p.goal.clone().filter(|g| !g.trim().is_empty());
    // Without a request there is nothing to split: it is one survey.
    let pending = asked.is_some();
    let goal = asked.unwrap_or_else(|| {
        format!(
            "Find and prove exploitable vulnerabilities on {} and the rest of the scope.",
            p.target.trim().to_ascii_lowercase()
        )
    });
    let mut graph = ExplorationGraph::new(&goal);
    graph.objectives.pending = pending;
    // Hosts the scope names are known from the start; patterns name none.
    for host in std::iter::once(&p.target).chain(&p.scope) {
        let host = host.trim().to_ascii_lowercase();
        if !host.contains(['*', '/']) && scope.allows(&host) {
            graph.discover_asset(&host);
        }
    }
    let start = Start {
        boundary: Boundary::new(),
        sandbox_nonce: format!("{:016x}", rand::random::<u64>()),
        budget: Budget::new(p.limits),
        ledger: TrafficLedger::journaled(Vec::new(), checkpoint.journal()),
        graph,
        endpoints: Default::default(),
        findings: Vec::new(),
        trials: Vec::new(),
        outbox: Vec::new(),
        leases: MutationLeases::default(),
        steering: Vec::new(),
    };
    assemble(p, scope, checkpoint, start, llm, decider, judah, events)
}

/// Puts an interrupted run back together from its directory. The scope, write
/// policy and budget are the ones it was started with.
#[allow(clippy::too_many_arguments)]
pub fn resume_run(
    checkpoint: Checkpoint,
    saved: Saved,
    resumed_by: &str,
    sandbox: Option<crate::sandbox::SandboxClient>,
    callbacks: Option<Arc<crate::callbacks::CallbackServer>>,
    identities: Identities,
    llm: Llm,
    decider: Option<Decider>,
    judah: JudahClient,
    events: Events,
) -> Result<Arc<Run>> {
    if resumed_by.trim().is_empty() {
        bail!("the run must record who resumed it");
    }
    let Saved { state, exchanges } = saved;
    let mut p = state.params;
    p.sandbox = sandbox;
    p.callbacks = callbacks;
    // The run's plan and findings refer to these accounts, so it goes on with
    // the same ones: not without them, and not with others added.
    let (mut need, mut have) = (state.identities, identities.configured());
    need.sort();
    have.sort();
    if need != have {
        let list = |names: &[String]| match names {
            [] => "none".to_string(),
            _ => names.join(", "),
        };
        bail!(
            "the run used these test accounts: {}; given now: {}. Their sessions are never saved, \
             so give the same accounts again",
            list(&need),
            list(&have)
        );
    }
    identities.restore(state.saved_identities);
    p.identities = identities;
    let scope = check(&p)?;
    checkpoint
        .progress
        .lock()
        .expect("progress poisoned")
        .resumes
        .push(crate::checkpoint::Resume {
            at: chrono::Utc::now(),
            by: resumed_by.trim().to_string(),
        });
    *llm.costs.lock().expect("costs poisoned") = state.costs;
    let sent: Vec<_> = exchanges
        .iter()
        .filter(|e| e.received.is_none())
        .map(|e| (e.host.clone(), e.status))
        .collect();
    let mut leases = state.leases;
    leases.retain(|i| {
        state
            .graph
            .node(i)
            .is_some_and(|n| n.status == Some(IntentStatus::Running))
    });
    let start = Start {
        boundary: Boundary::with_nonce(&state.boundary_nonce),
        sandbox_nonce: state.sandbox_nonce,
        budget: Budget::restored(p.limits, state.tokens_used, state.turns_used),
        ledger: TrafficLedger::journaled(exchanges, checkpoint.journal()),
        outbox: state
            .findings
            .iter()
            .filter(|f| state.unsent.contains(&f.node))
            .cloned()
            .collect(),
        findings: state.findings,
        trials: state.trials,
        graph: state.graph,
        endpoints: state.endpoints,
        leases,
        steering: state.steering,
    };
    let run = assemble(p, scope, checkpoint, start, llm, decider, judah, events)?;
    run.ledger.map(|ex| run.sameness.see(ex));
    for (host, status) in sent {
        run.net.governor().restore(&host, status);
    }
    Ok(run)
}

/// What a run starts with: nothing yet, or what an earlier part of it left.
struct Start {
    boundary: Boundary,
    sandbox_nonce: String,
    budget: Budget,
    graph: ExplorationGraph,
    ledger: TrafficLedger,
    endpoints: crate::endpoints::EndpointMap,
    findings: Vec<Finding>,
    trials: Vec<david_core::Trial>,
    outbox: Vec<Finding>,
    leases: MutationLeases,
    steering: Vec<String>,
}

fn check(p: &RunParams) -> Result<Arc<Scope>> {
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
    Ok(scope)
}

#[allow(clippy::too_many_arguments)]
fn assemble(
    p: RunParams,
    scope: Arc<Scope>,
    checkpoint: Checkpoint,
    start: Start,
    llm: Llm,
    decider: Option<Decider>,
    judah: JudahClient,
    events: Events,
) -> Result<Arc<Run>> {
    let control = Control::with_events(events);
    *control.steering.lock().expect("steering poisoned") = start.steering;
    Ok(Arc::new(Run {
        id: p.id,
        target: p.target.trim().to_ascii_lowercase(),
        authorized_by: p.authorized_by,
        scope_text: scope.describe(),
        boundary_text: start.boundary.instruction(),
        boundary: start.boundary,
        budget: start.budget,
        graph: Mutex::new(start.graph),
        callbacks: crate::callbacks::Callbacks::new(p.callbacks.as_ref(), &scope, &start.ledger),
        ledger: start.ledger,
        endpoints: Mutex::new(start.endpoints),
        findings: Mutex::new(start.findings),
        sameness: Default::default(),
        cves: crate::cve::Cves::shared(),
        trials: Mutex::new(start.trials),
        outbox: Mutex::new(start.outbox),
        intent_ready: tokio::sync::Notify::new(),
        leases: Mutex::new(start.leases),
        lease_released: tokio::sync::Notify::new(),
        get_cache: Mutex::new(Default::default()),
        net: Net::new(scope.clone(), p.allow_internal, p.noise.limits())?,
        llm,
        decider,
        sandbox: p.sandbox,
        identities: p.identities,
        sandbox_nonce: start.sandbox_nonce,
        judah,
        approver: Approver::new(p.writes),
        cfg: RunConfig {
            max_workers: p.max_workers,
            max_planner_rounds: p.max_planner_rounds,
            mode: p.mode,
            planner_debounce: p.planner_debounce,
            lease_wait: p.lease_wait,
            get_cache_ttl: p.get_cache_ttl,
            planner_effort: p.planner_effort,
            worker_effort: p.worker_effort,
            out_dir: p.out_dir,
        },
        checkpoint: Some(checkpoint),
        control,
        scope,
    }))
}

/// The run's answer for the page: the planner's conclusion, the findings and
/// what it cost.
pub fn final_answer(run: &Run) -> String {
    let untested = crate::gate::untested(run);
    let g = run.graph.lock().expect("graph poisoned");
    let mut s = String::new();
    if run.control.stopping() {
        s.push_str("**Stopped by the operator.**\n\n");
    }
    s.push_str(
        g.goal_proved
            .as_deref()
            .unwrap_or("The planner did not write a conclusion."),
    );
    let goals = &g.objectives.goals;
    if goals.iter().any(|g| g.kind == GoalKind::Outcome) {
        s.push_str("\n\n**Goals**\n");
        for goal in goals {
            let state = match (&goal.proof, goal.kind) {
                (Some(p), _) => format!("proven by {}", p.evidence.join(", ")),
                (None, GoalKind::Outcome) => "not proven".into(),
                (None, GoalKind::Survey) => "open-ended".into(),
            };
            s.push_str(&format!("\n- {} ({state})", goal.text));
        }
    }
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
    if let Some(untested) = untested {
        s.push_str(&format!("\n\n{untested}"));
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
