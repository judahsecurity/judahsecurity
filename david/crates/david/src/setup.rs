//! Builds a run from its parameters. Shared by the CLI and the service.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anthropic::types::beta::messages::BetaEffortLevel;
use anyhow::{Result, bail};
use david_core::{
    Boundary, Budget, BudgetLimits, ExplorationGraph, Finding, IntentStatus, MutationLeases,
    PermittedWrites, Scope, TrafficLedger,
};
use david_judah::JudahClient;

use crate::checkpoint::{Checkpoint, Saved};
use crate::decide::Decider;
use crate::events::Events;
use crate::governor::NoiseProfile;
use crate::identities::Identities;
use crate::llm::Llm;
use crate::net::Net;
use crate::run::{Approver, Control, Run, RunConfig, WritePolicy};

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
    /// What Judah knew when the run started. `None` for a black-box run.
    #[serde(default)]
    pub inventory: Option<crate::inventory::Inventory>,
    /// What earlier runs learned about the hosts, from Judah's asset graph.
    #[serde(default)]
    pub memory: Vec<crate::memory::HostMemory>,
    pub writes: WritePolicy,
    /// For [`WritePolicy::Listed`], such as `POST /login`.
    #[serde(default)]
    pub permitted_writes: Vec<String>,
    pub noise: NoiseProfile,
    pub allow_internal: bool,
    pub max_workers: usize,
    pub max_planner_rounds: u32,
    pub planner_debounce: Duration,
    pub lease_wait: Duration,
    pub get_cache_ttl: Duration,
    /// Code starts the first tests on new inputs by itself. Off for runs saved
    /// before there was a choice.
    #[serde(default)]
    pub sweep_inputs: bool,
    pub planner_effort: BetaEffortLevel,
    pub worker_effort: BetaEffortLevel,
    pub limits: BudgetLimits,
    #[serde(skip)]
    pub out_dir: PathBuf,
    #[serde(skip)]
    pub sandbox: Option<crate::sandbox::SandboxClient>,
    #[serde(skip)]
    pub callbacks: Option<Arc<crate::callbacks::CallbackServer>>,
    #[serde(skip)]
    pub cves: Option<Arc<crate::cves::CveSource>>,
    /// The session values are never saved; a resume has to supply them again.
    #[serde(skip)]
    pub identities: crate::identities::Identities,
}

impl RunParams {
    /// The write policy with its list. A list that is empty, or that the policy
    /// would not use, is refused: the run would not do what was asked.
    pub fn approver(&self) -> Result<Approver> {
        let list = PermittedWrites::parse(&self.permitted_writes, &self.target)
            .map_err(anyhow::Error::msg)?;
        match (self.writes, list.is_empty()) {
            (WritePolicy::Listed, true) => bail!("list at least one permitted write"),
            (WritePolicy::Listed, false) | (_, true) => Ok(Approver::new(self.writes, list)),
            (_, false) => bail!("permitted writes are used only when writes are set to listed"),
        }
    }
}

/// Validates the parameters and assembles a new run. `out_dir` is created.
pub async fn build_run(
    mut p: RunParams,
    llm: Llm,
    decider: Option<Decider>,
    judah: JudahClient,
    events: Events,
) -> Result<Arc<Run>> {
    let scope = check(&p)?;
    let mut endpoints = crate::endpoints::EndpointMap::default();
    let goal = p
        .goal
        .clone()
        .filter(|g| !g.trim().is_empty())
        .unwrap_or_else(|| {
            format!(
                "Find and prove exploitable vulnerabilities on {} and the rest of the scope.",
                p.target.trim().to_ascii_lowercase()
            )
        });
    let mut graph = ExplorationGraph::new(&goal);
    graph.discover_asset(&p.target.trim().to_ascii_lowercase());
    p.inventory = p.inventory.take().map(|i| {
        let mut known = i.checked(&scope);
        known.seed(&mut graph, &mut endpoints, &scope);
        known
    });
    let checkpoint = Checkpoint::create(&p)?;
    let start = Start {
        boundary: Boundary::new(),
        sandbox_nonce: format!("{:016x}", rand::random::<u64>()),
        budget: Budget::new(p.limits),
        ledger: TrafficLedger::journaled(Vec::new(), checkpoint.journal()),
        graph,
        endpoints,
        findings: Vec::new(),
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
    cves: Option<Arc<crate::cves::CveSource>>,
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
    p.cves = cves;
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
    identities.restore_sign_ins(state.sign_ins);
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
        graph: state.graph,
        endpoints: state.endpoints,
        leases,
        steering: state.steering,
    };
    let run = assemble(p, scope, checkpoint, start, llm, decider, judah, events)?;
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
    let list =
        PermittedWrites::parse(&p.permitted_writes, &p.target).map_err(anyhow::Error::msg)?;
    if let Some(host) = list.hosts().find(|h| !scope.allows(h)) {
        bail!("permitted write on {host}, which is not inside the scope");
    }
    p.approver()?;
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
    let approver = p.approver()?;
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
        honeypots: Default::default(),
        findings: Mutex::new(start.findings),
        outbox: Mutex::new(start.outbox),
        intent_ready: tokio::sync::Notify::new(),
        leases: Mutex::new(start.leases),
        lease_released: tokio::sync::Notify::new(),
        get_cache: Mutex::new(Default::default()),
        trouble: Default::default(),
        js_files: Default::default(),
        net: Net::new(scope.clone(), p.allow_internal, p.noise.limits())?,
        llm,
        decider,
        sandbox: p.sandbox,
        identities: p.identities,
        inventory: p.inventory,
        memory: crate::memory::Memory::new(p.memory),
        cves: p.cves,
        exposures: Default::default(),
        sandbox_nonce: start.sandbox_nonce,
        judah,
        approver,
        cfg: RunConfig {
            max_workers: p.max_workers,
            max_planner_rounds: p.max_planner_rounds,
            planner_debounce: p.planner_debounce,
            lease_wait: p.lease_wait,
            tool_time: Duration::from_secs(crate::run::TOOL_TIME_SECS),
            get_cache_ttl: p.get_cache_ttl,
            sweep_inputs: p.sweep_inputs,
            planner_effort: p.planner_effort,
            worker_effort: p.worker_effort,
            out_dir: p.out_dir,
        },
        checkpoint: Some(checkpoint),
        control,
        takeovers: Default::default(),
        scope,
    }))
}

/// The run's answer for the page: the planner's conclusion, the findings and
/// what it cost.
pub fn final_answer(run: &Run) -> String {
    let honeypots = run.honeypot_lines();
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
    let coverage = crate::report::coverage(run, &g);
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
    if let Some(hosts) = honeypots {
        s.push_str(&format!(
            "\n\n**Possible honeypots** (findings on these hosts may be bait)\n{hosts}"
        ));
    }
    s.push_str(&format!("\n\n{}", crate::report::for_page(&coverage)));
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
        "listed" => Some(WritePolicy::Listed),
        "ask" => Some(WritePolicy::Ask),
        _ => None,
    }
}
