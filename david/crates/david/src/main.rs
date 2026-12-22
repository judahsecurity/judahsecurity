//! David: Judah's autonomous, evidence-bound penetration testing agent.
//!
//! A planner reads the exploration graph and dispatches intents; workers each
//! take one intent, test it against in-scope hosts, and write facts and
//! findings back. Findings are confirmed only when their quotes appear in the
//! recorded traffic they cite, and are reported to Judah as they appear.

mod decide;
#[cfg(test)]
mod e2e_tests;
mod engine;
mod governor;
mod llm;
mod net;
mod planner;
mod pricing;
mod prompts;
mod race;
mod run;
mod scheduler;
mod tools;
mod worker;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use david_core::{Boundary, Budget, BudgetLimits, ExplorationGraph, Scope, TrafficLedger};
use david_judah::{JudahClient, JudahConfig};

use crate::decide::Decider;
use crate::governor::NoiseProfile;
use crate::llm::{DEFAULT_DECISION_MODEL, DEFAULT_MODEL, Llm, effort_from_str};
use crate::net::Net;
use crate::run::{Approver, Run, RunConfig, WritePolicy};

#[derive(Parser)]
#[command(name = "david", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run an engagement against one target.
    Run(Box<RunArgs>),
    /// Check a scope against hosts or URLs without sending anything.
    CheckScope {
        #[arg(long = "scope", required = true)]
        scope: Vec<String>,
        #[arg(long = "exclude")]
        exclude: Vec<String>,
        hosts: Vec<String>,
    },
}

#[derive(Parser)]
struct RunArgs {
    /// Primary target host, such as app.example.com. Must be in scope.
    #[arg(long)]
    target: String,
    /// In-scope host, IP, or *.domain. Repeat for more.
    #[arg(long = "scope", required = true)]
    scope: Vec<String>,
    /// Host, IP, or *.domain that is out of scope even if matched by --scope.
    #[arg(long = "exclude")]
    exclude: Vec<String>,
    /// Who authorized this test (name, ticket, or engagement id). Recorded with every run.
    #[arg(long, env = "DAVID_AUTHORIZED_BY")]
    authorized_by: String,
    /// What the engagement should establish.
    #[arg(long)]
    goal: Option<String>,

    #[arg(long, env = "DAVID_MODEL", default_value = DEFAULT_MODEL)]
    model: String,
    /// JSON file listing model profiles to rotate and fail over between:
    /// {"profiles": [{"name": "a", "api_key_env": "ANTHROPIC_KEY_A",
    /// "base_url": null, "workspace_id": null, "model": null}, ...]}.
    /// Without it, one profile from ANTHROPIC_API_KEY or `ant auth login`.
    #[arg(long, env = "DAVID_LLM_CONFIG")]
    llm_config: Option<String>,
    /// Small model for borderline yes/no decisions (duplicate intents and findings).
    #[arg(long, env = "DAVID_DECISION_MODEL", default_value = DEFAULT_DECISION_MODEL)]
    decision_model: String,
    /// Turn the decision model off; deterministic rules alone decide.
    #[arg(long)]
    no_decision_model: bool,
    /// low, medium, high, xhigh or max.
    #[arg(long, default_value = "high")]
    planner_effort: String,
    #[arg(long, default_value = "high")]
    worker_effort: String,

    /// What workers may do with POST, PUT, PATCH, DELETE and other methods.
    #[arg(long, value_enum, default_value_t = WritePolicy::Ask)]
    writes: WritePolicy,
    /// Workers running at the same time.
    #[arg(long, default_value_t = 2)]
    max_workers: usize,
    #[arg(long, default_value_t = 30)]
    max_planner_rounds: u32,
    /// After a worker finishes, how long the planner waits for more
    /// completions before its next round.
    #[arg(long, default_value_t = 1500)]
    planner_debounce_ms: u64,
    /// How long a worker waits for another worker's write lock on a host.
    #[arg(long, default_value_t = 30)]
    lease_wait_secs: u64,
    /// How hard to lean on each target host: request rate, requests in
    /// flight, jitter and backoff after 429/503.
    #[arg(long, value_enum, default_value_t = NoiseProfile::Balanced)]
    noise: NoiseProfile,
    /// Seconds an identical GET or HEAD is answered from the earlier response
    /// instead of being sent again. 0 turns this off.
    #[arg(long, default_value_t = 15)]
    get_cache_secs: u64,
    /// Allow requests to loopback, private and link-local addresses (for lab targets).
    #[arg(long)]
    allow_internal: bool,

    /// Cost-weighted token budget for the whole run.
    #[arg(long, default_value_t = BudgetLimits::default().run_tokens)]
    run_tokens: u64,
    #[arg(long, default_value_t = BudgetLimits::default().run_turns)]
    run_turns: u64,
    #[arg(long, default_value_t = BudgetLimits::default().intent_tokens)]
    intent_tokens: u64,
    #[arg(long, default_value_t = BudgetLimits::default().intent_turns)]
    intent_turns: u64,

    /// Judah backend base URL, such as http://backend:8000. Without it the run is dry.
    #[arg(long, env = "JUDAH_API_URL")]
    judah_url: Option<String>,
    /// Agent API key with ingest:findings and ingest:heartbeat scopes.
    #[arg(long, env = "JUDAH_API_KEY", hide_env_values = true)]
    judah_key: Option<String>,
    #[arg(long, env = "DAVID_AGENT_ID", default_value = "david")]
    agent_id: String,

    /// Directory for run artifacts; a subdirectory per run is created.
    #[arg(long, env = "DAVID_OUT", default_value = "david-runs")]
    out: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,david=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().command {
        Command::CheckScope {
            scope,
            exclude,
            hosts,
        } => {
            let s = Scope::new(&scope, &exclude)?;
            for h in hosts {
                let host = url::Url::parse(&h)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .unwrap_or(h.clone());
                println!("{} {h}", if s.allows(&host) { "IN " } else { "OUT" });
            }
            Ok(())
        }
        Command::Run(args) => run(*args).await,
    }
}

async fn run(args: RunArgs) -> Result<()> {
    if args.authorized_by.trim().is_empty() {
        bail!("--authorized-by must name who authorized this test");
    }
    let scope = Arc::new(Scope::new(&args.scope, &args.exclude)?);
    let target = args.target.trim().to_ascii_lowercase();
    if !scope.allows(&target) {
        bail!(
            "target {target} is not inside the scope ({})",
            scope.describe()
        );
    }
    let planner_effort = effort_from_str(&args.planner_effort).context("bad --planner-effort")?;
    let worker_effort = effort_from_str(&args.worker_effort).context("bad --worker-effort")?;
    if args.max_workers == 0 {
        bail!("--max-workers must be at least 1");
    }

    let run_id = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let out_dir = args.out.join(format!("{run_id}-{target}"));
    tokio::fs::create_dir_all(&out_dir).await?;

    let goal = args.goal.unwrap_or_else(|| {
        format!("Find and prove exploitable vulnerabilities on {target} and the rest of the scope.")
    });
    let mut graph = ExplorationGraph::new(&goal);
    graph.discover_asset(&target);

    // An empty environment variable (as Docker Compose passes for an unset
    // optional one) means "not set".
    let non_empty = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
    let llm_config = non_empty(args.llm_config);
    let boundary = Boundary::new();
    let judah = JudahClient::new(JudahConfig {
        base_url: non_empty(args.judah_url),
        api_key: non_empty(args.judah_key),
        agent_id: args.agent_id,
        sink: Some(out_dir.join("reported.jsonl")),
    })?;
    if judah.is_dry_run() {
        tracing::warn!(
            "JUDAH_API_URL is not set: findings are written to {} only",
            out_dir.display()
        );
    }

    let run = Arc::new(Run {
        id: run_id.clone(),
        target: target.clone(),
        authorized_by: args.authorized_by,
        scope_text: scope.describe(),
        boundary_text: boundary.instruction(),
        boundary,
        budget: Budget::new(BudgetLimits {
            run_tokens: args.run_tokens,
            run_turns: args.run_turns,
            intent_tokens: args.intent_tokens,
            intent_turns: args.intent_turns,
            ..BudgetLimits::default()
        }),
        graph: Mutex::new(graph),
        ledger: TrafficLedger::new(),
        findings: Mutex::new(Vec::new()),
        outbox: Mutex::new(Vec::new()),
        intent_ready: tokio::sync::Notify::new(),
        leases: Mutex::new(david_core::MutationLeases::default()),
        lease_released: tokio::sync::Notify::new(),
        get_cache: Mutex::new(Default::default()),
        net: Net::new(scope.clone(), args.allow_internal, args.noise.limits())?,
        llm: match &llm_config {
            Some(path) => Llm::from_config(args.model, std::path::Path::new(path))?,
            None => Llm::from_env(args.model)?,
        },
        decider: (!args.no_decision_model).then(|| Decider::new(args.decision_model)),
        judah,
        approver: Approver::new(args.writes),
        cfg: RunConfig {
            max_workers: args.max_workers,
            max_planner_rounds: args.max_planner_rounds,
            planner_debounce: Duration::from_millis(args.planner_debounce_ms),
            lease_wait: Duration::from_secs(args.lease_wait_secs),
            get_cache_ttl: Duration::from_secs(args.get_cache_secs),
            planner_effort,
            worker_effort,
            out_dir: out_dir.clone(),
        },
        scope,
    });

    tracing::info!(
        run = %run.id,
        target = %run.target,
        scope = %run.scope_text,
        model = run.llm.model(),
        profiles = %run.llm.profile_names().join(","),
        decision_model = run.decider.as_ref().map(|d| d.model()).unwrap_or("off"),
        "David starting"
    );

    let heartbeat = {
        let run = run.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = run.judah.heartbeat("running").await {
                    tracing::warn!("heartbeat failed: {e:#}");
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        })
    };

    let result = tokio::select! {
        r = engine::execute(run.clone()) => r,
        _ = tokio::signal::ctrl_c() => {
            tracing::warn!("interrupted; reporting what was found so far");
            engine::flush(&run).await;
            Ok(())
        }
    };
    heartbeat.abort();
    let _ = run.judah.heartbeat("idle").await;

    engine::write_artifacts(&run).await?;
    let findings = run.findings.lock().expect("findings poisoned").len();
    tracing::info!(
        "done: {findings} findings, {} requests, {}; artifacts in {}",
        run.ledger.len(),
        run.budget.summary(),
        out_dir.display()
    );
    result
}
