//! David: Judah's autonomous, evidence-bound penetration testing agent.
//!
//! A planner reads the exploration graph and dispatches intents; workers each
//! take one intent, test it against in-scope hosts, and write facts and
//! findings back. Findings are confirmed only when their quotes appear in the
//! recorded traffic they cite, and are reported to Judah as they appear.

mod approach;
mod browser;
mod callbacks;
mod checkpoint;
mod checks;
mod confirm;
mod coverage;
mod cves;
mod decide;
mod delay;
mod discoveries;
#[cfg(test)]
mod e2e_tests;
mod endpoints;
mod engine;
mod events;
mod fingerprint;
mod forms;
mod governor;
mod h2;
mod identities;
mod inject;
mod inputs;
mod inventory;
mod jsmap;
mod leads;
mod llm;
mod logins;
mod mapper;
mod memory;
mod net;
mod planner;
mod playbooks;
mod pricing;
mod prompts;
mod prove;
mod provider;
mod race;
mod raw;
mod report;
mod retest;
mod run;
mod sandbox;
mod scheduler;
mod server;
mod sessions;
mod setup;
mod smuggle;
mod steer;
mod sweep;
mod sweep_inputs;
mod takeover;
mod tools;
mod translate;
mod variants;
mod wire;
mod worker;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use david_core::{BudgetLimits, Scope};
use david_judah::{JudahClient, JudahConfig};

use crate::decide::Decider;
use crate::governor::NoiseProfile;
use crate::llm::{DEFAULT_DECISION_MODEL, DEFAULT_MODEL, Llm, effort_from_str};
use crate::run::WritePolicy;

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
    /// Go on with a run that was interrupted or stopped.
    Resume(Box<ResumeArgs>),
    /// Check whether a run's findings are still there, or fixed. Uses no model.
    Retest(Box<RetestArgs>),
    /// Run as a service that Judah's backend starts runs on (the /agent page).
    Serve(Box<ServeArgs>),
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
struct ServeArgs {
    #[arg(long, env = "DAVID_LISTEN", default_value = "0.0.0.0:8790")]
    listen: std::net::SocketAddr,
    /// Shared secret the backend sends as a bearer token. At least 24 characters.
    #[arg(long, env = "DAVID_SERVICE_TOKEN", hide_env_values = true)]
    service_token: String,
    /// Base URL of Judah's backend, where run events are posted.
    #[arg(
        long,
        env = "DAVID_CALLBACK_BASE",
        default_value = "http://backend:8000"
    )]
    callback_base: String,
    #[arg(long, env = "DAVID_OUT", default_value = "david-runs")]
    out: PathBuf,
    /// Runs allowed at the same time.
    #[arg(long, env = "DAVID_MAX_RUNS", default_value_t = 4)]
    max_runs: usize,
    #[arg(long, env = "DAVID_MODEL", default_value = DEFAULT_MODEL)]
    model: String,
    #[arg(long, env = "DAVID_LLM_CONFIG")]
    llm_config: Option<String>,
    #[arg(long, env = "DAVID_DECISION_MODEL", default_value = DEFAULT_DECISION_MODEL)]
    decision_model: String,
    #[arg(long)]
    no_decision_model: bool,
    /// Folder with playbooks of your own, such as sqli.md or payments.md. One
    /// named after a class that David has notes on replaces them.
    #[arg(long, env = "DAVID_PLAYBOOKS_DIR")]
    playbooks_dir: Option<String>,
    #[command(flatten)]
    callbacks: callbacks::CallbackArgs,
    #[command(flatten)]
    cves: cves::CveArgs,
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
    /// JSON file with what is already known about in-scope hosts. Without it
    /// the run is black box.
    #[arg(long)]
    inventory: Option<PathBuf>,

    #[command(flatten)]
    services: ServiceArgs,
    /// low, medium, high, xhigh or max.
    #[arg(long, default_value = "high")]
    planner_effort: String,
    #[arg(long, default_value = "high")]
    worker_effort: String,

    /// What workers may do with POST, PUT, PATCH, DELETE and other methods.
    #[arg(long, value_enum, default_value_t = WritePolicy::Ask)]
    writes: WritePolicy,
    /// A request `--writes listed` lets out, such as "POST /login" or
    /// "DELETE api.example.com/items/*". Repeat it for more.
    #[arg(long = "permit-write", value_name = "METHOD PATH")]
    permitted_writes: Vec<String>,
    /// Workers running at the same time.
    #[arg(long, default_value_t = 2)]
    max_workers: usize,
    #[arg(long, default_value_t = 30)]
    max_planner_rounds: u32,
    /// After a worker finishes, how long the planner waits for more
    /// completions before its next round.
    #[arg(long, default_value_t = 1500)]
    planner_debounce_ms: u64,
    /// How long a worker waits for its turn to change state on a host.
    #[arg(long, default_value_t = run::LEASE_WAIT_SECS)]
    lease_wait_secs: u64,
    /// How hard to lean on each target host: request rate, requests in
    /// flight, jitter and backoff after 429/503.
    #[arg(long, value_enum, default_value_t = NoiseProfile::Balanced)]
    noise: NoiseProfile,
    /// Seconds an identical GET or HEAD is answered from the earlier response
    /// instead of being sent again. 0 turns this off.
    #[arg(long, default_value_t = 15)]
    get_cache_secs: u64,
    /// Do not let code start the first tests on new inputs by itself. Always
    /// off with --noise quiet. Workers can still sweep.
    #[arg(long)]
    no_input_sweep: bool,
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

    /// Directory for run artifacts; a subdirectory per run is created.
    #[arg(long, env = "DAVID_OUT", default_value = "david-runs")]
    out: PathBuf,
}

/// What a run connects to. Not saved with the run: `resume` takes it again.
#[derive(clap::Args)]
struct ServiceArgs {
    #[arg(long, env = "DAVID_MODEL", default_value = DEFAULT_MODEL)]
    model: String,
    /// JSON file listing model profiles to rotate and fail over between:
    /// {"profiles": [{"name": "a", "api_key_env": "ANTHROPIC_KEY_A",
    /// "base_url": null, "workspace_id": null, "model": null}, ...]}. "kind"
    /// is "claude" (default), "openai" or "ollama"; see the README.
    /// Without it, one profile from ANTHROPIC_API_KEY or `ant auth login`.
    #[arg(long, env = "DAVID_LLM_CONFIG")]
    llm_config: Option<String>,
    /// Judah's probe sandbox relay (probe-egress), such as
    /// http://probe-egress:9000. Enables run_command and open_in_browser;
    /// without it workers have HTTP and DNS only.
    #[arg(long, env = "DAVID_SANDBOX_URL")]
    sandbox_url: Option<String>,
    #[arg(long, env = "DAVID_SANDBOX_TOKEN", hide_env_values = true)]
    sandbox_token: Option<String>,
    /// JSON file of test accounts for access-control testing:
    /// [{"name": "alice", "headers": {"Authorization": "env:ALICE_TOKEN"},
    ///   "cookies": {"session": "env:ALICE_SESSION"}, "notes": "owns order 1001",
    ///   "markers": ["alice@example.com"]}]. Values may be env:NAME references.
    #[arg(long, env = "DAVID_IDENTITIES")]
    identities: Option<String>,
    /// Small model for borderline yes/no decisions (duplicate intents and findings).
    #[arg(long, env = "DAVID_DECISION_MODEL", default_value = DEFAULT_DECISION_MODEL)]
    decision_model: String,
    /// Turn the decision model off; deterministic rules alone decide.
    #[arg(long)]
    no_decision_model: bool,

    /// Folder with playbooks of your own, such as sqli.md or payments.md. One
    /// named after a class that David has notes on replaces them.
    #[arg(long, env = "DAVID_PLAYBOOKS_DIR")]
    playbooks_dir: Option<String>,
    #[command(flatten)]
    callbacks: callbacks::CallbackArgs,

    #[command(flatten)]
    cves: cves::CveArgs,

    #[command(flatten)]
    judah: JudahArgs,
}

#[derive(clap::Args)]
struct JudahArgs {
    /// Judah backend base URL, such as http://backend:8000. Without it the run is dry.
    #[arg(long, env = "JUDAH_API_URL")]
    judah_url: Option<String>,
    /// Agent API key with ingest:findings and ingest:heartbeat scopes.
    #[arg(long, env = "JUDAH_API_KEY", hide_env_values = true)]
    judah_key: Option<String>,
    #[arg(long, env = "DAVID_AGENT_ID", default_value = "david")]
    agent_id: String,
}

#[derive(Parser)]
struct ResumeArgs {
    /// Directory of the run, such as david-runs/20260101T120000Z-app.example.com.
    dir: PathBuf,
    /// Who is resuming it. Recorded with the run.
    #[arg(long, env = "DAVID_RESUMED_BY")]
    resumed_by: String,
    #[command(flatten)]
    services: ServiceArgs,
}

#[derive(Parser)]
struct RetestArgs {
    /// Directory of the run whose findings to check.
    dir: PathBuf,
    /// Finding to check, such as n4. Repeat it for several; without it, all.
    #[arg(long = "finding")]
    findings: Vec<String>,
    /// Who asked for the retest and is responsible for it. Recorded with the result.
    #[arg(long, env = "DAVID_RETESTED_BY")]
    retested_by: String,
    /// Unused value, such as a coupon code, for a race that was confirmed with
    /// codes. Repeat it: 4 or more, and 16 to tell that it is fixed. Needs one
    /// --finding.
    #[arg(long = "race-value")]
    race_values: Vec<String>,
    /// JSON file of the run's test accounts, as for `run`. Findings that need
    /// an account that is not in it are reported as inconclusive.
    #[arg(long, env = "DAVID_IDENTITIES")]
    identities: Option<String>,
    /// Judah's probe sandbox relay, as for `run`. Needed for findings that
    /// were shown in a browser.
    #[arg(long, env = "DAVID_SANDBOX_URL")]
    sandbox_url: Option<String>,
    #[arg(long, env = "DAVID_SANDBOX_TOKEN", hide_env_values = true)]
    sandbox_token: Option<String>,
    /// As for `run`. Needed for findings that were shown by a callback.
    #[command(flatten)]
    callbacks: callbacks::CallbackArgs,
    #[command(flatten)]
    judah: JudahArgs,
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
        Command::Resume(args) => resume(*args).await,
        Command::Retest(args) => retest(*args).await,
        Command::Serve(args) => {
            let args = *args;
            use_playbooks(args.playbooks_dir)?;
            let llm_config = args.llm_config.filter(|s| !s.trim().is_empty());
            let model = args.model.clone();
            // Fail at start, not on the first run, if the model client cannot be built.
            let factory: server::LlmFactory = Arc::new(move || match &llm_config {
                Some(path) => Llm::from_config(model.clone(), std::path::Path::new(path)),
                None => Llm::from_env(model.clone()),
            });
            factory()?;
            let sandbox = sandbox::SandboxClient::from_env()?;
            if sandbox.is_none() {
                tracing::warn!("the sandbox is not configured: workers have HTTP and DNS only");
            }
            let callbacks = args.callbacks.start().await?;
            server::serve(
                args.listen,
                server::ServiceConfig {
                    token: args.service_token,
                    callback_base: args.callback_base,
                    out_root: args.out,
                    max_runs: args.max_runs.max(1),
                    llm: factory,
                    decision_model: (!args.no_decision_model).then_some(args.decision_model),
                    planner_debounce: Duration::from_millis(1500),
                    sandbox,
                    callbacks,
                    cves: args.cves.source()?,
                },
            )
            .await
        }
    }
}

async fn run(args: RunArgs) -> Result<()> {
    let planner_effort = effort_from_str(&args.planner_effort).context("bad --planner-effort")?;
    let worker_effort = effort_from_str(&args.worker_effort).context("bad --worker-effort")?;
    let target = args.target.trim().to_ascii_lowercase();
    let run_id = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let out_dir = args.out.join(format!("{run_id}-{target}"));

    let Services {
        llm,
        decider,
        judah,
        sandbox,
        callbacks,
        cves,
        identities,
    } = connect(args.services, &out_dir).await?;

    let inventory = match &args.inventory {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading the inventory {}", path.display()))?;
            Some(serde_json::from_str(&text).context("the inventory is not valid")?)
        }
        None => None,
    };

    let run = setup::build_run(
        setup::RunParams {
            id: run_id,
            target,
            scope: args.scope,
            exclude: args.exclude,
            authorized_by: args.authorized_by,
            goal: args.goal,
            inventory,
            memory: Vec::new(),
            writes: args.writes,
            permitted_writes: args.permitted_writes,
            noise: args.noise,
            allow_internal: args.allow_internal,
            max_workers: args.max_workers,
            max_planner_rounds: args.max_planner_rounds,
            planner_debounce: Duration::from_millis(args.planner_debounce_ms),
            lease_wait: Duration::from_secs(args.lease_wait_secs),
            get_cache_ttl: Duration::from_secs(args.get_cache_secs),
            sweep_inputs: !args.no_input_sweep && args.noise != NoiseProfile::Quiet,
            planner_effort,
            worker_effort,
            limits: BudgetLimits {
                run_tokens: args.run_tokens,
                run_turns: args.run_turns,
                intent_tokens: args.intent_tokens,
                intent_turns: args.intent_turns,
                ..BudgetLimits::default()
            },
            out_dir: out_dir.clone(),
            sandbox,
            callbacks,
            cves,
            identities,
        },
        llm,
        decider,
        judah,
        events::Events::none(),
    )
    .await?;
    drive(run).await
}

/// Goes on with a run that was interrupted or stopped. Its scope, write policy
/// and budget are the ones it was started with.
async fn resume(args: ResumeArgs) -> Result<()> {
    let services = connect(args.services, &args.dir).await?;
    let (checkpoint, saved) = checkpoint::Checkpoint::open(&args.dir)?;
    let run = setup::resume_run(
        checkpoint,
        saved,
        &args.resumed_by,
        services.sandbox,
        services.callbacks,
        services.cves,
        services.identities,
        services.llm,
        services.decider,
        services.judah,
        events::Events::none(),
    )?;
    drive(run).await
}

struct Services {
    llm: Llm,
    decider: Option<Decider>,
    judah: JudahClient,
    sandbox: Option<sandbox::SandboxClient>,
    callbacks: Option<Arc<callbacks::CallbackServer>>,
    cves: Option<Arc<cves::CveSource>>,
    identities: identities::Identities,
}

async fn connect(args: ServiceArgs, out_dir: &std::path::Path) -> Result<Services> {
    use_playbooks(args.playbooks_dir)?;
    let judah = connect_judah(args.judah, out_dir)?;
    let llm = match non_empty(args.llm_config) {
        Some(path) => Llm::from_config(args.model, std::path::Path::new(&path))?,
        None => Llm::from_env(args.model)?,
    };
    Ok(Services {
        llm,
        decider: (!args.no_decision_model).then(|| Decider::new(args.decision_model)),
        judah,
        sandbox: sandbox::SandboxClient::optional(args.sandbox_url, args.sandbox_token)?,
        callbacks: args.callbacks.start().await?,
        cves: args.cves.source()?,
        identities: load_identities(args.identities)?,
    })
}

fn use_playbooks(dir: Option<String>) -> Result<()> {
    match non_empty(dir) {
        Some(dir) => playbooks::use_folder(std::path::Path::new(&dir)),
        None => Ok(()),
    }
}

/// An empty environment variable (as Docker Compose passes for an unset
/// optional one) means "not set".
fn non_empty(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.trim().is_empty())
}

fn connect_judah(args: JudahArgs, out_dir: &std::path::Path) -> Result<JudahClient> {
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
    Ok(judah)
}

fn load_identities(path: Option<String>) -> Result<identities::Identities> {
    match non_empty(path) {
        Some(path) => identities::Identities::load_file(std::path::Path::new(&path))
            .with_context(|| format!("loading identities from {path}")),
        None => Ok(identities::Identities::default()),
    }
}

async fn retest(args: RetestArgs) -> Result<()> {
    let done = retest::retest(retest::Request {
        dir: args.dir.clone(),
        findings: args.findings,
        by: args.retested_by,
        race_values: args.race_values,
        identities: load_identities(args.identities)?,
        judah: connect_judah(args.judah, &args.dir)?,
        sandbox: sandbox::SandboxClient::optional(args.sandbox_url, args.sandbox_token)?,
        callbacks: args.callbacks.start().await?,
    })
    .await?;
    for (f, r) in &done {
        println!("n{} {}\n    {}", f.node, f.title, engine::receipt_line(r));
    }
    Ok(())
}

/// Runs the engagement to its end and writes its artifacts.
async fn drive(run: Arc<run::Run>) -> Result<()> {
    let out_dir = run.cfg.out_dir.clone();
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
        _ = server::shutdown_signal() => {
            tracing::warn!("interrupted; reporting what was found so far");
            engine::flush(&run).await;
            if let Some(cp) = &run.checkpoint {
                cp.set_status(checkpoint::Status::Stopped);
            }
            checkpoint::save(&run).await;
            tracing::warn!("go on with: david resume {}", out_dir.display());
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
