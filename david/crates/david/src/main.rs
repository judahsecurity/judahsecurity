//! David: Judah's autonomous, evidence-bound penetration testing agent.
//!
//! A planner reads the exploration graph and dispatches intents; workers each
//! take one intent, test it against in-scope hosts, and write facts and
//! findings back. Findings are confirmed only when their quotes appear in the
//! recorded traffic they cite, and are reported to Judah as they appear.

mod blind;
mod browser;
mod checkpoint;
mod decide;
#[cfg(test)]
mod e2e_tests;
mod engine;
mod events;
mod governor;
mod h2race;
mod identities;
mod llm;
mod login;
mod net;
mod openai;
mod planner;
mod pricing;
mod probe;
mod prompts;
mod race;
mod retest;
mod run;
mod sandbox;
mod scheduler;
mod server;
mod setup;
mod specialists;
mod tools;
mod verifier;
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
    /// Carry on a run that stopped before it finished (a crash, a restart,
    /// Ctrl-C), from the checkpoint in its directory.
    Resume(Box<ResumeArgs>),
    /// Retest one finding: still reproducible, fixed, or cannot confirm.
    /// Prints the verdict as JSON.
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
struct ResumeArgs {
    /// The run's directory (it holds checkpoint.json).
    dir: PathBuf,
    /// The same test accounts the run had: their sessions are never saved.
    #[arg(long, env = "DAVID_IDENTITIES")]
    identities: Option<String>,
    /// Directory of extra skill packs, as the run had.
    #[arg(long, env = "DAVID_SKILLS_DIR")]
    skills_dir: Option<PathBuf>,
    #[arg(long, env = "DAVID_MODEL", default_value = DEFAULT_MODEL)]
    model: String,
    #[arg(long, env = "DAVID_LLM_CONFIG")]
    llm_config: Option<String>,
    #[arg(long, env = "DAVID_DECISION_MODEL", default_value = DEFAULT_DECISION_MODEL)]
    decision_model: String,
    #[arg(long)]
    no_decision_model: bool,
    #[arg(long, env = "DAVID_SANDBOX_URL")]
    sandbox_url: Option<String>,
    #[arg(long, env = "DAVID_SANDBOX_TOKEN", hide_env_values = true)]
    sandbox_token: Option<String>,
    #[arg(long, env = "JUDAH_API_URL")]
    judah_url: Option<String>,
    #[arg(long, env = "JUDAH_API_KEY", hide_env_values = true)]
    judah_key: Option<String>,
    #[arg(long, env = "DAVID_AGENT_ID", default_value = "david")]
    agent_id: String,
}

#[derive(Parser)]
struct RetestArgs {
    /// JSON file with the finding: {"title", "target", "description",
    /// "steps_to_reproduce", "vuln_type", "david_proof": {"method", "url",
    /// "request_raw", "quotes"}}.
    #[arg(long)]
    finding: PathBuf,
    #[arg(long, env = "DAVID_AUTHORIZED_BY")]
    authorized_by: String,
    #[arg(long, value_enum, default_value_t = WritePolicy::Deny)]
    writes: WritePolicy,
    #[arg(long, env = "DAVID_IDENTITIES")]
    identities: Option<String>,
    #[arg(long, env = "DAVID_MODEL", default_value = DEFAULT_MODEL)]
    model: String,
    #[arg(long, env = "DAVID_LLM_CONFIG")]
    llm_config: Option<String>,
    #[arg(long, env = "DAVID_SANDBOX_URL")]
    sandbox_url: Option<String>,
    #[arg(long, env = "DAVID_SANDBOX_TOKEN", hide_env_values = true)]
    sandbox_token: Option<String>,
    #[arg(long)]
    allow_internal: bool,
    #[arg(long, env = "DAVID_OUT", default_value = "david-runs")]
    out: PathBuf,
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
    /// Directory of extra skill packs (*.md) for specialist workers.
    #[arg(long, env = "DAVID_SKILLS_DIR")]
    skills_dir: Option<PathBuf>,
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
    /// Judah's probe sandbox relay (probe-egress), such as
    /// http://probe-egress:9000. Enables run_command; without it workers have
    /// HTTP and DNS only.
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
    /// Directory of extra skill packs (*.md) for specialist workers; a pack
    /// with a built-in name replaces it.
    #[arg(long, env = "DAVID_SKILLS_DIR")]
    skills_dir: Option<PathBuf>,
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
    /// State-changing requests David may send in the whole run.
    #[arg(long, default_value_t = run::WriteLimits::default().max_writes)]
    max_writes: u32,
    /// And to any one host.
    #[arg(long, default_value_t = run::WriteLimits::default().max_per_host)]
    max_writes_per_host: u32,
    /// Allow DELETE requests (refused by default, even with --writes allow).
    #[arg(long)]
    allow_delete: bool,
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
        Command::Resume(args) => resume(*args).await,
        Command::Retest(args) => {
            let a = *args;
            let finding: retest::RetestFinding = serde_json::from_str(
                &std::fs::read_to_string(&a.finding)
                    .with_context(|| format!("reading {}", a.finding.display()))?,
            )
            .context("parsing the finding")?;
            let non_empty = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
            let llm = match non_empty(a.llm_config) {
                Some(path) => Llm::from_config(a.model, std::path::Path::new(&path))?,
                None => Llm::from_env(a.model)?,
            };
            let id = format!("retest-{}", chrono::Utc::now().format("%Y%m%dT%H%M%SZ"));
            let out_dir = a.out.join(&id);
            let params = setup::retest_params(
                id,
                finding,
                a.authorized_by,
                a.writes,
                match non_empty(a.identities) {
                    Some(p) => identities::Identities::load_file(std::path::Path::new(&p))?,
                    None => identities::Identities::default(),
                },
                sandbox::SandboxClient::optional(a.sandbox_url, a.sandbox_token)?,
                a.allow_internal,
                out_dir,
            )?;
            let judah = JudahClient::new(JudahConfig {
                base_url: None,
                api_key: None,
                agent_id: "david-retest".into(),
                sink: None,
            })?;
            let run = setup::build_run(params, llm, None, judah, events::Events::none()).await?;
            let outcome = retest::execute(run.clone()).await;
            engine::write_artifacts(&run).await?;
            let finding = &run.retest.as_ref().expect("retest").finding;
            println!(
                "{}",
                serde_json::to_string_pretty(&retest::to_validation(finding, &outcome, &run))?
            );
            Ok(())
        }
        Command::Serve(args) => {
            let args = *args;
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
                    specialists: Arc::new(specialists::Specialists::load(
                        args.skills_dir.as_deref(),
                    )?),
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

    // An empty environment variable (as Docker Compose passes for an unset
    // optional one) means "not set".
    let non_empty = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
    let llm_config = non_empty(args.llm_config);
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
    let llm = match &llm_config {
        Some(path) => Llm::from_config(args.model, std::path::Path::new(path))?,
        None => Llm::from_env(args.model)?,
    };
    let decider = Decider::for_llm(
        (!args.no_decision_model).then_some(args.decision_model),
        &llm,
    );

    let run = setup::build_run(
        setup::RunParams {
            id: run_id,
            target,
            scope: args.scope,
            exclude: args.exclude,
            authorized_by: args.authorized_by,
            goal: args.goal,
            writes: args.writes,
            noise: args.noise,
            allow_internal: args.allow_internal,
            max_workers: args.max_workers,
            max_planner_rounds: args.max_planner_rounds,
            planner_debounce: Duration::from_millis(args.planner_debounce_ms),
            lease_wait: Duration::from_secs(args.lease_wait_secs),
            get_cache_ttl: Duration::from_secs(args.get_cache_secs),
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
            retest: None,
            specialists: Arc::new(specialists::Specialists::load(args.skills_dir.as_deref())?),
            write_limits: run::WriteLimits {
                max_writes: args.max_writes,
                max_per_host: args.max_writes_per_host,
                allow_delete: args.allow_delete,
            },
            sandbox: sandbox::SandboxClient::optional(args.sandbox_url, args.sandbox_token)?,
            identities: match non_empty(args.identities) {
                Some(path) => identities::Identities::load_file(std::path::Path::new(&path))
                    .with_context(|| format!("loading identities from {path}"))?,
                None => identities::Identities::default(),
            },
        },
        llm,
        decider,
        judah,
        events::Events::none(),
    )
    .await?;

    drive(run, out_dir).await
}

/// Resumes a run from its checkpoint and drives it to the end.
async fn resume(args: ResumeArgs) -> Result<()> {
    let cp = checkpoint::load(&args.dir)?;
    if cp.state != checkpoint::State::Running {
        anyhow::bail!(
            "{} is {:?}: only an unfinished run can be resumed",
            args.dir.display(),
            cp.state
        );
    }
    let non_empty = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
    let identities = match non_empty(args.identities) {
        Some(path) => identities::Identities::load_file(std::path::Path::new(&path))
            .with_context(|| format!("loading identities from {path}"))?,
        None => identities::Identities::default(),
    };
    let params = checkpoint::params(
        &cp,
        args.dir.clone(),
        sandbox::SandboxClient::optional(args.sandbox_url, args.sandbox_token)?,
        identities,
        Arc::new(specialists::Specialists::load(args.skills_dir.as_deref())?),
    )?;
    let judah = JudahClient::new(JudahConfig {
        base_url: non_empty(args.judah_url),
        api_key: non_empty(args.judah_key),
        agent_id: args.agent_id,
        sink: Some(args.dir.join("reported.jsonl")),
    })?;
    let llm = match non_empty(args.llm_config) {
        Some(path) => Llm::from_config(args.model, std::path::Path::new(&path))?,
        None => Llm::from_env(args.model)?,
    };
    let decider = Decider::for_llm(
        (!args.no_decision_model).then_some(args.decision_model),
        &llm,
    );
    let run = setup::build_run(params, llm, decider, judah, events::Events::none()).await?;
    let requeued = checkpoint::apply(&run, cp);
    tracing::info!(
        run = %run.id,
        requests = run.ledger.len(),
        findings = run.findings.lock().expect("findings poisoned").len(),
        requeued,
        "resuming from the checkpoint"
    );
    drive(run, args.dir).await
}

/// Runs the engagement to the end, reporting and writing artifacts.
async fn drive(run: Arc<run::Run>, out_dir: PathBuf) -> Result<()> {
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
            checkpoint::save(&run, checkpoint::State::Running).await;
            tracing::warn!(
                "to carry on later: david resume {}",
                out_dir.display()
            );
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
