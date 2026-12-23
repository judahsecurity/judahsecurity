//! David: Judah's autonomous, evidence-bound penetration testing agent.
//!
//! A planner reads the exploration graph and dispatches intents; workers each
//! take one intent, test it against in-scope hosts, and write facts and
//! findings back. Findings are confirmed only when their quotes appear in the
//! recorded traffic they cite, and are reported to Judah as they appear.

mod approval;
mod blind;
mod browser;
mod checkpoint;
mod decide;
#[cfg(test)]
mod e2e_tests;
mod engine;
mod events;
mod governor;
mod identities;
mod llm;
mod login;
mod net;
mod openai;
mod panels;
mod planner;
mod preflight;
mod pricing;
mod prompts;
mod prove;
mod race;
mod race_proof;
mod reach;
mod recall;
mod retest;
mod run;
mod sandbox;
mod scheduler;
mod server;
mod setup;
mod signals;
mod specialists;
mod surface;
mod tools;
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
    /// Check that models, sandbox, browser, proxy, test accounts and target
    /// work before a run. Opens the target's first page and nothing else.
    Preflight(Box<PreflightArgs>),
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
struct PreflightArgs {
    /// Host or URL of the authorized target.
    #[arg(long)]
    target: String,
    /// More hosts in scope, such as a single sign-on provider for logins.
    #[arg(long = "scope")]
    scope: Vec<String>,
    #[arg(long, env = "DAVID_OUT", default_value = "david-runs")]
    out: PathBuf,
    /// Allow loopback and private addresses, for lab targets.
    #[arg(long)]
    allow_internal: bool,
    #[command(flatten)]
    services: ServiceArgs,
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
    /// Models to go on with when no other profile answers, in this order:
    /// "openai:MODEL" (key in OPENAI_API_KEY) or "ollama:MODEL" (at
    /// OLLAMA_BASE_URL), separated by commas.
    #[arg(long, env = "DAVID_FALLBACK_MODELS", default_value = "")]
    fallback_models: String,
    #[arg(long, env = "DAVID_DECISION_MODEL", default_value = DEFAULT_DECISION_MODEL)]
    decision_model: String,
    #[arg(long)]
    no_decision_model: bool,
    #[command(flatten)]
    sandbox: SandboxArgs,
    #[command(flatten)]
    proxy: ProxyArgs,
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
    /// State-changing requests the run may send in all.
    #[arg(long, default_value_t = setup::MAX_WRITES)]
    max_writes: usize,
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
    /// "base_url": null, "workspace_id": null, "model": null}, ...]}.
    /// Without it, one profile from ANTHROPIC_API_KEY or `ant auth login`.
    #[arg(long, env = "DAVID_LLM_CONFIG")]
    llm_config: Option<String>,
    /// Models to go on with when no other profile answers, in this order:
    /// "openai:MODEL" (key in OPENAI_API_KEY) or "ollama:MODEL" (at
    /// OLLAMA_BASE_URL), separated by commas.
    #[arg(long, env = "DAVID_FALLBACK_MODELS", default_value = "")]
    fallback_models: String,
    #[command(flatten)]
    sandbox: SandboxArgs,
    #[command(flatten)]
    proxy: ProxyArgs,
    /// JSON file of test accounts for access-control testing:
    /// [{"name": "alice", "headers": {"Authorization": "env:ALICE_TOKEN"},
    ///   "cookies": {"session": "env:ALICE_SESSION"}, "notes": "owns order 1001",
    ///   "markers": ["alice@example.com"]}]. Values may be env:NAME references.
    /// Instead of a session an account may have a "login" (see david/README.md).
    #[arg(long, env = "DAVID_IDENTITIES")]
    identities: Option<String>,
    /// Small model for borderline yes/no decisions (duplicate intents and findings).
    #[arg(long, env = "DAVID_DECISION_MODEL", default_value = DEFAULT_DECISION_MODEL)]
    decision_model: String,
    /// Turn the decision model off; deterministic rules alone decide.
    #[arg(long)]
    no_decision_model: bool,

    #[command(flatten)]
    judah: JudahArgs,
}

#[derive(clap::Args)]
struct ProxyArgs {
    /// Send HTTP requests through this intercepting proxy (Caido), such as
    /// http://caido-assessment:8082, so they can be inspected there.
    #[arg(long, env = "DAVID_PROXY_URL")]
    proxy_url: Option<String>,
    /// PEM file of the CA the proxy signs with.
    #[arg(long, env = "DAVID_PROXY_CA")]
    proxy_ca: Option<String>,
}

impl ProxyArgs {
    fn connect(self) -> Result<Option<net::TrafficProxy>> {
        net::TrafficProxy::optional(self.proxy_url, self.proxy_ca)
    }
}

#[derive(clap::Args)]
struct SandboxArgs {
    /// Judah's probe sandbox relay (probe-egress), such as
    /// http://probe-egress:9000. Enables run_command and browse; without it
    /// workers have HTTP and DNS only.
    #[arg(long, env = "DAVID_SANDBOX_URL")]
    sandbox_url: Option<String>,
    #[arg(long, env = "DAVID_SANDBOX_TOKEN", hide_env_values = true)]
    sandbox_token: Option<String>,
    /// Whether to use the sandbox's browser: true or false.
    #[arg(long, env = "DAVID_SANDBOX_BROWSER", default_value_t = true,
          action = clap::ArgAction::Set)]
    sandbox_browser: bool,
}

impl SandboxArgs {
    fn connect(self) -> Result<Option<sandbox::SandboxClient>> {
        let client = sandbox::SandboxClient::optional(self.sandbox_url, self.sandbox_token)?;
        Ok(client.map(|c| c.with_browser(self.sandbox_browser)))
    }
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
    /// JSON file of the run's test accounts, as for `run`. Findings that need
    /// an account that is not in it are reported as inconclusive.
    #[arg(long, env = "DAVID_IDENTITIES")]
    identities: Option<String>,
    #[command(flatten)]
    sandbox: SandboxArgs,
    #[command(flatten)]
    proxy: ProxyArgs,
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
        Command::Preflight(args) => preflight(*args).await,
        Command::Run(args) => run(*args).await,
        Command::Resume(args) => resume(*args).await,
        Command::Retest(args) => retest(*args).await,
        Command::Serve(args) => {
            let args = *args;
            let llm_config = args.llm_config.filter(|s| !s.trim().is_empty());
            let model = args.model.clone();
            let fallbacks = args.fallback_models.clone();
            // Fail at start, not on the first run, if the model client cannot be built.
            let factory: server::LlmFactory = Arc::new(move || {
                match &llm_config {
                    Some(path) => Llm::from_config(model.clone(), std::path::Path::new(path)),
                    None => Llm::from_env(model.clone()),
                }?
                .with_fallbacks(&fallbacks)
            });
            factory()?;
            let sandbox = args.sandbox.connect()?;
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
                    proxy: args.proxy.connect()?,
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
        proxy,
        identities,
    } = connect(args.services, &out_dir)?;

    let run = setup::build_run(
        setup::RunParams {
            id: run_id,
            target,
            scope: args.scope,
            exclude: args.exclude,
            authorized_by: args.authorized_by,
            goal: args.goal,
            writes: args.writes,
            max_writes: args.max_writes,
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
            sandbox,
            proxy,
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
    let services = connect(args.services, &args.dir)?;
    let (checkpoint, saved) = checkpoint::Checkpoint::open(&args.dir)?;
    let run = setup::resume_run(
        checkpoint,
        saved,
        &args.resumed_by,
        services.sandbox,
        services.proxy,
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
    proxy: Option<net::TrafficProxy>,
    identities: identities::Identities,
}

fn connect(args: ServiceArgs, out_dir: &std::path::Path) -> Result<Services> {
    let judah = connect_judah(args.judah, out_dir)?;
    let llm = match non_empty(args.llm_config) {
        Some(path) => Llm::from_config(args.model, std::path::Path::new(&path))?,
        None => Llm::from_env(args.model)?,
    }
    .with_fallbacks(&args.fallback_models)?;
    Ok(Services {
        llm,
        decider: (!args.no_decision_model).then(|| Decider::new(args.decision_model)),
        judah,
        sandbox: args.sandbox.connect()?,
        proxy: args.proxy.connect()?,
        identities: load_identities(args.identities)?,
    })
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

async fn preflight(args: PreflightArgs) -> Result<()> {
    let target = args.target.trim();
    let url = match target.contains("://") {
        true => target.to_string(),
        false => format!("https://{target}/"),
    };
    let host = url::Url::parse(&url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string));
    let host = host.with_context(|| format!("{target} is not a host or URL"))?;
    let mut hosts = args.scope;
    hosts.push(host);
    let scope = Arc::new(Scope::new(&hosts, &[] as &[String])?);
    // Nothing is reported. Compose sets the address also where no key is needed,
    // because runs from the page report through their own callback.
    let mut services = args.services;
    services.judah.judah_url = None;
    let s = connect(services, &args.out)?;
    let limits = NoiseProfile::Balanced.limits();
    let net = net::Net::new(scope.clone(), args.allow_internal, limits, s.proxy.as_ref())?;
    let report = preflight::check(&preflight::Setting {
        llm: &s.llm,
        decision_model: s.decider.as_ref().map(|d| d.model()),
        net: &net,
        scope: &scope,
        sandbox: s.sandbox.as_ref(),
        proxied: s.proxy.is_some(),
        identities: &s.identities,
        url: &url,
        out: &args.out,
    })
    .await;
    print!("{}", report.text());
    if !report.ready() {
        std::process::exit(1);
    }
    Ok(())
}

async fn retest(args: RetestArgs) -> Result<()> {
    let done = retest::retest(retest::Request {
        dir: args.dir.clone(),
        findings: args.findings,
        by: args.retested_by,
        identities: load_identities(args.identities)?,
        sandbox: args.sandbox.connect()?,
        proxy: args.proxy.connect()?,
        judah: connect_judah(args.judah, &args.dir)?,
        approver: None,
        events: events::Events::none(),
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
