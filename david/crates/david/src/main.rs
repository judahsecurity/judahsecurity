//! David: Judah's autonomous, evidence-bound penetration testing agent.
//!
//! A planner reads the exploration graph and dispatches intents; workers each
//! take one intent, test it against in-scope hosts, and write facts and
//! findings back. Findings are confirmed only when their quotes appear in the
//! recorded traffic they cite, and are reported to Judah as they appear.

mod apidoc;
mod body;
mod browser;
mod bundle;
mod callbacks;
mod checkpoint;
mod code;
mod coverage;
mod cve;
mod decide;
mod diff;
#[cfg(test)]
mod e2e_tests;
mod endpoints;
mod engine;
mod events;
mod extend;
mod filter;
mod forms;
mod governor;
mod graphql;
mod har;
mod hypotheses;
mod identities;
mod jwt;
mod leads;
mod llm;
mod logins;
mod mapper;
mod matrix;
mod mcp;
mod mcp_serve;
mod measure;
mod modes;
mod net;
mod notify;
mod openai;
mod operator;
mod planner;
mod pricing;
mod probe;
mod prompts;
mod prove;
mod race;
mod raw;
mod retest;
mod run;
mod sandbox;
mod scans;
mod scheduler;
mod server;
mod sessions;
mod setup;
mod shell;
mod socket;
mod sources;
mod states;
mod sweep;
mod tools;
mod transcripts;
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
    /// Write a run's recorded requests to a HAR 1.2 file. Sends nothing.
    ExportHar(har::ExportArgs),
    /// Write findings as files others can check, with a script that sends the
    /// proof again. Sends nothing.
    Bundle(bundle::BundleArgs),
    /// Serve saved runs to an MCP client over standard input and output, for
    /// reading only.
    Mcp(mcp_serve::McpArgs),
    /// Read an application's source and print its routes without checks, and the
    /// ways from a request to a dangerous call. Uses no model and no network.
    Source(code::SourceArgs),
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
    /// Do not look up CVE records on the internet.
    #[arg(long, env = "DAVID_NO_CVE_LOOKUP")]
    no_cve_lookup: bool,
    /// JSON file with what you add to David: tools, MCP servers, skills and
    /// notifications. See the README.
    #[arg(long, env = "DAVID_EXTENSIONS")]
    extensions: Option<String>,
    #[command(flatten)]
    callbacks: callbacks::CallbackArgs,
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
    /// standard, coverage (examine every endpoint for what applies to it) or
    /// lab (a target of your own that nobody else uses).
    #[arg(long, value_enum, default_value_t = modes::Mode::Standard)]
    mode: modes::Mode,
    /// A ready-made goal with its objectives. --goal replaces the goal, --objective
    /// adds to the list.
    #[arg(long, value_enum)]
    template: Option<modes::Template>,
    /// Do not look up CVE records on the internet.
    #[arg(long)]
    no_cve_lookup: bool,
    /// Something the run has to settle, such as "can a customer read another
    /// customer's invoice?". It is settled by evidence or with a reason.
    /// Repeat for more.
    #[arg(long = "objective")]
    objectives: Vec<String>,
    /// A rule for this engagement, such as "send no messages to real users".
    /// Every prompt states it; only scope, writes and pacing are enforced by
    /// code. Repeat for more.
    #[arg(long = "constraint")]
    constraints: Vec<String>,

    /// HAR 1.2 file with requests someone made, such as an export from the
    /// browser's developer tools. In-scope ones show the run where to look;
    /// sessions and passwords in them are removed. Repeat for more files.
    #[arg(long = "har")]
    har: Vec<PathBuf>,
    /// OpenAPI or Swagger description, JSON or YAML. Where the API is, if the
    /// file does not say so: https://app.example.com/api/v2=openapi.yaml.
    /// Repeat for more.
    #[arg(long = "api-doc")]
    api_docs: Vec<String>,
    /// Output of nmap (-oX), nuclei (-jsonl), httpx (-json), ffuf (-of json)
    /// or bbot (json). Only what is in scope is taken. Repeat for more.
    #[arg(long = "scan")]
    scans: Vec<PathBuf>,
    /// Folder with the application's source, to choose what to test. It is only
    /// read, and excerpts go to the model provider. Where the application is, if
    /// not at the root of the target: https://app.example.com/shop=DIR.
    #[arg(long = "source")]
    source: Option<String>,
    /// What to compare the source with: a commit, a folder with the older
    /// version, or a patch that led to it.
    #[arg(long = "source-base", requires = "source")]
    source_base: Option<String>,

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

    /// JSON file with what you add to David: tools, MCP servers, skills and
    /// notifications. See the README.
    #[arg(long, env = "DAVID_EXTENSIONS")]
    extensions: Option<String>,

    #[command(flatten)]
    callbacks: callbacks::CallbackArgs,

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
    /// The application's source, if it is no longer where it was.
    #[arg(long = "source")]
    source: Option<String>,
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
        Command::ExportHar(args) => har::export(&args),
        Command::Bundle(args) => bundle::bundle(&args),
        Command::Source(args) => code::print(&args),
        Command::Mcp(args) => {
            mcp_serve::serve(&args, tokio::io::stdin(), tokio::io::stdout()).await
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
                    cve_lookup: !args.no_cve_lookup,
                    extensions: load_extensions(args.extensions).await?,
                    planner_debounce: Duration::from_millis(1500),
                    sandbox,
                    callbacks,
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

    let limits = BudgetLimits {
        run_tokens: args.run_tokens,
        run_turns: args.run_turns,
        intent_tokens: args.intent_tokens,
        intent_turns: args.intent_turns,
        ..BudgetLimits::default()
    };
    // The planner reads before the first worker can start.
    let least = limits.reserve_tokens + limits.intent_tokens / 4 + 50_000;
    if limits.run_tokens < least {
        anyhow::bail!(
            "--run-tokens {} leaves nothing for a worker: give at least {least}, or a smaller --intent-tokens",
            limits.run_tokens
        );
    }

    // A damaged file is reported before anything starts.
    let captures = args
        .har
        .iter()
        .map(|p| har::read(p))
        .collect::<Result<Vec<_>>>()?;
    let docs = args
        .api_docs
        .iter()
        .map(|a| apidoc::read(a))
        .collect::<Result<Vec<_>>>()?;
    let scans = args
        .scans
        .iter()
        .map(|p| scans::read(p))
        .collect::<Result<Vec<_>>>()?;

    let source = args
        .source
        .as_deref()
        .map(|s| code::Given::parse(s, args.source_base))
        .transpose()?;
    let code = code::load(source.clone()).await?;

    let Services {
        llm,
        decider,
        judah,
        sandbox,
        callbacks,
        identities,
        extensions,
    } = connect(args.services, &out_dir).await?;

    let run = setup::build_run(
        setup::RunParams {
            id: run_id,
            target,
            scope: args.scope,
            exclude: args.exclude,
            authorized_by: args.authorized_by,
            goal: args.goal,
            mode: args.mode,
            template: args.template,
            cve_lookup: !args.no_cve_lookup,
            objectives: args.objectives,
            constraints: args.constraints,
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
            limits,
            out_dir: out_dir.clone(),
            sandbox,
            callbacks,
            identities,
            extensions,
            source,
            code: code.clone(),
        },
        llm,
        decider,
        judah,
        events::Events::none(),
    )
    .await?;
    if let Some(c) = &code {
        tracing::info!("source: {}", code::import(&run, c)?);
    }
    for (path, c) in args.har.iter().zip(captures) {
        tracing::info!("{}: {}", path.display(), har::import(&run, c));
    }
    for (name, d) in args.api_docs.iter().zip(&docs) {
        tracing::info!("{name}: {}", apidoc::import(&run, d)?);
    }
    for (path, s) in args.scans.iter().zip(scans) {
        let goal = david_core::ExplorationGraph::GOAL;
        tracing::info!("{}: {}", path.display(), scans::apply(&run, s, goal));
    }
    drive(run).await
}

/// Goes on with a run that was interrupted or stopped. Its scope, write policy
/// and budget are the ones it was started with.
async fn resume(args: ResumeArgs) -> Result<()> {
    let services = connect(args.services, &args.dir).await?;
    let (checkpoint, mut saved) = checkpoint::Checkpoint::open(&args.dir)?;
    let params = &mut saved.state.params;
    if let Some(s) = &args.source {
        let old = params.source.take().unwrap_or_default();
        let mut new = code::Given::parse(s, old.base)?;
        new.at = new.at.or(old.at);
        params.source = Some(new);
    }
    params.code = code::load(params.source.clone()).await.context(
        "the run was given the application's source; if it is elsewhere now, say where with --source",
    )?;
    let run = setup::resume_run(
        checkpoint,
        saved,
        &args.resumed_by,
        services.sandbox,
        services.callbacks,
        services.identities,
        services.extensions,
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
    identities: identities::Identities,
    extensions: Arc<extend::Extensions>,
}

async fn load_extensions(path: Option<String>) -> Result<Arc<extend::Extensions>> {
    match non_empty(path) {
        Some(p) => extend::Extensions::load(std::path::Path::new(&p)).await,
        None => Ok(Default::default()),
    }
}

async fn connect(args: ServiceArgs, out_dir: &std::path::Path) -> Result<Services> {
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
        identities: load_identities(args.identities)?,
        extensions: load_extensions(args.extensions).await?,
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

async fn retest(args: RetestArgs) -> Result<()> {
    let done = retest::retest(retest::Request {
        dir: args.dir.clone(),
        findings: args.findings,
        by: args.retested_by,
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
