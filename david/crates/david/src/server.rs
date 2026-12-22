//! `david serve`: David as a service that Judah's backend starts runs on.
//!
//! The backend owns users, organizations and the /agent page. It starts a run
//! here with the page's session id as the run id, and David posts the run's
//! events back to the backend's callback endpoint for that session, signed
//! with a per-run token the backend issued. The callback address is this
//! service's own configuration, never taken from a request, so the API cannot
//! be used to make David call arbitrary URLs.
//!
//! Endpoints (all but /healthz need `Authorization: Bearer <service token>`):
//! - `POST /v1/runs` starts a run
//! - `POST /v1/runs/{id}/stop` stops it
//! - `POST /v1/runs/{id}/steer` adds an operator note for the planner
//! - `GET /v1/runs/{id}` reports its status
//! - `GET /healthz`

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use david_core::BudgetLimits;
use david_judah::{JudahClient, JudahConfig};
use serde::Deserialize;
use serde_json::json;

use crate::decide::Decider;
use crate::events::{self, Callback};
use crate::governor::NoiseProfile;
use crate::llm::{Llm, effort_from_str};
use crate::run::{Run, WritePolicy};
use crate::setup::{RunParams, build_run, final_answer, write_policy};

pub type LlmFactory = Arc<dyn Fn() -> Result<Llm> + Send + Sync>;

pub struct ServiceConfig {
    pub token: String,
    /// Base URL of Judah's backend, such as http://backend:8000.
    pub callback_base: String,
    pub out_root: PathBuf,
    pub max_runs: usize,
    pub llm: LlmFactory,
    pub decision_model: Option<String>,
    /// Shortens timings for tests.
    pub planner_debounce: Duration,
    pub sandbox: Option<crate::sandbox::SandboxClient>,
    /// Skill packs for specialist workers.
    pub specialists: Arc<crate::specialists::Specialists>,
}

struct Inner {
    cfg: ServiceConfig,
    http: reqwest::Client,
    runs: Mutex<HashMap<String, Arc<Run>>>,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

#[cfg(test)]
pub fn router(cfg: ServiceConfig) -> Router {
    app(cfg).0
}

/// The service's routes and its state, for resuming runs and shutting down.
pub fn app(cfg: ServiceConfig) -> (Router, AppState) {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("http client");
    let state = AppState(Arc::new(Inner {
        cfg,
        http,
        runs: Mutex::new(HashMap::new()),
    }));
    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/runs", post(start_run))
        .route("/v1/runs/{id}", get(run_status))
        .route("/v1/runs/{id}/stop", post(stop_run))
        .route("/v1/runs/{id}/steer", post(steer_run))
        .route("/v1/runs/{id}/approvals/{approval}", post(answer_approval))
        .route("/v1/retests", post(retest_finding))
        .with_state(state.clone());
    (router, state)
}

pub async fn serve(listen: SocketAddr, cfg: ServiceConfig) -> Result<()> {
    if cfg.token.len() < 24 {
        anyhow::bail!("the service token must be at least 24 characters");
    }
    let (app, state) = app(cfg);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("David service listening on {listen}");
    resume_interrupted(&state).await;
    let on_shutdown = state.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            save_all(&on_shutdown).await;
        })
        .await?;
    Ok(())
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn authorized(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(v) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(tok) = v.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(tok.trim().as_bytes(), state.0.cfg.token.as_bytes())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    let active = state.0.runs.lock().expect("runs poisoned").len();
    Json(json!({ "ok": true, "active_runs": active }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRun {
    /// The /agent page's session id.
    pub run_id: String,
    pub target: String,
    /// In-scope hosts; empty means the target host alone.
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub goal: Option<String>,
    /// Who authorized the run, as the backend records it (user and organization).
    pub authorized_by: String,
    /// "deny" (default), "ask" (each write waits for the /agent page's
    /// answer) or "allow".
    #[serde(default)]
    pub writes: Option<String>,
    /// Autonomy limits: writes in the run, writes per host, DELETE allowed.
    #[serde(default)]
    pub max_writes: Option<u32>,
    #[serde(default)]
    pub max_writes_per_host: Option<u32>,
    #[serde(default)]
    pub allow_delete: bool,
    /// "quiet", "balanced" (default) or "aggressive".
    #[serde(default)]
    pub noise: Option<String>,
    #[serde(default)]
    pub max_workers: Option<usize>,
    #[serde(default)]
    pub run_tokens: Option<u64>,
    /// Token the backend issued for this run's callbacks.
    pub callback_token: String,
    /// Test accounts for access-control testing. Literal values only: env:
    /// references are refused over the network.
    #[serde(default)]
    pub identities: Vec<crate::identities::IdentitySpec>,
}

async fn start_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<StartRun>,
) -> Response {
    if !authorized(&state, &headers) {
        return err(StatusCode::UNAUTHORIZED, "missing or wrong service token");
    }
    if !valid_id(&req.run_id) {
        return err(
            StatusCode::BAD_REQUEST,
            "run_id must be 1-128 letters, digits, - or _",
        );
    }
    if req.callback_token.len() < 16 {
        return err(StatusCode::BAD_REQUEST, "callback_token is too short");
    }
    let writes = match req.writes.as_deref().map(write_policy) {
        None => WritePolicy::Deny,
        Some(Some(w)) => w,
        Some(None) => {
            return err(StatusCode::BAD_REQUEST, "writes must be deny, ask or allow");
        }
    };
    let defaults = crate::run::WriteLimits::default();
    let write_limits = crate::run::WriteLimits {
        max_writes: req.max_writes.unwrap_or(defaults.max_writes).min(1_000),
        max_per_host: req
            .max_writes_per_host
            .unwrap_or(defaults.max_per_host)
            .min(1_000),
        allow_delete: req.allow_delete,
    };
    let noise = match req.noise.as_deref() {
        None | Some("balanced") => NoiseProfile::Balanced,
        Some("quiet") => NoiseProfile::Quiet,
        Some("aggressive") => NoiseProfile::Aggressive,
        Some(_) => {
            return err(
                StatusCode::BAD_REQUEST,
                "noise must be quiet, balanced or aggressive",
            );
        }
    };
    let identities = match crate::identities::Identities::from_specs(req.identities, false) {
        Ok(i) => i,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("identities: {e}")),
    };
    let max_workers = req.max_workers.unwrap_or(2).clamp(1, 8);
    let target = req.target.trim().to_ascii_lowercase();
    let scope = if req.scope.is_empty() {
        vec![target.clone()]
    } else {
        req.scope.clone()
    };

    {
        let runs = state.0.runs.lock().expect("runs poisoned");
        if runs.contains_key(&req.run_id) {
            return err(
                StatusCode::CONFLICT,
                "a run with this id is already in progress",
            );
        }
        if runs.len() >= state.0.cfg.max_runs {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                "the service is running as many runs as it allows",
            );
        }
    }

    let llm = match (state.0.cfg.llm)() {
        Ok(l) => l,
        Err(e) => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("model client: {e:#}"),
            );
        }
    };
    let decider = Decider::for_llm(state.0.cfg.decision_model.clone(), &llm);
    let out_dir = state.0.cfg.out_root.join(&req.run_id);
    let judah = match JudahClient::new(JudahConfig {
        base_url: None,
        api_key: None,
        agent_id: "david-service".into(),
        sink: Some(out_dir.join("reported.jsonl")),
    }) {
        Ok(j) => j,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let callback_url = format!(
        "{}/api/v1/agent/david/callback/{}",
        state.0.cfg.callback_base.trim_end_matches('/'),
        req.run_id
    );
    let callback = Callback {
        url: callback_url.clone(),
        token: req.callback_token.clone(),
    };
    let stream = events::start(callback, state.0.http.clone());

    let params = RunParams {
        id: req.run_id.clone(),
        target,
        scope,
        exclude: req.exclude,
        authorized_by: req.authorized_by,
        goal: req.goal,
        writes,
        noise,
        allow_internal: false,
        max_workers,
        max_planner_rounds: 30,
        planner_debounce: state.0.cfg.planner_debounce,
        lease_wait: Duration::from_secs(30),
        get_cache_ttl: Duration::from_secs(15),
        planner_effort: effort_from_str("high").expect("valid"),
        worker_effort: effort_from_str("high").expect("valid"),
        limits: BudgetLimits {
            run_tokens: req.run_tokens.unwrap_or(BudgetLimits::default().run_tokens),
            ..BudgetLimits::default()
        },
        out_dir,
        sandbox: state.0.cfg.sandbox.clone(),
        identities,
        retest: None,
        specialists: state.0.cfg.specialists.clone(),
        write_limits,
    };
    let run = match build_run(params, llm, decider, judah, stream.events.clone()).await {
        Ok(r) => r,
        Err(e) => {
            stream.finish().await;
            return err(StatusCode::BAD_REQUEST, format!("{e:#}"));
        }
    };

    {
        let mut runs = state.0.runs.lock().expect("runs poisoned");
        if runs.contains_key(&req.run_id) {
            return err(
                StatusCode::CONFLICT,
                "a run with this id is already in progress",
            );
        }
        runs.insert(req.run_id.clone(), run.clone());
    }
    run.saved.lock().expect("saved poisoned").callback = Some(crate::checkpoint::SavedCallback {
        url: callback_url.clone(),
        token: req.callback_token.clone(),
    });
    tracing::info!(run = %run.id, target = %run.target, scope = %run.scope_text, "service run started");

    launch(state, run, stream);

    (
        StatusCode::ACCEPTED,
        Json(json!({ "run_id": req.run_id, "status": "started" })),
    )
        .into_response()
}

/// Drives a service run to the end: stops it if the backend rejects its
/// events, writes its artifacts, sends `done`, and forgets it.
fn launch(state: AppState, run: Arc<Run>, stream: events::Stream) {
    let st = state;
    tokio::spawn(async move {
        // A backend that no longer accepts this run's events stops it.
        let watcher = {
            let (run, rejected, notify) = (
                run.clone(),
                stream.rejected.clone(),
                stream.rejected_notify.clone(),
            );
            tokio::spawn(async move {
                loop {
                    // Register before checking, so a rejection in between is not missed.
                    let n = notify.notified();
                    tokio::pin!(n);
                    n.as_mut().enable();
                    if rejected.load(std::sync::atomic::Ordering::Relaxed) {
                        run.control.request_stop();
                        return;
                    }
                    n.await;
                }
            })
        };
        if let Err(e) = crate::engine::execute(run.clone()).await {
            tracing::error!(run = %run.id, "run failed: {e:#}");
        }
        watcher.abort();
        if let Err(e) = crate::engine::write_artifacts(&run).await {
            tracing::warn!(run = %run.id, "writing artifacts failed: {e:#}");
        }
        let proved = run
            .graph
            .lock()
            .expect("graph poisoned")
            .goal_proved
            .is_some();
        let (usage, total) = {
            let costs = run.llm.costs.lock().expect("costs poisoned");
            let usage: serde_json::Value = costs
                .by_model
                .iter()
                .map(|(m, u)| (m.clone(), json!(u)))
                .collect::<serde_json::Map<_, _>>()
                .into();
            (usage, costs.total_usd())
        };
        run.control.events.emit(json!({
            "type": "done",
            "answer": final_answer(&run),
            "task_complete": proved && !run.control.stopping(),
            "stopped": run.control.stopping(),
            "findings": run.findings.lock().expect("findings poisoned").len(),
            "requests": run.ledger.len(),
            "writes": run.approver.writes_used(),
            "token_usage": usage,
            "cost_usd": total,
        }));
        stream.finish().await;
        st.0.runs.lock().expect("runs poisoned").remove(&run.id);
        tracing::info!(run = %run.id, "service run finished");
    });
}

fn find(state: &AppState, id: &str) -> Option<Arc<Run>> {
    state.0.runs.lock().expect("runs poisoned").get(id).cloned()
}

async fn stop_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&state, &headers) {
        return err(StatusCode::UNAUTHORIZED, "missing or wrong service token");
    }
    match find(&state, &id) {
        Some(run) => {
            run.control.request_stop();
            (
                StatusCode::ACCEPTED,
                Json(json!({ "run_id": id, "status": "stopping" })),
            )
                .into_response()
        }
        None => err(StatusCode::NOT_FOUND, "no such run in progress"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Steer {
    message: String,
}

async fn steer_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Steer>,
) -> Response {
    if !authorized(&state, &headers) {
        return err(StatusCode::UNAUTHORIZED, "missing or wrong service token");
    }
    let msg = body.message.trim();
    if msg.is_empty() || msg.len() > 4_000 {
        return err(StatusCode::BAD_REQUEST, "message must be 1-4000 characters");
    }
    match find(&state, &id) {
        Some(run) => {
            run.control.steer(msg);
            (
                StatusCode::ACCEPTED,
                Json(json!({ "run_id": id, "status": "steered" })),
            )
                .into_response()
        }
        None => err(StatusCode::NOT_FOUND, "no such run in progress"),
    }
}

async fn run_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&state, &headers) {
        return err(StatusCode::UNAUTHORIZED, "missing or wrong service token");
    }
    match find(&state, &id) {
        Some(run) => Json(json!({
            "run_id": id,
            "status": if run.control.stopping() { "stopping" } else { "running" },
            "target": run.target,
            "findings": run.findings.lock().expect("findings poisoned").len(),
            "requests": run.ledger.len(),
            "budget": run.budget.summary(),
        }))
        .into_response(),
        None => err(StatusCode::NOT_FOUND, "no such run in progress"),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRetest {
    pub retest_id: String,
    pub finding: crate::retest::RetestFinding,
    pub authorized_by: String,
    /// "deny" (default) or "allow".
    #[serde(default)]
    pub writes: Option<String>,
    #[serde(default)]
    pub identities: Vec<crate::identities::IdentitySpec>,
    /// Longest the retest may take, 60 to 1800 seconds. Default 900.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Retests one finding and answers with the verdict when it is done, in the
/// backend's validation format. A retest counts toward the run limit and can
/// be stopped like a run (`POST /v1/runs/{retest_id}/stop`).
async fn retest_finding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<StartRetest>,
) -> Response {
    if !authorized(&state, &headers) {
        return err(StatusCode::UNAUTHORIZED, "missing or wrong service token");
    }
    if !valid_id(&req.retest_id) {
        return err(
            StatusCode::BAD_REQUEST,
            "retest_id must be 1-128 letters, digits, - or _",
        );
    }
    let writes = match req.writes.as_deref().map(write_policy) {
        None => WritePolicy::Deny,
        Some(Some(w @ (WritePolicy::Deny | WritePolicy::Allow))) => w,
        _ => return err(StatusCode::BAD_REQUEST, "writes must be deny or allow"),
    };
    let identities = match crate::identities::Identities::from_specs(req.identities, false) {
        Ok(i) => i,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("identities: {e}")),
    };
    {
        let runs = state.0.runs.lock().expect("runs poisoned");
        if runs.contains_key(&req.retest_id) {
            return err(
                StatusCode::CONFLICT,
                "a run with this id is already in progress",
            );
        }
        if runs.len() >= state.0.cfg.max_runs {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                "the service is running as many runs as it allows",
            );
        }
    }
    let params = match crate::setup::retest_params(
        req.retest_id.clone(),
        req.finding,
        req.authorized_by,
        writes,
        identities,
        state.0.cfg.sandbox.clone(),
        false,
        state.0.cfg.out_root.join(&req.retest_id),
    ) {
        Ok(p) => p,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    let llm = match (state.0.cfg.llm)() {
        Ok(l) => l,
        Err(e) => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("model client: {e:#}"),
            );
        }
    };
    let judah = match JudahClient::new(JudahConfig {
        base_url: None,
        api_key: None,
        agent_id: "david-retest".into(),
        sink: None,
    }) {
        Ok(j) => j,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let run = match build_run(params, llm, None, judah, crate::events::Events::none()).await {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    {
        let mut runs = state.0.runs.lock().expect("runs poisoned");
        if runs.contains_key(&req.retest_id) {
            return err(
                StatusCode::CONFLICT,
                "a run with this id is already in progress",
            );
        }
        runs.insert(req.retest_id.clone(), run.clone());
    }
    let limit = Duration::from_secs(req.timeout_secs.unwrap_or(900).clamp(60, 1800));
    let outcome = match tokio::time::timeout(limit, crate::retest::execute(run.clone())).await {
        Ok(o) => o,
        Err(_) => {
            run.control.request_stop();
            crate::retest::Outcome {
                verdict: "inconclusive".into(),
                reason: format!("the retest did not finish within {}s", limit.as_secs()),
                by: "retester".into(),
                request_ids: vec![],
                replays: vec![],
            }
        }
    };
    if let Err(e) = crate::engine::write_artifacts(&run).await {
        tracing::warn!(retest = %run.id, "writing artifacts failed: {e:#}");
    }
    state
        .0
        .runs
        .lock()
        .expect("runs poisoned")
        .remove(&req.retest_id);
    let finding = &run.retest.as_ref().expect("retest run").finding;
    (
        StatusCode::OK,
        Json(crate::retest::to_validation(finding, &outcome, &run)),
    )
        .into_response()
}

/// Ctrl-C, or SIGTERM (what `docker stop` sends).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Saves every active run as unfinished, so the next start resumes it.
pub async fn save_all(state: &AppState) {
    let runs: Vec<Arc<Run>> = state
        .0
        .runs
        .lock()
        .expect("runs poisoned")
        .values()
        .cloned()
        .collect();
    for run in runs {
        crate::checkpoint::save(&run, crate::checkpoint::State::Running).await;
        tracing::info!(run = %run.id, "saved for resuming after the restart");
    }
}

/// Resumes the runs a previous process left unfinished. Returns their ids.
/// A run that cannot be resumed is marked abandoned, and its page is told.
pub async fn resume_interrupted(state: &AppState) -> Vec<String> {
    let mut resumed = Vec::new();
    for (dir, loaded) in crate::checkpoint::unfinished(&state.0.cfg.out_root) {
        let cp = match loaded {
            Ok(cp) => cp,
            Err(e) => {
                tracing::error!("cannot read the checkpoint in {}: {e:#}", dir.display());
                continue;
            }
        };
        let Some(cb) = cp.params.callback.clone() else {
            // Not a service run (a CLI run under the same directory).
            continue;
        };
        let id = cp.params.id.clone();
        if state
            .0
            .runs
            .lock()
            .expect("runs poisoned")
            .contains_key(&id)
        {
            continue;
        }
        match resume_one(state, &dir, cp.clone(), &cb).await {
            Ok(()) => resumed.push(id),
            Err(why) => {
                tracing::warn!(run = %id, "not resuming: {why:#}");
                let stream = events::start(
                    Callback {
                        url: cb.url.clone(),
                        token: cb.token.clone(),
                    },
                    state.0.http.clone(),
                );
                let msg = format!("David restarted and could not resume this run: {why:#}");
                stream.events.thinking("planning", &msg);
                stream.events.emit(json!({
                    "type": "done",
                    "answer": format!("**Interrupted.** {msg}. Start the run again."),
                    "task_complete": false,
                    "stopped": true,
                    "findings": cp.findings.len(),
                    "requests": cp.exchanges.len(),
                }));
                stream.finish().await;
                crate::checkpoint::abandon(&dir, cp).await;
            }
        }
    }
    resumed
}

async fn resume_one(
    state: &AppState,
    dir: &std::path::Path,
    cp: crate::checkpoint::Checkpoint,
    cb: &crate::checkpoint::SavedCallback,
) -> Result<()> {
    if !cp.params.identities.is_empty() {
        anyhow::bail!(
            "it used test accounts ({}), and their sessions are never saved",
            cp.params.identities.join(", ")
        );
    }
    let params = crate::checkpoint::params(
        &cp,
        dir.to_path_buf(),
        state.0.cfg.sandbox.clone(),
        crate::identities::Identities::default(),
        state.0.cfg.specialists.clone(),
    )?;
    let llm = (state.0.cfg.llm)().map_err(|e| anyhow::anyhow!("model client: {e:#}"))?;
    let decider = Decider::for_llm(state.0.cfg.decision_model.clone(), &llm);
    let judah = JudahClient::new(JudahConfig {
        base_url: None,
        api_key: None,
        agent_id: "david-service".into(),
        sink: Some(dir.join("reported.jsonl")),
    })?;
    let stream = events::start(
        Callback {
            url: cb.url.clone(),
            token: cb.token.clone(),
        },
        state.0.http.clone(),
    );
    let run = match build_run(params, llm, decider, judah, stream.events.clone()).await {
        Ok(r) => r,
        Err(e) => {
            stream.finish().await;
            return Err(e);
        }
    };
    let requeued = crate::checkpoint::apply(&run, cp);
    run.control.events.thinking(
        "planning",
        &format!(
            "Resumed after a restart: {} requests and {} findings kept, {requeued} interrupted \
             intent(s) queued again.",
            run.ledger.len(),
            run.findings.lock().expect("findings poisoned").len()
        ),
    );
    state
        .0
        .runs
        .lock()
        .expect("runs poisoned")
        .insert(run.id.clone(), run.clone());
    tracing::info!(run = %run.id, requeued, "service run resumed");
    launch(state.clone(), run, stream);
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalAnswer {
    pub allow: bool,
    /// Who answered, as the backend records them.
    #[serde(default)]
    pub by: Option<String>,
}

/// The /agent page's answer to an approval request.
async fn answer_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, approval)): Path<(String, String)>,
    Json(a): Json<ApprovalAnswer>,
) -> Response {
    if !authorized(&state, &headers) {
        return err(StatusCode::UNAUTHORIZED, "missing or wrong service token");
    }
    let Some(run) = find(&state, &id) else {
        return err(StatusCode::NOT_FOUND, "no such run");
    };
    let by: String =
        a.by.unwrap_or_else(|| "the operator".into())
            .chars()
            .take(120)
            .collect();
    if run.approver.answer(&approval, a.allow, &by) {
        (
            StatusCode::OK,
            Json(json!({ "run_id": id, "approval_id": approval, "allow": a.allow })),
        )
            .into_response()
    } else {
        err(
            StatusCode::NOT_FOUND,
            "no approval with that id is waiting (answered, timed out, or never asked)",
        )
    }
}
