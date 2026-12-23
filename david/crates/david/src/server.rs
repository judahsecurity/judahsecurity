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
//! - `POST /v1/runs/{id}/resume` goes on with a run that was cut off or stopped
//! - `POST /v1/runs/{id}/stop` stops it
//! - `POST /v1/runs/{id}/steer` adds an operator note for the planner
//! - `GET /v1/runs/{id}` reports its status, from the saved state if it is not
//!   in progress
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

use crate::approval::{Answer, Approver};
use crate::checkpoint::{self, Checkpoint, Status};
use crate::decide::Decider;
use crate::events::{self, Callback};
use crate::governor::NoiseProfile;
use crate::llm::{Llm, effort_from_str};
use crate::run::{Run, WritePolicy};
use crate::setup::{self, RunParams, build_run, final_answer, write_policy};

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
    pub proxy: Option<crate::net::TrafficProxy>,
}

struct Inner {
    cfg: ServiceConfig,
    http: reqwest::Client,
    runs: Mutex<HashMap<String, Arc<Run>>>,
    retests: Mutex<HashMap<String, Retesting>>,
}

/// A retest in progress of a saved run.
struct Retesting {
    approver: Arc<Approver>,
    task: tokio::task::AbortHandle,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

pub fn router(cfg: ServiceConfig) -> Router {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("http client");
    let state = AppState(Arc::new(Inner {
        cfg,
        http,
        runs: Mutex::new(HashMap::new()),
        retests: Mutex::new(HashMap::new()),
    }));
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/runs", post(start_run))
        .route("/v1/runs/{id}", get(run_status))
        .route("/v1/runs/{id}/resume", post(resume_run))
        .route("/v1/runs/{id}/stop", post(stop_run))
        .route("/v1/runs/{id}/steer", post(steer_run))
        .route("/v1/runs/{id}/approve", post(approve))
        .route("/v1/runs/{id}/retest", post(retest_run))
        .with_state(state)
}

pub async fn serve(listen: SocketAddr, cfg: ServiceConfig) -> Result<()> {
    if cfg.token.len() < 24 {
        anyhow::bail!("the service token must be at least 24 characters");
    }
    let app = router(cfg);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("David service listening on {listen}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// Resolves on Ctrl-C, or on SIGTERM as `docker stop` sends it. Runs in
/// progress are saved as they go, so nothing else has to happen first.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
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
    /// "deny" (default), "ask" (each request waits for `approve`) or "allow".
    #[serde(default)]
    pub writes: Option<String>,
    /// "quiet", "balanced" (default) or "aggressive".
    #[serde(default)]
    pub noise: Option<String>,
    #[serde(default)]
    pub max_writes: Option<usize>,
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
        Some(None) => return err(StatusCode::BAD_REQUEST, "writes must be deny, ask or allow"),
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

    if let Some(refusal) = refuse_to_begin(&state, &req.run_id) {
        return refusal;
    }
    let parts = match parts(&state, &req.run_id, &req.callback_token) {
        Ok(p) => p,
        Err(refusal) => return *refusal,
    };

    let params = RunParams {
        id: req.run_id.clone(),
        target,
        scope,
        exclude: req.exclude,
        authorized_by: req.authorized_by,
        goal: req.goal,
        writes,
        max_writes: req.max_writes.unwrap_or(setup::MAX_WRITES),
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
        out_dir: parts.out_dir,
        sandbox: state.0.cfg.sandbox.clone(),
        proxy: state.0.cfg.proxy.clone(),
        identities,
    };
    let events = parts.stream.events.clone();
    match build_run(params, parts.llm, parts.decider, parts.judah, events).await {
        Ok(run) => launch(&state, run, parts.stream, "started"),
        Err(e) => {
            parts.stream.finish().await;
            err(StatusCode::BAD_REQUEST, format!("{e:#}"))
        }
    }
}

/// Why no run with this id may begin now, if so.
fn refuse_to_begin(state: &AppState, id: &str) -> Option<Response> {
    let runs = state.0.runs.lock().expect("runs poisoned");
    let retests = state.0.retests.lock().expect("retests poisoned");
    if runs.contains_key(id) || retests.contains_key(id) {
        return Some(err(
            StatusCode::CONFLICT,
            "a run with this id is already in progress",
        ));
    }
    (runs.len() + retests.len() >= state.0.cfg.max_runs).then(|| {
        err(
            StatusCode::TOO_MANY_REQUESTS,
            "the service is running as many runs as it allows",
        )
    })
}

/// What a new and a resumed run both need from the service.
struct Parts {
    out_dir: PathBuf,
    llm: Llm,
    decider: Option<Decider>,
    judah: JudahClient,
    stream: events::Stream,
}

fn parts(state: &AppState, id: &str, callback_token: &str) -> Result<Parts, Box<Response>> {
    let llm = (state.0.cfg.llm)().map_err(|e| {
        Box::new(err(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("model client: {e:#}"),
        ))
    })?;
    let out_dir = state.0.cfg.out_root.join(id);
    let judah = JudahClient::new(JudahConfig {
        base_url: None,
        api_key: None,
        agent_id: "david-service".into(),
        sink: Some(out_dir.join("reported.jsonl")),
    })
    .map_err(|e| Box::new(err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())))?;
    let callback = Callback {
        url: format!(
            "{}/api/v1/agent/david/callback/{id}",
            state.0.cfg.callback_base.trim_end_matches('/'),
        ),
        token: callback_token.to_string(),
    };
    Ok(Parts {
        out_dir,
        llm,
        decider: state.0.cfg.decision_model.clone().map(Decider::new),
        judah,
        stream: events::start(callback, state.0.http.clone()),
    })
}

/// Registers the run and drives it to its end in the background.
fn launch(state: &AppState, run: Arc<Run>, stream: events::Stream, how: &str) -> Response {
    let run_id = run.id.clone();
    {
        let mut runs = state.0.runs.lock().expect("runs poisoned");
        if runs.contains_key(&run_id) {
            return err(
                StatusCode::CONFLICT,
                "a run with this id is already in progress",
            );
        }
        runs.insert(run_id.clone(), run.clone());
    }
    tracing::info!(run = %run.id, target = %run.target, scope = %run.scope_text, "service run {how}");

    let st = state.clone();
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
        let done = json!({
            "type": "done",
            "answer": final_answer(&run),
            "task_complete": proved && !run.control.stopping(),
            "stopped": run.control.stopping(),
            "findings": run.findings.lock().expect("findings poisoned").len(),
            "requests": run.ledger.len(),
            "token_usage": usage,
            "cost_usd": total,
        });
        if let Some(cp) = &run.checkpoint {
            cp.progress.lock().expect("progress poisoned").done = Some(done.clone());
        }
        // Saved before it is sent, in case the backend is away, and again
        // after, when it is known which findings the backend accepted.
        checkpoint::save(&run).await;
        run.control.events.emit(done);
        stream.finish().await;
        checkpoint::save(&run).await;
        st.0.runs.lock().expect("runs poisoned").remove(&run.id);
        tracing::info!(run = %run.id, "service run finished");
    });

    (
        StatusCode::ACCEPTED,
        Json(json!({ "run_id": run_id, "status": how })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumeRun {
    /// Who asked for it, as the backend records it.
    resumed_by: String,
    /// A new token for this part of the run's callbacks.
    callback_token: String,
    /// The run's test accounts again, as when it was started.
    #[serde(default)]
    identities: Vec<crate::identities::IdentitySpec>,
}

/// Goes on with a saved run. Target, scope, write policy and budget come from
/// the saved run and cannot be changed here.
async fn resume_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ResumeRun>,
) -> Response {
    if !authorized(&state, &headers) {
        return err(StatusCode::UNAUTHORIZED, "missing or wrong service token");
    }
    if !valid_id(&id) {
        return err(StatusCode::NOT_FOUND, "no such run");
    }
    if req.callback_token.len() < 16 {
        return err(StatusCode::BAD_REQUEST, "callback_token is too short");
    }
    let identities = match crate::identities::Identities::from_specs(req.identities, false) {
        Ok(i) => i,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("identities: {e}")),
    };
    if let Some(refusal) = refuse_to_begin(&state, &id) {
        return refusal;
    }
    let dir = state.0.cfg.out_root.join(&id);
    match read_saved(&dir).await {
        Ok(None) => return err(StatusCode::NOT_FOUND, "no such run"),
        Ok(Some(s)) if s.progress.status == Status::Finished => {
            return err(StatusCode::CONFLICT, "the run already finished");
        }
        Ok(Some(s)) if s.params.allow_internal => {
            return err(
                StatusCode::CONFLICT,
                "the run was started from the command line; resume it there",
            );
        }
        Ok(Some(_)) => {}
        Err(e) => return err(StatusCode::CONFLICT, format!("{e:#}")),
    }
    let opened = tokio::task::spawn_blocking(move || Checkpoint::open(&dir)).await;
    let (checkpoint, saved) = match opened {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return err(StatusCode::CONFLICT, format!("{e:#}")),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let parts = match parts(&state, &id, &req.callback_token) {
        Ok(p) => p,
        Err(refusal) => return *refusal,
    };
    let run = setup::resume_run(
        checkpoint,
        saved,
        &req.resumed_by,
        state.0.cfg.sandbox.clone(),
        state.0.cfg.proxy.clone(),
        identities,
        parts.llm,
        parts.decider,
        parts.judah,
        parts.stream.events.clone(),
    );
    match run {
        Ok(run) => launch(&state, run, parts.stream, "resumed"),
        Err(e) => {
            parts.stream.finish().await;
            err(StatusCode::CONFLICT, format!("{e:#}"))
        }
    }
}

async fn read_saved(dir: &std::path::Path) -> Result<Option<checkpoint::State>> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || checkpoint::peek(&dir)).await?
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
        None => {
            let stopped = state
                .0
                .retests
                .lock()
                .expect("retests poisoned")
                .remove(&id);
            match stopped {
                Some(r) => {
                    r.task.abort();
                    let said = json!({ "run_id": id, "status": "stopped" });
                    (StatusCode::ACCEPTED, Json(said)).into_response()
                }
                None => err(StatusCode::NOT_FOUND, "no such run in progress"),
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approve {
    /// Number of the question, from its `approval_request`.
    approval: u64,
    allow: bool,
    /// Allow the rest of the run's requests too.
    #[serde(default)]
    all: bool,
    by: String,
}

/// The operator's answer to a state-changing request in `ask` mode.
async fn approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<Approve>,
) -> Response {
    if !authorized(&state, &headers) {
        return err(StatusCode::UNAUTHORIZED, "missing or wrong service token");
    }
    if req.by.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "who answered must be recorded");
    }
    let answer = Answer {
        allow: req.allow,
        all: req.all,
        by: req.by,
    };
    let taken = match find(&state, &id) {
        Some(run) => run.approver.answer(req.approval, answer),
        None => {
            let retests = state.0.retests.lock().expect("retests poisoned");
            match retests.get(&id) {
                Some(r) => r.approver.answer(req.approval, answer),
                None => return err(StatusCode::NOT_FOUND, "no such run in progress"),
            }
        }
    };
    if !taken {
        return err(StatusCode::CONFLICT, "that question is no longer open");
    }
    let said = json!({ "run_id": id, "status": "answered" });
    (StatusCode::ACCEPTED, Json(said)).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetestRun {
    retested_by: String,
    callback_token: String,
    /// Such as `n4`; empty means every finding.
    #[serde(default)]
    findings: Vec<String>,
    #[serde(default)]
    identities: Vec<crate::identities::IdentitySpec>,
}

/// Sends a saved run's proofs again, under the run's own scope and write
/// policy. Reports like a run: events, then `done`.
async fn retest_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RetestRun>,
) -> Response {
    if !authorized(&state, &headers) {
        return err(StatusCode::UNAUTHORIZED, "missing or wrong service token");
    }
    if !valid_id(&id) {
        return err(StatusCode::NOT_FOUND, "no such run");
    }
    if req.callback_token.len() < 16 {
        return err(StatusCode::BAD_REQUEST, "callback_token is too short");
    }
    let identities = match crate::identities::Identities::from_specs(req.identities, false) {
        Ok(i) => i,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("identities: {e}")),
    };
    if let Some(refusal) = refuse_to_begin(&state, &id) {
        return refusal;
    }
    let dir = state.0.cfg.out_root.join(&id);
    let writes = match read_saved(&dir).await {
        Ok(None) => return err(StatusCode::NOT_FOUND, "no such run"),
        Ok(Some(s)) if s.params.allow_internal => {
            return err(
                StatusCode::CONFLICT,
                "the run was started from the command line; retest it there",
            );
        }
        Ok(Some(s)) if s.findings.is_empty() => {
            return err(StatusCode::CONFLICT, "the run has no findings to retest");
        }
        Ok(Some(s)) => s.params.writes,
        Err(e) => return err(StatusCode::CONFLICT, format!("{e:#}")),
    };
    let parts = match parts(&state, &id, &req.callback_token) {
        Ok(p) => p,
        Err(refusal) => return *refusal,
    };
    let events = parts.stream.events.clone();
    let approver = Arc::new(Approver::new(writes, events.clone(), Vec::new()));
    let request = crate::retest::Request {
        dir,
        findings: req.findings,
        by: req.retested_by,
        identities,
        sandbox: state.0.cfg.sandbox.clone(),
        proxy: state.0.cfg.proxy.clone(),
        judah: parts.judah,
        approver: Some(approver.clone()),
        events: events.clone(),
    };
    // Held until the retest is listed, so that it cannot end before.
    let mut retests = state.0.retests.lock().expect("retests poisoned");
    if retests.contains_key(&id) {
        return err(
            StatusCode::CONFLICT,
            "a run with this id is already in progress",
        );
    }
    let (st, run_id, stream) = (state.clone(), id.clone(), parts.stream);
    let task = tokio::spawn(async move {
        let result = crate::retest::retest(request).await;
        let answer = match &result {
            Ok(done) => crate::retest::answer(done),
            Err(e) => format!("The retest failed: {e:#}"),
        };
        events.emit(json!({
            "type": "done", "answer": answer, "task_complete": result.is_ok(),
            "stopped": false, "findings": result.map_or(0, |d| d.len()), "retest": true,
        }));
        stream.finish().await;
        let mut retests = st.0.retests.lock().expect("retests poisoned");
        retests.remove(&run_id);
    });
    let task = task.abort_handle();
    retests.insert(id.clone(), Retesting { approver, task });
    let said = json!({ "run_id": id, "status": "retesting" });
    (StatusCode::ACCEPTED, Json(said)).into_response()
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
            checkpoint::save(&run).await;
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
        None => saved_status(&state, &id).await,
    }
}

/// Status of a run that is not in progress here. One saved as running was cut
/// off: the service or its host went down.
async fn saved_status(state: &AppState, id: &str) -> Response {
    if !valid_id(id) {
        return err(StatusCode::NOT_FOUND, "no such run");
    }
    if (state.0.retests.lock().expect("retests poisoned")).contains_key(id) {
        return Json(json!({ "run_id": id, "status": "retesting" })).into_response();
    }
    match read_saved(&state.0.cfg.out_root.join(id)).await {
        Ok(Some(s)) => {
            let status = match s.progress.status {
                Status::Running => "interrupted",
                Status::Stopped => "stopped",
                Status::Failed => "failed",
                Status::Finished => "finished",
            };
            Json(json!({
                "run_id": id,
                "status": status,
                "resumable": s.progress.status != Status::Finished,
                "target": s.params.target,
                "findings": s.findings.len(),
                "saved_at": s.saved_at,
                "identities": s.identities,
                "resumes": s.progress.resumes.len(),
                "done": s.progress.done,
            }))
            .into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "no such run"),
        Err(e) => err(StatusCode::CONFLICT, format!("{e:#}")),
    }
}
