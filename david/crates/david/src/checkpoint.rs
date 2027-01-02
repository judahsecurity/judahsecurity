//! Saved progress, so a run survives a restart.
//!
//! A run's directory holds everything needed to pick it up again:
//!
//! - `state.json`: the run's parameters, graph, findings, budget, cost, write
//!   locks and operator notes. Replaced as a whole.
//! - `traffic.jsonl`: every exchange, appended as it is recorded.
//! - `workers/n<intent>.json`: the conversation of each running worker. Replaced
//!   as a whole.
//! - `transcripts/n<intent>.json`: the conversation of a worker that ended, for
//!   searching.
//! - `run.lock`: locked while a process is running the run.
//!
//! **Order.** A crash can fall between any two writes, so they are ordered to
//! leave something usable each time. Traffic is flushed before the state that
//! cites it. A worker's conversation is saved once with the model's tool calls
//! *before* they run, and again with their results after the state is saved.
//! If the first is found without the second, the calls may or may not have
//! taken effect. They are never run again on their own: the model is told what
//! was recorded and decides (see `worker::interrupted_results`).
//!
//! The files hold target data and session tokens, like the traffic log always
//! did, so they are readable by David's user only. The backend's callback
//! token, model keys and test accounts' session values are never written.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anthropic::types::beta::messages::BetaMessageParam;
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use david_core::evidence::Journal;
use david_core::{Exchange, ExplorationGraph, Finding, LoopGuard, MutationLeases, NodeId};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::pricing::CostLedger;
use crate::run::Run;
use crate::setup::RunParams;

const VERSION: u32 = 1;
const STATE: &str = "state.json";
const TRAFFIC: &str = "traffic.jsonl";
pub const WORKERS: &str = "workers";
/// Conversations of workers that ended.
pub const TRANSCRIPTS: &str = "transcripts";
const LOCK: &str = "run.lock";
/// How long a resume waits for the last writes of the run's previous owner.
const LOCK_WAIT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// In progress, or cut off if no process holds the run.
    Running,
    /// The operator stopped it, or the backend no longer accepted its events.
    Stopped,
    /// Planning gave up because the model kept failing.
    Failed,
    Finished,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Resume {
    pub at: DateTime<Utc>,
    pub by: String,
}

/// The parts of the state only the checkpoint keeps track of.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Progress {
    pub status: Status,
    pub planner_rounds: u32,
    pub resumes: Vec<Resume>,
    /// Service mode: the `done` event, for a backend that missed it.
    pub done: Option<Value>,
}

impl Progress {
    pub fn new() -> Self {
        Self {
            status: Status::Running,
            planner_rounds: 0,
            resumes: Vec::new(),
            done: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct State {
    version: u32,
    pub saved_at: DateTime<Utc>,
    pub params: RunParams,
    pub boundary_nonce: String,
    pub sandbox_nonce: String,
    pub progress: Progress,
    pub graph: ExplorationGraph,
    #[serde(default)]
    pub endpoints: crate::endpoints::EndpointMap,
    pub findings: Vec<Finding>,
    /// Findings that Judah has not accepted yet.
    pub unsent: Vec<NodeId>,
    pub tokens_used: u64,
    pub turns_used: u64,
    pub costs: CostLedger,
    pub leases: MutationLeases,
    pub steering: Vec<String>,
    #[serde(default)]
    pub questions: Vec<crate::operator::Question>,
    /// Names of the run's test accounts. Their session values are not saved.
    pub identities: Vec<String>,
    /// Accounts the run logged into itself. The traffic log next to this file
    /// holds the same sessions, in the login responses.
    #[serde(default)]
    pub saved_identities: Vec<crate::identities::SavedIdentity>,
    /// Exchanges recorded when this was saved; the log has at least as many.
    requests: usize,
}

/// A tool call the model made whose result was not saved yet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingCall {
    pub id: String,
    pub name: String,
}

/// One worker's conversation between two turns.
#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerState {
    pub messages: Vec<BetaMessageParam>,
    pub guard: LoopGuard,
    pub turn: u64,
    pub spent: u64,
    /// Calls at the end of `messages` that were about to run.
    pub pending: Vec<PendingCall>,
    /// Sizes of the ledger, graph and dead ends before `pending` ran, to tell
    /// what those calls recorded.
    pub requests_before: usize,
    pub nodes_before: usize,
    pub dead_ends_before: usize,
}

/// Everything read back from a run's directory.
pub struct Saved {
    pub state: State,
    pub exchanges: Vec<Exchange>,
}

pub struct Checkpoint {
    dir: PathBuf,
    params: RunParams,
    pub progress: Mutex<Progress>,
    traffic: Arc<Mutex<File>>,
    /// Set once a write failed. What is on disk then stays as it was, which is
    /// an earlier but consistent point to resume from.
    broken: Arc<AtomicBool>,
    /// Makes saves happen one at a time, each with the newest state.
    saving: Mutex<()>,
    /// Workers to restart when the engine starts.
    pub interrupted: Mutex<Vec<(NodeId, Option<WorkerState>)>>,
    _lock: File,
}

fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

/// Replaces `path` so a reader sees the old or the new content, never a part.
pub fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = private(OpenOptions::new().create(true).write(true).truncate(true))
        .open(&tmp)
        .with_context(|| format!("opening {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))
}

fn try_lock(dir: &Path) -> Result<File> {
    let f = private(OpenOptions::new().create(true).write(true).truncate(false))
        .open(dir.join(LOCK))
        .with_context(|| format!("opening the lock in {}", dir.display()))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => bail!("the run is still in progress"),
        Err(std::fs::TryLockError::Error(e)) => Err(e).context("locking the run"),
    }
}

/// A process that was just killed may hold the lock for a moment longer.
fn wait_for_lock(dir: &Path) -> Result<File> {
    let started = std::time::Instant::now();
    loop {
        match try_lock(dir) {
            Ok(l) => return Ok(l),
            Err(e) if started.elapsed() >= LOCK_WAIT => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// A saved run held for a retest. Nothing but its findings is changed, so an
/// interrupted run can still be resumed afterwards.
pub struct Held {
    pub state: State,
    pub exchanges: Vec<Exchange>,
    dir: PathBuf,
    _lock: File,
}

impl Held {
    pub fn open(dir: &Path) -> Result<Self> {
        if !dir.join(STATE).exists() {
            bail!("there is no saved run in {}", dir.display());
        }
        let lock = wait_for_lock(dir)?;
        let state = peek(dir)?.context("there is no saved run here")?;
        let mut traffic = private(OpenOptions::new().read(true).append(true))
            .open(dir.join(TRAFFIC))
            .context("opening the traffic log")?;
        Ok(Self {
            state,
            exchanges: read_traffic(&mut traffic)?,
            dir: dir.to_path_buf(),
            _lock: lock,
        })
    }

    pub fn save(&self) -> Result<()> {
        replace(&self.dir.join(STATE), &serde_json::to_vec(&self.state)?)
    }

    /// Writes another file of the run, readable by its owner only.
    pub fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        replace(&self.dir.join(name), bytes)
    }
}

fn worker_path(dir: &Path, intent: NodeId) -> PathBuf {
    dir.join(WORKERS).join(format!("n{intent}.json"))
}

/// Reads the traffic log. A last line cut short by a crash is removed; it was
/// never shown to the model. Damage anywhere else is an error.
fn read_traffic(file: &mut File) -> Result<Vec<Exchange>> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
    if complete < bytes.len() {
        file.set_len(complete as u64)?;
    }
    file.seek(SeekFrom::End(0))?;
    parse_traffic(&bytes[..complete])
}

/// The traffic of a run that may still be going on, read and not touched.
pub fn traffic(dir: &Path) -> Result<Vec<Exchange>> {
    let path = dir.join(TRAFFIC);
    let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
    parse_traffic(&bytes[..complete])
}

fn parse_traffic(bytes: &[u8]) -> Result<Vec<Exchange>> {
    let mut out: Vec<Exchange> = Vec::new();
    for (n, line) in bytes.split(|b| *b == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let ex: Exchange = serde_json::from_slice(line)
            .with_context(|| format!("{TRAFFIC} line {} is damaged", n + 1))?;
        if ex.id != format!("r{}", out.len() + 1) {
            bail!("{TRAFFIC} line {} is out of order", n + 1);
        }
        out.push(ex);
    }
    Ok(out)
}

/// Reads a run's saved state without taking the run over.
pub fn peek(dir: &Path) -> Result<Option<State>> {
    let path = dir.join(STATE);
    if !path.exists() {
        return Ok(None);
    }
    let state: State = read_json(&path)?;
    if state.version != VERSION {
        bail!(
            "the run was saved in format {}, this version reads {VERSION}",
            state.version
        );
    }
    Ok(Some(state))
}

impl Checkpoint {
    /// Prepares `params.out_dir` for a new run. A directory left by an earlier
    /// run with the same id is kept under a numbered name.
    pub fn create(params: &RunParams) -> Result<Self> {
        let dir = &params.out_dir;
        if dir.join(STATE).exists() || dir.join(TRAFFIC).exists() {
            let _held = try_lock(dir)?;
            let name = dir
                .file_name()
                .context("the run directory has no name")?
                .to_string_lossy();
            let old = (1..)
                .map(|n| dir.with_file_name(format!("{name}.{n}")))
                .find(|p| !p.exists())
                .expect("some number is free");
            std::fs::rename(dir, &old)
                .with_context(|| format!("moving the earlier run to {}", old.display()))?;
        }
        std::fs::create_dir_all(dir.join(WORKERS))
            .with_context(|| format!("creating {}", dir.display()))?;
        let lock = try_lock(dir)?;
        let traffic = private(OpenOptions::new().create_new(true).append(true))
            .open(dir.join(TRAFFIC))
            .context("creating the traffic log")?;
        Ok(Self::with(params, Progress::new(), traffic, lock))
    }

    /// Takes over an interrupted run.
    pub fn open(dir: &Path) -> Result<(Self, Saved)> {
        let lock = wait_for_lock(dir)?;
        let mut state = peek(dir)?.context("there is no saved run here")?;
        if state.progress.status == Status::Finished {
            bail!("the run already finished");
        }
        state.params.out_dir = dir.to_path_buf();
        let mut traffic = private(OpenOptions::new().read(true).append(true))
            .open(dir.join(TRAFFIC))
            .context("opening the traffic log")?;
        let exchanges = read_traffic(&mut traffic)?;
        if exchanges.len() < state.requests {
            bail!(
                "{TRAFFIC} has {} requests but the run had recorded {}",
                exchanges.len(),
                state.requests
            );
        }
        state.progress.status = Status::Running;
        state.progress.done = None;
        let cp = Self::with(&state.params, state.progress.clone(), traffic, lock);
        let running = state
            .graph
            .nodes
            .iter()
            .filter(|n| n.status == Some(david_core::IntentStatus::Running));
        *cp.interrupted.lock().expect("interrupted poisoned") = running
            .map(|n| {
                let path = worker_path(dir, n.id);
                let saved = path.exists().then(|| read_json::<WorkerState>(&path));
                let saved = saved.and_then(|r| {
                    r.inspect_err(|e| tracing::warn!("worker n{} starts over: {e:#}", n.id))
                        .ok()
                });
                (n.id, saved)
            })
            .collect();
        Ok((cp, Saved { state, exchanges }))
    }

    fn with(params: &RunParams, progress: Progress, traffic: File, lock: File) -> Self {
        Self {
            dir: params.out_dir.clone(),
            params: params.clone(),
            progress: Mutex::new(progress),
            traffic: Arc::new(Mutex::new(traffic)),
            broken: Arc::new(AtomicBool::new(false)),
            saving: Mutex::new(()),
            interrupted: Mutex::new(Vec::new()),
            _lock: lock,
        }
    }

    /// Appends exchanges to the traffic log as the ledger records them.
    pub fn journal(&self) -> Journal {
        let (file, broken) = (self.traffic.clone(), self.broken.clone());
        Box::new(move |ex| {
            if broken.load(Ordering::Relaxed) {
                return;
            }
            let written = serde_json::to_vec(ex)
                .map_err(std::io::Error::from)
                .and_then(|mut line| {
                    line.push(b'\n');
                    file.lock().expect("traffic poisoned").write_all(&line)
                });
            if let Err(e) = written {
                tracing::error!("writing the traffic log failed: {e}");
                broken.store(true, Ordering::Relaxed);
            }
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether every exchange so far is in the traffic log.
    pub fn intact(&self) -> bool {
        !self.broken.load(Ordering::Relaxed)
    }

    pub fn set_rounds(&self, rounds: u32) {
        self.progress
            .lock()
            .expect("progress poisoned")
            .planner_rounds = rounds;
    }

    pub fn set_status(&self, status: Status) {
        self.progress.lock().expect("progress poisoned").status = status;
    }

    fn write_state(&self, run: &Run) -> Result<()> {
        let _one = self.saving.lock().expect("saving poisoned");
        // The graph is copied before the traffic is flushed, so every request
        // it cites is in the flushed part.
        let graph = run.graph.lock().expect("graph poisoned").clone();
        let findings = run.findings.lock().expect("findings poisoned").clone();
        let mut unsent = run.control.events.unaccepted_findings();
        unsent.extend(
            run.outbox
                .lock()
                .expect("outbox poisoned")
                .iter()
                .map(|f| f.node),
        );
        unsent.sort_unstable();
        unsent.dedup();
        // Copied here, not in the literal below, which would hold each lock
        // until the whole state is built.
        let endpoints = run.endpoints.lock().expect("endpoints poisoned").clone();
        let steering = run
            .control
            .steering
            .lock()
            .expect("steering poisoned")
            .clone();
        let questions = run
            .control
            .questions
            .lock()
            .expect("questions poisoned")
            .clone();
        let requests = run.ledger.len();
        self.traffic
            .lock()
            .expect("traffic poisoned")
            .sync_data()
            .context("flushing the traffic log")?;
        let state = State {
            version: VERSION,
            saved_at: Utc::now(),
            params: self.params.clone(),
            boundary_nonce: run.boundary.nonce().to_string(),
            sandbox_nonce: run.sandbox_nonce.clone(),
            progress: self.progress.lock().expect("progress poisoned").clone(),
            graph,
            endpoints,
            findings,
            unsent,
            tokens_used: run.budget.tokens_used(),
            turns_used: run.budget.turns_used(),
            costs: run.llm.costs.lock().expect("costs poisoned").clone(),
            leases: run.leases.lock().expect("leases poisoned").clone(),
            steering,
            questions,
            identities: run.identities.configured(),
            saved_identities: run.identities.saved(),
            requests,
        };
        replace(&self.dir.join(STATE), &serde_json::to_vec(&state)?)
    }
}

/// Runs a blocking write off the async threads. After a failure the run goes
/// on, but nothing more is saved.
async fn write(run: &Arc<Run>, f: impl FnOnce(&Run, &Checkpoint) -> Result<()> + Send + 'static) {
    let r = run.clone();
    let task = tokio::task::spawn_blocking(move || {
        let Some(cp) = r.checkpoint.as_ref().filter(|c| c.intact()) else {
            return;
        };
        if let Err(e) = f(&r, cp) {
            cp.broken.store(true, Ordering::Relaxed);
            tracing::error!("saving the run failed: {e:#}");
            r.control.events.thinking(
                "planning",
                "Saving this run's progress failed. It goes on, but after a restart it can only \
                 be resumed from an earlier point.",
            );
        }
    });
    if let Err(e) = task.await {
        tracing::error!("saving the run failed: {e}");
    }
}

/// Saves everything but the worker conversations.
pub async fn save(run: &Arc<Run>) {
    write(run, |run, cp| cp.write_state(run)).await;
}

/// Saves a worker's conversation.
pub async fn save_worker(run: &Arc<Run>, intent: NodeId, worker: WorkerState) {
    write(run, move |_, cp| {
        replace(&worker_path(&cp.dir, intent), &serde_json::to_vec(&worker)?)
    })
    .await;
}

/// Puts away the conversation of a worker whose outcome is saved: it is not
/// resumed any more, only searched.
pub async fn retire_worker(run: &Arc<Run>, intent: NodeId) {
    write(run, move |_, cp| {
        let done = cp.dir.join(TRANSCRIPTS);
        std::fs::create_dir_all(&done)?;
        match std::fs::rename(
            worker_path(&cp.dir, intent),
            done.join(format!("n{intent}.json")),
        ) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(id: &str) -> String {
        let ex = Exchange {
            id: id.into(),
            intent: Some(1),
            method: "GET".into(),
            url: "https://a.example.com/".into(),
            host: "a.example.com".into(),
            request_raw: "GET / HTTP/1.1".into(),
            status: Some(200),
            response_head: "HTTP/1.1 200 OK".into(),
            response_body: "line one\nline two".into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: None,
            replay: None,
            visit: None,
            callback: None,
            received: None,
            test: None,
            imported: None,
            at: Utc::now(),
        };
        serde_json::to_string(&ex).unwrap() + "\n"
    }

    fn log(name: &str, content: &str) -> (PathBuf, File) {
        let p = std::env::temp_dir().join(format!("david-log-{}-{name}", std::process::id()));
        std::fs::write(&p, content).unwrap();
        let f = OpenOptions::new().read(true).append(true).open(&p).unwrap();
        (p, f)
    }

    #[test]
    fn a_line_cut_short_is_dropped_and_appending_goes_on() {
        let whole = format!("{}{}", line("r1"), line("r2"));
        let (p, mut f) = log("torn", &format!("{whole}{}", &line("r3")[..40]));
        assert_eq!(read_traffic(&mut f).unwrap().len(), 2);
        f.write_all(line("r3").as_bytes()).unwrap();
        let mut again = File::open(&p).unwrap();
        assert_eq!(read_traffic(&mut again).unwrap().len(), 3);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn a_damaged_log_is_refused() {
        let (p, mut f) = log("bad", &format!("{}garbage\n{}", line("r1"), line("r2")));
        assert!(read_traffic(&mut f).is_err());
        std::fs::remove_file(p).unwrap();
        let (p, mut f) = log("gap", &format!("{}{}", line("r1"), line("r3")));
        assert!(read_traffic(&mut f).is_err());
        std::fs::remove_file(p).unwrap();
    }
}
