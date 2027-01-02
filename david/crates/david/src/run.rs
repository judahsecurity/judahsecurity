//! State shared by the planner and all workers during one engagement.

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anthropic::types::beta::messages::BetaEffortLevel;
use david_core::{
    Boundary, Budget, ExplorationGraph, Finding, MutationLeases, Scope, TrafficLedger,
};
use david_judah::JudahClient;

use crate::llm::Llm;
use crate::net::Net;

/// What a worker may do with requests that can change state on the target.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum WritePolicy {
    /// Only GET, HEAD and OPTIONS.
    Deny,
    /// Ask the operator on the terminal for every other method.
    Ask,
    /// Allow every method.
    Allow,
}

impl WritePolicy {
    pub fn describe(self) -> &'static str {
        match self {
            WritePolicy::Deny => {
                "only GET, HEAD and OPTIONS requests are allowed; other methods are refused"
            }
            WritePolicy::Ask => {
                "GET, HEAD and OPTIONS run freely; every other method waits for the operator's \
                 approval and may be declined"
            }
            WritePolicy::Allow => {
                "all HTTP methods are allowed, but avoid changing or deleting data you did not create"
            }
        }
    }
}

/// Whether repeating a recorded exchange may change data on the target.
pub fn changes_data(ex: &david_core::Exchange) -> bool {
    match (&ex.visit, &ex.test) {
        (Some(v), _) => v.changes_data,
        (_, Some(t)) => t.changes_data,
        _ => !is_safe_method(ex.sent_method()),
    }
}

pub fn is_safe_method(m: &str) -> bool {
    matches!(
        m.trim().to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    )
}

pub struct Approver {
    policy: WritePolicy,
    lock: tokio::sync::Mutex<()>,
}

impl Approver {
    pub fn new(policy: WritePolicy) -> Self {
        Self {
            policy,
            lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn policy(&self) -> WritePolicy {
        self.policy
    }

    /// Holds the terminal, so only one thing is asked there at a time. Not for
    /// async code.
    pub fn terminal(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.lock.blocking_lock()
    }

    /// Decides a state-changing request. Returns `Err` with the reason when refused.
    pub async fn approve(&self, what: String) -> Result<(), String> {
        match self.policy {
            WritePolicy::Allow => Ok(()),
            WritePolicy::Deny => Err("state-changing requests are disabled for this run".into()),
            WritePolicy::Ask => {
                if !std::io::stdin().is_terminal() {
                    return Err("this run has no operator terminal to approve the request".into());
                }
                let _one_at_a_time = self.lock.lock().await;
                let answer = tokio::task::spawn_blocking(move || {
                    let mut err = std::io::stderr();
                    let _ = write!(err, "\n[approval] {what}\nAllow? [y/N] ");
                    let _ = err.flush();
                    let mut line = String::new();
                    std::io::stdin().lock().read_line(&mut line).map(|_| line)
                })
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
                if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                    Ok(())
                } else {
                    Err("the operator declined this request".into())
                }
            }
        }
    }
}

/// Default for [`RunConfig::lease_wait`]. A steady writer gives way after
/// [`david_core::dedup::LEASE_TURNS`] turns, usually about a minute.
pub const LEASE_WAIT_SECS: u64 = 180;

pub struct RunConfig {
    pub max_workers: usize,
    pub mode: crate::modes::Mode,
    /// Where CVE records are read from; `None` turns lookups off.
    pub cve_source: Option<String>,
    /// Rules of the operator that no tool enforces, for every prompt.
    pub constraints: Vec<String>,
    pub max_planner_rounds: u32,
    /// How long the planner waits after a worker finishes, to batch several
    /// completions into one round.
    pub planner_debounce: std::time::Duration,
    /// How long a worker waits for its turn to change state on a host before
    /// its request is refused.
    pub lease_wait: std::time::Duration,
    /// How long an identical GET or HEAD is answered from the earlier
    /// exchange. Zero turns the cache off.
    pub get_cache_ttl: std::time::Duration,
    pub planner_effort: BetaEffortLevel,
    pub worker_effort: BetaEffortLevel,
    pub out_dir: PathBuf,
}

pub struct Run {
    pub id: String,
    pub target: String,
    pub authorized_by: String,
    pub scope: Arc<Scope>,
    pub scope_text: String,
    pub boundary: Boundary,
    pub boundary_text: String,
    pub budget: Budget,
    pub graph: Mutex<ExplorationGraph>,
    pub ledger: TrafficLedger,
    /// Endpoints named by the target's pages and scripts.
    pub endpoints: Mutex<crate::endpoints::EndpointMap>,
    /// What code read from the recorded traffic.
    pub leads: Mutex<crate::leads::Leads>,
    pub findings: Mutex<Vec<Finding>>,
    /// Findings not yet sent to Judah.
    pub outbox: Mutex<Vec<Finding>>,
    /// Signalled when the planner queues an intent, so a free worker slot
    /// claims it without waiting for the round to end.
    pub intent_ready: tokio::sync::Notify,
    /// Which intent may change state on each host.
    pub leases: Mutex<MutationLeases>,
    /// Signalled when an intent releases its leases.
    pub lease_released: tokio::sync::Notify,
    /// Cache key of a read-only request -> (request id, when it was answered).
    pub get_cache: Mutex<std::collections::HashMap<String, (String, std::time::Instant)>>,
    pub net: Net,
    pub llm: Llm,
    /// Small model for borderline yes/no decisions; `None` turns them off.
    pub decider: Option<crate::decide::Decider>,
    /// What the operator added: tools, skills, notifications.
    pub extensions: Arc<crate::extend::Extensions>,
    /// The application's source, if the operator gave it.
    pub code: Option<Arc<crate::code::Code>>,
    /// Shells that workers hold open, by intent.
    pub shells:
        tokio::sync::Mutex<std::collections::HashMap<david_core::NodeId, crate::shell::Shell>>,
    /// Judah's probe sandbox, if configured: enables `run_command` and
    /// `open_in_browser`.
    pub sandbox: Option<crate::sandbox::SandboxClient>,
    /// Addresses given out for blind vulnerabilities; `None` turns them off.
    pub callbacks: Option<crate::callbacks::Callbacks>,
    /// Random part of this run's sandbox workspace ids.
    pub sandbox_nonce: String,
    /// Test accounts for access-control testing; may be empty.
    pub identities: crate::identities::Identities,
    pub judah: JudahClient,
    pub approver: Approver,
    pub cfg: RunConfig,
    /// Saves the run's progress so it can be resumed; `None` in unit tests.
    pub checkpoint: Option<crate::checkpoint::Checkpoint>,
    /// Live reporting and operator control (stop, steer).
    pub control: Control,
}

/// How a run is watched and steered while it runs.
#[derive(Default)]
pub struct Control {
    pub events: crate::events::Events,
    /// Operator notes for the planner, oldest first.
    pub steering: Mutex<Vec<String>>,
    /// Questions to the operator, in the order of their numbers.
    pub questions: Mutex<Vec<crate::operator::Question>>,
    /// The planner was shown what is open, after it first wanted to conclude.
    pub told_gaps: std::sync::atomic::AtomicBool,
    /// What the planner has for a worker, until its next turn: messages, and
    /// why it should stop.
    orders: Mutex<std::collections::HashMap<david_core::NodeId, Orders>>,
    /// Signalled when the planner should look again now (a steer).
    pub wake_planner: tokio::sync::Notify,
    stopping: std::sync::atomic::AtomicBool,
    stop: tokio::sync::Notify,
}

type Orders = (Vec<String>, Option<String>);

impl Control {
    pub fn tell(&self, intent: david_core::NodeId, message: String) {
        let mut o = self.orders.lock().expect("orders poisoned");
        o.entry(intent).or_default().0.push(message);
    }

    pub fn stop_intent(&self, intent: david_core::NodeId, why: String) {
        let mut o = self.orders.lock().expect("orders poisoned");
        o.entry(intent).or_default().1 = Some(why);
    }

    pub fn take_orders(&self, intent: david_core::NodeId) -> Orders {
        let mut o = self.orders.lock().expect("orders poisoned");
        o.remove(&intent).unwrap_or_default()
    }

    pub fn with_events(events: crate::events::Events) -> Self {
        Self {
            events,
            ..Self::default()
        }
    }

    /// Asks the run to stop: no new model or tool call starts after this.
    pub fn request_stop(&self) {
        self.stopping
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.stop.notify_waiters();
    }

    pub fn stopping(&self) -> bool {
        self.stopping.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Resolves once a stop has been requested.
    pub async fn stopped(&self) {
        let n = self.stop.notified();
        tokio::pin!(n);
        n.as_mut().enable();
        if self.stopping() {
            return;
        }
        n.await;
    }

    /// Adds an operator note and wakes the planner.
    pub fn steer(&self, message: &str) {
        let msg = message.trim().to_string();
        if msg.is_empty() {
            return;
        }
        // An answer is shown with its question, not as a further instruction.
        if !crate::operator::take_answer(self, &msg) {
            self.steering
                .lock()
                .expect("steering poisoned")
                .push(msg.clone());
        }
        self.events
            .emit(serde_json::json!({ "type": "steered", "message": msg }));
        self.wake_planner.notify_one();
    }
}

impl Run {
    /// Whether workers may use accounts: configured ones, or their own, which
    /// need a login and so leave to send one.
    pub fn accounts(&self) -> bool {
        !self.identities.is_empty() || self.approver.policy() != WritePolicy::Deny
    }

    /// What a request or visit of one intent is sent with.
    pub fn sender(&self, intent: david_core::NodeId) -> crate::prove::Sender<'_> {
        crate::prove::Sender {
            net: &self.net,
            identities: &self.identities,
            ledger: &self.ledger,
            sandbox: self.sandbox.as_ref(),
            callbacks: self.callbacks.as_ref(),
            intent: Some(intent),
        }
    }

    pub fn prompt_context(&self) -> crate::prompts::PromptContext<'_> {
        crate::prompts::PromptContext {
            target: &self.target,
            scope: &self.scope_text,
            authorized_by: &self.authorized_by,
            boundary_rule: &self.boundary_text,
            writes_policy: self.approver.policy().describe(),
            sandbox: self.sandbox.is_some(),
            callbacks: self.callbacks.as_ref().map(|c| c.dns()),
            calculation: crate::browser::calculation(&self.id).0,
            accounts: self.accounts(),
            constraints: &self.cfg.constraints,
            mode: self.cfg.mode,
            extensions: self.extensions.describe(self.sandbox.is_some())
                + &crate::code::describe(self),
            identities: Some(self.identities.describe()).filter(|d| !d.is_empty()),
        }
    }
}
