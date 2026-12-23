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

pub struct RunConfig {
    pub max_workers: usize,
    pub max_planner_rounds: u32,
    /// How long the planner waits after a worker finishes, to batch several
    /// completions into one round.
    pub planner_debounce: std::time::Duration,
    /// How long a worker waits for another intent's mutation lease on a host
    /// before its state-changing request is refused.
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
    /// What the recorded traffic shows, read from the ledger as it grows.
    pub signals: Mutex<crate::signals::Signals>,
    /// What the target offers and which of it was tried.
    pub surface: Mutex<crate::surface::Surface>,
    /// The planner was told what is untested when it tried to conclude.
    pub gate_shown: std::sync::atomic::AtomicBool,
    pub net: Net,
    pub llm: Llm,
    /// Small model for borderline yes/no decisions; `None` turns them off.
    pub decider: Option<crate::decide::Decider>,
    /// Judah's probe sandbox, if configured: enables `run_command` and `browse`.
    pub sandbox: Option<crate::sandbox::SandboxClient>,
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
    /// Signalled when the planner should look again now (a steer).
    pub wake_planner: tokio::sync::Notify,
    stopping: std::sync::atomic::AtomicBool,
    stop: tokio::sync::Notify,
}

impl Control {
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
        self.steering
            .lock()
            .expect("steering poisoned")
            .push(msg.clone());
        self.events
            .emit(serde_json::json!({ "type": "steered", "message": msg }));
        self.wake_planner.notify_one();
    }
}

impl Run {
    pub fn reach(&self) -> crate::reach::Reach<'_> {
        crate::reach::Reach {
            net: &self.net,
            scope: &self.scope,
            sandbox: self.sandbox.as_ref(),
            identities: &self.identities,
            writes: self.approver.policy(),
            nonce: &self.sandbox_nonce,
        }
    }

    /// What the recorded traffic names and nobody has tried, hosts first.
    pub fn untested(&self) -> crate::surface::Open {
        let mut surface = self.surface.lock().expect("surface poisoned");
        surface.refresh(&self.ledger, &self.scope);
        let mut open = surface.open(self.approver.policy() != WritePolicy::Deny);
        drop(surface);
        let g = self.graph.lock().expect("graph poisoned");
        let hosts: Vec<String> = g
            .assets
            .iter()
            .filter(|(h, a)| a.requests == 0 && self.scope.allows(h))
            .map(|(h, _)| format!("{h}: never contacted"))
            .collect();
        open.lines.splice(0..0, hosts);
        open
    }

    pub fn has_browser(&self) -> bool {
        self.sandbox.as_ref().is_some_and(|s| s.has_browser())
    }

    /// The kind of worker `intent` is for.
    pub fn specialist(
        &self,
        intent: david_core::NodeId,
    ) -> &'static crate::specialists::Specialist {
        let g = self.graph.lock().expect("graph poisoned");
        crate::specialists::find(g.node(intent).and_then(|n| n.specialist.as_deref()))
    }

    pub fn prompt_context(&self) -> crate::prompts::PromptContext<'_> {
        crate::prompts::PromptContext {
            target: &self.target,
            scope: &self.scope_text,
            authorized_by: &self.authorized_by,
            boundary_rule: &self.boundary_text,
            writes_policy: self.approver.policy().describe(),
            sandbox: self.sandbox.is_some(),
            browser: self.has_browser(),
            identities: (!self.identities.is_empty()).then(|| self.identities.describe()),
        }
    }
}
