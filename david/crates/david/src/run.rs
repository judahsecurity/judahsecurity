//! State shared by the planner and all workers during one engagement.

use std::io::{BufRead, IsTerminal, Write as _};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anthropic::types::beta::messages::BetaEffortLevel;
use david_core::{
    Boundary, Budget, ExplorationGraph, Finding, MutationLeases, PermittedWrites, Scope,
    TrafficLedger,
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
    /// Only the requests on the run's list of permitted writes.
    Listed,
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
            WritePolicy::Listed => {
                "GET, HEAD and OPTIONS run freely; of the other methods only the requests listed \
                 here are allowed, and only with http_request, compare_identities and \
                 race_requests (commands and browser visits stay read-only). Everything else is \
                 refused"
            }
            WritePolicy::Allow => {
                "all HTTP methods are allowed, but avoid changing or deleting data you did not create"
            }
        }
    }
}

/// Whether repeating a recorded exchange may change data on the target.
pub fn changes_data(ex: &david_core::Exchange) -> bool {
    if let Some(r) = &ex.race {
        return race_changes_data(&r.race);
    }
    match &ex.visit {
        Some(v) => v.changes_data,
        None => !is_safe_method(ex.sent_method()),
    }
}

/// Whether the raced request or one that prepares a round does.
pub fn race_changes_data(race: &david_core::race::Race) -> bool {
    race.steps().any(|s| !is_safe_method(&s.method))
}

pub fn is_safe_method(m: &str) -> bool {
    matches!(
        m.trim().to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    )
}

/// A state-changing request as it would be sent, without the account's session.
pub struct Write<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub headers: &'a [(String, String)],
    pub body: Option<&'a [u8]>,
}

pub struct Approver {
    policy: WritePolicy,
    permitted: PermittedWrites,
    lock: tokio::sync::Mutex<()>,
}

impl Approver {
    /// `permitted` counts only under [`WritePolicy::Listed`].
    pub fn new(policy: WritePolicy, permitted: PermittedWrites) -> Self {
        Self {
            policy,
            permitted,
            lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn policy(&self) -> WritePolicy {
        self.policy
    }

    /// The policy in words, with the list if there is one.
    pub fn describe(&self) -> String {
        match self.policy {
            WritePolicy::Listed => format!("{}: {}", self.policy.describe(), self.permitted),
            p => p.describe().to_string(),
        }
    }

    /// Whether the policy itself rules out this method at this place.
    pub fn rules_out(&self, method: &str, host: &str, path: &str) -> bool {
        match self.policy {
            WritePolicy::Deny => true,
            WritePolicy::Listed => !self.permitted.covers(method, host, path),
            WritePolicy::Ask | WritePolicy::Allow => false,
        }
    }

    /// Decides a state-changing request. Returns `Err` with the reason when
    /// refused. `write` is `None` for a command or a page that may send any
    /// number of them, which a list cannot permit.
    pub async fn approve(&self, what: String, write: Option<&Write<'_>>) -> Result<(), String> {
        match self.policy {
            WritePolicy::Listed => match write {
                Some(w) => self.permitted.check(w.method, w.url, w.headers, w.body),
                None => Err(
                    "this run permits only listed requests, sent with http_request, \
                     compare_identities or race_requests"
                        .into(),
                ),
            },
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

/// Decides whether a recorded exchange that changes data may be sent again.
pub async fn approve_repeat(
    approver: &Approver,
    ex: &david_core::Exchange,
    what: String,
) -> Result<(), String> {
    let recipe = ex.replay.clone().unwrap_or_default();
    let body = recipe.bytes()?;
    let write = Write {
        method: ex.sent_method(),
        url: &ex.url,
        headers: &recipe.headers,
        body: body.as_deref(),
    };
    // A visit can send more than the page's own request, and the repeat of a
    // test that varies its request sends others than the one recorded.
    let fixed = ex.visit.is_none()
        && ex.timed.is_none()
        && ex.probe.is_none()
        && ex.desync.is_none()
        && ex.race.is_none()
        && recipe.wire.is_none();
    let write = fixed.then_some(&write);
    let what = match &ex.race {
        Some(r) => format!("{what} ({})", r.race.size()),
        None => what,
    };
    approver.approve(what, write).await
}

/// Default for [`RunConfig::lease_wait`]. A steady writer gives way after
/// [`david_core::dedup::LEASE_TURNS`] turns, usually about a minute.
pub const LEASE_WAIT_SECS: u64 = 180;

/// [`RunConfig::tool_time`]. Longer than any tool needs: a finding's proof can
/// wait for a lease, open pages twice and wait for callbacks.
pub const TOOL_TIME_SECS: u64 = 600;

pub struct RunConfig {
    pub max_workers: usize,
    pub max_planner_rounds: u32,
    /// How long the planner waits after a worker finishes, to batch several
    /// completions into one round.
    pub planner_debounce: std::time::Duration,
    /// How long a worker waits for its turn to change state on a host before
    /// its request is refused.
    pub lease_wait: std::time::Duration,
    /// How long one tool call may take before the worker goes on without its
    /// result. Does not apply while an operator is asked to approve writes.
    pub tool_time: std::time::Duration,
    /// How long an identical GET or HEAD is answered from the earlier
    /// exchange. Zero turns the cache off.
    pub get_cache_ttl: std::time::Duration,
    /// Code starts the first tests on new inputs by itself.
    pub sweep_inputs: bool,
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
    /// Signs that a host is a honeypot, from the traffic so far.
    pub honeypots: Mutex<david_core::honeypot::Watch>,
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
    /// Tools that keep failing: the last failure and how often in a row.
    pub trouble: Mutex<std::collections::BTreeMap<String, (String, u32)>>,
    /// Scripts and pages `map_javascript` has read.
    pub js_files: crate::jsmap::Files,
    pub net: Net,
    pub llm: Llm,
    /// Small model for borderline yes/no decisions; `None` turns them off.
    pub decider: Option<crate::decide::Decider>,
    /// Judah's probe sandbox, if configured: enables `run_command` and
    /// `open_in_browser`.
    pub sandbox: Option<crate::sandbox::SandboxClient>,
    /// Addresses given out for blind vulnerabilities; `None` turns them off.
    pub callbacks: Option<crate::callbacks::Callbacks>,
    /// Random part of this run's sandbox workspace ids.
    pub sandbox_nonce: String,
    /// Test accounts for access-control testing; may be empty.
    pub identities: crate::identities::Identities,
    /// What Judah knew before the run. `None` in a black-box run.
    pub inventory: Option<crate::inventory::Inventory>,
    /// What earlier runs learned of the hosts, and what was reported back.
    pub memory: crate::memory::Memory,
    /// Published vulnerabilities; `None` turns the lookup off.
    pub cves: Option<Arc<crate::cves::CveSource>>,
    /// Recognised products with the CVEs of their versions, as of the last
    /// planner round.
    pub exposures: Mutex<Vec<crate::cves::Exposure>>,
    pub judah: JudahClient,
    pub approver: Approver,
    pub cfg: RunConfig,
    /// Saves the run's progress so it can be resumed; `None` in unit tests.
    pub checkpoint: Option<crate::checkpoint::Checkpoint>,
    /// Live reporting and operator control (stop, steer).
    pub control: Control,
    pub takeovers: crate::takeover::Takeovers,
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

    /// Hosts whose traffic so far looks like a honeypot's.
    pub fn honeypots(&self) -> Vec<david_core::honeypot::Suspect> {
        let mut watch = self.honeypots.lock().expect("honeypots poisoned");
        let mut skip = watch.seen();
        self.ledger.map(|ex| {
            if skip > 0 {
                skip -= 1;
            } else {
                watch.read(ex);
            }
        });
        watch.suspects()
    }

    /// One line per such host, for the planner, the report and the answer.
    pub fn honeypot_lines(&self) -> Option<String> {
        let lines: Vec<String> = self
            .honeypots()
            .iter()
            .map(|s| format!("- {}: {}", s.host, s.reasons.join("; ")))
            .collect();
        (!lines.is_empty()).then(|| lines.join("\n"))
    }

    pub fn prompt_context(&self) -> crate::prompts::PromptContext<'_> {
        crate::prompts::PromptContext {
            target: &self.target,
            scope: &self.scope_text,
            authorized_by: &self.authorized_by,
            boundary_rule: &self.boundary_text,
            writes_policy: self.approver.describe(),
            sandbox: self.sandbox.is_some(),
            callbacks: self.callbacks.as_ref().map(|c| c.dns()),
            calculation: crate::browser::calculation(&self.id).0,
            accounts: self.accounts(),
            informed: self.inventory.is_some(),
            sweeps: self.cfg.sweep_inputs,
            identities: Some(self.identities.describe()).filter(|d| !d.is_empty()),
        }
    }
}
