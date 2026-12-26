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

/// Autonomy limits on what a run may change, whatever the write policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WriteLimits {
    /// State-changing requests David may send in the whole run.
    pub max_writes: u32,
    /// And to any one host.
    pub max_per_host: u32,
    /// DELETE requests are refused unless this is set. (Sandbox tools never
    /// send DELETE: the relay refuses it.)
    pub allow_delete: bool,
}

impl Default for WriteLimits {
    fn default() -> Self {
        Self {
            max_writes: 100,
            max_per_host: 40,
            allow_delete: false,
        }
    }
}

/// One state-changing request (or burst of copies) a worker wants to send.
pub struct WriteRequest<'a> {
    pub intent: usize,
    pub tool: &'a str,
    pub method: &'a str,
    pub url: &'a str,
    pub host: &'a str,
    /// Requests it will send (a race sends several copies).
    pub requests: u32,
}

/// A governance decision, kept for the write ledger.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Decision {
    pub at: chrono::DateTime<chrono::Utc>,
    pub intent: usize,
    pub tool: String,
    pub method: String,
    pub url: String,
    pub host: String,
    pub requests: u32,
    pub allowed: bool,
    /// policy, operator, limit, or sandbox (writes a tool made, counted after).
    pub by: String,
    pub reason: String,
}

/// How an `ask` decision reaches a person who is not at a terminal: the
/// /agent page. The request goes out as an event; the answer comes back
/// through the service (`answer`).
pub struct ApprovalChannel {
    events: crate::events::Events,
    pending: Mutex<std::collections::HashMap<String, tokio::sync::oneshot::Sender<(bool, String)>>>,
    seq: std::sync::atomic::AtomicU32,
    timeout: std::time::Duration,
}

/// Decides every state-changing request: the write policy, the autonomy
/// limits, and (in `ask` mode) the operator. Keeps the ledger of decisions.
pub struct Approver {
    policy: WritePolicy,
    limits: WriteLimits,
    lock: tokio::sync::Mutex<()>,
    /// Writes allowed so far: total and per host.
    used: Mutex<(u32, std::collections::HashMap<String, u32>)>,
    log: Mutex<Vec<Decision>>,
    channel: Option<ApprovalChannel>,
}

impl Approver {
    pub fn new(policy: WritePolicy) -> Self {
        Self::with_limits(policy, WriteLimits::default())
    }

    pub fn with_limits(policy: WritePolicy, limits: WriteLimits) -> Self {
        Self {
            policy,
            limits,
            lock: tokio::sync::Mutex::new(()),
            used: Mutex::new((0, Default::default())),
            log: Mutex::new(Vec::new()),
            channel: None,
        }
    }

    /// Asks through the /agent page instead of a terminal, waiting up to
    /// `timeout` for an answer (none is a no).
    pub fn with_page(
        mut self,
        events: crate::events::Events,
        timeout: std::time::Duration,
    ) -> Self {
        self.channel = Some(ApprovalChannel {
            events,
            pending: Mutex::new(Default::default()),
            seq: Default::default(),
            timeout,
        });
        self
    }

    pub fn policy(&self) -> WritePolicy {
        self.policy
    }

    pub fn limits(&self) -> WriteLimits {
        self.limits
    }

    /// Every decision so far, oldest first.
    pub fn decisions(&self) -> Vec<Decision> {
        self.log.lock().expect("log poisoned").clone()
    }

    /// Writes allowed so far.
    pub fn writes_used(&self) -> u32 {
        self.used.lock().expect("used poisoned").0
    }

    fn record(&self, w: &WriteRequest<'_>, allowed: bool, by: &str, reason: &str) {
        self.log.lock().expect("log poisoned").push(Decision {
            at: chrono::Utc::now(),
            intent: w.intent,
            tool: w.tool.into(),
            method: w.method.to_ascii_uppercase(),
            url: w.url.chars().take(500).collect(),
            host: w.host.into(),
            requests: w.requests,
            allowed,
            by: by.into(),
            reason: reason.into(),
        });
    }

    /// What the limits leave for `host`.
    pub fn remaining(&self, host: &str) -> u32 {
        let used = self.used.lock().expect("used poisoned");
        let host_used = used.1.get(host).copied().unwrap_or(0);
        self.limits
            .max_writes
            .saturating_sub(used.0)
            .min(self.limits.max_per_host.saturating_sub(host_used))
    }

    fn charge(&self, host: &str, n: u32) {
        let mut used = self.used.lock().expect("used poisoned");
        used.0 += n;
        *used.1.entry(host.to_string()).or_default() += n;
    }

    /// Decides a state-changing request. `Err` says why it was refused.
    pub async fn approve(&self, w: WriteRequest<'_>) -> Result<(), String> {
        let refuse = |by: &str, why: String| {
            self.record(&w, false, by, &why);
            Err(why)
        };
        if self.policy == WritePolicy::Deny {
            return refuse(
                "policy",
                "state-changing requests are disabled for this run".into(),
            );
        }
        if w.method.eq_ignore_ascii_case("DELETE") && !self.limits.allow_delete {
            return refuse(
                "limit",
                "DELETE requests are not allowed in this run (the operator can allow them)".into(),
            );
        }
        let left = self.remaining(w.host);
        if w.requests > left {
            return refuse(
                "limit",
                format!(
                    "the write budget allows {left} more state-changing request(s) to {} in this \
                     run (limits: {} in all, {} per host); this needs {}",
                    w.host, self.limits.max_writes, self.limits.max_per_host, w.requests
                ),
            );
        }
        let by = match self.policy {
            WritePolicy::Allow => "policy",
            _ => {
                let what = format!(
                    "worker n{}: {} {} {}{}",
                    w.intent,
                    w.tool,
                    w.method.to_ascii_uppercase(),
                    w.url,
                    if w.requests > 1 {
                        format!(" ({} requests)", w.requests)
                    } else {
                        String::new()
                    }
                );
                let (ok, who) = self.ask(&what).await;
                if !ok {
                    return refuse("operator", who);
                }
                "operator"
            }
        };
        self.charge(w.host, w.requests);
        self.record(&w, true, by, "");
        Ok(())
    }

    /// Whether a sandbox job may send writes: the policy, any budget left,
    /// and in `ask` mode the operator. The writes it makes are counted
    /// afterwards with `charge_job`.
    pub async fn approve_job(
        &self,
        intent: usize,
        tool: &str,
        host: &str,
        what: &str,
    ) -> (bool, String) {
        let w = WriteRequest {
            intent,
            tool,
            method: "*",
            url: what,
            host,
            requests: 0,
        };
        match self.policy {
            WritePolicy::Deny => (false, String::new()),
            _ if self.remaining(host) == 0 => (
                false,
                "The write budget for this host is used up: only GET and HEAD were let out.\n"
                    .into(),
            ),
            WritePolicy::Allow => (true, String::new()),
            WritePolicy::Ask => {
                let (ok, why) = self
                    .ask(&format!(
                        "worker n{intent}: {tool} may send state-changing requests: {what}"
                    ))
                    .await;
                self.record(&w, ok, "operator", if ok { "" } else { &why });
                if ok {
                    (true, String::new())
                } else {
                    (
                        false,
                        format!("Ran read-only ({why}): only GET and HEAD were let out.\n"),
                    )
                }
            }
        }
    }

    /// Records the writes a sandbox job made and charges them to the budget.
    pub fn charge_job(&self, intent: usize, tool: &str, host: &str, writes: &[(String, String)]) {
        for (method, url) in writes {
            let w = WriteRequest {
                intent,
                tool,
                method,
                url,
                host,
                requests: 1,
            };
            self.charge(host, 1);
            self.record(&w, true, "sandbox", "");
        }
    }

    /// Asks the operator: the page when there is one, else the terminal.
    async fn ask(&self, what: &str) -> (bool, String) {
        if let Some(ch) = &self.channel {
            let id = format!(
                "a{}",
                ch.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
            );
            let (tx, rx) = tokio::sync::oneshot::channel();
            ch.pending
                .lock()
                .expect("pending poisoned")
                .insert(id.clone(), tx);
            ch.events.emit(serde_json::json!({
                "type": "approval_request",
                "approval_id": id,
                "what": what,
                "timeout_s": ch.timeout.as_secs(),
            }));
            let answer = tokio::time::timeout(ch.timeout, rx).await;
            ch.pending.lock().expect("pending poisoned").remove(&id);
            return match answer {
                Ok(Ok((true, _))) => (true, String::new()),
                Ok(Ok((false, who))) => (false, format!("declined by {who}")),
                _ => (false, format!("no answer within {}s", ch.timeout.as_secs())),
            };
        }
        if !std::io::stdin().is_terminal() {
            return (
                false,
                "this run has no operator terminal to approve the request".into(),
            );
        }
        let _one_at_a_time = self.lock.lock().await;
        let what = what.to_string();
        let answer = tokio::task::spawn_blocking(move || {
            let mut err = std::io::stderr();
            let _ = write!(err, "\n[approval] {what}\nAllow? [y/N] ");
            let _ = err.flush();
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line).map(|_| line)
        })
        .await;
        match answer {
            Ok(Ok(a)) if matches!(a.trim().to_ascii_lowercase().as_str(), "y" | "yes") => {
                (true, String::new())
            }
            Ok(Ok(_)) => (false, "the operator declined this request".into()),
            _ => (false, "the terminal could not be read".into()),
        }
    }

    /// The page's answer to an approval request. False if none is pending
    /// with that id.
    pub fn answer(&self, id: &str, allow: bool, by: &str) -> bool {
        let Some(ch) = &self.channel else {
            return false;
        };
        match ch.pending.lock().expect("pending poisoned").remove(id) {
            Some(tx) => tx.send((allow, by.to_string())).is_ok(),
            None => false,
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
    /// Refuse to conclude while in-scope hosts or seen endpoints are untested.
    pub coverage_gate: bool,
    /// Scans that guess names and parameters or send attack payloads may run
    /// (the aggressive noise profile). The write policy applies on top.
    pub loud_scans: bool,
    /// bbot may run the default-password modules (legba, medusa). The
    /// organization must allow it and the operator must opt in per run.
    pub password_checks: bool,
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
    pub net: Net,
    pub llm: Llm,
    /// Small model for borderline yes/no decisions; `None` turns them off.
    pub decider: Option<crate::decide::Decider>,
    /// Judah's probe sandbox, if configured: enables `run_command`.
    pub sandbox: Option<crate::sandbox::SandboxClient>,
    /// Judah's backend, for uploads and the engines it runs (service mode only).
    pub backend: Option<crate::backend::Backend>,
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
    /// Skill packs for specialist workers.
    pub specialists: Arc<crate::specialists::Specialists>,
    /// Tools whose environment failed (the sandbox relay), by name.
    pub tool_health: Mutex<std::collections::BTreeMap<String, ToolHealth>>,
    /// What every worker said, called and got back, for search_transcripts.
    pub transcripts: crate::transcripts::Transcripts,
}

/// Environmental failures of a tool, remembered for the whole run.
#[derive(Debug, Default, Clone)]
pub struct ToolHealth {
    pub failures: u32,
    /// Set once the tool is off for the rest of the run.
    pub down: Option<String>,
}

/// Failures of a tool's environment in a row before it is turned off.
pub const TOOL_FAILURES_TO_DISABLE: u32 = 2;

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
    /// Why the run could not start (a test account's login failed).
    pub failure: Mutex<Option<String>>,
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

    /// Records why the run cannot go on.
    pub fn fail(&self, why: &str) {
        *self.failure.lock().expect("failure poisoned") = Some(why.to_string());
        self.events
            .thinking("planning", &format!("Could not start: {why}"));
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
    /// Why a tool is off for the rest of the run, if it is.
    /// Tools turned off for the run, one "- tool: why" line each.
    pub fn tools_down(&self) -> Vec<String> {
        self.tool_health
            .lock()
            .expect("tool health poisoned")
            .iter()
            .filter_map(|(t, h)| h.down.as_ref().map(|why| format!("- {t}: {why}")))
            .collect()
    }

    pub fn tool_down(&self, tool: &str) -> Option<String> {
        self.tool_health
            .lock()
            .expect("tool health poisoned")
            .get(tool)
            .and_then(|h| h.down.clone())
    }

    /// Records how a tool's environment did. After `TOOL_FAILURES_TO_DISABLE`
    /// failures in a row the tool is turned off for every worker, and the
    /// operator is told once.
    pub fn note_tool(&self, tool: &str, outcome: Result<(), &str>) {
        let mut all = self.tool_health.lock().expect("tool health poisoned");
        let h = all.entry(tool.to_string()).or_default();
        match outcome {
            Ok(()) => h.failures = 0,
            Err(why) => {
                h.failures += 1;
                if h.failures >= TOOL_FAILURES_TO_DISABLE {
                    self.set_down(h, tool, why);
                }
            }
        }
    }

    /// Turns a tool off for the rest of the run at once: what it needs is not
    /// installed, so trying again cannot help.
    pub fn turn_off_tool(&self, tool: &str, why: &str) {
        let mut all = self.tool_health.lock().expect("tool health poisoned");
        self.set_down(all.entry(tool.to_string()).or_default(), tool, why);
    }

    fn set_down(&self, h: &mut ToolHealth, tool: &str, why: &str) {
        if h.down.is_some() {
            return;
        }
        h.down = Some(why.chars().take(300).collect());
        tracing::warn!("{tool} is off for the rest of the run: {why}");
        self.control.events.thinking(
            "testing",
            &format!("{tool} is off for the rest of this run: {why}"),
        );
    }

    pub fn prompt_context(&self) -> crate::prompts::PromptContext<'_> {
        crate::prompts::PromptContext {
            target: &self.target,
            scope: &self.scope_text,
            authorized_by: &self.authorized_by,
            boundary_rule: &self.boundary_text,
            writes_policy: self.approver.policy().describe(),
            sandbox: self.sandbox.is_some(),
            identities: (!self.identities.is_empty()).then(|| self.identities.describe()),
            specialists: (!self.specialists.names().is_empty())
                .then(|| self.specialists.describe()),
        }
    }
}

#[cfg(test)]
mod governance_tests {
    use super::*;

    fn w<'a>(method: &'a str, host: &'a str, requests: u32) -> WriteRequest<'a> {
        WriteRequest {
            intent: 3,
            tool: "http_request",
            method,
            url: "https://a.example.com/cart",
            host,
            requests,
        }
    }

    #[tokio::test]
    async fn limits_policy_and_ledger() {
        let deny = Approver::new(WritePolicy::Deny);
        assert!(
            deny.approve(w("POST", "a", 1))
                .await
                .unwrap_err()
                .contains("disabled")
        );

        let a = Approver::with_limits(
            WritePolicy::Allow,
            WriteLimits {
                max_writes: 5,
                max_per_host: 3,
                allow_delete: false,
            },
        );
        assert!(
            a.approve(w("DELETE", "a", 1))
                .await
                .unwrap_err()
                .contains("DELETE")
        );
        a.approve(w("POST", "a", 2)).await.unwrap();
        let e = a.approve(w("PUT", "a", 2)).await.unwrap_err();
        assert!(e.contains("allows 1 more") && e.contains("needs 2"), "{e}");
        a.approve(w("POST", "a", 1)).await.unwrap();
        a.approve(w("POST", "b", 2)).await.unwrap();
        let e = a.approve(w("POST", "c", 1)).await.unwrap_err();
        assert!(e.contains("allows 0 more"), "the run's limit: {e}");
        assert_eq!(a.writes_used(), 5);

        // A sandbox job: no budget left on the host, so read-only.
        let (ok, note) = a.approve_job(3, "run_command", "a", "sqlmap ...").await;
        assert!(!ok && note.contains("budget"), "{note}");
        let fresh = Approver::new(WritePolicy::Allow);
        assert!(fresh.approve_job(3, "run_command", "a", "x").await.0);
        fresh.charge_job(
            3,
            "run_command",
            "a",
            &[("POST".into(), "https://a/x".into())],
        );
        assert_eq!(fresh.writes_used(), 1);

        let log = a.decisions();
        let summary: Vec<(String, bool, String)> = log
            .iter()
            .map(|d| (d.method.clone(), d.allowed, d.by.clone()))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("DELETE".into(), false, "limit".into()),
                ("POST".into(), true, "policy".into()),
                ("PUT".into(), false, "limit".into()),
                ("POST".into(), true, "policy".into()),
                ("POST".into(), true, "policy".into()),
                ("POST".into(), false, "limit".into()),
            ]
        );
        assert_eq!(fresh.decisions()[0].by, "sandbox");
    }

    #[tokio::test]
    async fn ask_through_the_page() {
        let events = crate::events::Events::none();
        let a = std::sync::Arc::new(
            Approver::new(WritePolicy::Ask)
                .with_page(events, std::time::Duration::from_millis(200)),
        );
        let b = a.clone();
        let waiting = tokio::spawn(async move { b.approve(w("POST", "a", 1)).await });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(!a.answer("a9", true, "x"), "unknown id");
        assert!(a.answer("a1", true, "user 7"));
        waiting.await.unwrap().unwrap();
        let c = a.clone();
        let waiting = tokio::spawn(async move { c.approve(w("POST", "a", 1)).await });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(a.answer("a2", false, "user 7"));
        assert!(
            waiting
                .await
                .unwrap()
                .unwrap_err()
                .contains("declined by user 7")
        );
        // No answer in time is a no.
        let e = a.approve(w("POST", "a", 1)).await.unwrap_err();
        assert!(e.contains("no answer within"), "{e}");
        assert!(
            !a.answer("a3", true, "late"),
            "a timed-out request cannot be answered"
        );
        assert_eq!(a.writes_used(), 1);
        let by: Vec<String> = a.decisions().iter().map(|d| d.by.clone()).collect();
        assert_eq!(by, ["operator", "operator", "operator"]);
    }
}
