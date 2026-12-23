//! What a run reports while it runs: planner thoughts, worker tool calls,
//! findings, cost, and a final "done".
//!
//! Events use the shapes Judah's /agent page already renders (`thinking`,
//! `tool_start`, `tool_complete`, `cost`, `steered`), plus three the
//! backend consumes itself: `findings` (ingested under the session's
//! organization), `graph` (for the page's panels, see `panels`) and `done` (the
//! run's answer).
//!
//! In service mode a background task batches events and posts them to the
//! backend's callback endpoint with the run's own token. If the backend
//! rejects the token (it restarted and no longer knows the run, or the run was
//! deleted), the run is told to stop: nobody is watching it any more.
//! Outside service mode events go nowhere.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use david_core::NodeId;
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

/// Longest text put in one event.
const TEXT_MAX: usize = 2_000;
/// Longest tool summary, as the page expects.
const SUMMARY_MAX: usize = 300;
const BATCH_MAX: usize = 50;
const BATCH_WAIT: Duration = Duration::from_millis(250);

pub fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[derive(Clone, Default)]
pub struct Events {
    tx: Option<mpsc::UnboundedSender<Value>>,
    seq: Arc<AtomicU64>,
    /// Finding nodes sent to the backend and not yet accepted by it, by event
    /// number. A resumed run sends these again.
    unaccepted: Unaccepted,
}

type Unaccepted = Arc<Mutex<BTreeMap<u64, Vec<NodeId>>>>;

impl Events {
    pub fn none() -> Self {
        Self::default()
    }

    pub fn is_live(&self) -> bool {
        self.tx.is_some()
    }

    pub fn emit(&self, mut v: Value) {
        if let Some(tx) = &self.tx {
            v["seq"] = json!(self.seq.fetch_add(1, Ordering::Relaxed));
            let _ = tx.send(v);
        }
    }

    /// Sends findings to be filed, remembering `nodes` until the backend
    /// accepts them.
    pub fn findings(&self, nodes: Vec<NodeId>, findings: Vec<Value>) {
        if let Some(tx) = &self.tx {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            self.unaccepted
                .lock()
                .expect("unaccepted poisoned")
                .insert(seq, nodes);
            let _ = tx.send(json!({ "type": "findings", "findings": findings, "seq": seq }));
        }
    }

    pub fn unaccepted_findings(&self) -> Vec<NodeId> {
        let map = self.unaccepted.lock().expect("unaccepted poisoned");
        map.values().flatten().copied().collect()
    }

    /// `phase` is "planning" for the planner, "testing" for workers.
    pub fn thinking(&self, phase: &str, text: &str) {
        self.emit(json!({
            "type": "thinking",
            "phase": phase,
            "iteration": self.seq.load(Ordering::Relaxed),
            "thought": clip(text, TEXT_MAX),
        }));
    }

    /// `call` ties a start to its end; `host` is what the call is about.
    pub fn tool_start(&self, who: &str, call: &str, tool: &str, args: &Value, host: &str) {
        let mut args_txt = args.to_string();
        args_txt = clip(&args_txt, TEXT_MAX);
        self.emit(json!({
            "type": "tool_start",
            "tool_name": tool,
            "tool_args": args_txt,
            "worker": who,
            "call_id": call,
            "host": host,
            "iteration": self.seq.load(Ordering::Relaxed),
        }));
    }

    /// `requests` are the ids of what the call sent.
    pub fn tool_complete(
        &self,
        who: &str,
        call: &str,
        tool: &str,
        ok: bool,
        output: &str,
        requests: &[String],
    ) {
        self.emit(json!({
            "type": "tool_complete",
            "tool_name": tool,
            "success": ok,
            "output_summary": clip(output, SUMMARY_MAX),
            "worker": who,
            "call_id": call,
            "requests": requests,
            "iteration": self.seq.load(Ordering::Relaxed),
        }));
    }

    pub fn cost(&self, usd: Option<f64>) {
        self.emit(json!({ "type": "cost", "cost_usd": usd, "limit_usd": null, "capped": false }));
    }
}

/// Where a service-mode run posts its events.
#[derive(Debug, Clone)]
pub struct Callback {
    pub url: String,
    pub token: String,
}

/// The sending side of a run's event stream.
pub struct Stream {
    pub events: Events,
    /// Set when the backend rejected the run's token.
    pub rejected: Arc<AtomicBool>,
    /// Signalled together with `rejected`.
    pub rejected_notify: Arc<Notify>,
    tx: mpsc::UnboundedSender<Value>,
    task: JoinHandle<()>,
}

/// Marks the end of the stream. Clones of `Events` held elsewhere (the run
/// keeps one) would otherwise keep the channel open for ever.
const CLOSE: &str = "__close";

impl Stream {
    /// Closes the stream and waits until every event sent before it has been
    /// posted (or given up on).
    pub async fn finish(self) {
        let _ = self.tx.send(json!({ CLOSE: true }));
        let _ = self.task.await;
    }
}

/// Starts posting events to `cb`. Batches up to `BATCH_MAX` events or
/// `BATCH_WAIT`, retries a failed post three times, and stops for good once
/// the backend answers 401, 403 or 404.
pub fn start(cb: Callback, http: reqwest::Client) -> Stream {
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    let close_tx = tx.clone();
    let rejected = Arc::new(AtomicBool::new(false));
    let rejected_notify = Arc::new(Notify::new());
    let unaccepted = Unaccepted::default();
    let waiting = unaccepted.clone();
    let (rej, rej_n) = (rejected.clone(), rejected_notify.clone());
    let task = tokio::spawn(async move {
        let mut open = true;
        while open {
            let Some(first) = rx.recv().await else {
                break;
            };
            let mut batch = Vec::new();
            if first.get(CLOSE).is_some() {
                open = false;
            } else {
                batch.push(first);
                let deadline = tokio::time::Instant::now() + BATCH_WAIT;
                while batch.len() < BATCH_MAX {
                    match tokio::time::timeout_at(deadline, rx.recv()).await {
                        Ok(Some(v)) if v.get(CLOSE).is_some() => {
                            open = false;
                            break;
                        }
                        Ok(Some(v)) => batch.push(v),
                        Ok(None) => {
                            open = false;
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
            if batch.is_empty() {
                continue;
            }
            if rej.load(Ordering::Relaxed) {
                continue; // drain without posting
            }
            let body = json!({ "events": batch });
            for attempt in 0..3u32 {
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_millis(500 * 2u64.pow(attempt))).await;
                }
                match http
                    .post(&cb.url)
                    .header("X-David-Run-Token", &cb.token)
                    .json(&body)
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => {
                        let mut w = waiting.lock().expect("unaccepted poisoned");
                        for seq in batch.iter().filter_map(|e| e["seq"].as_u64()) {
                            w.remove(&seq);
                        }
                        break;
                    }
                    Ok(r) if matches!(r.status().as_u16(), 401 | 403 | 404) => {
                        tracing::error!(
                            "the backend rejected this run's events ({}); stopping the run",
                            r.status()
                        );
                        rej.store(true, Ordering::Relaxed);
                        rej_n.notify_waiters();
                        break;
                    }
                    Ok(r) => tracing::warn!("posting events failed: {}", r.status()),
                    Err(e) => tracing::warn!("posting events failed: {e}"),
                }
            }
        }
    });
    Stream {
        events: Events {
            tx: Some(tx),
            seq: Arc::new(AtomicU64::new(0)),
            unaccepted,
        },
        rejected,
        rejected_notify,
        tx: close_tx,
        task,
    }
}
