//! Out-of-band callbacks: how a blind bug shows itself.
//!
//! A worker asks for a callback URL and puts it in a payload. If the target
//! fetches it (a server-side request, an external entity, a command), the
//! request arrives at David's own listener. The URL carries a random token
//! that belongs to one run, intent and label, so a callback cannot be taken
//! for another's. No public callback service is involved.
//!
//! The listener is off unless the operator sets both its address and the
//! public URL that reaches it. It answers every request the same way, and
//! keeps only the method, sender and time: never a body or query, which may
//! hold the target's data.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, Method, Uri};
use chrono::{DateTime, Utc};
use david_core::proof::{Check, Outcome, Role, Verdict};
use david_core::{Exchange, NodeId, Receipt};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::run::Run;

const MAX_PROBES_PER_RUN: usize = 128;
const MAX_HITS: usize = 20;
/// How long the check of a finding waits for the callback to come again.
const PROOF_WAIT: Duration = Duration::from_secs(20);

static TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"oob[0-9a-f]{24}").expect("valid pattern"));

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hit {
    pub at: DateTime<Utc>,
    pub from: String,
    pub method: String,
    pub agent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Probe {
    pub token: String,
    pub label: String,
    pub intent: NodeId,
    pub hits: Vec<Hit>,
    /// Sent by David itself to check a finding; never shown to the model.
    check: bool,
}

pub struct Oob {
    base: String,
    probes: Mutex<HashMap<String, (Weak<Run>, Probe)>>,
    arrived: tokio::sync::Notify,
}

impl Oob {
    /// Starts the listener if both settings are given; `None` if neither is.
    pub async fn from_settings(
        addr: Option<String>,
        public_base: Option<String>,
    ) -> Result<Option<Arc<Self>>> {
        let set = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        match (set(addr), set(public_base)) {
            (None, None) => Ok(None),
            (Some(a), Some(b)) => {
                let addr = a.parse().context("the callback listener address")?;
                Ok(Some(Self::start(addr, &b).await?.0))
            }
            _ => bail!("callbacks need both DAVID_OOB_HTTP_ADDR and DAVID_OOB_PUBLIC_BASE_URL"),
        }
    }

    pub async fn start(addr: SocketAddr, public_base: &str) -> Result<(Arc<Self>, SocketAddr)> {
        let url = url::Url::parse(public_base).context("the public callback URL")?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            bail!("the public callback URL must be a plain http or https URL");
        }
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("listening for callbacks on {addr}"))?;
        let bound = listener.local_addr()?;
        let oob = Arc::new(Self {
            base: public_base.trim_end_matches('/').to_string(),
            probes: Mutex::default(),
            arrived: tokio::sync::Notify::new(),
        });
        let app = axum::Router::new()
            .fallback(receive)
            .with_state(oob.clone())
            .into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                tracing::error!("the callback listener stopped: {e}");
            }
        });
        tracing::info!("listening for callbacks on {bound}, reached as {public_base}");
        Ok((oob, bound))
    }

    pub fn url(&self, token: &str) -> String {
        format!("{}/{token}", self.base)
    }

    fn allocate(
        &self,
        run: &Arc<Run>,
        intent: NodeId,
        label: &str,
        check: bool,
    ) -> Result<String, String> {
        let mut probes = self.probes.lock().expect("probes poisoned");
        probes.retain(|_, (r, _)| r.strong_count() > 0);
        let mine = |r: &Weak<Run>| std::ptr::eq(r.as_ptr(), Arc::as_ptr(run));
        if probes.values().filter(|(r, _)| mine(r)).count() >= MAX_PROBES_PER_RUN {
            return Err(format!(
                "this run already has {MAX_PROBES_PER_RUN} callback URLs"
            ));
        }
        let random: [u8; 12] = rand::random();
        let token = random
            .iter()
            .fold("oob".to_string(), |s, b| s + &format!("{b:02x}"));
        let label: String = label
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' '))
            .take(40)
            .collect();
        let probe = Probe {
            token: token.clone(),
            label: if label.trim().is_empty() {
                "probe".into()
            } else {
                label.trim().into()
            },
            intent,
            hits: Vec::new(),
            check,
        };
        probes.insert(token.clone(), (Arc::downgrade(run), probe));
        Ok(token)
    }

    /// The probe behind a token or callback URL, if it belongs to `run`.
    fn find(&self, run: &Run, text: &str) -> Option<Probe> {
        let token = TOKEN.find(text)?.as_str();
        let probes = self.probes.lock().expect("probes poisoned");
        let (owner, probe) = probes.get(token)?;
        std::ptr::eq(owner.as_ptr(), run).then(|| probe.clone())
    }

    /// Waits up to `wait` for a callback on `token`.
    async fn wait(&self, run: &Run, token: &str, wait: Duration) -> Option<Probe> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let arrived = self.arrived.notified();
            tokio::pin!(arrived);
            arrived.as_mut().enable();
            let p = self.find(run, token)?;
            if !p.hits.is_empty() || tokio::time::timeout_at(deadline, arrived).await.is_err() {
                return Some(p);
            }
        }
    }

    pub fn saved(&self, run: &Run) -> Vec<Probe> {
        self.probes
            .lock()
            .expect("probes poisoned")
            .values()
            .filter(|(r, p)| std::ptr::eq(r.as_ptr(), run) && !p.check)
            .map(|(_, p)| p.clone())
            .collect()
    }

    /// Takes up the callback URLs of a run that is resumed.
    pub fn restore(&self, run: &Arc<Run>, saved: Vec<Probe>) {
        let mut probes = self.probes.lock().expect("probes poisoned");
        for p in saved {
            probes.insert(p.token.clone(), (Arc::downgrade(run), p));
        }
    }

    /// Notes a callback. The first on a probe becomes a fact in the graph and
    /// wakes the planner, since the worker that sent it may be gone.
    async fn hit(&self, token: &str, hit: Hit) {
        let news = {
            let mut probes = self.probes.lock().expect("probes poisoned");
            let Some((run, probe)) = probes.get_mut(token) else {
                return;
            };
            if probe.hits.len() >= MAX_HITS {
                return;
            }
            probe.hits.push(hit);
            let first = probe.hits.len() == 1 && !probe.check;
            first.then(|| (run.upgrade(), probe.clone()))
        };
        self.arrived.notify_waiters();
        if let Some((Some(run), probe)) = news {
            announce(&run, &probe);
            crate::checkpoint::save(&run).await;
        }
    }
}

async fn receive(
    State(oob): State<Arc<Oob>>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> &'static str {
    let text = |name: &str| {
        let v = headers.get(name).map(|v| v.as_bytes());
        String::from_utf8_lossy(v.unwrap_or_default()).into_owned()
    };
    let named = format!("{uri}\n{}", text("host").to_ascii_lowercase());
    if let Some(t) = TOKEN.find(&named) {
        let agent = text("user-agent")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || " ./-_()".contains(*c))
            .take(80)
            .collect();
        let hit = Hit {
            at: Utc::now(),
            from: from.ip().to_string(),
            method: method.as_str().chars().take(10).collect(),
            agent,
        };
        oob.hit(t.as_str(), hit).await;
    }
    "ok"
}

fn carries(e: &Exchange, token: &str) -> bool {
    e.url.contains(token) || e.request_raw.contains(token)
}

/// The recorded requests that carried the token.
fn origins(run: &Run, token: &str) -> Vec<Exchange> {
    let all = run.ledger.all();
    all.into_iter().filter(|e| carries(e, token)).collect()
}

fn announce(run: &Run, p: &Probe) {
    let from = origins(run, &p.token);
    let ids: Vec<&str> = from.iter().map(|e| e.id.as_str()).take(10).collect();
    let sent = if ids.is_empty() {
        "no recorded request carries it as is".to_string()
    } else {
        format!("sent in {}", ids.join(", "))
    };
    let host = from.first().map(|e| e.host.clone());
    let title = format!("Out-of-band callback received for probe {}", p.label);
    let detail = format!("Token {}, {sent}. {}", p.token, hits(p));
    let id = run
        .graph
        .lock()
        .expect("graph poisoned")
        .add_fact(p.intent, &title, &detail, host);
    tracing::info!("callback on {} recorded as n{id}", p.label);
    run.control
        .events
        .thinking("testing", &format!("n{id}: {title} ({sent})"));
    run.control.wake_planner.notify_one();
}

fn hits(p: &Probe) -> String {
    let lines: Vec<String> = p
        .hits
        .iter()
        .map(|h| {
            let at = h.at.format("%H:%M:%S UTC");
            format!("{} from {} at {at}, agent {:?}", h.method, h.from, h.agent)
        })
        .collect();
    format!("{} callback(s): {}", p.hits.len(), lines.join("; "))
}

fn enabled(run: &Run) -> Result<&Arc<Oob>, String> {
    run.oob
        .as_ref()
        .ok_or_else(|| "callbacks are not configured for this run".into())
}

pub async fn probe(run: &Arc<Run>, intent: NodeId, label: &str) -> Result<String, String> {
    let oob = enabled(run)?;
    let token = oob.allocate(run, intent, label, false)?;
    // A callback can come after a restart, so the token must outlive one.
    crate::checkpoint::save(run).await;
    Ok(format!(
        "callback URL: {}\ntoken: {token}\nPut the URL in your payload as it is, then call \
         oob_check with the token.",
        oob.url(&token)
    ))
}

pub async fn check(run: &Run, token: &str, wait_secs: u64) -> Result<String, String> {
    let wait = Duration::from_secs(wait_secs.min(60));
    let p = enabled(run)?
        .wait(run, token, wait)
        .await
        .ok_or("no such token in this run")?;
    if p.hits.is_empty() {
        return Ok(
            "no callback yet. If one comes later it is recorded as a fact and the planner sees it."
                .into(),
        );
    }
    let from: Vec<String> = origins(run, &p.token).into_iter().map(|e| e.id).collect();
    Ok(format!(
        "CALLBACK RECEIVED on probe {}. {}\nRequests that carried the token: {}",
        p.label,
        hits(&p),
        if from.is_empty() {
            "none as is".into()
        } else {
            from.join(", ")
        }
    ))
}

/// The request with every use of `old` replaced by `new`.
fn with_token(ex: &Exchange, old: &str, new: &str) -> Option<Exchange> {
    let mut out = ex.clone();
    let r = out.replay.as_mut()?;
    for (_, v) in &mut r.headers {
        *v = v.replace(old, new);
    }
    r.body = r.body.take().map(|b| b.replace(old, new));
    r.wire = r.wire.take().map(|b| b.replace(old, new));
    out.url = out.url.replace(old, new);
    let r = out.replay.as_ref()?;
    let there = out.url.contains(new)
        || r.headers.iter().any(|(_, v)| v.contains(new))
        || [&r.body, &r.wire]
            .into_iter()
            .flatten()
            .any(|b| b.contains(new));
    there.then_some(out)
}

/// The cited request that carried the token, if it can be sent again.
pub fn plan(run: &Run, token: &str, request_ids: &[String]) -> Result<Exchange, String> {
    let p = enabled(run)?
        .find(run, token)
        .ok_or("callback_token is not a token of this run")?;
    let place = |u: &str| {
        let u = url::Url::parse(u).ok()?;
        Some((u.host_str()?.to_string(), u.port_or_known_default()))
    };
    let own = place(&enabled(run)?.base);
    if p.hits.is_empty() {
        return Err("no callback has arrived on that token".into());
    }
    request_ids
        .iter()
        .filter_map(|id| run.ledger.get(id))
        // A request sent straight to the listener proves nothing.
        .filter(|e| place(&e.url) != own)
        .find(|e| with_token(e, &p.token, &p.token).is_some())
        .ok_or_else(|| {
            "none of the cited requests carries the callback token in a form that can be sent \
             again (encoded payloads and races cannot)"
                .into()
        })
}

/// Sends the request again with a token the model has never seen. A callback
/// on that token can only come from this request being processed.
pub async fn prove(run: &Arc<Run>, intent: NodeId, token: &str, original: &Exchange) -> Receipt {
    let sent = async {
        let oob = enabled(run)?;
        let old = oob.find(run, token).ok_or("the token is gone")?.token;
        let new = oob.allocate(run, intent, "check", true)?;
        let ex = with_token(original, &old, &new).ok_or("the token could not be replaced")?;
        let repeat =
            crate::prove::repeat(&run.net, &run.identities, &run.ledger, Some(intent), &ex).await?;
        let p = oob.wait(run, &new, PROOF_WAIT).await;
        Ok::<_, String>((repeat, p.is_some_and(|p| !p.hits.is_empty())))
    };
    let (repeat, came) = match sent.await {
        Ok(v) => v,
        Err(e) => {
            return Receipt::inconclusive(format!(
                "request {} was not sent again: {e}",
                original.id
            ));
        }
    };
    let (verdict, outcome, note) = if came {
        (
            Verdict::Reproduced,
            Outcome::Shown,
            "a fresh callback URL in the same request was fetched",
        )
    } else {
        (
            Verdict::Inconclusive,
            Outcome::Unclear,
            "no callback came to a fresh URL in the same request",
        )
    };
    Receipt {
        verdict,
        reason: format!("{} sent again: {note}", original.id),
        checks: vec![Check {
            role: Role::Proof,
            request: original.id.clone(),
            repeat: Some(repeat.id),
            identity: original.identity.clone(),
            status: repeat.status,
            outcome,
            note: note.into(),
        }],
        by: None,
        at: Utc::now(),
    }
}
