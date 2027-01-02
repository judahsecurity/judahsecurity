//! Sends the requests of a finding again, so code and not the model decides
//! whether the vulnerability is there. Every repeat goes through the same
//! scope check, pacing and recording as the first request, as the same test
//! account, and never comes from the read cache.

use std::time::Duration;

use david_core::delay::{AnyPlan, FIRST_DELAY, SCHEDULE, Sample, Timed, judge_delay};
use david_core::probe::{Asked, Filled, Probe, ROUNDS, condition, unusable};
use david_core::proof::{Outcome, Plan};
use david_core::{Exchange, NodeId, Receipt, Replayable, TrafficLedger};

use crate::callbacks::Callbacks;
use crate::identities::{Identities, Identity, scrub};
use crate::net::{HttpCall, Net};
use crate::sandbox::SandboxClient;

/// Notes on an exchange who sent it, takes over cookies the response set, and
/// removes the session from what is recorded.
pub fn settle_identity(all: &Identities, id: &Identity, ex: &mut Exchange) {
    id.absorb_set_cookie(&ex.response_head);
    ex.identity = Some(id.name.clone());
    let secrets = all.secrets();
    ex.request_raw = scrub(&ex.request_raw, &secrets);
    ex.response_head = scrub(&ex.response_head, &secrets);
    ex.response_body = scrub(&ex.response_body, &secrets);
}

/// The part of a request to keep for a repeat. `headers` are the ones the
/// model set, before the account's session was added. A request that carries a
/// secret (`secrets`) is not kept: the value must not be stored.
pub fn replayable(
    secrets: &[(String, String)],
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Option<Replayable> {
    let clean = |t: &str| !secrets.iter().any(|(s, _)| t.contains(s.as_str()));
    let ok = headers.iter().all(|(_, v)| clean(v))
        && body.is_none_or(|b| clean(&String::from_utf8_lossy(b)));
    ok.then(|| Replayable::new(headers.to_vec(), body))
}

/// What a repeat is sent with. It is recorded in `ledger`.
pub struct Sender<'a> {
    pub net: &'a Net,
    pub identities: &'a Identities,
    pub ledger: &'a TrafficLedger,
    /// For pages opened in a browser.
    pub sandbox: Option<&'a SandboxClient>,
    /// For findings shown by a callback.
    pub callbacks: Option<&'a Callbacks>,
    pub intent: Option<NodeId>,
}

/// Sends one recorded request again, or opens the page again. A request that
/// carried a callback address gets a new one. With `wait`, the result is the
/// callback that reaches it in that time, one with all of `quotes` if there is.
async fn repeat(
    s: &Sender<'_>,
    original: &Exchange,
    quotes: &[String],
    wait: Option<Duration>,
) -> Result<Exchange, String> {
    if let Some(v) = &original.visit {
        let (id, _) = crate::browser::open(
            s,
            &original.url,
            original.identity.as_deref(),
            &v.recipe,
            v.changes_data,
        )
        .await?;
        return s.ledger.get(&id).ok_or("the visit was not recorded".into());
    }
    let Sender {
        identities,
        ledger,
        callbacks,
        ..
    } = *s;
    let mut recipe = original
        .replay
        .clone()
        .ok_or("the request was not recorded in a form that can be sent again")?;
    if let Some(wire) = &recipe.wire {
        return crate::raw::again(s, original, wire).await;
    }
    let mut url = original.url.clone();
    let mut address = None;
    if wait.is_some() && callbacks.is_none() {
        return Err(
            "it needs the callback server, which is not running here (see --oob-url), or is \
             itself in scope"
                .into(),
        );
    }
    if let (Some(old), Some(callbacks)) = (&original.callback, callbacks) {
        let new = callbacks.address();
        url = old.swap(&new, &url);
        recipe = old.swap_request(&new, &recipe)?;
        address = Some((callbacks, new));
    }
    let identity = identities.resolve_name(original.identity.as_deref())?;
    let mut headers = recipe.headers.clone();
    if let Some(id) = &identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: original.sent_method().to_string(),
        url,
        headers,
        body: recipe.bytes()?,
        redact: identities.secrets(),
    };
    let mut ex = crate::logins::send(s, identity.as_ref(), call).await?;
    if let Some(id) = &identity {
        settle_identity(identities, id, &mut ex);
    }
    ex.replay = Some(recipe);
    ex.callback = address.as_ref().map(|(_, a)| a.clone());
    ex.id = ledger.record(ex.clone());
    let Some((callbacks, address)) = address else {
        return Ok(ex);
    };
    callbacks.plant(&ex);
    let Some(wait) = wait else {
        return Ok(ex);
    };
    let good = |c: &Exchange| quotes.iter().all(|q| c.contains(q));
    let mut came = callbacks
        .wait(&address.token, wait, ledger, identities, good)
        .await;
    callbacks.shown(&came);
    let best = came.iter().position(good).unwrap_or(0);
    Ok(if came.is_empty() {
        ex
    } else {
        came.swap_remove(best)
    })
}

/// Sends a request with the delays of the schedule. Stops at the first answer
/// that decides nothing or shows no delay.
pub async fn time(
    s: &Sender<'_>,
    method: &str,
    identity: Option<&str>,
    timed: &Timed,
) -> Vec<Sample> {
    let mut samples = Vec::new();
    for seconds in SCHEDULE {
        let repeat = send_timed(s, method, identity, timed.with(seconds)).await;
        let failed = !repeat.as_ref().is_ok_and(|r| r.error.is_none());
        samples.push(Sample { seconds, repeat });
        // The first delay has no effect, or a harmful one: no more of them.
        let first_delay = seconds > 0 && samples.len() == FIRST_DELAY;
        if failed || (first_delay && judge_delay(&samples, None).0 != Outcome::Shown) {
            break;
        }
    }
    samples
}

async fn send_timed(
    s: &Sender<'_>,
    method: &str,
    identity: Option<&str>,
    timed: Timed,
) -> Result<Exchange, String> {
    let (url, headers, body) = timed.filled();
    let filled = (url, headers, body.map(String::into_bytes));
    send_filled(s, method, identity, filled, |ex| ex.timed = Some(timed)).await
}

/// Asks all conditions of a test with new numbers. Stops when a request gets
/// no usable answer, since the test then decides nothing.
pub async fn ask(
    s: &Sender<'_>,
    method: &str,
    identity: Option<&str>,
    probe: &Probe,
) -> Vec<Asked> {
    let mut asked = Vec::new();
    for truth in ROUNDS {
        let a = ask_one(s, method, identity, probe, truth).await;
        let failed = !a.repeat.as_ref().is_ok_and(|r| unusable(r).is_none());
        asked.push(a);
        if failed {
            break;
        }
    }
    asked
}

/// Sends the normal value, with a condition behind it if `truth` is given.
pub async fn ask_one(
    s: &Sender<'_>,
    method: &str,
    identity: Option<&str>,
    probe: &Probe,
    truth: Option<bool>,
) -> Asked {
    let value = match truth {
        None => Some(probe.normal.clone()),
        Some(t) => condition(&probe.normal, &probe.context, t, rand::random()),
    };
    let Some(value) = value else {
        return Asked {
            truth,
            value: String::new(),
            repeat: Err(format!("unknown kind of injection {:?}", probe.context)),
        };
    };
    let probe = Box::new(Probe {
        truth,
        ..probe.clone()
    });
    let repeat = match probe.template.fill(&value) {
        Ok(filled) => send_filled(s, method, identity, filled, |ex| ex.probe = Some(probe)).await,
        Err(e) => Err(e),
    };
    Asked {
        truth,
        value,
        repeat,
    }
}

/// Sends a request that was filled in, and records it. `mark` notes on the
/// record what it was for.
pub async fn send_filled(
    s: &Sender<'_>,
    method: &str,
    identity: Option<&str>,
    (url, mut headers, body): Filled,
    mark: impl FnOnce(&mut Exchange),
) -> Result<Exchange, String> {
    let replay = replayable(
        &s.identities.configured_secrets(),
        &headers,
        body.as_deref(),
    );
    let identity = s.identities.resolve_name(identity)?;
    if let Some(id) = &identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: method.to_string(),
        url,
        headers,
        body,
        redact: s.identities.secrets(),
    };
    let mut ex = crate::logins::send(s, identity.as_ref(), call).await?;
    if let Some(id) = &identity {
        settle_identity(s.identities, id, &mut ex);
    }
    ex.replay = replay;
    mark(&mut ex);
    ex.id = s.ledger.record(ex.clone());
    Ok(ex)
}

/// Carries out a plan. The caller has cleared any request that changes data.
pub async fn check(sender: &Sender<'_>, plan: &AnyPlan) -> Receipt {
    match plan {
        AnyPlan::Response(p) => check_responses(sender, p).await,
        AnyPlan::Delay(p) => {
            let identity = p.proof.identity.as_deref();
            p.judge(&time(sender, &p.proof.method, identity, &p.timed).await)
        }
        AnyPlan::Desync(p) => p.judge(&crate::smuggle::full(sender, &p.proof.url, &p.desync).await),
        AnyPlan::Race(p) => {
            let identity = p.proof.identity.as_deref();
            let (rounds, stopped) = crate::confirm::rounds(sender, &p.race, p.most, identity).await;
            p.judge(&rounds, stopped)
        }
        AnyPlan::Condition(p) => {
            let identity = p.proof.identity.as_deref();
            p.judge(&ask(sender, &p.proof.method, identity, &p.probe).await)
        }
    }
}

async fn check_responses(sender: &Sender<'_>, plan: &Plan) -> Receipt {
    // As long as the slowest callback may take, for the control too: a short
    // look would find nothing whatever the control does.
    let slowest = plan
        .requests()
        .filter_map(|e| e.received.as_ref().map(|r| r.after_ms))
        .max();
    let wait = slowest.map(|ms| sender.callbacks.map_or(Duration::ZERO, |c| c.patience(ms)));
    let mut repeats = Vec::new();
    for (n, original) in plan.requests().enumerate() {
        let proof = plan.proofs.get(n);
        let quotes = proof.map_or(&[][..], |p| &p.quotes);
        // A proof that is a response stays one, even if a callback comes too.
        let wait = wait.filter(|_| proof.is_none() || original.received.is_some());
        repeats.push(repeat(sender, original, quotes, wait).await);
    }
    plan.judge(&repeats)
}
