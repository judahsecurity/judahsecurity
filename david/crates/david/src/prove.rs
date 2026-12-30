//! Sends the requests of a finding again, so code and not the model decides
//! whether the vulnerability is there. Every repeat goes through the same
//! scope check, pacing and recording as the first request, as the same test
//! account, and never comes from the read cache.

use std::time::Duration;

use david_core::proof::Plan;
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
/// configured account's session itself is not kept: the value must not be stored.
pub fn replayable(
    all: &Identities,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Option<Replayable> {
    let secrets = all.configured_secrets();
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

/// Sends one recorded request again, opens the page again, or carries out the
/// probe again. A request that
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
    if let Some(p) = &original.probe {
        return crate::probes::again(s, p).await;
    }
    let Sender {
        net,
        identities,
        ledger,
        intent,
        callbacks,
        ..
    } = *s;
    let mut recipe = original
        .replay
        .clone()
        .ok_or("the request was not recorded in a form that can be sent again")?;
    if let Some(raw) = &recipe.raw_base64 {
        return crate::raw::again(s, original, raw).await;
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
    let mut ex = net.send(&call, intent).await?;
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

/// Carries out a plan. The caller has cleared any request that changes data.
pub async fn check(sender: &Sender<'_>, plan: &Plan) -> Receipt {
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
