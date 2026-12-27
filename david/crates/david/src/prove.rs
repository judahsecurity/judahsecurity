//! Sends the requests of a finding again, so code and not the model decides
//! whether the vulnerability is there. Every repeat goes through the same
//! scope check, pacing and recording as the first request, as the same test
//! account, and never comes from the read cache.

use david_core::proof::Plan;
use david_core::{Exchange, NodeId, Receipt, Replayable, TrafficLedger};

use crate::identities::{Identities, Identity, scrub};
use crate::net::{HttpCall, Net};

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
/// session value itself is not kept: the value must not be stored.
pub fn replayable(
    all: &Identities,
    headers: &[(String, String)],
    body: Option<&str>,
) -> Option<Replayable> {
    let secrets = all.secrets();
    let clean = |t: &str| !secrets.iter().any(|(s, _)| t.contains(s.as_str()));
    let ok = headers.iter().all(|(_, v)| clean(v)) && body.is_none_or(clean);
    ok.then(|| Replayable {
        headers: headers.to_vec(),
        body: body.map(str::to_string),
    })
}

/// Sends one recorded request again. The repeat is recorded in `ledger`.
async fn repeat(
    net: &Net,
    identities: &Identities,
    ledger: &TrafficLedger,
    intent: Option<NodeId>,
    original: &Exchange,
) -> Result<Exchange, String> {
    let recipe = original
        .replay
        .as_ref()
        .ok_or("the request was not recorded in a form that can be sent again")?;
    let identity = identities.resolve_name(original.identity.as_deref())?;
    let mut headers = recipe.headers.clone();
    if let Some(id) = identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: original.method.clone(),
        url: original.url.clone(),
        headers,
        body: recipe.body.clone(),
        redact: identities.secrets(),
    };
    let mut ex = net
        .send_for(&call, intent, crate::governor::Purpose::Proof)
        .await?;
    if let Some(id) = identity {
        settle_identity(identities, id, &mut ex);
    }
    ex.replay = Some(recipe.clone());
    ex.id = ledger.record(ex.clone());
    Ok(ex)
}

/// Carries out a plan. The caller has cleared any request that changes data.
pub async fn check(
    net: &Net,
    identities: &Identities,
    ledger: &TrafficLedger,
    intent: Option<NodeId>,
    plan: &Plan,
) -> Receipt {
    let mut repeats = Vec::new();
    for original in plan.requests() {
        repeats.push(repeat(net, identities, ledger, intent, original).await);
    }
    plan.judge(&repeats)
}
