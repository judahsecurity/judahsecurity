//! Sends the requests of a finding again, so code and not the model decides
//! whether the vulnerability is there. Every repeat goes through the same
//! scope check, pacing and recording as the first request, as the same test
//! account, and never comes from the read cache.

use david_core::proof::Plan;
use david_core::{Exchange, NodeId, Receipt, Replayable, TrafficLedger};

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
    pub intent: Option<NodeId>,
}

/// Sends one recorded request again, or opens the page again.
async fn repeat(s: &Sender<'_>, original: &Exchange) -> Result<Exchange, String> {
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
        net,
        identities,
        ledger,
        intent,
        ..
    } = *s;
    let recipe = original
        .replay
        .as_ref()
        .ok_or("the request was not recorded in a form that can be sent again")?;
    let identity = identities.resolve_name(original.identity.as_deref())?;
    let mut headers = recipe.headers.clone();
    if let Some(id) = &identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: original.method.clone(),
        url: original.url.clone(),
        headers,
        body: recipe.bytes()?,
        redact: identities.secrets(),
    };
    let mut ex = net.send(&call, intent).await?;
    if let Some(id) = &identity {
        settle_identity(identities, id, &mut ex);
    }
    ex.replay = Some(recipe.clone());
    ex.id = ledger.record(ex.clone());
    Ok(ex)
}

/// Carries out a plan. The caller has cleared any request that changes data.
pub async fn check(sender: &Sender<'_>, plan: &Plan) -> Receipt {
    let mut repeats = Vec::new();
    for original in plan.requests() {
        repeats.push(repeat(sender, original).await);
    }
    plan.judge(&repeats)
}
