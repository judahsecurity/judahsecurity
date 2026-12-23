//! Sends the requests of a finding again, so code and not the model decides
//! whether the vulnerability is there. Every repeat goes through the same
//! scope check, pacing and recording as the first request, as the same test
//! account, and never comes from the read cache.

use david_core::proof::Plan;
use david_core::{Exchange, NodeId, Receipt, Replayable, TrafficLedger};

use std::time::Duration;

use crate::governor::parse_retry_after;
use crate::identities::{Identities, Identity, scrub};
use crate::net::{HttpCall, Net};
use crate::wire::{self, Peer, Sequence, Spec};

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
        wire: None,
    })
}

/// Whether sending the request again could change something on the target.
pub fn changes_state(ex: &Exchange) -> bool {
    match ex.replay.as_ref().and_then(|r| r.wire.as_ref()) {
        Some(raw) => !crate::wire::only_reads(raw.as_bytes()),
        None => !crate::run::is_safe_method(&ex.method),
    }
}

const RAW_TIMEOUT: Duration = Duration::from_secs(20);

/// Sends raw requests on one connection to the host of `url`, with the same
/// scope check and pacing as any request. The caller has cleared any that may
/// change data, and records what comes back.
pub async fn send_raw(
    net: &Net,
    url: &str,
    sni: Option<String>,
    specs: &[Spec],
    timeout: Duration,
    intent: Option<NodeId>,
) -> Result<Sequence, String> {
    let (url, host) = net.check_url(url)?;
    if let Some(name) = &sni {
        net.scope().check(name).map_err(|e| e.to_string())?;
    }
    let mut built = Vec::new();
    for s in specs {
        let b = wire::build(s, &url)?;
        wire::check_hosts(net.scope(), &b.bytes)?;
        built.push(b);
    }
    let peer = Peer { host, url, sni };
    let addr = wire::resolve(&peer, net.allow_internal()).await?;
    let gov = net.governor();
    let _ticket = gov.acquire(&peer.host).await?;
    let sent = wire::sequence(&peer, addr, &built, timeout, intent).await?;
    gov.note_burst(&peer.host, built.len() as u64 - 1);
    for ex in &sent.exchanges {
        let retry = ex
            .response_head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
            .and_then(|(_, v)| parse_retry_after(v.trim()));
        gov.record(&peer.host, ex.status, retry);
    }
    Ok(sent)
}

/// Sends one recorded request again. The repeat is recorded in `ledger`.
pub async fn repeat(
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
    if let Some(raw) = &recipe.wire {
        let spec = Spec {
            raw: Some(raw.clone()),
            ..Spec::default()
        };
        let mut sent = send_raw(net, &original.url, None, &[spec], RAW_TIMEOUT, intent).await?;
        let mut ex = sent.exchanges.remove(0);
        ex.replay = Some(recipe.clone());
        ex.id = ledger.record(ex.clone());
        return Ok(ex);
    }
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
    let mut ex = net.send(&call, intent).await?;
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
