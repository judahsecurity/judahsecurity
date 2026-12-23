//! Sends the requests of a finding again, so code and not the model decides
//! whether the vulnerability is there. Every repeat goes through the same
//! scope check, pacing and recording as the first request, as the same test
//! account, and never comes from the read cache.

use david_core::proof::Plan;
use david_core::{Exchange, NodeId, Receipt, Replayable, TrafficLedger, dedup};

use crate::identities::{Identities, Identity, scrub};
use crate::reach::{Bare, RENEWED, Reach};
use crate::{blind, browser, race_proof};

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

/// The check of a finding, or why its citations do not allow one.
pub fn plan(
    ledger: &TrafficLedger,
    request_ids: &[String],
    quotes: &[String],
    control: Option<&str>,
    vuln_type: &str,
) -> Result<Plan, String> {
    let access = dedup::is_access_control(vuln_type);
    let plan = Plan::new(ledger, request_ids, quotes, control, access)?;
    // A comparison or a race can also say that nothing was found.
    for p in &plan.proofs {
        let (what, says) = match p.original.method.as_str() {
            blind::METHOD => ("comparison", blind::PROOFS),
            race_proof::METHOD => ("race", race_proof::PROOFS),
            _ => continue,
        };
        if !p.quotes.iter().any(|q| says.contains(&q.trim())) {
            return Err(format!(
                "{what} {} proves something only with the quote \"{}\" or \"{}\"",
                p.original.id, says[0], says[1]
            ));
        }
    }
    // Text on a page may only be displayed; a dialog shows that script ran.
    if dedup::normalize_class(vuln_type).as_deref() == Some("xss")
        && let Some(p) = plan.proofs.iter().find(|p| {
            p.original.method == browser::METHOD
                && !p.quotes.iter().any(|q| browser::in_dialog(&p.original, q))
        })
    {
        return Err(format!(
            "visit {} does not show that script ran: quote the text of a dialog your payload opened",
            p.original.id
        ));
    }
    Ok(plan)
}

/// Sends one recorded request, or makes one browser visit, again. The repeat
/// is recorded in `ledger`.
async fn repeat(
    cx: &Reach<'_>,
    ledger: &TrafficLedger,
    intent: Option<NodeId>,
    original: &Exchange,
) -> Result<Exchange, String> {
    let recipe = original
        .replay
        .as_ref()
        .ok_or("the request was not recorded in a form that can be sent again")?;
    let identity = cx.identities.resolve_name(original.identity.as_deref())?;
    if original.method == browser::METHOD {
        let v = browser::repeat(cx, ledger, intent, original, identity).await?;
        return match v.page.error.or(v.page.step_error) {
            // A page that does not get as far as before shows nothing either way.
            Some(e) => Err(format!("the browser visit did not complete: {e}")),
            None => Ok(v.entry),
        };
    }
    if original.method == blind::METHOD {
        return blind::repeat(cx, ledger, intent, original, identity).await;
    }
    if original.method == race_proof::METHOD {
        return race_proof::repeat(cx, ledger, intent, original, identity).await;
    }
    let bare = Bare {
        method: original.method.clone(),
        url: original.url.clone(),
        headers: recipe.headers.clone(),
        body: recipe.body.clone(),
    };
    let sent = cx.send(&bare, identity, intent).await?;
    let record = |mut ex: Exchange| {
        ex.replay = Some(recipe.clone());
        ex.id = ledger.record(ex.clone());
        ex
    };
    let first = record(sent.first);
    match sent.again {
        Some(again) => Ok(record(again)),
        None if sent.renewed => Err(RENEWED.into()),
        None => Ok(first),
    }
}

/// Carries out a plan. The caller has cleared any request that changes data.
pub async fn check(
    cx: &Reach<'_>,
    ledger: &TrafficLedger,
    intent: Option<NodeId>,
    plan: &Plan,
) -> Receipt {
    let mut repeats = Vec::new();
    for original in plan.requests() {
        repeats.push(repeat(cx, ledger, intent, original).await);
    }
    // What a dialog showed must be in a dialog again: the same text merely
    // displayed on the page is what a fixed page would do.
    for (p, r) in plan.proofs.iter().zip(&mut repeats) {
        let Ok(r) = r else { continue };
        for q in &p.quotes {
            if browser::in_dialog(&p.original, q) && !browser::in_dialog(r, q) {
                for t in [&mut r.response_body, &mut r.response_head] {
                    *t = t.replace(q.as_str(), "[not in a dialog]");
                }
            }
        }
    }
    plan.judge(&repeats)
}
