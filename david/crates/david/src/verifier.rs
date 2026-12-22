//! The independent verifier: replays a confirmed finding's proof.
//!
//! When a worker's finding passes the evidence check, David (not the model)
//! sends the cited requests again and checks the proof holds on the fresh
//! responses: every quote is back, or the differential still differs. A
//! request made as a test account is sent with that account's current
//! session. Only read-only requests are replayed: a state-changing proof
//! would change the target again, so it is recorded as skipped. A proof that
//! does not reproduce turns the finding unverified, with the reason.

use chrono::Utc;
use david_core::{Exchange, Finding, Replay};

use crate::net::HttpCall;
use crate::run::{Run, is_safe_method};

/// Most requests a replay sends.
const REPLAY_MAX: usize = 12;

/// Rebuilds a recorded request: method, URL, headers (without labelled
/// secrets, the account's session is added instead) and body.
fn rebuild(run: &Run, ex: &Exchange) -> Result<HttpCall, String> {
    let (head, body) = ex
        .request_raw
        .split_once("\n\n")
        .unwrap_or((&ex.request_raw, ""));
    let mut headers: Vec<(String, String)> = head
        .lines()
        .skip(1)
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            let (k, v) = (k.trim(), v.trim());
            let framing =
                k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length");
            // A value replaced by a label is a session: the account's own
            // session is put back below.
            let labelled = v.contains(": ") && v.contains('[') && v.contains(']');
            (!framing && !labelled).then(|| (k.to_string(), v.to_string()))
        })
        .collect();
    if let Some(name) = &ex.identity {
        let id = run
            .identities
            .get(name)
            .ok_or_else(|| format!("test account {name} is no longer configured"))?;
        id.apply(&mut headers);
    }
    Ok(HttpCall {
        method: ex.method.clone(),
        url: ex.url.clone(),
        headers,
        body: (!body.is_empty()).then(|| body.to_string()),
        redact: run.identities.secrets(),
    })
}

/// Replays `f`'s proof and returns the outcome.
pub async fn replay(run: &Run, intent: usize, f: &Finding) -> Replay {
    let skip = |reason: String| Replay {
        outcome: "skipped".into(),
        reason,
        request_ids: vec![],
        at: Utc::now(),
    };
    let mut cited: Vec<String> = f.request_ids.clone();
    if let Some(d) = &f.differential {
        for id in d.baseline.iter().chain(d.variant.iter()) {
            if !cited.contains(id) {
                cited.push(id.clone());
            }
        }
    }
    if cited.len() > REPLAY_MAX {
        return skip(format!("the proof cites more than {REPLAY_MAX} requests"));
    }
    let exchanges: Vec<Exchange> = cited.iter().filter_map(|id| run.ledger.get(id)).collect();
    if exchanges.len() != cited.len() {
        return skip("a cited request is missing from the ledger".into());
    }
    if let Some(w) = exchanges.iter().find(|e| !is_safe_method(&e.method)) {
        return skip(format!(
            "the proof includes a {} request; replaying it would change the target again",
            w.method
        ));
    }

    // Old id -> new id.
    let mut map = Vec::new();
    for ex in &exchanges {
        let call = match rebuild(run, ex) {
            Ok(c) => c,
            Err(e) => return skip(e),
        };
        let mut new = match run.net.send(&call, Some(intent)).await {
            Ok(e) => e,
            Err(e) => return skip(format!("the replay could not be sent: {e}")),
        };
        if let Some(name) = &ex.identity
            && let Some(id) = run.identities.get(name)
        {
            id.absorb_set_cookie(&new.response_head);
            new.identity = Some(name.clone());
            let secrets = run.identities.secrets();
            new.request_raw = crate::identities::scrub(&new.request_raw, &secrets);
            new.response_head = crate::identities::scrub(&new.response_head, &secrets);
            new.response_body = crate::identities::scrub(&new.response_body, &secrets);
        }
        let answered = new.status.is_some();
        let new_id = run.ledger.record(new);
        if !answered {
            // No answer says nothing about the flaw.
            return Replay {
                outcome: "skipped".into(),
                reason: format!("the target did not answer the replay ({new_id})"),
                request_ids: vec![new_id],
                at: Utc::now(),
            };
        }
        map.push((ex.id.clone(), new_id));
    }
    let new_ids: Vec<String> = map.iter().map(|(_, n)| n.clone()).collect();
    let renamed = |ids: &[String]| -> Vec<String> {
        ids.iter()
            .filter_map(|id| map.iter().find(|(o, _)| o == id).map(|(_, n)| n.clone()))
            .collect()
    };

    let mut failed = Vec::new();
    if !f.quotes.is_empty() {
        let fresh = renamed(&f.request_ids);
        if let david_core::Verification::Unverified(why) = run.ledger.verify(&fresh, &f.quotes) {
            failed.push(why);
        }
    }
    if let Some(d) = &f.differential
        && let Err(why) = run
            .ledger
            .verify_differential(&renamed(&d.baseline), &renamed(&d.variant))
    {
        failed.push(why);
    }
    let (outcome, reason) = if failed.is_empty() {
        (
            "reproduced",
            "the proof held on fresh responses".to_string(),
        )
    } else {
        ("not_reproduced", failed.join("; "))
    };
    Replay {
        outcome: outcome.into(),
        reason,
        request_ids: new_ids,
        at: Utc::now(),
    }
}
