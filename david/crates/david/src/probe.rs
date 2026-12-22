//! The scoped race probe: race a state-changing request with a canary in
//! each copy, then read the state back and count how many copies took
//! effect.
//!
//! A race's responses can mislead: every copy may say "OK" while only one
//! was applied, or the app may apply several while answering errors. The
//! probe measures the effect instead. Each copy carries its own canary (a
//! value the worker places where the request leaves a mark: a note, a name,
//! a reference) and a readback request shows the state before and after.
//! Code counts the canaries that landed and compares them with how many
//! times a correct app allows the action. Landed canaries are exact text in
//! the readback response, so the worker can cite them as a finding's quotes.

use david_core::Exchange;

use crate::net::HttpCall;
use crate::race::RaceSpec;
use crate::run::{Run, WriteRequest, is_safe_method};
use crate::tools::RaceProbeInput;

/// A canary per copy: unlikely anywhere else, and harmless in any field.
pub fn canaries(copies: usize) -> Vec<String> {
    let tag = format!("{:06x}", rand::random::<u32>() & 0xff_ffff);
    (0..copies)
        .map(|i| format!("dvd{tag}c{:02}", i + 1))
        .collect()
}

/// What the readback shows: which copies took effect.
pub struct Verdict {
    pub landed: Vec<usize>,
    pub text: String,
}

/// Compares the readback before and after with the copies' canaries.
pub fn judge(
    before: &str,
    after: &str,
    canaries: &[String],
    successes: usize,
    allowed: usize,
) -> Verdict {
    let landed: Vec<usize> = canaries
        .iter()
        .enumerate()
        .filter(|(_, c)| after.contains(c.as_str()) && !before.contains(c.as_str()))
        .map(|(i, _)| i)
        .collect();
    let n = landed.len();
    let text = if n > allowed {
        format!(
            "RACE: {n} of {} copies took effect, where a correct app allows {allowed}. The readback \
             shows their canaries: {}.",
            canaries.len(),
            landed
                .iter()
                .map(|&i| canaries[i].as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    } else if n == 0 && successes > 0 {
        format!(
            "No canary shows in the readback, although {successes} copies answered 2xx: the \
             readback may not show the state this request changes. Pick a readback that does."
        )
    } else {
        format!(
            "No race seen: {n} of {} copies took effect (allowed {allowed}); {successes} answered 2xx.",
            canaries.len()
        )
    };
    Verdict { landed, text }
}

fn has_placeholder(i: &RaceProbeInput) -> bool {
    i.url.contains("{{canary}}")
        || i.body.as_deref().is_some_and(|b| b.contains("{{canary}}"))
        || i.headers.iter().any(|h| h.value.contains("{{canary}}"))
}

pub async fn race_probe(
    run: &std::sync::Arc<Run>,
    intent: usize,
    i: RaceProbeInput,
) -> Result<String, String> {
    if !has_placeholder(&i) {
        return Err(
            "put {{canary}} where the request leaves a value of your choosing (a note, a \
                    name, a reference), so each copy's effect can be seen in the readback"
                .into(),
        );
    }
    if !(2..=crate::race::MAX_COPIES).contains(&i.copies) {
        return Err(format!(
            "copies must be between 2 and {}",
            crate::race::MAX_COPIES
        ));
    }
    let readback_method = i.readback_method.clone().unwrap_or_else(|| "GET".into());
    if !is_safe_method(&readback_method) {
        return Err("the readback must be a GET, HEAD or OPTIONS request".into());
    }
    let (url, host) = run
        .net
        .check_url(&i.url.replace("{{canary}}", "x"))
        .map_err(|e| format!("race request: {e}"))?;
    let _ = url;
    let (_, readback_host) = run.net.check_url(&i.readback_url)?;
    if readback_host != host {
        return Err("the readback must be on the same host as the raced request".into());
    }
    let allowed = i.allowed.unwrap_or(1) as usize;

    // The copies are writes: the policy, the limits and the host's lock.
    crate::worker::acquire_lease(run, intent, &host).await?;
    run.approver
        .approve(WriteRequest {
            intent,
            tool: "race_probe",
            method: &i.method,
            url: &i.url,
            host: &host,
            requests: i.copies as u32,
        })
        .await?;

    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    let mut headers: Vec<(String, String)> = i
        .headers
        .iter()
        .map(|h| (h.name.clone(), h.value.clone()))
        .collect();
    if let Some(id) = identity {
        id.apply(&mut headers);
    }
    let settle = |mut ex: Exchange| -> String {
        if let Some(id) = identity {
            crate::worker::settle(run, id, &mut ex);
        }
        run.graph
            .lock()
            .expect("graph poisoned")
            .touch_asset(&ex.host, Some(intent));
        run.ledger.record(ex)
    };
    let readback = || {
        let mut h = Vec::new();
        if let Some(id) = identity {
            id.apply(&mut h);
        }
        HttpCall {
            method: readback_method.clone(),
            url: i.readback_url.clone(),
            headers: h,
            body: None,
            redact: run.identities.secrets(),
        }
    };

    let before = run.net.send(&readback(), Some(intent)).await?;
    let before_text = format!("{}\n{}", before.response_head, before.response_body);
    let before_id = settle(before);

    let marks = canaries(i.copies);
    let spec = RaceSpec {
        method: i.method.clone(),
        url: url::Url::parse(&i.url.replace("{{canary}}", "%7B%7Bcanary%7D%7D"))
            .map_err(|e| e.to_string())?,
        host: host.clone(),
        headers,
        body: i.body.clone(),
        copies: i.copies,
        canaries: marks.clone(),
    };
    let _ticket = run.net.governor().acquire(&host).await?;
    let out = match i.mode.as_deref().unwrap_or("last_byte") {
        "last_byte" => crate::race::race(&spec, run.net.allow_internal(), Some(intent)).await?,
        "single_packet" => {
            crate::h2race::race_h2(&spec, run.net.allow_internal(), Some(intent)).await?
        }
        m => return Err(format!("mode {m:?} must be last_byte or single_packet")),
    };
    drop(_ticket);
    let mut rows = Vec::new();
    let mut successes = 0;
    for (k, ex) in out.exchanges.into_iter().enumerate() {
        if ex.status.is_some_and(|s| (200..300).contains(&s)) {
            successes += 1;
        }
        let status = ex
            .status
            .map(|s| s.to_string())
            .unwrap_or_else(|| ex.error.clone().unwrap_or_else(|| "no response".into()));
        let id = settle(ex);
        rows.push((id, marks[k].clone(), status));
    }

    let after = run.net.send(&readback(), Some(intent)).await?;
    let after_text = format!("{}\n{}", after.response_head, after.response_body);
    let after_id = settle(after);

    let v = judge(&before_text, &after_text, &marks, successes, allowed);
    let mut s = format!(
        "race probe: {} copies of {} {} released within {} us.\nreadback before: {before_id}; after: {after_id}\n",
        i.copies,
        i.method.to_ascii_uppercase(),
        i.url,
        out.release_spread.as_micros()
    );
    for (k, (id, mark, status)) in rows.iter().enumerate() {
        s.push_str(&format!(
            "- {id}: canary {mark} -> {status}{}\n",
            if v.landed.contains(&k) {
                " (took effect)"
            } else {
                ""
            }
        ));
    }
    s.push_str(&v.text);
    if v.landed.len() > allowed {
        s.push_str(&format!(
            "\nTo record it, cite {after_id} and the copies that took effect, and quote the landed \
             canaries from {after_id}."
        ));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_canaries_that_landed_after() {
        let c = canaries(4);
        assert_eq!(c.len(), 4);
        assert!(c[0].ends_with("c01") && c[3].ends_with("c04"));
        assert_ne!(canaries(1)[0][3..9], c[0][3..9], "a new tag per probe");
        let after = format!("notes: {} {} {}", c[0], c[2], "old");
        let v = judge("notes: old", &after, &c, 4, 1);
        assert_eq!(v.landed, vec![0, 2]);
        assert!(v.text.starts_with("RACE: 2 of 4"), "{}", v.text);
        let v = judge("notes:", &format!("notes: {}", c[1]), &c, 4, 1);
        assert!(v.text.starts_with("No race seen: 1 of 4"), "{}", v.text);
        let v = judge("x", "x", &c, 3, 1);
        assert!(v.text.contains("may not show the state"), "{}", v.text);
        // A canary already present before does not count.
        let v = judge(&c[0], &format!("{} {}", c[0], c[1]), &c, 2, 0);
        assert_eq!(v.landed, vec![1]);
    }
}
