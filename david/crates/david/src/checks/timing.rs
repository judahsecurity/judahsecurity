//! Whether a payload's delay shows in the response time: the only sign of an
//! injection whose answer never changes. One slow answer says nothing, so a
//! delay of 0, the delay and twice the delay take turns, and the payload with
//! a delay of 0 is the comparison for each.
//!
//! A measurement is recorded as an exchange of its own, so a finding can cite
//! it and the proof check makes the whole measurement again.

use std::sync::Arc;

use david_core::inputs;
use david_core::{Exchange, NodeId, TIMING, Timing};

use super::Base;
use crate::prove::{Sender, deliver};
use crate::run::Run;
use crate::tools::CheckTimingInput;

const HOLE: &str = "{delay}";
/// What a finding quotes; the control's measurement never says it.
pub const SHOWN: &str = "response time follows the payload's delay: yes";
const NOT_SHOWN: &str = "response time follows the payload's delay: no";
/// Seconds of the shorter delay.
const DELAY: std::ops::RangeInclusive<u64> = 2..=5;

/// A second, in milliseconds. End-to-end tests run on a shorter one.
const SECOND: u64 = if cfg!(test) { 100 } else { 1_000 };

/// Functions that wait for a number of seconds. A delay must come from one:
/// a parameter that is a waiting time by design is no weakness.
const WAITS: &[&str] = &["sleep", "waitfor delay", "receive_message", "timeout /t"];

pub fn validate(payload: &str, delay: u64) -> Result<(), String> {
    let p = payload.to_ascii_lowercase();
    if !payload.contains(HOLE) {
        return Err(format!(
            "write {HOLE} in the payload where the seconds go, such as 1' AND SLEEP({HOLE})-- -"
        ));
    }
    if !WAITS.iter().any(|w| p.contains(w)) {
        return Err(
            "the payload must call something that waits for a number of seconds, such as SLEEP, \
             pg_sleep, WAITFOR DELAY or the shell's sleep"
                .into(),
        );
    }
    if !DELAY.contains(&delay) {
        return Err(format!(
            "delay_seconds must be {} to {}",
            DELAY.start(),
            DELAY.end()
        ));
    }
    Ok(())
}

/// What the times say. `samples` are (seconds asked for, milliseconds taken),
/// with a delay of 0 before and after every other one.
fn judge(samples: &[(u64, u64)], delay: u64) -> Result<bool, String> {
    let zeros: Vec<u64> = samples.iter().filter(|s| s.0 == 0).map(|s| s.1).collect();
    let (min, max) = (
        zeros.iter().min().copied().unwrap_or(0),
        zeros.iter().max().copied().unwrap_or(0),
    );
    if max - min > delay * SECOND / 2 {
        return Err(format!(
            "without a delay the answers took {min} to {max} ms, too uneven to see a delay of \
             {delay} s"
        ));
    }
    // How much longer than both neighbours, which had no delay.
    let extra: Vec<(u64, u64)> = samples
        .windows(3)
        .filter(|w| w[1].0 > 0)
        .map(|w| (w[1].0, w[1].1.saturating_sub(w[0].1.max(w[2].1))))
        .collect();
    let late = |(asked, ms): &(u64, u64)| *ms >= asked * SECOND * 8 / 10;
    if extra.is_empty() || !extra.iter().any(late) {
        return Ok(false);
    }
    if !extra.iter().all(late) {
        return Err("some answers were late and some were not, for the same payload".into());
    }
    let total = |want: u64| -> u64 { extra.iter().filter(|e| e.0 == want).map(|e| e.1).sum() };
    let (single, double) = (total(delay), total(2 * delay));
    let ratio = double as f64 / single.max(1) as f64;
    if !(1.5..=3.0).contains(&ratio) {
        return Err(format!(
            "every delayed answer was late, but twice the delay took {ratio:.1} times as long, so \
             the time does not come from the payload's number"
        ));
    }
    Ok(true)
}

/// Makes the measurement and records it, with each of its requests.
pub async fn measure(
    s: &Sender<'_>,
    t: &Timing,
    identity: Option<&str>,
) -> Result<Exchange, String> {
    validate(&t.payload, t.delay)?;
    let d = t.delay;
    let input = inputs::find(&t.url, &t.request, &t.parameter, Some(t.place))?;
    let with = |secs: u64| {
        let payload = t.payload.replace(HOLE, &secs.to_string());
        inputs::with_value(&t.url, &t.request, &input, &payload)
    };
    let plan: &[u64] = if t.control {
        &[0, 0, 0]
    } else {
        &[0, d, 0, 2 * d, 0, d, 0, 2 * d, 0]
    };
    // The first request may pay for a new connection and is not counted.
    let (url, recipe) = with(0)?;
    deliver(s, &t.method, &url, &recipe, identity).await?;

    let mut samples = Vec::new();
    let mut lines = Vec::new();
    let mut shown_as: Option<Exchange> = None;
    let mut failed = None;
    for (n, secs) in plan.iter().enumerate() {
        // Two delays without effect are enough.
        if n == 5 && matches!(judge(&samples, d), Ok(false)) {
            break;
        }
        let (url, recipe) = with(*secs)?;
        let e = deliver(s, &t.method, &url, &recipe, identity).await?;
        lines.push(format!("{}: delay {secs} s, {} ms", e.id, e.elapsed_ms));
        if e.status.is_none() || e.status == Some(429) {
            failed = Some(format!("{} got {}", e.id, super::status(&e)));
            break;
        }
        samples.push((*secs, e.elapsed_ms));
        if shown_as.is_none() && (t.control || *secs > 0) {
            shown_as = Some(e);
        }
    }
    let verdict = match failed {
        Some(why) => Err(why),
        None => judge(&samples, d),
    };
    let follows = !t.control && matches!(verdict, Ok(true));
    let (url, recipe) = with(if t.control { 0 } else { d })?;
    let mut ex = shown_as.unwrap_or_else(|| {
        let host = url::Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        Exchange::blank(TIMING, &url, &host)
    });
    ex.method = TIMING.into();
    ex.intent = s.intent;
    ex.replay = Some(recipe);
    ex.response_head = format!("TIMING of {} {url}\n", t.method);
    ex.response_body = format!(
        "{}\n{}",
        if follows { SHOWN } else { NOT_SHOWN },
        lines.join("\n")
    );
    ex.body_truncated = false;
    ex.error = verdict.err();
    ex.timing = Some(Timing {
        follows,
        ..t.clone()
    });
    ex.id = s.ledger.record(ex.clone());
    Ok(ex)
}

pub async fn check(run: &Arc<Run>, intent: NodeId, i: CheckTimingInput) -> Result<String, String> {
    let base = Base::new(run, intent, &i.request_id)?;
    let input = base.input(&i.parameter, i.location.as_deref())?;
    let delay = i.delay_seconds.unwrap_or(3);
    validate(&i.payload, delay)?;
    base.leave("check_timing", 14).await?;
    let mut t = Timing {
        method: base.ex.sent_method().into(),
        url: base.ex.url.clone(),
        request: base.recipe.clone(),
        place: input.place,
        parameter: input.name,
        payload: i.payload,
        delay,
        control: false,
        follows: false,
    };
    let sender = run.sender(intent);
    let who = base.ex.identity.as_deref();
    let ex = measure(&sender, &t, who).await?;
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    let head = format!("measurement {}:\n{}\n", ex.id, ex.response_body);
    if let Some(why) = &ex.error {
        return Ok(format!(
            "{head}INCONCLUSIVE: {why}. Try once more, with a longer delay_seconds if the target \
             is slow."
        ));
    }
    if !ex.delay_shown() {
        return Ok(format!(
            "{head}NOT DELAYED: the payload did not wait as written. It may need another database's \
             function or another way out of the query or command. That is no proof that the \
             parameter is safe."
        ));
    }
    t.control = true;
    let control = measure(&sender, &t, who).await?;
    Ok(format!(
        "{head}SHOWN: every delayed answer was late, and twice the delay took about twice as \
         long.\nTo record it: request_ids [\"{}\"], control_request_id \"{}\", quotes [\"{SHOWN}\"], \
         and as vuln_type what the payload is (sqli, nosqli, rce or ssti).",
        ex.id, control.id
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_delay_that_scales_counts() {
        let run = |ms: [u64; 9]| {
            let asked = [0, 2, 0, 4, 0, 2, 0, 4, 0];
            let ms = ms.map(|m| m * SECOND / 1_000);
            let s: Vec<(u64, u64)> = asked.into_iter().zip(ms).collect();
            judge(&s, 2)
        };
        assert_eq!(run([50, 2060, 50, 4060, 55, 2050, 50, 4051, 60]), Ok(true));
        // The delay runs once per row, three rows.
        assert_eq!(
            run([50, 6060, 50, 12060, 55, 6050, 50, 12051, 60]),
            Ok(true)
        );
        assert_eq!(run([50, 60, 50, 55, 55, 50, 50, 51, 60]), Ok(false));
        // A target that got slow for a while.
        assert!(run([50, 4060, 50, 4060, 55, 4050, 50, 4051, 60]).is_err());
        assert!(run([50, 2060, 50, 60, 55, 2050, 50, 51, 60]).is_err());
        assert!(run([50, 2060, 3000, 4060, 55, 2050, 50, 4051, 60]).is_err());
    }

    #[test]
    fn a_payload_must_call_something_that_waits() {
        assert!(validate("1 AND SLEEP({delay})", 3).is_ok());
        assert!(validate("1'; WAITFOR DELAY '0:0:{delay}'--", 3).is_ok());
        assert!(validate("{delay}", 3).is_err());
        assert!(validate("1 AND SLEEP(3)", 3).is_err());
        assert!(validate("1 AND SLEEP({delay})", 60).is_err());
    }
}
