//! Tests of several requests that code carries out and can carry out again:
//! a delay, a condition, a race. The result is recorded as an exchange with a
//! `Test` in it, so a finding can cite it like a response, and the proof check
//! and later retests repeat the whole test instead of one request.

use std::sync::Arc;
use std::time::Duration;

use david_core::{Exchange, NodeId, Replayable, Test};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::probe::{Answer, Base, Normal, Place, clear, filtered, send};
use crate::prove::Sender;
use crate::run::{Run, is_safe_method};
use crate::tools::{VerifyRaceInput, VerifyTimingInput};

pub const DELAY_RAN: &str = "the delay ran: yes";
pub const CONDITION_DECIDES: &str = "the condition decides the answer: yes";
pub const RACE_WON: &str = "more succeeded at once than one after another: yes";

/// What a test does. The request it changes is that of the exchange.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Recipe {
    Delay {
        param: String,
        place: Place,
        payload: String,
        seconds: u64,
    },
    Condition {
        param: String,
        place: Place,
        /// With {n} and {m}, which are the same number when it is true.
        value: String,
    },
    Race(Race),
    Raw(crate::raw::Raw),
    Socket(crate::socket::Socket),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Race {
    setup: Option<Stored>,
    /// Finds in the answer to the setup what the raced request must carry.
    take: Option<String>,
    /// What it carried when it was recorded.
    was: Option<String>,
    success: String,
    copies: usize,
    http2: Option<bool>,
    at_once: bool,
    /// How many succeed one after another.
    limit: Option<usize>,
}

/// A request kept in a recipe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stored {
    method: String,
    url: String,
    identity: Option<String>,
    replay: Replayable,
}

/// Carries out the test of `ex` again and records the result.
pub async fn again(s: &Sender<'_>, ex: &Exchange) -> Result<Exchange, String> {
    let t = ex.test.as_ref().ok_or("not a test")?;
    let recipe: Recipe = serde_json::from_value(t.recipe.clone())
        .map_err(|e| format!("the test cannot be read: {e}"))?;
    match recipe {
        Recipe::Raw(r) => crate::raw::again(s, ex, r).await,
        Recipe::Socket(r) => crate::socket::again(s, ex, r).await,
        recipe => {
            let base = Base::of(s.net, s.identities, ex)?;
            match &recipe {
                Recipe::Delay {
                    param,
                    place,
                    payload,
                    seconds,
                } => {
                    let d = delay(s, &base, *place, param, payload, *seconds).await?;
                    if let Some(why) = d.undecided {
                        return Err(why);
                    }
                    Ok(record(s, ex.replay.clone(), &base, &recipe, d.ran, &d.text))
                }
                Recipe::Condition {
                    param,
                    place,
                    value,
                } => {
                    let normal = Normal::ask(s, &base).await?;
                    if let Some(why) = normal.unstable() {
                        return Err(why);
                    }
                    let (yes, text) = condition(s, &base, *place, param, value, &normal).await?;
                    Ok(record(s, ex.replay.clone(), &base, &recipe, yes, &text))
                }
                Recipe::Race(r) => {
                    let (won, text) = race_again(s, &base, r).await?;
                    Ok(record(s, ex.replay.clone(), &base, &recipe, won, &text))
                }
                Recipe::Raw(_) | Recipe::Socket(_) => unreachable!("handled above"),
            }
        }
    }
}

/// Records the result of a test as an exchange.
fn record(
    s: &Sender<'_>,
    replay: Option<Replayable>,
    base: &Base,
    recipe: &Recipe,
    passed: bool,
    text: &str,
) -> Exchange {
    let changes_data = !is_safe_method(&base.method)
        || matches!(recipe, Recipe::Race(Race { setup: Some(s), .. }) if !is_safe_method(&s.method));
    let recipe = serde_json::to_value(recipe).expect("a recipe is plain data");
    let secrets = s.identities.secrets();
    let mut ex = Exchange {
        id: String::new(),
        intent: s.intent,
        method: base.method.clone(),
        url: base.url.to_string(),
        host: base.url.host_str().unwrap_or_default().to_string(),
        request_raw: crate::identities::scrub(
            &format!("TEST on {} {}\n{recipe}", base.method, base.url),
            &secrets,
        ),
        status: Some(200),
        // In the head, as the result is not text of the page.
        response_head: format!("RESULT\n{text}"),
        response_body: String::new(),
        body_truncated: false,
        error: None,
        elapsed_ms: 0,
        identity: base.identity.as_ref().map(|i| i.name.clone()),
        replay,
        visit: None,
        callback: None,
        received: None,
        test: Some(Test {
            recipe,
            changes_data,
            passed,
        }),
        imported: None,
        at: chrono::Utc::now(),
    };
    ex.id = s.ledger.record(ex.clone());
    ex
}

fn replay_of(run: &Run, id: &str) -> Option<Replayable> {
    run.ledger.get(id.trim())?.replay
}

// ---------- delay ----------

#[derive(Debug, PartialEq, Eq)]
enum Timing {
    Confirmed,
    NotDelayed,
    Noisy(u64),
    Inconclusive,
}

/// Judges times taken as control, delayed, control, delayed, ..., control.
/// `delayed` holds the ms each asked for and took.
fn judge_times(controls: &[u64], delayed: &[(u64, u64)]) -> Timing {
    // Each is compared with the controls next to it, so a target that gets
    // slower on the way does not look like a delay.
    let near = |k: usize| (controls[k] + controls[k + 1]) / 2;
    let noise = controls
        .windows(2)
        .map(|w| w[0].abs_diff(w[1]))
        .max()
        .unwrap_or(0);
    let least = delayed.iter().map(|d| d.0).min().unwrap_or(0);
    if noise * 2 >= least {
        return Timing::Noisy(noise * 2);
    }
    let late: Vec<bool> = delayed
        .iter()
        .enumerate()
        .map(|(k, (asked, took))| took.saturating_sub(near(k)) * 10 >= asked * 8)
        .collect();
    // A target that hangs on the payload is late by the same time whatever it asks for.
    let grew = |k: usize| delayed[k].1.saturating_sub(near(k)) <= delayed[k].0 * 2 - least / 2;
    if late.iter().all(|l| *l) && (0..delayed.len()).all(grew) {
        Timing::Confirmed
    } else if late.iter().filter(|l| !**l).count() >= 2 {
        Timing::NotDelayed
    } else {
        Timing::Inconclusive
    }
}

const DELAY: &str = "{delay}";

struct Delayed {
    ran: bool,
    text: String,
    /// Why nothing could be decided.
    undecided: Option<String>,
    /// A request that asked for no delay.
    control: String,
}

async fn delay(
    s: &Sender<'_>,
    base: &Base,
    place: Place,
    param: &str,
    payload: &str,
    d: u64,
) -> Result<Delayed, String> {
    let ask = async |secs: u64| -> Result<Exchange, String> {
        let value = payload.replace(DELAY, &secs.to_string());
        send(s, &base.with(place, param, &value)?).await
    };
    let warm = ask(0).await?; // Warms up the connection and any cache.
    let (mut rows, mut controls, mut delayed) = (Vec::new(), Vec::new(), Vec::new());
    let end = |ran: bool, verdict: &str, undecided: Option<String>, rows: &[String]| Delayed {
        ran,
        text: format!("{verdict}\n{}", rows.join("\n")),
        undecided,
        control: warm.id.clone(),
    };
    for secs in [0, d, 0, d, 0, d, 0, 2 * d, 0, 2 * d, 0] {
        let ex = ask(secs).await?;
        let why = if ex.status.is_none() {
            Some(format!("{} got no answer with a delay of {secs} s", ex.id))
        } else if secs > 0 && filtered(ex.status) && !filtered(warm.status) {
            Some(format!("{} looks like the answer of a filter", ex.id))
        } else {
            None
        };
        if let Some(why) = why {
            return Ok(end(false, "", Some(why), &rows));
        }
        rows.push(format!("{} {secs} s asked: {} ms", ex.id, ex.elapsed_ms));
        if secs == 0 {
            controls.push(ex.elapsed_ms);
            continue;
        }
        delayed.push((secs * 1000, ex.elapsed_ms));
        // Two answers that were not late settle it.
        if delayed.iter().filter(|(a, t)| t * 2 < *a).count() >= 2 {
            return Ok(end(false, "the delay ran: no", None, &rows));
        }
    }
    Ok(match judge_times(&controls, &delayed) {
        Timing::Confirmed => end(true, DELAY_RAN, None, &rows),
        Timing::NotDelayed => end(false, "the delay ran: no", None, &rows),
        Timing::Noisy(ms) => {
            let why = format!(
                "the target varies by up to {ms} ms; raise delay_seconds or try again later"
            );
            end(false, "", Some(why), &rows)
        }
        Timing::Inconclusive => {
            let why = "some answers were late, but not in step with the delay".to_string();
            end(false, "", Some(why), &rows)
        }
    })
}

pub async fn timing(
    run: &Arc<Run>,
    intent: NodeId,
    i: VerifyTimingInput,
) -> Result<String, String> {
    if !i.payload.contains(DELAY) {
        return Err("payload must contain {delay} where the number of seconds goes".into());
    }
    let seconds = u64::from(i.delay_seconds.unwrap_or(2).clamp(1, 5));
    let base = Base::load(run, &i.request_id)?;
    let (place, _) = base.find(&i.param, i.place.as_deref())?;
    clear(run, intent, &base, &format!("verify_timing of {}", i.param)).await?;
    let s = run.sender(intent);
    let d = delay(&s, &base, place, &i.param, &i.payload, seconds).await?;
    if let Some(why) = d.undecided {
        return Ok(format!("verdict: inconclusive. {why}.\n{}", d.text.trim()));
    }
    if !d.ran {
        return Ok(format!(
            "verdict: not_delayed. The payload did not run as sent.\n{}",
            d.text
        ));
    }
    let recipe = Recipe::Delay {
        param: i.param,
        place,
        payload: i.payload,
        seconds,
    };
    let replay = replay_of(run, &i.request_id);
    let ex = record(&s, replay, &base, &recipe, true, &d.text);
    Ok(format!(
        "verdict: confirmed, recorded as {}. Every delayed answer was late, and twice the delay \
         took twice as long. To record a finding, cite {}, quote {DELAY_RAN:?}, and give {} as \
         control.\n{}",
        ex.id, ex.id, d.control, d.text
    ))
}

// ---------- condition ----------

/// Values for a parameter that now holds `now`, with {n}={m} as the condition.
pub fn conditions(now: &str) -> Vec<String> {
    let mut v = vec![
        format!("{now}' AND '{{n}}'='{{m}}"),
        format!("{now}\" AND \"{{n}}\"=\"{{m}}"),
    ];
    if !now.is_empty() && now.bytes().all(|b| b.is_ascii_digit()) {
        v.insert(0, format!("{now} AND {{n}}={{m}}"));
    }
    v
}

/// Whether a true condition leaves the answer as it is and a false one does
/// not, three times each in turn and with new numbers.
async fn condition(
    s: &Sender<'_>,
    base: &Base,
    place: Place,
    param: &str,
    value: &str,
    normal: &Normal,
) -> Result<(bool, String), String> {
    let now = base.current(place, param).unwrap_or_default();
    let mut rows = Vec::new();
    for round in 0..6 {
        let truth = round % 2 == 0;
        let n: u32 = rand::random_range(1_000..9_000);
        let m = if truth { n } else { n + 1 + round };
        let v = value
            .replace("{n}", &n.to_string())
            .replace("{m}", &m.to_string());
        let ex = send(s, &base.with(place, param, &v)?).await?;
        if ex.status.is_none() {
            return Err(format!("{} got no answer", ex.id));
        }
        let a = Answer::of(&ex, &[(&v, &now)]);
        let same = normal.same(&a);
        rows.push(format!(
            "{} {truth} condition: {}",
            ex.id,
            if same {
                "normal answer"
            } else {
                "another answer"
            }
        ));
        if same != truth || filtered(ex.status) {
            return Ok((
                false,
                format!("the condition decides the answer: no\n{}", rows.join("\n")),
            ));
        }
    }
    Ok((true, format!("{CONDITION_DECIDES}\n{}", rows.join("\n"))))
}

/// Tries conditions in the parameter and records the one that decides.
pub async fn find_condition(
    run: &Run,
    intent: NodeId,
    request_id: &str,
    base: &Base,
    place: Place,
    param: &str,
    normal: &Normal,
) -> Result<Option<Exchange>, String> {
    let s = run.sender(intent);
    let now = base.current(place, param).unwrap_or_default();
    for value in conditions(&now) {
        let (yes, text) = condition(&s, base, place, param, &value, normal).await?;
        if yes {
            let recipe = Recipe::Condition {
                param: param.into(),
                place,
                value,
            };
            let replay = replay_of(run, request_id);
            return Ok(Some(record(&s, replay, base, &recipe, true, &text)));
        }
    }
    Ok(None)
}

// ---------- race ----------

pub const RACE_COPIES_MAX: usize = 10;
/// A race is not won every time.
const RACE_TRIES: usize = 3;

fn swap(b: &Base, from: &str, to: &str) -> Result<Base, String> {
    let mut b = b.clone();
    b.url = url::Url::parse(&b.url.as_str().replace(from, to)).map_err(|e| e.to_string())?;
    for (_, v) in &mut b.headers {
        *v = v.replace(from, to);
    }
    if let Some(body) = &b.body {
        let text = std::str::from_utf8(body).map_err(|_| "the raced body is not text")?;
        b.body = Some(text.replace(from, to).into_bytes());
    }
    Ok(b)
}

fn taken(pattern: &str, ex: &Exchange) -> Option<String> {
    let c = Regex::new(pattern).ok()?;
    let c = c
        .captures(&ex.response_body)
        .or_else(|| c.captures(&ex.response_head))?;
    Some(c.get(1)?.as_str().to_string()).filter(|v| !v.is_empty())
}

/// Sends the setup and then the copies. Returns how many succeeded.
async fn race_once(
    s: &Sender<'_>,
    base: &Base,
    r: &Race,
    at_once: bool,
) -> Result<(usize, String), String> {
    let mut b = base.clone();
    let mut text = String::new();
    if let Some(setup) = &r.setup {
        let st = Base::from_parts(
            s.net,
            s.identities,
            &setup.method,
            &setup.url,
            &setup.replay,
            setup.identity.as_deref(),
        )?;
        let ex = send(s, &st).await?;
        if !matches!(ex.status, Some(200..=399)) {
            return Err(format!("the setup request {} did not work", ex.id));
        }
        text = format!("setup {}; ", ex.id);
        if let (Some(p), Some(was)) = (&r.take, &r.was) {
            let new = taken(p, &ex).ok_or(format!("take matches nothing in {}", ex.id))?;
            b = swap(&b, was, &new)?;
        }
    }
    let all = if at_once {
        burst(s, &b, r.copies, r.http2).await?
    } else {
        let mut all = Vec::new();
        for _ in 0..r.copies {
            all.push(send(s, &b).await?);
        }
        all
    };
    let good: Vec<&str> = all
        .iter()
        .filter(|e| matches!(e.status, Some(200..=399)) && e.contains(&r.success))
        .map(|e| e.id.as_str())
        .collect();
    if all.iter().all(|e| e.status.is_none()) {
        return Err("no copy got an answer".into());
    }
    text.push_str(&format!(
        "{} copies {}, {} succeeded: {}",
        all.len(),
        if at_once {
            "at once"
        } else {
            "one after another"
        },
        good.len(),
        good.join(", ")
    ));
    Ok((good.len(), text))
}

/// Sends copies of a request at the same moment and records each.
async fn burst(
    s: &Sender<'_>,
    b: &Base,
    copies: usize,
    http2: Option<bool>,
) -> Result<Vec<Exchange>, String> {
    let (_, host) = s.net.check_url(b.url.as_str())?;
    let mut headers = b.headers.clone();
    if let Some(id) = &b.identity {
        id.apply(&mut headers);
    }
    let _ticket = s.net.governor().acquire(&host).await?;
    let spec = crate::race::RaceSpec {
        method: b.method.clone(),
        url: b.url.clone(),
        host: host.clone(),
        headers,
        body: b.body.clone(),
        copies,
        http2,
    };
    let login = s.net.logins().begin(
        &host,
        spec.url.query().unwrap_or_default(),
        &spec.headers,
        spec.body.as_deref(),
        copies,
    )?;
    let out = crate::race::race(&spec, s.net.allow_internal(), s.intent).await?;
    for (l, ex) in login
        .iter()
        .flat_map(|l| out.exchanges.iter().map(move |e| (l, e)))
    {
        l.answered(ex.status);
    }
    let gov = s.net.governor();
    gov.note_burst(&host, out.exchanges.len().saturating_sub(1) as u64);
    let secrets = s.identities.secrets();
    Ok(out
        .exchanges
        .into_iter()
        .map(|mut ex| {
            for t in [
                &mut ex.request_raw,
                &mut ex.response_head,
                &mut ex.response_body,
            ] {
                *t = crate::identities::scrub(t, &secrets);
            }
            if let Some(id) = &b.identity {
                crate::prove::settle_identity(s.identities, id, &mut ex);
            }
            gov.record(&host, ex.status, None);
            ex.id = s.ledger.record(ex.clone());
            ex
        })
        .collect())
}

async fn race_again(s: &Sender<'_>, base: &Base, r: &Race) -> Result<(bool, String), String> {
    let limit = r.limit.unwrap_or(usize::MAX);
    if !r.at_once {
        let (n, text) = race_once(s, base, r, false).await?;
        return Ok((n > limit, text));
    }
    let mut lines = Vec::new();
    for _ in 0..RACE_TRIES {
        let (n, text) = race_once(s, base, r, true).await?;
        lines.push(text);
        if n > limit {
            return Ok((true, format!("{RACE_WON}\n{}", lines.join("\n"))));
        }
    }
    Ok((
        false,
        format!(
            "more succeeded at once than one after another: no\n{}",
            lines.join("\n")
        ),
    ))
}

pub async fn race(run: &Arc<Run>, intent: NodeId, i: VerifyRaceInput) -> Result<String, String> {
    if !(2..=RACE_COPIES_MAX).contains(&i.copies) {
        return Err(format!("copies must be 2 to {RACE_COPIES_MAX}"));
    }
    if i.success.trim().len() < 3 {
        return Err("success must be text that only a copy that worked returns".into());
    }
    let base = Base::load(run, &i.request_id)?;
    let (mut setup, mut was) = (None, None);
    if let Some(id) = &i.setup_request_id {
        let st = Base::load(run, id)?;
        let ex = run.ledger.get(id.trim()).expect("loaded above");
        if let Some(p) = &i.take {
            Regex::new(p).map_err(|e| format!("take is not a pattern: {e}"))?;
            let v = taken(p, &ex).ok_or(format!("take matches nothing in {id}"))?;
            let there = base.url.as_str().contains(&v)
                || base.headers.iter().any(|(_, h)| h.contains(&v))
                || String::from_utf8_lossy(base.body.as_deref().unwrap_or_default()).contains(&v);
            if !there {
                return Err(format!(
                    "{} does not carry {v:?}, which take finds in {id}",
                    i.request_id
                ));
            }
            was = Some(v);
        }
        clear(run, intent, &st, "setup of verify_race").await?;
        setup = Some(Stored {
            method: ex.method.clone(),
            url: ex.url.clone(),
            identity: ex.identity.clone(),
            replay: ex.replay.clone().ok_or("the setup cannot be repeated")?,
        });
    }
    clear(
        run,
        intent,
        &base,
        &format!("verify_race with {} copies", i.copies),
    )
    .await?;
    let s = run.sender(intent);
    let mut r = Race {
        setup,
        take: i.take,
        was,
        success: i.success,
        copies: i.copies,
        http2: i.http2,
        at_once: false,
        limit: None,
    };
    let (limit, alone) = race_once(&s, &base, &r, false).await?;
    if limit == 0 {
        return Ok(format!(
            "verdict: inconclusive. None succeeded one after another, so there is nothing to \
             compare with. Give a setup request that makes it possible again.\n{alone}"
        ));
    }
    if limit == r.copies {
        return Ok(format!(
            "verdict: inconclusive. All copies succeed one after another too, so no limit is \
             enforced that a race could break.\n{alone}"
        ));
    }
    r.limit = Some(limit);
    let replay = replay_of(run, &i.request_id);
    let control = record(
        &s,
        replay.clone(),
        &base,
        &Recipe::Race(r.clone()),
        false,
        &alone,
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    r.at_once = true;
    let (won, text) = race_again(&s, &base, &r).await?;
    if !won {
        return Ok(format!(
            "verdict: not_shown in {RACE_TRIES} tries, which does not rule a race out.\n{alone}\n{text}"
        ));
    }
    let ex = record(&s, replay, &base, &Recipe::Race(r), true, &text);
    Ok(format!(
        "verdict: confirmed, recorded as {}. To record a finding, cite {}, quote {RACE_WON:?}, and \
         give {} as control: the same copies one after another.\n{alone}\n{text}",
        ex.id, ex.id, control.id
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_judged_next_to_their_controls() {
        let at = |t: [u64; 5]| -> Vec<(u64, u64)> {
            [2000, 2000, 2000, 4000, 4000].into_iter().zip(t).collect()
        };
        let calm = [50, 60, 55, 50, 70, 60];
        assert_eq!(
            judge_times(&calm, &at([2050, 2060, 2055, 4060, 4070])),
            Timing::Confirmed
        );
        // It hangs for as long whatever it is asked for.
        assert_eq!(
            judge_times(&calm, &at([5000, 5000, 5000, 5000, 5000])),
            Timing::Inconclusive
        );
        assert_eq!(
            judge_times(&calm, &at([60, 60, 60, 60, 60])),
            Timing::NotDelayed
        );
        assert!(matches!(
            judge_times(&[50, 2500, 60, 50, 50, 50], &at([2050; 5])),
            Timing::Noisy(_)
        ));
        // A target that slows down over time.
        assert_eq!(
            judge_times(
                &[100, 600, 1100, 1600, 2100, 2600],
                &at([400, 900, 1400, 1900, 2400])
            ),
            Timing::NotDelayed
        );
    }
}
