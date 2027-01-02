//! Blind injection shown by time: the target answers later by the number of
//! seconds that the request asked for.
//!
//! Such a request is written with `{{seconds}}` in place of the number. The
//! marked form is kept with the exchange, so a repeat can ask for another
//! delay: a page that is merely slow does not follow the number.
//!
//! This module fills the number in, plans the check and judges the times; it
//! sends nothing and asks no model.

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::dedup::{is_access_control, normalize_class};
use crate::desync::DesyncPlan;
use crate::evidence::{Exchange, TrafficLedger};
use crate::probe::ProbePlan;
use crate::proof::{Check, Outcome, Plan, Receipt, Role, Verdict, code};
use crate::race::RacePlan;

pub const SECONDS: &str = "{{seconds}}";
/// As a URL or a form encodes it.
const ENCODED: [&str; 2] = ["%7B%7Bseconds%7D%7D", "%7b%7bseconds%7d%7d"];

/// The delays a timing test asks for besides 0. The longer one is kept short:
/// each one holds a connection, and often a database thread, of the target.
pub const SHORT_DELAY: u32 = 2;
pub const LONG_DELAY: u32 = 5;
/// The delays of one timing test, in order. The first request only warms the
/// target up. Then slow and fast alternate, so a target that slows down
/// halfway does not look like a delay.
pub const SCHEDULE: [u32; 8] = [0, 0, SHORT_DELAY, 0, LONG_DELAY, 0, LONG_DELAY, SHORT_DELAY];
/// How many times over a delay may run. One that runs once per row of a large
/// table would tie up the target's database.
const MAX_FACTOR: f64 = 3.5;
/// Requests sent once the first delay has been tried.
pub const FIRST_DELAY: usize = 3;

/// A request as it was written, with the marker still in it, and the seconds
/// that were put in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timed {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub seconds: u32,
}

fn has(text: &str) -> bool {
    text.contains(SECONDS) || ENCODED.iter().any(|m| text.contains(m))
}

impl Timed {
    pub fn marked(&self) -> bool {
        has(&self.url)
            || self.headers.iter().any(|(_, v)| has(v))
            || self.body.as_deref().is_some_and(has)
    }

    /// The request with the number in it: URL, headers and body.
    pub fn filled(&self) -> (String, Vec<(String, String)>, Option<String>) {
        let n = self.seconds.to_string();
        let put = |t: &str| {
            ENCODED
                .iter()
                .fold(t.replace(SECONDS, &n), |t, m| t.replace(m, &n))
        };
        (
            put(&self.url),
            self.headers
                .iter()
                .map(|(k, v)| (k.clone(), put(v)))
                .collect(),
            self.body.as_deref().map(put),
        )
    }

    pub fn with(&self, seconds: u32) -> Self {
        Self {
            seconds,
            ..self.clone()
        }
    }

    /// Whether the marker is the whole of a parameter, as in `?wait={{seconds}}`.
    /// A target that waits then does what it was asked, which is a feature.
    pub fn is_a_plain_value(&self) -> bool {
        const N: u32 = 918_273;
        let (url, headers, body) = self.with(N).filled();
        let n = N.to_string();
        let plain = |t: &str| t.trim().trim_matches(['"', '\'']) == n;
        let in_url = url::Url::parse(&url).is_ok_and(|u| {
            u.query_pairs().any(|(_, v)| plain(&v))
                || u.path_segments().is_some_and(|mut s| s.any(plain))
        });
        let in_body = body.is_some_and(|b| match serde_json::from_str(&b) {
            Ok(json) => json_has(&json, &plain),
            Err(_) => url::form_urlencoded::parse(b.as_bytes()).any(|(_, v)| plain(&v)),
        });
        in_url || in_body || headers.iter().any(|(_, v)| plain(v))
    }
}

fn json_has(v: &serde_json::Value, plain: &impl Fn(&str) -> bool) -> bool {
    use serde_json::Value::*;
    match v {
        Number(n) => plain(&n.to_string()),
        String(s) => plain(s),
        Array(a) => a.iter().any(|v| json_has(v, plain)),
        Object(o) => o.values().any(|v| json_has(v, plain)),
        _ => false,
    }
}

/// How a finding is checked: by what the responses hold, or by their times.
#[derive(Debug, Clone)]
pub enum AnyPlan {
    Response(Box<Plan>),
    Delay(Box<DelayPlan>),
    Condition(Box<ProbePlan>),
    Desync(Box<DesyncPlan>),
    Race(Box<RacePlan>),
}

#[derive(Debug, Clone)]
pub struct DelayPlan {
    pub proof: Exchange,
    pub control: Exchange,
    pub timed: Timed,
}

impl AnyPlan {
    /// Works out the check, or says why the citations do not allow one.
    pub fn new(
        ledger: &TrafficLedger,
        request_ids: &[String],
        quotes: &[String],
        control: Option<&str>,
        vuln_type: &str,
    ) -> Result<Self, String> {
        let cited: Vec<Exchange> = request_ids.iter().filter_map(|id| ledger.get(id)).collect();
        let asked = |e: &Exchange| e.probe.as_ref().is_some_and(|p| p.truth.is_some());
        let conditions = cited.iter().any(asked);
        let desync = cited.iter().any(|e| e.desync.is_some());
        let race = cited.iter().any(|e| e.race.is_some());
        let timed = conditions || desync || race || cited.iter().any(|e| e.timed.is_some());
        if !timed || quotes.iter().any(|q| !q.trim().is_empty()) {
            return Plan::for_class(ledger, request_ids, quotes, control, vuln_type)
                .map(|p| Self::Response(Box::new(p)))
                .map_err(|why| match timed {
                    true => {
                        format!(
                            "{why}. For a vulnerability shown by a \
                                      delay, by conditions, by waiting or by confirm_race, leave quotes empty"
                        )
                    }
                    false => why,
                });
        }
        let xss = normalize_class(vuln_type).as_deref() == Some("xss");
        if xss || is_access_control(vuln_type) {
            return Err(format!("this test does not show {vuln_type}"));
        }
        if desync != (normalize_class(vuln_type).as_deref() == Some("smuggling")) {
            return Err(format!(
                "this test does not show {vuln_type}; vuln_type smuggling goes with test_smuggling"
            ));
        }
        if race != crate::race::shown_by_a_race(vuln_type) {
            return Err(format!(
                "this test does not show {vuln_type}; vuln_type race goes with confirm_race"
            ));
        }
        if let Some(id) = request_ids.iter().find(|id| ledger.get(id).is_none()) {
            return Err(format!("request {id} does not exist"));
        }
        let control = match control.map(str::trim).filter(|c| !c.is_empty()) {
            Some(id) => Some(
                ledger
                    .get(id)
                    .ok_or(format!("control request {id} does not exist"))?,
            ),
            None => None,
        };
        if desync {
            return DesyncPlan::new(&cited, control).map(|p| Self::Desync(Box::new(p)));
        }
        if race {
            return RacePlan::new(&cited, control).map(|p| Self::Race(Box::new(p)));
        }
        if conditions {
            return ProbePlan::new(&cited, control).map(|p| Self::Condition(Box::new(p)));
        }
        DelayPlan::new(&cited, control).map(|p| Self::Delay(Box::new(p)))
    }

    /// The recorded requests that the check repeats, some more than once.
    pub fn requests(&self) -> Vec<&Exchange> {
        match self {
            Self::Response(p) => p.requests().collect(),
            Self::Delay(p) => vec![&p.proof],
            Self::Condition(p) => vec![&p.proof],
            Self::Desync(p) => vec![&p.proof],
            Self::Race(p) => vec![&p.proof],
        }
    }
}

/// One request of a timing test.
#[derive(Debug, Clone)]
pub struct Sample {
    pub seconds: u32,
    pub repeat: Result<Exchange, String>,
}

/// Judges a timing test: whether the time to answer follows the seconds that
/// were asked for. `usual` is the status that no delay is expected to give.
pub fn judge_delay(samples: &[Sample], usual: Option<u16>) -> (Outcome, String) {
    let unclear = |why: String| (Outcome::Unclear, why);
    let (mut none, mut delayed) = (Vec::new(), Vec::new());
    for s in samples {
        let r = match &s.repeat {
            Ok(r) => r,
            Err(why) => return unclear(why.clone()),
        };
        let Some(status) = r.status.filter(|_| r.error.is_none()) else {
            let why = r.error.as_deref().unwrap_or("no response");
            return unclear(match s.seconds {
                0 => format!("no usable response without a delay: {why}"),
                n => format!(
                    "no usable response when {n} s were asked for: {why}. The delay may run once \
                     per row; use a payload that runs it once"
                ),
            });
        };
        if matches!(status, 429 | 502 | 503 | 504) {
            return unclear(format!("the server answered {status}"));
        }
        if s.seconds == 0 {
            if usual.is_some() && usual != r.status {
                return unclear(format!(
                    "without a delay it answered {status}, and {} when it was recorded",
                    code(usual)
                ));
            }
            none.push(r.elapsed_ms as f64);
        } else {
            delayed.push((s.seconds as f64 * 1000.0, r.elapsed_ms as f64));
        }
    }
    // A first request can be slow because the target had been idle.
    if none.len() > 1 {
        none.remove(0);
    }
    if none.is_empty() || delayed.is_empty() {
        return unclear("too few requests were sent".into());
    }
    none.sort_by(f64::total_cmp);
    let base = none[none.len() / 2];
    let slowest = none[none.len() - 1];
    let times = times(samples);
    let extra: Vec<(f64, f64)> = delayed.iter().map(|(a, t)| (*a, t - base)).collect();
    if extra.iter().all(|(asked, e)| *e < asked * 0.5) {
        return (
            Outcome::Absent,
            format!("the delay did not take effect ({times})"),
        );
    }
    if slowest - none[0] > 1000.0 {
        return unclear(format!(
            "the target's response time varies too much without a delay ({times})"
        ));
    }
    // One shared factor: a delay that runs twice takes twice as long each time.
    let factor = extra.iter().map(|(_, e)| e).sum::<f64>()
        / extra.iter().map(|(asked, _)| asked).sum::<f64>();
    if factor > MAX_FACTOR {
        return unclear(format!(
            "the delay seems to run about {factor:.0} times over ({times}). Use a payload that runs \
             it once"
        ));
    }
    let follows = factor >= 0.9
        && extra.iter().all(|(asked, e)| {
            let expected = asked * factor;
            (e - expected).abs() <= 400.0 + expected * 0.1
        });
    if !follows {
        return unclear(format!(
            "it is slower, but the time does not follow the seconds asked for ({times})"
        ));
    }
    (
        Outcome::Shown,
        format!("the time to answer follows the seconds asked for ({times})"),
    )
}

/// Such as `0 s: 0.02, 0.03; 2 s: 2.03`.
fn times(samples: &[Sample]) -> String {
    let mut by: std::collections::BTreeMap<u32, Vec<String>> = Default::default();
    for s in samples {
        if let Ok(r) = &s.repeat {
            let t = format!("{:.2}", r.elapsed_ms as f64 / 1000.0);
            by.entry(s.seconds).or_default().push(t);
        }
    }
    by.iter()
        .map(|(s, t)| format!("{s} s asked: {} s", t.join(", ")))
        .collect::<Vec<_>>()
        .join("; ")
}

impl DelayPlan {
    fn new(cited: &[Exchange], control: Option<Exchange>) -> Result<Self, String> {
        let seconds = |e: &Exchange| e.timed.as_ref().map(|t| t.seconds);
        let proof = cited
            .iter()
            .find(|e| seconds(e).is_some_and(|s| s > 0))
            .ok_or("cite a request of test_delay that asked for a delay, not only the ones with 0")?
            .clone();
        let timed = proof.timed.clone().expect("it has a delay");
        let control = control.ok_or(
            "no control request cited: give control_request_id, the request of the same \
             test_delay that asked for 0 seconds",
        )?;
        let fits = control.identity == proof.identity
            && control.sent_method() == proof.sent_method()
            && control.timed.as_ref() == Some(&timed.with(0));
        if !fits {
            return Err(format!(
                "control request {} is not the same request asking for 0 seconds; cite the one \
                 that test_delay sent",
                control.id
            ));
        }
        if control.status.is_none() {
            return Err(format!("control request {} got no response", control.id));
        }
        Ok(Self {
            proof,
            control,
            timed,
        })
    }

    pub fn judge(&self, samples: &[Sample]) -> Receipt {
        let (outcome, why) = judge_delay(samples, self.control.status);
        let checks = samples
            .iter()
            .map(|s| {
                let (role, original) = match s.seconds {
                    0 => (Role::Control, &self.control),
                    _ => (Role::Proof, &self.proof),
                };
                let note = match &s.repeat {
                    Ok(r) => format!(
                        "asked for {} s, answered after {:.2} s",
                        s.seconds,
                        r.elapsed_ms as f64 / 1000.0
                    ),
                    Err(e) => e.clone(),
                };
                let repeat = s.repeat.as_ref().ok();
                Check {
                    role,
                    request: original.id.clone(),
                    repeat: repeat.map(|r| r.id.clone()),
                    identity: original.identity.clone(),
                    status: repeat.and_then(|r| r.status),
                    // A control that is fast is as it should be.
                    outcome: match (outcome, role) {
                        (Outcome::Shown, Role::Control) => Outcome::Absent,
                        (o, _) => o,
                    },
                    note,
                }
            })
            .collect();
        let verdict = match outcome {
            Outcome::Shown => Verdict::Reproduced,
            Outcome::Absent => Verdict::Fixed,
            Outcome::Unclear => Verdict::Inconclusive,
        };
        Receipt {
            verdict,
            reason: format!("sent again, {why}"),
            checks,
            by: None,
            at: Utc::now(),
        }
    }
}

#[cfg(test)]
#[path = "delay_tests.rs"]
mod tests;
