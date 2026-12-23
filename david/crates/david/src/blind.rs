//! Blind bugs: the response never shows the result, but it differs when a
//! condition holds, or takes longer when a delay is asked for.
//!
//! The worker writes a request with placeholders; David fills them in, sends
//! the variants in random order and compares. The model cannot steer the
//! comparison: the numbers are David's and new each time, so an answer that
//! follows them means that the target evaluated the input.
//!
//! - `condition`: `{a}` and `{b}` in a condition that is true when a is
//!   greater than b (`1 AND {a}>{b}`). The numbers always differ and the text
//!   has the same form either way, so a filter that matches always-true
//!   conditions such as `1=1` cannot pass for a database.
//! - `delay`: `{delay}` in seconds. Two different delays and no delay, so a
//!   slow server does not pass for a sleeping one.
//!
//! Each comparison is a ledger entry with the method `COMPARE`, which a
//! finding can cite and which is made anew when the finding is checked.

use std::collections::BTreeSet;

use chrono::Utc;
use david_core::{Exchange, NodeId, Replayable, TrafficLedger};
use rand::RngExt;
use rand::seq::SliceRandom;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::identities::Identity;
use crate::prove::replayable;
use crate::reach::{Bare, RENEWED, Reach};
use crate::run::is_safe_method;

pub const METHOD: &str = "COMPARE";
/// The only sentences that prove something. A finding quotes one of them.
pub const PROOFS: [&str; 2] = [
    "the answer followed the condition every time",
    "the answer time followed the delay every time",
];
/// Requests for each side of a condition. Two servers taking turns match the
/// random order by chance once in 3,432 comparisons; with 4 rounds it would be
/// once in 20. A comparison that does not fit ends long before.
const ROUNDS: usize = 8;
/// Milliseconds per second of delay; the tests' server is quicker.
pub const SECOND: u64 = if cfg!(test) { 150 } else { 1000 };

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Condition,
    Delay,
}

/// The request with its placeholders. Kept as the entry's replay body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Template {
    pub kind: Kind,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

/// One value set for the placeholders.
#[derive(Debug, Clone, Copy)]
enum Fill {
    Numbers(u32, u32),
    Delay(u64),
}

impl Fill {
    fn random(holds: bool) -> Self {
        let mut rng = rand::rng();
        let low = rng.random_range(1000..5000);
        let high = rng.random_range(5001..9999);
        match holds {
            true => Self::Numbers(high, low),
            false => Self::Numbers(low, high),
        }
    }

    fn apply(self, s: &str) -> String {
        match self {
            Self::Numbers(a, b) => s
                .replace("{a}", &a.to_string())
                .replace("{b}", &b.to_string()),
            Self::Delay(d) => s.replace("{delay}", &d.to_string()),
        }
    }
}

impl Template {
    pub fn check(&self) -> Result<(), String> {
        let headers = self.headers.iter().map(|(_, v)| v.as_str());
        let all: Vec<&str> = headers
            .chain([self.url.as_str(), self.body.as_deref().unwrap_or_default()])
            .collect();
        let has = |p: &str| all.iter().any(|t| t.contains(p));
        match self.kind {
            Kind::Condition if !has("{a}") || !has("{b}") => Err(
                "a condition needs {a} and {b}, in text that is true when a is greater than b, \
                 such as 1 AND {a}>{b}"
                    .into(),
            ),
            Kind::Delay if !has("{delay}") => {
                Err("a delay needs {delay}, the number of seconds, such as SLEEP({delay})".into())
            }
            _ => Ok(()),
        }
    }

    fn fill(&self, f: Fill) -> Bare {
        Bare {
            method: self.method.clone(),
            url: f.apply(&self.url),
            headers: self
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), f.apply(v)))
                .collect(),
            body: self.body.as_deref().map(|b| f.apply(b)),
        }
    }

    /// The host, with the placeholders filled so the URL can be read.
    pub fn host(&self, cx: &Reach<'_>) -> Result<String, String> {
        let any = match self.kind {
            Kind::Condition => Fill::Numbers(2, 1),
            Kind::Delay => Fill::Delay(0),
        };
        cx.net.check_url(&any.apply(&self.url)).map(|(_, h)| h)
    }
}

fn template(ex: &Exchange) -> Option<Template> {
    let body = ex.replay.as_ref()?.body.as_deref()?;
    (ex.method == METHOD)
        .then(|| serde_json::from_str(body).ok())
        .flatten()
}

/// Whether making the comparison again could change data on the target.
pub fn changes_state(ex: &Exchange) -> bool {
    template(ex).is_none_or(|t| !is_safe_method(&t.method))
}

pub struct Comparison {
    /// The ledger entry of the comparison itself.
    pub entry: Exchange,
    pub holds: bool,
    /// A request without the effect: the condition false, or no delay.
    pub control: Option<String>,
    /// What only one side showed, for the worker to read. Text of the target.
    pub marker: Option<String>,
}

/// One request and the parts of its answer that can be compared.
struct Sample {
    id: String,
    fill: Fill,
    status: u16,
    ms: u64,
    parts: BTreeSet<String>,
}

fn parts(ex: &Exchange, fill: Fill) -> BTreeSet<String> {
    let mut body = ex.response_body.clone();
    if let Fill::Numbers(a, b) = fill {
        for n in [a, b] {
            body = body.replace(&n.to_string(), "#");
        }
    }
    let mut out: BTreeSet<String> = body
        .split(['<', '>', '\n', '\r', ',', '{', '}'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    out.insert(format!("status {}", ex.status.unwrap_or_default()));
    out
}

/// Parts in every answer of `a` and in none of `b`.
fn only_in(a: &[&Sample], b: &[&Sample]) -> Vec<String> {
    let Some((first, rest)) = a.split_first() else {
        return Vec::new();
    };
    first
        .parts
        .iter()
        .filter(|p| rest.iter().all(|s| s.parts.contains(*p)))
        .filter(|p| !b.iter().any(|s| s.parts.contains(*p)))
        .cloned()
        .collect()
}

/// What tells the sides apart so far, or `None` if nothing does any more.
fn condition_marker(samples: &[Sample]) -> Option<String> {
    let (t, f): (Vec<_>, Vec<_>) = samples
        .iter()
        .partition(|s| matches!(s.fill, Fill::Numbers(a, b) if a > b));
    let (when_true, when_false) = (only_in(&t, &f), only_in(&f, &t));
    let show = |side: &str, all: &[String]| {
        // A status or the longest text says most.
        let status = all.iter().find(|p| p.starts_with("status "));
        let best = status.or_else(|| all.iter().max_by_key(|p| p.len()))?;
        let text: String = best.chars().take(200).collect();
        Some(format!("only when the condition is {side}: {text}"))
    };
    show("true", &when_true).or_else(|| show("false", &when_false))
}

/// Whether every answer so far took as long as it was asked to.
fn follows_delay(samples: &[Sample]) -> bool {
    let of = |f: &dyn Fn(u64) -> bool| -> Vec<(u64, u64)> {
        samples
            .iter()
            .filter_map(|s| match s.fill {
                Fill::Delay(d) if f(d) => Some((d, s.ms)),
                _ => None,
            })
            .collect()
    };
    let (none, some) = (of(&|d| d == 0), of(&|d| d > 0));
    let base = none.iter().map(|(_, ms)| *ms).min().unwrap_or(0);
    let slowest = none.iter().map(|(_, ms)| *ms).max().unwrap_or(0);
    some.iter().all(|(d, ms)| {
        let asked = d * SECOND;
        *ms >= base + asked * 9 / 10 && slowest * 2 < *ms.max(&1)
    }) && some.iter().all(|(d, ms)| {
        // More delay takes longer, by at least half of the difference.
        some.iter()
            .filter(|(e, _)| e > d)
            .all(|(e, longer)| *longer >= ms + (e - d) * SECOND / 2)
    })
}

/// Makes the comparison and records it, stopping as soon as it cannot hold.
pub async fn compare(
    cx: &Reach<'_>,
    ledger: &TrafficLedger,
    intent: Option<NodeId>,
    t: &Template,
    identity: Option<&Identity>,
) -> Result<Comparison, String> {
    t.check()?;
    let host = t.host(cx)?;
    let mut fills: Vec<Fill> = match t.kind {
        Kind::Condition => (0..ROUNDS * 2).map(|i| Fill::random(i % 2 == 0)).collect(),
        Kind::Delay => {
            let (d, more) = {
                let mut rng = rand::rng();
                (rng.random_range(2..=3), rng.random_range(5..=6))
            };
            [0, d, more, 0, d, more, 0].map(Fill::Delay).to_vec()
        }
    };
    // A pair first, so a comparison that shows nothing ends early. The order
    // is random, or two servers taking turns could pass for the condition.
    fills[..2].shuffle(&mut rand::rng());
    fills[2..].shuffle(&mut rand::rng());

    let mut samples: Vec<Sample> = Vec::new();
    let mut marker = None;
    let mut holds = true;
    for fill in fills {
        let bare = t.fill(fill);
        let sent = cx.send(&bare, identity, intent).await?;
        let mut ex = sent.first;
        ex.id = ledger.record(ex.clone());
        if let Some(mut again) = sent.again {
            again.id = ledger.record(again.clone());
            ex = again;
        } else if sent.renewed {
            return Err(RENEWED.into());
        }
        let status = match ex.status {
            Some(s) if !matches!(s, 429 | 502..=504) && ex.error.is_none() => s,
            Some(s) => {
                return Err(format!(
                    "{} was answered {s}; nothing can be compared",
                    ex.id
                ));
            }
            None => {
                let why = ex.error.as_deref().unwrap_or("no response");
                return Err(format!("{} got no answer: {why}", ex.id));
            }
        };
        samples.push(Sample {
            parts: parts(&ex, fill),
            id: ex.id,
            fill,
            status,
            ms: ex.elapsed_ms,
        });
        if samples.len() < 2 {
            continue;
        }
        holds = match t.kind {
            Kind::Condition => {
                marker = condition_marker(&samples);
                marker.is_some()
            }
            Kind::Delay => follows_delay(&samples),
        };
        if !holds {
            break;
        }
    }

    let effect = |s: &&Sample| match s.fill {
        Fill::Numbers(a, b) => a > b,
        Fill::Delay(d) => d > 0,
    };
    let list = |want: bool| -> String {
        let of = samples.iter().filter(|s| effect(s) == want);
        of.map(|s| match s.fill {
            Fill::Delay(d) => format!("{} ({d} s asked, {} ms)", s.id, s.ms),
            Fill::Numbers(..) => format!("{} ({})", s.id, s.status),
        })
        .collect::<Vec<_>>()
        .join(", ")
    };
    // Only David's own words and numbers: the target cannot write this entry.
    let (name, yes, no) = match t.kind {
        Kind::Condition => (0, "condition true", "condition false"),
        Kind::Delay => (1, "delayed", "not delayed"),
    };
    let result = match holds {
        true => PROOFS[name].to_string(),
        false => format!(
            "no consistent difference; stopped after {} requests",
            samples.len()
        ),
    };
    let text = format!(
        "Result: {result}\n{yes}: {}\n{no}: {}\n",
        list(true),
        list(false)
    );
    let recipe = serde_json::to_string(t).expect("a template serializes");
    let control = samples.iter().find(|s| !effect(s));
    let mut entry = Exchange {
        id: String::new(),
        intent,
        method: METHOD.into(),
        url: t.url.clone(),
        host,
        request_raw: format!(
            "{METHOD} {} {}\n\n{}",
            t.method,
            t.url,
            t.body.as_deref().unwrap_or_default()
        ),
        status: samples.iter().find(effect).map(|s| s.status),
        response_head: format!("{METHOD}\n"),
        response_body: text,
        body_truncated: false,
        error: None,
        elapsed_ms: samples.iter().map(|s| s.ms).sum(),
        identity: identity.map(|i| i.name.clone()),
        replay: replayable(cx.identities, &t.headers, Some(&recipe)).map(|_| Replayable {
            headers: Vec::new(),
            body: Some(recipe),
        }),
        at: Utc::now(),
    };
    entry.id = ledger.record(entry.clone());
    Ok(Comparison {
        entry,
        holds,
        control: control.map(|s| s.id.clone()),
        marker: marker.filter(|_| holds),
    })
}

/// Makes a recorded comparison again, with new numbers.
pub async fn repeat(
    cx: &Reach<'_>,
    ledger: &TrafficLedger,
    intent: Option<NodeId>,
    original: &Exchange,
    identity: Option<&Identity>,
) -> Result<Exchange, String> {
    let t = template(original).ok_or("the comparison was not recorded in a usable form")?;
    let c = compare(cx, ledger, intent, &t, identity).await?;
    Ok(c.entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delays(all: &[(u64, u64)]) -> bool {
        let one = |&(d, ms): &(u64, u64)| Sample {
            id: String::new(),
            fill: Fill::Delay(d),
            status: 200,
            ms: ms * SECOND / 1000,
            parts: BTreeSet::new(),
        };
        follows_delay(&all.iter().map(one).collect::<Vec<_>>())
    }

    #[test]
    fn only_a_delay_that_is_followed_counts() {
        assert!(delays(&[(0, 100), (2, 2150), (5, 5120), (0, 130)]));
        // The payload runs once per row: longer, but in step.
        assert!(delays(&[(0, 100), (2, 6100), (5, 15100)]));
        assert!(!delays(&[(0, 100), (2, 2150), (5, 2150)]), "not in step");
        assert!(!delays(&[(0, 100), (2, 110)]));
        assert!(
            !delays(&[(0, 100), (0, 4000), (2, 4100), (5, 9100)]),
            "slow anyway"
        );
        assert!(!delays(&[(0, 100), (2, 6000), (5, 6100)]), "a timeout");
    }

    #[test]
    fn placeholders_are_required() {
        let t = |kind, url: &str| Template {
            kind,
            method: "GET".into(),
            url: url.into(),
            headers: vec![],
            body: None,
        };
        assert!(
            t(Kind::Condition, "http://a.com/?id=1 AND {a}>{b}")
                .check()
                .is_ok()
        );
        assert!(
            t(Kind::Condition, "http://a.com/?id=1 AND 1>{b}")
                .check()
                .is_err()
        );
        assert!(t(Kind::Delay, "http://a.com/?id=1").check().is_err());
        let Fill::Numbers(a, b) = Fill::random(true) else {
            panic!()
        };
        assert!(a > b && a.to_string().len() == b.to_string().len());
    }
}
