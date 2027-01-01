//! Controlled tests for vulnerabilities that no quote can show: a blind
//! injection that only changes an answer or its timing, and a race that only
//! appears when requests arrive together.
//!
//! Sending the same request again proves nothing about these. Instead code
//! sends the request many times with values it picks itself, in an order it
//! picks itself, and asks whether the target follows them. This module makes
//! the values and judges the answers; it sends nothing and asks no model.

use std::collections::{BTreeMap, BTreeSet};

use chrono::Utc;
use rand::RngExt;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};

use crate::dedup::normalize_class;
use crate::evidence::Exchange;
use crate::proof::{Check, Outcome, Receipt, Role, Verdict};

pub const CONDITION: &str = "{{condition}}";
pub const DELAY: &str = "{{delay}}";
pub const FRESH: &str = "{{fresh}}";

/// Times a condition is sent true, and as often false. A page that changes by
/// itself matches the random order of 14 requests by chance once in 1,716.
const PER_SIDE: usize = 7;
/// Seconds asked for, next to as many requests with no delay. Different ones,
/// so that a server that is just slow does not look like one that obeys.
const DELAYS: [u32; 4] = [2, 3, 5, 6];

pub const MAX_RACE_COPIES: usize = 10;
/// Races in one trial, each after one round of the same requests in turn.
pub const MAX_RACES: usize = 4;
/// Races that must break the limit. One could be an accident.
pub const RACES_NEEDED: usize = 2;

/// A request with a marker that code fills in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Template {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
}

fn url_encoded(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

impl Template {
    pub fn has(&self, marker: &str) -> bool {
        self.url.contains(marker)
            || self.url.contains(&url_encoded(marker))
            || self.headers.iter().any(|(_, v)| v.contains(marker))
            || self.body.as_ref().is_some_and(|b| b.contains(marker))
    }

    /// Puts `value` where the marker is, encoded as that place needs it.
    pub fn fill(&self, marker: &str, value: &str) -> Self {
        let type_is = |t: &str| {
            self.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains(t)
            })
        };
        let in_body = if type_is("x-www-form-urlencoded") {
            url_encoded(value)
        } else if type_is("json") {
            let quoted = serde_json::Value::from(value).to_string();
            quoted[1..quoted.len() - 1].to_string()
        } else {
            value.to_string()
        };
        let in_url = url_encoded(value);
        Self {
            method: self.method.clone(),
            url: self
                .url
                .replace(marker, &in_url)
                .replace(&url_encoded(marker), &in_url),
            headers: self
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.replace(marker, value)))
                .collect(),
            body: self.body.as_ref().map(|b| b.replace(marker, &in_body)),
        }
    }

    /// Whether the marker is all of some value, as in `wait={{delay}}`.
    fn marker_alone(&self, marker: &str) -> bool {
        let alone = |t: &str| {
            t.match_indices(marker).any(|(at, m)| {
                let before = t[..at].chars().next_back();
                let after = t[at + m.len()..].chars().next();
                before.is_none_or(|c| "=:\"/, ".contains(c))
                    && after.is_none_or(|c| "&\",}/;#".contains(c))
            })
        };
        // In a header or a plain body a space is part of the value.
        alone(&self.url.replace(&url_encoded(marker), marker))
            || self
                .body
                .as_deref()
                .is_some_and(|b| alone(b) && !b.contains(&format!(" {marker}")))
            || self.headers.iter().any(|(_, v)| v.trim() == marker)
    }
}

/// How a race is set up again for each round.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Race {
    pub copies: usize,
    /// auto, http1 or http2.
    pub protocol: Option<String>,
    /// Text that only the answer to a request that took effect holds.
    pub success: String,
    /// Requests sent before each round to have something unused again.
    #[serde(default)]
    pub prepare: Vec<Template>,
    /// Field of the last prepare answer whose value goes to `{{fresh}}`.
    #[serde(default)]
    pub take: Option<String>,
    /// Or unused values for `{{fresh}}`, one per round.
    #[serde(default)]
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Test {
    /// Whether the answer follows a condition; holds the sign for "equals".
    Condition(String),
    /// Whether the answer comes as late as it is told to.
    Delay,
    Race(Race),
}

/// A test in full, so that it can be made again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    pub request: Template,
    pub identity: Option<String>,
    pub test: Test,
}

/// A test that was made, and what it showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trial {
    /// Such as `m1`.
    pub id: String,
    pub spec: Spec,
    pub receipt: Receipt,
}

impl Spec {
    pub fn check(&self) -> Result<(), String> {
        let needs = |marker: &str| {
            if self.request.has(marker) {
                Ok(())
            } else {
                Err(format!(
                    "put {marker} in the url, a header or the body, where code fills it in"
                ))
            }
        };
        match &self.test {
            Test::Condition(equals) => {
                if !["=", "=="].contains(&equals.as_str()) {
                    return Err("equals must be = or ==".into());
                }
                needs(CONDITION)
            }
            Test::Delay => {
                needs(DELAY)?;
                if self.request.marker_alone(DELAY) {
                    return Err(format!(
                        "{DELAY} is the whole value. That shows a parameter that sets a waiting \
                         time, not an injection: put it inside the code you inject"
                    ));
                }
                Ok(())
            }
            Test::Race(r) => {
                if !(2..=MAX_RACE_COPIES).contains(&r.copies) {
                    return Err(format!("copies must be between 2 and {MAX_RACE_COPIES}"));
                }
                if r.success.trim().len() < 2 {
                    return Err(
                        "success must be text from the answer to a request that took \
                                effect"
                            .into(),
                    );
                }
                if r.prepare.is_empty() && r.values.is_empty() {
                    return Err(
                        "each round needs something unused. Give prepare: the requests \
                                that reset it or make a new one. Or give values: unused ones, \
                                such as codes"
                            .into(),
                    );
                }
                if r.prepare.len() > 5 {
                    return Err("at most 5 prepare requests".into());
                }
                if !r.values.is_empty() {
                    let different: BTreeSet<&String> = r.values.iter().collect();
                    if different.len() < RACES_NEEDED * 2 || different.len() != r.values.len() {
                        return Err(format!(
                            "give at least {} different values: each round uses one up",
                            RACES_NEEDED * 2
                        ));
                    }
                    if r.take.is_some() {
                        return Err("give either take or values".into());
                    }
                    needs(FRESH)?;
                }
                if r.take.is_some() {
                    if r.prepare.is_empty() {
                        return Err("take reads the answer to a prepare request; give one".into());
                    }
                    needs(FRESH)?;
                }
                if r.take.is_none() && r.values.is_empty() && self.request.has(FRESH) {
                    return Err(format!("{FRESH} needs take or values"));
                }
                Ok(())
            }
        }
    }

    /// Every request the test sends, apart from what is filled in.
    pub fn templates(&self) -> Vec<&Template> {
        let mut all = vec![&self.request];
        if let Test::Race(r) = &self.test {
            all.extend(&r.prepare);
        }
        all
    }
}

impl Trial {
    /// Why this test does not show a vulnerability of that class, or there.
    pub fn misfit(&self, vuln_type: &str, host: &str, url: Option<&str>) -> Option<String> {
        let class = normalize_class(vuln_type).unwrap_or_default();
        let (fits, shows): (&[&str], &str) = match self.spec.test {
            Test::Condition(_) => (
                &[
                    "sqli",
                    "nosqli",
                    "rce",
                    "ssti",
                    "xpath-injection",
                    "ldap-injection",
                    "code-injection",
                ],
                "an injection",
            ),
            Test::Delay => (
                &[
                    "sqli",
                    "nosqli",
                    "rce",
                    "ssti",
                    "deserialization",
                    "code-injection",
                ],
                "an injection",
            ),
            Test::Race(_) => (&["race", "business-logic"], "a race"),
        };
        if !fits.contains(&class.as_str()) {
            return Some(format!(
                "{} shows {shows}, not {vuln_type:?}; use one of: {}",
                self.id,
                fits.join(", ")
            ));
        }
        let parts = |u: &str| {
            let u = url::Url::parse(u).ok()?;
            Some((u.host_str()?.to_ascii_lowercase(), u.path().to_string()))
        };
        // The marker may be in the path.
        let tested = self.spec.request.url.as_str();
        let Some((tested_host, tested_path)) = parts(tested) else {
            return Some(format!("{} has no usable URL", self.id));
        };
        if tested_host != host {
            return Some(format!("{} tested {tested_host}, not {host}", self.id));
        }
        let in_path = tested_path.contains("%7B%7B") || tested_path.contains("{{");
        match url.and_then(parts) {
            Some((_, path)) if path != tested_path && !in_path => Some(format!(
                "{} tested {tested_path}, and the finding is about {path}",
                self.id
            )),
            _ => None,
        }
    }

    /// Ids of the requests the result rests on.
    pub fn requests(&self) -> Vec<String> {
        self.receipt
            .checks
            .iter()
            .filter_map(|c| c.repeat.clone())
            .collect()
    }
}

// ---------- what to send ----------

/// Whether to send the condition true, and the condition.
///
/// It is a sum and not `1=1`: a filter that blocks a comparison of equal
/// values would otherwise answer the two sides differently all by itself.
pub fn conditions(equals: &str) -> Vec<(bool, String)> {
    let mut rng = rand::rng();
    let mut sides: Vec<bool> = [true, false].repeat(PER_SIDE);
    sides.shuffle(&mut rng);
    sides
        .into_iter()
        .map(|holds| {
            let (a, b) = (rng.random_range(2000..9000), rng.random_range(100..900));
            let off = if holds { 0 } else { rng.random_range(1..90) };
            (holds, format!("{a}-{b}{equals}{}", a - b + off))
        })
        .collect()
}

/// The delays to ask for, in order.
pub fn delays() -> Vec<u32> {
    let mut all: Vec<u32> = DELAYS.to_vec();
    all.extend([0; DELAYS.len()]);
    all.shuffle(&mut rand::rng());
    all
}

/// The value of a field of this name, anywhere in a JSON answer.
pub fn field(body: &str, name: &str) -> Option<String> {
    fn find(v: &serde_json::Value, name: &str) -> Option<String> {
        use serde_json::Value::*;
        match v {
            Object(o) => match o.get(name) {
                Some(String(s)) => Some(s.clone()),
                Some(Number(n)) => Some(n.to_string()),
                _ => o.values().find_map(|v| find(v, name)),
            },
            Array(a) => a.iter().find_map(|v| find(v, name)),
            _ => None,
        }
    }
    find(&serde_json::from_str(body).ok()?, name)
}

// ---------- what came back ----------

fn receipt(verdict: Verdict, reason: String, checks: Vec<Check>) -> Receipt {
    Receipt {
        verdict,
        reason,
        checks,
        by: None,
        at: Utc::now(),
    }
}

fn sample(ex: &Exchange, role: Role, outcome: Outcome, note: String) -> Check {
    Check {
        role,
        request: ex.id.clone(),
        repeat: Some(ex.id.clone()),
        identity: ex.identity.clone(),
        status: ex.status,
        outcome,
        note,
    }
}

/// Why an answer says nothing about the application.
pub fn no_answer(ex: &Exchange) -> Option<String> {
    let why = match (ex.status, &ex.error) {
        (_, Some(e)) => e.clone(),
        (None, None) => "no response".into(),
        (Some(s @ (401 | 407 | 429 | 502..=504)), _) => format!("the server answered {s}"),
        _ => return None,
    };
    Some(format!("request {} got no usable answer: {why}", ex.id))
}

fn words(body: &str) -> BTreeMap<&str, usize> {
    let mut all = BTreeMap::new();
    for w in body.split(|c: char| !c.is_alphanumeric()) {
        if !w.is_empty() {
            *all.entry(w).or_insert(0) += 1;
        }
    }
    all
}

/// The one value all of them have.
fn common<T: PartialEq + Copy>(mut all: impl Iterator<Item = T>) -> Option<T> {
    let first = all.next()?;
    all.all(|v| v == first).then_some(first)
}

/// Judges the answers to `conditions`, with whether each was sent true.
pub fn judge_conditions(sent: &[(bool, Exchange)]) -> Receipt {
    let checks = |outcome: Outcome| -> Vec<Check> {
        sent.iter()
            .map(|(holds, ex)| {
                let role = if *holds { Role::Proof } else { Role::Control };
                let note = if *holds { "true" } else { "false" };
                sample(ex, role, outcome, format!("sent a {note} condition"))
            })
            .collect()
    };
    if let Some(why) = sent.iter().find_map(|(_, ex)| no_answer(ex)) {
        return receipt(Verdict::Inconclusive, why, checks(Outcome::Unclear));
    }
    let side = |holds: bool| sent.iter().filter(move |s| s.0 == holds).map(|s| &s.1);
    let found = |how: String| {
        receipt(
            Verdict::Reproduced,
            format!(
                "the answer followed {} conditions that code made up and sent in random order: \
                 {how}",
                sent.len()
            ),
            checks(Outcome::Shown),
        )
    };

    let status = |holds| common(side(holds).map(|e| e.status));
    if let (Some(Some(t)), Some(Some(f))) = (status(true), status(false))
        && t != f
    {
        return found(format!("status {t} when true and {f} when false"));
    }
    let counted = |holds| -> Vec<BTreeMap<&str, usize>> {
        side(holds).map(|e| words(&e.response_body)).collect()
    };
    let (yes, no) = (counted(true), counted(false));
    let all: BTreeSet<&str> = yes
        .iter()
        .chain(&no)
        .flat_map(|m| m.keys().copied())
        .collect();
    let count = |maps: &[BTreeMap<&str, usize>], w: &str| {
        common(maps.iter().map(|m| m.get(w).copied().unwrap_or(0)))
    };
    // The longest word is the one a person recognises.
    let telling = all
        .into_iter()
        .filter_map(|w| {
            let (t, f) = (count(&yes, w)?, count(&no, w)?);
            (t != f).then_some((w, t, f))
        })
        .max_by_key(|(w, ..)| w.chars().count().min(24));
    if let Some((w, t, f)) = telling {
        let w: String = w.chars().take(60).collect();
        return found(format!(
            "{w:?} is in it {t} time(s) when true and {f} when false"
        ));
    }

    let statuses: BTreeSet<_> = sent.iter().map(|(_, e)| e.status).collect();
    if statuses.len() > 1 {
        return receipt(
            Verdict::Inconclusive,
            "the answers differ, but not in step with the condition".into(),
            checks(Outcome::Unclear),
        );
    }
    if statuses.contains(&Some(403)) {
        return receipt(
            Verdict::Inconclusive,
            "every request was answered 403, which may be a filter".into(),
            checks(Outcome::Unclear),
        );
    }
    receipt(
        Verdict::Fixed,
        "the answer is the same whether the condition is true or false".into(),
        checks(Outcome::Absent),
    )
}

/// Judges the answers to `delays`. `second_ms` is how long a second is.
pub fn judge_delays(sent: &[(u32, Exchange)], second_ms: u64) -> Receipt {
    let second = second_ms as f64;
    let took = |ex: &Exchange| ex.elapsed_ms as f64 / second;
    let checks = |outcome: Outcome| -> Vec<Check> {
        sent.iter()
            .map(|(asked, ex)| {
                let role = if *asked > 0 {
                    Role::Proof
                } else {
                    Role::Control
                };
                let note = format!("asked for {asked} s, took {:.1} s", took(ex));
                sample(ex, role, outcome, note)
            })
            .collect()
    };
    let unclear = |why: String| receipt(Verdict::Inconclusive, why, checks(Outcome::Unclear));
    if let Some(why) = sent.iter().find_map(|(_, ex)| no_answer(ex)) {
        return unclear(why);
    }
    let mut quick: Vec<f64> = sent
        .iter()
        .filter(|s| s.0 == 0)
        .map(|s| took(&s.1))
        .collect();
    quick.sort_by(f64::total_cmp);
    let (Some(&fastest), Some(&slowest)) = (quick.first(), quick.last()) else {
        return unclear("no request without a delay was sent".into());
    };
    let usual = quick[quick.len() / 2];
    if slowest - fastest > 1.0 {
        return unclear(format!(
            "without a delay the answers took {fastest:.1} to {slowest:.1} s, which is too uneven \
             to tell"
        ));
    }
    // A delay that runs once per row is longer than asked for, always by the
    // same factor.
    let factors: Vec<f64> = sent
        .iter()
        .filter(|s| s.0 > 0)
        .map(|(asked, ex)| (took(ex) - usual) / f64::from(*asked))
        .collect();
    let least = factors.iter().copied().fold(f64::INFINITY, f64::min);
    let most = factors.iter().copied().fold(0.0, f64::max);
    let times = || -> String {
        let mut all: Vec<_> = sent.iter().filter(|s| s.0 > 0).collect();
        all.sort_by_key(|s| s.0);
        all.iter()
            .map(|(asked, ex)| format!("{asked} s took {:.1}", took(ex)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if least >= 0.9 && most <= least * 1.35 {
        return receipt(
            Verdict::Reproduced,
            format!(
                "the answer came as late as code asked for, in random order: {}; without a delay \
                 it took {usual:.1} s",
                times()
            ),
            checks(Outcome::Shown),
        );
    }
    if most < 0.25 {
        return receipt(
            Verdict::Fixed,
            format!("the delays made no difference: {}", times()),
            checks(Outcome::Absent),
        );
    }
    unclear(format!(
        "the answers were slower, but not by what was asked for: {}",
        times()
    ))
}

/// One round of a race trial: the same request several times.
#[derive(Debug, Clone)]
pub struct Round {
    /// Sent at the same moment, or else one after another.
    pub together: bool,
    pub answers: Vec<Exchange>,
}

impl Round {
    pub fn wins(&self, success: &str) -> usize {
        self.answers
            .iter()
            .filter(|e| {
                e.status.is_some_and(|s| s < 400) && e.error.is_none() && e.contains(success)
            })
            .count()
    }
}

/// The most that took effect one after another, if the rounds say anything.
pub fn allowed(rounds: &[Round], race: &Race) -> Result<usize, String> {
    let mut each = rounds
        .iter()
        .filter(|r| !r.together)
        .map(|r| r.wins(&race.success));
    let first = each.next().ok_or("no round in turn was sent")?;
    if first == 0 {
        return Err(format!(
            "sent one after another, no request was answered with {:?}, so there is nothing to \
             compare a race with. Check the prepare requests, the value and the session",
            race.success
        ));
    }
    if first >= race.copies {
        return Err(format!(
            "sent one after another, all {first} requests took effect, so there is no limit that \
             a race could break"
        ));
    }
    if each.any(|n| n != first) {
        return Err("sent one after another, not every round let the same number through".into());
    }
    Ok(first)
}

/// Races that let more through than the limit.
pub fn broken(rounds: &[Round], race: &Race, limit: usize) -> usize {
    let wins = |r: &&Round| r.together && r.wins(&race.success) > limit;
    rounds.iter().filter(wins).count()
}

pub fn judge_race(rounds: &[Round], race: &Race) -> Receipt {
    let checks: Vec<Check> = rounds
        .iter()
        .filter_map(|r| {
            let wins = r.wins(&race.success);
            let first = r
                .answers
                .iter()
                .find(|e| e.contains(&race.success))
                .or(r.answers.first())?;
            let ids: Vec<&str> = r.answers.iter().map(|e| e.id.as_str()).collect();
            let (role, how) = if r.together {
                (Role::Proof, "at the same moment")
            } else {
                (Role::Control, "one after another")
            };
            Some(sample(
                first,
                role,
                if wins > 0 {
                    Outcome::Shown
                } else {
                    Outcome::Absent
                },
                format!(
                    "{} sent {how} ({}): {wins} took effect",
                    ids.len(),
                    ids.join(", ")
                ),
            ))
        })
        .collect();
    let limit = match allowed(rounds, race) {
        Ok(n) => n,
        Err(why) => return receipt(Verdict::Inconclusive, why, checks),
    };
    let races = rounds.iter().filter(|r| r.together).count();
    let most = rounds
        .iter()
        .filter(|r| r.together)
        .map(|r| r.wins(&race.success))
        .max()
        .unwrap_or(0);
    let won = broken(rounds, race, limit);
    let (verdict, reason) = if won >= RACES_NEEDED {
        (
            Verdict::Reproduced,
            format!(
                "sent one after another, {limit} of {} requests took effect every time; sent at \
                 the same moment, up to {most} did, in {won} of {races} races",
                race.copies
            ),
        )
    } else if won == 1 {
        (
            Verdict::Inconclusive,
            format!("only 1 of {races} races let more through than the limit of {limit}"),
        )
    } else {
        // Not winning a race is no proof that there is none.
        (
            Verdict::Inconclusive,
            format!("none of {races} races let more through than the limit of {limit}"),
        )
    };
    receipt(verdict, reason, checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(status: u16, body: &str, ms: u64) -> Exchange {
        serde_json::from_value(serde_json::json!({
            "id": "r1", "intent": null, "method": "GET", "url": "https://a.test/x",
            "host": "a.test", "request_raw": "", "status": status, "response_head": "",
            "response_body": body, "body_truncated": false, "error": null, "elapsed_ms": ms,
            "at": "2027-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    fn template(url: &str) -> Template {
        Template {
            method: "GET".into(),
            url: url.into(),
            ..Default::default()
        }
    }

    fn holds(c: &str) -> bool {
        let (sum, c) = c.split_once('=').unwrap();
        let (a, b) = sum.split_once('-').unwrap();
        let n = |s: &str| s.parse::<i32>().unwrap();
        n(a) - n(b) == n(c)
    }

    fn conditions_answered(reply: impl Fn(usize, bool, &str) -> (u16, String)) -> Receipt {
        let sent: Vec<_> = conditions("=")
            .into_iter()
            .enumerate()
            .map(|(n, (t, c))| {
                assert_eq!(holds(&c), t, "{c}");
                let (status, body) = reply(n, t, &c);
                (t, ex(status, &body, 1))
            })
            .collect();
        judge_conditions(&sent)
    }

    #[test]
    fn a_condition_is_followed_or_not() {
        let r = conditions_answered(|_, t, c| {
            (
                200,
                format!(
                    "{c} token{} {}",
                    c.len(),
                    if t { "lamp" } else { "none found" }
                ),
            )
        });
        assert_eq!(r.verdict, Verdict::Reproduced, "{}", r.reason);
        let r = conditions_answered(|_, t, _| (if t { 200 } else { 404 }, String::new()));
        assert!(
            r.reason.contains("status 200 when true and 404"),
            "{}",
            r.reason
        );
        // The count alone tells them apart.
        let r = conditions_answered(|_, t, _| (200, "<li>".repeat(if t { 5 } else { 2 })));
        assert_eq!(r.verdict, Verdict::Reproduced);

        // The page repeats what was sent, and has a part that changes.
        let r = conditions_answered(|n, _, c| (200, format!("no result for {c}, ad {}", n % 3)));
        assert_eq!(r.verdict, Verdict::Fixed, "{}", r.reason);
        let r = conditions_answered(|n, _, _| (if n % 2 == 0 { 200 } else { 500 }, "x".into()));
        assert_eq!(r.verdict, Verdict::Inconclusive, "{}", r.reason);
        for status in [401, 403, 429] {
            let r = conditions_answered(|_, _, _| (status, "x".into()));
            assert_eq!(r.verdict, Verdict::Inconclusive, "{status}");
        }
        // A filter that looks for equal numbers cannot tell the sides apart.
        for (_, c) in conditions("==") {
            let (a, b) = c.split_once("==").unwrap();
            assert_ne!(a, b);
        }
    }

    fn delayed(took: impl Fn(usize, u32) -> u64) -> Receipt {
        let sent: Vec<_> = delays()
            .into_iter()
            .enumerate()
            .map(|(n, d)| (d, ex(200, "", took(n, d))))
            .collect();
        judge_delays(&sent, 1000)
    }

    #[test]
    fn only_a_delay_that_follows_what_was_asked_counts() {
        let verdict = |took: &dyn Fn(usize, u32) -> u64| delayed(took).verdict;
        assert_eq!(
            verdict(&|n, d| 80 + n as u64 * 9 + u64::from(d) * 1000),
            Verdict::Reproduced
        );
        // Once per row.
        assert_eq!(
            verdict(&|_, d| 80 + u64::from(d) * 3000),
            Verdict::Reproduced
        );
        assert_eq!(verdict(&|n, _| 80 + n as u64 * 20), Verdict::Fixed);
        // Slow for the payload, whatever number is in it.
        assert_eq!(
            verdict(&|_, d| if d > 0 { 5000 } else { 80 }),
            Verdict::Inconclusive
        );
        // A server that is slow by itself.
        assert_eq!(
            verdict(&|n, _| if n % 2 == 0 { 4000 } else { 80 }),
            Verdict::Inconclusive
        );
    }

    fn race() -> Race {
        Race {
            copies: 4,
            success: "redeemed".into(),
            values: ["a", "b", "c", "d"].map(String::from).to_vec(),
            ..Default::default()
        }
    }

    fn rounds(wins: &[(bool, usize)]) -> Receipt {
        let all: Vec<Round> = wins
            .iter()
            .map(|(together, wins)| Round {
                together: *together,
                answers: (0..4)
                    .map(|n| match n < *wins {
                        true => ex(200, "redeemed", 1),
                        // An error page that names the word is no success.
                        false => ex(409, "already redeemed", 1),
                    })
                    .collect(),
            })
            .collect();
        judge_race(&all, &race())
    }

    #[test]
    fn a_race_must_break_a_limit_that_holds_in_turn() {
        let r = rounds(&[(false, 1), (true, 3), (false, 1), (true, 2)]);
        assert_eq!(r.verdict, Verdict::Reproduced, "{}", r.reason);
        assert!(
            r.reason.contains("up to 3 did, in 2 of 2 races"),
            "{}",
            r.reason
        );
        for (case, why) in [
            (&[(false, 4), (true, 4), (false, 4), (true, 4)], "no limit"),
            (
                &[(false, 0), (true, 3), (false, 0), (true, 3)],
                "nothing to compare",
            ),
            (
                &[(false, 1), (true, 3), (false, 2), (true, 3)],
                "same number",
            ),
            (
                &[(false, 1), (true, 3), (false, 1), (true, 1)],
                "only 1 of 2",
            ),
            (&[(false, 1), (true, 1), (false, 1), (true, 1)], "none of 2"),
        ] {
            let r = rounds(case);
            assert_eq!(r.verdict, Verdict::Inconclusive);
            assert!(r.reason.contains(why), "{}", r.reason);
        }
    }

    #[test]
    fn markers_are_filled_as_their_place_needs() {
        let mut t = template("https://a.test/x?id=1%20AND%20{{condition}}&b=%7B%7Bcondition%7D%7D");
        t.body = Some("q={{condition}}".into());
        t.headers = vec![(
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )];
        let f = t.fill(CONDITION, "5-1=4");
        assert_eq!(f.url, "https://a.test/x?id=1%20AND%205-1%3D4&b=5-1%3D4");
        assert_eq!(f.body.as_deref(), Some("q=5-1%3D4"));
        t.headers[0].1 = "application/json".into();
        t.body = Some(r#"{"code":"{{fresh}}"}"#.into());
        assert_eq!(t.fill(FRESH, "a\"b").body.unwrap(), r#"{"code":"a\"b"}"#);
        assert_eq!(
            field(r#"{"a":[{"code":17}]}"#, "code").as_deref(),
            Some("17")
        );
    }

    #[test]
    fn a_test_that_could_not_prove_it_is_refused() {
        let spec = |request: Template, test: Test| Spec {
            request,
            identity: None,
            test,
        };
        let refused = |s: Spec| s.check().unwrap_err();
        let eq = || Test::Condition("=".into());
        assert!(refused(spec(template("https://a.test/x"), eq())).contains(CONDITION));
        for alone in [
            "https://a.test/x?wait={{delay}}",
            "https://a.test/x?wait={{delay}}&b=1",
        ] {
            assert!(refused(spec(template(alone), Test::Delay)).contains("whole value"));
        }
        let ok = template("https://a.test/x?id=1;SELECT%20pg_sleep({{delay}})");
        let delay = spec(ok.clone(), Test::Delay);
        delay.check().unwrap();
        let sleep = template("https://a.test/x?h=a;sleep%20{{delay}}");
        spec(sleep, Test::Delay).check().unwrap();

        let fresh = template("https://a.test/redeem?c={{fresh}}");
        spec(fresh.clone(), Test::Race(race())).check().unwrap();
        let few = Race {
            values: vec!["a".into(); 4],
            ..race()
        };
        assert!(refused(spec(fresh.clone(), Test::Race(few))).contains("different values"));
        let none = Race {
            values: Vec::new(),
            ..race()
        };
        assert!(refused(spec(fresh, Test::Race(none))).contains("something unused"));

        let t = Trial {
            id: "m1".into(),
            spec: delay,
            receipt: Receipt::inconclusive(""),
        };
        assert_eq!(
            t.misfit("SQL injection", "a.test", Some("https://a.test/x?id=1")),
            None
        );
        assert!(t.misfit("idor", "a.test", None).is_some());
        assert!(t.misfit("sqli", "b.test", None).is_some());
        assert!(
            t.misfit("sqli", "a.test", Some("https://a.test/y"))
                .is_some()
        );
    }
}
