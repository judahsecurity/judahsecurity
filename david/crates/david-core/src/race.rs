//! A race shown by a limit that holds and then breaks.
//!
//! Copies of a request are sent one after another, which shows how many the
//! server lets through, and then at the same moment. Every round starts with
//! something unused, so each can show the limit again. More than one race must
//! let more through than the limit: one could be an accident.
//!
//! What a request did is best read back from the server, such as a balance:
//! a server may answer copies alike and count them once. Without a place to
//! read it, the answers are counted. This module checks the test and judges
//! what came back; it sends nothing.

use std::collections::BTreeSet;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::dedup::normalize_class;
use crate::evidence::Exchange;
use crate::probe::{Template, VALUE};
use crate::proof::{Check, Outcome, Receipt, Role, Verdict};

pub const MAX_COPIES: usize = 10;
/// Races in one test, each after one round of the same requests in turn.
pub const MAX_RACES: usize = 4;
/// Races that must break the limit.
pub const RACES_NEEDED: usize = 2;
/// Races of a retest. A race that was won in half of its rounds or more loses
/// this many in a row by chance less than once in 200 times.
pub const RETEST_RACES: usize = 8;
const MAX_PREPARE: usize = 5;
/// Values that one test needs, one for each round.
const VALUES_NEEDED: usize = RACES_NEEDED * 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub method: String,
    pub template: Template,
}

/// Where the server says how much took effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Readback {
    /// Read with GET; `{{value}}` is that of the round.
    pub template: Template,
    /// JSON field with a number, or a list whose length counts.
    #[serde(default)]
    pub field: Option<String>,
    /// Or text whose occurrences count.
    #[serde(default)]
    pub text: Option<String>,
}

impl Readback {
    pub fn number(&self, body: &str) -> Option<f64> {
        if let Some(t) = &self.text {
            return Some(body.matches(t.as_str()).count() as f64);
        }
        let json = serde_json::from_str(body).ok()?;
        find(&json, self.field.as_deref()?, &|v| match v {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().parse().ok().filter(|n: &f64| n.is_finite()),
            Value::Array(a) => Some(a.len() as f64),
            _ => None,
        })
    }

    pub fn what(&self) -> String {
        match (&self.text, &self.field) {
            (Some(t), _) => format!("the count of {t:?}"),
            (_, f) => format!("{:?}", f.as_deref().unwrap_or_default()),
        }
    }
}

/// A race test in full, so that it can be made again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Race {
    pub request: Step,
    pub copies: usize,
    /// HTTP version: auto, 1.1 or 2.
    pub http: String,
    /// Text that only the answer to a request that took effect holds.
    pub success: String,
    /// Requests sent before each round to have something unused again.
    #[serde(default)]
    pub prepare: Vec<Step>,
    /// Field of the last prepare answer whose value goes to `{{value}}`.
    #[serde(default)]
    pub take: Option<String>,
    /// Or unused values for `{{value}}`, one per round.
    #[serde(default)]
    pub values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readback: Option<Readback>,
}

/// Kept with a request of a race test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Raced {
    /// The test to make as proof: its values are not those of this request.
    pub race: Race,
    /// Sent at the same moment as the others, or else in turn.
    pub together: bool,
}

/// Copies of one request, all with the same unused thing in them.
#[derive(Debug, Clone)]
pub struct Round {
    pub together: bool,
    pub answers: Vec<Exchange>,
    /// How far the number that is read back moved.
    pub moved: Option<f64>,
}

fn same(a: f64, b: f64) -> bool {
    (a - b).abs() <= 1e-6 * a.abs().max(b.abs()).max(1.0)
}

/// Whether the class is one that a race can show.
pub fn shown_by_a_race(vuln_type: &str) -> bool {
    matches!(
        normalize_class(vuln_type).as_deref(),
        Some("race" | "business-logic")
    )
}

/// What `read` makes of a field of this name, anywhere in the JSON.
fn find<T>(v: &Value, name: &str, read: &impl Fn(&Value) -> Option<T>) -> Option<T> {
    match v {
        Value::Object(o) => o
            .get(name)
            .and_then(read)
            .or_else(|| o.values().find_map(|v| find(v, name, read))),
        Value::Array(a) => a.iter().find_map(|v| find(v, name, read)),
        _ => None,
    }
}

/// The value of a field of this name, anywhere in a JSON answer.
pub fn field(body: &str, name: &str) -> Option<String> {
    find(&serde_json::from_str(body).ok()?, name, &|v| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

impl Race {
    /// Every request the test sends, apart from what is filled in.
    pub fn steps(&self) -> impl Iterator<Item = &Step> {
        std::iter::once(&self.request).chain(&self.prepare)
    }

    /// Races that the test makes, `most` at most.
    pub fn races(&self, most: usize) -> usize {
        match self.values.len() {
            0 => most,
            n => (n / 2).min(most),
        }
    }

    /// How much it sends, for whoever allows it.
    pub fn size(&self, most: usize) -> String {
        format!(
            "up to {} rounds of {} copies, in turn and at the same moment, with {} prepare \
             request(s) before each",
            self.races(most) * 2,
            self.copies,
            self.prepare.len()
        )
    }

    /// Why the test could not show a race.
    pub fn check(&self) -> Result<(), String> {
        if !(2..=MAX_COPIES).contains(&self.copies) {
            return Err(format!("copies must be between 2 and {MAX_COPIES}"));
        }
        if self.success.trim().len() < 2 {
            return Err(
                "success must be text from the answer to a request that took effect".into(),
            );
        }
        if self.prepare.is_empty() && self.values.is_empty() {
            return Err(
                "each round needs something unused. Give prepare: the requests that reset it or \
                 make a new one. Or give values: unused ones, such as codes"
                    .into(),
            );
        }
        if self.prepare.len() > MAX_PREPARE {
            return Err(format!("at most {MAX_PREPARE} prepare requests"));
        }
        if self.prepare.iter().any(|p| p.template.marks() > 0) {
            return Err(format!("{VALUE} belongs in the raced request only"));
        }
        if self.take.is_some() && self.prepare.is_empty() {
            return Err("take reads the answer to a prepare request; give one".into());
        }
        if self.take.is_some() && !self.values.is_empty() {
            return Err("give either take or values".into());
        }
        if let Some(r) = &self.readback {
            let given = |t: &Option<String>| t.as_ref().is_some_and(|t| !t.trim().is_empty());
            if given(&r.field) == given(&r.text) {
                return Err("readback needs either field or text, which says what to count".into());
            }
        }
        let filled = self.take.is_some() || !self.values.is_empty();
        match (filled, self.request.template.marks() > 0) {
            (true, false) => Err(format!(
                "put {VALUE} in the url, a header or the body, where code fills it in"
            )),
            (false, true) => Err(format!("{VALUE} needs take or values")),
            _ => Ok(()),
        }
    }

    /// The test to make now and the one to make as proof. Values are used up,
    /// so each gets its own.
    pub fn split(mut self) -> Result<(Self, Self), String> {
        if self.values.is_empty() {
            return Ok((self.clone(), self));
        }
        let different: BTreeSet<&String> = self.values.iter().collect();
        if different.len() != self.values.len() || different.len() < VALUES_NEEDED * 2 {
            return Err(format!(
                "give at least {} different values: each round uses one up, and the proof of a \
                 finding needs as many again",
                VALUES_NEEDED * 2
            ));
        }
        let later = self.values.split_off(self.values.len() / 2);
        let proof = Self {
            values: later,
            ..self.clone()
        };
        Ok((self, proof))
    }

    pub fn took_effect(&self, ex: &Exchange) -> bool {
        ex.status.is_some_and(|s| s < 400) && ex.error.is_none() && ex.contains(&self.success)
    }

    fn wins(&self, r: &Round) -> usize {
        r.answers.iter().filter(|e| self.took_effect(e)).count()
    }

    /// The most that took effect in turn, if the rounds say anything.
    pub fn limit(&self, rounds: &[Round]) -> Result<usize, String> {
        let mut each = rounds.iter().filter(|r| !r.together).map(|r| self.wins(r));
        let first = each.next().ok_or("no round in turn was sent")?;
        if first == 0 {
            return Err(format!(
                "sent one after another, no request was answered with {:?}, so there is nothing \
                 to compare a race with. Check the prepare requests, the value and the session",
                self.success
            ));
        }
        if first >= self.copies {
            return Err(format!(
                "sent one after another, all {first} requests took effect, so there is no limit \
                 that a race could break"
            ));
        }
        if each.any(|n| n != first) {
            return Err(
                "sent one after another, not every round let the same number through".into(),
            );
        }
        if let Some(r) = &self.readback {
            let moves: Vec<f64> = rounds
                .iter()
                .filter(|r| !r.together)
                .filter_map(|r| r.moved)
                .collect();
            let usual = *moves.first().ok_or("nothing was read back")?;
            if same(usual, 0.0) {
                return Err(format!(
                    "sent one after another, requests took effect but {} did not move. Read \
                     back something that they change",
                    r.what()
                ));
            }
            if moves.iter().any(|m| !same(*m, usual)) {
                return Err(format!(
                    "sent one after another, {} did not move by the same each time",
                    r.what()
                ));
            }
        }
        Ok(first)
    }

    /// How far the number read back moves in a round in turn.
    fn usual(rounds: &[Round]) -> Option<f64> {
        rounds.iter().find(|r| !r.together)?.moved
    }

    /// Whether a race did more than the limit allows: to the number that is
    /// read back, or else by its answers.
    fn is_broken(&self, r: &Round, limit: usize, usual: Option<f64>) -> bool {
        match (&self.readback, r.moved, usual) {
            (Some(_), Some(m), Some(u)) => {
                !same(m, u) && m.signum() == u.signum() && m.abs() > u.abs()
            }
            (Some(_), ..) => false,
            (None, ..) => self.wins(r) > limit,
        }
    }

    /// Races that let more through than the limit.
    pub fn broken(&self, rounds: &[Round], limit: usize) -> usize {
        let usual = Self::usual(rounds);
        let over = |r: &&Round| r.together && self.is_broken(r, limit, usual);
        rounds.iter().filter(over).count()
    }

    /// Whether every race did just what the limit allows, with each copy
    /// answered by the application and not turned away before it.
    fn holds(&self, rounds: &[Round], limit: usize) -> bool {
        let usual = Self::usual(rounds);
        let reached = |e: &Exchange| {
            e.error.is_none()
                && e.status
                    .is_some_and(|s| !matches!(s, 401 | 407 | 429 | 502..=504))
        };
        rounds.iter().filter(|r| r.together).all(|r| {
            self.wins(r) == limit
                && r.answers.len() == self.copies
                && r.answers.iter().all(reached)
                && match (r.moved, usual) {
                    (Some(m), Some(u)) => same(m, u),
                    _ => self.readback.is_none(),
                }
        })
    }

    /// Losing a few races is no proof that there is none. Only as many as a
    /// retest makes, each with the limit kept exactly, say that it is gone.
    pub fn judge(&self, rounds: &[Round], stopped: Option<String>) -> (Outcome, String) {
        let unclear = |why| (Outcome::Unclear, why);
        if let Some(why) = stopped {
            return unclear(format!(
                "round {} could not be sent: {why}",
                rounds.len() + 1
            ));
        }
        let limit = match self.limit(rounds) {
            Ok(n) => n,
            Err(why) => return unclear(why),
        };
        let races: Vec<&Round> = rounds.iter().filter(|r| r.together).collect();
        let (won, all) = (self.broken(rounds, limit), races.len());
        let usual = Self::usual(rounds);
        if won >= RACES_NEEDED {
            let how = match (&self.readback, usual) {
                (Some(r), Some(u)) => {
                    let far = races.iter().filter_map(|r| r.moved);
                    let far = far.fold(u, |a, b| if b.abs() > a.abs() { b } else { a });
                    format!(
                        "{} of {} requests sent one after another took effect and moved {} by {u} \
                         every time; sent at the same moment, they moved it by up to {far}, \
                         further than that in {won} of {all} races",
                        limit,
                        self.copies,
                        r.what()
                    )
                }
                _ => format!(
                    "sent one after another, {limit} of {} requests took effect every time; sent \
                     at the same moment, up to {} did, in {won} of {all} races. This counts \
                     answers; nothing was read back",
                    self.copies,
                    races.iter().map(|r| self.wins(r)).max().unwrap_or(0),
                ),
            };
            return (Outcome::Shown, how);
        }
        if all >= RETEST_RACES && won == 0 && self.holds(rounds, limit) {
            return (
                Outcome::Absent,
                format!("in all {all} races no more took effect than the limit of {limit}"),
            );
        }
        let n = if won == 0 { "none" } else { "only 1" };
        let more = races.iter().any(|r| self.wins(r) > limit) && self.readback.is_some();
        unclear(format!(
            "{n} of {all} races let more through than the limit of {limit}{}",
            match more {
                true =>
                    ". More requests were answered as if they worked, but what was read back \
                         moved no further",
                false => "",
            }
        ))
    }

    /// Such as "4 sent at the same moment (r5, r6, r7, r8): 3 took effect".
    pub fn told(&self, r: &Round) -> String {
        let ids: Vec<&str> = r.answers.iter().map(|e| e.id.as_str()).collect();
        let how = match r.together {
            true => "at the same moment",
            false => "one after another",
        };
        format!(
            "{} sent {how} ({}): {} took effect{}",
            ids.len(),
            ids.join(", "),
            self.wins(r),
            r.moved.map_or(String::new(), |m| format!(", moved by {m}"))
        )
    }
}

/// The check of a finding: the whole test once more.
#[derive(Debug, Clone)]
pub struct RacePlan {
    pub proof: Exchange,
    pub control: Exchange,
    pub race: Race,
    /// Most races it makes.
    pub most: usize,
}

/// Such as HTTP/2.
fn version(ex: &Exchange) -> &str {
    ex.response_head.split_whitespace().next().unwrap_or("")
}

impl RacePlan {
    pub fn new(cited: &[Exchange], control: Option<Exchange>) -> Result<Self, String> {
        let proof = cited
            .iter()
            .find(|e| e.race.as_ref().is_some_and(|r| r.together))
            .ok_or("cite a request that confirm_race sent at the same moment as others")?
            .clone();
        let race = proof.race.clone().expect("it is part of a race").race;
        let control =
            control.ok_or("no control request cited: give the one that confirm_race names")?;
        let fits = control.identity == proof.identity
            && control
                .race
                .as_ref()
                .is_some_and(|r| !r.together && r.race == race);
        if !fits {
            return Err(format!(
                "control request {} was not sent in turn by the same race test; cite the one \
                 that confirm_race names",
                control.id
            ));
        }
        Ok(Self {
            proof,
            control,
            race,
            most: MAX_RACES,
        })
    }

    /// Makes it a retest of a finding, with values that the operator gives in
    /// place of those that are spent. Only one that was `confirmed` can turn
    /// out to be fixed.
    pub fn for_retest(&mut self, values: &[String], confirmed: bool) -> Result<(), String> {
        let own = self.race.values.is_empty();
        if own && !values.is_empty() {
            return Err("this race makes its own values, so it takes none".into());
        }
        let need = VALUES_NEEDED;
        let different: BTreeSet<&String> = values.iter().collect();
        if !own && values.is_empty() {
            return Err(format!(
                "the unused values this race was confirmed with are spent, so nothing was sent. \
                 Give new ones with --race-value: {need} or more, {} to tell that it is fixed",
                RETEST_RACES * 2
            ));
        }
        if !own
            && (different.len() != values.len()
                || values.len() < need
                || values.iter().any(|v| self.race.values.contains(v)))
        {
            return Err(format!(
                "nothing was sent: it needs {need} or more different values that were not used \
                 before"
            ));
        }
        self.race.values = values.to_vec();
        if confirmed {
            self.most = RETEST_RACES;
        }
        Ok(())
    }

    pub fn judge(&self, rounds: &[Round], stopped: Option<String>) -> Receipt {
        let (mut outcome, mut why) = self.race.judge(rounds, stopped);
        // Over another version of HTTP the copies arrive less closely together.
        let raced = rounds
            .iter()
            .filter(|r| r.together)
            .flat_map(|r| &r.answers);
        if outcome == Outcome::Absent
            && raced
                .into_iter()
                .any(|e| version(e) != version(&self.proof))
        {
            outcome = Outcome::Unclear;
            why.push_str(", but over another version of HTTP than when it was found");
        }
        let checks = rounds
            .iter()
            .filter_map(|r| {
                let win = r.answers.iter().find(|e| self.race.took_effect(e));
                let (role, original) = match r.together {
                    true => (Role::Proof, &self.proof),
                    false => (Role::Control, &self.control),
                };
                let first = win.or(r.answers.first())?;
                Some(Check {
                    role,
                    request: original.id.clone(),
                    repeat: Some(first.id.clone()),
                    identity: first.identity.clone(),
                    status: first.status,
                    // A limit that holds in turn is as it should be.
                    outcome: match (outcome, role) {
                        (Outcome::Shown, Role::Control) => Outcome::Absent,
                        (o, _) => o,
                    },
                    note: self.race.told(r),
                })
            })
            .collect();
        Receipt {
            verdict: match outcome {
                Outcome::Shown => Verdict::Reproduced,
                Outcome::Absent => Verdict::Fixed,
                Outcome::Unclear => Verdict::Inconclusive,
            },
            reason: format!("tested again, {why}"),
            checks,
            by: None,
            at: Utc::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(url: &str) -> Step {
        Step {
            method: "POST".into(),
            template: Template {
                url: url.into(),
                headers: Vec::new(),
                body: None,
                through: None,
            },
        }
    }

    fn race(values: usize) -> Race {
        Race {
            request: step("https://a.example.com/redeem/{{value}}"),
            copies: 4,
            http: "auto".into(),
            success: "redeemed".into(),
            prepare: Vec::new(),
            take: None,
            values: (0..values).map(|n| format!("c{n}")).collect(),
            readback: None,
        }
    }

    fn answer(id: &str, status: u16, body: &str, mark: Option<Raced>) -> Exchange {
        serde_json::from_value(serde_json::json!({
            "id": id, "intent": null, "method": "POST", "url": "https://a.example.com/",
            "host": "a.example.com", "request_raw": "", "status": status, "response_head": "",
            "response_body": body, "body_truncated": false, "error": null, "elapsed_ms": 1,
            "race": mark, "at": "2027-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    fn rounds(wins: &[(bool, usize)]) -> (Outcome, String) {
        race(8).judge(&made(wins), None)
    }

    fn made(wins: &[(bool, usize)]) -> Vec<Round> {
        wins.iter()
            .map(|(together, wins)| Round {
                moved: None,
                together: *together,
                answers: (0..4)
                    .map(|n| match n < *wins {
                        true => answer("r1", 200, "redeemed", None),
                        // An error page that names the word is no success.
                        false => answer("r1", 409, "already redeemed", None),
                    })
                    .collect(),
            })
            .collect()
    }

    #[test]
    fn a_race_must_break_a_limit_that_holds_in_turn() {
        let (o, why) = rounds(&[(false, 1), (true, 3), (false, 1), (true, 2)]);
        assert_eq!(o, Outcome::Shown, "{why}");
        assert!(why.contains("up to 3 did, in 2 of 2 races"), "{why}");
        for (case, expect) in [
            ([(false, 4), (true, 4), (false, 4), (true, 4)], "no limit"),
            ([(false, 0), (true, 3), (false, 0), (true, 3)], "nothing to"),
            (
                [(false, 1), (true, 3), (false, 2), (true, 3)],
                "same number",
            ),
            (
                [(false, 1), (true, 3), (false, 1), (true, 1)],
                "only 1 of 2",
            ),
            ([(false, 1), (true, 1), (false, 1), (true, 1)], "none of 2"),
        ] {
            let (o, why) = rounds(&case);
            assert_eq!(o, Outcome::Unclear);
            assert!(why.contains(expect), "{why}");
        }
    }

    /// Rounds that each move what is read back.
    fn moving(wins: &[(bool, usize)], moved: &[f64]) -> (Outcome, String) {
        let mut all = made(wins);
        for (r, m) in all.iter_mut().zip(moved) {
            r.moved = Some(*m);
        }
        let mut r = race(8);
        r.readback = Some(Readback {
            template: step("https://a.example.com/me").template,
            field: Some("balance".into()),
            text: None,
        });
        r.judge(&all, None)
    }

    #[test]
    fn what_is_read_back_decides_and_not_the_answers() {
        let wins = [(false, 1), (true, 3), (false, 1), (true, 3)];
        let (o, why) = moving(&wins, &[-5.0, -15.0, -5.0, -10.0]);
        assert_eq!(o, Outcome::Shown, "{why}");
        assert!(why.contains("by -5 every time"), "{why}");
        assert!(why.contains("by up to -15"), "{why}");
        // Copies that are answered alike and counted once.
        let (o, why) = moving(&wins, &[5.0; 4]);
        assert_eq!(o, Outcome::Unclear);
        assert!(why.contains("moved no further"), "{why}");
        for (moved, expect) in [
            ([0.0, 9.0, 0.0, 9.0], "did not move. Read"),
            ([5.0, 15.0, 6.0, 15.0], "by the same each time"),
            ([5.0, -15.0, 5.0, -15.0], "none of 2"),
        ] {
            let (o, why) = moving(&wins, &moved);
            assert_eq!(o, Outcome::Unclear);
            assert!(why.contains(expect), "{why}");
        }
    }

    #[test]
    fn what_is_read_back_is_a_number_a_list_or_a_count() {
        let read = |field: Option<&str>, text: Option<&str>, body: &str| {
            let r = Readback {
                template: step("https://a.example.com/me").template,
                field: field.map(Into::into),
                text: text.map(Into::into),
            };
            r.number(body)
        };
        let body = r#"{"me":{"balance":"42.50","uses":[1,2,3],"n":7}}"#;
        assert_eq!(read(Some("balance"), None, body), Some(42.5));
        assert_eq!(read(Some("uses"), None, body), Some(3.0));
        assert_eq!(read(Some("n"), None, body), Some(7.0));
        assert_eq!(read(Some("me"), None, body), None);
        assert_eq!(read(None, Some("<li>"), "<li>a<li>b"), Some(2.0));
    }

    #[test]
    fn only_a_long_retest_with_the_limit_kept_says_fixed() {
        let kept = [(false, 1), (true, 1)].repeat(RETEST_RACES);
        assert_eq!(rounds(&kept).0, Outcome::Absent);
        assert_eq!(rounds(&kept[2..]).0, Outcome::Unclear, "too few");
        let mut odd = kept.clone();
        odd[5].1 = 0;
        assert_eq!(rounds(&odd).0, Outcome::Unclear, "a race none got through");
        odd[5].1 = 2;
        assert_eq!(rounds(&odd).0, Outcome::Unclear, "one that was won");
        let mut all = made(&kept);
        all[1].answers[3].status = Some(429);
        assert_eq!(race(8).judge(&all, None).0, Outcome::Unclear, "turned away");
    }

    #[test]
    fn a_retest_takes_new_values_for_spent_ones() {
        let ex = |id: &str, race: Race, together| {
            answer(id, 200, "redeemed", Some(Raced { race, together }))
        };
        let plan = |n| RacePlan::new(&[ex("r5", race(n), true)], Some(ex("r1", race(n), false)));
        let new = |n: usize| -> Vec<String> { (0..n).map(|n| format!("new{n}")).collect() };
        let mut p = plan(4).unwrap();
        assert!(p.for_retest(&[], true).unwrap_err().contains("are spent"));
        assert!(p.for_retest(&new(3), true).is_err());
        let mut used = new(4);
        used[2] = "c1".into();
        assert!(p.for_retest(&used, true).is_err());
        p.for_retest(&new(16), true).unwrap();
        assert_eq!(p.race.races(p.most), RETEST_RACES);
        let mut p = plan(0).unwrap();
        assert!(p.for_retest(&new(4), true).is_err(), "it takes none");
        p.for_retest(&[], false).unwrap();
        assert_eq!(p.most, MAX_RACES, "never confirmed, so never fixed");
    }

    #[test]
    fn a_test_that_could_not_show_it_is_refused() {
        race(8).check().unwrap();
        let refused = |change: &dyn Fn(&mut Race), why: &str| {
            let mut r = race(8);
            change(&mut r);
            let e = r.check().and_then(|_| r.split().map(|_| ())).unwrap_err();
            assert!(e.contains(why), "{e}");
        };
        refused(&|r| r.copies = 1, "between 2 and 10");
        refused(&|r| r.success = " ".into(), "success must be");
        refused(&|r| r.values.clear(), "something unused");
        refused(&|r| r.values.truncate(7), "at least 8 different");
        refused(&|r| r.values[1] = "c0".into(), "at least 8 different");
        refused(&|r| r.take = Some("code".into()), "give one");
        refused(
            &|r| r.request = step("https://a.example.com/"),
            "put {{value}}",
        );
        refused(
            &|r| {
                r.values.clear();
                r.prepare = vec![step("https://a.example.com/new")];
            },
            "needs take or values",
        );
    }

    #[test]
    fn the_proof_has_values_of_its_own() {
        let (now, later) = race(9).split().unwrap();
        assert_eq!((now.values.len(), later.values.len()), (4, 5));
        assert!(!later.values.iter().any(|v| now.values.contains(v)));
        assert_eq!((now.races(4), later.races(4)), (2, 2));
        assert_eq!(race(0).races(8), 8);
    }

    #[test]
    fn a_finding_cites_both_kinds_of_round_of_one_test() {
        let ex = |id: &str, race: Race, together| {
            answer(id, 200, "redeemed", Some(Raced { race, together }))
        };
        let proof = ex("r5", race(8), true);
        let plan = |c: Option<Exchange>| RacePlan::new(std::slice::from_ref(&proof), c);
        plan(Some(ex("r1", race(8), false))).unwrap();
        assert!(plan(None).unwrap_err().contains("no control"));
        for wrong in [ex("r6", race(8), true), ex("r1", race(9), false)] {
            assert!(
                plan(Some(wrong))
                    .unwrap_err()
                    .contains("was not sent in turn")
            );
        }
        let only_control = [ex("r1", race(8), false)];
        assert!(RacePlan::new(&only_control, None).is_err());
    }

    #[test]
    fn a_field_is_found_at_any_depth() {
        let body = r#"{"a":[{"code":17}]}"#;
        assert_eq!(field(body, "code").as_deref(), Some("17"));
        assert_eq!(field(body, "other"), None);
    }
}
