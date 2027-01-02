//! A race shown by a limit that holds and then breaks.
//!
//! Copies of a request are sent one after another, which shows how many the
//! server lets through, and then at the same moment. Every round starts with
//! something unused, so each can show the limit again. More than one race must
//! let more through than the limit: one could be an accident. This module
//! checks the test and judges the answers; it sends nothing.

use std::collections::BTreeSet;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::dedup::normalize_class;
use crate::evidence::Exchange;
use crate::probe::{Template, VALUE};
use crate::proof::{Check, Outcome, Receipt, Role, Verdict};

pub const MAX_COPIES: usize = 10;
/// Races in one test, each after one round of the same requests in turn.
pub const MAX_RACES: usize = 4;
/// Races that must break the limit.
pub const RACES_NEEDED: usize = 2;
const MAX_PREPARE: usize = 5;
/// Values that one test needs, one for each round.
const VALUES_NEEDED: usize = RACES_NEEDED * 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub method: String,
    pub template: Template,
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
}

/// Whether the class is one that a race can show.
pub fn shown_by_a_race(vuln_type: &str) -> bool {
    matches!(
        normalize_class(vuln_type).as_deref(),
        Some("race" | "business-logic")
    )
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

impl Race {
    /// Every request the test sends, apart from what is filled in.
    pub fn steps(&self) -> impl Iterator<Item = &Step> {
        std::iter::once(&self.request).chain(&self.prepare)
    }

    /// Most races that the test makes.
    pub fn races(&self) -> usize {
        match self.values.len() {
            0 => MAX_RACES,
            n => (n / 2).min(MAX_RACES),
        }
    }

    /// How much it sends, for whoever allows it.
    pub fn size(&self) -> String {
        format!(
            "up to {} rounds of {} copies, in turn and at the same moment, with {} prepare \
             request(s) before each",
            self.races() * 2,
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
        Ok(first)
    }

    /// Races that let more through than the limit.
    pub fn broken(&self, rounds: &[Round], limit: usize) -> usize {
        let over = |r: &&Round| r.together && self.wins(r) > limit;
        rounds.iter().filter(over).count()
    }

    /// Never says that there is no race: not winning one is no proof of that.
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
        let races: Vec<usize> = rounds
            .iter()
            .filter(|r| r.together)
            .map(|r| self.wins(r))
            .collect();
        let (won, all) = (self.broken(rounds, limit), races.len());
        if won < RACES_NEEDED {
            let n = if won == 0 { "none" } else { "only 1" };
            return unclear(format!(
                "{n} of {all} races let more through than the limit of {limit}"
            ));
        }
        (
            Outcome::Shown,
            format!(
                "sent one after another, {limit} of {} requests took effect every time; sent at \
                 the same moment, up to {} did, in {won} of {all} races",
                self.copies,
                races.iter().max().unwrap_or(&0),
            ),
        )
    }

    /// Such as "4 sent at the same moment (r5, r6, r7, r8): 3 took effect".
    pub fn told(&self, r: &Round) -> String {
        let ids: Vec<&str> = r.answers.iter().map(|e| e.id.as_str()).collect();
        let how = match r.together {
            true => "at the same moment",
            false => "one after another",
        };
        format!(
            "{} sent {how} ({}): {} took effect",
            ids.len(),
            ids.join(", "),
            self.wins(r)
        )
    }
}

/// The check of a finding: the whole test once more.
#[derive(Debug, Clone)]
pub struct RacePlan {
    pub proof: Exchange,
    pub control: Exchange,
    pub race: Race,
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
        })
    }

    pub fn judge(&self, rounds: &[Round], stopped: Option<String>) -> Receipt {
        let (outcome, why) = self.race.judge(rounds, stopped);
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
        let all: Vec<Round> = wins
            .iter()
            .map(|(together, wins)| Round {
                together: *together,
                answers: (0..4)
                    .map(|n| match n < *wins {
                        true => answer("r1", 200, "redeemed", None),
                        // An error page that names the word is no success.
                        false => answer("r1", 409, "already redeemed", None),
                    })
                    .collect(),
            })
            .collect();
        race(8).judge(&all, None)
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
        assert_eq!((now.races(), later.races()), (2, 2));
        assert_eq!(race(0).races(), MAX_RACES);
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
