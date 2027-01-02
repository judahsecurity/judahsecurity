//! What a run has to find out, and what shows that it did.
//!
//! The operator gives one goal in a sentence. The planner splits it into
//! objectives; each is closed with evidence or with the reason it was not
//! reached, so a run cannot end on a summary alone.

use serde::{Deserialize, Serialize};

pub const MAX: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Open,
    Met,
    NotMet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Objective {
    pub text: String,
    pub state: State,
    pub evidence: Vec<String>,
    pub note: String,
}

/// What a cited piece of evidence is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    ConfirmedFinding,
    OtherFinding,
    Fact,
}

/// Whether an objective asks for an effect on the target, which only a
/// confirmed finding shows. A note that something was seen does not.
pub fn asks_for_effect(text: &str) -> bool {
    let t = format!(
        " {} ",
        text.to_ascii_lowercase()
            .replace(|c: char| !c.is_ascii_alphanumeric(), " ")
    );
    [
        "execute",
        "execution",
        "shell",
        "rce",
        "take over",
        "takeover",
        "bypass",
        "escalate",
        "escalation",
        "gain",
        "obtain",
        "exploit",
        "steal",
        "read other",
        "another user",
        "other users",
        "exfiltrate",
        "compromise",
    ]
    .iter()
    .any(|w| t.contains(&format!(" {w} ")))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Objectives {
    pub items: Vec<Objective>,
}

impl Objectives {
    /// Adds objectives that are not there yet. None can be removed or reworded.
    pub fn add(&mut self, texts: &[String]) -> Result<usize, String> {
        let mut new: Vec<&str> = Vec::new();
        for t in texts.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
            let same = |o: &str| o.eq_ignore_ascii_case(t);
            if !self.items.iter().any(|o| same(&o.text)) && !new.iter().any(|o| same(o)) {
                new.push(t);
            }
        }
        if self.items.len() + new.len() > MAX {
            return Err(format!(
                "at most {MAX} objectives; keep the ones that matter"
            ));
        }
        let added = new.len();
        self.items.extend(new.into_iter().map(|t| Objective {
            text: t.to_string(),
            state: State::Open,
            evidence: Vec::new(),
            note: String::new(),
        }));
        Ok(added)
    }

    /// Closes objective `number` (from 1). `known` says what an id is.
    pub fn close(
        &mut self,
        number: usize,
        met: bool,
        evidence: Vec<String>,
        note: &str,
        known: impl Fn(&str) -> Option<Evidence>,
    ) -> Result<(), String> {
        let o = number
            .checked_sub(1)
            .and_then(|i| self.items.get_mut(i))
            .ok_or_else(|| format!("there is no objective {number}"))?;
        let note = note.trim();
        if met {
            let kinds: Vec<Evidence> = evidence
                .iter()
                .map(|id| known(id).ok_or_else(|| format!("{id} is not a fact or finding")))
                .collect::<Result<_, _>>()?;
            if kinds.is_empty() {
                return Err("an objective is met by facts or findings; cite them (n7)".into());
            }
            if asks_for_effect(&o.text) && !kinds.contains(&Evidence::ConfirmedFinding) {
                return Err(
                    "this objective asks for an effect on the target, which only a confirmed \
                     finding shows. Get it proved first, or close the objective as not met"
                        .into(),
                );
            }
        } else if note.len() < 15 {
            return Err("say what was tried and why the objective was not reached".into());
        }
        o.state = if met { State::Met } else { State::NotMet };
        o.evidence = evidence;
        o.note = note.to_string();
        Ok(())
    }

    pub fn open(&self) -> impl Iterator<Item = (usize, &Objective)> {
        self.items
            .iter()
            .enumerate()
            .filter(|(_, o)| o.state == State::Open)
            .map(|(i, o)| (i + 1, o))
    }

    /// One line per objective.
    pub fn lines(&self) -> Vec<String> {
        self.items
            .iter()
            .enumerate()
            .map(|(i, o)| {
                let state = match o.state {
                    State::Open => "open".to_string(),
                    State::Met => format!("met, shown by {}", o.evidence.join(", ")),
                    State::NotMet => format!("not met: {}", o.note),
                };
                format!("{}. {} ({state})", i + 1, o.text)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(id: &str) -> Option<Evidence> {
        match id {
            "n1" => Some(Evidence::Fact),
            "n2" => Some(Evidence::OtherFinding),
            "n3" => Some(Evidence::ConfirmedFinding),
            _ => None,
        }
    }

    fn two() -> Objectives {
        let mut o = Objectives::default();
        let t = ["Map the API".to_string(), "Read other users' orders".into()];
        assert_eq!(o.add(&t), Ok(2));
        assert_eq!(o.add(&t), Ok(0), "the same ones are not added twice");
        o
    }

    #[test]
    fn a_fact_meets_a_question_but_not_an_effect() {
        let mut o = two();
        assert!(o.close(1, true, vec![], "", known).is_err());
        assert!(o.close(1, true, vec!["n9".into()], "", known).is_err());
        assert!(o.close(1, true, vec!["n1".into()], "", known).is_ok());
        for weak in ["n1", "n2"] {
            assert!(o.close(2, true, vec![weak.into()], "", known).is_err());
        }
        assert!(o.close(2, true, vec!["n3".into()], "", known).is_ok());
        assert_eq!(o.open().count(), 0);
    }

    #[test]
    fn giving_up_needs_a_reason() {
        let mut o = two();
        assert!(o.close(2, false, vec![], "no", known).is_err());
        assert!(
            o.close(2, false, vec![], "both accounts got 403 everywhere", known)
                .is_ok()
        );
        assert!(
            o.close(3, false, vec![], "long enough reason", known)
                .is_err()
        );
        assert!(
            o.close(0, false, vec![], "long enough reason", known)
                .is_err()
        );
        assert_eq!(o.open().map(|(n, _)| n).collect::<Vec<_>>(), [1]);
    }

    #[test]
    fn the_list_is_bounded() {
        let many: Vec<String> = (0..=MAX).map(|i| format!("o{i}")).collect();
        assert!(Objectives::default().add(&many).is_err());
    }
}
