//! What an engagement has to establish, and what may end it.
//!
//! The operator's request is split into goals. An *outcome* is one end result
//! ("read another customer's order") and is proven by evidence that code
//! accepts. A *survey* is open-ended ("look for vulnerabilities"): no single
//! result proves it, so it lasts until the surface has been worked through.
//!
//! The holds remember which untouched surface already kept the run from
//! ending, so that each item does so once and a run always ends.

use std::collections::BTreeSet;
use std::fmt::Write;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::dedup::{infer_class, is_access_control, normalize_class};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GoalKind {
    Outcome,
    Survey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalProof {
    /// Findings and facts (`n7`), then requests (`r12`).
    pub evidence: Vec<String>,
    pub reason: String,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Objective {
    /// Shown as `g1`, `g2`, ...
    pub id: usize,
    pub kind: GoalKind,
    pub text: String,
    /// Canonical class, when the goal is to show one kind of vulnerability.
    pub vuln_class: Option<String>,
    pub proof: Option<GoalProof>,
}

impl Objective {
    /// Whether a finding of this class and title is about the goal.
    pub fn fits(&self, vuln_type: &str, title: &str) -> bool {
        let Some(want) = &self.vuln_class else {
            return true;
        };
        [normalize_class(vuln_type), infer_class(title)]
            .into_iter()
            .flatten()
            .any(|c| c == *want || (is_access_control(&c) && is_access_control(want)))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Objectives {
    /// Empty until the request was split, and for a run without a request of
    /// its own, which is one survey.
    pub goals: Vec<Objective>,
    /// What the operator said may or may not be done.
    pub rules: Vec<String>,
    /// The request still has to be split into goals.
    pub pending: bool,
}

impl Objectives {
    pub fn set(&mut self, goals: Vec<(GoalKind, String, Option<String>)>, rules: Vec<String>) {
        self.goals = goals
            .into_iter()
            .enumerate()
            .map(|(i, (kind, text, class))| Objective {
                id: i + 1,
                kind,
                text: text.trim().to_string(),
                vuln_class: class.as_deref().and_then(normalize_class),
                proof: None,
            })
            .collect();
        self.rules = rules.iter().map(|r| r.trim().to_string()).collect();
        self.pending = false;
    }

    /// Finds a goal by `g2` or `2`.
    pub fn get_mut(&mut self, id: &str) -> Option<&mut Objective> {
        let n: usize = id.trim().trim_start_matches(['g', 'G']).parse().ok()?;
        self.goals.iter_mut().find(|g| g.id == n)
    }

    /// Outcomes nothing has proven yet.
    pub fn unproven(&self) -> impl Iterator<Item = &Objective> {
        self.goals
            .iter()
            .filter(|g| g.kind == GoalKind::Outcome && g.proof.is_none())
    }

    /// Whether every goal is an outcome, and all of them are proven.
    pub fn all_proven(&self) -> bool {
        !self.goals.is_empty() && self.goals.iter().all(|g| g.proof.is_some())
    }

    pub fn describe(&self) -> String {
        let mut s = String::new();
        if !self.goals.is_empty() {
            s.push_str("GOALS:\n");
        }
        for g in &self.goals {
            let state = match (&g.proof, g.kind) {
                (Some(p), _) => format!("proven by {}", p.evidence.join(", ")),
                (None, GoalKind::Outcome) => "not proven".into(),
                (None, GoalKind::Survey) => "open-ended".into(),
            };
            let class = g
                .vuln_class
                .as_ref()
                .map(|c| format!(" [{c}]"))
                .unwrap_or_default();
            let _ = writeln!(s, "- [g{}] ({state}){class} {}", g.id, g.text);
        }
        if !self.rules.is_empty() {
            s.push_str("OPERATOR'S RULES:\n");
        }
        for r in &self.rules {
            let _ = writeln!(s, "- {r}");
        }
        s
    }
}

/// How often a run in goal mode is kept from ending.
pub const HOLDS_MAX: u32 = 3;
/// In coverage mode: how often the same items may be answered with nothing.
pub const STALLS_MAX: u32 = 3;

/// Something that kept the run from ending, shown as `u1`, `u2`, ...
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Held {
    pub key: String,
    /// Why the planner leaves it out.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Holds {
    pub items: Vec<Held>,
    pub count: u32,
    stalls: u32,
    last: BTreeSet<String>,
    /// For the next planner round, when the run was about to end by itself.
    pub note: Option<String>,
}

impl Holds {
    /// Which of the `open` items keep the run from ending now, at most `max`,
    /// with their numbers. In goal mode every item does so once. In coverage
    /// mode it does until it is done or a reason is given, but a planner that
    /// gets nowhere is not asked for ever.
    pub fn hold(&mut self, open: &[String], every: bool, max: usize) -> Vec<(usize, String)> {
        let left: Vec<&String> = open
            .iter()
            .filter(|k| {
                self.items
                    .iter()
                    .find(|h| h.key == **k)
                    .is_none_or(|h| every && h.reason.is_none())
            })
            .collect();
        if left.is_empty() || (!every && self.count >= HOLDS_MAX) {
            return Vec::new();
        }
        if every {
            let now: BTreeSet<String> = left.iter().map(|k| k.to_string()).collect();
            // Fewer or other items than last time is progress.
            self.stalls = if self.last == now { self.stalls + 1 } else { 0 };
            self.last = now;
            if self.stalls >= STALLS_MAX {
                return Vec::new();
            }
        }
        self.count += 1;
        left.into_iter()
            .take(max)
            .map(|k| {
                let at = self.items.iter().position(|h| h.key == *k);
                let at = at.unwrap_or_else(|| {
                    self.items.push(Held {
                        key: k.clone(),
                        reason: None,
                    });
                    self.items.len() - 1
                });
                (at + 1, k.clone())
            })
            .collect()
    }

    /// Notes why an item (`u3`) is left out.
    pub fn leave_out(&mut self, id: &str, reason: &str) -> Result<(), String> {
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(format!("{id}: leaving something out needs a reason"));
        }
        id.trim()
            .trim_start_matches(['u', 'U'])
            .parse::<usize>()
            .ok()
            .and_then(|n| self.items.get_mut(n.checked_sub(1)?))
            .map(|h| h.reason = Some(reason.to_string()))
            .ok_or_else(|| format!("{id} is not an item that was listed"))
    }

    pub fn reason(&self, key: &str) -> Option<&str> {
        self.items
            .iter()
            .find(|h| h.key == key)
            .and_then(|h| h.reason.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn goals_are_proven_one_by_one() {
        let mut o = Objectives::default();
        assert!(!o.all_proven(), "no goals is a survey, never proven");
        o.set(
            vec![
                (GoalKind::Outcome, "Read an order".into(), None),
                (
                    GoalKind::Outcome,
                    "SQL injection".into(),
                    Some("SQL Injection".into()),
                ),
            ],
            vec![],
        );
        let proof = || GoalProof {
            evidence: vec!["n3".into()],
            reason: "r".into(),
            at: Utc::now(),
        };
        o.get_mut("g1").unwrap().proof = Some(proof());
        assert!(!o.all_proven());
        assert_eq!(o.unproven().map(|g| g.id).collect::<Vec<_>>(), [2]);
        o.get_mut("2").unwrap().proof = Some(proof());
        assert!(o.all_proven());
        assert!(o.get_mut("g3").is_none() && o.get_mut("x").is_none());
        assert!(o.goals[1].fits("sqli", ""));
        assert!(!o.goals[1].fits("xss", "Script in the name field"));
        assert!(o.goals[0].fits("xss", ""), "no class named, none required");
    }

    #[test]
    fn a_survey_is_never_proven() {
        let mut o = Objectives::default();
        o.set(vec![(GoalKind::Survey, "Look around".into(), None)], vec![]);
        assert!(!o.all_proven());
        assert_eq!(o.unproven().count(), 0);
    }

    #[test]
    fn in_goal_mode_each_item_holds_once() {
        let mut h = Holds::default();
        assert_eq!(h.hold(&keys(&["a", "b", "c"]), false, 2).len(), 2);
        let second = h.hold(&keys(&["a", "b", "c"]), false, 2);
        assert_eq!(second, [(3, "c".to_string())]);
        assert!(h.hold(&keys(&["a", "b", "c"]), false, 2).is_empty());
        assert_eq!(h.hold(&keys(&["d"]), false, 2).len(), 1);
        assert!(h.hold(&keys(&["e"]), false, 2).is_empty(), "holds ran out");
    }

    #[test]
    fn in_coverage_mode_an_item_holds_until_it_is_settled() {
        let mut h = Holds::default();
        assert_eq!(h.hold(&keys(&["a", "b"]), true, 9).len(), 2);
        assert!(h.leave_out("u1", " ").is_err());
        assert!(h.leave_out("u9", "x").is_err() && h.leave_out("u0", "x").is_err());
        h.leave_out("u1", "logs the account out").unwrap();
        assert_eq!(h.reason("a"), Some("logs the account out"));
        assert_eq!(h.hold(&keys(&["a", "b"]), true, 9), [(2, "b".to_string())]);
        assert!(h.hold(&keys(&["a"]), true, 9).is_empty());
    }

    #[test]
    fn a_planner_that_gets_nowhere_is_let_go() {
        let mut h = Holds::default();
        let held = (0..20).take_while(|_| !h.hold(&keys(&["a"]), true, 9).is_empty());
        assert_eq!(held.count() as u32, STALLS_MAX);
    }
}
