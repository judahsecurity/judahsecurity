//! What became of every case the run came across.
//!
//! A case is one idea worth testing: a vulnerability class at one endpoint,
//! and in one parameter if it is about one. The planner makes one by
//! dispatching an intent for it, a worker by noting it, and a finding or a
//! dead end that belongs to none makes its own. In the report each case has
//! exactly one outcome:
//!
//! - **demonstrated**: a finding on it was confirmed;
//! - **ruled out**: a live dead end covers it, with evidence;
//! - **blocked**: neither, with the reason.
//!
//! Outcomes are worked out from the graph whenever they are asked for and
//! never stored. So a run that is stopped, or whose worker hung, still has a
//! complete report, and a resumed run goes on with the same cases open.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::dedup::{DeadEnds, Target, normalize_endpoint};
use crate::graph::{ExplorationGraph, IntentStatus, NodeId, NodeKind};

pub type CaseId = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Still being worked on. Never in a final report.
    Open,
    Demonstrated,
    RuledOut,
    Blocked,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Open => "open",
            Outcome::Demonstrated => "demonstrated",
            Outcome::RuledOut => "ruled out",
            Outcome::Blocked => "blocked",
        }
    }
}

/// Why a case is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    /// It needs a request the run's write policy does not allow.
    WritePolicy,
    /// Something else it needs is missing, in the agent's words.
    Missing,
    /// It was reported, but the proof check did not confirm it.
    Unproven,
    /// The run ended without an answer: never started, cut off, or the
    /// worker recorded no result.
    Unfinished,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub cause: Cause,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Case {
    pub id: CaseId,
    pub title: String,
    pub target: Target,
    /// Intents sent to test it.
    pub intents: Vec<NodeId>,
    /// Findings on it, with why the proof check did not confirm them, if so.
    pub findings: BTreeMap<NodeId, Option<String>>,
    /// Dead ends named for it. One that was reopened no longer counts.
    pub dead_ends: Vec<usize>,
    pub block: Option<Block>,
    /// Whether a worker was asked once for a result it did not record.
    pub asked: bool,
}

/// One line of the coverage report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    /// `None` for work that was not about one case.
    pub case: Option<CaseId>,
    pub title: String,
    pub class: Option<String>,
    pub host: Option<String>,
    pub endpoint: Option<String>,
    pub parameter: Option<String>,
    pub identity: Option<String>,
    pub outcome: Outcome,
    pub cause: Option<Cause>,
    pub reason: String,
    /// The findings, dead ends or intents this rests on, such as `n4` or `d1`.
    pub basis: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Coverage {
    pub cases: Vec<Case>,
    /// State-changing requests the write policy refused: (method, host, path).
    #[serde(default)]
    pub refused_writes: BTreeSet<(String, String, String)>,
}

fn has_parameter(url: &str, name: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| {
        u.query_pairs()
            .any(|(k, _)| k.eq_ignore_ascii_case(name.trim()))
    })
}

fn first_line(s: &str) -> &str {
    s.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
}

impl Coverage {
    pub fn get(&self, id: CaseId) -> Option<&Case> {
        self.cases.get(id.checked_sub(1)?)
    }

    fn get_mut(&mut self, id: CaseId) -> Option<&mut Case> {
        self.cases.get_mut(id.checked_sub(1)?)
    }

    fn push(&mut self, title: &str, target: Target) -> CaseId {
        let id = self.cases.len() + 1;
        self.cases.push(Case {
            id,
            title: title.trim().to_string(),
            target,
            intents: Vec::new(),
            findings: BTreeMap::new(),
            dead_ends: Vec::new(),
            block: None,
            asked: false,
        });
        id
    }

    /// The case for `target`, made if it is new. `None` if the target does not
    /// name a class, a host and an endpoint.
    pub fn case_for(&mut self, title: &str, target: &Target) -> Option<CaseId> {
        let fp = target.fingerprint()?;
        let known = self
            .cases
            .iter()
            .find(|c| c.target.fingerprint().as_ref() == Some(&fp));
        Some(match known {
            Some(c) => c.id,
            None => self.push(title, target.clone()),
        })
    }

    /// An intent was queued to test the case. An earlier block no longer
    /// stands: whoever sent it expects an answer now.
    pub fn dispatched(&mut self, id: CaseId, intent: NodeId) {
        if let Some(c) = self.get_mut(id) {
            c.intents.push(intent);
            c.block = None;
            c.asked = false;
        }
    }

    pub fn block(&mut self, id: CaseId, cause: Cause, reason: &str) {
        if let Some(c) = self.get_mut(id) {
            c.block = Some(Block {
                cause,
                reason: reason.trim().to_string(),
            });
        }
    }

    /// The write policy refused a request `intent` wanted to send. The case it
    /// was testing at that endpoint is blocked by it.
    pub fn write_refused(&mut self, intent: NodeId, method: &str, host: &str, path: &str) {
        let method = method.trim().to_ascii_uppercase();
        let endpoint = normalize_endpoint(path);
        for c in self.cases.iter_mut().filter(|c| {
            c.intents.contains(&intent)
                && c.target.host.as_deref() == Some(host)
                && c.target.endpoint == endpoint
        }) {
            c.block = Some(Block {
                cause: Cause::WritePolicy,
                reason: format!("needs {method} {path}, which the write policy does not allow"),
            });
        }
        self.refused_writes
            .insert((method, host.to_string(), path.to_string()));
    }

    /// Files a finding under its case: the one named, else each it matches by
    /// class, host and endpoint. A case about one parameter also needs that
    /// parameter in the URL, or the finding to come from the intent sent to
    /// test it. Without any, the finding makes a case of its own.
    ///
    /// `unproven` is why the proof check did not confirm it. A confirmation
    /// is never taken back by a later, weaker attempt.
    pub fn found(
        &mut self,
        finding: NodeId,
        intent: NodeId,
        (title, class, host, url): (&str, &str, &str, Option<&str>),
        named: Option<CaseId>,
        unproven: Option<&str>,
    ) {
        let about = Target::new(Some(class), Some(host), url, None, title);
        let named = named.filter(|&id| self.get(id).is_some_and(|c| c.target.host == about.host));
        let mut ids: Vec<CaseId> = match named {
            Some(id) => vec![id],
            None => self
                .cases
                .iter()
                .filter(|c| {
                    c.findings.contains_key(&finding)
                        || (about.endpoint.is_some()
                            && c.target.class == about.class
                            && c.target.host == about.host
                            && c.target.endpoint == about.endpoint
                            && (c.intents.contains(&intent)
                                || c.target
                                    .parameter
                                    .as_deref()
                                    .is_none_or(|p| url.is_some_and(|u| has_parameter(u, p)))))
                })
                .map(|c| c.id)
                .collect(),
        };
        if ids.is_empty() {
            ids.push(self.push(title, about));
        }
        for id in ids {
            if let Some(c) = self.get_mut(id) {
                let known = c
                    .findings
                    .entry(finding)
                    .or_insert_with(|| unproven.map(str::to_string));
                if known.is_some() {
                    *known = unproven.map(str::to_string);
                }
            }
        }
    }

    /// Files a dead end under the case with its fingerprint, or a new one, and
    /// under the case the worker named.
    pub fn ruled_out(
        &mut self,
        dead_end: usize,
        claim: &str,
        target: &Target,
        named: Option<CaseId>,
    ) {
        let same = self.case_for(claim, target);
        let named = named.filter(|&id| {
            self.get(id)
                .is_some_and(|c| c.target.host == target.host && c.target.class == target.class)
        });
        for id in [named, same].into_iter().flatten().collect::<BTreeSet<_>>() {
            if let Some(c) = self.get_mut(id) {
                c.dead_ends.push(dead_end);
            }
        }
    }

    fn outcome(&self, c: &Case, dead: &DeadEnds) -> (Outcome, Option<Cause>, String, Vec<String>) {
        let proved: Vec<String> = c
            .findings
            .iter()
            .filter(|(_, why)| why.is_none())
            .map(|(n, _)| format!("n{n}"))
            .collect();
        if !proved.is_empty() {
            let reason = "a finding on it was confirmed".to_string();
            return (Outcome::Demonstrated, None, reason, proved);
        }
        let live = dead.live().filter(|d| c.dead_ends.contains(&d.id)).last();
        if let Some(d) = live {
            let mut basis = vec![format!("d{}", d.id)];
            basis.extend(d.evidence.iter().cloned());
            return (Outcome::RuledOut, None, d.reason.clone(), basis);
        }
        if let Some(b) = &c.block {
            return (Outcome::Blocked, Some(b.cause), b.reason.clone(), vec![]);
        }
        if let Some((n, Some(why))) = c.findings.iter().next_back() {
            let reason = format!("reported, but the proof check did not confirm it: {why}");
            return (
                Outcome::Blocked,
                Some(Cause::Unproven),
                reason,
                vec![format!("n{n}")],
            );
        }
        (Outcome::Open, None, String::new(), vec![])
    }
}

/// What to say of an intent that led to no result.
fn unfinished(g: &ExplorationGraph, intent: NodeId) -> String {
    let n = g.node(intent);
    let said = n
        .and_then(|n| n.outcome.as_deref())
        .map(first_line)
        .filter(|s| !s.is_empty())
        .map(|s| format!(": {s}"))
        .unwrap_or_default();
    match n.and_then(|n| n.status) {
        Some(IntentStatus::Queued) => "a test was queued, but the run ended before it began".into(),
        Some(IntentStatus::Running) => "a worker was still on it when the run ended".into(),
        Some(IntentStatus::Skipped) => format!("a test was queued, but never began{said}"),
        Some(IntentStatus::Failed) => format!("the worker did not finish{said}"),
        _ => format!("the worker finished without recording a result{said}"),
    }
}

impl ExplorationGraph {
    /// Cases without an outcome yet.
    pub fn open_cases(&self) -> Vec<&Case> {
        self.coverage
            .cases
            .iter()
            .filter(|c| self.coverage.outcome(c, &self.dead_ends).0 == Outcome::Open)
            .collect()
    }

    /// Where every case stands. With `ended`, nothing is left open: a case
    /// without an answer is blocked, with why there is none, and so is work
    /// that was not about one case and did not finish.
    pub fn coverage_rows(&self, ended: bool) -> Vec<Row> {
        let mut rows: Vec<Row> = self
            .coverage
            .cases
            .iter()
            .map(|c| {
                let (mut outcome, mut cause, mut reason, mut basis) =
                    self.coverage.outcome(c, &self.dead_ends);
                if outcome == Outcome::Open {
                    basis = c.intents.iter().map(|i| format!("n{i}")).collect();
                    if ended {
                        outcome = Outcome::Blocked;
                        cause = Some(Cause::Unfinished);
                        reason = match c.intents.last() {
                            Some(&i) => unfinished(self, i),
                            None => "it was noted, but no worker was sent to test it".into(),
                        };
                    }
                }
                Row {
                    case: Some(c.id),
                    title: c.title.clone(),
                    class: c.target.class.clone(),
                    host: c.target.host.clone(),
                    endpoint: c.target.endpoint.clone(),
                    parameter: c.target.parameter.clone(),
                    identity: c.target.identity.clone(),
                    outcome,
                    cause,
                    reason,
                    basis,
                }
            })
            .collect();
        if ended {
            let in_a_case = |i: NodeId| self.coverage.cases.iter().any(|c| c.intents.contains(&i));
            rows.extend(
                self.nodes
                    .iter()
                    .filter(|n| {
                        n.kind == NodeKind::Intent
                            && n.status != Some(IntentStatus::Done)
                            && !in_a_case(n.id)
                    })
                    .map(|n| Row {
                        case: None,
                        title: n.title.clone(),
                        class: None,
                        host: n.asset.clone(),
                        endpoint: None,
                        parameter: None,
                        identity: None,
                        outcome: Outcome::Blocked,
                        cause: Some(Cause::Unfinished),
                        reason: unfinished(self, n.id),
                        basis: vec![format!("n{}", n.id)],
                    }),
            );
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "shop.test";

    fn target(class: &str, endpoint: &str, param: Option<&str>) -> Target {
        Target::new(Some(class), Some(H), Some(endpoint), param, "")
    }

    fn intent(g: &mut ExplorationGraph, title: &str, t: &Target) -> (CaseId, NodeId) {
        let i = g
            .add_intent(ExplorationGraph::GOAL, title, "", Some(H.into()))
            .unwrap();
        let c = g.coverage.case_for(title, t).unwrap();
        g.coverage.dispatched(c, i);
        (c, i)
    }

    fn row(g: &ExplorationGraph, case: CaseId) -> Row {
        g.coverage_rows(true)
            .into_iter()
            .find(|r| r.case == Some(case))
            .unwrap()
    }

    #[test]
    fn every_case_ends_in_one_outcome() {
        let mut g = ExplorationGraph::new("goal");
        let (sqli, i1) = intent(
            &mut g,
            "sqli",
            &target("sqli", "/catalog", Some("category")),
        );
        let (ssti, i2) = intent(&mut g, "ssti", &target("ssti", "/catalog", None));
        let (xss, i3) = intent(&mut g, "xss", &target("xss", "/login", Some("username")));
        let (xxe, i4) = intent(
            &mut g,
            "xxe",
            &target("xxe", "/catalog/product/stock", None),
        );
        let noted = g
            .coverage
            .case_for(
                "old AngularJS",
                &target("vulnerable library", "/js/a.js", None),
            )
            .unwrap();
        assert_eq!(g.open_cases().len(), 5);

        let f = g.add_finding(i1, "SQLi", Some(H.into()));
        let url = Some("https://shop.test/catalog?category=x'");
        g.coverage
            .found(f, i1, ("SQLi", "SQL injection", H, url), None, None);
        g.set_status(i3, IntentStatus::Failed);
        g.set_outcome(i3, "stopped after 3 turns");
        g.coverage
            .write_refused(i4, "post", H, "/catalog/product/stock");

        assert_eq!(row(&g, sqli).outcome, Outcome::Demonstrated);
        let r = row(&g, ssti);
        assert_eq!(
            (r.outcome, r.cause),
            (Outcome::Blocked, Some(Cause::Unfinished))
        );
        assert!(r.reason.contains("queued"), "{}", r.reason);
        g.set_status(i2, IntentStatus::Running);
        assert!(row(&g, ssti).reason.contains("still on it"));
        assert!(row(&g, xss).reason.contains("stopped after 3 turns"));
        let r = row(&g, xxe);
        assert_eq!(r.cause, Some(Cause::WritePolicy));
        assert!(r.reason.contains("POST /catalog/product/stock"));
        assert!(row(&g, noted).reason.contains("no worker was sent"));
        assert!(
            g.coverage_rows(true)
                .iter()
                .all(|r| r.outcome != Outcome::Open)
        );
        // Working it out changed nothing: a resumed run still has them open.
        assert_eq!(g.open_cases().len(), 3);
    }

    #[test]
    fn a_finding_does_not_answer_for_another_parameter() {
        let mut g = ExplorationGraph::new("goal");
        let (a, ia) = intent(&mut g, "a", &target("xss", "/search", Some("q")));
        let (b, _) = intent(&mut g, "b", &target("xss", "/search", Some("sort")));
        let f = g.add_finding(ia, "XSS", None);
        let url = Some("https://shop.test/search?q=x");
        g.coverage.found(f, ia, ("XSS", "xss", H, url), None, None);
        assert_eq!(row(&g, a).outcome, Outcome::Demonstrated);
        assert_eq!(row(&g, b).outcome, Outcome::Blocked);
    }

    #[test]
    fn an_unproven_finding_is_not_demonstrated_and_a_proof_stays() {
        let mut g = ExplorationGraph::new("goal");
        let (c, i) = intent(&mut g, "xss", &target("xss", "/login", None));
        let f = g.add_finding(i, "XSS", None);
        let about = ("XSS", "xss", H, Some("https://shop.test/login"));
        g.coverage
            .found(f, i, about, None, Some("no payload came back"));
        let r = row(&g, c);
        assert_eq!(r.cause, Some(Cause::Unproven));
        assert!(r.reason.contains("no payload came back"));
        g.coverage.found(f, i, about, None, None);
        g.coverage.found(f, i, about, None, Some("worse"));
        assert_eq!(row(&g, c).outcome, Outcome::Demonstrated);
    }

    #[test]
    fn a_reopened_dead_end_opens_its_case() {
        let mut g = ExplorationGraph::new("goal");
        let t = target("sqli", "/item", Some("id"));
        let (c, i) = intent(&mut g, "sqli", &t);
        let d = g
            .dead_ends
            .record(
                t.clone(),
                "no",
                "same page",
                vec!["r1".into()],
                i,
                |_, _| true,
                |_| false,
            )
            .unwrap()
            .id;
        g.coverage.ruled_out(d, "no", &t, None);
        assert_eq!(row(&g, c).outcome, Outcome::RuledOut);
        assert_eq!(row(&g, c).basis, ["d1", "r1"]);
        g.dead_ends.mark_reopened(d, 9);
        assert_eq!(g.open_cases().len(), 1);
    }

    #[test]
    fn unfinished_work_without_a_case_is_listed() {
        let mut g = ExplorationGraph::new("goal");
        g.add_intent(ExplorationGraph::GOAL, "Map the site", "", None);
        let rows = g.coverage_rows(true);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].case, None);
        assert_eq!(rows[0].title, "Map the site");
    }
}
