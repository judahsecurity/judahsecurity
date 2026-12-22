//! The exploration graph: what David set out to do, what it tried, what it
//! learned and what it proved.
//!
//! Nodes are a goal, intents (one direction for one worker), facts (things
//! learned) and findings (proved vulnerabilities). Edges record lineage: a
//! goal or fact spawns an intent, an intent yields facts and proves findings.
//! The graph also keeps the set of assets (hosts) seen and which intents
//! tested each one, so the planner can see what is still untouched.
//!
//! The planner never keeps a long conversation. Each round it reads a fresh
//! `overview()` of this graph, so its context stays small however long the
//! run goes.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::dedup::{DeadEnds, Target};

pub type NodeId = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Goal,
    Intent,
    Fact,
    Finding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentStatus {
    Queued,
    Running,
    Done,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Spawns,
    Yields,
    Proves,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    pub kind: NodeKind,
    pub title: String,
    pub detail: String,
    /// The host this node is about, if any.
    pub asset: Option<String>,
    pub status: Option<IntentStatus>,
    /// For an intent: the worker's closing summary.
    pub outcome: Option<String>,
    /// For an intent: what it tests, used to refuse duplicates and dead ends.
    #[serde(default)]
    pub target: Option<Target>,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edge {
    pub from: NodeId,
    pub to: NodeId,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetCoverage {
    pub tested_by: Vec<NodeId>,
    pub requests: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplorationGraph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub assets: BTreeMap<String, AssetCoverage>,
    /// The planner's own notes, kept across rounds: the attack chain it is
    /// following and which steps wait on which facts.
    pub plan: String,
    pub goal_proved: Option<String>,
    /// Ideas a worker disproved with evidence.
    #[serde(default)]
    pub dead_ends: DeadEnds,
}

impl ExplorationGraph {
    pub fn new(goal: &str) -> Self {
        let mut g = Self {
            nodes: Vec::new(),
            edges: Vec::new(),
            assets: BTreeMap::new(),
            plan: String::new(),
            goal_proved: None,
            dead_ends: DeadEnds::default(),
        };
        g.push(NodeKind::Goal, goal, "", None, None);
        g
    }

    pub const GOAL: NodeId = 0;

    fn push(
        &mut self,
        kind: NodeKind,
        title: &str,
        detail: &str,
        asset: Option<String>,
        status: Option<IntentStatus>,
    ) -> NodeId {
        let id = self.nodes.len();
        self.nodes.push(Node {
            id,
            kind,
            title: title.trim().to_string(),
            detail: detail.trim().to_string(),
            asset,
            status,
            outcome: None,
            target: None,
            at: Utc::now(),
        });
        id
    }

    fn link(&mut self, from: NodeId, to: NodeId, kind: EdgeKind) {
        self.edges.push(Edge { from, to, kind });
    }

    pub fn node(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(id)
    }

    /// Adds a queued intent spawned by `from` (the goal or a fact).
    /// Returns `None` if `from` is not a goal or fact.
    pub fn add_intent(
        &mut self,
        from: NodeId,
        title: &str,
        rationale: &str,
        asset: Option<String>,
    ) -> Option<NodeId> {
        let parent = self.nodes.get(from)?;
        if !matches!(parent.kind, NodeKind::Goal | NodeKind::Fact) {
            return None;
        }
        let id = self.push(
            NodeKind::Intent,
            title,
            rationale,
            asset,
            Some(IntentStatus::Queued),
        );
        self.link(from, id, EdgeKind::Spawns);
        Some(id)
    }

    /// Records what an intent tests.
    pub fn set_target(&mut self, intent: NodeId, target: Target) {
        if let Some(n) = self.nodes.get_mut(intent)
            && n.kind == NodeKind::Intent
        {
            n.target = Some(target);
        }
    }

    /// A queued or running intent doing the same work, if any.
    pub fn in_flight_duplicate(&self, target: &Target, title: &str) -> Option<NodeId> {
        self.nodes
            .iter()
            .filter(|n| matches!(n.status, Some(IntentStatus::Queued | IntentStatus::Running)))
            .find(|n| {
                let other = n.target.clone().unwrap_or_else(|| Target {
                    host: n.asset.clone(),
                    ..Target::default()
                });
                crate::dedup::same_work(target, title, &other, &n.title)
            })
            .map(|n| n.id)
    }

    pub fn add_fact(
        &mut self,
        intent: NodeId,
        title: &str,
        detail: &str,
        asset: Option<String>,
    ) -> NodeId {
        let id = self.push(NodeKind::Fact, title, detail, asset, None);
        self.link(intent, id, EdgeKind::Yields);
        id
    }

    pub fn add_finding(&mut self, intent: NodeId, title: &str, asset: Option<String>) -> NodeId {
        let id = self.push(NodeKind::Finding, title, "", asset, None);
        self.link(intent, id, EdgeKind::Proves);
        id
    }

    pub fn set_status(&mut self, intent: NodeId, status: IntentStatus) {
        if let Some(n) = self.nodes.get_mut(intent)
            && n.kind == NodeKind::Intent
        {
            n.status = Some(status);
        }
    }

    pub fn set_outcome(&mut self, intent: NodeId, outcome: &str) {
        if let Some(n) = self.nodes.get_mut(intent) {
            n.outcome = Some(outcome.trim().to_string());
        }
    }

    /// Takes the oldest queued intent and marks it running.
    pub fn claim_next(&mut self) -> Option<NodeId> {
        let n = self
            .nodes
            .iter_mut()
            .find(|n| n.status == Some(IntentStatus::Queued))?;
        n.status = Some(IntentStatus::Running);
        Some(n.id)
    }

    pub fn count_status(&self, status: IntentStatus) -> usize {
        self.nodes
            .iter()
            .filter(|n| n.status == Some(status))
            .count()
    }

    /// Records that `intent` sent a request to `host`.
    pub fn touch_asset(&mut self, host: &str, intent: Option<NodeId>) {
        let a = self.assets.entry(host.to_string()).or_default();
        a.requests += 1;
        if let Some(i) = intent
            && !a.tested_by.contains(&i)
        {
            a.tested_by.push(i);
        }
    }

    /// Registers a host that was discovered but not yet tested.
    pub fn discover_asset(&mut self, host: &str) {
        self.assets.entry(host.to_string()).or_default();
    }

    /// Facts and findings an intent produced.
    pub fn yields_of(&self, intent: NodeId) -> impl Iterator<Item = &Node> {
        self.edges
            .iter()
            .filter(move |e| {
                e.from == intent && matches!(e.kind, EdgeKind::Yields | EdgeKind::Proves)
            })
            .filter_map(|e| self.nodes.get(e.to))
    }

    /// Short text the planner reads at the start of each round.
    pub fn overview(&self) -> String {
        let mut s = String::new();
        let goal = &self.nodes[Self::GOAL];
        let _ = writeln!(s, "GOAL [n0]: {}", goal.title);
        if !self.plan.is_empty() {
            let _ = writeln!(s, "\nYOUR PLAN NOTES (from earlier rounds):\n{}", self.plan);
        }

        let _ = writeln!(s, "\nINTENTS:");
        let mut any = false;
        for n in self.nodes.iter().filter(|n| n.kind == NodeKind::Intent) {
            any = true;
            let status = n
                .status
                .map(|st| format!("{st:?}").to_lowercase())
                .unwrap_or_default();
            let asset = n
                .asset
                .as_deref()
                .map(|a| format!(" @{a}"))
                .unwrap_or_default();
            let _ = writeln!(s, "- [n{}] ({status}){asset} {}", n.id, n.title);
            if let Some(o) = &n.outcome {
                let _ = writeln!(s, "    outcome: {}", clip(o, 400));
            }
        }
        if !any {
            let _ = writeln!(s, "(none yet)");
        }

        let facts: Vec<_> = self
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Fact)
            .collect();
        let _ = writeln!(s, "\nFACTS ({}):", facts.len());
        for n in &facts {
            let asset = n
                .asset
                .as_deref()
                .map(|a| format!(" @{a}"))
                .unwrap_or_default();
            let _ = writeln!(
                s,
                "- [n{}]{asset} {}: {}",
                n.id,
                n.title,
                clip(&n.detail, 300)
            );
        }

        let findings: Vec<_> = self
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Finding)
            .collect();
        let _ = writeln!(s, "\nFINDINGS ({}):", findings.len());
        for n in &findings {
            let asset = n
                .asset
                .as_deref()
                .map(|a| format!(" @{a}"))
                .unwrap_or_default();
            let _ = writeln!(s, "- [n{}]{asset} {}", n.id, n.title);
        }

        let dead: Vec<_> = self.dead_ends.live().collect();
        if !dead.is_empty() {
            let _ = writeln!(
                s,
                "\nDEAD ENDS ({}): disproved with evidence; an intent repeating one is refused \
                 unless it brings new evidence:",
                dead.len()
            );
            for d in dead {
                let _ = writeln!(
                    s,
                    "- [d{}] {} (by n{}, evidence {}): {}",
                    d.id,
                    d.fingerprint,
                    d.intent,
                    d.evidence.join(", "),
                    clip(&d.claim, 200)
                );
            }
        }

        let _ = writeln!(s, "\nASSET COVERAGE:");
        if self.assets.is_empty() {
            let _ = writeln!(s, "(no assets seen yet)");
        }
        for (host, cov) in &self.assets {
            if cov.tested_by.is_empty() {
                let _ = writeln!(s, "- {host}: UNTESTED");
            } else {
                let ids: Vec<String> = cov.tested_by.iter().map(|i| format!("n{i}")).collect();
                let _ = writeln!(
                    s,
                    "- {host}: {} requests by {}",
                    cov.requests,
                    ids.join(", ")
                );
            }
        }
        s
    }
}

fn clip(s: &str, max: usize) -> String {
    let s = s.replace('\n', " ");
    if s.chars().count() <= max {
        s
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lineage_and_claiming() {
        let mut g = ExplorationGraph::new("Find auth bypasses on app.example.com");
        let i1 = g
            .add_intent(
                ExplorationGraph::GOAL,
                "Map login flow",
                "start",
                Some("app.example.com".into()),
            )
            .unwrap();
        let i2 = g
            .add_intent(ExplorationGraph::GOAL, "Check /api", "", None)
            .unwrap();
        assert_eq!(g.claim_next(), Some(i1));
        let f = g.add_fact(
            i1,
            "JWT in cookie",
            "alg=HS256",
            Some("app.example.com".into()),
        );
        let i3 = g
            .add_intent(f, "Try alg=none", "derived from JWT", None)
            .unwrap();
        assert!(g.add_intent(i1, "not from an intent", "", None).is_none());
        g.set_status(i1, IntentStatus::Done);
        assert_eq!(g.claim_next(), Some(i2));
        assert_eq!(g.claim_next(), Some(i3));
        assert_eq!(g.claim_next(), None);
        assert_eq!(g.yields_of(i1).count(), 1);
    }

    #[test]
    fn overview_shows_untested_assets() {
        let mut g = ExplorationGraph::new("goal");
        g.discover_asset("a.example.com");
        g.touch_asset("b.example.com", Some(0));
        let o = g.overview();
        assert!(o.contains("a.example.com: UNTESTED"));
        assert!(o.contains("b.example.com: 1 requests by n0"));
    }
}
