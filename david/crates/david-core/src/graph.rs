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
use crate::finding::Severity;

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
    /// A confirmed finding → an intent that pursues a next step of the chain.
    Escalates,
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

/// One step of an attack chain: a capability the engagement already proved,
/// and what using it hands to the next step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainStep {
    /// The fact or finding node that shows this step is possible.
    pub node: NodeId,
    /// What the attacker does at this step.
    pub does: String,
    /// What this step hands to the next: a token, an id, reachability, access.
    pub yields: String,
}

/// A multi-step attack that composes proven capabilities into higher impact
/// than any single step. The planner builds it from facts and findings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Chain {
    pub id: usize,
    pub title: String,
    /// The combined impact if every step is used together.
    pub impact: String,
    pub severity: Severity,
    pub steps: Vec<ChainStep>,
    /// A finding node that demonstrated the whole chain end to end, if any.
    #[serde(default)]
    pub demonstrated_by: Option<NodeId>,
    /// The synthesized finding node that carries the chain to Judah.
    #[serde(default)]
    pub finding_node: Option<NodeId>,
    pub at: DateTime<Utc>,
}

/// What `record_chain` asks for; the graph validates it before storing.
#[derive(Debug, Clone)]
pub struct ChainSpec {
    pub title: String,
    pub impact: String,
    pub severity: Severity,
    pub steps: Vec<ChainStep>,
    pub demonstrated_by: Option<NodeId>,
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
    /// Multi-step attacks the planner composed from proven capabilities.
    #[serde(default)]
    pub composed_chains: Vec<Chain>,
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
            composed_chains: Vec::new(),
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

    /// Adds a queued intent motivated by `from`: the goal, a fact, or a
    /// confirmed finding whose capability it chains onward. Returns `None` if
    /// `from` is none of those. An intent off a finding is linked with
    /// `Escalates`, so chains can be read back from the graph.
    pub fn add_intent(
        &mut self,
        from: NodeId,
        title: &str,
        rationale: &str,
        asset: Option<String>,
    ) -> Option<NodeId> {
        let parent = self.nodes.get(from)?;
        let edge = match parent.kind {
            NodeKind::Goal | NodeKind::Fact => EdgeKind::Spawns,
            NodeKind::Finding => EdgeKind::Escalates,
            NodeKind::Intent => return None,
        };
        let id = self.push(
            NodeKind::Intent,
            title,
            rationale,
            asset,
            Some(IntentStatus::Queued),
        );
        self.link(from, id, edge);
        Some(id)
    }

    /// Whether a chain step has already been dispatched from this finding.
    pub fn escalated(&self, finding: NodeId) -> bool {
        self.edges
            .iter()
            .any(|e| e.from == finding && e.kind == EdgeKind::Escalates)
    }

    /// Attack chains: paths of findings linked finding →(escalates) intent
    /// →(proves) finding, each run from a finding that no chain reaches, so a
    /// chain appears once as its longest path. Only chains of two or more
    /// findings are returned. A step that was pursued but proved nothing does
    /// not extend a chain.
    pub fn chains(&self) -> Vec<Vec<NodeId>> {
        // finding -> findings it leads to, through one escalation intent.
        let mut next: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
        for e in self.edges.iter().filter(|e| e.kind == EdgeKind::Escalates) {
            for proved in self
                .edges
                .iter()
                .filter(|p| p.from == e.to && p.kind == EdgeKind::Proves)
            {
                if self
                    .node(proved.to)
                    .is_some_and(|n| n.kind == NodeKind::Finding)
                {
                    next.entry(e.from).or_default().push(proved.to);
                }
            }
        }
        let reached: std::collections::BTreeSet<NodeId> =
            next.values().flatten().copied().collect();
        let roots: Vec<NodeId> = next
            .keys()
            .copied()
            .filter(|f| !reached.contains(f))
            .collect();
        let mut chains = Vec::new();
        for root in roots {
            walk_chain(&next, root, &mut vec![root], &mut chains);
        }
        chains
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

    /// Queued or running intents on the same host whose titles are similar
    /// (at least `min`) but not similar enough for the deterministic rule,
    /// and that cannot be compared by fingerprint. These are the cases worth
    /// asking the decision model about. Returns (id, title, rationale).
    pub fn in_flight_borderline(
        &self,
        target: &Target,
        title: &str,
        min: f64,
    ) -> Vec<(NodeId, String, String)> {
        self.nodes
            .iter()
            .filter(|n| matches!(n.status, Some(IntentStatus::Queued | IntentStatus::Running)))
            .filter(|n| {
                let other = n.target.clone().unwrap_or_else(|| Target {
                    host: n.asset.clone(),
                    ..Target::default()
                });
                let both_fp = target.fingerprint().is_some() && other.fingerprint().is_some();
                let sim = crate::dedup::title_similarity(title, &n.title);
                !both_fp
                    && other.host == target.host
                    && sim >= min
                    && sim < crate::dedup::SIMILAR_TITLE
            })
            .map(|n| (n.id, n.title.clone(), n.detail.clone()))
            .collect()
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

    /// Fewest steps that make a chain, rather than a single capability.
    pub const MIN_CHAIN_STEPS: usize = 2;

    /// Records or updates an attack chain. A chain with the same title (case
    /// insensitive) is updated in place and keeps its id and backing finding.
    /// Returns the chain id and whether it was newly created, or says why the
    /// steps are not a valid chain.
    pub fn upsert_chain(&mut self, spec: ChainSpec) -> Result<(usize, bool), String> {
        let title = spec.title.trim();
        if title.is_empty() {
            return Err("a chain needs a title".into());
        }
        if spec.steps.len() < Self::MIN_CHAIN_STEPS {
            return Err(format!(
                "a chain needs at least {} steps, each citing a fact or finding you have already \
                 proved; a single capability is not a chain",
                Self::MIN_CHAIN_STEPS
            ));
        }
        for s in &spec.steps {
            match self.nodes.get(s.node) {
                Some(n) if matches!(n.kind, NodeKind::Fact | NodeKind::Finding) => {}
                Some(n) => {
                    return Err(format!(
                        "step n{} is a {}, not a fact or finding; a chain step must cite a \
                         capability the engagement proved",
                        s.node,
                        format!("{:?}", n.kind).to_lowercase()
                    ));
                }
                None => return Err(format!("step n{} does not exist", s.node)),
            }
        }
        if let Some(d) = spec.demonstrated_by {
            match self.nodes.get(d) {
                Some(n) if n.kind == NodeKind::Finding => {}
                _ => {
                    return Err(format!(
                        "demonstrated_by must be the finding node that showed the whole chain; \
                         n{d} is not a finding"
                    ));
                }
            }
        }
        if let Some(c) = self
            .composed_chains
            .iter_mut()
            .find(|c| c.title.eq_ignore_ascii_case(title))
        {
            c.impact = spec.impact.trim().to_string();
            c.severity = spec.severity;
            c.steps = spec.steps;
            if spec.demonstrated_by.is_some() {
                c.demonstrated_by = spec.demonstrated_by;
            }
            c.at = Utc::now();
            return Ok((c.id, false));
        }
        let id = self.composed_chains.len();
        self.composed_chains.push(Chain {
            id,
            title: title.to_string(),
            impact: spec.impact.trim().to_string(),
            severity: spec.severity,
            steps: spec.steps,
            demonstrated_by: spec.demonstrated_by,
            finding_node: None,
            at: Utc::now(),
        });
        Ok((id, true))
    }

    pub fn chain(&self, id: usize) -> Option<&Chain> {
        self.composed_chains.get(id)
    }

    /// Adds the finding node that carries a chain to Judah. It has no lineage
    /// edge: the chain itself records which capabilities it composes.
    pub fn add_chain_finding(&mut self, title: &str, asset: Option<String>) -> NodeId {
        self.push(NodeKind::Finding, title, "attack chain", asset, None)
    }

    pub fn set_chain_finding_node(&mut self, chain: usize, node: NodeId) {
        if let Some(c) = self.composed_chains.get_mut(chain) {
            c.finding_node = Some(node);
        }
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

    /// Short text the planner (and each worker's brief) reads. Live work,
    /// findings and dead ends are always shown in full; history is shown in
    /// full only for the most recent items and collapses to one line, then to
    /// counts, so the text stays bounded however long the run goes. Anything
    /// collapsed can be read back with `node_detail` or `search`.
    pub fn overview(&self) -> String {
        self.overview_with(OverviewLimits::default())
    }

    pub fn overview_with(&self, lim: OverviewLimits) -> String {
        let mut s = String::new();
        let goal = &self.nodes[Self::GOAL];
        let _ = writeln!(s, "GOAL [n0]: {}", goal.title);
        if !self.plan.is_empty() {
            let _ = writeln!(
                s,
                "\nYOUR PLAN NOTES (from earlier rounds):\n{}",
                clip_keep_lines(&self.plan, lim.plan_chars)
            );
        }

        let at = |n: &Node| {
            n.asset
                .as_deref()
                .map(|a| format!(" @{a}"))
                .unwrap_or_default()
        };

        // Intents: live ones in full, then recent history, then older history.
        let intents: Vec<&Node> = self
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Intent)
            .collect();
        let live: Vec<&&Node> = intents
            .iter()
            .filter(|n| matches!(n.status, Some(IntentStatus::Queued | IntentStatus::Running)))
            .collect();
        let closed: Vec<&&Node> = intents
            .iter()
            .filter(|n| !matches!(n.status, Some(IntentStatus::Queued | IntentStatus::Running)))
            .collect();
        let _ = writeln!(
            s,
            "\nINTENTS ({} live, {} closed):",
            live.len(),
            closed.len()
        );
        if intents.is_empty() {
            let _ = writeln!(s, "(none yet)");
        }
        for n in &live {
            let _ = writeln!(s, "- [n{}] ({}){} {}", n.id, status_word(n), at(n), n.title);
        }
        let split = closed.len().saturating_sub(lim.recent_closed_full);
        let (older, recent) = closed.split_at(split);
        let one_line_start = older.len().saturating_sub(lim.older_closed_lines);
        if one_line_start > 0 {
            let _ = writeln!(
                s,
                "- {} older closed intents (n{}..n{}); search_graph or graph_detail to read them",
                one_line_start,
                older[0].id,
                older[one_line_start - 1].id
            );
        }
        for n in &older[one_line_start..] {
            let _ = writeln!(
                s,
                "- [n{}] ({}){} {}",
                n.id,
                status_word(n),
                at(n),
                clip(&n.title, 120)
            );
        }
        for n in recent {
            let _ = writeln!(s, "- [n{}] ({}){} {}", n.id, status_word(n), at(n), n.title);
            if let Some(o) = &n.outcome {
                let _ = writeln!(s, "    outcome: {}", clip(o, 400));
            }
        }

        // Facts: recent in full, older as titles, oldest as counts per host.
        let facts: Vec<&Node> = self
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Fact)
            .collect();
        let _ = writeln!(s, "\nFACTS ({}):", facts.len());
        let split = facts.len().saturating_sub(lim.recent_facts_full);
        let (older, recent) = facts.split_at(split);
        let title_start = older.len().saturating_sub(lim.older_fact_titles);
        if title_start > 0 {
            let mut by_host: BTreeMap<String, (usize, NodeId, NodeId)> = BTreeMap::new();
            for n in &older[..title_start] {
                let e = by_host
                    .entry(n.asset.clone().unwrap_or_else(|| "(no host)".into()))
                    .or_insert((0, n.id, n.id));
                e.0 += 1;
                e.2 = n.id;
            }
            for (host, (count, first, last)) in by_host {
                let _ = writeln!(s, "- {host}: {count} older facts (n{first}..n{last})");
            }
        }
        for n in &older[title_start..] {
            let _ = writeln!(s, "- [n{}]{} {}", n.id, at(n), clip(&n.title, 120));
        }
        for n in recent {
            let _ = writeln!(
                s,
                "- [n{}]{} {}: {}",
                n.id,
                at(n),
                n.title,
                clip(&n.detail, 300)
            );
        }

        // Findings and dead ends are what the planner must never lose sight of.
        let findings: Vec<_> = self
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Finding)
            .filter(|n| {
                !self
                    .composed_chains
                    .iter()
                    .any(|c| c.finding_node == Some(n.id))
            })
            .collect();
        let _ = writeln!(s, "\nFINDINGS ({}):", findings.len());
        for n in &findings {
            let _ = writeln!(s, "- [n{}]{} {}", n.id, at(n), clip(&n.title, 160));
        }

        // Attack chains: always shown in full, like findings. They are the
        // higher-impact composites the planner is building and pursuing.
        if !self.composed_chains.is_empty() {
            let _ = writeln!(s, "\nATTACK CHAINS ({}):", self.composed_chains.len());
            for c in &self.composed_chains {
                let dem = match c.demonstrated_by {
                    Some(d) => format!(" — demonstrated end to end by n{d}"),
                    None => " — not yet demonstrated end to end".to_string(),
                };
                let _ = writeln!(
                    s,
                    "- [c{}] ({}) {}{dem}",
                    c.id,
                    c.severity.as_str(),
                    clip(&c.title, 160)
                );
                if !c.impact.is_empty() {
                    let _ = writeln!(s, "    impact: {}", clip(&c.impact, 300));
                }
                for (k, st) in c.steps.iter().enumerate() {
                    let kind = self
                        .nodes
                        .get(st.node)
                        .map(|n| format!("{:?}", n.kind).to_lowercase())
                        .unwrap_or_else(|| "missing".into());
                    let _ = writeln!(
                        s,
                        "    {}. n{} ({kind}): {} → yields {}",
                        k + 1,
                        st.node,
                        clip(&st.does, 120),
                        clip(&st.yields, 120)
                    );
                }
            }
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

        // Coverage: every untested asset matters; tested ones are summarized.
        let _ = writeln!(s, "\nASSET COVERAGE:");
        if self.assets.is_empty() {
            let _ = writeln!(s, "(no assets seen yet)");
        }
        let (untested, tested): (Vec<_>, Vec<_>) = self
            .assets
            .iter()
            .partition(|(_, c)| c.tested_by.is_empty());
        for (host, _) in untested.iter().take(lim.untested_assets) {
            let _ = writeln!(s, "- {host}: UNTESTED");
        }
        if untested.len() > lim.untested_assets {
            let _ = writeln!(
                s,
                "- ... and {} more untested",
                untested.len() - lim.untested_assets
            );
        }
        for (host, cov) in tested.iter().take(lim.tested_assets) {
            let ids: Vec<String> = cov
                .tested_by
                .iter()
                .rev()
                .take(5)
                .map(|i| format!("n{i}"))
                .collect();
            let more = cov.tested_by.len().saturating_sub(5);
            let more = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            let _ = writeln!(
                s,
                "- {host}: {} requests by {}{more}",
                cov.requests,
                ids.join(", ")
            );
        }
        if tested.len() > lim.tested_assets {
            let _ = writeln!(
                s,
                "- ... and {} more tested hosts",
                tested.len() - lim.tested_assets
            );
        }
        s
    }

    /// Everything known about some nodes: the full text an overview may have
    /// collapsed, plus lineage.
    pub fn node_detail(&self, ids: &[NodeId]) -> String {
        let mut s = String::new();
        for &id in ids {
            let Some(n) = self.nodes.get(id) else {
                let _ = writeln!(s, "[n{id}] does not exist\n");
                continue;
            };
            let _ = writeln!(s, "[n{}] {:?}: {}", n.id, n.kind, n.title);
            if let Some(st) = n.status {
                let _ = writeln!(s, "status: {}", format!("{st:?}").to_lowercase());
            }
            if let Some(a) = &n.asset {
                let _ = writeln!(s, "host: {a}");
            }
            if let Some(fp) = n.target.as_ref().and_then(|t| t.fingerprint()) {
                let _ = writeln!(s, "fingerprint: {fp}");
            }
            if !n.detail.is_empty() {
                let _ = writeln!(s, "detail: {}", n.detail);
            }
            if let Some(o) = &n.outcome {
                let _ = writeln!(s, "outcome: {o}");
            }
            let parents: Vec<String> = self
                .edges
                .iter()
                .filter(|e| e.to == id)
                .map(|e| format!("n{} ({:?})", e.from, e.kind).to_lowercase())
                .collect();
            let children: Vec<String> = self
                .edges
                .iter()
                .filter(|e| e.from == id)
                .map(|e| format!("n{} ({:?})", e.to, e.kind).to_lowercase())
                .collect();
            if !parents.is_empty() {
                let _ = writeln!(s, "from: {}", parents.join(", "));
            }
            if !children.is_empty() {
                let _ = writeln!(s, "led to: {}", children.join(", "));
            }
            s.push('\n');
        }
        s
    }

    /// Nodes whose title, detail or outcome contains every word of `query`
    /// (case-insensitive), newest first, one line each.
    pub fn search(&self, query: &str, limit: usize) -> String {
        let words: Vec<String> = query
            .split_whitespace()
            .map(|w| w.to_ascii_lowercase())
            .collect();
        if words.is_empty() {
            return "empty query".into();
        }
        let hits: Vec<&Node> = self
            .nodes
            .iter()
            .rev()
            .filter(|n| {
                let hay = format!(
                    "{} {} {} {}",
                    n.title,
                    n.detail,
                    n.outcome.as_deref().unwrap_or(""),
                    n.asset.as_deref().unwrap_or("")
                )
                .to_ascii_lowercase();
                words.iter().all(|w| hay.contains(w))
            })
            .collect();
        if hits.is_empty() {
            return format!("no node matches {query:?}");
        }
        let mut s = format!("{} nodes match {query:?}:\n", hits.len());
        for n in hits.iter().take(limit) {
            let st = n
                .status
                .map(|_| format!(" ({})", status_word(n)))
                .unwrap_or_default();
            let _ = writeln!(s, "- [n{}] {:?}{st}: {}", n.id, n.kind, clip(&n.title, 160));
        }
        if hits.len() > limit {
            let _ = writeln!(s, "- ... {} more; narrow the query", hits.len() - limit);
        }
        s
    }
}

/// How much of the history `overview_with` shows in full.
#[derive(Debug, Clone, Copy)]
pub struct OverviewLimits {
    pub plan_chars: usize,
    pub recent_closed_full: usize,
    pub older_closed_lines: usize,
    pub recent_facts_full: usize,
    pub older_fact_titles: usize,
    pub untested_assets: usize,
    pub tested_assets: usize,
}

impl Default for OverviewLimits {
    fn default() -> Self {
        Self {
            plan_chars: 4_000,
            recent_closed_full: 8,
            older_closed_lines: 30,
            recent_facts_full: 25,
            older_fact_titles: 40,
            untested_assets: 60,
            tested_assets: 30,
        }
    }
}

/// Extends `path` along every chain edge, recording each maximal path. A
/// finding already on the path is not followed again, so a cycle cannot loop.
fn walk_chain(
    next: &BTreeMap<NodeId, Vec<NodeId>>,
    at: NodeId,
    path: &mut Vec<NodeId>,
    out: &mut Vec<Vec<NodeId>>,
) {
    let onward: Vec<NodeId> = next
        .get(&at)
        .into_iter()
        .flatten()
        .copied()
        .filter(|n| !path.contains(n))
        .collect();
    if onward.is_empty() {
        if path.len() >= 2 {
            out.push(path.clone());
        }
        return;
    }
    for n in onward {
        path.push(n);
        walk_chain(next, n, path, out);
        path.pop();
    }
}

fn status_word(n: &Node) -> String {
    n.status
        .map(|st| format!("{st:?}").to_lowercase())
        .unwrap_or_default()
}

fn clip_keep_lines(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[plan notes truncated: keep them shorter]", &s[..end])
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

    fn step(node: NodeId) -> ChainStep {
        ChainStep {
            node,
            does: "do".into(),
            yields: "a token".into(),
        }
    }

    fn spec(title: &str, steps: Vec<ChainStep>) -> ChainSpec {
        ChainSpec {
            title: title.into(),
            impact: "full read access".into(),
            severity: Severity::High,
            steps,
            demonstrated_by: None,
        }
    }

    #[test]
    fn a_chain_must_cite_proven_capabilities() {
        let mut g = ExplorationGraph::new("goal");
        let i = g
            .add_intent(ExplorationGraph::GOAL, "map it", "", None)
            .unwrap();
        let fact = g.add_fact(i, "metadata endpoint reachable", "", None);
        let finding = g.add_finding(i, "SSRF in webhook", None);

        // One step is not a chain.
        assert!(g.upsert_chain(spec("t", vec![step(finding)])).is_err());
        // A step must cite a node that exists.
        assert!(
            g.upsert_chain(spec("t", vec![step(finding), step(9999)]))
                .is_err()
        );
        // A step cannot cite an intent; only facts and findings are capabilities.
        assert!(
            g.upsert_chain(spec("t", vec![step(finding), step(i)]))
                .is_err()
        );
        // demonstrated_by must be a finding, not a fact.
        let mut bad = spec("t", vec![step(finding), step(fact)]);
        bad.demonstrated_by = Some(fact);
        assert!(g.upsert_chain(bad).is_err());

        // A fact plus a finding make a valid chain.
        let (id, created) = g
            .upsert_chain(spec("Account takeover", vec![step(finding), step(fact)]))
            .unwrap();
        assert!(created);
        assert_eq!(g.composed_chains.len(), 1);

        // The same title updates in place and keeps the id.
        let mut again = spec("account takeover", vec![step(fact), step(finding)]);
        again.demonstrated_by = Some(finding);
        let (id2, created2) = g.upsert_chain(again).unwrap();
        assert_eq!(id, id2);
        assert!(!created2);
        assert_eq!(g.composed_chains.len(), 1);
        assert_eq!(g.chain(id).unwrap().demonstrated_by, Some(finding));
    }

    #[test]
    fn overview_shows_chains_and_hides_their_backing_finding() {
        let mut g = ExplorationGraph::new("goal");
        let i = g
            .add_intent(ExplorationGraph::GOAL, "map", "", None)
            .unwrap();
        let f1 = g.add_finding(i, "SSRF in webhook", None);
        let f2 = g.add_finding(i, "cloud credentials in metadata", None);
        let (id, _) = g
            .upsert_chain(spec("Account takeover", vec![step(f1), step(f2)]))
            .unwrap();
        let backing = g.add_chain_finding("Account takeover", None);
        g.set_chain_finding_node(id, backing);

        let o = g.overview();
        assert!(o.contains("ATTACK CHAINS (1)"));
        assert!(o.contains("[c0] (high) Account takeover"));
        assert!(o.contains("not yet demonstrated end to end"));
        // The component findings are still listed under FINDINGS...
        assert!(o.contains(&format!("[n{f1}]")));
        // ...but the synthesized chain finding is not double-listed there.
        let findings_section = o.split("ATTACK CHAINS").next().unwrap();
        assert!(!findings_section.contains(&format!("[n{backing}]")));
    }

    fn big_graph() -> ExplorationGraph {
        let mut g = ExplorationGraph::new("goal");
        for i in 0..200 {
            let host = format!("h{}.example.com", i % 40);
            let id = g
                .add_intent(
                    ExplorationGraph::GOAL,
                    &format!("intent {i} on {host}"),
                    "r",
                    Some(host.clone()),
                )
                .unwrap();
            g.set_status(id, IntentStatus::Done);
            g.set_outcome(id, &"long outcome text ".repeat(40));
            for f in 0..3 {
                g.add_fact(
                    id,
                    &format!("fact {i}.{f}"),
                    &"detail ".repeat(80),
                    Some(host.clone()),
                );
            }
            g.touch_asset(&host, Some(id));
        }
        for i in 0..100 {
            g.discover_asset(&format!("new{i}.example.com"));
        }
        let live = g
            .add_intent(ExplorationGraph::GOAL, "LIVE-INTENT", "", None)
            .unwrap();
        g.claim_next();
        let _ = live;
        let fin = g
            .nodes
            .iter()
            .find(|n| n.kind == NodeKind::Intent)
            .unwrap()
            .id;
        g.add_finding(fin, "FINDING-ONE", Some("h0.example.com".into()));
        g
    }

    #[test]
    fn overview_stays_bounded_and_keeps_what_matters() {
        let g = big_graph();
        let o = g.overview();
        assert!(o.len() < 25_000, "overview is {} chars", o.len());
        assert!(o.contains("LIVE-INTENT"));
        assert!(o.contains("(running)"));
        assert!(o.contains("FINDING-ONE"));
        assert!(o.contains("older closed intents"));
        assert!(o.contains("older facts"));
        assert!(o.contains("more untested"));
        // The most recent closed intent is shown with its outcome.
        assert!(o.contains("intent 199 on"));
        assert!(o.contains("outcome: long outcome text"));
        // A full dump would be far larger.
        let full = g.overview_with(OverviewLimits {
            plan_chars: usize::MAX,
            recent_closed_full: usize::MAX,
            older_closed_lines: 0,
            recent_facts_full: usize::MAX,
            older_fact_titles: 0,
            untested_assets: usize::MAX,
            tested_assets: usize::MAX,
        });
        assert!(full.len() > 4 * o.len());
    }

    #[test]
    fn detail_and_search_recover_collapsed_history() {
        let g = big_graph();
        let d = g.node_detail(&[1, 99999]);
        assert!(d.contains("[n1] Intent: intent 0 on h0.example.com"));
        assert!(d.contains("outcome: long outcome"));
        assert!(d.contains("from: n0 (spawns)"));
        assert!(d.contains("led to: n2 (yields)"));
        assert!(d.contains("[n99999] does not exist"));
        let hits = g.search("fact 3.1", 50);
        assert!(hits.contains("Fact: fact 3.1\n"), "{hits}");
        assert!(
            g.search("intent h5.example.com", 3)
                .contains("more; narrow the query")
        );
        assert!(g.search("zzz", 3).contains("no node matches"));
    }

    #[test]
    fn borderline_candidates() {
        let mut g = ExplorationGraph::new("goal");
        let host = Some("a.com".to_string());
        let t = |h: &Option<String>| Target {
            host: h.clone(),
            ..Target::default()
        };
        g.add_intent(
            ExplorationGraph::GOAL,
            "Map login flow cookies",
            "",
            host.clone(),
        )
        .unwrap();
        g.add_intent(
            ExplorationGraph::GOAL,
            "Enumerate admin panel paths",
            "",
            host.clone(),
        )
        .unwrap();
        let b = g.in_flight_borderline(&t(&host), "Map login flow session tokens", 0.5);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].1, "Map login flow cookies");
        // Other host: not a candidate.
        assert!(
            g.in_flight_borderline(
                &t(&Some("b.com".into())),
                "Map login flow session tokens",
                0.5
            )
            .is_empty()
        );
        // Near-identical is the deterministic rule's job, not borderline.
        assert!(
            g.in_flight_borderline(&t(&host), "map the login flow cookies", 0.5)
                .is_empty()
        );
    }

    #[test]
    fn a_finding_can_parent_a_chain_intent() {
        let mut g = ExplorationGraph::new("goal");
        let intent = g
            .add_intent(ExplorationGraph::GOAL, "test ssrf", "", None)
            .unwrap();
        let finding = g.add_finding(intent, "SSRF in /fetch", None);
        assert!(!g.escalated(finding));
        // A chain step hangs off the finding, with an Escalates edge.
        let chain = g
            .add_intent(finding, "pivot the ssrf internally", "", None)
            .unwrap();
        assert!(g.escalated(finding));
        assert!(
            g.edges
                .iter()
                .any(|e| e.from == finding && e.to == chain && e.kind == EdgeKind::Escalates)
        );
        // An intent still cannot parent an intent.
        assert_eq!(g.add_intent(intent, "x", "", None), None);
    }

    #[test]
    fn chains_follow_findings_through_escalation_intents() {
        let mut g = ExplorationGraph::new("goal");
        // n0 goal; i1 proves f2 (lfi); chain i3 off f2 proves f4 (secret);
        // chain i5 off f4 proves f6 (access). A separate i7 proves f8, no chain.
        let i1 = g
            .add_intent(ExplorationGraph::GOAL, "lfi", "", None)
            .unwrap();
        let f2 = g.add_finding(i1, "file read", None);
        let i3 = g.add_intent(f2, "read secrets", "", None).unwrap();
        let f4 = g.add_finding(i3, "db creds exposed", None);
        let i5 = g.add_intent(f4, "log in with creds", "", None).unwrap();
        let f6 = g.add_finding(i5, "admin access", None);
        let i7 = g
            .add_intent(ExplorationGraph::GOAL, "xss", "", None)
            .unwrap();
        let _f8 = g.add_finding(i7, "reflected xss", None);
        // A pursued step that proved nothing does not extend a chain.
        let _dead = g.add_intent(f6, "tried rce, failed", "", None).unwrap();
        assert_eq!(g.chains(), vec![vec![f2, f4, f6]]);
        assert!(g.escalated(f6));
    }
}
