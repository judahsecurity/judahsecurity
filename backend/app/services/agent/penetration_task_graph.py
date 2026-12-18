"""
Penetration Task Graph (PTG) — swarm schedule over methodology cards.

Methodology / chain hypotheses are nodes. Edges represent actual prerequisites,
such as a chain card waiting on its parent finding. Coverage is an independent
lane once the initial surface has been mapped.
Joshua (orchestrator) only schedules ready nodes. Specialists are short-lived
executors: fresh context, summary contract back to the graph — never raw
nmap dumps into the commander window.

The engagement brain remains shared memory. This graph is the planner.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Dict, Iterable, List, Optional, Sequence

# Graph node status. Hypothesis.status stays open|in_progress|proven|killed;
# these are scheduler states layered on top.
NODE_PENDING = "pending"
NODE_READY = "ready"
NODE_RUNNING = "running"
NODE_PROVEN = "proven"
NODE_KILLED = "killed"
NODE_BLOCKED = "blocked"
NODE_RETRY = "retry"

_TERMINAL = {NODE_PROVEN, NODE_KILLED}
_OPEN_HYP = {"open", "in_progress"}
_COVERAGE_SPECIALISTS = {"coverage"}
_COVERAGE_METHOD_IDS = {"coverage_known_vulns"}
_JUDGE_ROLES = {"finding_judge", "independent_verifier", "risk_assessor"}

# Verdicts executors may return in the summary contract.
VALID_VERDICTS = {"proven", "killed", "blocked", "retry", "inconclusive"}


@dataclass
class TaskNode:
    """One swarm work item — usually a methodology or chain hypothesis."""

    id: str
    title: str
    specialist: str
    methodology_id: str = ""
    status: str = NODE_PENDING
    priority: str = "high"
    depends_on: List[str] = field(default_factory=list)
    attempts: int = 0
    max_attempts: int = 2
    blocked_reason: str = ""
    last_failure: str = ""
    rewritten_test: str = ""
    parent_finding: str = ""
    parent_hypothesis_id: str = ""
    investigation_depth: int = 0
    evidence: str = ""
    evidence_ids: List[str] = field(default_factory=list)
    source: str = "methodology"  # methodology | map | chain | spawn
    lease_id: str = ""
    lease_owner: str = ""
    lease_started_at: float = 0.0
    lease_deadline: float = 0.0
    recovery_required: bool = False
    # Set once a weak negative has been sent back for its one re-check.
    rechecked: bool = False
    # host[:port] of the card's target, for per-host stagnation.
    host: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ExecutorSummary:
    """Compact contract a specialist must return. Planner never sees raw tool dumps."""

    specialist: str
    hypothesis_ids: List[str] = field(default_factory=list)
    verdict: str = "inconclusive"  # proven | killed | blocked | retry | inconclusive
    evidence: str = ""
    tools_run: List[str] = field(default_factory=list)
    spawn: List[str] = field(default_factory=list)
    rewrite_hint: str = ""
    key_findings: List[str] = field(default_factory=list)
    summary: str = ""
    soliloquy: bool = False
    hypothesis_results: List[Dict[str, Any]] = field(default_factory=list)
    assigned_hypothesis_id: str = ""
    lease_id: str = ""
    stop_reason: str = ""  # done | exhausted | blocked
    progress: str = ""     # where an exhausted run stopped + next step
    leads: List[Dict[str, Any]] = field(default_factory=list)
    facts: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PenetrationTaskGraph:
    nodes: Dict[str, TaskNode] = field(default_factory=dict)
    # host -> finished specialist runs on it, oldest first: 1 when the run
    # produced a positive result (proof, candidate, spawn, lead or positive
    # fact), 0 otherwise. Kills are not gain. Last _HOST_RUNS_KEPT per host.
    host_runs: Dict[str, List[int]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"nodes": {k: n.to_dict() for k, n in self.nodes.items()}}
        if self.host_runs:
            out["host_runs"] = {h: list(v) for h, v in self.host_runs.items()}
        return out

    def snapshot(self) -> Dict[str, List[Dict[str, Any]]]:
        buckets: Dict[str, List[Dict[str, Any]]] = {
            "ready": [],
            "running": [],
            "blocked": [],
            "retry": [],
            "proven": [],
            "killed": [],
            "pending": [],
        }
        for n in self.nodes.values():
            waiting_on = [
                self.nodes[dep_id].title
                for dep_id in n.depends_on
                if dep_id in self.nodes
                and self.nodes[dep_id].status not in (
                    _TERMINAL if n.source == "chain"
                    else _TERMINAL | {NODE_RUNNING, NODE_RETRY}
                )
            ]
            row = {
                "id": n.id,
                "title": n.title,
                "specialist": n.specialist,
                "status": n.status,
                "priority": n.priority,
                "depends_on": list(n.depends_on),
                "attempts": n.attempts,
                "evidence_ids": list(n.evidence_ids),
                "lease_id": n.lease_id,
                "lease_deadline": n.lease_deadline,
                "recovery_required": n.recovery_required,
                "blocked_reason": n.blocked_reason or (
                    "Waiting for prerequisite: " + ", ".join(waiting_on[:3])
                    if n.status == NODE_BLOCKED and waiting_on else ""
                ),
            }
            buckets.setdefault(n.status, []).append(row)
        return buckets


@dataclass(frozen=True)
class TaskLease:
    """Execution-owned assignment for one bounded hypothesis test."""

    id: str
    hypothesis_id: str
    specialist: str
    attempt: int
    started_at: float
    deadline: float

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def graph_from_dict(data: Optional[Dict[str, Any]]) -> PenetrationTaskGraph:
    if not data:
        return PenetrationTaskGraph()
    raw_nodes = data.get("nodes") if isinstance(data, dict) else None
    if not isinstance(raw_nodes, dict):
        return PenetrationTaskGraph()
    known = {f.name for f in fields(TaskNode)}
    nodes: Dict[str, TaskNode] = {}
    for nid, raw in raw_nodes.items():
        if not isinstance(raw, dict):
            continue
        filtered = {k: v for k, v in raw.items() if k in known}
        filtered.setdefault("id", str(nid))
        nodes[str(nid)] = TaskNode(**filtered)
    runs = data.get("host_runs") if isinstance(data.get("host_runs"), dict) else {}
    host_runs = {
        str(h): [1 if x else 0 for x in v][-_HOST_RUNS_KEPT:]
        for h, v in runs.items() if isinstance(v, list)
    }
    return PenetrationTaskGraph(nodes=nodes, host_runs=host_runs)


_HOST_RUNS_KEPT = 40


def node_host(target: str) -> str:
    text = str(target or "").strip().lower()
    if "://" in text:
        from urllib.parse import urlsplit

        try:
            return (urlsplit(text).netloc or "").lower()
        except ValueError:
            return ""
    return text.split("/", 1)[0]


def stagnation_runs() -> int:
    from app.core.config import settings

    try:
        return max(0, int(getattr(settings, "AGENT_HOST_STAGNATION_RUNS", 8) or 0))
    except (TypeError, ValueError):
        return 8


def stagnant_hosts(graph: PenetrationTaskGraph, runs: Optional[int] = None) -> Dict[str, int]:
    """host -> trailing zero-gain streak, for hosts at or past the threshold.

    After ARTEX's host zero-gain budget: a host whose last N finished
    specialist runs produced nothing positive is down-ranked (0 = off).
    """
    limit = stagnation_runs() if runs is None else runs
    if limit <= 0:
        return {}
    out = {}
    for host, flags in graph.host_runs.items():
        streak = 0
        for flag in reversed(flags):
            if flag:
                break
            streak += 1
        if streak >= limit:
            out[host] = streak
    return out


def _hyp_status_to_node(status: str) -> str:
    if status == "proven":
        return NODE_PROVEN
    if status == "killed":
        return NODE_KILLED
    if status == "in_progress":
        return NODE_RUNNING
    return NODE_PENDING


def sync_graph_from_brain(brain: Any) -> PenetrationTaskGraph:
    """Upsert nodes from hypotheses, apply default deps, recompute ready/blocked."""
    existing = graph_from_dict(getattr(brain, "task_graph", None) or {})
    try:
        # A card that only repeats a killed direction is closed before it is
        # scheduled (scoped_negatives.py, AGENT_KILLED_VARIANT_GUARD).
        from app.services.agent.scoped_negatives import suppress_killed_variants

        suppress_killed_variants(brain)
    except Exception:
        pass
    hyps = list(getattr(brain, "hypotheses", None) or [])
    by_id = {h.id: h for h in hyps}

    for h in hyps:
        node = existing.nodes.get(h.id)
        if node is None:
            node = TaskNode(
                id=h.id,
                title=h.title,
                specialist=h.specialist or "injection",
                methodology_id=getattr(h, "methodology_id", "") or "",
                priority=h.priority or "high",
                parent_finding=getattr(h, "parent_finding", "") or "",
                parent_hypothesis_id=getattr(h, "parent_hypothesis_id", "") or "",
                investigation_depth=int(getattr(h, "investigation_depth", 0) or 0),
                evidence=(h.evidence or "")[:500],
                source=getattr(h, "source", "") or "methodology",
                host=node_host(getattr(h, "target", "") or ""),
            )
            existing.nodes[h.id] = node
        else:
            node.title = h.title
            node.specialist = h.specialist or node.specialist
            node.methodology_id = getattr(h, "methodology_id", "") or node.methodology_id
            node.priority = h.priority or node.priority
            node.parent_finding = getattr(h, "parent_finding", "") or node.parent_finding
            node.parent_hypothesis_id = (
                getattr(h, "parent_hypothesis_id", "") or node.parent_hypothesis_id
            )
            node.investigation_depth = int(
                getattr(h, "investigation_depth", 0) or node.investigation_depth
            )
            if h.evidence:
                node.evidence = (h.evidence or "")[:500]
            node.source = getattr(h, "source", "") or node.source
            node.host = node_host(getattr(h, "target", "") or "") or node.host

        if h.status in ("proven", "killed"):
            node.status = _hyp_status_to_node(h.status)
        elif node.status in _TERMINAL:
            pass
        elif h.status == "in_progress" and node.status not in (NODE_RETRY, NODE_RUNNING):
            node.status = NODE_RUNNING

    # Drop nodes whose hypothesis disappeared (reset).
    live = set(by_id)
    for nid in list(existing.nodes):
        if nid not in live:
            del existing.nodes[nid]

    matrix = {row['hypothesis_id']: row for row in getattr(brain, 'authorization_matrix', [])}
    for node in existing.nodes.values():
        cell = matrix.get(node.id)
        if cell:
            node.blocked_reason = cell.get('reason', '') if cell.get('status') == 'blocked' else ''
    recover_interrupted_leases(existing)
    _apply_default_dependencies(existing, hyps)
    _recompute_readiness(existing)
    brain.task_graph = existing.to_dict()
    return existing


def _apply_default_dependencies(graph: PenetrationTaskGraph, hyps: Sequence[Any]) -> None:
    """Remove legacy coverage barriers while preserving other explicit edges."""
    title_index = {h.title.lower(): h.id for h in hyps}

    for h in hyps:
        node = graph.nodes.get(h.id)
        if not node:
            continue
        # Older snapshots contain a coverage -> every high-priority logic edge.
        # Clear only coverage edges; keep other explicit dependencies intact.
        coverage_node = (node.specialist in _COVERAGE_SPECIALISTS
                         or node.methodology_id in _COVERAGE_METHOD_IDS
                         or "coverage" in node.title.lower())
        deps: List[str] = [] if coverage_node else list(node.depends_on)

        parent = (getattr(h, "parent_finding", None) or "").strip()
        parent_id = (getattr(h, "parent_hypothesis_id", None) or "").strip()
        if parent_id and parent_id != h.id and parent_id not in deps:
            deps.append(parent_id)
        if parent:
            parent_id = title_index.get(parent.lower())
            if parent_id and parent_id != h.id and parent_id not in deps:
                deps.append(parent_id)

        node.depends_on = deps


def _deps_satisfied(graph: PenetrationTaskGraph, node: TaskNode) -> bool:
    for dep_id in node.depends_on:
        dep = graph.nodes.get(dep_id)
        if dep is None:
            continue
        # Chain cards need a terminal parent. Other explicit parent edges may
        # proceed after the parent has started, without waiting for a verdict.
        if node.source == "chain":
            if dep.status not in _TERMINAL:
                return False
        else:
            if dep.status not in _TERMINAL | {NODE_RUNNING, NODE_RETRY}:
                return False
    return True


def _recompute_readiness(graph: PenetrationTaskGraph) -> None:
    for node in graph.nodes.values():
        if node.recovery_required:
            node.status = NODE_BLOCKED
            node.blocked_reason = node.blocked_reason or (
                "Interrupted execution requires evidence reconciliation"
            )
            continue
        if node.blocked_reason:
            node.status = NODE_BLOCKED
            continue
        if node.status in _TERMINAL | {NODE_RUNNING}:
            continue
        if node.status == NODE_RETRY and node.attempts < node.max_attempts:
            node.status = NODE_READY
            continue
        if not _deps_satisfied(graph, node):
            node.status = NODE_BLOCKED
        elif node.status in (NODE_PENDING, NODE_BLOCKED, NODE_READY):
            node.status = NODE_READY


def ready_wave(
    graph: PenetrationTaskGraph,
    *,
    max_specialists: int = 6,
    include_app_mapper: bool = False,
    endgame: bool = False,
) -> List[str]:
    """Specialist names whose ready nodes can run in this swarm wave.

    With ``endgame`` only follow-through nodes count (see ``claim_next``), and
    neither the app mapper nor the coverage slot is added.
    """
    pri = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    ready_nodes = [
        n
        for n in graph.nodes.values()
        if n.status == NODE_READY and n.specialist not in _JUDGE_ROLES
        and (not endgame or is_follow_through(n))
    ]
    ready_nodes.sort(key=lambda n: (pri.get(n.priority, 9), n.attempts, n.title))

    selected: List[str] = []
    if endgame:
        for n in ready_nodes:
            if n.specialist and n.specialist not in selected:
                selected.append(n.specialist)
        return selected[:max_specialists]
    if include_app_mapper and "app_mapper" not in selected:
        selected.append("app_mapper")
    # Reserve one wave slot for mapped scanner coverage. Otherwise a large
    # high-priority logic queue can starve this medium-priority lane even after
    # its blanket dependency barrier is removed.
    coverage = next((n.specialist for n in ready_nodes
                     if n.specialist in _COVERAGE_SPECIALISTS
                     or n.methodology_id in _COVERAGE_METHOD_IDS), None)
    if coverage and coverage not in selected and len(selected) < max_specialists:
        selected.append(coverage)
    for n in ready_nodes:
        if n.specialist and n.specialist not in selected:
            selected.append(n.specialist)
        if len(selected) >= max_specialists:
            break
    return selected[:max_specialists]


def claim_task_leases(
    graph: PenetrationTaskGraph,
    specialists: Iterable[str],
    *,
    lease_seconds: int = 3600,
    now: Optional[float] = None,
    endgame: bool = False,
) -> Dict[str, TaskLease]:
    """Lease one ready hypothesis per specialist for the next executor wave.

    With ``endgame`` only follow-through nodes are leased.
    """
    current = time.time() if now is None else float(now)
    wanted = list(dict.fromkeys(str(name) for name in specialists if name))
    pri = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    leases: Dict[str, TaskLease] = {}
    for specialist in wanted:
        candidates = [
            node
            for node in graph.nodes.values()
            if node.specialist == specialist
            and node.status == NODE_READY
            and not node.recovery_required
            and not node.lease_id
            and (not endgame or is_follow_through(node))
        ]
        candidates.sort(
            key=lambda node: (
                pri.get(node.priority, 9),
                node.attempts,
                node.title,
                node.id,
            )
        )
        if not candidates:
            continue
        leases[specialist] = _lease_node(
            candidates[0], specialist, now=current, lease_seconds=lease_seconds,
        )
    return leases


def _lease_node(
    node: TaskNode,
    owner: str,
    *,
    now: float,
    lease_seconds: int,
) -> TaskLease:
    """Move one ready node to running under a fresh lease. Consumes an attempt."""
    node.status = NODE_RUNNING
    node.attempts += 1
    node.lease_id = uuid.uuid4().hex
    node.lease_owner = owner
    node.lease_started_at = now
    node.lease_deadline = now + max(60, int(lease_seconds))
    return TaskLease(
        id=node.lease_id,
        hypothesis_id=node.id,
        specialist=node.specialist,
        attempt=node.attempts,
        started_at=node.lease_started_at,
        deadline=node.lease_deadline,
    )


def _is_coverage(node: TaskNode) -> bool:
    return (node.specialist in _COVERAGE_SPECIALISTS
            or node.methodology_id in _COVERAGE_METHOD_IDS)


def _route_key(node: TaskNode) -> str:
    """The attack route a node belongs to: its finding, else its methodology."""
    return node.parent_finding or node.methodology_id or ""


def is_follow_through(node: TaskNode) -> bool:
    """Work that drives an evidenced route, rather than opening a new one."""
    return bool(
        node.parent_finding
        or node.source in ("chain", "finding")
        or node.investigation_depth > 0
    )


def claim_next(
    graph: PenetrationTaskGraph,
    *,
    busy_specialists: Iterable[str] = (),
    lease_seconds: int = 3600,
    now: Optional[float] = None,
    endgame: bool = False,
) -> Optional[TaskLease]:
    """Lease the single best ready node for a free worker, or ``None``.

    The continuous worker pool calls this whenever a worker is free, instead of
    leasing a whole wave at once. Rules:

    * Judge roles never run from the queue; they verify, they don't hunt.
    * A specialist runs at most one node at a time. Specialists with a running
      lease in the graph, plus ``busy_specialists`` from the caller, are
      skipped, so two workers never share one specialist's tools or context.
    * Coverage keeps a reserved slot, as in ``ready_wave``: while no coverage
      node is running, a ready coverage node goes first, so a large
      high-priority logic backlog cannot starve it.
    * Otherwise: priority, then route diversity, then fewest attempts, then
      title and id. Route diversity (after ARTEX's planner rule): a node on the
      same methodology route as a running node waits behind one on a different
      route, so a wave tries different mechanisms before piling onto one. A
      node that follows up a finding is exempt: once a route has evidence,
      going deep on it is the point.
    * Host stagnation: a node on a host whose last
      ``AGENT_HOST_STAGNATION_RUNS`` (8) finished runs produced nothing
      positive goes behind nodes on other hosts, whatever its priority
      (follow-through nodes exempt).
    * ``endgame`` (little time or spend left): only follow-through nodes are
      leased (a finding's follow-ups, chain and finding-spawned cards, deeper
      investigation); broad exploration waits, and with none ready this
      returns ``None``.

    This function does not await, so under asyncio a check-and-lease cannot be
    interleaved with another worker's claim. Callers on threads must hold a lock.
    """
    current = time.time() if now is None else float(now)
    busy = {str(name) for name in busy_specialists if name}
    busy |= {
        node.specialist for node in graph.nodes.values()
        if node.status == NODE_RUNNING and node.lease_id
    }
    candidates = [
        node for node in graph.nodes.values()
        if node.status == NODE_READY
        and node.specialist
        and node.specialist not in _JUDGE_ROLES
        and node.specialist not in busy
        and not node.recovery_required
        and not node.lease_id
    ]
    if endgame:
        candidates = [node for node in candidates if is_follow_through(node)]
    if not candidates:
        return None
    pri = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    running = [
        node for node in graph.nodes.values()
        if node.status == NODE_RUNNING and node.lease_id
    ]
    coverage_running = any(_is_coverage(node) for node in running)
    running_routes = {_route_key(node) for node in running} - {""}

    def crowded(node: TaskNode) -> int:
        if node.parent_finding:
            return 0
        return 1 if _route_key(node) in running_routes else 0

    stagnant = stagnant_hosts(graph)

    def stale(node: TaskNode) -> int:
        # A host whose recent runs produced nothing waits behind fresh hosts;
        # follow-through work on it is exempt.
        return 1 if node.host in stagnant and not is_follow_through(node) else 0

    candidates.sort(key=lambda node: (
        0 if (not endgame and not coverage_running and _is_coverage(node)) else 1,
        stale(node),
        pri.get(node.priority, 9),
        crowded(node),
        node.attempts,
        node.title,
        node.id,
    ))
    node = candidates[0]
    return _lease_node(
        node, node.specialist, now=current, lease_seconds=lease_seconds,
    )


def release_unstarted_lease(graph: PenetrationTaskGraph, lease_id: str) -> bool:
    """Give back a lease whose specialist never started (e.g. pool shutdown).

    The node returns to ready and the attempt is refunded. Use this only when
    no tool ran under the lease; once execution has started, close the lease
    through ``apply_executor_summary`` so side effects stay reconciled.
    Returns False when no running node holds ``lease_id``.
    """
    if not lease_id:
        return False
    for node in graph.nodes.values():
        if node.lease_id == lease_id and node.status == NODE_RUNNING:
            _release_lease(node)
            node.attempts = max(0, node.attempts - 1)
            node.status = NODE_READY
            _recompute_readiness(graph)
            return True
    return False


def recover_interrupted_leases(
    graph: PenetrationTaskGraph,
    *,
    now: Optional[float] = None,
) -> List[str]:
    """Quarantine expired work; an unknown side effect must not be replayed."""
    current = time.time() if now is None else float(now)
    recovered: List[str] = []
    for node in graph.nodes.values():
        if (
            node.status == NODE_RUNNING
            and node.lease_id
            and node.lease_deadline
            and node.lease_deadline <= current
        ):
            node.status = NODE_BLOCKED
            node.recovery_required = True
            node.blocked_reason = (
                "Interrupted execution may have produced a side effect; "
                "reconcile its evidence before retrying"
            )
            node.last_failure = "execution lease expired before a receipt was recorded"
            recovered.append(node.id)
    return recovered


def _release_lease(node: TaskNode) -> None:
    node.lease_id = ""
    node.lease_owner = ""
    node.lease_started_at = 0.0
    node.lease_deadline = 0.0


def mark_running(graph: PenetrationTaskGraph, specialists: Iterable[str]) -> None:
    wanted = set(specialists)
    for node in graph.nodes.values():
        if node.specialist in wanted and node.status == NODE_READY:
            node.status = NODE_RUNNING
            node.attempts += 1


def parse_executor_summary(report: Any) -> ExecutorSummary:
    """Build the contract from a SpecialistReport (LLM done-payload + tool log)."""
    specialist = str(getattr(report, "specialist", "") or "")
    tool_calls = list(getattr(report, "tool_calls", None) or [])
    tools_run = []
    for t in tool_calls:
        name = getattr(t, "tool", None) or (t.get("tool") if isinstance(t, dict) else None)
        if name and name not in tools_run:
            tools_run.append(str(name))

    verdict = str(getattr(report, "verdict", "") or "").strip().lower()
    if verdict not in VALID_VERDICTS:
        verdict = "inconclusive"
    hyp_ids = [str(x) for x in (getattr(report, "hypothesis_ids", None) or []) if x]
    spawn = [str(x).strip() for x in (getattr(report, "spawn", None) or []) if str(x).strip()]
    evidence = str(getattr(report, "evidence", "") or "")[:2000]
    rewrite_hint = str(getattr(report, "rewrite_hint", "") or "")[:500]
    findings = [str(x) for x in (getattr(report, "key_findings", None) or [])][:20]
    summary = str(getattr(report, "summary", "") or "")[:2000]
    soliloquy = not tool_calls and bool(summary) and not getattr(report, "error", None)

    if soliloquy and verdict in ("proven", "killed"):
        # EnIGMA: imagined success without tools is not a verdict.
        verdict = "retry"
        rewrite_hint = rewrite_hint or "soliloquy: no tool calls — do not invent output"

    assigned_hypothesis = str(getattr(report, "assigned_hypothesis_id", "") or "")
    assigned_cell = str(getattr(report, "coverage_cell_id", "") or "")
    assigned_cell_lease = str(getattr(report, "coverage_lease_id", "") or "")
    backed_results = []
    for row in (getattr(report, "hypothesis_results", None) or []):
        if not isinstance(row, dict) or not row.get("evidence_ids"):
            continue
        hypothesis_id = row.get("hypothesis_id")
        direct_ids = {i for call in tool_calls
                      if getattr(call, "success", False)
                      and getattr(call, "args", {}).get("hypothesis_id") == hypothesis_id
                      for i in getattr(call, "evidence_ids", [])}
        scoped_ids = {i for call in tool_calls
                      if getattr(call, "success", False)
                      and getattr(call, "tool", "") == "scoped_input_probe_assigned"
                      and assigned_hypothesis == hypothesis_id
                      and assigned_cell and assigned_cell_lease
                      and getattr(call, "args", {}).get("coverage_cell_id") == assigned_cell
                      and getattr(call, "args", {}).get("coverage_lease_id") == assigned_cell_lease
                      for i in getattr(call, "evidence_ids", [])}
        if set(row["evidence_ids"]).issubset(direct_ids | scoped_ids):
            backed = dict(row)
            if backed.get("verdict") == "killed" and scoped_ids and not direct_ids:
                # One scoped probe only covers its chosen technique. Preserve
                # the receipt without declaring the whole hypothesis clean.
                backed["verdict"] = "inconclusive"
            backed_results.append(backed)

    return ExecutorSummary(
        specialist=specialist,
        hypothesis_ids=hyp_ids,
        verdict=verdict,
        evidence=evidence or summary[:500],
        tools_run=tools_run,
        spawn=spawn,
        rewrite_hint=rewrite_hint,
        key_findings=findings,
        summary=summary,
        soliloquy=soliloquy,
        hypothesis_results=backed_results,
        assigned_hypothesis_id=str(
            getattr(report, "assigned_hypothesis_id", "") or ""
        ),
        lease_id=str(getattr(report, "lease_id", "") or ""),
        stop_reason=str(getattr(report, "stop_reason", "") or ""),
        progress=str(getattr(report, "progress", "") or "")[:800],
        leads=[dict(x) for x in (getattr(report, "leads", None) or []) if isinstance(x, dict)][:5],
        facts=[dict(x) for x in (getattr(report, "facts", None) or []) if isinstance(x, dict)][:8],
    )


# Tools that read or write notes rather than test the target.
_BOOKKEEPING_TOOLS = frozenset({
    "save_note", "search_memory", "store_memory", "read_evidence", "search_evidence",
    "update_hypothesis", "get_engagement_brain", "list_test_identities",
    "list_captured_requests", "lookup_methodology_procedure", "validate_finding",
    "submit_finding_candidate", "record_surface_coverage", "search_peer_traces",
})


def recheck_weak_negatives_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_RECHECK_WEAK_NEGATIVES", False))


def weak_negative_reason(result: Dict[str, Any], summary: "ExecutorSummary") -> str:
    """Why a killed verdict is too thin to close the hypothesis, or ""."""
    evidence_ids = {str(i) for i in result.get("evidence_ids") or [] if i}
    techniques = {t for t in (summary.tools_run or []) if t and t not in _BOOKKEEPING_TOOLS}
    if len(evidence_ids) < 2:
        return f"only {len(evidence_ids)} evidence receipt"
    if len(techniques) < 2:
        return f"only one testing tool ({', '.join(sorted(techniques)) or 'none'})"
    return ""


def recheck_instruction(reason: str, summary: "ExecutorSummary") -> str:
    used = ", ".join(t for t in dict.fromkeys(summary.tools_run or [])
                     if t not in _BOOKKEEPING_TOOLS)[:200] or "unknown"
    return (
        f"RE-CHECK (single attempt): a previous run killed this with {reason}; it used "
        f"{used}. Re-test with a different technique or tool than those (another "
        "encoding, content type, HTTP method, blind/timing or out-of-band variant, "
        "or a second injection context) and cite at least two evidence IDs. Kill it "
        "only if the different technique is also clean."
    )


def _append_recheck_to_hypothesis(brain: Any, hypothesis_id: str, note: str) -> None:
    for hypothesis in getattr(brain, "hypotheses", None) or []:
        if getattr(hypothesis, "id", "") == hypothesis_id:
            current = str(getattr(hypothesis, "test", "") or "")
            if "RE-CHECK (single attempt)" not in current:
                hypothesis.test = f"{current}\n{note}".strip()[:2000]
            return


def apply_executor_summary(
    graph: PenetrationTaskGraph,
    brain: Any,
    summary: ExecutorSummary,
) -> List[str]:
    """Fold a specialist contract into the graph + hypothesis cards. Returns spawn names."""
    from app.services.agent.engagement_brain import update_hypothesis

    # A lane-level summary cannot prove or kill multiple unrelated tests.
    rows = {r.get("hypothesis_id"): r for r in summary.hypothesis_results
            if isinstance(r, dict) and r.get("hypothesis_id")}
    ran_hosts: List[str] = []
    for node in graph.nodes.values():
        if node.specialist != summary.specialist or node.status in _TERMINAL:
            continue
        if summary.assigned_hypothesis_id and node.id != summary.assigned_hypothesis_id:
            continue
        if summary.lease_id:
            if node.lease_id != summary.lease_id or node.status != NODE_RUNNING:
                continue
        if node.host and node.host not in ran_hosts and (node.status == NODE_RUNNING or rows.get(node.id)):
            ran_hosts.append(node.host)
        result = rows.get(node.id)
        if not result:
            if node.status == NODE_RUNNING:
                if summary.rewrite_hint.startswith("environment:"):
                    # A retry would hit the same missing tool, key or proxy:
                    # hold the node until the operator fixes it.
                    node.status = NODE_BLOCKED
                    node.blocked_reason = summary.rewrite_hint[:300]
                    node.last_failure = summary.summary[:500]
                elif summary.rewrite_hint == "execution_timeout":
                    node.status = NODE_BLOCKED
                    node.recovery_required = True
                    node.blocked_reason = (
                        "Specialist execution ended without a complete receipt; "
                        "reconcile tool effects before retrying"
                    )
                    node.last_failure = summary.summary[:500]
                else:
                    node.status = NODE_RETRY
                    node.last_failure = (
                        f"Budget exhausted before a result; progress: {summary.progress}"[:500]
                        if summary.stop_reason == "exhausted" and summary.progress
                        else "No evidence-backed result for this hypothesis"
                    )
                _release_lease(node)
            continue
        verdict = result.get("verdict")
        evidence = str(result.get("evidence") or "")[:2000]
        close_kwargs: Dict[str, Any] = {}
        node.evidence_ids = [str(item) for item in result.get("evidence_ids", [])][:50]
        weak_reason = (
            weak_negative_reason(result, summary)
            if verdict == "killed" and recheck_weak_negatives_enabled() else ""
        )
        if (weak_reason and not node.rechecked and node.attempts < node.max_attempts
                and result.get("evidence_ids") and evidence):
            # One technique or one receipt is an observation, not a proof of
            # absence. Send it back once for a different technique.
            node.status, hyp_status = NODE_RETRY, "in_progress"
            node.rechecked = True
            node.last_failure = f"Weak negative sent for re-check: {weak_reason}"[:500]
            node.rewritten_test = recheck_instruction(weak_reason, summary)
            _append_recheck_to_hypothesis(brain, node.id, node.rewritten_test)
        elif verdict == "killed" and result.get("evidence_ids") and evidence:
            node.status, hyp_status = NODE_KILLED, "killed"
            close_kwargs = {
                "close_reason": result.get("close_reason"),
                "observation_scope": result.get("observation_scope"),
            }
        elif verdict == "blocked":
            node.status, hyp_status = NODE_BLOCKED, "open"
        else:
            # Discovery/proven claims wait for independent verification.
            node.status, hyp_status = NODE_RETRY, "in_progress"
        node.evidence = evidence
        _release_lease(node)
        update_hypothesis(brain, node.id, status=hyp_status, evidence=evidence, **close_kwargs)

    if ran_hosts:
        gain = 1 if summary_has_gain(summary) else 0
        for host in ran_hosts:
            flags = graph.host_runs.setdefault(host, [])
            flags.append(gain)
            del flags[:-_HOST_RUNS_KEPT]
    _recompute_readiness(graph)
    brain.task_graph = graph.to_dict()
    return list(summary.spawn or [])


def summary_has_gain(summary: ExecutorSummary) -> bool:
    """A positive result: proof claim, spawn, lead, key finding or positive fact."""
    if summary.verdict == "proven" or summary.spawn or summary.leads or summary.key_findings:
        return True
    if any(r.get("verdict") == "proven" for r in summary.hypothesis_results if isinstance(r, dict)):
        return True
    return any(isinstance(f, dict) and not f.get("negative") and f.get("confidence") == "observed"
               for f in summary.facts)


def wave_changes(
    summaries: List[ExecutorSummary],
    *,
    candidates_lifted: int = 0,
    spawned: Optional[List[str]] = None,
    rewrites: Optional[List[str]] = None,
    leads_recorded: int = 0,
    limit: int = 12,
) -> Dict[str, Any]:
    """One line per specialist of what this wave changed, for the planner.

    The planner should react to the delta first; full reports stay available
    in the larger fields when the tool output has room for them.
    """
    rows = []
    for s in summaries[:limit]:
        row: Dict[str, Any] = {
            "specialist": s.specialist,
            "verdict": s.verdict,
            "stop_reason": s.stop_reason or "done",
        }
        if s.hypothesis_ids:
            row["hypothesis_ids"] = s.hypothesis_ids[:4]
        if s.stop_reason == "exhausted" and s.progress:
            row["progress"] = s.progress[:300]
        elif s.summary:
            row["result"] = s.summary[:200]
        if s.facts:
            row["facts"] = [
                f"[{f.get('confidence', 'inferred')}/{f.get('source', 'inference')}] "
                f"{str(f.get('summary', ''))[:160]}"
                for f in s.facts[:3]
            ]
        if s.rewrite_hint.startswith("environment:"):
            row["environment"] = s.rewrite_hint[:200]
        if s.leads:
            row["leads"] = [
                f"{lead.get('method', 'GET')} {lead.get('url', '')[:160]} — {lead.get('why', '')[:120]}"
                for lead in s.leads[:3]
            ]
        rows.append(row)
    counts: Dict[str, int] = {}
    for s in summaries:
        key = s.stop_reason or "done"
        counts[key] = counts.get(key, 0) + 1
    return {
        "specialists": rows,
        "stop_reasons": counts,
        "candidates_lifted": int(candidates_lifted or 0),
        "spawned": list(spawned or [])[:8],
        "retried": list(rewrites or [])[:8],
        "leads_recorded": int(leads_recorded or 0),
    }


def format_graph_for_scheduler(
    graph: PenetrationTaskGraph,
    *,
    limit: int = 8,
    omit_settled_ids: Optional[Iterable[str]] = None,
) -> str:
    """Compact PTG view for Joshua — summaries only, no scan dumps.

    ``omit_settled_ids``: killed nodes already summarised by a cold-graph
    digest (cold_graph.py); their titles are left out of the killed list.
    Counts are unchanged.
    """
    snap = graph.snapshot()
    omit = set(omit_settled_ids or ())
    lines = [
        "PENETRATION TASK GRAPH (schedule this; do not hunt it yourself):",
        f"  ready={len(snap['ready'])} running={len(snap['running'])} "
        f"blocked={len(snap['blocked'])} retry={len(snap['retry'])} "
        f"proven={len(snap['proven'])} killed={len(snap['killed'])}",
    ]
    stale = stagnant_hosts(graph)
    if stale:
        lines.append("  stagnant hosts (last runs found nothing new; pivot to another surface, "
                     "chain from a capability, or close): " + ", ".join(
                         f"{h} ({n} runs)" for h, n in sorted(stale.items())[:5]))
    for label in ("ready", "retry", "blocked", "running"):
        rows = snap.get(label) or []
        if not rows:
            continue
        lines.append(f"  {label}:")
        for row in rows[:limit]:
            deps = ",".join(row.get("depends_on") or []) or "—"
            lines.append(
                f"    - [{row['priority']}] {row['specialist']} id={row['id']} "
                f"attempts={row.get('attempts', 0)} deps={deps} | {row['title']}"
            )
            if row.get("recovery_required"):
                lines.append(f"      recovery: {row.get('blocked_reason')}")
    proven = snap.get("proven") or []
    killed = snap.get("killed") or []
    if proven:
        lines.append("  proven: " + "; ".join(r["title"] for r in proven[:6]))
    shown_killed = [r for r in killed if r.get("id") not in omit] if omit else killed
    if shown_killed:
        lines.append("  killed: " + "; ".join(r["title"] for r in shown_killed[:6]))
    if len(shown_killed) < len(killed):
        lines.append(f"  killed in digests: {len(killed) - len(shown_killed)}")
    lines.append(
        "Next: fireteam_dispatch(specialists='auto') for ready nodes; "
        "queue_finding_followups on proven; coverage only when unblocked."
    )
    return "\n".join(lines)


def compact_scheduler_mission(mission: str, *, ready_count: int, target: str = "") -> str:
    """Strip map/brain dumps so executors get a fresh, small context window."""
    head = (mission or "").split("CAPABILITY MAP")[0].split("ENGAGEMENT BRAIN")[0].strip()
    head = head[:900]
    tgt = f" Target: {target}." if target else ""
    return (
        f"{head}{tgt}\n\n"
        f"You are a short-lived executor ({ready_count} ready this wave). "
        "Obey your OPERATION DIRECTIVE only. Return the summary contract. "
        "Do not request the full scan dump or spawn fireteams."
    )


def format_executor_slice(
    brain: Any, specialist: str, *, hypothesis_id: str = ""
) -> str:
    """Specialist-scoped brain slice — matching cards, creds, failed approaches."""
    hyps = [
        h
        for h in (getattr(brain, "hypotheses", None) or [])
        if getattr(h, "specialist", None) == specialist
        and h.status in _OPEN_HYP
        and (not hypothesis_id or h.id == hypothesis_id)
    ]
    lines = [f"EXECUTOR SLICE — {specialist} ({len(hyps)} open cards)"]
    for h in hyps[:4]:
        mid = f" method={h.methodology_id}" if getattr(h, "methodology_id", "") else ""
        lines.append(f"  - id={h.id}{mid} [{h.priority}] {h.title}")
        lines.append(f"      test: {h.test}")
        lines.append(f"      pass: {h.pass_criteria} | kill: {h.kill_criteria}")
        if h.evidence:
            lines.append(f"      evidence: {h.evidence[:240]}")
    creds = list(getattr(brain, "credentials", None) or [])
    if creds:
        lines.append("Credentials (redacted; reuse if your lane needs a session):")
        for c in creds[:4]:
            view = c.redacted() if hasattr(c, "redacted") else {}
            lines.append(
                f"  - {view.get('username', '?')}:{view.get('secret', '')} "
                f"({view.get('secret_type', '')})"
            )
    approaches = [
        a
        for a in (getattr(brain, "approaches", None) or [])
        if specialist.replace("_", " ") in f"{getattr(a, 'technique', '')} {getattr(a, 'target', '')}".lower()
        or getattr(a, "result", "") == "failed"
    ]
    if approaches:
        lines.append("Failed approaches (do not repeat):")
        for a in approaches[-5:]:
            lines.append(f"  - {a.technique} @ {a.target or '?'} → {a.result}")
    return "\n".join(lines)


def persist_graph(brain: Any, graph: PenetrationTaskGraph) -> None:
    _recompute_readiness(graph)
    brain.task_graph = graph.to_dict()
