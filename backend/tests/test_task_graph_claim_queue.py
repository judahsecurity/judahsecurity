"""Continuous claim queue on the Penetration Task Graph (claim_next)."""

import asyncio

from app.services.agent.engagement_brain import EngagementBrain
from app.services.agent.penetration_task_graph import (
    NODE_KILLED,
    NODE_READY,
    NODE_RUNNING,
    ExecutorSummary,
    PenetrationTaskGraph,
    TaskNode,
    apply_executor_summary,
    claim_next,
    claim_task_leases,
    recover_interrupted_leases,
    release_unstarted_lease,
)


def _graph(*nodes: TaskNode) -> PenetrationTaskGraph:
    return PenetrationTaskGraph(nodes={n.id: n for n in nodes})


def _node(nid, specialist, priority="high", **kw) -> TaskNode:
    return TaskNode(id=nid, title=nid, specialist=specialist,
                    priority=priority, status=NODE_READY, **kw)


def test_claims_highest_priority_ready_node():
    graph = _graph(
        _node("low", "idor_hunter", "low"),
        _node("crit", "sqli_hunter", "critical"),
        _node("high", "xss_hunter", "high"),
    )
    lease = claim_next(graph, now=100)
    assert lease.hypothesis_id == "crit"
    assert lease.specialist == "sqli_hunter"
    assert lease.attempt == 1
    node = graph.nodes["crit"]
    assert node.status == NODE_RUNNING and node.lease_id == lease.id
    assert node.lease_owner == "sqli_hunter"


def test_empty_queue_returns_none():
    assert claim_next(_graph(), now=100) is None
    graph = _graph(_node("a", "sqli_hunter"))
    claim_next(graph, now=100)
    assert claim_next(graph, now=100) is None


def test_two_workers_never_claim_the_same_node():
    graph = _graph(*[_node(f"n{i}", f"spec{i}") for i in range(5)])
    leases = [claim_next(graph, now=100) for _ in range(5)]
    ids = [lease.hypothesis_id for lease in leases]
    assert len(set(ids)) == 5
    assert claim_next(graph, now=100) is None


def test_concurrent_asyncio_claims_are_distinct():
    graph = _graph(*[_node(f"n{i}", f"spec{i}") for i in range(20)])

    async def worker(claimed):
        while (lease := claim_next(graph, now=100)) is not None:
            claimed.append(lease.hypothesis_id)
            await asyncio.sleep(0)

    async def run():
        claimed = []
        await asyncio.gather(*(worker(claimed) for _ in range(6)))
        return claimed

    claimed = asyncio.run(run())
    assert sorted(claimed) == sorted(graph.nodes)


def test_one_running_node_per_specialist():
    graph = _graph(
        _node("a1", "sqli_hunter", "critical"),
        _node("a2", "sqli_hunter", "critical"),
        _node("b1", "xss_hunter", "low"),
    )
    first = claim_next(graph, now=100)
    second = claim_next(graph, now=100)
    assert first.specialist == "sqli_hunter"
    assert second.specialist == "xss_hunter"
    assert claim_next(graph, now=100) is None
    assert graph.nodes["a2"].status == NODE_READY


def test_caller_busy_specialists_are_skipped():
    graph = _graph(_node("a", "sqli_hunter", "critical"), _node("b", "xss_hunter", "low"))
    lease = claim_next(graph, busy_specialists=["sqli_hunter"], now=100)
    assert lease.hypothesis_id == "b"


def test_judges_and_quarantined_nodes_are_not_claimed():
    graph = _graph(
        _node("judge", "independent_verifier", "critical"),
        _node("quarantined", "sqli_hunter", "critical", recovery_required=True),
    )
    assert claim_next(graph, now=100) is None


def test_coverage_keeps_a_reserved_slot():
    graph = _graph(
        _node("logic1", "idor_hunter", "critical"),
        _node("logic2", "bola_hunter", "critical"),
        _node("cov", "coverage", "medium"),
        _node("cov2", "nuclei_runner", "medium", methodology_id="coverage_known_vulns"),
    )
    first = claim_next(graph, now=100)
    assert first.hypothesis_id == "cov"
    # With one coverage node running, priority decides again.
    second = claim_next(graph, now=100)
    assert second.hypothesis_id in {"logic1", "logic2"}


def test_release_unstarted_lease_refunds_the_attempt():
    graph = _graph(_node("a", "sqli_hunter"))
    lease = claim_next(graph, now=100)
    assert release_unstarted_lease(graph, lease.id) is True
    node = graph.nodes["a"]
    assert node.status == NODE_READY
    assert node.attempts == 0
    assert not node.lease_id
    assert release_unstarted_lease(graph, lease.id) is False
    assert release_unstarted_lease(graph, "") is False
    again = claim_next(graph, now=200)
    assert again.hypothesis_id == "a" and again.id != lease.id


def test_summary_closes_lease_and_frees_specialist():
    graph = _graph(
        _node("a1", "sqli_hunter", "critical"),
        _node("a2", "sqli_hunter", "high"),
    )
    lease = claim_next(graph, now=100)
    assert claim_next(graph, now=100) is None
    apply_executor_summary(graph, EngagementBrain(), ExecutorSummary(
        specialist="sqli_hunter",
        assigned_hypothesis_id=lease.hypothesis_id,
        lease_id=lease.id,
        # A strong negative (two receipts, two techniques) closes the node with
        # AGENT_RECHECK_WEAK_NEGATIVES (ARTEX profile) on; a weak one is re-queued.
        tools_run=["replay_http_request", "compare_requests"],
        hypothesis_results=[{
            "hypothesis_id": lease.hypothesis_id,
            "verdict": "killed",
            "evidence_ids": ["ev-1", "ev-2"],
            "evidence": "parameter is bound server-side",
        }],
    ))
    assert graph.nodes["a1"].status == NODE_KILLED
    assert not graph.nodes["a1"].lease_id
    nxt = claim_next(graph, now=101)
    assert nxt.hypothesis_id == "a2"


def test_expired_claim_is_quarantined_not_replayed():
    graph = _graph(_node("a", "sqli_hunter"))
    lease = claim_next(graph, lease_seconds=60, now=100)
    assert recover_interrupted_leases(graph, now=161) == ["a"]
    assert graph.nodes["a"].recovery_required is True
    assert claim_next(graph, now=200) is None
    # A late release cannot resurrect quarantined work.
    assert release_unstarted_lease(graph, lease.id) is False


def test_wave_claim_still_works_after_refactor():
    graph = _graph(_node("a", "sqli_hunter"), _node("b", "xss_hunter"))
    leases = claim_task_leases(graph, ["sqli_hunter", "xss_hunter"], now=100)
    assert {l.hypothesis_id for l in leases.values()} == {"a", "b"}
    assert all(graph.nodes[n].lease_owner == graph.nodes[n].specialist for n in "ab")
