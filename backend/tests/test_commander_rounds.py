"""Phase 7a: route diversity, endgame, quiet-mode waits and round deltas."""
import time
import types

import pytest

from app.services.agent import layered_budget
from app.services.agent.penetration_task_graph import (
    NODE_READY,
    NODE_RUNNING,
    PenetrationTaskGraph,
    TaskNode,
    claim_next,
    claim_task_leases,
    is_follow_through,
    ready_wave,
)
from app.services.agent.round_delta import format_round_delta, round_marks


def _graph(*nodes):
    return PenetrationTaskGraph(nodes={n.id: n for n in nodes})


def _running(node_id, specialist, methodology):
    return TaskNode(id=node_id, title=node_id, specialist=specialist,
                    methodology_id=methodology, status=NODE_RUNNING, lease_id="L-" + node_id)


# --- route diversity -----------------------------------------------------

def test_claim_prefers_a_route_not_already_running():
    graph = _graph(
        _running("r1", "sqli", "m_injection"),
        TaskNode(id="a", title="a", specialist="nosql", methodology_id="m_injection",
                 status=NODE_READY),
        TaskNode(id="b", title="b", specialist="idor", methodology_id="m_authz",
                 status=NODE_READY),
    )
    assert claim_next(graph).hypothesis_id == "b"


def test_route_with_a_finding_is_not_penalised():
    graph = _graph(
        _running("r1", "sqli", "m_injection"),
        TaskNode(id="a", title="a", specialist="nosql", methodology_id="m_injection",
                 parent_finding="F1", status=NODE_READY),
        TaskNode(id="b", title="b", specialist="idor", methodology_id="m_authz",
                 status=NODE_READY),
    )
    # Both uncrowded now; title order decides.
    assert claim_next(graph).hypothesis_id == "a"


def test_priority_still_beats_diversity():
    graph = _graph(
        _running("r1", "sqli", "m_injection"),
        TaskNode(id="a", title="a", specialist="nosql", methodology_id="m_injection",
                 priority="critical", status=NODE_READY),
        TaskNode(id="b", title="b", specialist="idor", methodology_id="m_authz",
                 priority="medium", status=NODE_READY),
    )
    assert claim_next(graph).hypothesis_id == "a"


# --- endgame ---------------------------------------------------------------

def test_follow_through_predicate():
    assert is_follow_through(TaskNode(id="x", title="x", specialist="s", parent_finding="F"))
    assert is_follow_through(TaskNode(id="x", title="x", specialist="s", source="chain"))
    assert is_follow_through(TaskNode(id="x", title="x", specialist="s", investigation_depth=1))
    assert not is_follow_through(TaskNode(id="x", title="x", specialist="s"))


def test_endgame_leases_only_follow_through_work():
    explore = TaskNode(id="e", title="e", specialist="xss", status=NODE_READY, priority="critical")
    follow = TaskNode(id="f", title="f", specialist="idor", status=NODE_READY,
                      priority="low", parent_finding="F1")
    graph = _graph(explore, follow)
    assert claim_next(graph, endgame=True).hypothesis_id == "f"
    assert claim_next(_graph(TaskNode(id="e", title="e", specialist="xss", status=NODE_READY)),
                      endgame=True) is None
    fresh = [TaskNode(id="e", title="e", specialist="xss", status=NODE_READY),
             TaskNode(id="f", title="f", specialist="idor", status=NODE_READY, parent_finding="F1")]
    assert ready_wave(_graph(*fresh), endgame=True) == ["idor"]
    leases = claim_task_leases(_graph(
        TaskNode(id="e2", title="a", specialist="idor", status=NODE_READY),
        TaskNode(id="f2", title="b", specialist="idor", status=NODE_READY, source="chain"),
    ), ["idor"], endgame=True)
    assert leases["idor"].hypothesis_id == "f2"


def test_endgame_reason_from_spend_and_time(monkeypatch):
    token = layered_budget.current_parent_budget.set(
        layered_budget.ParentBudget(cap_usd=20.0, remaining_usd=4.0))
    try:
        assert layered_budget.endgame_reason().startswith("spend")
    finally:
        layered_budget.current_parent_budget.reset(token)

    start = 1000.0
    token = layered_budget.current_turn_window.set((start, start + 100.0))
    try:
        assert layered_budget.endgame_reason(now=start + 50) == ""
        assert layered_budget.endgame_reason(now=start + 80).startswith("time")
        from app.core.config import settings

        monkeypatch.setattr(settings, "AGENT_ENDGAME_FRACTION", 0.0)
        assert layered_budget.endgame_reason(now=start + 99) == ""
    finally:
        layered_budget.current_turn_window.reset(token)


# --- quiet mode --------------------------------------------------------------

def _stub_orchestrator():
    from app.services.agent.orchestrator import AgentOrchestrator

    orch = AgentOrchestrator.__new__(AgentOrchestrator)
    return orch


def test_quiet_wait_targets_a_running_background_execution(monkeypatch):
    from app.services.agent import tool_executions
    from app.services.agent.action_ledger import active_run_id

    execution = types.SimpleNamespace(id="exec-1", backgrounded=True, status="running",
                                      done=False, read=False)
    monkeypatch.setattr(tool_executions, "run_executions", lambda run_id: [execution])
    token = active_run_id.set("run-1")
    try:
        orch = _stub_orchestrator()
        tool, args = orch._quiet_wait_args({"session_id": "s1", "mode": "agent"})
        assert tool == "wait_tool_execution" and args["execution_id"] == "exec-1"
        assert orch._quiet_wait_args({"session_id": "s1", "mode": "pilot"}) is None
        assert orch._quiet_wait_args({"session_id": "s1", "quiet_waits": 999}) is None
    finally:
        active_run_id.reset(token)


def test_quiet_wait_falls_back_to_recon_streams(monkeypatch):
    from app.services.agent import recon_workers, tool_executions

    monkeypatch.setattr(tool_executions, "run_executions", lambda run_id: [])
    monkeypatch.setattr(recon_workers, "has_pending", lambda sid: sid == "s1")
    orch = _stub_orchestrator()
    tool, args = orch._quiet_wait_args({"session_id": "s1"})
    assert tool == "wait_recon_workers" and args["collect"] is False
    assert orch._quiet_wait_args({"session_id": "other"}) is None


def test_hand_turn_to_wait_forces_the_step():
    from app.services.agent.orchestrator import AgentOrchestrator

    updates = {"_decision": {"action": "complete"}, "_current_step": {"thought": "done?"}}
    AgentOrchestrator._hand_turn_to_wait(updates, "wait_recon_workers", {"timeout_sec": 45})
    assert updates["_decision"]["action"] == "use_tool"
    assert updates["_current_step"]["decision_source"] == "forced"
    assert updates["_current_step"]["tool_name"] == "wait_recon_workers"


# --- round delta -------------------------------------------------------------

def test_round_delta_lists_what_changed():
    brain = {"hypotheses": [{"id": "h1", "title": "IDOR on /api/orders", "status": "open"}],
             "confirmed_findings": [], "candidates": []}
    trace = [{"tool_name": "execute_interceptor", "success": True}]
    marks = round_marks(trace, brain)
    assert format_round_delta(None, trace, brain) == ""

    brain2 = {"hypotheses": [{"id": "h1", "title": "IDOR on /api/orders", "status": "killed"},
                             {"id": "h2", "title": "SSRF via ?url=", "status": "open"}],
              "confirmed_findings": ["Stored XSS in profile"], "candidates": [{"id": "c1"}]}
    trace2 = trace + [{"tool_name": "fireteam_dispatch", "success": True,
                       "tool_output": "3 specialists finished"}]
    delta = format_round_delta(marks, trace2, brain2)
    assert "fireteam_dispatch [ok]: 3 specialists finished" in delta
    assert "SSRF via ?url=" in delta
    assert "IDOR on /api/orders: open → killed" in delta
    assert "Stored XSS in profile" in delta
    assert "awaiting verification: 1" in delta


def test_round_delta_says_when_nothing_changed():
    brain = {"hypotheses": []}
    marks = round_marks([], brain)
    assert "Nothing changed" in format_round_delta(marks, [], brain)


def test_commander_prompt_stays_small():
    from app.services.agent.prompts import REACT_SYSTEM_PROMPT

    assert len(REACT_SYSTEM_PROMPT) < 8000
