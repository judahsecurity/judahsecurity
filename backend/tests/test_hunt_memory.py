"""One hunt memory per run: facts, closed routes and to-do carry from one hunt
to the next and into the outer planner, and idle planning turns go to the
hunt engine instead of ending the run."""

import asyncio

from app.services.agent import orchestrator as orchestrator_module
from app.services.agent.engagement_brain import engagement_brain_from_dict
from app.services.agent.hunt_engine import HuntEngine, Intent, memory_note
from app.services.agent.orchestrator import AgentOrchestrator

T = "https://shop.test/catalog"


async def _noop_plan(prompt):
    return "{}"


async def _noop_worker(intent):
    return {}


def _engine(prior=None):
    return HuntEngine(plan=_noop_plan, run_worker=_noop_worker, overview=lambda intents: "",
                      in_scope=lambda url: True, specialists=["sqli", "xss"], scope_label=T,
                      objective="test", prior=prior)


def _first_hunt_memory():
    engine = _engine()
    seed = engine.add_fact(summary="category reflects a quote into an SQL error", source="first_pass")
    intent = engine._accept({"title": "SQLi on category", "specialist": "sqli", "target": T,
                             "parameter": "category", "objective": "prove it",
                             "parent_ids": [seed.id]})
    engine.intents.append(intent)
    intent.status, intent.verdict = "done", "killed"
    engine._record_worker_facts(intent, {"facts": [
        # f3: an observed negative needs recorded evidence (else it is inferred).
        {"summary": "category is escaped; boolean pairs identical", "negative": True,
         "confidence": "observed", "evidence_ids": ["ev-pairs"]}]})
    engine.todo = [{"step": "try the search box for XSS", "done": False},
                   {"step": "map the catalog", "done": True}]
    return engine.memory()


def test_memory_keeps_worker_facts_routes_and_open_todo():
    memory = _first_hunt_memory()
    assert [f["summary"] for f in memory["facts"]] == ["category is escaped; boolean pairs identical"]
    assert memory["facts"][0]["negative"] is True
    assert [(r["specialist"], r["parameter"], r["verdict"]) for r in memory["routes"]] == [
        ("sqli", "category", "killed")]
    nxt = _engine(memory)
    assert [f.source for f in nxt.facts] == ["earlier_hunt"]
    assert nxt.todo == [{"step": "try the search box for XSS", "done": False}]
    assert nxt.prior_routes[0].yields == [nxt.facts[0].id]
    # Carried again unchanged (no duplicates) by the next hunt.
    again = nxt.memory()
    assert len(again["facts"]) == 1 and len(again["routes"]) == 1


def test_closed_route_needs_a_new_fact():
    nxt = _engine(_first_hunt_memory())
    old = nxt.facts[0].id
    row = {"title": "SQLi on category again", "specialist": "sqli", "target": T,
           "parameter": "category", "objective": "retry", "differs_by": "time-based",
           "parent_ids": [old]}
    assert nxt._accept(dict(row)) is None
    assert nxt.rejected[-1]["reason"] == "retry names no fact recorded after the earlier attempt"
    fresh = nxt.add_fact(summary="WAF lifted after login", source="task")
    retry = nxt._accept({**row, "parent_ids": [fresh.id]})
    assert isinstance(retry, Intent) and retry.retry_of == "P1"
    # A different input is not blocked by the old route.
    other = nxt._accept({**row, "parameter": "search", "differs_by": "", "parent_ids": [old]})
    assert isinstance(other, Intent) and not other.retry_of


def test_memory_survives_the_brain_round_trip():
    memory = _first_hunt_memory()
    brain = engagement_brain_from_dict({"hunt_memory": memory}).to_dict()
    assert brain["hunt_memory"]["routes"] == memory["routes"]


def test_memory_note_is_fixed_size():
    memory = _first_hunt_memory()
    memory["facts"] = memory["facts"] * 50
    memory["routes"] = memory["routes"] * 50
    note = memory_note(memory)
    assert "NEG category is escaped" in note and "sqli https://shop.test/catalog category -> killed" in note
    assert "[ ] try the search box for XSS" in note and "map the catalog" not in note
    assert note.count("\n- ") <= 12 + 12 + 12
    assert memory_note({}) == "" and memory_note(None) == ""


class _Manager:
    def __init__(self, args):
        self.args = args
        self.calls = 0

    def hunt_handoff_args(self):
        self.calls += 1
        return self.args


IDLE = {"_decision": {"action": "complete"}, "current_iteration": 1,
        "_current_step": {"thought": "done?", "tool_name": None}}


def _orch(monkeypatch, args, *, after=2, most=3):
    monkeypatch.setattr(orchestrator_module.settings, "AGENT_MAX_IDLE_PLANNING_TURNS", 4)
    monkeypatch.setattr(orchestrator_module.settings, "AGENT_HUNT_HANDOFF_AFTER_IDLE", after)
    monkeypatch.setattr(orchestrator_module.settings, "AGENT_HUNT_IDLE_HANDOFFS", most)
    orch = AgentOrchestrator()

    async def think(state, config=None):
        return {k: (dict(v) if isinstance(v, dict) else v) for k, v in IDLE.items()}

    orch._think_node = think
    orch.tool_manager = _Manager(args)
    monkeypatch.setattr(AgentOrchestrator, "_background_work_pending", staticmethod(lambda: False))
    return orch


def _turn(orch, state):
    return {**state, **asyncio.run(orch._guarded_think_node(state))}


def test_second_idle_turn_goes_to_the_hunt(monkeypatch):
    orch = _orch(monkeypatch, {"target": T, "max_seconds": 900})
    state = _turn(orch, {"session_id": "handoff-1", "max_iterations": 100})
    assert state["idle_planning_turns"] == 1 and orch._route_after_think(state) == "think"
    state = _turn(orch, state)
    assert state["idle_planning_turns"] == 0 and state["hunt_handoffs"] == 1
    assert state["_current_step"]["tool_name"] == "run_hunt_engine"
    assert state["_current_step"]["tool_args"] == {"target": T, "max_seconds": 900}
    assert state["_current_step"]["decision_source"] == "forced"
    assert orch._route_after_think(state) == "execute_tool"


def test_handoffs_are_capped_then_the_stall_stop_applies(monkeypatch):
    orch = _orch(monkeypatch, {"target": T}, most=1)
    state = {"session_id": "handoff-2", "max_iterations": 100}
    for _ in range(2):
        state = _turn(orch, state)
    assert state["hunt_handoffs"] == 1
    for _ in range(4):
        state = _turn(orch, {**state, "_current_step": {}, "_decision": {}})
    assert state["task_complete"] and state["completion_reason"].startswith("Planning stalled: 4")


def test_nothing_new_for_the_hunt_keeps_the_old_behaviour(monkeypatch):
    orch = _orch(monkeypatch, None)
    state = {"session_id": "handoff-3", "max_iterations": 100}
    for _ in range(4):
        state = _turn(orch, state)
    assert state["task_complete"] and not state.get("hunt_handoffs")
    assert orch.tool_manager.calls == 3  # asked from the second idle turn on


def test_pilot_runs_never_hand_off(monkeypatch):
    orch = _orch(monkeypatch, {"target": T})
    state = {"session_id": "handoff-4", "max_iterations": 100, "mode": "pilot"}
    for _ in range(2):
        state = _turn(orch, state)
    assert not state.get("hunt_handoffs") and orch.tool_manager.calls == 0


def test_handoff_args_need_something_new(monkeypatch):
    from app.core.config import settings
    from app.services.agent.hunt_engine import hunt_fact_signature
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    manager._fallback_target = T
    manager._engagement_brain = {"candidates": [], "coverage_cells": []}
    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", False, raising=False)
    assert manager.hunt_handoff_args() is None
    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    args = manager.hunt_handoff_args()
    assert args and args["target"] == T and args["max_seconds"] >= 60
    signature = hunt_fact_signature(manager._hunt_seed_facts())
    manager._engagement_brain["recon_observations"] = [
        {"kind": "hunt_engine", "signature": signature}]
    assert manager.hunt_handoff_args() is None
