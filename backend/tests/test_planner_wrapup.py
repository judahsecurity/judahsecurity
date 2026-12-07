"""Budget stops get one write-back round and end as a resumable "exhausted" run."""

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

from langchain_core.messages import AIMessage

from app.services.agent import orchestrator as orchestrator_module
from app.services.agent.orchestrator import AgentOrchestrator, _parse_wrapup, run_end_status
from app.services.agent.scheduled_hunt import continuation_plan


def _orchestrator(monkeypatch, reply, results=None):
    async def model(*_args, **_kwargs):
        return AIMessage(content=reply)

    monkeypatch.setattr(orchestrator_module, "_ledger_llm_call", model)
    orchestrator = AgentOrchestrator()
    orchestrator._resolve_llm = lambda *_a: object()
    orchestrator._emit_status = AsyncMock()
    orchestrator.tool_manager = SimpleNamespace(
        execute=AsyncMock(return_value=results or {"success": True, "output": "saved"}),
        _engagement_brain={"next_steps": ["Resume: old", "map login"]},
    )
    import app.services.agent.observability as observability
    monkeypatch.setattr(observability, "record_llm_usage", lambda *a, **k: None)
    monkeypatch.setattr(observability, "model_id", lambda _llm: "m")
    return orchestrator


def _state(**extra):
    return {"mode": "agent", "session_id": "wrap", "current_iteration": 40, "max_iterations": 40,
            "current_phase": "exploitation", "original_objective": "Assess https://app.example",
            "execution_trace": [{"iteration": 39, "tool_name": "replay_http_request",
                                 "tool_output": "HTTP 200 leaked row", "success": True}],
            "engagement_brain": {"next_steps": []}, **extra}


def test_iteration_cap_routes_to_wrap_up_once():
    orch = AgentOrchestrator()
    assert orch._route_after_analyze(_state()) == "wrap_up"
    assert orch._route_after_think(_state()) == "wrap_up"
    assert orch._route_after_analyze(_state(wrapup_done=True)) == "generate_response"
    assert orch._route_after_analyze(_state(mode="pilot")) == "generate_response"
    assert orch._route_after_analyze(_state(current_iteration=3)) == "think"


def test_spend_stop_makes_no_wrap_up_call(monkeypatch):
    orch = AgentOrchestrator()
    monkeypatch.setattr(orch, "_spend_budget_reason", lambda _s: "Cost budget reached ($1.00)")
    assert orch._route_after_analyze(_state(current_iteration=3)) == "generate_response"


def test_wrap_up_runs_only_write_back_tools_and_records_resume_point(monkeypatch):
    reply = json.dumps({
        "tool_calls": [
            {"tool": "save_note", "args": {"category": "hunt", "content": "row leak on /api/x"}},
            {"tool": "execute_curl", "args": {"args": "-s https://app.example"}},
        ],
        "progress": "Tested /api/x id; next: compare_requests with identity B",
    })
    orch = _orchestrator(monkeypatch, reply)
    updates = asyncio.run(orch._wrap_up_node(_state()))

    called = [c.args[0] for c in orch.tool_manager.execute.await_args_list]
    assert called == ["save_note"]  # probing tools are dropped
    assert updates["wrapup_done"] is True and updates["run_exhausted"] is True
    assert updates["execution_trace"][-1]["decision_source"] == "wrapup"
    steps = updates["engagement_brain"]["next_steps"]
    assert steps[0] == "Resume: Tested /api/x id; next: compare_requests with identity B"
    assert "Resume: old" not in steps and "map login" in steps


def test_wrap_up_model_failure_still_ends_cleanly(monkeypatch):
    async def down(*_a, **_k):
        raise TimeoutError

    monkeypatch.setattr(orchestrator_module, "_ledger_llm_call", down)
    orch = AgentOrchestrator()
    orch._resolve_llm = lambda *_a: object()
    updates = asyncio.run(orch._wrap_up_node(_state()))
    assert updates == {"wrapup_done": True, "run_exhausted": True}


def test_parse_wrapup_tolerates_prose():
    assert _parse_wrapup("no json here")["progress"] == "no json here"
    plan = _parse_wrapup('ok {"tool_calls": [{"tool": "update_hypothesis", "args": {}}], '
                         '"progress": "p"} done')
    assert plan == {"tool_calls": [{"tool": "update_hypothesis", "args": {}}], "progress": "p"}


def test_budget_stops_end_exhausted_others_unchanged():
    assert run_end_status("Iteration budget reached; reporting partial coverage", False) == "exhausted"
    assert run_end_status("Reached the time budget for this turn", False) == "exhausted"
    assert run_end_status("Token budget reached (1,000 tokens)", True) == "exhausted"
    assert run_end_status("No schedulable hypotheses after repeated dispatch", True) == "partial"
    assert run_end_status("done", True) == "completed"
    assert run_end_status("", False) == "paused"


def test_continuation_resumes_exhausted_run_from_its_stop_point():
    snapshot = {
        "capability_map": {"target": "https://app.example"},
        "engagement_brain": {
            "coverage_cells": [{"id": "c1", "status": "untested"}],
            "next_steps": ["Resume: next: compare_requests with identity B"],
        },
    }
    plan = continuation_plan(snapshot, {"status": "exhausted"}, "https://app.example")
    assert plan is not None
    assert "Previous run stopped here — next: compare_requests with identity B" in plan[1]
