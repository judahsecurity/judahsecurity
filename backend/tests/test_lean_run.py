"""Lean run: with no pipeline step left, the hunt engine takes the work, then
the run completes, all without a planner model call. Operator steers still go
to the model."""

import asyncio
import json
from unittest.mock import AsyncMock

from langchain_core.messages import AIMessage

from app.core.config import settings
from app.services.agent import evograph, run_control
from app.services.agent.final_verification import applies as should_verify
from app.services.agent.orchestrator import AgentOrchestrator
from app.services.agent.tester_loop import SYSTEM_LEAN_COMPLETE_REASON, completion_override_allowed
from tests.test_agent_native_decision_and_fold import FakePlanner

TARGET = "https://app.example.com"


def _think(monkeypatch, *, hunt_args, lean=True, steers=None):
    from app.services.agent import recon_workers, tester_loop

    async def no_recon(*_args, **_kwargs):
        return []

    monkeypatch.setattr(settings, "AGENT_LEAN_RUN", lean, raising=False)
    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    monkeypatch.setattr(recon_workers, "drain_completed", no_recon)
    monkeypatch.setattr(tester_loop, "forced_next_step", lambda _state: None)
    monkeypatch.setattr(tester_loop, "complete_blocked_reason", lambda *_a, **_k: None)
    monkeypatch.setattr(evograph, "record_finding", lambda **_kwargs: None)
    monkeypatch.setattr(run_control, "drain_steers", lambda _sid: list(steers or []))
    planner = FakePlanner()
    planner.calls = []
    planner.reply = AIMessage(content=json.dumps({
        "thought": "t", "reasoning": "r", "action": "use_tool", "tool_name": "execute_httpx",
        "tool_args": {"args": TARGET}}))
    orchestrator = AgentOrchestrator()
    orchestrator._emit_status = AsyncMock()
    orchestrator._resolve_llm = lambda *_args: planner
    from app.services.agent.tools import ASMToolsManager

    orchestrator.tool_manager = ASMToolsManager()
    orchestrator.tool_manager.hunt_handoff_args = lambda: hunt_args
    result = asyncio.run(orchestrator._think_node({
        "user_id": "7", "session_id": "lean", "mode": "agent",
        "current_iteration": 3, "current_phase": "informational", "execution_trace": [],
        "target_info": {"primary_target": TARGET},
        "original_objective": f"Assess {TARGET}",
    }))
    return result, planner


def test_hunt_runs_without_a_model_call(monkeypatch):
    result, planner = _think(monkeypatch, hunt_args={"target": TARGET, "max_seconds": 900})
    assert planner.calls == []
    step = result["_current_step"]
    assert step["tool_name"] == "run_hunt_engine" and step["decision_source"] == "forced"
    assert step["tool_args"] == {"target": TARGET, "max_seconds": 900}


def test_nothing_left_completes_and_verifies(monkeypatch):
    result, planner = _think(monkeypatch, hunt_args=None)
    assert planner.calls == []
    assert result["task_complete"] is True
    assert result["completion_reason"] == SYSTEM_LEAN_COMPLETE_REASON
    assert "not clean" in result["completion_reason"]
    assert should_verify(result["completion_reason"])


def test_operator_steer_goes_to_the_model(monkeypatch):
    result, planner = _think(monkeypatch, hunt_args={"target": TARGET}, steers=["test login"])
    assert len(planner.calls) == 1 and result["_current_step"]["tool_name"] == "execute_httpx"


def test_off_by_default_keeps_the_model_planner(monkeypatch):
    result, planner = _think(monkeypatch, hunt_args={"target": TARGET}, lean=False)
    assert len(planner.calls) == 1


def test_lean_completion_reason_is_authority_only_in_lean_runs(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_LEAN_RUN", False, raising=False)
    assert not completion_override_allowed({}, SYSTEM_LEAN_COMPLETE_REASON)
    monkeypatch.setattr(settings, "AGENT_LEAN_RUN", True, raising=False)
    assert completion_override_allowed({}, SYSTEM_LEAN_COMPLETE_REASON)
