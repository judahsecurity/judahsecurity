"""Wrap-up round: the end of a run's budget only records results."""

import asyncio
import json
from unittest.mock import AsyncMock

import pytest
from langchain_core.messages import AIMessage

from app.core.config import settings
from app.services.agent import evograph, wrap_up
from app.services.agent.orchestrator import AgentOrchestrator
from test_agent_native_decision_and_fold import USE_TOOL, FakePlanner

FLAGS = {"native_decision": False, "fold_output_analysis": False, "tool_docs_mode": "full",
         "cache_situation": False, "parallel_tools": False, "wrap_up": True,
         "loop_breakers": False}


@pytest.fixture(autouse=True)
def reserves(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_WRAP_UP_ITERATIONS", 3, raising=False)
    monkeypatch.setattr(settings, "AGENT_WRAP_UP_SPEND_FRACTION", 0.1, raising=False)
    monkeypatch.setattr(settings, "AGENT_WRAP_UP_SECONDS", 120, raising=False)


@pytest.mark.parametrize("kwargs,expected", [
    (dict(iteration=5, max_iterations=30, spent_usd=0, limit_usd=0, seconds_left=None), None),
    (dict(iteration=28, max_iterations=30, spent_usd=0, limit_usd=0, seconds_left=None),
     "2 iteration(s) left of 30"),
    (dict(iteration=27, max_iterations=30, spent_usd=0, limit_usd=0, seconds_left=None), None),
    # A short run keeps testing to the end.
    (dict(iteration=8, max_iterations=9, spent_usd=0, limit_usd=0, seconds_left=None), None),
    (dict(iteration=5, max_iterations=30, spent_usd=9.1, limit_usd=10, seconds_left=None),
     "$9.10 spent of the $10.00 cap"),
    (dict(iteration=5, max_iterations=30, spent_usd=8.9, limit_usd=10, seconds_left=None), None),
    (dict(iteration=5, max_iterations=30, spent_usd=0, limit_usd=0, seconds_left=90.0),
     "90s left in this turn"),
    (dict(iteration=5, max_iterations=30, spent_usd=0, limit_usd=0, seconds_left=600.0), None),
])
def test_wrap_up_reason(kwargs, expected):
    assert wrap_up.wrap_up_reason(**kwargs) == expected


def test_wrap_up_tools_only_record_or_read_back():
    assert "create_finding" in wrap_up.WRAP_UP_TOOLS
    assert not wrap_up.WRAP_UP_TOOLS & {"execute_deep_crawl", "execute_nuclei", "execute_browser",
                                         "independent_verify", "spawn_fireteam"}


def _think(monkeypatch, reply, *, flags=FLAGS, iteration=28, forced=None):
    from app.services.agent import recon_workers, tester_loop

    async def no_recon(*_args, **_kwargs):
        return []

    forced_calls = []

    def forced_step(state):
        forced_calls.append(1)
        return forced

    monkeypatch.setattr(recon_workers, "drain_completed", no_recon)
    monkeypatch.setattr(tester_loop, "forced_next_step", forced_step)
    monkeypatch.setattr(evograph, "record_finding", lambda **_kwargs: None)
    planner = FakePlanner()
    planner.calls = []
    planner.reply = AIMessage(content=json.dumps(reply))
    orchestrator = AgentOrchestrator()
    orchestrator._emit_status = AsyncMock()
    orchestrator._resolve_llm = lambda *_args: planner
    result = asyncio.run(orchestrator._think_node({
        "user_id": "7", "session_id": "wrap", "mode": "agent",
        "current_iteration": iteration - 1, "max_iterations": 30,
        "current_phase": "informational", "execution_trace": [],
        "planner_flags": flags,
        "target_info": {"primary_target": "https://app.example.com"},
        "original_objective": "Assess https://app.example.com",
    }))
    return result, planner, forced_calls


def test_new_tests_are_blocked_in_the_wrap_up_round(monkeypatch):
    result, planner, _ = _think(monkeypatch, USE_TOOL)
    assert "WRAP-UP ROUND (2 iteration(s) left of 30)" in planner.calls[0]["messages"][-1].content
    assert result["_current_step"]["tool_name"] is None
    assert result["_decision"]["tool_name"] is None
    assert "execute_deep_crawl was not run" in result["messages"][0].content
    assert "execute_deep_crawl was not run" in result["_current_step"]["thought"]


def test_recording_tools_still_run_in_the_wrap_up_round(monkeypatch):
    note = {**USE_TOOL, "tool_name": "save_note", "tool_args": {"note": "lead: /admin"}}
    result, _planner, _ = _think(monkeypatch, note)
    assert result["_current_step"]["tool_name"] == "save_note"


def test_forced_steps_stand_aside_in_the_wrap_up_round(monkeypatch):
    forced = {"tool_name": "probe_observed_input_batch", "tool_args": {}, "thought": "next input"}
    _result, planner, forced_calls = _think(monkeypatch, USE_TOOL, forced=forced)
    assert forced_calls == [] and planner.calls


def test_no_wrap_up_when_the_flag_is_off_or_budget_remains(monkeypatch):
    result, planner, _ = _think(monkeypatch, USE_TOOL, flags={**FLAGS, "wrap_up": False})
    assert result["_current_step"]["tool_name"] == "execute_deep_crawl"
    assert "WRAP-UP" not in planner.calls[0]["messages"][-1].content

    result, planner, _ = _think(monkeypatch, USE_TOOL, iteration=10)
    assert result["_current_step"]["tool_name"] == "execute_deep_crawl"
    assert "WRAP-UP" not in planner.calls[0]["messages"][-1].content


def test_wrap_up_may_complete_past_the_coverage_gate(monkeypatch):
    from app.services.agent import tester_loop

    monkeypatch.setattr(tester_loop, "complete_blocked_reason",
                        lambda *_a, **_k: "Coverage incomplete: 4 untested surfaces")
    done = {"thought": "t", "reasoning": "r", "action": "complete",
            "completion_reason": "Budget nearly spent; findings recorded"}

    result, _planner, _ = _think(monkeypatch, done)
    assert result.get("task_complete") is True

    result, _planner, _ = _think(monkeypatch, done, flags={**FLAGS, "wrap_up": False})
    assert not result.get("task_complete")
    assert "Coverage incomplete" in result["messages"][0].content
