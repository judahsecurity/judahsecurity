"""Loop breakers stop repeated polling and sweeps that get identical responses."""

import asyncio
import json
from unittest.mock import AsyncMock

import pytest
from langchain_core.messages import AIMessage

from app.core.config import settings
from app.services.agent import confirmation_service, evograph, loop_breakers
from app.services.agent.orchestrator import AgentOrchestrator
from test_agent_native_decision_and_fold import USE_TOOL, FakePlanner

FLAGS = {"native_decision": False, "fold_output_analysis": False, "tool_docs_mode": "full",
         "cache_situation": False, "parallel_tools": False, "wrap_up": False,
         "loop_breakers": True}


def _step(i, tool, args, output, success=True, source="model"):
    return {"iteration": i, "tool_name": tool, "tool_args": args, "tool_output": output,
            "success": success, "decision_source": source}


def _polls(n=4, output="status: running (elapsed 12s)"):
    return [_step(i, "get_tool_execution", {"execution_id": "e1"},
                  output.replace("12", str(10 + i))) for i in range(1, n + 1)]


def _sweep(n=6, tool="execute_curl", body="<h1>Welcome</h1> took 31ms"):
    return [_step(i, tool, {"args": f"https://app.example.com/?id={i}"},
                  body.replace("31", str(30 + i))) for i in range(1, n + 1)]


def test_repeated_identical_polling_trips():
    trip = loop_breakers.detect(_polls())
    assert trip and trip.kind == "poll" and trip.tool == "get_tool_execution"
    assert loop_breakers.detect(_polls(3)) is None
    changed = _polls()
    changed[-1]["tool_output"] = "status: finished, 3 results"
    assert loop_breakers.detect(changed) is None


def test_sweep_with_identical_responses_trips():
    trip = loop_breakers.detect(_sweep())
    assert trip and trip.kind == "sweep" and trip.tool == "execute_curl"
    assert loop_breakers.detect(_sweep(5)) is None


def test_reflected_input_still_counts_as_the_same_response():
    steps = [_step(i, "execute_curl", {"args": f"q=probe{i}xyz"}, f"No results for probe{i}xyz")
             for i in range(6)]
    assert loop_breakers.detect(steps).kind == "sweep"


@pytest.mark.parametrize("change", ["different_body", "same_args", "a_failure", "forced"])
def test_sweep_needs_distinct_inputs_identical_successful_planner_steps(change):
    steps = _sweep()
    if change == "different_body":
        steps[2]["tool_output"] = "<h1>Admin</h1>"
    elif change == "same_args":
        steps[2]["tool_args"] = steps[3]["tool_args"]
    elif change == "a_failure":
        steps[2]["success"] = False
    else:
        for s in steps:
            s["decision_source"] = "forced"
    assert loop_breakers.detect(steps) is None


def test_trips_count_once_per_loop_and_hand_off_then_reset(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_LOOP_HANDOFF_TRIPS", 2, raising=False)
    trip_a = loop_breakers.Trip("poll", "get_tool_execution", 4, "get_tool_execution@4")
    trip_b = loop_breakers.Trip("sweep", "execute_curl", 6, "execute_curl@11")
    memory, hand_off = loop_breakers.record_trip(None, trip_a)
    assert memory["trips"] == 1 and not hand_off
    memory, hand_off = loop_breakers.record_trip(memory, trip_a)
    assert memory["trips"] == 1 and not hand_off
    memory, hand_off = loop_breakers.record_trip(memory, trip_b)
    assert hand_off and memory["trips"] == 0 and memory["handoffs"] == 1
    memory, hand_off = loop_breakers.record_trip(memory, trip_b)
    assert not hand_off and memory["trips"] == 0


def _think(monkeypatch, trace, reply, *, flags=FLAGS, memory=None, autonomous=False):
    from app.services.agent import recon_workers, tester_loop

    async def no_recon(*_args, **_kwargs):
        return []

    monkeypatch.setattr(recon_workers, "drain_completed", no_recon)
    monkeypatch.setattr(tester_loop, "forced_next_step", lambda _state: None)
    monkeypatch.setattr(evograph, "record_finding", lambda **_kwargs: None)
    monkeypatch.setattr(confirmation_service, "autonomous_mode_enabled", lambda: autonomous)
    planner = FakePlanner()
    planner.calls = []
    planner.reply = AIMessage(content=json.dumps(reply))
    orchestrator = AgentOrchestrator()
    orchestrator._emit_status = AsyncMock()
    orchestrator._resolve_llm = lambda *_args: planner
    result = asyncio.run(orchestrator._think_node({
        "user_id": "7", "session_id": "loops", "mode": "agent",
        "current_iteration": len(trace), "max_iterations": 40,
        "current_phase": "informational", "execution_trace": trace,
        "planner_flags": flags, "loop_breaker": memory,
        "target_info": {"primary_target": "https://app.example.com"},
        "original_objective": "Assess https://app.example.com",
    }))
    return result, planner


POLL_AGAIN = {**USE_TOOL, "tool_name": "get_tool_execution", "tool_args": {"execution_id": "e1"}}


def test_planner_is_told_and_the_looping_tool_is_refused(monkeypatch):
    result, planner = _think(monkeypatch, _polls(), POLL_AGAIN)
    assert "LOOP BREAKER: get_tool_execution" in planner.calls[0]["messages"][-1].content
    assert result["_current_step"]["tool_name"] is None
    assert "Loop breaker: get_tool_execution was not run again" in result["messages"][0].content
    assert result["loop_breaker"]["trips"] == 1


def test_a_different_tool_runs_normally_after_a_trip(monkeypatch):
    result, _planner = _think(monkeypatch, _polls(), USE_TOOL)
    assert result["_current_step"]["tool_name"] == "execute_deep_crawl"


def test_hand_off_asks_the_operator_or_stops_an_unattended_run(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_LOOP_HANDOFF_TRIPS", 3, raising=False)
    memory = {"trips": 2, "seen": ["x@1", "y@2"]}
    result, planner = _think(monkeypatch, _sweep(), USE_TOOL, memory=memory)
    assert planner.calls == []
    assert result["awaiting_user_question"] is True
    assert "stuck in a loop: execute_curl" in result["pending_question"]["question"]
    assert result["loop_breaker"]["handoffs"] == 1

    result, planner = _think(monkeypatch, _sweep(), USE_TOOL, memory=memory, autonomous=True)
    assert planner.calls == [] and result["task_complete"] is True
    assert result["completion_reason"].startswith("Stopped by loop breaker")


def test_flag_off_leaves_loops_alone(monkeypatch):
    result, planner = _think(monkeypatch, _polls(), POLL_AGAIN, flags={**FLAGS, "loop_breakers": False})
    assert result["_current_step"]["tool_name"] == "get_tool_execution"
    assert "LOOP BREAKER" not in planner.calls[0]["messages"][-1].content
