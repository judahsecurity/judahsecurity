"""Read-only lookups run alongside the planner's main tool call."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.services.agent import evograph, parallel_reads
from app.services.agent.orchestrator import AgentOrchestrator, _decision_tool
from app.services.agent.state import LLMDecision

FLAGS_ON = {"native_decision": False, "fold_output_analysis": False,
            "tool_docs_mode": "full", "cache_situation": False, "parallel_tools": True}


def test_decision_accepts_parallel_calls_and_drops_malformed_ones():
    decision = LLMDecision.model_validate({
        "thought": "t", "reasoning": "r", "action": "use_tool", "tool_name": "query_assets",
        "parallel_tool_calls": [
            {"tool_name": "search_cve", "tool_args": {"cve_id": "CVE-2021-44228"}},
            {"tool_name": "search_memory", "tool_args": "not a dict"},
            "junk", {"tool_args": {}},
        ],
    })
    assert [(c.tool_name, c.tool_args) for c in decision.parallel_tool_calls] == [
        ("search_cve", {"cve_id": "CVE-2021-44228"}), ("search_memory", {})]
    assert LLMDecision.model_validate({"thought": "", "reasoning": "", "action": "complete",
                                      "parallel_tool_calls": None}).parallel_tool_calls == []
    assert "parallel_tool_calls" in _decision_tool()["function"]["parameters"]["properties"]


def test_split_runs_only_read_only_lookups_and_caps_them():
    calls = [
        {"tool_name": "execute_nuclei", "tool_args": {"target": "x"}},
        {"tool_name": "search_cve", "tool_args": {"cve_id": "A"}},
        {"tool_name": "search_cve", "tool_args": {"cve_id": "A"}},  # duplicate
        {"tool_name": "query_ports", "tool_args": {}},
        {"tool_name": "search_memory", "tool_args": {"query": "q"}},
        {"tool_name": "read_evidence", "tool_args": {"evidence_id": "e"}},
    ]
    accepted, refused = parallel_reads.split_calls(calls, "query_assets")
    assert [c["tool_name"] for c in accepted] == ["search_cve", "query_ports", "search_memory"]
    assert any(r.startswith("execute_nuclei: not a read-only") for r in refused)
    assert any(r.startswith("read_evidence: at most 3") for r in refused)
    assert not parallel_reads.PARALLEL_SAFE_TOOLS & {
        "execute_nuclei", "execute_browser", "create_finding", "save_note", "add_asset",
        "create_scan", "search_vulnx", "execute_curl"}


@pytest.mark.asyncio
async def test_lookups_run_concurrently_and_failures_stay_contained():
    async def execute(name, args):
        await asyncio.sleep(0.2)
        if name == "search_memory":
            raise RuntimeError("memory offline")
        return {"success": True, "output": {"name": name, **args}}

    manager = SimpleNamespace(execute=execute)
    started = asyncio.get_running_loop().time()
    results = await parallel_reads.run_calls(manager, [
        {"tool_name": "search_cve", "tool_args": {"cve_id": "A"}},
        {"tool_name": "query_ports", "tool_args": {}},
        {"tool_name": "search_memory", "tool_args": {}},
    ])
    assert asyncio.get_running_loop().time() - started < 0.5
    assert [r["success"] for r in results] == [True, True, False]
    assert '"cve_id": "A"' in results[0]["output"] and "memory offline" in results[2]["output"]
    text = parallel_reads.format_results(results, ["x: refused"])
    assert "[parallel lookup] search_cve" in text and "refused: x: refused" in text


@pytest.mark.asyncio
async def test_slow_lookup_times_out_without_failing_others():
    async def execute(name, args):
        await asyncio.sleep(5 if name == "query_graph" else 0)
        return {"success": True, "output": "ok"}

    results = await parallel_reads.run_calls(SimpleNamespace(execute=execute), [
        {"tool_name": "query_graph", "tool_args": {}},
        {"tool_name": "query_ports", "tool_args": {}},
    ], timeout=0.1)
    assert [r["success"] for r in results] == [False, True]
    assert "timed out" in results[0]["output"]


def _orchestrator(monkeypatch, calls):
    async def execute(name, args):
        calls.append(name)
        return {"success": True, "output": f"{name} result"}

    orchestrator = AgentOrchestrator()
    orchestrator.tool_manager = SimpleNamespace(execute=execute, _fallback_target="")
    orchestrator._emit_status = AsyncMock()
    monkeypatch.setattr(evograph, "record_step", lambda **_kwargs: None)
    monkeypatch.setattr(evograph, "get_session_chain", lambda *_a: {})
    return orchestrator


def _state(flags, mode="agent"):
    return {
        "user_id": "1", "organization_id": 1, "session_id": "parallel-test",
        "mode": mode, "current_phase": "informational", "current_iteration": 2,
        "target_info": {"primary_target": "https://ginandjuice.shop"},
        "planner_flags": flags,
        "_current_step": {
            "iteration": 2, "phase": "informational", "thought": "look things up",
            "tool_name": "query_assets", "tool_args": {},
            "parallel_tool_calls": [
                {"tool_name": "search_cve", "tool_args": {"cve_id": "CVE-2021-44228"}},
                {"tool_name": "execute_nuclei", "tool_args": {"target": "x"}},
            ],
        },
    }


@pytest.mark.asyncio
async def test_execute_node_appends_lookup_results_to_the_main_output(monkeypatch):
    calls = []
    orchestrator = _orchestrator(monkeypatch, calls)
    result = await orchestrator._execute_tool_node(_state(FLAGS_ON))

    step = result["_current_step"]
    assert sorted(calls) == ["query_assets", "search_cve"]
    assert step["tool_output"].startswith("query_assets result")
    assert "[parallel lookup] search_cve" in step["tool_output"]
    assert "execute_nuclei: not a read-only lookup" in step["tool_output"]
    assert step["parallel_results"] == [{"tool_name": "search_cve", "success": True}]


@pytest.mark.asyncio
@pytest.mark.parametrize("flags,mode", [({**FLAGS_ON, "parallel_tools": False}, "agent"),
                                        (FLAGS_ON, "pilot")])
async def test_lookups_are_ignored_when_off_or_in_pilot_mode(monkeypatch, flags, mode):
    calls = []
    orchestrator = _orchestrator(monkeypatch, calls)
    state = _state(flags, mode)
    if mode == "pilot":
        state["_current_step"]["tool_name"] = "search_cve"
        state["_current_step"]["tool_args"] = {"cve_id": "CVE-1"}
    result = await orchestrator._execute_tool_node(state)
    assert "search_cve" not in calls[1:] and "[parallel lookup]" not in (
        result["_current_step"].get("tool_output") or "")
