"""Planner efficiency: native decisions, folded output analysis, loaded tool docs."""

import asyncio
import json
from typing import Any, List
from unittest.mock import AsyncMock

import pytest
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from app.core.config import settings
from app.services.agent import evograph, orchestrator as orchestrator_module
from app.services.agent.model_router import (
    DECISION_TOOL_KWARG, ResilientFallbackChatModel, per_model_kwargs,
)
from app.services.agent.orchestrator import (
    DECISION_TOOL_NAME, AgentOrchestrator, _decision_tool, _pending_output_step,
    _prepare_decision_llm,
)
from app.services.agent.prompts import LOADED_TOOL_DOCS_HEADING, all_tool_docs, loaded_tool_docs
from app.services.agent.state import LLMDecision

USE_TOOL = {
    "thought": "Map the app", "reasoning": "Need the surface first",
    "action": "use_tool", "tool_name": "execute_deep_crawl",
    "tool_args": {"args": "https://app.example.com"},
}


class FakePlanner(BaseChatModel):
    """Records each call; answers with a native decision or plain text."""

    calls: List[Any] = []
    reply: Any = None

    @property
    def _llm_type(self) -> str:
        return "fake-planner"

    def bind_tools(self, tools, *, tool_choice=None, **kwargs):
        return self.bind(tools=tools, tool_choice=tool_choice)

    def _generate(self, messages: List[BaseMessage], stop=None, run_manager=None, **kwargs):
        self.calls.append({"messages": messages, "kwargs": kwargs})
        reply = self.reply
        if callable(reply):
            reply = reply(kwargs)
        return ChatResult(generations=[ChatGeneration(message=reply)])


def _native(args: dict) -> AIMessage:
    return AIMessage(content="", tool_calls=[{"name": DECISION_TOOL_NAME, "args": args, "id": "c1"}])


# --- decision parsing -------------------------------------------------------

def test_native_decision_is_read_from_the_tool_call():
    decision = AgentOrchestrator()._decision_from_response(_native(USE_TOOL))
    assert decision.action == "use_tool"
    assert decision.tool_name == "execute_deep_crawl"


def test_native_decision_keeps_the_misused_action_repair():
    args = {**USE_TOOL, "action": "fireteam_dispatch", "tool_name": None}
    decision = AgentOrchestrator()._decision_from_response(_native(args))
    assert (decision.action, decision.tool_name) == ("use_tool", "fireteam_dispatch")


def test_invalid_native_args_fall_back_to_the_text_decision():
    response = AIMessage(
        content=json.dumps(USE_TOOL),
        tool_calls=[{"name": DECISION_TOOL_NAME, "args": {"action": 7}, "id": "c1"}],
    )
    assert AgentOrchestrator()._decision_from_response(response).tool_name == "execute_deep_crawl"


def test_text_decision_still_parses_without_tool_calls():
    response = AIMessage(content="Plan:\n" + json.dumps(USE_TOOL))
    assert AgentOrchestrator()._decision_from_response(response).action == "use_tool"


def test_malformed_output_analysis_never_costs_the_decision():
    decision = LLMDecision.model_validate({**USE_TOOL, "last_output_analysis": {
        "interpretation": "Login form found", "extracted_info": {"ports": "not-a-list"},
    }})
    assert decision.tool_name == "execute_deep_crawl"
    assert decision.last_output_analysis.interpretation == "Login form found"
    assert LLMDecision.model_validate({**USE_TOOL, "last_output_analysis": 5}).last_output_analysis is None


def test_decision_tool_schema_covers_the_decision():
    function = _decision_tool()["function"]
    assert function["name"] == DECISION_TOOL_NAME
    assert {"thought", "reasoning", "action"} <= set(function["parameters"]["required"])
    assert "last_output_analysis" in function["parameters"]["properties"]


# --- binding the decision tool ----------------------------------------------

def test_decision_tool_is_not_bound_when_disabled(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_NATIVE_DECISION", False, raising=False)
    model = FakePlanner()
    assert _prepare_decision_llm(model) is model


def test_decision_tool_is_forced_for_a_concrete_model(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_NATIVE_DECISION", True, raising=False)
    bound = _prepare_decision_llm(FakePlanner())
    assert bound.kwargs["tool_choice"] == DECISION_TOOL_NAME
    assert bound.kwargs["tools"][0]["function"]["name"] == DECISION_TOOL_NAME


def test_fallback_chain_formats_the_tool_per_provider():
    from langchain_anthropic import ChatAnthropic
    from langchain_openai import ChatOpenAI

    request = {DECISION_TOOL_KWARG: _decision_tool(), "stop": None}
    openai_kwargs = per_model_kwargs(ChatOpenAI(model="gpt-4o", api_key="x"), request)
    anthropic_kwargs = per_model_kwargs(ChatAnthropic(model="claude-x", api_key="x"), request)

    assert DECISION_TOOL_KWARG not in openai_kwargs and DECISION_TOOL_KWARG not in anthropic_kwargs
    assert openai_kwargs["tools"][0]["function"]["name"] == DECISION_TOOL_NAME
    assert anthropic_kwargs["tools"][0]["name"] == DECISION_TOOL_NAME
    assert anthropic_kwargs["tool_choice"] == {"type": "tool", "name": DECISION_TOOL_NAME}
    assert per_model_kwargs(object(), {"x": 1}) == {"x": 1}


def test_model_that_cannot_bind_tools_answers_in_text():
    class NoTools:
        def bind_tools(self, *_args, **_kwargs):
            raise NotImplementedError

    assert per_model_kwargs(NoTools(), {DECISION_TOOL_KWARG: _decision_tool(), "a": 1}) == {"a": 1}


def test_fallback_wrapper_passes_each_model_its_own_tools(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_NATIVE_DECISION", True, raising=False)
    primary = FakePlanner()
    primary.calls = []
    primary.reply = _native(USE_TOOL)
    wrapper = ResilientFallbackChatModel(primary=primary, fallbacks=[])

    response = asyncio.run(_prepare_decision_llm(wrapper).ainvoke("decide"))

    assert primary.calls[0]["kwargs"]["tool_choice"] == DECISION_TOOL_NAME
    assert DECISION_TOOL_KWARG not in primary.calls[0]["kwargs"]
    assert response.tool_calls[0]["args"]["tool_name"] == "execute_deep_crawl"


# --- folded output analysis -------------------------------------------------

def _step(**extra):
    return {
        "iteration": 3, "phase": "informational", "tool_name": "execute_httpx",
        "tool_args": {"args": "-u https://app.example.com"}, "success": True,
        "tool_output": "https://app.example.com [200] [nginx] [Login]", **extra,
    }


def _no_model(*_args, **_kwargs):
    pytest.fail("analysis made a model call")


@pytest.mark.asyncio
async def test_folded_analysis_skips_the_analysis_model_call(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_FOLD_OUTPUT_ANALYSIS", True, raising=False)
    orchestrator = AgentOrchestrator()
    orchestrator._emit_status = AsyncMock()
    orchestrator._resolve_llm = _no_model

    result = await orchestrator._analyze_output_node({
        "mode": "agent", "current_phase": "informational", "execution_trace": [],
        "_current_step": _step(),
    })

    step = result["execution_trace"][-1]
    assert step["analysis_deferred"] is True
    assert "nginx" in step["output_analysis"]


@pytest.mark.asyncio
async def test_pilot_mode_keeps_its_separate_analysis(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_FOLD_OUTPUT_ANALYSIS", True, raising=False)
    calls = []

    async def analysis(*_args, **_kwargs):
        calls.append(1)
        return AIMessage(content=json.dumps({"interpretation": "nginx login page"}))

    monkeypatch.setattr(orchestrator_module, "_ledger_llm_call", analysis)
    orchestrator = AgentOrchestrator()
    orchestrator._emit_status = AsyncMock()
    orchestrator._resolve_llm = lambda *_args: FakePlanner()

    result = await orchestrator._analyze_output_node({
        "mode": "pilot", "current_phase": "informational", "execution_trace": [],
        "_current_step": _step(),
    })

    assert calls == [1]
    assert not result["execution_trace"][-1].get("analysis_deferred")


@pytest.mark.asyncio
async def test_tool_docs_are_never_sent_to_the_analysis_model(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_FOLD_OUTPUT_ANALYSIS", False, raising=False)
    orchestrator = AgentOrchestrator()
    orchestrator._emit_status = AsyncMock()
    orchestrator._resolve_llm = _no_model

    result = await orchestrator._analyze_output_node({
        "mode": "agent", "current_phase": "informational", "execution_trace": [],
        "_current_step": _step(tool_name="describe_tools", tool_args={"names": ["execute_httpx"]}),
    })

    assert result["execution_trace"][-1]["analysis_skipped"] == "documentation"


def test_pending_output_is_the_newest_recent_deferred_step():
    trace = [_step(iteration=1, analysis_deferred=True), _step(iteration=2),
             _step(iteration=3, analysis_deferred=True), {"tool_name": "spawn_recon_workers"}]
    assert _pending_output_step(trace)[0] == 2
    # Unseen outputs older than the lookback window are dropped.
    assert _pending_output_step(trace[:2] + [_step()] * 5) is None
    assert _pending_output_step(trace[:2] + [_step()] * 4)[0] == 0


def _think_with_model(monkeypatch, *, trace, reply, native):
    from app.services.agent import recon_workers, tester_loop

    async def no_recon(*_args, **_kwargs):
        return []

    monkeypatch.setattr(settings, "AGENT_FOLD_OUTPUT_ANALYSIS", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_NATIVE_DECISION", native, raising=False)
    monkeypatch.setattr(recon_workers, "drain_completed", no_recon)
    monkeypatch.setattr(tester_loop, "forced_next_step", lambda _state: None)
    monkeypatch.setattr(evograph, "record_finding", lambda **_kwargs: None)
    planner = FakePlanner()
    planner.calls = []
    planner.reply = reply
    orchestrator = AgentOrchestrator()
    orchestrator._emit_status = AsyncMock()
    orchestrator._resolve_llm = lambda *_args: planner
    result = asyncio.run(orchestrator._think_node({
        "user_id": "7", "session_id": "fold", "mode": "agent",
        "current_iteration": 3, "current_phase": "informational",
        "execution_trace": trace,
        "target_info": {"primary_target": "https://app.example.com"},
        "original_objective": "Assess https://app.example.com",
    }))
    return result, planner


@pytest.mark.parametrize("native", [False, True])
def test_planner_reads_the_output_and_records_its_analysis(monkeypatch, native):
    analysed = {**USE_TOOL, "last_output_analysis": {
        "interpretation": "nginx serves a login page",
        "extracted_info": {"technologies": ["nginx"], "ports": [443]},
    }}
    reply = _native(analysed) if native else AIMessage(content=json.dumps(analysed))
    trace = [_step(analysis_deferred=True, output_analysis="Output excerpt: ...")]

    result, planner = _think_with_model(monkeypatch, trace=trace, reply=reply, native=native)

    prompt = planner.calls[0]["messages"][-1].content
    assert "<tool_output>\nhttps://app.example.com [200] [nginx] [Login]\n</tool_output>" in prompt
    assert ("tools" in planner.calls[0]["kwargs"]) is native
    step = result["execution_trace"][0]
    assert step["output_analysis"] == "nginx serves a login page"
    assert step["analysis_source"] == "planner" and step["analysis_deferred"] is False
    assert "nginx" in result["target_info"]["technologies"]
    assert result["_current_step"]["tool_name"] == "execute_deep_crawl"
    assert "last_output_analysis" not in result["_decision"]


def test_output_is_shown_once_even_without_an_analysis(monkeypatch):
    trace = [_step(analysis_deferred=True, output_analysis="Output excerpt: ...")]
    result, _planner = _think_with_model(
        monkeypatch, trace=trace, reply=AIMessage(content=json.dumps(USE_TOOL)), native=False,
    )
    step = result["execution_trace"][0]
    assert step["analysis_deferred"] is False
    assert step["output_analysis"] == "Output excerpt: ..."
    assert "analysis_source" not in step


def test_no_output_block_without_a_deferred_step(monkeypatch):
    _result, planner = _think_with_model(
        monkeypatch, trace=[_step(output_analysis="done")],
        reply=AIMessage(content=json.dumps(USE_TOOL)), native=False,
    )
    assert "<tool_output>" not in planner.calls[0]["messages"][-1].content


# --- loaded tool docs (index mode) -------------------------------------------

def test_described_tools_stay_in_the_prompt_in_full():
    docs = all_tool_docs()
    first, second = sorted(docs)[:2]
    trace = [
        {"tool_name": "describe_tools", "tool_args": {"names": [first]}, "success": True},
        {"tool_name": "execute_httpx"},
        {"tool_name": "describe_tools", "tool_args": {"names": f"{second}, not_a_tool"}, "success": True},
        {"tool_name": "describe_tools", "tool_args": {"names": ["ignored"]}, "success": False},
    ]
    block = loaded_tool_docs(trace)
    assert block.startswith("\n\n" + LOADED_TOOL_DOCS_HEADING)
    assert docs[first] in block and docs[second] in block
    assert loaded_tool_docs([{"tool_name": "execute_httpx"}]) == ""


def test_loaded_docs_are_bounded():
    names = sorted(all_tool_docs())[:40]
    trace = [{"tool_name": "describe_tools", "tool_args": {"names": names}, "success": True}]
    lines = loaded_tool_docs(trace).splitlines()
    assert sum(line.startswith("- **") for line in lines) == 15


# --- windowed output and multiple unseen outputs -------------------------------

def test_folding_is_on_by_default():
    from app.core.config import Settings

    assert Settings.model_fields["AGENT_FOLD_OUTPUT_ANALYSIS"].default is True


def test_long_output_keeps_head_and_tail_with_evidence_pointer(monkeypatch):
    from app.services.agent.orchestrator import _latest_output_block

    monkeypatch.setattr(settings, "AGENT_FOLD_OUTPUT_WINDOW_CHARS", 300, raising=False)
    output = "HEAD-" + "x" * 5000 + "-TAIL"
    block = _latest_output_block(_step(tool_output=output, artifact_id="ev123"))
    assert "HEAD-" in block and "-TAIL" in block
    assert 'read_evidence(evidence_id="ev123"' in block
    assert "x" * 400 not in block


def test_outputs_left_by_forced_steps_are_shown_and_cleared(monkeypatch):
    trace = [
        _step(iteration=1, analysis_deferred=True, tool_output="OLDER-OUTPUT-ONE"),
        _step(iteration=2, analysis_deferred=True, tool_output="NEWEST-OUTPUT"),
    ]
    result, planner = _think_with_model(
        monkeypatch, trace=trace, reply=AIMessage(content=json.dumps(USE_TOOL)), native=False,
    )
    prompt = planner.calls[0]["messages"][-1].content
    assert "Earlier unseen output (step 1" in prompt and "OLDER-OUTPUT-ONE" in prompt
    assert "Output of your last tool call (step 2" in prompt
    assert prompt.index("OLDER-OUTPUT-ONE") < prompt.index("NEWEST-OUTPUT")
    assert [s["analysis_deferred"] for s in result["execution_trace"]] == [False, False]
