"""Native tool-call steps; malformed replies get one repair, never a fake complete."""

import asyncio
import json
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage, HumanMessage

from app.services.agent import fireteam_service, orchestrator as orchestrator_module
from app.services.agent.fireteam_service import (
    SPECIALIST_STEP_TOOL,
    SpecialistProfile,
    _prepare_step_llm,
    _response_payload,
    _run_specialist,
    _specialist_step_tool,
)
from app.services.agent.orchestrator import DECISION_TOOL_NAME, AgentOrchestrator

TARGET = "https://app.example.test"


def test_native_defaults_are_on():
    from app.core.config import Settings

    assert Settings.model_fields["AGENT_NATIVE_DECISION"].default is True
    assert Settings.model_fields["AGENT_SPECIALIST_NATIVE_STEP"].default is True


def test_step_tool_enumerates_only_the_allowlist():
    tool = _specialist_step_tool(["replay_http_request", "save_note", "save_note"])
    props = tool["function"]["parameters"]["properties"]
    assert props["tool_calls"]["items"]["properties"]["tool"]["enum"] == [
        "replay_http_request", "save_note",
    ]
    assert tool["function"]["name"] == SPECIALIST_STEP_TOOL


def test_prepare_step_llm_forces_the_tool_and_tolerates_text_models():
    seen = {}

    class Bindable:
        def bind_tools(self, tools, tool_choice=None):
            seen.update(tools=tools, choice=tool_choice)
            return "bound"

    assert _prepare_step_llm(Bindable(), ["save_note"]) == "bound"
    assert seen["choice"] == SPECIALIST_STEP_TOOL
    plain = object()
    assert _prepare_step_llm(plain, ["save_note"]) is plain


def test_response_payload_prefers_native_call_and_stores_json():
    args = {"done": False, "tool_calls": [{"tool": "save_note", "args": {}}]}
    response = SimpleNamespace(content="", tool_calls=[
        {"name": SPECIALIST_STEP_TOOL, "args": args, "id": "1"},
    ])
    payload, text = _response_payload(response)
    assert payload == args and json.loads(text) == args
    payload, text = _response_payload(SimpleNamespace(content='ok {"done": true}'))
    assert payload == {"done": True}


class _Manager:
    _credential_testing_allowed = False
    _oob_callbacks_allowed = False

    def get_tool(self, name):
        def tool():
            pass
        return tool


def _patch(monkeypatch, replies):
    kinds, calls = [], []

    async def fake_llm(_llm, messages, *, kind="", **_kw):
        kinds.append((kind, messages[-1].content if messages else ""))
        return SimpleNamespace(content=replies[min(len(kinds), len(replies)) - 1])

    async def fake_invoke(_manager, name, args, **_kwargs):
        calls.append(name)
        return fireteam_service.ToolInvocation(tool=name, args=args, success=True, summary="ok")

    monkeypatch.setattr(orchestrator_module, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    return kinds, calls


def _profile():
    return SpecialistProfile(name="bounded", role="Safe test",
                             allowed_tools=["safe_tool", "save_note"],
                             max_iterations=5, max_tools_per_iteration=2)


@pytest.mark.asyncio
async def test_specialist_prose_reply_gets_one_repair_turn(monkeypatch):
    kinds, calls = _patch(monkeypatch, [
        "I think the endpoint is probably vulnerable, let me check.",
        json.dumps({"done": False, "tool_calls": [{"tool": "safe_tool", "args": {}}]}),
        json.dumps({"done": True, "summary": "checked", "verdict": "killed"}),
    ])
    report = await _run_specialist(_profile(), "Assess", [TARGET], llm=None,
                                   tools_manager=_Manager())
    assert calls == ["safe_tool"]
    assert "not a valid step" in kinds[1][1]
    assert report.summary == "checked"


@pytest.mark.asyncio
async def test_specialist_stops_after_second_malformed_reply(monkeypatch):
    kinds, calls = _patch(monkeypatch, ["prose one", "prose two", "never reached"])
    report = await _run_specialist(_profile(), "Assess", [TARGET], llm=None,
                                   tools_manager=_Manager())
    assert len(kinds) == 2 and calls == []
    assert report.summary == "prose two"


# --- planner -------------------------------------------------------------

def _orchestrator(monkeypatch, replies):
    seen = []

    async def model(_llm, messages, **_kwargs):
        seen.append(messages)
        return replies[len(seen) - 1]

    monkeypatch.setattr(orchestrator_module, "_ledger_llm_call", model)
    import app.services.agent.observability as observability
    monkeypatch.setattr(observability, "record_llm_usage", lambda *a, **k: {"model": "m"})
    monkeypatch.setattr(observability, "model_id", lambda _llm: "m")
    return AgentOrchestrator(), seen


def _repair(orch, bad="I would run nmap next."):
    messages = [HumanMessage(content="state")]
    return asyncio.run(orch._repair_decision(
        {"target_info": {}}, object(), messages, bad, phase="informational", usage={},
    ))


def test_planner_repairs_an_unparseable_decision(monkeypatch):
    good = AIMessage(content="", tool_calls=[{
        "name": DECISION_TOOL_NAME, "id": "1",
        "args": {"thought": "t", "reasoning": "r", "action": "use_tool",
                 "tool_name": "execute_nmap", "tool_args": {"args": "-sV x"}},
    }])
    orch, seen = _orchestrator(monkeypatch, [good])
    decision, _usage = _repair(orch)
    assert decision.action == "use_tool" and decision.tool_name == "execute_nmap"
    assert seen[0][-2].content == "I would run nmap next."
    assert "not a valid decision" in seen[0][-1].content


def test_planner_asks_operator_instead_of_faking_complete(monkeypatch):
    orch, _seen = _orchestrator(monkeypatch, [AIMessage(content="still prose")])
    decision, _usage = _repair(orch)
    assert decision.action == "ask_user"
    assert decision.user_question.options == ["continue testing", "stop here"]
    assert decision.completion_reason in (None, "")


def test_parse_failure_still_marks_refusals_separately():
    orch = AgentOrchestrator()
    refusal = orch._parse_llm_decision("I can't help with that request.")
    assert refusal.reasoning == "LLM provider declined the request"
