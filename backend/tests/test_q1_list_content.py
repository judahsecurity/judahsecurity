"""q1: model replies with typed content blocks (lists) are parsed as text.

Before q1 the fireteam specialist loop and wrap-up passed ``response.content``
straight to ``_extract_json`` (``.strip()`` on a list), so any model that
returns content blocks (Anthropic extended thinking, OpenAI-compatible chunk
lists) crashed a specialist on its first turn.
"""

import json
from types import SimpleNamespace

import pytest

from app.services.agent import fireteam_service, orchestrator
from app.services.agent.fireteam_service import _extract_json, _run_specialist
from app.services.agent.llm_content import llm_text, reply_text

from tests.test_agent_efficiency import TARGET, _directive, _Manager, _profile


def _blocks(payload):
    return [
        {"type": "thinking", "thinking": "maybe {\"done\": false} first", "signature": "x"},
        {"type": "text", "text": json.dumps(payload)},
    ]


def test_llm_text_skips_reasoning_blocks():
    text = llm_text(_blocks({"done": True}))
    assert json.loads(text) == {"done": True}
    assert llm_text([{"type": "reasoning", "content": "{"}, "ok"]) == "ok"
    assert reply_text(SimpleNamespace(content=[{"type": "text", "text": "hi"}])) == "hi"
    assert reply_text("plain") == "plain"
    assert reply_text(None) == ""


def test_extract_json_accepts_list_content():
    assert _extract_json(_blocks({"done": True, "summary": "s"})) == {"done": True, "summary": "s"}


@pytest.mark.asyncio
async def test_specialist_loop_and_wrap_up_survive_list_content(monkeypatch):
    calls, kinds = [], []

    async def fake_llm(*_args, kind="", **_kwargs):
        kinds.append(kind)
        if kind == "agent_specialist_wrapup":
            payload = {"done": True, "summary": "wrapped", "verdict": "inconclusive",
                       "progress": "Tested q"}
        else:
            payload = {"tool_calls": [{"tool": "safe_tool", "args": {}}]}
        return SimpleNamespace(content=_blocks(payload))

    async def fake_invoke(_manager, name, args, **_kwargs):
        calls.append(name)
        return fireteam_service.ToolInvocation(tool=name, args=args, success=True, summary="ok")

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    report = await _run_specialist(
        _profile(), "Assess", [TARGET], llm=None, tools_manager=_Manager(),
        directive=_directive(max_tool_calls=1),
    )
    assert not report.error, report.error
    assert calls == ["safe_tool"]
    assert "agent_specialist_wrapup" in kinds
    assert "wrapped" in report.summary


def test_severity_agent_parse_accepts_list_reply():
    from app.services import severity_agent

    reply = SimpleNamespace(content=[{"type": "text", "text": '{"proposals": {"severity": "high"}}'}])
    assert severity_agent._parse(reply_text(reply)) == {"severity": "high"}


def test_orchestrator_final_answer_is_text():
    from langchain_core.messages import AIMessage

    from app.services.agent.orchestrator import AgentOrchestrator

    fake = SimpleNamespace()
    state = {"messages": [AIMessage(content=[{"type": "text", "text": "final words"}])],
             "task_complete": True}
    response = AgentOrchestrator._build_response(fake, state)
    assert response.answer == "final words"
