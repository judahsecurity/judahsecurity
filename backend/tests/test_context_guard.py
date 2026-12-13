"""Context-window guard before model calls (E23)."""

import asyncio
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from app.core.config import settings
from app.services.agent.context_guard import (
    ContextWindowExceeded,
    context_window_for,
    estimate_tokens,
    guard_messages,
)


def _llm(window_override=0, max_tokens=1000, model="unknown-model"):
    return SimpleNamespace(model=model, max_tokens=max_tokens)


@pytest.fixture(autouse=True)
def _window(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CONTEXT_GUARD", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_CONTEXT_WINDOW_TOKENS", 10_000, raising=False)


def _text(tokens):
    return "x" * int(tokens * 3.5)


def test_window_table(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CONTEXT_WINDOW_TOKENS", 0, raising=False)
    assert context_window_for(SimpleNamespace(model="claude-sonnet-4-6")) == 200_000
    assert context_window_for(SimpleNamespace(model_name="gpt-4o-mini")) == 128_000
    assert context_window_for(SimpleNamespace(model="claude-opus-4-6[1m]")) == 1_000_000
    assert context_window_for(SimpleNamespace(model="mystery")) is None
    wrapped = SimpleNamespace(primary=SimpleNamespace(model="qwen2.5:14b"))
    assert context_window_for(wrapped) == 32_768


def test_fitting_request_is_untouched():
    msgs = [SystemMessage(content="sys"), HumanMessage(content="hi")]
    assert guard_messages(_llm(), msgs) == msgs


def test_unknown_model_not_guarded(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CONTEXT_WINDOW_TOKENS", 0, raising=False)
    msgs = [SystemMessage(content=_text(500_000)), HumanMessage(content="hi")]
    assert guard_messages(_llm(), msgs) == msgs


def test_oldest_middle_turns_dropped_with_tool_results():
    msgs = [
        SystemMessage(content=_text(2000)),
        AIMessage(content="", tool_calls=[{"id": "t1", "name": "x", "args": {}}]),
        ToolMessage(content=_text(5000), tool_call_id="t1"),
        HumanMessage(content=_text(500)),
        AIMessage(content=_text(500)),
        HumanMessage(content="latest " + _text(1000)),
    ]
    out = guard_messages(_llm(), msgs)
    assert sum(estimate_tokens(m) for m in out) <= 9_000
    assert out[0] is msgs[0] and out[-1] is msgs[-1]
    # The tool call and its result are dropped together.
    assert not any(isinstance(m, ToolMessage) for m in out)
    assert not any(getattr(m, "tool_calls", None) for m in out)
    assert "earlier turns were removed" in out[1].content  # folded into the next user turn
    assert [type(m).__name__ for m in out] == [
        "SystemMessage", "HumanMessage", "AIMessage", "HumanMessage"]


def test_oversized_latest_turn_is_cut_in_the_middle():
    msgs = [SystemMessage(content=_text(1000)),
            HumanMessage(content="HEAD" + _text(20_000) + "TAIL")]
    out = guard_messages(_llm(), msgs)
    assert len(out) == 2
    assert out[1].content.startswith("HEAD") and out[1].content.endswith("TAIL")
    assert "removed to fit" in out[1].content
    assert sum(estimate_tokens(m) for m in out) <= 9_000


def test_protected_system_too_large_raises_clearly():
    msgs = [SystemMessage(content=_text(12_000)), HumanMessage(content="hi")]
    with pytest.raises(ContextWindowExceeded) as exc:
        guard_messages(_llm(), msgs)
    assert "context window" in str(exc.value)


def test_guard_off(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CONTEXT_GUARD", False, raising=False)
    msgs = [SystemMessage(content=_text(12_000)), HumanMessage(content="hi")]
    assert guard_messages(_llm(), msgs) == msgs


def test_ledger_call_refuses_before_sending(monkeypatch):
    from app.services.agent.orchestrator import _ledger_llm_call

    sent = []

    class LLM:
        model = "x"
        max_tokens = 1000

        async def ainvoke(self, messages):
            sent.append(messages)
            return AIMessage(content="ok")

    with pytest.raises(ContextWindowExceeded):
        asyncio.run(_ledger_llm_call(
            LLM(), [SystemMessage(content=_text(12_000)), HumanMessage(content="hi")],
            kind="agent_specialist_model"))
    assert sent == []
