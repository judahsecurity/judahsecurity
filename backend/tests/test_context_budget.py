"""Context telemetry, size-based compaction, overflow recovery, window-aware fallback."""

import asyncio

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from app.services.agent import context_telemetry as ct
from app.services.agent import model_router as mr


def test_measure_splits_the_request_without_content():
    messages = [
        SystemMessage(content=[{"type": "text", "text": "S" * 100, "cache_control": {"type": "ephemeral"}},
                               {"type": "text", "text": "D" * 40}]),
        HumanMessage(content="open the app"),
        AIMessage(content="A" * 30),
        HumanMessage(content='{"tool_results": [{"x": 1}]}'),
    ]
    sizes = ct.measure(messages)
    assert sizes == {"system_static": 100, "system_dynamic": 40, "user": 12,
                     "tool_results": 28, "assistant": 30}
    assert ct.estimate_tokens(messages) == int(210 / 3.5)


def test_record_and_summary_per_call_kind():
    ct.record("s-ctx", "agent_planner", {"system_static": 700, "user": 0, "tool_results": 0,
                                         "assistant": 0, "system_dynamic": 0})
    ct.record("s-ctx", "agent_planner", {"system_static": 700, "tool_results": 700})
    summary = ct.summary(ct.snapshot("s-ctx"))
    assert summary["agent_planner"]["calls"] == 2
    assert summary["agent_planner"]["avg_tokens"] == round(2100 / 2 / 3.5)
    assert summary["agent_planner"]["share"]["system_static"] == pytest.approx(0.667, abs=1e-3)
    assert ct.snapshot("nobody") == {}


def test_overflow_errors_are_recognised():
    assert ct.is_context_overflow(Exception("prompt is too long: 210000 tokens > 200000 maximum"))
    assert ct.is_context_overflow(Exception("This model's maximum context length is 128000 tokens"))
    assert not ct.is_context_overflow(Exception("rate limit"))


def test_ledger_call_records_size_and_requests_compaction_on_overflow(monkeypatch):
    from app.services.agent import orchestrator, run_control
    from app.services.agent.tools import current_session_id

    class Overflowing:
        async def ainvoke(self, _messages):
            raise Exception("prompt is too long: 230000 tokens > 200000 maximum")

    token = current_session_id.set("s-overflow")
    try:
        with pytest.raises(Exception):
            asyncio.run(orchestrator._ledger_llm_call(
                Overflowing(), [HumanMessage(content="x" * 70)], kind="agent_planner"))
    finally:
        current_session_id.reset(token)
    assert ct.snapshot("s-overflow")["agent_planner"]["user"] == 70
    assert run_control.consume_compact("s-overflow") is True


def test_trace_compacts_by_size_not_only_step_count(monkeypatch):
    from app.core.config import settings
    from app.services.agent.session_ops import should_auto_compact

    monkeypatch.setattr(settings, "AGENT_COMPACT_TRACE_STEPS", 24)
    monkeypatch.setattr(settings, "AGENT_COMPACT_TRACE_CHARS", 10_000)
    small = [{"thought": "t", "tool_output": "o"} for _ in range(6)]
    big = [{"thought": "t", "tool_output": "o" * 3000} for _ in range(6)]
    assert not should_auto_compact(small)
    assert should_auto_compact(big)
    assert not should_auto_compact(big[:3])   # too short to shrink
    monkeypatch.setattr(settings, "AGENT_COMPACT_TRACE_CHARS", 0)
    assert not should_auto_compact(big)


def test_small_window_fallback_is_skipped_for_a_big_request(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_OLLAMA_CONTEXT_TOKENS", 8192)
    assert mr._context_window("ollama:llama3") == 8192
    assert mr._context_window("anthropic:claude") == 200_000
    assert mr._context_window("somegateway:x") is None

    from langchain_core.language_models.chat_models import BaseChatModel
    from langchain_core.outputs import ChatGeneration, ChatResult
    from pydantic import ConfigDict

    class Member(BaseChatModel):
        model_config = ConfigDict(arbitrary_types_allowed=True)
        name_: str = "m"

        @property
        def _llm_type(self):
            return "member"

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            return ChatResult(generations=[ChatGeneration(message=AIMessage(content=self.name_))])

    chain = mr.ResilientFallbackChatModel(
        primary=Member(name_="ollama"), fallbacks=[Member(name_="claude")],
        fallback_labels=["anthropic:claude"], primary_label="ollama:llama3",
        breaker_keys=["k-ollama", "k-claude"])
    big = [HumanMessage(content="x" * 100_000)]          # ~28k tokens
    small = [HumanMessage(content="hello")]
    assert chain._eligible(big) == [1]
    assert chain._eligible(small) == [0, 1]
    only_small = mr.ResilientFallbackChatModel(
        primary=Member(name_="ollama"), fallbacks=[], fallback_labels=[],
        primary_label="ollama:llama3", breaker_keys=["k-only"])
    assert only_small._eligible(big) == [0]               # never left with nothing to try
