"""Streaming failover in ResilientFallbackChatModel is mid-stream safe."""

import asyncio

import pytest
from app.services.agent import model_router
from app.services.agent.llm_state_store import NullLLMStateStore, set_llm_state_store
from app.services.agent.model_router import (
    ResilientFallbackChatModel,
    consume_llm_degrade_notice,
    stream_chunk_has_content,
)
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, AIMessageChunk, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatGenerationChunk, ChatResult
from pydantic import ConfigDict

CREDIT = "Your credit balance is too low to access the Anthropic API"


class Scripted(BaseChatModel):
    """Streams a script of AIMessageChunk / Exception items."""

    model_config = ConfigDict(arbitrary_types_allowed=True)
    script: list = []
    calls: list = []

    @property
    def _llm_type(self):
        return "scripted"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        raise AssertionError("invoke path must not be used by stream()")

    def _stream(self, messages, stop=None, run_manager=None, **kwargs):
        self.calls.append("stream")
        for item in self.script:
            if isinstance(item, BaseException):
                raise item
            yield ChatGenerationChunk(message=item)

    async def _astream(self, messages, stop=None, run_manager=None, **kwargs):
        self.calls.append("astream")
        for item in self.script:
            await asyncio.sleep(0)
            if isinstance(item, BaseException):
                raise item
            yield ChatGenerationChunk(message=item)


class NonStreaming(BaseChatModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    text: str = "whole"

    @property
    def _llm_type(self):
        return "nonstreaming"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=self.text))])

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        return self._generate(messages)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    set_llm_state_store(NullLLMStateStore())
    monkeypatch.setattr(model_router, "ollama_fallback_available", lambda: False)
    model_router.reset_provider_breakers()
    consume_llm_degrade_notice()
    yield
    model_router.reset_provider_breakers()
    set_llm_state_store(None)


def _opening():
    # Anthropic message_start: no output, only usage metadata.
    return AIMessageChunk(content="", usage_metadata={"input_tokens": 5, "output_tokens": 0, "total_tokens": 5})


def _wrap(primary, *fallbacks):
    return ResilientFallbackChatModel(
        primary=primary,
        fallbacks=list(fallbacks),
        fallback_labels=[f"fallback{i}:m" for i in range(len(fallbacks))],
        primary_label="anthropic:claude",
        breaker_keys=["anthropic:claude|k", *[f"fallback{i}:m|k" for i in range(len(fallbacks))]],
    )


def _text(chunks):
    return "".join(c.content for c in chunks if isinstance(c.content, str))


def test_failover_before_any_chunk():
    primary = Scripted(script=[Exception(CREDIT)], calls=[])
    backup = Scripted(script=[AIMessageChunk(content="hel"), AIMessageChunk(content="lo")], calls=[])
    out = list(_wrap(primary, backup).stream([HumanMessage(content="hi")]))
    assert _text(out) == "hello"
    assert "Continuing with fallback0:m" in (consume_llm_degrade_notice() or "")
    assert model_router._PROVIDER_BREAKERS.is_open("anthropic:claude|k")


def test_opening_events_are_held_so_late_error_still_fails_over():
    primary = Scripted(script=[_opening(), AIMessageChunk(content=""), Exception(CREDIT)], calls=[])
    backup = Scripted(script=[AIMessageChunk(content="from backup")], calls=[])
    out = list(_wrap(primary, backup).stream([HumanMessage(content="hi")]))
    assert _text(out) == "from backup"
    # The primary's held usage chunk was dropped, not spliced in front.
    assert all((getattr(c, "usage_metadata", None) or {}).get("input_tokens") != 5 for c in out)


def test_error_after_content_is_surfaced_not_spliced():
    primary = Scripted(script=[_opening(), AIMessageChunk(content="partial"), Exception(CREDIT)], calls=[])
    backup = Scripted(script=[AIMessageChunk(content="SPLICED")], calls=[])
    seen = []
    with pytest.raises(Exception, match="credit balance"):
        for chunk in _wrap(primary, backup).stream([HumanMessage(content="hi")]):
            seen.append(chunk)
    assert "partial" in _text(seen)
    assert "SPLICED" not in _text(seen)
    assert backup.calls == []
    # The bad key still cools off for the next call.
    assert model_router._PROVIDER_BREAKERS.is_open("anthropic:claude|k")


def test_tool_call_chunk_counts_as_content():
    tool = AIMessageChunk(content="", tool_call_chunks=[{"name": "x", "args": "", "id": "1", "index": 0}])
    assert stream_chunk_has_content(ChatGenerationChunk(message=tool))
    assert not stream_chunk_has_content(ChatGenerationChunk(message=_opening()))
    empty_block = AIMessageChunk(content=[{"type": "text", "text": "", "index": 0}])
    assert not stream_chunk_has_content(ChatGenerationChunk(message=empty_block))
    primary = Scripted(script=[tool, Exception(CREDIT)], calls=[])
    backup = Scripted(script=[AIMessageChunk(content="x")], calls=[])
    with pytest.raises(Exception):
        list(_wrap(primary, backup).stream([HumanMessage(content="hi")]))
    assert backup.calls == []


def test_non_credit_error_is_not_failed_over():
    primary = Scripted(script=[Exception("connection reset by peer")], calls=[])
    backup = Scripted(script=[AIMessageChunk(content="x")], calls=[])
    with pytest.raises(Exception, match="connection reset"):
        list(_wrap(primary, backup).stream([HumanMessage(content="hi")]))
    assert backup.calls == []


def test_all_members_fail_raises_last_error():
    primary = Scripted(script=[Exception(CREDIT)], calls=[])
    backup = Scripted(script=[Exception("insufficient_quota")], calls=[])
    with pytest.raises(Exception, match="insufficient_quota"):
        list(_wrap(primary, backup).stream([HumanMessage(content="hi")]))


def test_empty_stream_flushes_held_chunks():
    primary = Scripted(script=[_opening()], calls=[])
    out = list(_wrap(primary).stream([HumanMessage(content="hi")]))
    assert any((getattr(c, "usage_metadata", None) or {}).get("input_tokens") == 5 for c in out)


def test_non_streaming_fallback_member_yields_one_chunk():
    primary = Scripted(script=[Exception(CREDIT)], calls=[])
    out = list(_wrap(primary, NonStreaming(text="atomic")).stream([HumanMessage(content="hi")]))
    assert _text(out) == "atomic"


def test_invoke_keeps_atomic_generate_path():
    wrapped = _wrap(NonStreaming(text="a"))
    assert wrapped._should_stream(async_api=False) is False
    assert wrapped._should_stream(async_api=False, stream=True) is True
    assert wrapped.invoke([HumanMessage(content="hi")]).content == "a"


def test_async_failover_before_content_and_surface_after():
    async def collect(model):
        return [c async for c in model.astream([HumanMessage(content="hi")])]

    primary = Scripted(script=[_opening(), Exception(CREDIT)], calls=[])
    backup = Scripted(script=[AIMessageChunk(content="async ok")], calls=[])
    assert _text(asyncio.run(collect(_wrap(primary, backup)))) == "async ok"
    assert backup.calls == ["astream"]

    model_router.reset_provider_breakers()
    primary = Scripted(script=[AIMessageChunk(content="part"), Exception(CREDIT)], calls=[])
    backup = Scripted(script=[AIMessageChunk(content="SPLICED")], calls=[])
    with pytest.raises(Exception, match="credit balance"):
        asyncio.run(collect(_wrap(primary, backup)))
    assert backup.calls == []


def test_async_non_streaming_member():
    async def collect(model):
        return [c async for c in model.astream([HumanMessage(content="hi")])]

    primary = Scripted(script=[Exception(CREDIT)], calls=[])
    assert _text(asyncio.run(collect(_wrap(primary, NonStreaming(text="agen"))))) == "agen"
