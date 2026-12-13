"""Provider content refusal fails over to the next model (E50)."""

import asyncio

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import ConfigDict

from app.core.config import settings
from app.services.agent import model_router
from app.services.agent.model_router import (
    ResilientFallbackChatModel,
    content_refusal_reason,
    is_content_refusal_error,
    provider_breaker_key,
    reset_provider_breakers,
)


def _result(content="", **meta):
    return ChatResult(generations=[ChatGeneration(
        message=AIMessage(content=content, response_metadata=meta))])


class _Model(BaseChatModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    reply: object = None
    calls: list = []

    @property
    def _llm_type(self):
        return "fake"

    def _out(self):
        self.calls.append(1)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        return self._out()

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        return self._out()


def _chain(primary, fallback):
    reset_provider_breakers()
    return ResilientFallbackChatModel(
        primary=primary, fallbacks=[fallback], fallback_labels=["openai:gpt-4o"],
        primary_label="anthropic:claude", breaker_keys=[
            provider_breaker_key("anthropic:claude", "k1"),
            provider_breaker_key("openai:gpt-4o", "k2"),
        ],
    )


def test_structured_refusal_signals():
    assert content_refusal_reason(_result("", stop_reason="refusal")) == "stop_reason=refusal"
    assert content_refusal_reason(_result("x", finish_reason="content_filter")) \
        == "finish_reason=content_filter"
    assert content_refusal_reason(_result("x", finish_reason="SAFETY"))
    assert content_refusal_reason(_result("fine", stop_reason="end_turn")) == ""


def test_text_refusal_only_with_flag(monkeypatch):
    refusal = _result("I'm sorry, but I can't help with that.", stop_reason="end_turn")
    monkeypatch.setattr(settings, "AGENT_REFUSAL_TEXT_FAILOVER", False, raising=False)
    assert content_refusal_reason(refusal) == ""
    monkeypatch.setattr(settings, "AGENT_REFUSAL_TEXT_FAILOVER", True, raising=False)
    assert content_refusal_reason(refusal) == "refusal_text"
    long_answer = _result("I can't help noticing " + "x" * 400, stop_reason="end_turn")
    assert content_refusal_reason(long_answer) == ""
    assert content_refusal_reason(_result("", stop_reason="end_turn")) == "empty_completion"


def test_content_filter_errors_detected():
    assert is_content_refusal_error(Exception("Error code: 400 - {'code': 'content_filter'}"))
    assert not is_content_refusal_error(Exception("rate limited"))


def test_refusal_fails_over_without_tripping_breaker(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_REFUSAL_FAILOVER", True, raising=False)
    primary = _Model(reply=_result("", stop_reason="refusal"), calls=[])
    fallback = _Model(reply=_result("answer", stop_reason="stop"), calls=[])
    chain = _chain(primary, fallback)
    assert chain.invoke([HumanMessage(content="hi")]).content == "answer"
    assert asyncio.run(chain.ainvoke([HumanMessage(content="hi")])).content == "answer"
    # Not a credential problem: the primary stays eligible for the next call.
    assert not model_router._PROVIDER_BREAKERS.is_open(chain.breaker_keys[0])
    assert len(primary.calls) == 2 and len(fallback.calls) == 2


def test_content_filter_exception_fails_over(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_REFUSAL_FAILOVER", True, raising=False)
    primary = _Model(reply=Exception("Error code: 400 content_filter triggered"), calls=[])
    fallback = _Model(reply=_result("ok"), calls=[])
    chain = _chain(primary, fallback)
    assert asyncio.run(chain.ainvoke([HumanMessage(content="hi")])).content == "ok"
    assert not model_router._PROVIDER_BREAKERS.is_open(chain.breaker_keys[0])


def test_last_member_refusal_is_returned(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_REFUSAL_FAILOVER", True, raising=False)
    both = _chain(_Model(reply=_result("", stop_reason="refusal"), calls=[]),
                  _Model(reply=_result("no", finish_reason="content_filter"), calls=[]))
    out = both.invoke([HumanMessage(content="hi")])
    assert out.response_metadata["finish_reason"] == "content_filter"


def test_flag_off_returns_primary_refusal(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_REFUSAL_FAILOVER", False, raising=False)
    fallback = _Model(reply=_result("answer"), calls=[])
    chain = _chain(_Model(reply=_result("", stop_reason="refusal"), calls=[]), fallback)
    assert chain.invoke([HumanMessage(content="hi")]).content == ""
    assert fallback.calls == []
