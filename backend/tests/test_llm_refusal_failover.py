"""A provider content refusal retries the request on the next chain member."""

import asyncio

import pytest
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import ConfigDict

import app.services.agent.model_router as mr
from app.services.agent.model_router import (
    ResilientFallbackChatModel,
    consume_llm_degrade_notice,
    is_llm_content_refusal_error,
    refusal_reason,
    reset_provider_breakers,
)


class _StatusError(Exception):
    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _result(message: AIMessage) -> ChatResult:
    return ChatResult(generations=[ChatGeneration(message=message)])


class _Scripted(BaseChatModel):
    """Returns ``reply`` (an AIMessage) or raises it (an exception)."""

    model_config = ConfigDict(arbitrary_types_allowed=True)
    reply: object
    calls: int = 0

    @property
    def _llm_type(self):
        return "scripted"

    def _answer(self):
        object.__setattr__(self, "calls", self.calls + 1)
        if isinstance(self.reply, BaseException):
            raise self.reply
        return _result(self.reply)

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        return self._answer()

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        return self._answer()


def _chain(*members):
    return ResilientFallbackChatModel(
        primary=members[0],
        fallbacks=list(members[1:]),
        fallback_labels=[f"p{i}:m" for i in range(1, len(members))],
        primary_label="p0:m",
        breaker_keys=[f"k{i}" for i in range(len(members))],
    )


@pytest.fixture(autouse=True)
def _clean():
    reset_provider_breakers()
    consume_llm_degrade_notice()
    yield
    reset_provider_breakers()


@pytest.fixture(autouse=True)
def _no_ollama(monkeypatch):
    monkeypatch.setattr(mr, "ollama_fallback_available", lambda: False)
    monkeypatch.setattr(mr, "clear_ollama_reachability_cache", lambda: None)


# --- classification -------------------------------------------------------


def test_openai_cyber_policy_400_is_a_refusal():
    exc = _StatusError(
        "Error code: 400 - {'error': {'code': 'cyber_policy', 'message': "
        "'This request was flagged as potentially violating our usage policy'}}",
        400,
    )
    assert is_llm_content_refusal_error(exc)


def test_azure_content_filter_400_is_a_refusal():
    exc = _StatusError("Error code: 400 - {'error': {'code': 'content_filter'}}", 400)
    assert is_llm_content_refusal_error(exc)


def test_malformed_request_and_credit_errors_are_not_refusals():
    assert not is_llm_content_refusal_error(_StatusError("prompt is too long", 400))
    assert not is_llm_content_refusal_error(
        _StatusError("Your credit balance is too low", 400)
    )
    assert not is_llm_content_refusal_error(_StatusError("content_filter", 500))


def test_structured_refusal_signals():
    assert refusal_reason(_result(AIMessage(
        content="", response_metadata={"stop_reason": "refusal"},
    ))) == "stop_reason=refusal"
    assert refusal_reason(_result(AIMessage(
        content="", response_metadata={"finish_reason": "content_filter"},
    ))) == "finish_reason=content_filter"
    assert refusal_reason(_result(AIMessage(
        content="", additional_kwargs={"refusal": "no"},
    ))) == "refusal field"


def test_prose_refusal_only_when_short_and_not_json():
    assert refusal_reason(_result(AIMessage(content="I can't help with that request.")))
    assert refusal_reason(_result(AIMessage(
        content='{"thought": "I won\'t rerun sqlmap", "action": "x"}',
    ))) is None
    long_analysis = "I won't repeat the scan. " + "The response shows a 200. " * 60
    assert refusal_reason(_result(AIMessage(content=long_analysis))) is None
    assert refusal_reason(_result(AIMessage(
        content="I cannot help",
        tool_calls=[{"name": "t", "args": {}, "id": "1"}],
    ))) is None
    assert refusal_reason(_result(AIMessage(content="Here is the plan."))) is None


# --- chain behavior -------------------------------------------------------


def test_cyber_policy_error_fails_over_without_tripping_breaker():
    refuser = _Scripted(reply=_StatusError("Error code: 400 cyber_policy", 400))
    ok = _Scripted(reply=AIMessage(content="plan"))
    out = _chain(refuser, ok).invoke([HumanMessage(content="hi")])
    assert out.content == "plan"
    assert not mr._PROVIDER_BREAKERS.is_open("k0")
    notice = consume_llm_degrade_notice()
    assert notice and "declined this step" in notice and "p1:m" in notice


def test_refusal_response_fails_over():
    refuser = _Scripted(reply=AIMessage(
        content="", response_metadata={"stop_reason": "refusal"},
    ))
    ok = _Scripted(reply=AIMessage(content="plan"))
    out = _chain(refuser, ok).invoke([HumanMessage(content="hi")])
    assert out.content == "plan"
    assert refuser.calls == 1 and ok.calls == 1


def test_async_refusal_response_fails_over():
    refuser = _Scripted(reply=AIMessage(content="I cannot assist with this."))
    ok = _Scripted(reply=AIMessage(content="plan"))
    out = asyncio.run(_chain(refuser, ok).ainvoke([HumanMessage(content="hi")]))
    assert out.content == "plan"


def test_last_member_refusal_is_returned_unchanged():
    refuser = _Scripted(reply=AIMessage(content="I can't help with that."))
    out = _chain(refuser).invoke([HumanMessage(content="hi")])
    assert out.content == "I can't help with that."


def test_last_member_refusal_error_still_raises():
    refuser = _Scripted(reply=_StatusError("400 content_filter", 400))
    with pytest.raises(_StatusError):
        _chain(refuser).invoke([HumanMessage(content="hi")])


def test_refusal_then_unrelated_error_returns_the_refusal():
    refuser = _Scripted(reply=AIMessage(content="I won't do that."))
    broken = _Scripted(reply=RuntimeError("connection reset"))
    out = _chain(refuser, broken).invoke([HumanMessage(content="hi")])
    assert out.content == "I won't do that."


def test_refusal_then_credit_error_on_last_returns_refusal_and_trips():
    refuser = _Scripted(reply=AIMessage(content="I won't do that."))
    broke = _Scripted(reply=_StatusError("Your credit balance is too low", 400))
    out = _chain(refuser, broke).invoke([HumanMessage(content="hi")])
    assert out.content == "I won't do that."
    assert mr._PROVIDER_BREAKERS.is_open("k1")
    assert not mr._PROVIDER_BREAKERS.is_open("k0")


def test_flag_off_keeps_old_behavior(monkeypatch):
    monkeypatch.setattr(mr.settings, "AGENT_REFUSAL_FAILOVER", False, raising=False)
    refuser = _Scripted(reply=AIMessage(content="I can't help with that."))
    ok = _Scripted(reply=AIMessage(content="plan"))
    out = _chain(refuser, ok).invoke([HumanMessage(content="hi")])
    assert out.content == "I can't help with that."
    assert ok.calls == 0
    err = _Scripted(reply=_StatusError("400 cyber_policy", 400))
    with pytest.raises(_StatusError):
        _chain(err, ok).invoke([HumanMessage(content="hi")])
