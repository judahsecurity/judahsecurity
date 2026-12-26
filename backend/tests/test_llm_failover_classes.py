"""Refusals and transient errors fail over without benching the provider."""

import pytest
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import ConfigDict

from app.services.agent import model_router as mr

CALLS = []


class Status(Exception):
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


class Member(BaseChatModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    error: object = None
    name_: str = "m"

    @property
    def _llm_type(self):
        return "member"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        CALLS.append(self.name_)
        if self.error is not None:
            raise self.error
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=self.name_))])

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        return self._generate(messages, stop=stop, run_manager=run_manager, **kwargs)


def _chain(error):
    return mr.ResilientFallbackChatModel(
        primary=Member(error=error, name_="primary"), fallbacks=[Member(name_="backup")],
        fallback_labels=["openai:gpt"], primary_label="anthropic:claude",
        breaker_keys=[mr.provider_breaker_key("anthropic:claude", "k1"),
                      mr.provider_breaker_key("openai:gpt", "k2")])


@pytest.mark.parametrize("error, kind", [
    (Status("Error code: 400 - {'error': {'code': 'cyber_policy', 'message': 'flagged'}}", 400), "soft"),
    (Status("content_policy_violation", 400), "soft"),
    (Status("Overloaded", 529), "soft"),
    (Status("Internal server error", 500), "soft"),
    (Status("Rate limit reached for requests per minute", 429), "soft"),
    (Status("Quota exceeded for quota metric 'generate_requests_per_minute'", 429), "soft"),
    (Status("Your credit balance is too low to access the API", 400), "hard"),
    (Status("You exceeded your current quota, please check your plan and billing details", 429), "hard"),
    (Status("invalid x-api-key", 401), "hard"),
    (Status("messages: field required", 400), "raise"),
])
def test_classification(error, kind):
    assert mr.classify_llm_failure(error) == kind


def test_rate_limit_wording_is_not_exhausted_credit():
    assert not mr.is_llm_credit_or_quota_error(
        Status("Quota exceeded for quota metric 'Generate requests per minute'"))
    assert mr.is_llm_credit_or_quota_error(Status("insufficient_quota: billing hard limit"))


@pytest.mark.parametrize("error", [
    Status("Error code: 400 - cyber_policy", 400),
    Status("Overloaded", 529),
])
def test_soft_failures_fail_over_and_leave_the_breaker_closed(error):
    mr.reset_provider_breakers()
    CALLS.clear()
    try:
        assert _chain(error).invoke([HumanMessage(content="hi")]).content == "backup"
        assert CALLS == ["primary", "backup"]
        CALLS.clear()
        _chain(error).invoke([HumanMessage(content="hi")])
        assert CALLS == ["primary", "backup"]   # primary is tried again next time
    finally:
        mr.reset_provider_breakers()


def test_malformed_requests_still_raise_without_failover():
    mr.reset_provider_breakers()
    CALLS.clear()
    with pytest.raises(Status):
        _chain(Status("messages: field required", 400)).invoke([HumanMessage(content="hi")])
    assert CALLS == ["primary"]
