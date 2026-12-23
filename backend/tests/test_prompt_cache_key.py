"""OpenAI prompt_cache_key routing: only official OpenAI members get the field."""

from types import SimpleNamespace

from app.services.agent import model_router as mr


class ChatOpenAI:  # name matters: the check is by class name, like the real one
    def __init__(self, base=None, extra=None):
        self.openai_api_base = base
        self.extra_body = extra


class ChatAnthropic:
    pass


def test_only_official_openai_gets_the_key():
    assert mr.prompt_cache_kwargs(ChatOpenAI(), "s1:planner") == {
        "extra_body": {"prompt_cache_key": "s1:planner"}}
    assert mr.prompt_cache_kwargs(ChatOpenAI(extra={"a": 1}), "k")["extra_body"] == {
        "a": 1, "prompt_cache_key": "k"}
    assert mr.prompt_cache_kwargs(ChatOpenAI(base="https://openrouter.ai/api/v1"), "k") == {}
    assert mr.prompt_cache_kwargs(ChatAnthropic(), "k") == {}
    assert mr.prompt_cache_kwargs(ChatOpenAI(), "") == {}


def test_fallback_wrapper_passes_the_key_to_each_member_its_own_way():
    kwargs = {mr.CACHE_KEY_KWARG: "s1:planner", "temperature": 0}
    assert mr.per_model_kwargs(ChatOpenAI(), kwargs) == {
        "temperature": 0, "extra_body": {"prompt_cache_key": "s1:planner"}}
    assert mr.per_model_kwargs(ChatAnthropic(), kwargs) == {"temperature": 0}
    assert mr.per_model_kwargs(ChatAnthropic(), {"temperature": 0}) == {"temperature": 0}
