"""Reasoning mode is off by default per task tier, and retired DeepSeek names map forward."""

from types import SimpleNamespace

import pytest

from app.models.api_config import ExternalService
from app.services.agent import llm_factory
from app.services.agent.llm_factory import (
    build_chat_model, current_model_name, thinking_for_task,
)
from app.services.agent.observability import estimate_cost_usd


@pytest.mark.parametrize("spec,task,expected", [
    ("off", "offensive", False),
    ("on", "reasoning", True),
    ("provider", "report", None),
    ("off,reasoning=provider", "reasoning", None),
    ("off,reasoning=provider", "offensive", False),
    ("on, recon = off", "recon", False),
    ("bogus", "offensive", False),
    ("", None, False),
])
def test_thinking_for_task(spec, task, expected):
    assert thinking_for_task(task, spec) is expected


def test_retired_deepseek_names_map_to_current_models():
    assert current_model_name(ExternalService.DEEPSEEK, "deepseek-chat") == "deepseek-flash"
    assert current_model_name(ExternalService.DEEPSEEK, "deepseek-reasoner") == "deepseek-v4-pro"
    assert current_model_name(ExternalService.DEEPSEEK, "deepseek-v4-pro") == "deepseek-v4-pro"
    # Only DeepSeek's own names are remapped.
    assert current_model_name(ExternalService.OPENROUTER, "deepseek-chat") == "deepseek-chat"
    assert llm_factory.DEFAULT_MODEL_BY_PROVIDER[ExternalService.DEEPSEEK] == "deepseek-v4-pro"


def test_deepseek_gets_the_thinking_switch_in_the_body():
    off = build_chat_model(ExternalService.DEEPSEEK, "deepseek-chat", "k", use_cache=False,
                           thinking=False)
    assert off.model_name == "deepseek-flash"
    assert off.extra_body == {"thinking": {"type": "disabled"}}
    on = build_chat_model(ExternalService.DEEPSEEK, "deepseek-v4-pro", "k", use_cache=False,
                          thinking=True)
    assert on.extra_body == {"thinking": {"type": "enabled"}}
    default = build_chat_model(ExternalService.DEEPSEEK, "deepseek-v4-pro", "k",
                               use_cache=False, thinking=None)
    assert not default.extra_body


def test_build_follows_the_setting_when_not_told(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_MODEL_THINKING", "on", raising=False)
    llm = build_chat_model(ExternalService.DEEPSEEK, "deepseek-v4-pro", "k", use_cache=False)
    assert llm.extra_body == {"thinking": {"type": "enabled"}}


def test_other_providers_get_no_extra_body():
    llm = build_chat_model(ExternalService.OPENAI, "gpt-4o", "k", use_cache=False, thinking=False)
    assert not llm.extra_body


def test_thinking_is_part_of_the_cache_key():
    a = build_chat_model(ExternalService.DEEPSEEK, "deepseek-v4-pro", "k", thinking=False)
    b = build_chat_model(ExternalService.DEEPSEEK, "deepseek-v4-pro", "k", thinking=None)
    assert a is not b


def test_router_passes_the_task_tier_setting(monkeypatch):
    from app.core.config import settings
    from app.services.agent import model_router

    monkeypatch.setattr(settings, "AGENT_MODEL_THINKING", "on,offensive=off", raising=False)
    seen = {}

    def fake_build(provider, model, api_key, **kw):
        seen.setdefault("calls", []).append((provider, model, kw.get("thinking")))
        return SimpleNamespace()

    monkeypatch.setattr(model_router, "build_chat_model", fake_build)
    monkeypatch.setattr(model_router, "_attach_credit_fallback",
                        lambda primary, provider, **kw: seen.update(fallback=kw.get("thinking")))
    monkeypatch.setattr(model_router, "resolve_llm_key", lambda *a, **k: "key")
    config = {"task_models": {"offensive": "deepseek:deepseek-v4-pro",
                              "reasoning": "deepseek:deepseek-v4-pro"}}
    model_router.get_llm_for_task(None, None, "offensive", agent_config=config)
    model_router.get_llm_for_task(None, None, "reasoning", agent_config=config)
    assert [c[2] for c in seen["calls"]] == [False, True]


def test_deepseek_v4_cost_uses_its_cache_hit_rate():
    # The write-up's run: 6.65M input (6.34M cache reads) + 78k output on V4 Pro
    # cost about $0.49 at off-peak rates; peak rates are double.
    cost = estimate_cost_usd("deepseek-v4-pro", 6_650_000, 78_000, cache_read_tokens=6_340_000)
    assert 0.95 <= cost <= 1.05
