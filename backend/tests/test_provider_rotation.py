"""AGENT_PROVIDER_ROTATION: successive specialist runs alternate providers."""

import asyncio
import json
from types import SimpleNamespace

import pytest

from app.services.agent import model_router
from app.services.agent.model_router import (
    LLMTask,
    get_llm_for_task,
    pick_rotation_candidate,
    provider_breaker_key,
    resolve_model_spec_for_task,
    resolved_model_label,
)

KEYS = {"anthropic": "sk-ant-test", "openai": "sk-openai-test"}


@pytest.fixture(autouse=True)
def _router(monkeypatch):
    """Two keyed providers, fake SDK clients, no Ollama, fresh breakers/cursors."""
    keys = dict(KEYS)
    monkeypatch.setattr(model_router, "resolve_llm_key", lambda _db, p, _org=None: keys.get(p))
    monkeypatch.setattr(model_router, "_settings_key_for_provider", lambda _p: None)
    monkeypatch.setattr(model_router, "ollama_fallback_available", lambda: False)
    monkeypatch.setattr(model_router, "ollama_is_reachable", lambda *_a, **_k: False)
    monkeypatch.setattr(
        model_router, "build_chat_model",
        lambda provider, model, _key, **_kw: SimpleNamespace(provider=provider, model=model),
    )
    monkeypatch.setattr(model_router.settings, "AI_PROVIDER", "anthropic", raising=False)
    monkeypatch.setattr(model_router.settings, "ANTHROPIC_MODEL", "claude-sonnet-4-6", raising=False)
    monkeypatch.setattr(model_router.settings, "OPENAI_MODEL", "gpt-4o", raising=False)
    monkeypatch.setattr(model_router.settings, "AGENT_PROVIDER_ROTATION", True, raising=False)
    model_router.reset_provider_breakers()
    model_router.reset_provider_rotation()
    yield keys
    model_router.reset_provider_breakers()
    model_router.reset_provider_rotation()


def _run(org=1, task=LLMTask.OFFENSIVE, scope="session-a", cfg=None):
    llm = get_llm_for_task(None, org, task, agent_config=cfg or {}, rotation_scope=scope)
    return resolved_model_label(llm)


def test_successive_specialists_alternate_providers():
    labels = [_run() for _ in range(4)]
    assert labels == [
        "anthropic:claude-sonnet-4-6", "openai:gpt-4o",
        "anthropic:claude-sonnet-4-6", "openai:gpt-4o",
    ]


def test_rotated_run_keeps_breaker_failover_chain():
    _run()
    db = object()  # the fallback builder looks up keys only with a session
    llm = get_llm_for_task(db, 1, LLMTask.OFFENSIVE, agent_config={}, rotation_scope="session-a")
    assert llm.primary_label == "openai:gpt-4o"
    assert llm.fallback_labels == ["anthropic:claude-sonnet-4-6"]


def test_tripped_provider_is_skipped():
    model_router._PROVIDER_BREAKERS.trip(provider_breaker_key("openai:gpt-4o", KEYS["openai"]))
    assert {_run() for _ in range(3)} == {"anthropic:claude-sonnet-4-6"}


def test_all_tripped_falls_back_to_task_routing():
    for label, key in (("anthropic:claude-sonnet-4-6", KEYS["anthropic"]),
                       ("openai:gpt-4o", KEYS["openai"])):
        model_router._PROVIDER_BREAKERS.trip(provider_breaker_key(label, key))
    assert pick_rotation_candidate(None, 1, {}, LLMTask.OFFENSIVE, "session-a") is None
    assert [_run() for _ in range(2)] == ["anthropic:claude-sonnet-4-6"] * 2


def test_setting_off_leaves_resolved_model_unchanged(monkeypatch):
    monkeypatch.setattr(model_router.settings, "AGENT_PROVIDER_ROTATION", False)
    expected = resolve_model_spec_for_task({}, LLMTask.OFFENSIVE)
    assert expected == "anthropic:claude-sonnet-4-6"
    assert [_run() for _ in range(3)] == [expected] * 3
    no_scope = get_llm_for_task(None, 1, LLMTask.OFFENSIVE, agent_config={})
    assert resolved_model_label(no_scope) == expected


def test_no_scope_means_no_rotation():
    labels = {
        resolved_model_label(get_llm_for_task(None, 1, LLMTask.OFFENSIVE, agent_config={}))
        for _ in range(3)
    }
    assert labels == {"anthropic:claude-sonnet-4-6"}


def test_single_keyed_provider_does_not_rotate(_router):
    _router.pop("openai")
    assert [_run() for _ in range(2)] == ["anthropic:claude-sonnet-4-6"] * 2


def test_rotation_state_is_per_org_and_per_session():
    assert _run(org=1) == "anthropic:claude-sonnet-4-6"
    # Another organization (and another session) starts its own cursor.
    assert _run(org=2) == "anthropic:claude-sonnet-4-6"
    assert _run(org=1, scope="session-b") == "anthropic:claude-sonnet-4-6"
    assert _run(org=1) == "openai:gpt-4o"


def test_rotation_stays_within_task_tier():
    labels = [_run(task=LLMTask.RECON) for _ in range(2)]
    assert labels == ["anthropic:claude-haiku-4-5", "openai:gpt-4o-mini"]


def test_recon_pool_excludes_providers_without_cheap_tier(_router):
    _router.pop("openai")
    _router["groq"] = "gsk-test"
    # Groq has no known recon-tier model, so recon does not rotate onto it.
    assert [_run(task=LLMTask.RECON) for _ in range(2)] == ["anthropic:claude-haiku-4-5"] * 2
    assert _run(task=LLMTask.OFFENSIVE) == "anthropic:claude-sonnet-4-6"
    assert _run(task=LLMTask.OFFENSIVE).startswith("groq:")


def test_vision_never_rotates():
    assert pick_rotation_candidate(None, 1, {}, LLMTask.VISION, "session-a") is None


def test_explicit_pool_per_task(_router):
    _router["deepseek"] = "sk-ds-test"
    cfg = {"task_models": {"rotation": {
        "offensive": ["openai:gpt-4o", "deepseek:deepseek-chat", "kimi:kimi-k3"],
    }}}
    # kimi has no key here, so it is not in the pool.
    labels = [_run(cfg=cfg) for _ in range(3)]
    assert labels == ["openai:gpt-4o", "deepseek:deepseek-chat", "openai:gpt-4o"]
    # A task the dict does not name uses the implicit pool.
    assert _run(cfg=cfg, task=LLMTask.REPORT) == "anthropic:claude-sonnet-4-6"


def test_explicit_provider_list_limits_pool(_router):
    _router["deepseek"] = "sk-ds-test"
    cfg = {"task_models": {"rotation": ["deepseek", "anthropic"]}}
    labels = [_run(cfg=cfg) for _ in range(3)]
    assert labels == [
        "deepseek:deepseek-v4-pro", "anthropic:claude-sonnet-4-6", "deepseek:deepseek-v4-pro",
    ]


def test_candidate_repr_hides_key():
    candidate = pick_rotation_candidate(None, 1, {}, LLMTask.OFFENSIVE, "session-a")
    assert KEYS["anthropic"] not in repr(candidate)


@pytest.mark.asyncio
async def test_concurrent_runs_split_evenly():
    async def one():
        await asyncio.sleep(0)
        return _run()

    labels = await asyncio.gather(*(one() for _ in range(10)))
    assert labels.count("anthropic:claude-sonnet-4-6") == 5
    assert labels.count("openai:gpt-4o") == 5


@pytest.mark.asyncio
async def test_specialist_records_assigned_model_in_token_usage(monkeypatch):
    from app.services.agent import fireteam_service, orchestrator
    from app.services.agent.fireteam_service import SpecialistProfile, _run_specialist
    from app.services.agent.observability import add_usage_records

    async def fake_llm(*_args, **_kwargs):
        return SimpleNamespace(
            content=json.dumps({"done": True, "summary": "nothing found"}),
            usage_metadata={"input_tokens": 1000, "output_tokens": 100},
        )

    class Manager:
        _credential_testing_allowed = False
        _oob_callbacks_allowed = False

        def __init__(self):
            self._pending_llm_usage = []

        def get_tool(self, _name):
            return None

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    _run(task=LLMTask.RECON)  # the first recon specialist took anthropic
    llm = get_llm_for_task(None, 1, LLMTask.RECON, agent_config={}, rotation_scope="session-a")
    manager = Manager()
    report = await _run_specialist(
        SpecialistProfile(name="web_recon", role="Recon", allowed_tools=[], llm_task="recon"),
        "Map the app", ["https://app.example.test"], llm=llm, tools_manager=manager,
    )
    assert report.model == "openai:gpt-4o-mini"
    assert report.token_usage["calls"][0]["model"] == "openai:gpt-4o-mini"
    assert report.token_usage["calls"][0]["task"] == "recon"
    assert report.token_usage["cost_usd"] == pytest.approx((1000 * 0.15 + 100 * 0.60) / 1e6)

    state = {"token_usage": None}
    assert add_usage_records(state, manager._pending_llm_usage) == 1
    call = state["token_usage"]["calls"][0]
    assert (call["model"], call["agent"]) == ("openai:gpt-4o-mini", "web_recon")
    assert state["token_usage"]["input_tokens"] == 1000
    assert fireteam_service.SpecialistReport(specialist="x", role="", mission="", summary="").model == ""
