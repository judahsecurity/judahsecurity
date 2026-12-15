"""f6: LLM profile rate limits, thinking budget and reasoning effort. No provider calls."""

from __future__ import annotations

import asyncio
import ipaddress
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import ConfigDict
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.services import coordination
from app.services.agent import llm_factory, llm_profiles, llm_rate_limit as rl
from app.services.agent.model_router import (
    ResilientFallbackChatModel, provider_breaker_key, reset_provider_breakers,
)


@pytest.fixture(autouse=True)
def _clean():
    rl.reset_local()
    yield
    rl.reset_local()


class _Clock:
    def __init__(self, now=1000.0):
        self.now = now
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def test_windows():
    assert rl.windows(None, None) == []
    assert rl.windows(2.7, None) == [("s", 2, 1.0)]
    assert rl.windows(0.5, 30) == [("s", 1, 2.0), ("m", 30, 60.0)]
    assert rl.limits_of({"rate_per_minute": 5}) == [("m", 5, 60.0)]


def test_acquire_waits_for_next_window():
    clock = _Clock(1000.0)
    limits = rl.windows(2, None)
    assert rl.acquire(1, limits, max_wait=5, clock=clock, sleep=clock.sleep) == 0
    assert rl.acquire(1, limits, max_wait=5, clock=clock, sleep=clock.sleep) == 0
    waited = rl.acquire(1, limits, max_wait=5, clock=clock, sleep=clock.sleep)
    assert waited == pytest.approx(1.0) and clock.slept
    # Other profiles have their own budget.
    assert rl.acquire(2, limits, max_wait=0, clock=clock, sleep=clock.sleep) == 0


def test_acquire_raises_past_budget():
    clock = _Clock(1000.0)
    limits = rl.windows(None, 1)
    rl.acquire(7, limits, max_wait=1, clock=clock, sleep=clock.sleep)
    with pytest.raises(rl.ProfileRateLimited) as info:
        rl.acquire(7, limits, max_wait=1, clock=clock, sleep=clock.sleep)
    assert info.value.profile_id == 7 and clock.slept == []


def test_acquire_async():
    clock = _Clock(1000.0)
    limits = rl.windows(None, 1)
    asyncio.run(rl.acquire_async(3, limits, max_wait=0, clock=clock))
    with pytest.raises(rl.ProfileRateLimited):
        asyncio.run(rl.acquire_async(3, limits, max_wait=0, clock=clock))


def test_counter_is_shared_through_coordination():
    backend = coordination.MemoryBackend()
    first = coordination.Coordinator(backend, process_id="p1", distributed=True)
    second = coordination.Coordinator(backend, process_id="p2", distributed=True)
    clock = _Clock(1000.0)
    limits = rl.windows(None, 2)
    previous = coordination.set_coordinator(first)
    try:
        rl.acquire(9, limits, max_wait=0, clock=clock, sleep=clock.sleep)
        coordination.set_coordinator(second)
        rl.acquire(9, limits, max_wait=0, clock=clock, sleep=clock.sleep)
        rl.reset_local()  # the local fallback holds nothing: the count is shared
        with pytest.raises(rl.ProfileRateLimited):
            rl.acquire(9, limits, max_wait=0, clock=clock, sleep=clock.sleep)
        assert first.incr("x", 5) == 1 and second.incr("x", 5) == 2
    finally:
        coordination.set_coordinator(previous)


def test_non_distributed_coordinator_falls_back_to_local():
    local = coordination.Coordinator(coordination.MemoryBackend(), distributed=False)
    assert local.incr("x", 5) is None
    previous = coordination.set_coordinator(local)
    try:
        clock = _Clock()
        rl.acquire(4, rl.windows(None, 1), max_wait=0, clock=clock, sleep=clock.sleep)
        with pytest.raises(rl.ProfileRateLimited):
            rl.acquire(4, rl.windows(None, 1), max_wait=0, clock=clock, sleep=clock.sleep)
    finally:
        coordination.set_coordinator(previous)


# --- model router failover -----------------------------------------------------------

_CALLS: list = []


class _Model(BaseChatModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    name_: str = ""

    @property
    def _llm_type(self):
        return "fake"

    def _out(self):
        _CALLS.append(self.name_)
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=self.name_))])

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        return self._out()

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        return self._out()


def _chain(monkeypatch, primary_meta, fallback_meta=None):
    from app.core.config import settings

    monkeypatch.setattr(settings, "LLM_PROFILE_RATE_LIMIT_MAX_WAIT_SECONDS", 0.0)
    reset_provider_breakers()
    _CALLS.clear()
    calls = _CALLS
    primary = _Model(name_="primary")
    fallbacks = [_Model(name_="fallback")] if fallback_meta is not None else []
    metas = [primary_meta] + ([fallback_meta] if fallback_meta is not None else [])
    labels = ["a:primary", "b:fallback"][:len(metas)]
    model = ResilientFallbackChatModel(
        primary=primary, fallbacks=fallbacks, fallback_labels=labels[1:], primary_label=labels[0],
        breaker_keys=[provider_breaker_key(label, str(i)) for i, label in enumerate(labels)],
        member_meta=[{"label": label, **meta} for label, meta in zip(labels, metas)])
    return model, calls


def test_router_fails_over_when_profile_is_at_rate(monkeypatch):
    model, calls = _chain(monkeypatch, {"profile_id": 11, "rate_per_minute": 1},
                          {"profile_id": 12})
    assert model.invoke([HumanMessage(content="hi")]).content == "primary"
    assert model.invoke([HumanMessage(content="hi")]).content == "fallback"
    assert asyncio.run(model.ainvoke([HumanMessage(content="hi")])).content == "fallback"
    assert calls == ["primary", "fallback", "fallback"]


def test_router_raises_when_last_member_is_at_rate(monkeypatch):
    model, calls = _chain(monkeypatch, {"profile_id": 21, "rate_per_minute": 1})
    model.invoke([HumanMessage(content="hi")])
    with pytest.raises(rl.ProfileRateLimited):
        model.invoke([HumanMessage(content="hi")])
    assert calls == ["primary"]


def test_router_without_limits_is_unchanged(monkeypatch):
    model, calls = _chain(monkeypatch, {"profile_id": 31})
    for _ in range(5):
        model.invoke([HumanMessage(content="hi")])
    assert len(calls) == 5


# --- validation and model kwargs ------------------------------------------------------

def test_validate_reasoning_fields():
    out = llm_profiles.validate_reasoning_fields(
        "anthropic", rate_per_second="0.5", rate_per_minute=60, thinking_budget_tokens=2048,
        max_output_tokens=8192)
    assert out == {"rate_per_second": 0.5, "rate_per_minute": 60,
                   "thinking_budget_tokens": 2048, "reasoning_effort": None}
    assert llm_profiles.validate_reasoning_fields("openai", reasoning_effort="HIGH")[
        "reasoning_effort"] == "high"
    assert llm_profiles.validate_reasoning_fields("openai", thinking_budget_tokens=0)[
        "thinking_budget_tokens"] is None


@pytest.mark.parametrize("fmt,fields", [
    ("openai", {"rate_per_second": 0}), ("openai", {"rate_per_second": 5000}),
    ("openai", {"rate_per_minute": 0}), ("openai", {"thinking_budget_tokens": 4096}),
    ("anthropic", {"thinking_budget_tokens": 100}),
    ("anthropic", {"thinking_budget_tokens": 4096, "max_output_tokens": 4096}),
    ("anthropic", {"reasoning_effort": "high"}), ("openai", {"reasoning_effort": "extreme"}),
    ("ollama", {"reasoning_effort": "low"}),
])
def test_validate_reasoning_fields_refuses(fmt, fields):
    with pytest.raises(ValueError):
        llm_profiles.validate_reasoning_fields(fmt, **fields)


def test_anthropic_thinking_kwargs():
    llm = llm_factory.build_profile_model("anthropic", "claude-x", "test-key", base_url=None,
                                          max_tokens=1000, thinking_budget_tokens=4096,
                                          use_cache=False)
    assert llm.thinking == {"type": "enabled", "budget_tokens": 4096}
    assert llm.max_tokens == 4096 + 1024
    assert llm.temperature is None
    plain = llm_factory.build_profile_model("anthropic", "claude-x", "test-key", base_url=None,
                                            use_cache=False)
    assert not plain.thinking


def test_openai_reasoning_effort_kwargs():
    llm = llm_factory.build_profile_model("openai", "o-model", "test-key", base_url=None,
                                          reasoning_effort="low", use_cache=False)
    assert llm.reasoning_effort == "low" and llm.temperature is None
    cached_a = llm_factory.build_profile_model("openai", "o-model", "test-key", base_url=None,
                                               reasoning_effort="low")
    cached_b = llm_factory.build_profile_model("openai", "o-model", "test-key", base_url=None,
                                               reasoning_effort="high")
    assert cached_a is not cached_b


# --- API ------------------------------------------------------------------------------

@pytest.fixture
def client(monkeypatch):
    from app.api.deps import get_current_active_user, require_admin, require_viewer
    from app.api.routes import llm as routes
    from app.core.config import settings
    from app.db.database import Base, get_db
    import app.db.database as database
    import app.models  # noqa: F401
    from app.models.organization import Organization
    from app.models.user import UserRole

    monkeypatch.setattr(settings, "LLM_PRIVATE_BASE_URL_ALLOWLIST", "")
    monkeypatch.setattr(llm_profiles, "_resolve",
                        lambda host: [ipaddress.ip_address("93.184.216.34")])
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "SessionLocal", Session)
    with Session() as db:
        db.add(Organization(id=1, name="Acme"))
        db.commit()
    app = FastAPI()
    app.include_router(routes.router)

    def db():
        with Session() as s:
            yield s

    user = SimpleNamespace(id=5, organization_id=1, is_superuser=False, role=UserRole.ADMIN,
                           email="a@acme.test")
    app.dependency_overrides[get_db] = db
    for dep in (get_current_active_user, require_admin, require_viewer):
        app.dependency_overrides[dep] = lambda: user
    yield TestClient(app)
    engine.dispose()


def _create(client, **over):
    body = {"name": "P", "provider_format": "openai", "model": "o-model", "api_key": "test-key-1"}
    body.update(over)
    return client.post("/llm/profiles", json=body)


def test_routes_store_and_validate_limits(client):
    made = _create(client, rate_per_second=2, rate_per_minute=100, reasoning_effort="medium")
    assert made.status_code == 201, made.text
    body = made.json()
    assert (body["rate_per_second"], body["rate_per_minute"], body["reasoning_effort"]) == (
        2.0, 100, "medium")
    pid = body["id"]
    assert client.patch(f"/llm/profiles/{pid}", json={"thinking_budget_tokens": 2048}).status_code == 400
    assert client.patch(f"/llm/profiles/{pid}", json={"reasoning_effort": "max"}).status_code in (400, 422)
    # Switching to Anthropic keeps an effort that is no longer valid: refused.
    assert client.patch(f"/llm/profiles/{pid}", json={"provider_format": "anthropic"}).status_code == 400
    cleared = client.patch(f"/llm/profiles/{pid}", json={"reasoning_effort": "", "rate_per_minute": None})
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["reasoning_effort"] == "" and cleared.json()["rate_per_minute"] is None
    assert _create(client, name="A", provider_format="anthropic", model="c",
                   thinking_budget_tokens=4096, max_output_tokens=2048).status_code == 400
    good = _create(client, name="B", provider_format="anthropic", model="c",
                   thinking_budget_tokens=4096, max_output_tokens=16000)
    assert good.status_code == 201 and good.json()["thinking_budget_tokens"] == 4096
