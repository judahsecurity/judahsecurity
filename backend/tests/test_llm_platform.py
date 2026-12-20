"""LLM platform (parity P6): profiles, SSRF guard, masking, pricing, error
classes, usage write path, per-run chains, health, Bedrock gateway, affinity."""

import ipaddress
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import ConfigDict
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.services.agent import llm_chain, llm_profiles, llm_usage, model_router
from app.services.agent.llm_errors import classify_llm_error
from app.services.agent.llm_profiles import BaseUrlRejected, check_base_url
from app.services.agent.observability import (
    clear_custom_pricing,
    estimate_cost_usd,
    register_model_pricing,
)


def _resolver(mapping):
    def resolve(host):
        return [ipaddress.ip_address(a) for a in mapping[host]]
    return resolve


# ── SSRF guard ────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr(settings, "LLM_PRIVATE_BASE_URL_ALLOWLIST", "")
    llm_profiles.clear_guard_cache()
    llm_chain.clear_cache()
    model_router.reset_provider_breakers()
    model_router.reset_provider_rotation()
    clear_custom_pricing()
    yield
    clear_custom_pricing()
    model_router.reset_provider_breakers()


def test_guard_accepts_public_https():
    url = check_base_url("https://api.example.com/v1/", resolver=_resolver({"api.example.com": ["93.184.216.34"]}))
    assert url == "https://api.example.com/v1"


@pytest.mark.parametrize("url, addrs", [
    ("https://internal.example/v1", ["10.1.2.3"]),
    ("https://meta.example", ["169.254.169.254"]),
    ("https://loop.example", ["127.0.0.1"]),
    ("https://mapped.example", ["::ffff:10.0.0.5"]),
    ("https://cgnat.example", ["100.64.0.9"]),
    ("https://mixed.example", ["93.184.216.34", "192.168.1.4"]),
    ("https://v6.example", ["fd00::1"]),
])
def test_guard_rejects_private_addresses(url, addrs):
    host = url.split("//")[1].split("/")[0]
    with pytest.raises(BaseUrlRejected):
        check_base_url(url, resolver=_resolver({host: addrs}))


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:11434/v1", "https://[::1]/v1", "https://169.254.169.254/latest",
    "ftp://api.example.com", "https://user:pw@api.example.com", "https://api.example.com/v1?x=1",
    "file:///etc/passwd", "",
])
def test_guard_rejects_literals_schemes_and_credentials(url):
    with pytest.raises(BaseUrlRejected):
        check_base_url(url, resolver=_resolver({"api.example.com": ["93.184.216.34"]}))


def test_guard_rejects_plain_http_to_public_host():
    with pytest.raises(BaseUrlRejected):
        check_base_url("http://api.example.com/v1", resolver=_resolver({"api.example.com": ["93.184.216.34"]}))


def test_guard_allowlist_by_host_and_cidr(monkeypatch):
    monkeypatch.setattr(settings, "LLM_PRIVATE_BASE_URL_ALLOWLIST", "gpu-box.lan, 10.20.0.0/16")
    assert check_base_url("http://gpu-box.lan:8000/v1",
                          resolver=_resolver({"gpu-box.lan": ["192.168.9.9"]})).endswith("/v1")
    assert check_base_url("http://10.20.3.4:11434/v1")
    with pytest.raises(BaseUrlRejected):
        check_base_url("http://10.21.3.4:11434/v1")


def test_guard_validation_requires_base_url_for_compatible_formats():
    with pytest.raises(ValueError):
        llm_profiles.validate_profile_fields("openai_compatible", "")
    with pytest.raises(ValueError):
        llm_profiles.validate_profile_fields("bedrock_gateway", None)
    assert llm_profiles.validate_profile_fields("anthropic", None) is None


def test_extra_header_validation():
    assert llm_profiles.validate_extra_headers({"HTTP-Referer": "x"}) == {"HTTP-Referer": "x"}
    for bad in ({"Host": "x"}, {"bad name": "x"}, {"X-A": "a\r\nb"}):
        with pytest.raises(ValueError):
            llm_profiles.validate_extra_headers(bad)


# ── Masking ───────────────────────────────────────────────────────────────

def test_profile_public_shape_masks_key_and_headers():
    from app.models.llm_profile import LLMProfile, mask_secret

    row = LLMProfile(id=3, organization_id=1, name="gw", provider_format="openai_compatible",
                     base_url="https://gw.example/v1", model="m", enabled=True, priority=1)
    row.set_api_key("sk-live-abcdefghijklmnop1234")
    row.set_extra_headers({"X-Gateway-Token": "supersecretvalue99"})
    public = row.to_public()
    blob = json.dumps(public)
    assert "abcdefghijklmnop" not in blob and "supersecretvalue" not in blob
    assert public["api_key_masked"] == "••••1234" and public["has_api_key"] is True
    assert public["extra_headers"] == {"X-Gateway-Token": "••••ue99"}
    assert row.get_api_key() == "sk-live-abcdefghijklmnop1234"
    assert row.api_key_encrypted and "abcdefghijklmnop" not in row.api_key_encrypted
    assert mask_secret("short") == "••••" and mask_secret(None) == ""


# ── Pricing ───────────────────────────────────────────────────────────────

def test_cost_with_custom_prices():
    prices = {"input": 2.0, "output": 8.0, "cache_read": 0.5, "cache_write": 2.5}
    # 1M input of which 400k cache read and 100k cache write, 100k output.
    cost = estimate_cost_usd("my-model", 1_000_000, 100_000, 400_000, 100_000, prices=prices)
    assert cost == pytest.approx((500_000 * 2 + 400_000 * 0.5 + 100_000 * 2.5 + 100_000 * 8) / 1e6)
    # Without cache prices: non-Claude reads at 50% of input.
    cost2 = estimate_cost_usd("x", 1_000_000, 0, 1_000_000, 0, prices={"input": 2.0, "output": 8.0})
    assert cost2 == pytest.approx(1.0)


def test_registered_profile_price_feeds_estimate():
    builtin = estimate_cost_usd("gpt-4o", 1_000_000, 0)
    register_model_pricing("gpt-4o", {"input": 1.0, "output": 1.0}, profile_id=9,
                           organization_id=3)
    assert estimate_cost_usd("profile:9:gpt-4o", 1_000_000, 0,
                             organization_id=3) == pytest.approx(1.0)
    # x2: never keyed by the bare model name, never served to another org.
    assert estimate_cost_usd("openai:gpt-4o", 1_000_000, 0) == builtin
    assert estimate_cost_usd("profile:9:gpt-4o", 1_000_000, 0, organization_id=4) == builtin
    clear_custom_pricing()
    assert estimate_cost_usd("gpt-4o", 1_000_000, 0) == builtin


# ── Error classes ─────────────────────────────────────────────────────────

class _StatusErr(Exception):
    def __init__(self, msg, status_code=None):
        super().__init__(msg)
        self.status_code = status_code


@pytest.mark.parametrize("exc, cls", [
    (_StatusErr("Error code: 429 - insufficient_quota", 429), "quota"),
    (_StatusErr("payment failed", 402), "billing"),
    (_StatusErr("bad key", 401), "auth"),
    (_StatusErr("slow down", 429), "rate_limit"),
    (Exception("529 overloaded_error"), "overloaded"),
    (_StatusErr("upstream", 502), "server"),
    (TimeoutError("Request timed out"), "timeout"),
    (Exception("Connection error."), "network"),
    (_StatusErr("prompt is too long: 250000 tokens", 400), "context_length"),
    (_StatusErr("invalid tool schema", 400), "bad_request"),
    (ValueError("weird"), "unknown"),
])
def test_classifier(exc, cls):
    assert classify_llm_error(exc) == cls


class _Fake(BaseChatModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    reply: str = "ok"
    error: object = None
    calls: list = []
    usage: dict = {}

    @property
    def _llm_type(self):
        return "fake"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        meta = self.usage or {"input_tokens": 1000, "output_tokens": 50, "total_tokens": 1050,
                              "input_token_details": {"cache_read": 600}}
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=self.reply,
                                                                        usage_metadata=meta))])

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        return self._generate(messages, stop, run_manager, **kwargs)


def _wrapper(primary, fallback, **extra):
    return model_router.ResilientFallbackChatModel(
        primary=primary, fallbacks=[fallback], fallback_labels=["openai:gpt-b"],
        primary_label="anthropic:claude-a", breaker_keys=["ka", "kb"],
        usage_tags={"organization_id": 1, "task": "reasoning", "session_id": "s1"}, **extra)


def test_quota_error_advances_chain_and_opens_breaker():
    primary = _Fake(error=_StatusErr("insufficient_quota", 429), calls=[])
    fallback = _Fake(reply="from-b", calls=[])
    out = _wrapper(primary, fallback).invoke([HumanMessage(content="hi")])
    assert out.content == "from-b"
    snap = {r["label"]: r for r in model_router.breaker_snapshot(1)}
    assert snap["anthropic:claude-a"]["open"] is True
    assert snap["anthropic:claude-a"]["last_error_class"] == "quota"
    assert snap["openai:gpt-b"]["consecutive_failures"] == 0
    assert model_router.reset_breakers(None, 1) == 2
    assert not any(r["open"] for r in model_router.breaker_snapshot(1))
    assert model_router.breaker_snapshot(2) == []


def test_transient_error_raises_but_soft_streak_escalates(monkeypatch):
    primary = _Fake(error=_StatusErr("slow down", 429), calls=[])
    fallback = _Fake(reply="from-b", calls=[])
    with pytest.raises(_StatusErr):
        _wrapper(primary, fallback).invoke([HumanMessage(content="hi")])
    assert fallback.calls == []
    monkeypatch.setattr(settings, "LLM_SOFT_FAIL_TRIP_AFTER", 2)
    out = _wrapper(primary, fallback).invoke([HumanMessage(content="hi")])
    assert out.content == "from-b"  # second consecutive 429 opened the breaker
    row = next(r for r in model_router.breaker_snapshot(1) if r["label"] == "anthropic:claude-a")
    assert row["open"] and row["last_error_class"] == "rate_limit"


def test_transient_retries_with_backoff(monkeypatch):
    sleeps = []
    monkeypatch.setattr(model_router.time, "sleep", lambda s: sleeps.append(s))

    class Flaky(_Fake):
        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            self.calls.append(1)
            if len(self.calls) < 3:
                raise _StatusErr("overloaded", 529)
            return super()._generate(messages, stop, run_manager, **kwargs)

    primary = Flaky(calls=[])
    out = _wrapper(primary, _Fake(calls=[]), transient_retries=2, backoff_seconds=0.5).invoke(
        [HumanMessage(content="hi")])
    assert out.content == "ok" and sleeps == [0.5, 1.0]


def test_retry_policy_defaults_and_clamps(monkeypatch):
    monkeypatch.setattr(settings, "LLM_MAX_RETRIES", 3)
    assert model_router.retry_policy({})["max_retries"] == 3
    pol = model_router.retry_policy({"llm_retry": {"max_retries": 50, "transient_retries": -1,
                                                   "backoff_seconds": "x"}})
    assert pol == {"max_retries": 10, "transient_retries": 0, "backoff_seconds": 2.0}


# ── Usage write path ──────────────────────────────────────────────────────

@pytest.fixture
def maker(monkeypatch):
    from app.models.agent_conversation import AgentConversation
    from app.models.llm_profile import LLMProfile, LLMRecord, LLMUsage
    from app.models.organization import Organization
    from app.models.org_role import OrgRole
    from app.models.platform_audit import PlatformAuditLog
    from app.models.project_settings import ProjectSettings
    from app.models.user import User

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for table in (Organization.__table__, OrgRole.__table__, User.__table__,
                  AgentConversation.__table__, ProjectSettings.__table__, PlatformAuditLog.__table__,
                  LLMProfile.__table__, LLMUsage.__table__, LLMRecord.__table__):
        table.create(engine)
    factory = sessionmaker(bind=engine)
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", factory)
    with factory() as db:
        db.add_all([Organization(id=1, name="Acme"), Organization(id=2, name="Other")])
        db.add(User(id=5, email="a@acme.test", username="a", hashed_password="x", organization_id=1))
        db.commit()
    return factory


def test_usage_rows_written_off_thread_with_context_and_records(maker, monkeypatch):
    from app.models.llm_profile import LLMRecord, LLMUsage
    from app.services.agent.prompt_cache import build_system_message

    monkeypatch.setattr(settings, "LLM_USAGE_LOG_ENABLED", True)
    primary = _Fake(error=_StatusErr("insufficient_quota", 429), calls=[])
    fallback = _Fake(reply="answer with Bearer abc.def.ghi", calls=[])
    wrapped = _wrapper(primary, fallback)
    wrapped.usage_tags["records"] = {"enabled": True, "max_bytes": 4096, "retention_days": 7}
    wrapped.member_meta = [
        {"label": "anthropic:claude-a", "provider": "anthropic", "model": "claude-a"},
        {"label": "profile:7:gpt-b", "provider": "openai", "model": "gpt-b", "profile_id": 7,
         "prices": {"input": 1.0, "output": 2.0}},
    ]
    messages = [build_system_message("STATIC" * 10, "TOOLS" * 4, "DYN"),
                HumanMessage(content="password=hunter2 please"), AIMessage(content="ok"),
                ToolMessage(content="tool out", tool_call_id="t1")]
    wrapped.invoke(messages)
    assert llm_usage.flush(5)
    with maker() as db:
        rows = db.query(LLMUsage).order_by(LLMUsage.id).all()
        assert [(r.status, r.error_class, r.model) for r in rows] == [
            ("error", "quota", "claude-a"), ("ok", None, "gpt-b")]
        ok = rows[1]
        assert (ok.organization_id, ok.session_id, ok.task, ok.profile_id) == (1, "s1", "reasoning", 7)
        assert (ok.input_tokens, ok.output_tokens, ok.cache_read_tokens) == (1000, 50, 600)
        assert ok.cost_usd == pytest.approx(estimate_cost_usd(
            "x", 1000, 50, 600, 0, prices={"input": 1.0, "output": 2.0}))
        ctx = ok.context
        assert ctx["system_static_bytes"] == 60 + 20 and ctx["system_dynamic_bytes"] == 3
        assert ctx["message_count"] == 3 and ctx["messages_tool_bytes"] > 0
        assert "STATIC" not in json.dumps(ctx)
        records = db.query(LLMRecord).order_by(LLMRecord.id).all()
        assert len(records) == 2 and records[1].call_id == ok.call_id
        assert "hunter2" not in records[1].request_body
        assert "abc.def.ghi" not in records[1].response_body


def test_usage_logging_disabled_writes_nothing(maker, monkeypatch):
    from app.models.llm_profile import LLMUsage

    monkeypatch.setattr(settings, "LLM_USAGE_LOG_ENABLED", False)
    _wrapper(_Fake(calls=[]), _Fake(calls=[])).invoke([HumanMessage(content="hi")])
    assert llm_usage.flush(2)
    with maker() as db:
        assert db.query(LLMUsage).count() == 0


def test_records_policy_caps():
    pol = llm_usage.records_policy({"llm_records": {"enabled": True, "max_bytes": 10**9,
                                                    "retention_days": 999}})
    assert pol["enabled"] and pol["max_bytes"] == settings.LLM_RECORDS_MAX_BYTES
    assert pol["retention_days"] == settings.LLM_RECORDS_MAX_RETENTION_DAYS
    assert llm_usage.records_policy({})["enabled"] is False


def test_prune_respects_org_retention(maker, monkeypatch):
    from datetime import datetime, timedelta

    from app.models.llm_profile import LLMRecord
    from app.models.project_settings import MODULE_AGENT, ProjectSettings

    with maker() as db:
        ProjectSettings.set_config(db, 1, MODULE_AGENT, {"llm_records": {"enabled": True,
                                                                         "retention_days": 2}})
        old = datetime.utcnow() - timedelta(days=3)
        db.add_all([LLMRecord(call_id="a", organization_id=1, ts=old),
                    LLMRecord(call_id="b", organization_id=1, ts=datetime.utcnow()),
                    LLMRecord(call_id="c", organization_id=2, ts=old)])
        db.commit()
    assert llm_usage.prune()["records"] == 1
    with maker() as db:
        assert sorted(r.call_id for r in db.query(LLMRecord).all()) == ["b", "c"]


# ── Router integration ────────────────────────────────────────────────────

def _add_profile(db, org=1, **kw):
    from app.models.llm_profile import LLMProfile

    row = LLMProfile(organization_id=org, name=kw.pop("name", "p"),
                     provider_format=kw.pop("provider_format", "openai"),
                     model=kw.pop("model", "gpt-test"), enabled=kw.pop("enabled", True),
                     priority=kw.pop("priority", 1), **kw)
    row.set_api_key("sk-test-key-123456")
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def test_task_models_profile_reference_builds_profile_model(maker):
    from langchain_openai import ChatOpenAI

    with maker() as db:
        p = _add_profile(db, input_price=1.5, output_price=3.0)
        foreign = _add_profile(db, org=2, model="other")
        cfg = {"task_models": {"reasoning": f"profile:{p.id}", "report": f"profile:{foreign.id}"}}
        llm = model_router.get_llm_for_task(db, 1, "reasoning", agent_config=cfg)
        assert llm.primary_label == f"profile:{p.id}:gpt-test"
        assert isinstance(llm.primary, ChatOpenAI) and llm.member_meta[0]["profile_id"] == p.id
        # x2: profile prices are org-scoped, never keyed by the bare model name.
        assert estimate_cost_usd(llm.primary_label, 1_000_000, 0,
                                 organization_id=1) == pytest.approx(1.5)
        assert estimate_cost_usd("gpt-test", 1_000_000, 0) == pytest.approx(3.0)
        assert estimate_cost_usd(llm.primary_label, 1_000_000, 0,
                                 organization_id=2) == pytest.approx(3.0)
        # Another org's profile id is never used.
        other = model_router.get_llm_for_task(db, 1, "report", agent_config=cfg)
        assert not str(getattr(other, "primary_label", "")).startswith("profile:")
        res = model_router.describe_task_resolution(db, 1, "reasoning", agent_config=cfg)
        assert res["source"] == "profile" and res["chain"][0]["profile_id"] == p.id
        assert "sk-test" not in json.dumps(res)


def test_session_chain_order_and_rotation(maker):
    with maker() as db:
        a = _add_profile(db, name="a", model="model-a")
        b = _add_profile(db, name="b", model="model-b", provider_format="anthropic")
        off = _add_profile(db, name="off", model="model-off", enabled=False)
        llm_chain.set_session_chain(db, "sess-1", llm_chain.normalize_chain([a.id, off.id, b.id], True))
        first = model_router.get_llm_for_task(db, 1, "offensive", agent_config={},
                                              session_id="sess-1", rotation_scope="sess-1")
        second = model_router.get_llm_for_task(db, 1, "offensive", agent_config={},
                                               session_id="sess-1", rotation_scope="sess-1")
        assert first.primary_label.endswith("model-a") and first.fallback_labels[0].endswith("model-b")
        assert second.primary_label.endswith("model-b")
        no_rotation = model_router.get_llm_for_task(db, 1, "offensive", agent_config={},
                                                    session_id="sess-1")
        assert no_rotation.primary_label.endswith("model-a")
        vision = model_router.describe_task_resolution(db, 1, "vision", agent_config={},
                                                       session_id="sess-1")
        assert vision["source"] == "spec"


# ── Routes ────────────────────────────────────────────────────────────────

@pytest.fixture
def client(maker, monkeypatch):
    from app.api.deps import get_current_active_user, require_admin, require_viewer
    from app.api.routes import llm as routes
    from app.db.database import get_db
    from app.models.user import UserRole

    monkeypatch.setattr(llm_profiles, "_resolve", lambda host: [ipaddress.ip_address(
        "10.0.0.8" if host.endswith(".lan") else "93.184.216.34")])
    app = FastAPI()
    app.include_router(routes.router)

    def db():
        session = maker()
        try:
            yield session
        finally:
            session.close()

    state = {"user": SimpleNamespace(id=5, organization_id=1, is_superuser=False,
                                     role=UserRole.ADMIN, email="a@acme.test")}
    app.dependency_overrides[get_db] = db
    for dep in (get_current_active_user, require_admin, require_viewer):
        app.dependency_overrides[dep] = lambda: state["user"]
    return TestClient(app)


def test_profile_crud_masks_and_scopes(client, maker):
    body = {"name": "Gateway", "provider_format": "openai_compatible",
            "base_url": "https://gw.example.com/v1", "model": "llama-3", "api_key": "sk-abcdef-987654",
            "extra_headers": {"X-Team": "red-team-secret"}, "input_price": 0.2, "output_price": 0.4,
            "prompt_cache_key_mode": "session", "session_header_mode": "custom",
            "session_header_name": "x-session-id"}
    created = client.post("/llm/profiles", json=body)
    assert created.status_code == 201, created.text
    data = created.json()
    assert "987654" not in created.text.replace("••••7654", "") and data["api_key_masked"] == "••••7654"
    pid = data["id"]
    listing = client.get("/llm/profiles").text
    assert "sk-abcdef" not in listing and "red-team-secret" not in listing
    # Masked header echoed back keeps its stored value; key untouched when omitted.
    upd = client.patch(f"/llm/profiles/{pid}", json={"extra_headers": data["extra_headers"],
                                                     "priority": 5, "input_price": None})
    assert upd.status_code == 200 and upd.json()["input_price"] is None
    from app.models.llm_profile import LLMProfile

    with maker() as db:
        row = db.get(LLMProfile, pid)
        assert row.get_extra_headers() == {"X-Team": "red-team-secret"}
        assert row.get_api_key() == "sk-abcdef-987654"
        other = _add_profile(db, org=2)
        other_id = other.id
    assert client.patch(f"/llm/profiles/{other_id}", json={"priority": 1}).status_code == 404
    assert client.delete(f"/llm/profiles/{other_id}").status_code == 404
    assert client.delete(f"/llm/profiles/{pid}").status_code == 204


def test_profile_rejects_private_base_url_unless_allowlisted(client, monkeypatch):
    body = {"name": "vllm", "provider_format": "openai_compatible", "base_url": "http://gpu.lan:8000/v1",
            "model": "qwen"}
    assert client.post("/llm/profiles", json=body).status_code == 400
    body["base_url"] = "http://169.254.169.254/latest"
    assert client.post("/llm/profiles", json=body).status_code == 400
    monkeypatch.setattr(settings, "LLM_PRIVATE_BASE_URL_ALLOWLIST", "gpu.lan")
    body["base_url"] = "http://gpu.lan:8000/v1"
    assert client.post("/llm/profiles", json=body).status_code == 201


def test_connection_test_and_model_list_routes(client, monkeypatch):
    created = client.post("/llm/profiles", json={"name": "o", "provider_format": "openai",
                                                 "model": "gpt-x", "api_key": "sk-123456789"}).json()

    def fake_build(profile, **kw):
        assert kw["max_retries"] == 0
        return _Fake(reply="ok", calls=[])
    monkeypatch.setattr(llm_profiles, "build_profile_chat_model", fake_build)
    res = client.post(f"/llm/profiles/{created['id']}/test").json()
    assert res["ok"] is True and res["reply"] == "ok"

    def failing(profile, **kw):
        return _Fake(error=_StatusErr("Incorrect API key provided: sk-123456789", 401), calls=[])
    monkeypatch.setattr(llm_profiles, "build_profile_chat_model", failing)
    res = client.post(f"/llm/profiles/{created['id']}/test").json()
    assert res["ok"] is False and res["error_class"] == "auth" and "sk-123456789" not in res["error"]

    seen = {}

    def fake_get(url, headers, timeout=15.0):
        seen["url"], seen["auth"] = url, headers.get("Authorization")
        return {"data": [{"id": "gpt-b", "context_window": 128000, "max_output_tokens": 16384},
                         {"id": "gpt-a"}]}
    monkeypatch.setattr(llm_profiles, "_http_get_json", fake_get)
    models = client.get(f"/llm/profiles/{created['id']}/models").json()
    assert models == {"ok": True, "models": ["gpt-a", "gpt-b"],
                      "limits": {"gpt-b": {"context_window": 128000, "max_output_tokens": 16384}}}
    assert seen["url"] == "https://api.openai.com/v1/models" and seen["auth"] == "Bearer sk-123456789"


def test_policy_health_usage_and_resolution_routes(client, maker):
    from datetime import datetime

    from app.models.agent_conversation import AgentConversation
    from app.models.llm_profile import LLMUsage

    pol = client.put("/llm/policy", json={"retry": {"max_retries": 4, "transient_retries": 1,
                                                    "backoff_seconds": 1.5},
                                          "records": {"enabled": True, "max_bytes": 2048,
                                                      "retention_days": 3}}).json()
    assert pol["retry"]["max_retries"] == 4 and pol["records"]["enabled"] is True
    assert client.get("/llm/policy").json()["retry"]["transient_retries"] == 1

    with maker() as db:
        p = _add_profile(db, name="chain-a", model="model-a")
        db.add(AgentConversation(session_id="run-1", user_id=5, organization_id=1, messages=[],
                                 llm_chain={"profile_ids": [p.id], "rotate": False}))
        db.add_all([
            LLMUsage(call_id="1", ts=datetime.utcnow(), organization_id=1, session_id="run-1",
                     task="reasoning", model="model-a", profile_id=p.id, input_tokens=1000,
                     output_tokens=10, cache_read_tokens=500, cost_usd=0.01, status="ok",
                     context={"system_static_bytes": 300, "messages_user_bytes": 100}),
            LLMUsage(call_id="2", ts=datetime.utcnow(), organization_id=1, session_id="run-1",
                     task="reasoning", model="model-a", status="error", error_class="quota"),
            LLMUsage(call_id="3", ts=datetime.utcnow(), organization_id=2, session_id="x",
                     model="hidden", input_tokens=5, status="ok"),
        ])
        db.commit()
        pid = p.id

    summary = client.get("/llm/usage/summary?days=7").json()
    assert summary["totals"]["calls"] == 2 and summary["totals"]["errors"] == 1
    assert summary["totals"]["cache_hit_ratio"] == 0.5
    assert summary["by_run"][0]["session_id"] == "run-1"
    assert all(m["model"] != "hidden" for m in summary["by_model"])
    assert len(summary["daily"]) == 1
    rows = client.get("/llm/usage?session_id=run-1").json()
    assert rows["total"] == 2
    ctx = client.get("/llm/context/summary").json()["models"][0]
    assert ctx["shares"]["system_static_bytes"] == 0.75

    res = client.get("/agent/sessions/run-1/llm/resolution").json()
    reasoning = next(t for t in res["tasks"] if t["task"] == "reasoning")
    assert reasoning["source"] == "session_chain" and reasoning["chain"][0]["profile_id"] == pid
    assert sum(u["calls"] for u in res["used"]) == 2 and sum(u["errors"] for u in res["used"]) == 1

    health = client.get("/llm/health").json()
    assert health["retry"]["max_retries"] == 4
    assert health["profiles"][0]["profile_id"] == pid
    assert client.post("/llm/health/reset", json={}).json() == {"reset": 0}


def test_records_routes(client, maker):
    from app.models.llm_profile import LLMRecord

    with maker() as db:
        db.add_all([LLMRecord(call_id="c1", organization_id=1, request_body="req", response_body="resp"),
                    LLMRecord(call_id="c2", organization_id=2, request_body="other")])
        db.commit()
    listing = client.get("/llm/records").json()
    assert listing["total"] == 1 and "request_body" not in listing["rows"][0]
    rid = listing["rows"][0]["id"]
    assert client.get(f"/llm/records/{rid}").json()["request_body"] == "req"
    with maker() as db:
        foreign = db.query(LLMRecord).filter_by(call_id="c2").one().id
    assert client.get(f"/llm/records/{foreign}").status_code == 404


def test_records_purge_is_org_scoped_age_filtered_and_audited(client, maker, monkeypatch):
    from datetime import datetime, timedelta

    from app.api.routes import llm as routes
    from app.models.llm_profile import LLMRecord, LLMUsage

    audits = []
    monkeypatch.setattr(routes.platform_audit, "record", lambda action, **k: audits.append((action, k)))
    old = datetime.utcnow() - timedelta(days=40)
    with maker() as db:
        db.add_all([LLMRecord(call_id="old1", organization_id=1, ts=old),
                    LLMRecord(call_id="new1", organization_id=1),
                    LLMRecord(call_id="old2", organization_id=2, ts=old),
                    LLMUsage(call_id="old1", organization_id=1, model="m")])
        db.commit()
    assert client.delete("/llm/records", params={"older_than_days": 0}).status_code == 422
    r = client.delete("/llm/records", params={"older_than_days": 30})
    assert r.status_code == 200 and r.json() == {"deleted": 1, "older_than_days": 30}
    with maker() as db:
        left = sorted(c for (c,) in db.query(LLMRecord.call_id).all())
        assert left == ["new1", "old2"]
        assert db.query(LLMUsage).count() == 1  # usage (cost) rows are kept
    action, detail = audits[-1]
    assert action == "llm.records.purge" and detail["organization_id"] == 1
    assert detail["detail"]["deleted"] == 1 and detail["detail"]["older_than_days"] == 30
    r = client.delete("/llm/records")
    assert r.json()["deleted"] == 1
    with maker() as db:
        assert [c for (c,) in db.query(LLMRecord.call_id).all()] == ["old2"]  # other org untouched


def test_launch_chain_validation(maker):
    from app.api.routes.agent import _validated_llm_chain

    with maker() as db:
        a = _add_profile(db)
        off = _add_profile(db, enabled=False)
        foreign = _add_profile(db, org=2)
        assert _validated_llm_chain(db, 1, [a.id, a.id], True) == {"profile_ids": [a.id], "rotate": True}
        assert _validated_llm_chain(db, 1, None, False) is None
        for bad in ([off.id], [foreign.id], "12"):
            with pytest.raises(ValueError):
                _validated_llm_chain(db, 1, bad, False)


# ── Bedrock gateway ───────────────────────────────────────────────────────

def test_bedrock_gateway_round_trip(monkeypatch):
    from app.services.agent.bedrock_gateway import BedrockGatewayChatModel

    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "output": {"message": {"role": "assistant", "content": [
                {"text": "thinking"},
                {"toolUse": {"toolUseId": "tu1", "name": "decide", "input": {"a": 1}}}]}},
            "stopReason": "tool_use",
            "usage": {"inputTokens": 100, "outputTokens": 20, "cacheReadInputTokens": 400,
                      "cacheWriteInputTokens": 0}})

    monkeypatch.setattr(httpx, "HTTPTransport", lambda retries=0: httpx.MockTransport(handler))
    llm = BedrockGatewayChatModel(model="anthropic.claude-sonnet-4:0", base_url="https://gw.example",
                                  api_key="tok-1", max_tokens=256)
    tool = {"type": "function", "function": {"name": "decide", "description": "d",
                                             "parameters": {"type": "object", "properties": {}}}}
    bound = llm.bind_tools([tool], tool_choice="decide")
    out = bound.invoke([SystemMessage(content=[{"type": "text", "text": "sys"}]),
                        HumanMessage(content="hi"),
                        AIMessage(content="", tool_calls=[{"name": "decide", "args": {}, "id": "t0"}]),
                        ToolMessage(content="res", tool_call_id="t0"), HumanMessage(content="next")])
    assert seen["url"] == "https://gw.example/model/anthropic.claude-sonnet-4%3A0/converse"
    assert seen["auth"] == "Bearer tok-1"
    body = seen["body"]
    assert body["system"] == [{"text": "sys"}] and body["inferenceConfig"]["maxTokens"] == 256
    assert [m["role"] for m in body["messages"]] == ["user", "assistant", "user"]
    assert body["messages"][2]["content"][0]["toolResult"]["toolUseId"] == "t0"
    assert body["toolConfig"]["toolChoice"] == {"tool": {"name": "decide"}}
    assert out.tool_calls[0]["name"] == "decide" and out.tool_calls[0]["args"] == {"a": 1}
    assert out.usage_metadata["input_tokens"] == 500
    assert out.usage_metadata["input_token_details"]["cache_read"] == 400


def test_bedrock_gateway_error_is_classified(monkeypatch):
    from app.services.agent.bedrock_gateway import BedrockGatewayChatModel

    monkeypatch.setattr(httpx, "HTTPTransport", lambda retries=0: httpx.MockTransport(
        lambda r: httpx.Response(429, json={"message": "ThrottlingException: Too many requests"})))
    llm = BedrockGatewayChatModel(model="m", base_url="https://gw.example", api_key="k")
    with pytest.raises(Exception) as info:
        llm.invoke([HumanMessage(content="hi")])
    assert classify_llm_error(info.value) == "rate_limit"


# ── Cache affinity ────────────────────────────────────────────────────────

def test_openai_prompt_cache_key_and_sticky_header():
    from langchain_openai import ChatOpenAI

    seen = {}

    def handler(request):
        seen["headers"] = dict(request.headers)
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "id": "c", "object": "chat.completion", "created": 1, "model": "gpt-x",
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": "hi"}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6}})

    inner = ChatOpenAI(model="gpt-x", api_key="sk-x", base_url="https://openrouter.ai/api/v1",
                       http_client=httpx.Client(transport=httpx.MockTransport(handler)), max_retries=0)
    profile = SimpleNamespace(provider_format="openai_compatible", base_url="https://openrouter.ai/api/v1",
                              prompt_cache_key_mode="session", session_header_mode="auto",
                              session_header_name="")
    affinity = llm_profiles.affinity_for(profile)
    assert affinity == {"prompt_cache_key": True, "session_header": "x-session-id"}
    wrapped = model_router.ResilientFallbackChatModel(
        primary=inner, primary_label="profile:1:gpt-x", breaker_keys=["k"],
        member_meta=[{"label": "profile:1:gpt-x", "provider": "openai", "model": "gpt-x",
                      "affinity": affinity}],
        usage_tags={"organization_id": 1, "session_id": "run-77"})
    wrapped.invoke([HumanMessage(content="hello")])
    digest = model_router._affinity_digest(1, "run-77")
    assert seen["body"]["prompt_cache_key"] == digest[:64]
    assert seen["headers"]["x-session-id"] == digest[:32]
    assert "run-77" not in json.dumps(seen["body"])
    # Off by default and never for non-OpenAI formats.
    assert llm_profiles.affinity_for(SimpleNamespace(
        provider_format="anthropic", base_url="", prompt_cache_key_mode="session",
        session_header_mode="auto", session_header_name="")) == {}


def test_model_preview_reuses_saved_key_only_for_the_same_host(client, monkeypatch):
    created = client.post("/llm/profiles", json={
        "name": "gw", "provider_format": "openai_compatible", "base_url": "https://gw.example.com/v1",
        "model": "m", "api_key": "sk-saved-key-1234", "extra_headers": {"X-Team": "hdr-secret"}}).json()
    seen = []

    def fake_get(url, headers, timeout=15.0, **kw):
        seen.append((url, dict(headers)))
        return {"data": [{"id": "m"}]}
    monkeypatch.setattr(llm_profiles, "_http_get_json", fake_get)
    same = client.post("/llm/models/preview", json={
        "provider_format": "openai_compatible", "base_url": "https://gw.example.com/v2",
        "profile_id": created["id"]})
    assert same.status_code == 200 and seen[-1][1]["Authorization"] == "Bearer sk-saved-key-1234"
    moved = client.post("/llm/models/preview", json={
        "provider_format": "openai_compatible", "base_url": "https://attacker.example.net/v1",
        "profile_id": created["id"]})
    assert moved.status_code == 400 and "API key" in moved.json()["detail"]
    assert len(seen) == 1
    fresh = client.post("/llm/models/preview", json={
        "provider_format": "openai_compatible", "base_url": "https://attacker.example.net/v1",
        "profile_id": created["id"], "api_key": "sk-new-key"})
    assert fresh.status_code == 200
    assert seen[-1][1]["Authorization"] == "Bearer sk-new-key" and "X-Team" not in seen[-1][1]
