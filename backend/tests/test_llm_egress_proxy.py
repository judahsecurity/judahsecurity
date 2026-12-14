"""P49 (P14b): the org's LLM egress proxy reaches the provider SDK clients."""

import ipaddress
import json

import httpx
import pytest
from langchain_core.messages import HumanMessage
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.services.agent import llm_factory, llm_profiles, model_router, traffic_shaping_store
from app.services.agent.llm_profiles import BaseUrlRejected, ProfileRef

PROXY = "http://user:p%40ss@proxy.example.net:3128"


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    llm_factory._MODEL_CACHE.clear()
    llm_profiles.clear_guard_cache()
    traffic_shaping_store.invalidate()
    monkeypatch.setattr(settings, "LLM_EGRESS_PROXY_URL", "")
    monkeypatch.setattr(settings, "LLM_PRIVATE_BASE_URL_ALLOWLIST", "")
    yield
    llm_factory._MODEL_CACHE.clear()
    traffic_shaping_store.invalidate()


def _proxy_urls(client) -> list:
    """Proxy URLs an httpx client routes through (any httpx version)."""
    urls = []
    for transport in (getattr(client, "_mounts", None) or {}).values():
        pool = getattr(transport, "_pool", None)
        proxy_url = getattr(pool, "_proxy_url", None)
        if proxy_url is not None:
            host = proxy_url.host.decode() if isinstance(proxy_url.host, bytes) else proxy_url.host
            urls.append(f"{host}:{proxy_url.port}")
    return urls


def _sdk_http_client(llm):
    return llm.http_client, llm.http_async_client


@pytest.mark.parametrize("provider", ["openai", "anthropic", "deepseek"])
def test_global_provider_clients_use_the_proxy(provider):
    llm = llm_factory.build_chat_model(provider, "m", "sk-test", proxy=PROXY, use_cache=False)
    sync, async_ = _sdk_http_client(llm)
    assert sync is not None and async_ is not None
    assert _proxy_urls(sync) == ["proxy.example.net:3128"]
    assert _proxy_urls(async_) == ["proxy.example.net:3128"]
    # The underlying SDK client was built with that httpx client.
    root = getattr(llm, "root_client", None) or getattr(llm, "_client", None)
    if root is not None and hasattr(root, "_client"):
        assert root._client is sync


@pytest.mark.parametrize("provider", ["openai", "anthropic", "ollama"])
def test_no_proxy_when_unset(provider):
    llm = llm_factory.build_chat_model(provider, "m", "sk-test", use_cache=False)
    assert llm.http_client is None and llm.http_async_client is None


def test_ollama_never_uses_the_proxy():
    llm = llm_factory.build_chat_model("ollama", "qwen", "ollama", proxy=PROXY, use_cache=False)
    assert llm.http_client is None


def test_cache_separates_proxied_and_direct_models():
    direct = llm_factory.build_chat_model("openai", "m", "sk-test")
    proxied = llm_factory.build_chat_model("openai", "m", "sk-test", proxy=PROXY)
    assert direct is not proxied and llm_factory.build_chat_model("openai", "m", "sk-test", proxy=PROXY) is proxied


@pytest.mark.parametrize("fmt", ["openai", "openai_compatible", "anthropic"])
def test_profile_models_use_the_proxy(fmt):
    llm = llm_factory.build_profile_model(fmt, "m", "sk-test", base_url="https://llm.example.com/v1",
                                          proxy=PROXY, use_cache=False)
    assert _proxy_urls(llm.http_client) == ["proxy.example.net:3128"]
    plain = llm_factory.build_profile_model(fmt, "m", "sk-test", base_url="https://llm.example.com/v1",
                                            use_cache=False)
    assert plain.http_client is None


def _bedrock_capture(monkeypatch):
    captured = {}

    def handler(request):
        captured["url"] = str(request.url)
        return httpx.Response(200, json={"output": {"message": {"role": "assistant",
                                                                "content": [{"text": "ok"}]}},
                                         "usage": {"inputTokens": 1, "outputTokens": 1}})

    class Recording(httpx.MockTransport):
        def __init__(self, retries=0, **kwargs):
            captured["kwargs"] = kwargs
            super().__init__(handler)

    monkeypatch.setattr(httpx, "HTTPTransport", Recording)
    return captured


def test_bedrock_transport_gets_the_proxy(monkeypatch):
    captured = _bedrock_capture(monkeypatch)
    llm = llm_factory.build_profile_model("bedrock_gateway", "anthropic.claude", "tok",
                                          base_url="https://gw.example.com", proxy=PROXY, use_cache=False)
    assert llm.invoke([HumanMessage(content="hi")]).content == "ok"
    # An httpx.Proxy (httpx 0.25 transports do not take a URL string).
    proxy = captured["kwargs"]["proxy"]
    assert list(captured["kwargs"]) == ["proxy"] and isinstance(proxy, httpx.Proxy)
    assert (proxy.url.host, proxy.url.port) == ("proxy.example.net", 3128) and proxy.raw_auth
    assert PROXY not in repr(llm)  # the proxy credentials are a secret field

    captured.clear()
    direct = llm_factory.build_profile_model("bedrock_gateway", "anthropic.claude", "tok",
                                             base_url="https://gw.example.com", use_cache=False)
    direct.invoke([HumanMessage(content="hi")])
    assert captured["kwargs"] == {}


def _profile(**kw):
    base = dict(id=3, organization_id=1, name="p", provider_format="openai_compatible",
                base_url="https://llm.example.com/v1", model="m", api_key="sk-test", headers={},
                context_window=None, max_output_tokens=None, prices_=None, enabled=True, priority=1,
                prompt_cache_key_mode="off", session_header_mode="off", session_header_name=None)
    base.update(kw)
    return ProfileRef(**base)


def test_profile_build_resolves_org_proxy_and_keeps_ssrf_guard(monkeypatch):
    seen = []
    monkeypatch.setattr(traffic_shaping_store, "llm_egress_proxy", lambda org: seen.append(org) or PROXY)
    monkeypatch.setattr(llm_profiles, "_resolve",
                        lambda host: [ipaddress.ip_address("93.184.216.34" if host == "llm.example.com"
                                                           else "10.0.0.5")])
    llm = llm_profiles.build_profile_chat_model(_profile(), use_cache=False)
    assert seen == [1] and _proxy_urls(llm.http_client) == ["proxy.example.net:3128"]
    # A private base URL is still refused, proxy or not.
    with pytest.raises(BaseUrlRejected):
        llm_profiles.build_profile_chat_model(_profile(base_url="https://internal.example.com/v1"),
                                              use_cache=False)
    # Ollama profiles stay direct.
    ollama = llm_profiles.build_profile_chat_model(
        _profile(provider_format="ollama", base_url=None), use_cache=False)
    assert ollama.http_client is None


def test_model_list_uses_the_proxy(monkeypatch):
    monkeypatch.setattr(traffic_shaping_store, "llm_egress_proxy", lambda org: PROXY)
    monkeypatch.setattr(llm_profiles, "_resolve", lambda host: [ipaddress.ip_address("93.184.216.34")])
    calls = []

    def fake_get(url, headers, timeout=15.0, proxy=""):
        calls.append((url, proxy))
        return {"data": [{"id": "m1"}]}

    monkeypatch.setattr(llm_profiles, "_http_get_json", fake_get)
    assert llm_profiles.list_models(_profile()) == ["m1"]
    assert calls == [("https://llm.example.com/v1/models", PROXY)]


# ── org setting → URL ─────────────────────────────────────────────────────

@pytest.fixture
def maker(monkeypatch):
    from app.db.database import Base
    from app.models.agent_traffic_shaping import AgentTrafficSettings, AgentUpstreamProxy

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[AgentTrafficSettings.__table__, AgentUpstreamProxy.__table__])
    factory = sessionmaker(bind=engine)
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", factory)
    return factory


def test_llm_egress_proxy_setting(maker, monkeypatch):
    from app.models.agent_traffic_shaping import AgentUpstreamProxy

    with maker() as db:
        proxy = traffic_shaping_store.save_proxy(db, 1, {"name": "egress", "scheme": "http",
                                                         "host": "proxy.example.net", "port": 3128,
                                                         "username": "user", "password": "p@ss"})
        foreign = traffic_shaping_store.save_proxy(db, 2, {"name": "x", "host": "other.example", "port": 8080})
        proxy_id, foreign_id = proxy.id, foreign.id
    assert traffic_shaping_store.llm_egress_proxy(1) == ""
    monkeypatch.setattr(settings, "LLM_EGRESS_PROXY_URL", "http://operator.example:8080")
    assert traffic_shaping_store.llm_egress_proxy(1) == "http://operator.example:8080"
    assert traffic_shaping_store.llm_egress_proxy(None) == "http://operator.example:8080"
    assert model_router.llm_egress_proxy_url(None) == "http://operator.example:8080"
    with maker() as db:
        with pytest.raises(ValueError):
            traffic_shaping_store.save_settings(db, 1, {"llm_egress_proxy_id": foreign_id}, by="t")
        out = traffic_shaping_store.save_settings(db, 1, {"llm_egress_proxy_id": proxy_id}, by="t")
    assert out["llm_egress_proxy_id"] == proxy_id and out["llm_proxy_id"] is None
    assert traffic_shaping_store.llm_egress_proxy(1) == PROXY
    assert "p@ss" not in json.dumps(out)
    # A disabled proxy falls back to the operator default.
    with maker() as db:
        db.get(AgentUpstreamProxy, proxy_id).enabled = False
        db.commit()
    traffic_shaping_store.invalidate(1)
    assert traffic_shaping_store.llm_egress_proxy(1) == "http://operator.example:8080"


def test_task_routing_passes_org_proxy(monkeypatch):
    built = []

    def fake_build(provider, model, api_key, **kwargs):
        built.append((provider, kwargs.get("proxy")))
        return llm_factory._construct(provider, model, api_key, temperature=0, max_tokens=None,
                                      timeout=10, max_retries=0, proxy=kwargs.get("proxy"))

    monkeypatch.setattr(model_router, "build_chat_model", fake_build)
    monkeypatch.setattr(model_router, "resolve_llm_key", lambda db, provider, org: "sk-test")
    monkeypatch.setattr(model_router, "ollama_fallback_available", lambda: False)
    monkeypatch.setattr(traffic_shaping_store, "llm_egress_proxy", lambda org: PROXY if org == 1 else "")
    model_router.get_llm_for_task(None, 1, "reasoning", agent_config={"task_models": {"reasoning": "openai:gpt-x"}})
    assert built and all(proxy == PROXY for _, proxy in built)
    built.clear()
    model_router.get_llm_for_task(None, 2, "reasoning", agent_config={"task_models": {"reasoning": "openai:gpt-x"}})
    assert built and all(proxy is None for _, proxy in built)
