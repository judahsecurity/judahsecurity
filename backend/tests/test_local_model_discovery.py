"""Local model server discovery: allowlisted hosts only, no credentials."""

import asyncio

import httpx
import pytest
from app.services.agent import local_model_discovery as lmd


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(lmd.settings, "LOCAL_MODEL_DISCOVERY_ENABLED", True, raising=False)
    monkeypatch.setattr(lmd.settings, "LOCAL_MODEL_DISCOVERY_HOSTS", "127.0.0.1,host.docker.internal", raising=False)
    monkeypatch.setattr(lmd.settings, "OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-never-be-sent")


def _run(handler, **kw):
    return asyncio.run(lmd.discover_local_models(transport=httpx.MockTransport(handler), **kw))


def test_detects_ollama_and_openai_compatible_gateways():
    seen = []

    def handler(request: httpx.Request):
        seen.append(request)
        host, port, path = request.url.host, request.url.port, request.url.path
        if host == "127.0.0.1" and port == 11434 and path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5:14b"}, {"name": "llama3:8b"}]})
        if host == "127.0.0.1" and port == 1234 and path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "lmstudio-model"}]})
        if host == "host.docker.internal" and port == 4000:
            return httpx.Response(401, json={"error": "auth"})
        raise httpx.ConnectError("refused")

    result = _run(handler)
    by_id = {p["id"]: p for p in result["presets"]}
    ollama = by_id["ollama@127.0.0.1:11434"]
    assert ollama["provider"] == "ollama"
    assert ollama["base_url"] == "http://127.0.0.1:11434/v1"
    assert ollama["models"] == ["qwen2.5:14b", "llama3:8b"]
    assert by_id["lm-studio@127.0.0.1:1234"]["models"] == ["lmstudio-model"]
    litellm = by_id["litellm@host.docker.internal:4000"]
    assert litellm["auth_required"] and litellm["models"] == []
    assert result["hosts"] == ["127.0.0.1", "host.docker.internal"]
    # Never any credentials on a probe, and only allowlisted hosts.
    for request in seen:
        assert "authorization" not in {k.lower() for k in request.headers}
        assert "x-api-key" not in {k.lower() for k in request.headers}
        assert request.method == "GET"
        assert request.url.host in {"127.0.0.1", "host.docker.internal"}


def test_shared_port_is_probed_once_per_host():
    targets = lmd.probe_targets(["127.0.0.1"])
    keys = [(t.host, t.port, t.probe_path) for t in targets]
    assert len(keys) == len(set(keys))
    port_8080 = next(t for t in targets if t.port == 8080)
    assert {g.id for g in port_8080.gateways} == {"llama-cpp", "localai"}


def test_invalid_allowlist_entries_are_dropped(monkeypatch):
    monkeypatch.setattr(
        lmd.settings, "LOCAL_MODEL_DISCOVERY_HOSTS",
        "127.0.0.1, http://evil.example/, 10.0.0.5:8080, user@host, ::1, gpu-box.lan", raising=False,
    )
    assert lmd.allowed_hosts() == ["127.0.0.1", "::1", "gpu-box.lan"]
    assert any(t.root.startswith("http://[::1]:") for t in lmd.probe_targets())


def test_configured_ollama_host_is_probed(monkeypatch):
    monkeypatch.setattr(lmd.settings, "OLLAMA_BASE_URL", "http://ollama:11434/v1", raising=False)
    hosts = {(t.host, t.port) for t in lmd.probe_targets(["127.0.0.1"])}
    assert ("ollama", 11434) in hosts


def test_slow_gateway_is_cut_off():
    async def handler(request):
        if request.url.port == 8000:
            await asyncio.sleep(5)
        raise httpx.ConnectError("refused")

    result = _run(handler, hosts=["127.0.0.1"], timeout=0.05)
    assert result["presets"] == []


def test_garbage_and_non_200_are_ignored():
    def handler(request):
        if request.url.port == 8000:
            return httpx.Response(200, text="<html>not json</html>")
        if request.url.port == 1234:
            return httpx.Response(404)
        raise httpx.ConnectError("refused")

    assert _run(handler, hosts=["127.0.0.1"])["presets"] == []


def test_disabled(monkeypatch):
    monkeypatch.setattr(lmd.settings, "LOCAL_MODEL_DISCOVERY_ENABLED", False, raising=False)
    result = _run(lambda r: httpx.Response(200, json={"data": []}))
    assert result == {"enabled": False, "presets": [], "hosts": [], "probed": 0}


def test_route_requires_admin_and_returns_presets(monkeypatch):
    from app.api import deps
    from app.api.routes import local_models
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    async def fake_discover():
        return {"enabled": True, "presets": [{"id": "ollama@127.0.0.1:11434"}], "hosts": ["127.0.0.1"], "probed": 1}

    monkeypatch.setattr(local_models, "discover_local_models", fake_discover)
    app = FastAPI()
    app.include_router(local_models.router, prefix="/api")
    client = TestClient(app)
    assert client.post("/api/integrations/local-models/detect").status_code in (401, 403)

    class Admin:
        is_superuser = False
        organization_id = 1
        id = 1

    app.dependency_overrides[deps.require_admin] = lambda: Admin()
    response = client.post("/api/integrations/local-models/detect")
    assert response.status_code == 200
    assert response.json()["presets"][0]["id"] == "ollama@127.0.0.1:11434"


def test_route_is_under_integrations_manage_permission():
    from app.core.permissions import route_permission

    assert route_permission("POST", "/api/integrations/local-models/detect", "/api") == "integrations.manage"
