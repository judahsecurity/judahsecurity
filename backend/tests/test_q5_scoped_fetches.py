"""q5: native revalidation, pentest exploit agents and the kickoff probe stay
inside the organization's scope and do not read unbounded bodies."""

import asyncio

import httpx
import pytest

from app.services import finding_revalidation_service as reval

_REAL_ASYNC_CLIENT = httpx.AsyncClient


class Scope:
    """``OrgTargetScope.check`` stand-in: hosts in ``allowed`` (and names under them)."""

    def __init__(self, *allowed):
        self.allowed = {a.lower() for a in allowed}
        self.checked = []

    def check(self, target):
        from app.services.target_scope import target_host

        host = target_host(target)
        self.checked.append(host)
        ok = any(host == a or host.endswith("." + a) for a in self.allowed)
        return ok, "in scope" if ok else f"{host} is not an in-scope asset"


def _mock_httpx(monkeypatch, handler, captured=None):
    seen = []

    def wrapped(request):
        seen.append(str(request.url))
        return handler(request)

    def factory(**kw):
        if captured is not None:
            captured.append(dict(kw))
        return _REAL_ASYNC_CLIENT(**{**kw, "transport": httpx.MockTransport(wrapped)})

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    return seen


# -- 1. finding revalidation ---------------------------------------------------------

def test_http_probe_does_not_follow_a_redirect_out_of_scope(monkeypatch):
    seen = _mock_httpx(monkeypatch, lambda r: httpx.Response(
        302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        if r.url.host == "app.example.com" else httpx.Response(200, text="METADATA"))
    out = asyncio.run(reval._http_probe("https://app.example.com/", scope=Scope("example.com")))
    assert seen == ["https://app.example.com/"]
    assert out["ok"] is True and out["status"] == 302 and "not followed" in out["redirect_blocked"]


def test_http_probe_follows_in_scope_hops_and_uses_the_pinned_transport(monkeypatch):
    captured = []
    seen = _mock_httpx(monkeypatch, lambda r: httpx.Response(
        301, headers={"location": "/login"}) if r.url.path == "/" else httpx.Response(200, text="ok"),
        captured)
    out = asyncio.run(reval._http_probe("https://app.example.com/", scope=Scope("example.com")))
    assert seen == ["https://app.example.com/", "https://app.example.com/login"]
    assert out["ok"] is True and out["status"] == 200 and out["snippet"] == "ok"
    kw = captured[0]
    assert kw["trust_env"] is False and kw["follow_redirects"] is False
    assert "transport" in kw and kw["event_hooks"]["request"]  # pinned + per-hop guard


def test_http_probe_refuses_an_out_of_scope_url_without_sending(monkeypatch):
    seen = _mock_httpx(monkeypatch, lambda r: httpx.Response(200))
    out = asyncio.run(reval._http_probe("http://10.0.0.5:9200/", scope=Scope("example.com")))
    assert not seen and out["ok"] is False and out["out_of_scope"] is True


def test_http_probe_4xx_is_not_reachable_and_body_is_capped(monkeypatch):
    _mock_httpx(monkeypatch, lambda r: httpx.Response(404, text="x" * 100000))
    out = asyncio.run(reval._http_probe("https://app.example.com/", scope=Scope("example.com")))
    assert out["ok"] is False and out["status"] == 404 and len(out["snippet"]) <= 240


def test_revalidation_without_an_organization_sends_nothing(monkeypatch):
    seen = _mock_httpx(monkeypatch, lambda r: httpx.Response(200))
    tcp = []
    monkeypatch.setattr(reval, "_tcp_open", lambda *a, **k: tcp.append(a) or True)
    out = asyncio.run(reval.revalidate_finding({
        "detected_by": "httpx", "source_kind": "web", "severity": "high",
        "target": "https://app.example.com/", "steps_to_reproduce": "curl http://10.1.2.3:8080/"}))
    assert out["verdict"] == "needs_more_evidence" and out["evidence"] == "scope_unavailable"
    assert not seen and not tcp


def test_revalidation_skips_out_of_scope_endpoints(monkeypatch):
    seen = _mock_httpx(monkeypatch, lambda r: httpx.Response(200, text="hello"))
    tcp = []
    monkeypatch.setattr(reval, "_tcp_open", lambda host, port, timeout=3.0: tcp.append((host, port)) or False)
    finding = {"detected_by": "httpx", "source_kind": "web", "severity": "high",
               "target": "https://app.example.com/",
               "steps_to_reproduce": "then GET http://internal.corp.test/admin and 10.9.9.9:6379"}
    out = asyncio.run(reval.revalidate_finding(finding, scope=Scope("example.com")))
    assert seen == ["https://app.example.com/"] and tcp == []
    skipped = {s["target"] for s in out["skipped_out_of_scope"]}
    assert "http://internal.corp.test/admin" in skipped and "10.9.9.9:6379" in skipped
    assert out["verdict"] == "confirmed"


def test_port_exposure_out_of_scope_never_runs_nmap(monkeypatch):
    ran = []
    monkeypatch.setattr(reval.subprocess, "run", lambda *a, **k: ran.append(a))
    finding = {"detected_by": "port_scanner", "source_kind": "network_service", "severity": "medium",
               "asset": "203.0.113.10", "target": "203.0.113.10:22", "metadata": {"port": 22}}
    out = asyncio.run(reval.revalidate_finding(finding, scope=Scope("example.com")))
    assert not ran and out["port_state"] == "refused" and out["verdict"] == "needs_more_evidence"


def test_port_exposure_nmap_gets_a_minimal_environment(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "platform-secret")
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@db/asm")
    envs = []

    def fake_run(cmd, **kw):
        envs.append(kw.get("env"))
        raise FileNotFoundError("nmap")

    monkeypatch.setattr(reval.subprocess, "run", fake_run)
    finding = {"detected_by": "port_scanner", "source_kind": "network_service", "severity": "medium",
               "asset": "203.0.113.10", "target": "203.0.113.10:22", "metadata": {"port": 22}}
    asyncio.run(reval.revalidate_finding(finding, scope=Scope("203.0.113.10")))
    assert envs and envs[0] is not None
    assert "SECRET_KEY" not in envs[0] and "DATABASE_URL" not in envs[0]


def test_nuclei_replay_refuses_an_out_of_scope_target(monkeypatch):
    out = asyncio.run(reval.revalidate_finding(
        {"template_id": "x", "target": "https://evil.test/", "severity": "high"},
        scope=Scope("example.com")))
    assert out["method"] == "nuclei_template_replay" and out["verdict"] == "needs_more_evidence"
    assert "outside" in out["reasoning"]


def test_load_scope_fails_closed(monkeypatch):
    assert reval._load_scope({})[0] is None
    import app.db.database as database

    class Broken:
        def close(self):
            pass

    monkeypatch.setattr(database, "SessionLocal", lambda: Broken())
    scope, why = reval._load_scope({"organization_id": 1})
    assert scope is None and "could not be checked" in why


# -- 2. pentest exploit agents --------------------------------------------------------

def test_exploit_curl_refuses_without_scope_and_off_target(monkeypatch):
    from app.services.pentest import exploit_agents as ea

    seen = _mock_httpx(monkeypatch, lambda r: httpx.Response(200, text="x"))
    assert "Refused" in asyncio.run(ea._run_curl("https://app.example.com/"))["error"]
    scope = ea.ExploitScope(Scope("example.com"), "https://app.example.com")
    out = asyncio.run(ea._run_curl("https://other.example.com/", scope=scope))
    assert "not the pentest target" in out["error"]
    assert ea.ExploitScope(None, "https://app.example.com").refusal("https://app.example.com/")
    assert not seen


def test_exploit_curl_does_not_follow_a_redirect_off_target(monkeypatch):
    from app.services.pentest import exploit_agents as ea

    captured = []
    seen = _mock_httpx(monkeypatch, lambda r: httpx.Response(
        302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        if r.url.host == "app.example.com" else httpx.Response(200, text="ami-id"), captured)
    scope = ea.ExploitScope(Scope("example.com", "169.254.169.254"), "https://app.example.com")
    out = asyncio.run(ea._run_curl("https://app.example.com/fetch?url=x", scope=scope))
    assert seen == ["https://app.example.com/fetch?url=x"]
    assert "error" in out and "ami-id" not in str(out)
    assert captured[0]["trust_env"] is False and "transport" in captured[0]


def test_exploit_agent_loads_its_org_scope_once(monkeypatch):
    from app.services.pentest import exploit_agents as ea

    monkeypatch.setattr(ea, "_get_llm", lambda: None)
    loads = []

    def load(org, target):
        loads.append(org)
        return ea.ExploitScope(Scope("example.com"), target)

    monkeypatch.setattr(ea.ExploitScope, "load", staticmethod(load))
    seen = _mock_httpx(monkeypatch, lambda r: httpx.Response(200, text="ok"))
    agent = ea.InjectionAgent("https://app.example.com", organization_id=5)
    assert asyncio.run(agent._curl("https://app.example.com/a"))["status"] == 200
    assert asyncio.run(agent._curl("https://app.example.com/b"))["status"] == 200
    assert "Refused" in asyncio.run(agent._curl("https://evil.test/"))["error"]
    assert loads == [5] and len(seen) == 2


# -- 6. kickoff reads bodies with a cap -------------------------------------------------

def test_kickoff_fetch_stops_reading_at_the_cap():
    from app.services.agent import assessment_kickoff as kickoff

    produced = []

    class Endless(httpx.AsyncByteStream):
        async def __aiter__(self):
            for _ in range(10_000):
                produced.append(1)
                yield b"A" * 1024

    async def main():
        transport = httpx.MockTransport(lambda r: httpx.Response(
            200, headers={"content-type": "text/html"}, stream=Endless()))
        async with _REAL_ASYNC_CLIENT(transport=transport) as client:
            return await kickoff._fetch(client, "https://app.example.com/", body_limit=2000,
                                        hop_check=lambda url: None)

    out = asyncio.run(main())
    assert out["status"] == 200 and out["bytes"] == 2000
    assert len(produced) < 20  # a few chunks, not the 10 MB the server offered


# -- 7. sweep: platform scan jobs and the probe-live route -------------------------------

def test_takeover_probe_inside_a_job_scope_refuses_an_out_of_scope_redirect(monkeypatch):
    from app.services import takeover_scanner_service as tk
    from app.services.target_scope import platform_scope

    captured = []
    seen = _mock_httpx(monkeypatch, lambda r: httpx.Response(
        302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        if r.url.host == "dangling.example.com" else httpx.Response(200, text="ami-id"), captured)

    async def main():
        with platform_scope(Scope("example.com")):
            return await tk._probe_http("dangling.example.com")

    status, body = asyncio.run(main())
    assert "ami-id" not in body and all("169.254" not in u for u in seen)
    assert captured[0]["trust_env"] is False and "transport" in captured[0]


def test_platform_client_kwargs_without_a_job_scope_refuse():
    # r1: no unscoped fallback (q5 returned {"trust_env": False} here).
    from app.services.target_scope import (PlatformScopeMissing, platform_client_kwargs,
                                           platform_scope, platform_sync_client_kwargs)

    with pytest.raises(PlatformScopeMissing):
        platform_client_kwargs()
    with pytest.raises(PlatformScopeMissing):
        platform_sync_client_kwargs()
    with platform_scope(Scope("example.com")):
        kw = platform_sync_client_kwargs(verify=True)
        assert kw["trust_env"] is False and isinstance(kw["transport"], httpx.HTTPTransport)
        hook = kw["event_hooks"]["request"][0]
        with pytest.raises(httpx.ConnectError):
            hook(httpx.Request("GET", "http://10.0.0.1/"))
        hook(httpx.Request("GET", "https://www.example.com/"))


def test_js_secret_fetch_in_a_job_scope_is_refused_off_scope(monkeypatch):
    from app.services import js_url_secrets_service as js
    from app.services.target_scope import platform_scope

    real_client = httpx.Client
    seen = []

    def factory(**kw):
        def handler(request):
            seen.append(str(request.url))
            return httpx.Response(200, text="var a=1;")
        return real_client(**{**kw, "transport": httpx.MockTransport(handler)})

    monkeypatch.setattr(js.httpx, "Client", factory)
    with platform_scope(Scope("example.com")):
        out = js.scan_js_urls_for_secrets("https://internal.corp.test/app.js", 1)
    assert not seen and out["downloads"][0]["ok"] is False


def test_worker_job_scope_fails_closed(monkeypatch):
    from app.services import target_scope
    from app.workers import scanner_worker

    monkeypatch.setattr(target_scope, "load_org_scope", lambda org: None)
    with pytest.raises(RuntimeError, match="could not be loaded"):
        asyncio.run(scanner_worker._org_platform_scope(7))


from tests.test_m3_scope_pinning_schedules import world  # noqa: E402,F401


def test_probe_live_route_skips_out_of_scope_assets(world, monkeypatch):  # noqa: F811
    from types import SimpleNamespace

    from app.api.routes.assets import probe_assets_live

    captured = []
    seen = _mock_httpx(monkeypatch, lambda r: httpx.Response(200, text="<title>x</title>",
                                                             headers={"content-type": "text/html"}),
                       captured)
    user = SimpleNamespace(id=1, is_superuser=False, organization_id=1, email="a@x")
    out = asyncio.run(probe_assets_live(organization_id=1, asset_type=None, limit=50,
                                        db=world.db, current_user=user))
    hosts = {httpx.URL(u).host for u in seen}
    assert "old.org-a.test" not in hosts and "org-a.test" in hosts
    assert out["skipped_out_of_scope"] == 1 and out["probed"] == 1
    assert captured[0]["trust_env"] is False and captured[0]["event_hooks"]["request"]
