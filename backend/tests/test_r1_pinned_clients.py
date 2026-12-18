"""r1: target-fetching platform services never run without a scope.

The services q5 pinned for scanner-worker jobs (takeover, GraphQL, JS recon,
jsluice, JS URL secrets, retire.js and the discovery HTTP probe) are also
called from agent tools, MCP wrappers and a discovery route. Every call path
now sets a fetch policy, and a service called with none refuses before any
lookup or request."""

import ast
import asyncio
import json
import socket
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from app.services import target_scope
from app.services.target_scope import PlatformScopeMissing, platform_scope

_REAL_ASYNC = httpx.AsyncClient
_REAL_SYNC = httpx.Client
APP = Path(__file__).resolve().parents[1] / "app"


class Scope:
    """``OrgTargetScope`` stand-in: hosts in ``allowed`` and names under them."""

    organization_id = 1

    def __init__(self, *allowed):
        self.allowed = {a.lower() for a in allowed}

    def check(self, target):
        host = target_scope.target_host(target)
        ok = any(host == a or host.endswith("." + a) for a in self.allowed)
        return ok, "in scope" if ok else f"{host} is not an in-scope asset"


@pytest.fixture()
def wire(monkeypatch):
    """Record every request any httpx client sends and every name lookup."""
    sent, lookups, clients = [], [], []

    def handler(request):
        sent.append(str(request.url))
        if request.url.host == "redirect.example.com":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/"})
        return httpx.Response(200, text="<title>t</title><script src='/a.js'></script>",
                              headers={"content-type": "text/html"})

    def async_factory(*a, **kw):
        clients.append(dict(kw))
        kw.pop("http2", None)
        return _REAL_ASYNC(**{**kw, "transport": httpx.MockTransport(handler)})

    def sync_factory(*a, **kw):
        clients.append(dict(kw))
        return _REAL_SYNC(**{**kw, "transport": httpx.MockTransport(handler)})

    monkeypatch.setattr(httpx, "AsyncClient", async_factory)
    monkeypatch.setattr(httpx, "Client", sync_factory)

    def no_dns(host, *a, **k):
        lookups.append(host)
        raise socket.gaierror("test: no DNS")

    monkeypatch.setattr(socket, "gethostbyname", no_dns)
    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    return SimpleNamespace(sent=sent, lookups=lookups, clients=clients)


# ---------------------------------------------------------------------------
# no scope: every entry point refuses
# ---------------------------------------------------------------------------

def _entry_points():
    from app.services import (graphql_scanner_service, http_probe_service, js_recon_service,
                              js_url_secrets_service, jsluice_service, retirejs_service,
                              takeover_scanner_service)

    target = "https://app.example.com"
    return {
        "takeover.scan_takeovers": lambda: takeover_scanner_service.scan_takeovers(
            ["app.example.com"], enable_nuclei=False, enable_subjack=False),
        "takeover._probe_http": lambda: takeover_scanner_service._probe_http("app.example.com"),
        "graphql.scan_graphql_endpoints": lambda: graphql_scanner_service.scan_graphql_endpoints(
            [target], use_graphql_cop=False),
        "js_recon.run_js_recon": lambda: js_recon_service.run_js_recon(
            [target], include_jsluice=False),
        "jsluice.run_jsluice_scan": lambda: jsluice_service.run_jsluice_scan(targets=[target]),
        "js_url_secrets.scan_js_urls_for_secrets":
            lambda: js_url_secrets_service.scan_js_urls_for_secrets(target + "/a.js", 1),
        "retirejs.scan_js_urls_for_vulns":
            lambda: retirejs_service.scan_js_urls_for_vulns(target + "/a.js", 1),
        "http_probe._probe_single_host":
            lambda: http_probe_service._probe_single_host("app.example.com"),
        "http_probe._probe_hosts_async": lambda: http_probe_service._probe_hosts_async(
            None, organization_id=1, hosts=["app.example.com"]),
    }


@pytest.mark.parametrize("name", sorted(_entry_points()))
def test_no_scope_no_fetch(name, wire):
    call = _entry_points()[name]
    try:
        out = call()
        if asyncio.iscoroutine(out):
            out = asyncio.run(out)
    except PlatformScopeMissing:
        out = None
    else:
        assert isinstance(out, dict) and out.get("error") == "scope_unavailable", out
    assert wire.sent == [] and wire.lookups == []


def test_every_client_in_the_scoped_services_takes_the_policy():
    """Any new client in these modules must take the fetch policy too (the one
    exception is JS recon's client for fixed third-party lookup hosts)."""
    modules = ["takeover_scanner_service", "graphql_scanner_service", "js_recon_service",
               "jsluice_service", "js_url_secrets_service", "retirejs_service",
               "http_probe_service"]
    exempt = {("js_recon_service", "lookup")}
    for module in modules:
        tree = ast.parse((APP / "services" / f"{module}.py").read_text())
        for node in ast.walk(tree):
            items = []
            if isinstance(node, (ast.With, ast.AsyncWith)):
                items = [(i.context_expr, i.optional_vars) for i in node.items]
            for expr, var in items:
                if not (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
                        and expr.func.attr in ("Client", "AsyncClient")):
                    continue
                name = getattr(var, "id", None)
                if (module, name) in exempt:
                    continue
                spreads = [kw.value for kw in expr.keywords if kw.arg is None]
                assert any(isinstance(v, ast.Call) and getattr(v.func, "id", "") in (
                    "platform_client_kwargs", "platform_sync_client_kwargs") for v in spreads), (
                    f"{module}:{expr.lineno} creates an httpx client without the fetch policy")


def test_platform_check_without_a_policy_refuses():
    assert target_scope.platform_check("https://app.example.com/") is not None


def test_js_recon_lookups_use_their_own_client_inside_a_job_scope(monkeypatch):
    """Adjacent q5 bug: the npm / secret-liveness lookups used the job's target
    client, whose scope hook refused registry.npmjs.org, so dep-confusion
    candidates were never verified."""
    from app.services import js_recon_service as jr

    sent = []

    def handler(request):
        sent.append(str(request.url))
        if request.url.host == "registry.npmjs.org":
            return httpx.Response(404)
        return httpx.Response(200, text='require("acme-internal-utils")',
                              headers={"content-type": "application/javascript"})

    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: _REAL_ASYNC(
        **{**{k: v for k, v in kw.items() if k != "http2"},
           "transport": httpx.MockTransport(handler)}))
    monkeypatch.setattr(jr, "_scan_dep_confusion", lambda body: ["acme-internal-utils"])

    async def main():
        with platform_scope(Scope("example.com")):
            return await jr.run_js_recon([], js_urls=["https://app.example.com/a.js"],
                                         include_jsluice=False, include_source_maps=False)

    result = asyncio.run(main())
    dep = [f for f in result.findings if f.kind == "dep_confusion"]
    assert dep and dep[0].verified is True
    assert "https://registry.npmjs.org/acme-internal-utils" in sent


# ---------------------------------------------------------------------------
# agent tools: the run's scope, pinned
# ---------------------------------------------------------------------------

def _manager(*hosts):
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    manager._assessment_scope = set(hosts)
    return manager


def test_agent_js_secret_tool_runs_under_the_run_scope(wire):
    manager = _manager("app.example.com")
    out = json.loads(asyncio.run(manager.scan_js_urls_for_secrets(
        "https://app.example.com/a.js\nhttps://other.example.org/b.js", 5)))
    assert "https://app.example.com/a.js" in wire.sent
    assert not any("other.example.org" in u for u in wire.sent)
    by_url = {d["url"]: d for d in out["downloads"]}
    assert by_url["https://other.example.org/b.js"]["ok"] is False
    kw = wire.clients[-1]
    assert kw["trust_env"] is False and "transport" in kw and kw["event_hooks"]["request"]


def test_agent_retire_tool_refuses_a_redirect_out_of_the_run_scope(wire):
    manager = _manager("redirect.example.com")
    out = json.loads(asyncio.run(manager.scan_js_urls_for_vulns(
        "https://redirect.example.com/a.js", 1)))
    assert out["downloads"][0]["ok"] is False
    assert not any("169.254" in u for u in wire.sent)


def test_agent_tool_without_a_run_scope_fetches_nothing(wire):
    manager = _manager()
    asyncio.run(manager.scan_js_urls_for_secrets("https://app.example.com/a.js", 1))
    assert wire.sent == []


def test_agent_policy_checks_the_org_scope_too(wire, monkeypatch):
    from app.services.agent import tools as tools_mod

    # The run scope holds *.example.com (the org covers example.com); a host
    # under it the organization excluded passes the run check but not the org's.
    monkeypatch.setattr(target_scope, "agent_check",
                        lambda org, url: (False, "excluded asset") if "old." in str(url)
                        else (True, "ok"))
    token = tools_mod.current_organization_id.set(1)
    try:
        policy = _manager("*.example.com")._platform_fetch_policy()
        assert policy.check("https://app.example.com/a.js") is None
        assert "organization's scope" in policy.check("https://old.example.com/a.js")
        assert policy.check("https://elsewhere.test/a.js")
    finally:
        tools_mod.current_organization_id.reset(token)
    assert policy.organization_id == 1


# ---------------------------------------------------------------------------
# MCP wrappers: the calling organization's scope
# ---------------------------------------------------------------------------

def _mcp():
    from app.services.mcp.server import MCPServer

    return MCPServer.__new__(MCPServer)


def test_mcp_wrappers_refuse_without_a_calling_org(wire, monkeypatch):
    from app.services.mcp import server

    monkeypatch.setattr(server, "_current_tenant_context", lambda: (None, None, None))
    srv = _mcp()
    a = asyncio.run(srv._scan_js_urls_for_secrets("https://app.example.com/a.js", 1))
    b = asyncio.run(srv._execute_retirejs("https://app.example.com/a.js", 1))
    assert a["success"] is False and "scope_unavailable" in a["error"]
    assert b["success"] is False and "scope_unavailable" in b["error"]
    assert wire.sent == []


def test_mcp_wrappers_refuse_when_the_org_scope_is_unreadable(wire, monkeypatch):
    from app.services.mcp import server

    monkeypatch.setattr(server, "_current_tenant_context", lambda: (1, 1, "s"))
    monkeypatch.setattr(target_scope, "load_org_scope", lambda org: None)
    out = asyncio.run(_mcp()._scan_js_urls_for_secrets("https://app.example.com/a.js", 1))
    assert out["success"] is False and wire.sent == []


def test_mcp_wrapper_fetches_inside_the_org_scope_only(wire, monkeypatch):
    from app.services.mcp import server

    monkeypatch.setattr(server, "_current_tenant_context", lambda: (1, 1, "s"))
    monkeypatch.setattr(target_scope, "load_org_scope", lambda org: Scope("example.com"))
    asyncio.run(_mcp()._execute_retirejs(
        "https://app.example.com/a.js\nhttps://evil.example.net/b.js", 5))
    assert "https://app.example.com/a.js" in wire.sent
    assert not any("evil.example.net" in u for u in wire.sent)


# ---------------------------------------------------------------------------
# discovery route and the background HTTP probe
# ---------------------------------------------------------------------------

from tests.test_m3_scope_pinning_schedules import world  # noqa: E402,F401


def test_external_discovery_403_when_the_scope_is_unreadable(world, monkeypatch):  # noqa: F811
    from fastapi import BackgroundTasks, HTTPException

    from app.api.routes.external_discovery import run_external_discovery
    from app.schemas.external_discovery import ExternalDiscoveryRequest

    def broken(*a, **k):
        raise RuntimeError("asset rules unavailable")

    monkeypatch.setattr(target_scope.OrgTargetScope, "load", classmethod(
        lambda cls, *a, **k: broken()))
    user = SimpleNamespace(id=1, is_superuser=False, organization_id=1, email="a@x")
    request = ExternalDiscoveryRequest(domain="org-a.test", organization_id=1)
    with pytest.raises(HTTPException) as err:
        asyncio.run(run_external_discovery(request, BackgroundTasks(), db=world.db,
                                           current_user=user))
    assert err.value.status_code == 403
    assert any(a[0].startswith("external_discovery.http_probe") for a in world.audits)


def test_background_http_probe_refuses_without_a_scope(wire, monkeypatch):
    from app.services import http_probe_service

    monkeypatch.setattr(target_scope, "load_org_scope", lambda org: None)
    out = http_probe_service.run_http_probe_for_hosts(organization_id=1, hosts=["org-a.test"])
    assert out["error"] == "scope_unavailable" and wire.sent == []


def test_background_http_probe_refuses_another_orgs_scope(wire):
    from app.services import http_probe_service

    other = Scope("org-a.test")
    other.organization_id = 2
    out = http_probe_service.run_http_probe_for_hosts(organization_id=1, hosts=["org-a.test"],
                                                      scope=other)
    assert out["error"] == "scope_unavailable" and wire.sent == []


def test_http_probe_skips_out_of_scope_hosts(world, wire):  # noqa: F811
    from app.services import http_probe_service

    async def main():
        with platform_scope(world.scope):
            return await http_probe_service._probe_hosts_async(
                world.db, organization_id=1, hosts=["org-a.test", "evil.test"])

    out = asyncio.run(main())
    hosts = {httpx.URL(u).host for u in wire.sent}
    assert "org-a.test" in hosts and "evil.test" not in hosts
    assert "evil.test" not in wire.lookups
    assert out["hosts_live"] == 1


# ---------------------------------------------------------------------------
# subjack under the r2 CLI egress job (coordinator follow-up)
# ---------------------------------------------------------------------------

def test_subjack_environment_is_built_in_the_jobs_context(monkeypatch):
    """subjack ran in ``run_in_executor``, which drops context variables, so
    ``scanner_env`` never saw the r2 job and subjack ran unpinned."""
    import contextvars

    from app.services import takeover_scanner_service as tk

    marker = contextvars.ContextVar("r1_marker", default=None)
    seen, launched = [], []
    monkeypatch.setattr(tk, "_subjack_available", lambda: True)
    monkeypatch.setattr(tk, "scanner_env", lambda cmd: seen.append(marker.get()) or {})
    monkeypatch.setattr(tk.subprocess, "run", lambda *a, **k: launched.append(a) or SimpleNamespace(
        returncode=0, stderr="", stdout=""))

    async def main():
        marker.set("in-job")
        return await tk._subjack_engine(["app.example.com"])

    asyncio.run(main())
    assert seen == ["in-job"] and launched


def test_subjack_is_refused_inside_a_scoped_cli_egress_job(monkeypatch):
    from app.services import cli_egress
    from app.services import takeover_scanner_service as tk

    launched = []
    monkeypatch.setattr(tk, "_subjack_available", lambda: True)
    monkeypatch.setattr(tk.subprocess, "run", lambda *a, **k: launched.append(a))
    monkeypatch.setattr(cli_egress, "enabled", lambda: True)

    async def main():
        with cli_egress.scope_job(Scope("example.com")):
            return await tk._subjack_engine(["app.example.com"])

    assert asyncio.run(main()) == {} and launched == []
