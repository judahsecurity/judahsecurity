"""q1: the assessment kickoff probe uses the assessment transport.

Before q1 the kickoff used a bare httpx client that followed redirects to any
host, honoured environment proxies and recorded nothing, so a hostile seed
could make the backend fetch internal services and put their content in the
agent's brief.
"""

import asyncio
import http.server
import socketserver
import threading

import pytest

from app.services.agent import assessment_kickoff as kickoff


class _Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass


def _serve(host, handler):
    server = socketserver.TCPServer((host, 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def internal_secret():
    class Secret(_Quiet):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<title>INTERNAL-SECRET</title>internal-only-data")

    server = _serve("127.0.0.2", Secret)
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def _redirector(location):
    class Redir(_Quiet):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", location)
            self.end_headers()

    return Redir


@pytest.fixture(autouse=True)
def _no_fingerprinters(monkeypatch):
    async def nop(*args, **kwargs):
        return []

    monkeypatch.setattr(kickoff, "_run_wappalyzer", nop)
    monkeypatch.setattr(kickoff, "_run_whatruns", nop)
    monkeypatch.setattr(kickoff, "_QUICK_PATHS", ("robots.txt",))


def test_redirect_to_another_host_is_not_followed(internal_secret):
    server = _serve("127.0.0.1", _redirector(f"http://127.0.0.2:{internal_secret}/latest/meta-data/"))
    try:
        out = asyncio.run(kickoff.run_assessment_kickoff(f"http://127.0.0.1:{server.server_address[1]}"))
    finally:
        server.shutdown()
        server.server_close()
    root = out["hits"][0]
    assert root["status"] == 302
    assert "INTERNAL-SECRET" not in out["brief"]
    assert "internal-only" not in str(out["hits"])
    assert "not followed" in (root.get("redirect_blocked") or "")
    assert "Root redirect" in out["brief"]


def test_redirect_within_scope_is_followed_and_every_hop_recorded(internal_secret):
    server = _serve("127.0.0.1", _redirector(f"http://127.0.0.2:{internal_secret}/home"))
    recorded = []
    allowed = {"127.0.0.1", "127.0.0.2"}

    def check(url):
        from urllib.parse import urlparse

        return None if urlparse(url).hostname in allowed else "out of scope"

    try:
        out = asyncio.run(kickoff.run_assessment_kickoff(
            f"http://127.0.0.1:{server.server_address[1]}", hop_check=check,
            recorder=recorded.append))
    finally:
        server.shutdown()
        server.server_close()
    assert out["hits"][0]["title"] == "INTERNAL-SECRET"
    statuses = [e["response"]["status"] for e in recorded]
    assert 302 in statuses and 200 in statuses
    assert all(e["source"] == "assessment_kickoff" for e in recorded)


def test_seed_refused_by_scope_is_not_probed():
    calls = []

    def check(url):
        calls.append(url)
        return "Out-of-scope network destination blocked"

    out = asyncio.run(kickoff.run_assessment_kickoff("http://127.0.0.1:9/", hop_check=check))
    assert out["success"] is False
    assert out["hits"] == []
    assert "Kickoff skipped" in out["brief"]


def test_redirect_to_metadata_is_refused_by_transport():
    # The hop check allows everything; the assessment transport still refuses
    # the never-list at connect time.
    server = _serve("127.0.0.1", _redirector("http://169.254.169.254/latest/meta-data/"))
    try:
        out = asyncio.run(asyncio.wait_for(kickoff.run_assessment_kickoff(
            f"http://127.0.0.1:{server.server_address[1]}", hop_check=lambda url: None), 20))
    finally:
        server.shutdown()
        server.server_close()
    root = out["hits"][0]
    assert root["status"] == 0
    assert "never" in (root.get("error") or "").lower() or "metadata" in (root.get("error") or "").lower()


def test_environment_proxy_is_ignored(monkeypatch, internal_secret):
    # A dead proxy in the environment: a client that honoured it would fail.
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    out = asyncio.run(kickoff.run_assessment_kickoff(f"http://127.0.0.2:{internal_secret}"))
    assert out["hits"][0]["status"] == 200


def test_orchestrator_hop_check_uses_run_scope():
    from types import SimpleNamespace

    from app.services.agent.orchestrator import AgentOrchestrator

    manager = SimpleNamespace(_assessment_scope={"in.example"})
    fake = SimpleNamespace(tool_manager=manager)
    check = AgentOrchestrator._kickoff_hop_check(fake)
    assert check("https://in.example/x") is None
    assert "blocked" in (check("http://other.example/") or "").lower()


# --- adjacent: agent tools that fetched target URLs with a bare client -------


def test_scoped_options_refuse_out_of_scope_redirect_hop(internal_secret):
    import httpx

    from app.services.agent.assessment_proxy import (
        AssessmentScopeRefused,
        scoped_assessment_options,
    )

    server = _serve("127.0.0.1", _redirector(f"http://127.0.0.2:{internal_secret}/"))
    port = server.server_address[1]

    def check(url):
        return None if url.startswith("http://127.0.0.1:") else "out of scope"

    async def go():
        async with httpx.AsyncClient(follow_redirects=True, timeout=5,
                                     **scoped_assessment_options(check=check, verify=False)) as c:
            return await c.get(f"http://127.0.0.1:{port}/")

    try:
        with pytest.raises(AssessmentScopeRefused):
            asyncio.run(go())
    finally:
        server.shutdown()
        server.server_close()


def test_discover_parameters_does_not_follow_redirect_out_of_scope(internal_secret):
    import json

    from app.services.agent.tools import ASMToolsManager

    server = _serve("127.0.0.1", _redirector(f"http://127.0.0.2:{internal_secret}/?leak=1"))
    port = server.server_address[1]
    manager = ASMToolsManager.__new__(ASMToolsManager)
    manager._assessment_scope = {"127.0.0.1"}
    try:
        out = json.loads(asyncio.run(manager.discover_parameters(url=f"http://127.0.0.1:{port}/")))
    finally:
        server.shutdown()
        server.server_close()
    assert "INTERNAL-SECRET" not in json.dumps(out)
    assert "Out-of-scope" in out["error"]


def test_lazy_chunks_check_gates_the_bundle_fetch():
    from app.services.agent import lazy_chunks

    out = asyncio.run(lazy_chunks.fetch_lazy_chunks(
        bundle_url="http://127.0.0.1:9/main.js", check=lambda url: "out of scope"))
    assert out["ok"] is False
    assert "out of scope" in out["error"]


def test_registry_probe_checks_scope_before_sending():
    from app.services.agent.registry_surface import probe_anonymous_pull

    out = asyncio.run(probe_anonymous_pull("contoso.azurecr.io", check=lambda url: "outside the scope"))
    assert "refused: outside the scope" in out["error"]
    assert out["verdict"] == "INCONCLUSIVE"
