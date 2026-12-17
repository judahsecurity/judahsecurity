"""n1: hold browser writes in unscoped runs (opt-in)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.services.agent.stubbed_harvest import is_non_safe, recorder_for_unscoped_browser
from app.services.agent.tools import _hold_unscoped_browser_writes


def _args(spec):
    return {"args": json.dumps(spec)}


def test_off_by_default_and_unscoped_calls_unchanged(monkeypatch):
    from app.core.config import Settings, settings

    assert Settings.model_fields["AGENT_STUBBED_HARVEST_UNSCOPED"].default is False
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST_UNSCOPED", False)
    spec = {"actions": [{"action": "navigate", "url": "http://a.test/"}]}
    args = _args(spec)
    assert _hold_unscoped_browser_writes(args) is None
    assert json.loads(args["args"]) == spec
    # Not JSON: left to the browser tool as before.
    raw = {"args": "--url http://a.test/"}
    assert _hold_unscoped_browser_writes(raw) is None and raw == {"args": "--url http://a.test/"}


def test_per_call_stub_writes_holds_one_call(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST_UNSCOPED", False)
    args = _args({"stub_writes": True, "actions": [{"action": "navigate", "url": "http://a.test/"}]})
    assert _hold_unscoped_browser_writes(args) is None
    assert json.loads(args["args"])["stub_writes"] is True


def test_setting_holds_every_call_and_ignores_opt_out(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST_UNSCOPED", True)
    args = _args({"stub_writes": False, "actions": [{"action": "navigate", "url": "http://a.test/"}]})
    _hold_unscoped_browser_writes(args)
    assert json.loads(args["args"])["stub_writes"] is True
    listed = _args([{"action": "navigate", "url": "http://a.test/"}])
    _hold_unscoped_browser_writes(listed)
    assert json.loads(listed["args"]) == {
        "stub_writes": True, "actions": [{"action": "navigate", "url": "http://a.test/"}]}
    # A caller-supplied origin takes the scoped route: its writes are closed there.
    scoped = _args({"allowed_origin": "http://a.test", "actions": []})
    _hold_unscoped_browser_writes(scoped)
    spec = json.loads(scoped["args"])
    assert spec["allowed_methods"] == ["GET", "HEAD"] and spec["approved_post_paths"] == []
    refused = _hold_unscoped_browser_writes({"args": "--url http://a.test/"})
    assert refused["error"] == "invalid_browser_args"


@pytest.mark.asyncio
async def test_tool_layer_applies_the_hold_only_in_unscoped_runs(monkeypatch):
    from app.core.config import settings
    from app.services.agent.tools import ASMToolsManager

    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST_UNSCOPED", True)
    seen = []

    import app.services.agent.tools as tools_module

    original = tools_module._hold_unscoped_browser_writes

    def spy(tool_args):
        seen.append(dict(tool_args))
        return {"success": False, "error": "spy_stop", "output": ""}

    monkeypatch.setattr(tools_module, "_hold_unscoped_browser_writes", spy)
    manager = ASMToolsManager()
    manager._fallback_target = "http://a.test"
    result = await manager._execute_impl(
        "execute_browser", {"args": json.dumps({"actions": [
            {"action": "navigate", "url": "http://a.test/"}]})})
    assert result["error"] == "spy_stop" and len(seen) == 1
    monkeypatch.setattr(tools_module, "_hold_unscoped_browser_writes", original)


def test_unscoped_recorder_refuses_every_write():
    spec = {"stub_writes": True, "actions": [{"action": "wait", "ms": 1},
                                             {"action": "navigate", "url": "http://a.test:8080/x"}]}
    recorder = recorder_for_unscoped_browser(spec)
    assert recorder.allowed_origin == "http://a.test:8080"
    recorder.active = True
    assert recorder.classify("POST", "http://a.test:8080/api") == "write_method"
    assert recorder.classify("DELETE", "http://a.test:8080/api/1") == "write_method"
    assert recorder.classify("GET", "http://a.test:8080/logout") == "state_changing_get"
    assert recorder.classify("POST", "http://other.test/api") == "out_of_scope_write"
    assert recorder.classify("GET", "http://a.test:8080/api") == ""
    assert recorder_for_unscoped_browser({"actions": []}) is None
    assert recorder_for_unscoped_browser({"stub_writes": True, "allowed_origin": "http://a.test",
                                          "actions": []}) is None
    # No navigable URL: every write is aborted.
    blind = recorder_for_unscoped_browser({"stub_writes": True, "actions": []})
    blind.active = True
    assert blind.classify("POST", "http://a.test/x") == "out_of_scope_write"


# -- real browser ------------------------------------------------------------

def _browser_available():
    try:
        import playwright  # noqa: F401
    except ImportError:
        return False
    from app.services.deep_crawl_service import _find_system_chromium, _managed_browser_present

    return bool(_find_system_chromium() or _managed_browser_present())


PAGE = """<!doctype html><html><head><title>Notes</title></head><body>
<form id="create" method="post" action="/notes">
  <input name="title"><input name="owner_id" type="number">
  <button type="submit" id="go">Create</button>
</form>
<button id="save" type="button">Save</button>
<script>
document.getElementById('save').addEventListener('click', () => {
  fetch('/api/notes', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({title: 'x', is_public: true})});
  fetch('/api/notes/3', {method: 'DELETE'});
  fetch('OTHER/api/collect', {method: 'POST', body: 'beacon'}).catch(() => {});
});
const ws = new WebSocket(location.origin.replace('http', 'ws') + '/ws/live');
ws.onopen = () => ws.send(JSON.stringify({type: 'note.update', noteId: 3}));
</script></body></html>"""


def _server(received, *, accept_writes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _write(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            received.append(f"{self.command} {self.path}")
            code = 201 if accept_writes else 500
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):  # noqa: N802
            if (self.headers.get("Upgrade") or "").lower() == "websocket":
                received.append(f"WS {self.path}")
                self.send_response(400)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if is_non_safe("GET", "http://x" + self.path):
                received.append(f"GET {self.path}")
            body = self.server.page.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_PUT = do_PATCH = do_DELETE = _write  # noqa: N815

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.page = ""
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _spec(base, **extra):
    return {**extra, "actions": [
        {"action": "navigate", "url": base + "/"},
        {"action": "wait", "ms": 400},
        {"action": "click", "selector": "#save"},
        {"action": "execute_js", "script": "fetch('/api/notes/3', {method: 'PUT', body: 'y'})"
                                           ".then(r => r.status)"},
        {"action": "submit_form", "fields": {"input[name=title]": "T",
                                             "input[name=owner_id]": "9"},
         "submit_selector": "#go"},
        {"action": "wait", "ms": 300},
    ]}


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium required")
@pytest.mark.asyncio
@pytest.mark.parametrize("via", ["per_call", "setting"])
async def test_unscoped_execute_browser_sends_no_write(monkeypatch, via):
    from app.core.config import settings
    from app.services.browser_automation_service import execute_browser_actions

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", False, raising=False)
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST_UNSCOPED", via == "setting")
    received, other_received = [], []
    server = _server(received, accept_writes=False)
    other = _server(other_received, accept_writes=False)
    base = f"http://127.0.0.1:{server.server_port}"
    server.page = PAGE.replace("OTHER", f"http://127.0.0.1:{other.server_port}")
    # The tool layer's own hold step, as execute_browser runs it in an unscoped run.
    args = {"args": json.dumps(_spec(base, **({"stub_writes": True} if via == "per_call"
                                                else {"stub_writes": False})))}
    assert _hold_unscoped_browser_writes(args) is None
    try:
        result = await execute_browser_actions(args["args"])
    finally:
        server.shutdown()
        other.shutdown()

    assert received == [], received
    assert other_received == [], other_received
    stubbed = {(r["method"], r["path"]) for r in result["stubbed_requests"]}
    assert {("POST", "/api/notes"), ("DELETE", "/api/notes/3"), ("PUT", "/api/notes/3"),
            ("POST", "/notes")} <= stubbed
    assert ("WS", "/ws/live") in stubbed
    assert result["stubbed_harvest"]["aborted_out_of_scope"] >= 1
    assert "recorded, NOT sent" in result["output"]
    assert all(r["method"] in ("GET", "HEAD") for r in result["network_requests"])


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium required")
@pytest.mark.asyncio
async def test_unscoped_execute_browser_unchanged_without_the_hold(monkeypatch):
    from app.core.config import settings
    from app.services.browser_automation_service import execute_browser_actions

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", False, raising=False)
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST_UNSCOPED", False)
    received = []
    server = _server(received, accept_writes=True)
    base = f"http://127.0.0.1:{server.server_port}"
    server.page = PAGE.replace("OTHER", base)
    args = {"args": json.dumps(_spec(base))}
    assert _hold_unscoped_browser_writes(args) is None
    try:
        result = await execute_browser_actions(args["args"])
    finally:
        server.shutdown()
    assert "POST /api/notes" in received and "POST /notes" in received
    assert result.get("stubbed_requests") in (None, [])
