"""s5: finish the stubbed harvest (T74).

* check_* operations of the scoped browser record the writes they refuse;
* stub_login in execute_browser;
* server-sent and binary WebSocket frames (shape only);
* router-instance navigation and a full-page-load fallback for forced routes;
* the shared browser no longer keeps an earlier call's socket route.

The browser tests run a real Chromium against local servers that FAIL the
test on any write they receive. They run whenever Playwright and a Chromium
are available.
"""

import asyncio
import base64
import hashlib
import json
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from app.services.agent.runtime_mapper import merge_operations
from app.services.agent.stubbed_harvest import (
    HarvestRecorder, apply_stub_login, clear_socket_route, frame_digest, is_non_safe,
    real_identity_from_opts, route_sockets, server_frame_shape, stub_login_init_script,
    stubbed_request_lines,
)

BASE = "https://app.example.test"


# -- frames --------------------------------------------------------------------

def test_client_binary_frames_become_one_shape_only_operation():
    rec = HarvestRecorder(allowed_origin=BASE, active=True)
    rec.record_frame("wss://app.example.test/bin", b"\x00\x01secret-bytes")
    rec.record_frame("wss://app.example.test/bin", b"\x00\x02other")
    rec.record_frame("wss://app.example.test/bin", b"\x00\x01secret-bytes")  # same hash
    assert len(rec.records) == 1 and rec.frames_recorded == 1
    record = rec.records[0]
    assert record["ws_kind"] == "binary" and record["ws_opcode"] == 2
    assert [s["length"] for s in record["frame_samples"]] == [14, 7]
    assert "secret-bytes" not in json.dumps(rec.records)
    ops = rec.operations()
    assert len(ops) == 1
    op = ops[0]
    assert op["operation"] == "message:binary" and op["harvested_unsent"] is True
    assert op["ws_opcode"] == 2 and len(op["frame_samples"]) == 2
    assert op["evidence_eligible"] is False
    line = stubbed_request_lines(rec.records)[0]
    assert line["frames"][0]["opcode"] == 2 and line["frames"][0]["sha256"]


def test_text_frames_keep_length_and_hash_not_content():
    rec = HarvestRecorder(allowed_origin=BASE, active=True)
    rec.record_frame("wss://app.example.test/t", "PING hello-private")
    record = rec.records[0]
    assert record["ws_kind"] == "text"
    assert record["frame_samples"] == [frame_digest("PING hello-private")]
    assert "hello-private" not in json.dumps(record)


def test_server_frame_shapes_are_metadata_on_the_channel_operation():
    rec = HarvestRecorder(allowed_origin=BASE)
    url = "wss://app.example.test/live"
    rec.record_server_frame(url, json.dumps({"type": "order.created", "orderId": 9,
                                             "token": "server-secret"}))
    rec.record_server_frame(url, json.dumps({"type": "order.created", "orderId": 10,
                                             "token": "x"}))
    rec.record_server_frame(url, '42["notify",{"userId":1,"text":"hi"}]')
    rec.record_server_frame(url, b"\x89binary")
    shapes = rec.server_frames[url]
    assert [s["kind"] for s in shapes] == ["json", "socketio", "binary"]
    assert shapes[0]["event"] == "order.created" and shapes[0]["count"] == 2
    assert shapes[0]["fields"] == ["type", "orderId", "token"]
    assert shapes[1]["event"] == "notify" and shapes[1]["fields"] == ["userId", "text"]
    assert shapes[2]["opcode"] == 2 and shapes[2]["length"] == 7 and len(shapes[2]["sha256"]) == 12
    blob = json.dumps(rec.server_frames)
    assert "server-secret" not in blob and "hi\"" not in blob
    ops = rec.operations()
    assert len(ops) == 1
    op = ops[0]
    assert op["protocol"] == "websocket" and op["operation"] == "connect"
    assert not op.get("harvested_unsent")  # the socket really connected
    assert op["server_events"] == ["notify", "order.created"]
    assert len(op["server_messages"]) == 3
    assert rec.summary()["websocket_server_channels"] == 1


def test_server_frame_caps():
    rec = HarvestRecorder(allowed_origin=BASE)
    for i in range(15):
        rec.record_server_frame(f"wss://app.example.test/c{i}", "{}")
    assert len(rec.server_frames) == 10
    for i in range(40):
        rec.record_server_frame("wss://app.example.test/c0", json.dumps({f"f{i}": 1}))
    assert len(rec.server_frames["wss://app.example.test/c0"]) == 20
    assert server_frame_shape(None)["length"] == 0


def test_merge_operations_unions_frame_metadata():
    a = {"id": "x", "sources": [], "parameters": [], "identities": [], "capture_ids": [],
         "server_messages": [{"kind": "json", "event": "a", "fields": ["f"]}],
         "server_events": ["a"]}
    b = dict(a, server_messages=[{"kind": "json", "event": "a", "fields": ["f"]},
                                 {"kind": "json", "event": "b", "fields": []}],
             server_events=["b"], frame_samples=[{"sha256": "1"}])
    row = merge_operations([a], [b])[0]
    assert [m["event"] for m in row["server_messages"]] == ["a", "b"]
    assert row["server_events"] == ["a", "b"] and row["frame_samples"] == [{"sha256": "1"}]


# -- observe-only recorder (check operations) ------------------------------------

def test_observe_only_recorder_records_refused_writes_and_answers_nothing():
    rec = HarvestRecorder(allowed_origin=BASE, observe_only=True, active=True)
    req = SimpleNamespace(method="POST", url=BASE + "/api/x", resource_type="fetch")
    assert rec.intercepts(req) is False
    assert rec.observe_refused("POST", BASE + "/api/x", {"content-type": "application/json"},
                               '{"name": "a", "password": "p"}', "fetch") is True
    assert rec.observe_refused("GET", BASE + "/page", {}, None, "document") is False
    assert rec.observe_refused("POST", "https://other.test/x", {}, None, "fetch") is False
    assert rec.records[0]["reason"] == "refused_write"
    assert rec.records[0]["body_fields"] == ["name", "password"]
    assert '"p"' not in rec.records[0]["body"]
    assert rec.operations()[0]["harvested_unsent"] is True
    assert rec.summary()["observe_only"] is True


def test_scoped_tools_give_check_operations_an_observe_only_recorder(monkeypatch):
    from app.core.config import settings
    from app.services.agent import scoped_assessment_tools as sat

    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    manager = SimpleNamespace(_scoped_policy_applied=True)
    open_state = {"open": False}
    monkeypatch.setattr(sat, "scoped_writes_open", lambda m: open_state["open"])
    harvest = sat.ScopedAssessmentTools._scoped_browser_harvest
    gate = sat.ScopedAssessmentTools._scoped_browser_write_gate
    rec = harvest(manager, "check_xss", BASE)
    assert rec is not None and rec.observe_only
    discovery = harvest(manager, "crawl", BASE)
    assert discovery is not None and not discovery.observe_only
    check = gate(manager)
    assert check is not None and check("POST", BASE + "/x") is False
    open_state["open"] = True
    assert harvest(manager, "check_xss", BASE) is None and gate(manager) is None
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", False)
    open_state["open"] = False
    assert harvest(manager, "check_xss", BASE) is None
    # The write gate does not depend on the harvest flag.
    assert gate(manager) is not None


# -- stub_login in execute_browser ---------------------------------------------

def test_real_identity_and_apply_stub_login():
    assert real_identity_from_opts({"extra_headers": {"Authorization": "x"}})
    assert real_identity_from_opts({"identity": "alice"})
    assert not real_identity_from_opts({"identity": "anonymous", "extra_headers": {"X-A": "1"}})
    rec = HarvestRecorder(allowed_origin=BASE)
    assert apply_stub_login(rec, {}) is False and rec.stub_login is False
    assert apply_stub_login(rec, {"stub_login": {"user": {"email": "e@x.invalid"},
                                                 "auth_gates": {"roles": ["auditor"]}}})
    assert rec.stub_login and not rec.real_identity
    assert "auditor" in rec.synthetic_user["roles"]
    assert rec.synthetic_user["email"] == "e@x.invalid"
    script = stub_login_init_script({"stub_login": True}, origin=BASE)
    assert json.dumps(BASE) in script and "localStorage.setItem" in script


def test_tool_layer_enriches_execute_browser_stub_login():
    import inspect

    from app.services.agent.tools import ASMToolsManager

    fake = SimpleNamespace(_engagement_brain={"js_intelligence": {"sources": [
        {"auth_gate_roles": ["auditor"], "auth_gate_permissions": [], "auth_gate_flags": []}]}})
    args = {"args": json.dumps({"actions": [], "stub_login": True})}
    ASMToolsManager._enrich_stub_login_gates(fake, args)
    assert "auditor" in json.loads(args["args"])["stub_login"]["auth_gates"]["roles"]
    source = inspect.getsource(ASMToolsManager)
    assert 'if tool_name in ("execute_deep_crawl", "execute_browser"):' in source


# -- socket route replacement --------------------------------------------------

class _FakeContext:
    def __init__(self):
        self.routes = []

    async def route_web_socket(self, pattern, handler):
        self.routes.append(handler)


class _FakeSocket:
    def __init__(self):
        self.connected = False
        self.handled_by = None

    def connect_to_server(self):
        self.connected = True


@pytest.mark.asyncio
async def test_route_sockets_replaces_the_previous_handler():
    context = _FakeContext()
    calls = []
    await route_sockets(context, lambda s: calls.append("first"))
    await route_sockets(context, lambda s: calls.append("second"))
    assert len(context.routes) == 1  # one dispatcher per context
    await context.routes[0](_FakeSocket())
    assert calls == ["second"]
    clear_socket_route(context)
    sock = _FakeSocket()
    await context.routes[0](sock)
    assert sock.connected and calls == ["second"]


@pytest.mark.asyncio
async def test_shared_browser_clear_routes_drops_socket_handler():
    from app.services.agent.shared_browser import _clear_routes

    context = _FakeContext()

    async def unroute_all(behavior=None):
        return None

    context.unroute_all = unroute_all
    calls = []
    await route_sockets(context, lambda s: calls.append(1))
    await _clear_routes(context)
    sock = _FakeSocket()
    await context.routes[0](sock)
    assert sock.connected and calls == []


# -- route forcing with a fake page ---------------------------------------------

class _FakePage:
    """A page whose router reacts (or not) to each navigation style."""

    def __init__(self, *, router=None, pushstate_renders=False, full_load_renders=True):
        self.url = BASE + "/"
        self.view = "home"
        self.router = router
        self.pushstate_renders = pushstate_renders
        self.full_load_renders = full_load_renders
        self.gotos = []

    async def evaluate(self, script, arg=None):
        from app.services.agent import client_routes as cr

        if script == cr.DOM_SIGNATURE_JS:
            return self.view
        if script == cr.ROUTER_NAV_JS:
            if self.router:
                self.view = arg
                return {"ok": True, "via": self.router}
            return None
        if script == cr.FORCE_ROUTE_JS:
            if self.pushstate_renders:
                self.view = arg
            return {"ok": True}
        raise AssertionError(script[:40])

    async def wait_for_load_state(self, *a, **k):
        return None

    async def goto(self, url, **k):
        self.gotos.append(url)
        self.url = url
        if self.full_load_renders:
            self.view = "full:" + url


@pytest.mark.asyncio
async def test_force_routes_prefers_router_instance():
    from app.services.agent.client_routes import force_client_routes

    page = _FakePage(router="vue_router")
    rows = await force_client_routes(page, ["/a"], origin_url=BASE)
    assert rows == [{"route": "/a", "status": "completed", "view_changed": True,
                     "via": "vue_router"}]
    assert page.gotos == []


@pytest.mark.asyncio
async def test_force_routes_full_load_fallback_when_view_unchanged():
    from app.services.agent.client_routes import force_client_routes

    page = _FakePage()
    rows = await force_client_routes(page, ["/server-rendered", "#/hash"], origin_url=BASE)
    assert rows[0]["via"] == "full_load" and rows[0]["view_changed"] is True
    assert page.gotos == [BASE + "/server-rendered"]
    # Hash routes are never reloaded.
    assert rows[1]["via"] == "hash"
    page = _FakePage()
    rows = await force_client_routes(page, ["/x"], origin_url=BASE, full_load_fallback=False)
    assert rows[0]["via"] == "history" and page.gotos == []
    page = _FakePage(pushstate_renders=True)
    rows = await force_client_routes(page, ["/x"], origin_url=BASE)
    assert rows[0]["via"] == "history" and page.gotos == []


# -- real browser ---------------------------------------------------------------

def _browser_available():
    try:
        import playwright  # noqa: F401
    except ImportError:
        return False
    from app.services.deep_crawl_service import _find_system_chromium, _managed_browser_present

    return bool(_find_system_chromium() or _managed_browser_present())


needs_browser = pytest.mark.skipif(not _browser_available(),
                                   reason="Playwright and Chromium required")

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ws_frame(opcode: int, payload: bytes) -> bytes:
    assert len(payload) < 126
    return struct.pack("!BB", 0x80 | opcode, len(payload)) + payload


def _start_server(pages, violations, received, *, websocket_frames=None, accept_posts=False):
    """Fails the test on any write (and any WebSocket upgrade unless frames are given)."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _reject(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            violations.append(f"{self.command} {self.path}")
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _accept(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            received.append(f"{self.command} {self.path}")
            body = b'{"id": 1}'
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _websocket(self):
            if websocket_frames is None:
                violations.append(f"WS {self.path}")
                return self._reject()
            key = self.headers.get("Sec-WebSocket-Key", "")
            accept = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode(), usedforsecurity=False).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            for opcode, payload in websocket_frames:
                self.wfile.write(_ws_frame(opcode, payload))
            self.wfile.flush()
            self.connection.settimeout(3)
            try:
                while self.connection.recv(1024):
                    pass
            except Exception:
                pass
            self.close_connection = True

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            received.append(f"GET {self.path}")
            if (self.headers.get("Upgrade") or "").lower() == "websocket":
                return self._websocket()
            if is_non_safe("GET", "http://x" + self.path):
                return self._reject()
            if path.endswith(".js"):
                body, ctype = pages.get(path, "").encode(), "application/javascript"
            elif path.startswith("/api/"):
                body, ctype = pages.get(path, "{}").encode(), "application/json"
            else:
                body, ctype = pages.get(path, pages.get("/", "")).encode(), "text/html"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            return self._accept() if accept_posts else self._reject()

        do_PUT = do_PATCH = do_DELETE = _reject  # noqa: N815

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _no_proxy(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", False, raising=False)


SIGNED_IN_SPA = """<!doctype html><html><head><title>App</title></head><body>
<div id="who">anonymous</div><div id="list"></div>
<form id="f"><input name="title"><input name="ownerId"><button id="go" type="submit">Save</button></form>
<script>
const token = localStorage.getItem('token');
fetch('/api/me', {headers: {Authorization: 'Bearer ' + token}}).then(r => r.json()).then(d => {
  document.getElementById('who').textContent = (d.user && d.user.role) || 'none';
  return fetch('/api/projects', {headers: {Authorization: 'Bearer ' + token}});
}).then(r => r.json()).then(d => { document.getElementById('list').textContent = 'rows:' + (d.data || []).length; });
document.getElementById('f').addEventListener('submit', (e) => {
  e.preventDefault();
  fetch('/api/projects', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({title: e.target.title.value, ownerId: e.target.ownerId.value})});
});
</script></body></html>"""


def _signed_in_actions(base):
    return [
        {"action": "navigate", "url": base + "/"},
        {"action": "wait", "ms": 600},
        {"action": "execute_js", "script": "[localStorage.getItem('token'), "
                                           "document.getElementById('who').textContent, "
                                           "document.getElementById('list').textContent]"},
        {"action": "fill", "selector": "input[name=title]", "value": "x"},
        {"action": "click", "selector": "#go"},
        {"action": "wait", "ms": 300},
    ]


@needs_browser
@pytest.mark.asyncio
@pytest.mark.parametrize("scoped", [True, False])
async def test_execute_browser_stub_login_renders_signed_in_view_without_sending(monkeypatch,
                                                                                  scoped):
    from app.services.browser_automation_service import execute_browser_actions

    _no_proxy(monkeypatch)
    violations, received = [], []
    server = _start_server({"/": SIGNED_IN_SPA}, violations, received)
    base = f"http://127.0.0.1:{server.server_port}"
    spec = {"actions": _signed_in_actions(base),
            "stub_login": {"auth_gates": {"roles": ["auditor"]}}}
    if scoped:
        # Even with writes open by the run's rules, a synthetic login holds them.
        spec.update({"allowed_origin": base, "allowed_methods": ["GET", "HEAD", "POST"],
                     "approved_post_paths": [], "approved_delete_paths": []})
    try:
        result = await execute_browser_actions(json.dumps(spec))
    finally:
        server.shutdown()

    assert violations == [], violations
    assert not any(r.startswith("GET /api/") for r in received), received
    assert not any(r.startswith("POST") for r in received), received
    shown = result["output"]
    assert "prowl-harvest-stub-token" in shown and "auditor" in shown and "rows:0" in shown
    stubbed = {(r["method"], r["path"], r["reason"]) for r in result["stubbed_requests"]}
    assert ("GET", "/api/me", "auth_bootstrap") in stubbed
    assert ("GET", "/api/projects", "logged_in_api") in stubbed
    assert ("POST", "/api/projects", "write_method") in stubbed
    assert result["stubbed_harvest"]["stub_login"] is True
    assert "auditor" in result["stubbed_harvest"]["auth_gates"]["roles"]


@needs_browser
@pytest.mark.asyncio
async def test_execute_browser_records_server_frames_on_real_sockets(monkeypatch):
    from app.services.browser_automation_service import execute_browser_actions

    _no_proxy(monkeypatch)
    page = """<!doctype html><html><body><script>
    const ws = new WebSocket(location.origin.replace('http', 'ws') + '/live');
    ws.binaryType = 'arraybuffer';
    </script></body></html>"""
    frames = [(1, json.dumps({"type": "order.created", "orderId": 7,
                              "note": "server-private"}).encode()),
              (1, b'42["notify",{"userId":3}]'),
              (2, b"\x00\x01\x02binary")]
    violations, received = [], []
    server = _start_server({"/": page}, violations, received, websocket_frames=frames,
                           accept_posts=True)
    base = f"http://127.0.0.1:{server.server_port}"
    spec = {"allowed_origin": base, "allowed_methods": ["GET", "HEAD", "POST", "PUT", "PATCH"],
            "approved_post_paths": [], "approved_delete_paths": [],
            "actions": [{"action": "navigate", "url": base + "/"}, {"action": "wait", "ms": 800}]}
    try:
        result = await execute_browser_actions(json.dumps(spec))
    finally:
        server.shutdown()

    assert violations == [], violations
    ops = [o for o in result["application_operations"] if o.get("server_messages")]
    assert ops, result["application_operations"]
    op = ops[0]
    assert set(op["server_events"]) == {"order.created", "notify"}
    kinds = {m["kind"] for m in op["server_messages"]}
    assert kinds == {"json", "socketio", "binary"}
    binary = next(m for m in op["server_messages"] if m["kind"] == "binary")
    assert binary["opcode"] == 2 and binary["length"] == 9
    assert "server-private" not in json.dumps(result["application_operations"])
    assert "server frames on" in result["output"]


@needs_browser
@pytest.mark.asyncio
async def test_execute_browser_mocked_binary_client_frame_is_an_operation(monkeypatch):
    from app.services.browser_automation_service import execute_browser_actions

    _no_proxy(monkeypatch)
    page = """<!doctype html><html><body><script>
    const ws = new WebSocket(location.origin.replace('http', 'ws') + '/bin');
    ws.onopen = () => { ws.send(new Uint8Array([1, 2, 3, 250])); ws.send('{"op":"sub","room":4}'); };
    </script></body></html>"""
    violations, received = [], []
    server = _start_server({"/": page}, violations, received)
    base = f"http://127.0.0.1:{server.server_port}"
    spec = {"allowed_origin": base, "allowed_methods": ["GET", "HEAD"],
            "approved_post_paths": [], "approved_delete_paths": [],
            "actions": [{"action": "navigate", "url": base + "/"}, {"action": "wait", "ms": 600}]}
    try:
        result = await execute_browser_actions(json.dumps(spec))
    finally:
        server.shutdown()

    assert violations == [], violations
    ws_ops = {o["operation"]: o for o in result["application_operations"]
              if o.get("protocol") == "websocket" and o.get("harvested_unsent")}
    assert ws_ops["message:binary"]["frame_samples"][0] == {
        "opcode": 2, "length": 4, "sha256": hashlib.sha256(bytes([1, 2, 3, 250])).hexdigest()[:12]}
    assert "message:sub" in ws_ops


CHECK_PAGE = """<!doctype html><html><body><div id="q"></div><script>
fetch('/api/track', {method: 'POST', headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({event: 'search', userId: 2})});
fetch('/api/items/3', {method: 'DELETE'});
const ws = new WebSocket(location.origin.replace('http', 'ws') + '/feed');
</script></body></html>"""


@needs_browser
@pytest.mark.asyncio
async def test_check_operation_records_refused_writes_and_server_frames(monkeypatch):
    from app.services.agent.scoped_assessment.browser import NONCE_MARKER, check_browser

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    violations, received = [], []
    frames = [(1, json.dumps({"event": "price", "sku": "a"}).encode())]
    server = _start_server({"/": CHECK_PAGE}, violations, received, websocket_frames=frames)
    base = f"http://127.0.0.1:{server.server_port}"
    rec = HarvestRecorder(allowed_origin=base, observe_only=True)
    try:
        result, _ = await check_browser(
            operation="check_xss", url=f"{base}/search?q={NONCE_MARKER}",
            allowed_origins=[base], harvest=rec, write_allowed=lambda m, u: False)
    finally:
        server.shutdown()

    # check_xss used to let the page's own same-origin POST through.
    assert violations == [], violations
    assert not any(r.startswith(("POST", "DELETE")) for r in received), received
    stubbed = {(r["method"], r["path"]): r for r in result["stubbed_requests"]}
    assert stubbed["POST", "/api/track"]["reason"] == "refused_write"
    assert stubbed["POST", "/api/track"]["fields"] == ["event", "userId"]
    assert ("DELETE", "/api/items/3") in stubbed
    assert rec.server_frames and next(iter(rec.server_frames.values()))[0]["event"] == "price"
    ops = rec.operations()
    assert any(o["path"] == "/api/track" and o["harvested_unsent"] for o in ops)
    assert any(o.get("server_events") == ["price"] for o in ops)


@needs_browser
@pytest.mark.asyncio
async def test_check_operation_write_gate_without_harvest(monkeypatch):
    """The run's write gate closes check_xss even when the harvest flag is off."""
    from app.services.agent.scoped_assessment.browser import NONCE_MARKER, check_browser

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    violations, received = [], []
    server = _start_server({"/": CHECK_PAGE.replace("/feed", "/nofeed")}, violations, received,
                           websocket_frames=[])
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        result, _ = await check_browser(
            operation="check_xss", url=f"{base}/search?q={NONCE_MARKER}",
            allowed_origins=[base], write_allowed=lambda m, u: False)
    finally:
        server.shutdown()
    assert violations == [], violations
    assert "stubbed_requests" not in result


ROUTER_SHELL = """<!doctype html><html><head><title>Router</title></head><body>
<div id="view">home</div><script src="/router.js"></script></body></html>"""

# A router that ignores popstate/hashchange and only renders through its own
# instance, plus a server-rendered route the client router does not know.
ROUTER_BUNDLE = """
const routes = [
  {path: "/", component: "Home"},
  {path: "/teams/:teamId/billing", component: "Billing"},
  {path: "/reports/legacy", component: "Legacy"},
];
window.__router = {
  navigate(to) {
    history.pushState({}, '', to);
    const v = document.getElementById('view');
    if (to.startsWith('/teams/')) {
      v.innerHTML = '<form id="b"><input name="plan"><input name="seats"><button type="submit">Upgrade</button></form>';
      document.getElementById('b').addEventListener('submit', (e) => {
        e.preventDefault();
        fetch('/api/teams/1/plan', {method: 'PUT', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({plan: e.target.plan.value, seats: e.target.seats.value})});
      });
    }
  }
};
"""

LEGACY_PAGE = """<!doctype html><html><body><h1>Legacy report</h1>
<form method="post" action="/reports/legacy/export"><input name="range"><button type="submit">Export</button></form>
</body></html>"""


@needs_browser
@pytest.mark.asyncio
async def test_route_forcing_uses_router_instance_and_full_load_fallback(monkeypatch):
    from app.core.config import settings
    from app.services.deep_crawl_service import run_deep_crawl

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    monkeypatch.setattr(settings, "AGENT_ROUTE_FORCING", True)
    monkeypatch.setattr(settings, "AGENT_ROUTE_FORCING_FULL_LOAD", True, raising=False)
    violations, received = [], []
    server = _start_server({"/": ROUTER_SHELL, "/router.js": ROUTER_BUNDLE,
                            "/reports/legacy": LEGACY_PAGE}, violations, received)
    base = f"http://127.0.0.1:{server.server_port}"
    args = {"url": base + "/", "max_pages": 1, "depth": 0, "interact": True,
            "capture_js": False, "budget_sec": 90, "allowed_origin": base}
    try:
        result = await run_deep_crawl(args)
    finally:
        server.shutdown()

    assert violations == [], violations
    assert result["success"], result.get("output")
    forced = {row["route"]: row for row in result["forced_routes"]}
    assert forced["/teams/1/billing"]["via"] == "react_router", forced
    assert forced["/teams/1/billing"]["view_changed"] is True
    assert forced["/reports/legacy"]["via"] == "full_load", forced
    assert "GET /reports/legacy" in received
    recorded = {(r["method"], r["path"]) for r in result["harvested_requests"]}
    assert ("PUT", "/api/teams/1/plan") in recorded
    assert ("POST", "/reports/legacy/export") in recorded
    assert result["stubbed_harvest"]["routes_full_load"] >= 1
    assert result["stubbed_harvest"]["routes_via_router"] >= 1
