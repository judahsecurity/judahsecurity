"""m2: harvest in the interactive browser, client-route forcing, auth-gate
shaping of the stub login, and WebSocket frame recording.

The browser tests run a real Chromium against local servers that FAIL the
test on any non-GET request, any state-changing GET and any WebSocket
upgrade. They run whenever Playwright and a Chromium are available.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from app.services.agent.client_routes import (
    auth_gates_from_js_intelligence, extract_auth_gates, extract_client_routes,
    forceable_routes, materialize_route, merge_auth_gates, shape_user,
)
from app.services.agent.stubbed_harvest import (
    HARVEST_SOURCE, SYNTHETIC_USER, HarvestRecorder, harvest_test_plan, is_harvested_unsent,
    is_non_safe, recorder_for_browser, recorder_for_crawl, seed_harvest_hypotheses,
    stubbed_request_lines, websocket_frame_shape, write_rule_predicate,
)

BUNDLE = """
const routes = [
  {path: "/admin/audit-log", component: AuditLog, meta: {roles: ["superadmin", "auditor"]}},
  {path: "/users/:userId/edit", element: jsx(EditUser)},
  {name: "billing", component: Billing, path: "/billing"},
  {path: "reports", loadChildren: () => import("./reports.js")},
  {path: "*", element: jsx(NotFound)},
];
function go() { navigate("/team/settings"); router.push("/api/v1/items"); }
const link = {to: "/help"};
if (hasRole("admin") && user.roles.includes("support")) {}
if (user.isSuperAdmin && hasPermission("users:write")) {}
const guard = {permissions: ["billing.read"]};
location.href = "/logout";
"""


# -- client routes and auth gates -------------------------------------------

def test_extract_client_routes_from_router_tables_and_navigations():
    routes = extract_client_routes(BUNDLE)
    for expected in ("/admin/audit-log", "/users/:userId/edit", "/billing", "/reports",
                     "/team/settings", "/help"):
        assert expected in routes, routes
    # API paths and wildcards are not views.
    assert not any(r.startswith("/api") for r in routes)
    assert "*" not in "".join(routes)
    assert extract_client_routes('x = `/u/${id}`; navigate("/a b")') == []


def test_materialize_and_forceable_routes():
    assert materialize_route("/users/:userId/edit") == "/users/1/edit"
    assert materialize_route("/docs/[slug]") == "/docs/1"
    assert materialize_route("#/orders/:orderUuid") == "#/orders/00000000-0000-4000-8000-000000000001"
    routes = forceable_routes(["/admin", "/team", "/logout", "/items/:id/delete", "/", "/admin"],
                              visited_paths=["/team/"], limit=10)
    assert routes == ["/admin"]
    assert len(forceable_routes([f"/v{i}" for i in range(40)], visited_paths=[], limit=5)) == 5


def test_extract_auth_gates_and_shape_user():
    gates = extract_auth_gates(BUNDLE)
    assert {"admin", "superadmin", "auditor", "support"} <= set(gates["roles"])
    assert {"users:write", "billing.read"} <= set(gates["permissions"])
    assert "isSuperAdmin" in gates["flags"]
    user = shape_user(dict(SYNTHETIC_USER), gates, {"email": "fixed@example.invalid"})
    assert user["role"] in ("superadmin", "admin")
    assert {"superadmin", "auditor", "support"} <= set(user["roles"])
    assert "ROLE_AUDITOR" in user["authorities"]
    assert {"*", "users:write", "billing.read"} <= set(user["permissions"])
    assert user["isSuperAdmin"] is True
    # Caller-supplied values always win over shaping.
    assert user["email"] == "fixed@example.invalid"
    assert extract_auth_gates("const x = 1;") == {"roles": [], "permissions": [], "flags": []}


def test_js_intelligence_reports_routes_and_gates():
    from app.services.agent.js_intelligence import JSIntelligence

    extracted = JSIntelligence().extract("app.js", BUNDLE)
    assert "/admin/audit-log" in extracted["client_routes"]
    assert "auditor" in extracted["auth_gate_roles"]
    assert "users:write" in extracted["auth_gate_permissions"]
    gates = auth_gates_from_js_intelligence({"sources": [dict(source="app.js", **extracted)]})
    assert "auditor" in gates["roles"] and "isSuperAdmin" in gates["flags"]
    assert merge_auth_gates(gates, {"roles": ["ops"]})["roles"][-1] == "ops"


def test_recorder_for_crawl_shapes_stub_user_from_gates(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    rec = recorder_for_crawl({"stub_login": {"user": {"name": "Pinned"},
                                             "auth_gates": {"roles": ["auditor"],
                                                            "permissions": ["audit:read"]}}},
                             "https://app.test/")
    body_user = rec.stub_response("GET", "https://app.test/api/me", "", None, "fetch",
                                  "auth_bootstrap")[2]
    user = json.loads(body_user)["user"]
    assert "auditor" in user["roles"] and "audit:read" in user["permissions"]
    assert user["name"] == "Pinned"
    # Later gates (from the crawl's own bundles) merge in.
    rec.apply_auth_gates({"flags": ["isStaff"]})
    assert rec.synthetic_user["isStaff"] is True and "auditor" in rec.synthetic_user["roles"]
    assert rec.summary()["auth_gates"]["flags"] == ["isStaff"]


def test_tool_layer_adds_js_intelligence_gates_to_stub_login():
    from app.services.agent.tools import ASMToolsManager

    fake = SimpleNamespace(_engagement_brain={"js_intelligence": {"sources": [
        {"auth_gate_roles": ["auditor"], "auth_gate_permissions": [], "auth_gate_flags": []}]}})
    args = {"args": json.dumps({"url": "https://app.test", "stub_login": True})}
    ASMToolsManager._enrich_stub_login_gates(fake, args)
    assert json.loads(args["args"])["stub_login"]["auth_gates"]["roles"] == ["auditor"]
    untouched = {"args": json.dumps({"url": "https://app.test"})}
    ASMToolsManager._enrich_stub_login_gates(fake, untouched)
    assert "stub_login" not in json.loads(untouched["args"])


# -- write rules -------------------------------------------------------------

def test_write_rule_predicate_mirrors_the_scope_route():
    closed = write_rule_predicate(["GET", "HEAD"], ["/login"], ["/api/tmp/1"])
    assert not closed("POST", "https://a.test/items")
    assert closed("POST", "https://a.test/login")
    assert closed("DELETE", "https://a.test/api/tmp/1")
    assert not closed("DELETE", "https://a.test/api/tmp/2")
    assert not closed("GET", "https://a.test/logout")
    assert not closed.writes_open
    opened = write_rule_predicate(["GET", "HEAD", "POST", "PUT", "PATCH", "OPTIONS"], [], [])
    assert opened("POST", "https://a.test/items") and opened("PATCH", "https://a.test/items/1")
    assert opened("GET", "https://a.test/logout")
    assert not opened("DELETE", "https://a.test/items/1")
    assert opened.writes_open


def test_recorder_for_browser_only_with_run_rules(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    base = {"allowed_origin": "https://a.test", "actions": []}
    assert recorder_for_browser(base) is None  # unscoped call: unchanged
    rec = recorder_for_browser({**base, "allowed_methods": ["GET", "HEAD"]})
    assert rec is not None and rec.write_allowed is not None
    assert recorder_for_browser({**base, "allowed_methods": ["GET"], "stub_writes": False}) is None
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", False)
    assert recorder_for_browser({**base, "allowed_methods": ["GET"]}) is None


def test_recorder_lets_rule_allowed_writes_through():
    rec = HarvestRecorder(allowed_origin="https://a.test",
                          write_allowed=write_rule_predicate(["GET"], ["/login"], []), active=True)
    assert rec.classify("POST", "https://a.test/login") == ""
    assert rec.classify("POST", "https://a.test/items") == "write_method"
    assert rec.classify("GET", "https://a.test/logout") == "state_changing_get"
    assert rec.classify("POST", "https://other.test/x") == "out_of_scope_write"


def test_scoped_discovery_harvest_follows_operator_rules(monkeypatch):
    from app.core.config import settings
    from app.services.agent.scoped_assessment_tools import ScopedAssessmentTools

    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    manager = SimpleNamespace(
        _scoped_policy_applied=True, _scoped_allow_writes=False,
        _scoped_body_replay_paths={"/comment"}, _scoped_race_action_paths=set(),
        _scoped_csrf_action_paths=set(), _scoped_auth_login_path="",
        _approved_delete_paths=set())
    rec = ScopedAssessmentTools._scoped_browser_harvest(manager, "crawl", "https://a.test")
    assert rec is not None
    assert rec.write_allowed("POST", "https://a.test/comment")
    assert not rec.write_allowed("POST", "https://a.test/items")
    assert not rec.write_allowed("GET", "https://a.test/logout")
    # s5: check operations get an observe-only recorder (never a stub route).
    assert ScopedAssessmentTools._scoped_browser_harvest(
        manager, "check_xss", "https://a.test").observe_only is True
    manager._scoped_allow_writes = True
    assert ScopedAssessmentTools._scoped_browser_harvest(manager, "crawl", "https://a.test") is None


# -- WebSocket frames --------------------------------------------------------

def test_websocket_frame_shapes():
    shape = websocket_frame_shape(json.dumps({"type": "chat.send", "roomId": 4, "text": "hi",
                                              "token": "abc"}))
    assert shape["kind"] == "json" and shape["event"] == "chat.send"
    assert shape["fields"] == ["type", "roomId", "text", "token"]
    assert json.loads(shape["body"])["token"] == "[redacted]"
    sio = websocket_frame_shape('42["join",{"room":"r1","userId":7}]')
    assert sio["kind"] == "socketio" and sio["event"] == "join" and sio["fields"] == ["room", "userId"]
    text = websocket_frame_shape("PING")
    assert text["kind"] == "text" and text["fields"] == [] and "PING" not in text["body"]


def test_frames_become_harvested_realtime_operations():
    rec = HarvestRecorder(allowed_origin="https://a.test", active=True)
    frame = json.dumps({"type": "subscribe", "channelId": 9, "message": "x"})
    for _ in range(3):
        rec.record_frame("wss://a.test/ws", frame)
    rec.record_frame("wss://a.test/ws", json.dumps({"type": "ping"}))
    assert rec.frames_mocked == 4 and rec.frames_recorded == 2
    ops = rec.operations()
    sub = next(o for o in ops if o["operation"] == "message:subscribe")
    assert sub["protocol"] == "websocket" and sub["sources"] == [HARVEST_SOURCE]
    assert {"message:channelId", "message:message", "message:type"} <= set(sub["parameters"])
    assert is_harvested_unsent(sub) and sub["evidence_eligible"] is False
    assert sub["harvest_request"]["sent"] is False
    plan = {item["test_type"] for item in harvest_test_plan(sub)}
    assert {"websocket", "authz", "stored_xss"} <= plan
    lines = stubbed_request_lines(rec.records)
    assert lines[0]["event"] == "subscribe" and lines[0]["sent"] is False


def test_frames_seed_realtime_coverage():
    from app.services.agent.coverage_cells import migrate_coverage_cells
    from app.services.agent.coverage_classes import canonical_test_type
    from app.services.agent.engagement_brain import engagement_brain_from_dict
    from app.services.agent.runtime_mapper import ingest_operations, merge_operations

    rec = HarvestRecorder(allowed_origin="https://a.test", active=True)
    rec.record_frame("wss://a.test/live", json.dumps({"event": "post", "body": "x"}))
    brain = engagement_brain_from_dict({})
    brain.application_operations = merge_operations([], rec.operations())
    ingest_operations(brain, [])
    ws_hyp = [h for h in brain.hypotheses if h.id.startswith("harvest-ws-")]
    assert len(ws_hyp) == 1 and ws_hyp[0].specialist == "auth_logic"  # v2: handshake checks
    seed_harvest_hypotheses(brain)  # idempotent
    assert len([h for h in brain.hypotheses if h.id.startswith("harvest-ws-")]) == 1
    cells = migrate_coverage_cells(brain)
    ws_cells = [c for c in cells if c.get("source") == "stubbed_harvest"
                and c.get("test_type") == "websocket"]
    assert ws_cells and canonical_test_type("websocket") == "websocket"


# -- real browser ------------------------------------------------------------

def _browser_available():
    try:
        import playwright  # noqa: F401
    except ImportError:
        return False
    from app.services.deep_crawl_service import _find_system_chromium, _managed_browser_present

    return bool(_find_system_chromium() or _managed_browser_present())


BROWSER_PAGE = """<!doctype html><html><head><title>Items</title></head><body>
<form id="create" method="post" action="/items">
  <input name="title"><input name="owner_id" type="number">
  <input type="hidden" name="csrf_token" value="tok">
  <button type="submit" id="go">Create</button>
</form>
<input id="draft" name="draft_title">
<button id="save" type="button">Save draft</button>
<a id="out" href="/logout">Log out</a>
<script>
document.getElementById('save').addEventListener('click', () => {
  fetch('/api/drafts', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({title: document.getElementById('draft').value, is_public: false})});
  fetch('/api/drafts/7', {method: 'DELETE'});
});
const ws = new WebSocket(location.origin.replace('http', 'ws') + '/ws/chat');
ws.onopen = () => ws.send(JSON.stringify({type: 'chat.send', roomId: 3, text: 'hello',
                                          token: 'secret-value'}));
</script></body></html>"""


def _start_server(pages, violations, received, *, accept_posts=False):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reject(self):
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

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            received.append(f"GET {self.path}")
            if (self.headers.get("Upgrade") or "").lower() == "websocket":
                violations.append(f"WS {self.path}")
                return self._reject()
            if is_non_safe("GET", "http://x" + self.path):
                return self._reject()
            if path.endswith(".js"):
                body = pages.get(path, "").encode()
                ctype = "application/javascript"
            elif path.startswith("/api/"):
                body = pages.get(path, "{}").encode()
                ctype = "application/json"
            else:
                body = pages.get(path, pages.get("/", "")).encode()
                ctype = "text/html"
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


def _browser_spec(base, allowed_methods):
    return {
        "allowed_origin": base,
        "allowed_methods": allowed_methods,
        "approved_post_paths": [],
        "approved_delete_paths": [],
        "actions": [
            {"action": "navigate", "url": base + "/"},
            {"action": "wait", "ms": 400},
            {"action": "fill", "selector": "#draft", "value": "my draft"},
            {"action": "click", "selector": "#save"},
            {"action": "execute_js", "script": "fetch('/api/notes', {method: 'PUT', body: 'x'})"
                                               ".then(r => r.status)"},
            {"action": "submit_form", "fields": {"input[name=title]": "Widget",
                                                 "input[name=owner_id]": "4"},
             "submit_selector": "#go"},
            {"action": "wait", "ms": 300},
        ],
    }


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium required")
@pytest.mark.asyncio
async def test_execute_browser_never_sends_a_refused_write(monkeypatch):
    from app.core.config import settings
    from app.services.browser_automation_service import execute_browser_actions

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", False, raising=False)
    violations, received = [], []
    server = _start_server({"/": BROWSER_PAGE}, violations, received)
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        result = await execute_browser_actions(json.dumps(_browser_spec(base, ["GET", "HEAD"])))
    finally:
        server.shutdown()

    assert violations == [], violations
    assert not any(r.startswith(("POST", "PUT", "DELETE")) for r in received), received
    stubbed = {(r["method"], r["path"]): r for r in result["stubbed_requests"]}
    assert set(stubbed["POST", "/api/drafts"]["fields"]) == {"title", "is_public"}
    assert ("DELETE", "/api/drafts/7") in stubbed
    assert ("PUT", "/api/notes") in stubbed
    assert {"title", "owner_id", "csrf_token"} <= set(stubbed["POST", "/items"]["fields"])
    ws = stubbed["WS", "/ws/chat"]
    assert ws["event"] == "chat.send" and "roomId" in ws["fields"]
    assert "recorded, NOT sent" in result["output"]
    assert "POST /api/drafts" in result["output"] and "is_public" in result["output"]
    ops = {(o["method"], o["path"]): o for o in result["application_operations"]}
    assert ops["POST", "/api/drafts"]["harvested_unsent"] is True
    assert ops["POST", "/api/drafts"].get("status") is None
    assert any(o["protocol"] == "websocket" and o.get("harvested_unsent")
               for o in result["application_operations"])
    # Stubbed requests are not reported as observed traffic.
    assert all(r["method"] in ("GET", "HEAD") for r in result["network_requests"])
    record = json.dumps(result["stubbed_harvest"])
    assert "secret-value" not in json.dumps(result["application_operations"]) + record


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium required")
@pytest.mark.asyncio
async def test_execute_browser_unchanged_when_rules_allow_writes(monkeypatch):
    from app.core.config import settings
    from app.services.browser_automation_service import execute_browser_actions

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", False, raising=False)
    violations, received = [], []
    server = _start_server({"/": BROWSER_PAGE.replace("/ws/chat", "/nows")}, violations, received,
                           accept_posts=True)
    base = f"http://127.0.0.1:{server.server_port}"
    spec = _browser_spec(base, ["GET", "HEAD", "POST", "PUT", "PATCH", "OPTIONS"])
    try:
        result = await execute_browser_actions(json.dumps(spec))
    finally:
        server.shutdown()

    # Writes the rules allow went out as before; the unapproved DELETE did not.
    assert "POST /api/drafts" in received and "POST /items" in received
    assert not any(v.startswith("DELETE") for v in violations), violations
    stubbed = {(r["method"], r["path"]) for r in result["stubbed_requests"]}
    assert ("POST", "/api/drafts") not in stubbed and ("POST", "/items") not in stubbed
    assert ("DELETE", "/api/drafts/7") in stubbed


SPA_SHELL = """<!doctype html><html><head><title>Console</title></head><body>
<nav><a href="/">Home</a></nav><div id="view">home</div>
<script src="/app.js"></script></body></html>"""

SPA_BUNDLE = """
const routes = [
  {path: "/", component: "Home"},
  {path: "/admin/audit-log", component: "Audit", meta: {roles: ["auditor"]}},
  {path: "/projects/:projectId/settings", component: "ProjectSettings"},
];
let me = null;
function render() {
  const p = location.pathname, v = document.getElementById('view');
  if (p === '/admin/audit-log') {
    if (!me || !(me.user.roles || []).includes('auditor')) { v.textContent = 'forbidden'; return; }
    v.innerHTML = '<form id="f"><input name="reason"><button type="submit">Export</button></form>';
    fetch('/api/audit/entries?page=1').then(r => r.json());
    document.getElementById('f').addEventListener('submit', (e) => {
      e.preventDefault();
      fetch('/api/audit/exports', {method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({reason: e.target.reason.value, format: 'csv'})});
    });
  } else if (p.startsWith('/projects/')) {
    v.textContent = 'settings';
    fetch('/api/projects/1/members').then(r => r.json());
    fetch('/api/projects/1/visits', {method: 'POST', body: '{}'});
  } else { v.textContent = 'home'; }
}
window.addEventListener('popstate', render);
fetch('/api/session').then(r => r.ok ? r.json() : null).then(d => { me = d; render(); });
"""


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium required")
@pytest.mark.asyncio
@pytest.mark.parametrize("stub_login", [True, False])
async def test_route_forcing_renders_unlinked_views_without_writes(monkeypatch, stub_login):
    from app.core.config import settings
    from app.services.deep_crawl_service import run_deep_crawl

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    monkeypatch.setattr(settings, "AGENT_ROUTE_FORCING", True)
    violations, received = [], []
    server = _start_server({"/": SPA_SHELL, "/app.js": SPA_BUNDLE,
                            "/api/session": json.dumps({"user": {"roles": ["viewer"]}})},
                           violations, received)
    base = f"http://127.0.0.1:{server.server_port}"
    args = {"url": base + "/", "max_pages": 2, "depth": 1, "interact": True,
            "capture_js": False, "budget_sec": 90, "allowed_origin": base}
    if stub_login:
        args["stub_login"] = True
    try:
        result = await run_deep_crawl(args)
    finally:
        server.shutdown()

    assert violations == [], violations
    assert result["success"], result.get("output")
    assert "/admin/audit-log" in result["client_routes"]
    forced = {row["route"]: row for row in result["forced_routes"]}
    assert forced["/projects/1/settings"]["status"] == "completed"
    recorded = {(r["method"], r["path"], r["reason"]) for r in result["harvested_requests"]}
    # The unlinked view rendered and its write was stubbed, not sent.
    assert ("POST", "/api/projects/1/visits", "write_method") in recorded
    if stub_login:
        # The bundle's auth gate shaped the stub user, so the auditor-only
        # view rendered; its API GET was answered locally (no real identity).
        assert "auditor" in result["stubbed_harvest"]["auth_gates"]["roles"]
        assert ("GET", "/api/audit/entries", "logged_in_api") in recorded
        assert ("POST", "/api/audit/exports", "write_method") in recorded
        # (The crawl's separate reflection probe may send its own alphanumeric
        # GET canary to a discovered parameter, as for any GET.)
        assert not any(r.startswith("GET /api/") and "=aegis" not in r for r in received), received
    else:
        # Normal crawl: safe GETs of the forced view reach the target.
        assert any(r.startswith("GET /api/projects/1/members") for r in received), received
    assert "Client-side routes in bundles" in result["output"]


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium required")
@pytest.mark.asyncio
async def test_scoped_discovery_browser_stubs_page_writes(monkeypatch):
    from app.services.agent.scoped_assessment.browser import check_browser

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    page = """<!doctype html><html><body><a href="/next">next</a><script>
    fetch('/api/track', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({event: 'view', userId: 5})});
    fetch('/api/ok', {method: 'POST', body: 'a=1',
      headers: {'Content-Type': 'application/x-www-form-urlencoded'}});
    const ws = new WebSocket(location.origin.replace('http', 'ws') + '/live');
    ws.onopen = () => ws.send('42["subscribe",{"channel":"orders"}]');
    </script></body></html>"""
    violations, received = [], []
    server = _start_server({"/": page}, violations, received, accept_posts=True)
    base = f"http://127.0.0.1:{server.server_port}"
    rec = HarvestRecorder(allowed_origin=base,
                          write_allowed=lambda m, u: m == "POST" and u.endswith("/api/ok"))
    try:
        result, _ = await check_browser(operation="crawl", url=base + "/", allowed_origins=[base],
                                        max_pages=2, harvest=rec)
    finally:
        server.shutdown()

    assert violations == [], violations
    # The rule-allowed POST went out unchanged; the refused one was stubbed.
    assert any(r.startswith("POST /api/ok") for r in received)
    assert not any(r.startswith("POST /api/track") for r in received)
    stubbed = {(r["method"], r["path"]): r for r in result["stubbed_requests"]}
    assert stubbed["POST", "/api/track"]["fields"] == ["event", "userId"]
    assert stubbed["WS", "/live"]["event"] == "subscribe"
    assert not any(r["path"] == "/api/track" for r in result["requests"])
    ops = rec.operations()
    assert any(o["path"] == "/api/track" and o["harvested_unsent"] for o in ops)

