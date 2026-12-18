"""k2: stubbed write-request harvest, logged-in stubbing and error inference.

The browser tests run a real Chromium against local servers that FAIL the
test if they receive any non-GET request (or a state-changing GET). They run
whenever Playwright and a Chromium are available.
"""

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from app.services.agent.stubbed_harvest import (
    HARVEST_SOURCE, STUB_MARKER_HEADER, HarvestRecorder, harvest_test_plan,
    harvested_operations, infer_parameters_from_error, inferred_operation_rows,
    is_harvested_unsent, is_non_safe, redact_body, redact_headers, recorder_for_crawl,
    seed_harvest_hypotheses,
)


# -- classification and redaction -----------------------------------------

def test_non_safe_methods_and_state_changing_gets():
    assert is_non_safe("POST", "https://a.test/items")
    assert is_non_safe("put", "https://a.test/items/1")
    assert is_non_safe("DELETE", "https://a.test/items/1")
    assert is_non_safe("PATCH", "https://a.test/x")
    assert is_non_safe("GET", "https://a.test/logout")
    assert is_non_safe("GET", "https://a.test/items/5/delete")
    assert is_non_safe("GET", "https://a.test/account/sign-out")
    assert is_non_safe("GET", "https://a.test/admin?action=delete&id=3")
    assert not is_non_safe("GET", "https://a.test/items/5")
    assert not is_non_safe("GET", "https://a.test/search?q=delete")
    assert not is_non_safe("GET", "https://a.test/deleted-items-report")
    assert not is_non_safe("HEAD", "https://a.test/")
    assert not is_non_safe("OPTIONS", "https://a.test/api")


def test_redaction_keeps_shape_without_secrets():
    token = "Bearer " + "x" * 30
    headers = redact_headers({"Authorization": token, "Cookie": "sid=1", "Content-Type": "application/json",
                              "X-CSRF-Token": "abc"})
    assert headers["authorization"] == "[redacted]"
    assert headers["cookie"] == "[redacted]"
    assert headers["x-csrf-token"] == "[redacted]"
    assert headers["content-type"] == "application/json"
    body, truncated = redact_body(json.dumps({"title": "t", "password": "hunter2",
                                              "nested": {"api_key": "k", "n": 1}}), "application/json")
    parsed = json.loads(body)
    assert parsed["title"] == "t" and parsed["password"] == "[redacted]"
    assert parsed["nested"]["api_key"] == "[redacted]" and not truncated
    form, _ = redact_body("user=a&password=b&csrf_token=c", "application/x-www-form-urlencoded")
    assert "b" not in form.split("password=")[1].split("&")[0]
    big, truncated = redact_body("a" * 20000, "text/plain")
    assert truncated and len(big) == 8192


# -- route handler ----------------------------------------------------------

class FakeRequest:
    def __init__(self, method, url, resource_type="fetch", body=None, headers=None):
        self.method = method
        self.url = url
        self.resource_type = resource_type
        self.post_data = body
        self.headers = headers or {"content-type": "application/json"}


class FakeRoute:
    def __init__(self, request):
        self.request = request
        self.calls = []

    async def fallback(self):
        self.calls.append("fallback")

    async def continue_(self):
        self.calls.append("continue")

    async def abort(self):
        self.calls.append("abort")

    async def fulfill(self, **kwargs):
        self.calls.append(("fulfill", kwargs))


def _run(recorder, request):
    route = FakeRoute(request)
    asyncio.run(recorder(route))
    return route.calls


def test_route_stubs_in_scope_writes_and_never_falls_back():
    rec = HarvestRecorder(allowed_origin="https://app.test", active=True)
    calls = _run(rec, FakeRequest("POST", "https://app.test/api/items",
                                  body=json.dumps({"title": "a", "owner_id": 3})))
    assert len(calls) == 1 and calls[0][0] == "fulfill"
    kwargs = calls[0][1]
    assert kwargs["status"] == 201
    assert STUB_MARKER_HEADER in kwargs["headers"]
    echoed = json.loads(kwargs["body"])
    assert echoed["id"] == 1 and echoed["title"] == "a"
    assert rec.records[0]["method"] == "POST" and rec.records[0]["body_fields"] == ["title", "owner_id"]
    assert rec.records[0]["sent"] is False
    # A form navigation gets an HTML stub.
    calls = _run(rec, FakeRequest("POST", "https://app.test/items", resource_type="document",
                                  body="title=a&body=b",
                                  headers={"content-type": "application/x-www-form-urlencoded"}))
    assert calls[0][1]["headers"]["content-type"].startswith("text/html")
    # A state-changing GET is stubbed too.
    calls = _run(rec, FakeRequest("GET", "https://app.test/items/4/delete", resource_type="document"))
    assert calls[0][0] == "fulfill"


def test_route_aborts_off_origin_writes_and_passes_safe_gets():
    rec = HarvestRecorder(allowed_origin="https://app.test", active=True)
    assert _run(rec, FakeRequest("POST", "https://collector.other/x")) == ["abort"]
    assert _run(rec, FakeRequest("GET", "https://app.test/items/4")) == ["fallback"]
    assert not rec.records


def test_inactive_recorder_lets_login_through():
    rec = HarvestRecorder(allowed_origin="https://app.test", active=False)
    assert _run(rec, FakeRequest("POST", "https://app.test/login")) == ["fallback"]


def test_stub_cap_aborts_instead_of_sending():
    rec = HarvestRecorder(allowed_origin="https://app.test", active=True, max_stubs=2)
    for _ in range(2):
        assert _run(rec, FakeRequest("POST", "https://app.test/api/a"))[0][0] == "fulfill"
    assert _run(rec, FakeRequest("POST", "https://app.test/api/a")) == ["abort"]
    assert rec.aborted_over_cap == 1 and any("stub cap" in n for n in rec.notes)


def test_per_page_record_cap_truncates_with_note():
    rec = HarvestRecorder(allowed_origin="https://app.test", active=True, page_key=lambda: "/p")
    for i in range(30):
        _run(rec, FakeRequest("POST", f"https://app.test/api/a{i}"))
    assert len(rec.records) == 25 and rec.records_dropped == 5
    assert any("per-page" in n for n in rec.notes)


def test_logged_in_stub_mode():
    rec = HarvestRecorder(allowed_origin="https://app.test", active=True, stub_login=True)
    assert rec.classify("GET", "https://app.test/api/me", "fetch") == "auth_bootstrap"
    assert rec.classify("GET", "https://app.test/api/auth/refresh", "xhr") == "auth_bootstrap"
    assert rec.classify("GET", "https://app.test/api/admin/users", "fetch") == "logged_in_api"
    assert rec.classify("GET", "https://app.test/app.js", "script") == ""
    assert rec.classify("GET", "https://app.test/locales/en.json", "fetch") == ""
    calls = _run(rec, FakeRequest("GET", "https://app.test/api/me"))
    body = json.loads(calls[0][1]["body"])
    assert body["authenticated"] is True and body["user"]["roles"]
    # With a real identity, ordinary GETs go through the scope route.
    real = HarvestRecorder(allowed_origin="https://app.test", active=True, stub_login=True,
                           real_identity=True)
    assert real.classify("GET", "https://app.test/api/admin/users", "fetch") == ""
    assert real.classify("GET", "https://app.test/api/me", "fetch") == "auth_bootstrap"
    assert real.classify("POST", "https://app.test/api/x", "fetch") == "write_method"


def test_recorder_for_crawl_respects_flag_and_opt_out(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    assert recorder_for_crawl({"url": "https://a.test"}, "https://a.test") is not None
    assert recorder_for_crawl({"stub_writes": False}, "https://a.test") is None
    rec = recorder_for_crawl({"stub_login": True, "cookies": [{"name": "s"}]}, "https://a.test")
    assert rec.stub_login and rec.real_identity
    rec = recorder_for_crawl({"stub_login": {"user": {"role": "owner"}}}, "https://a.test")
    assert rec.stub_login and not rec.real_identity and rec.synthetic_user == {"role": "owner"}
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", False)
    assert recorder_for_crawl({"url": "https://a.test"}, "https://a.test") is None


def test_stub_never_marks_the_browser_write_ledger(monkeypatch):
    """configure_browser_origin's response listener skips stubbed answers."""
    from app.services.agent import assessment_sessions

    src = open(assessment_sessions.__file__).read()
    assert "STUB_MARKER_HEADER in (response.headers or {})" in src


# -- operations, hypotheses and coverage ------------------------------------

def _harvest_record(method="POST", url="https://app.test/api/items",
                    body='{"title": "t", "owner_id": 3, "password": "[redacted]"}'):
    return {"method": method, "url": url, "headers": {"content-type": "application/json"},
            "body": body, "content_type": "application/json", "reason": "write_method",
            "page": "/new", "action_ref": "r-1"}


def test_harvested_operation_is_marked_and_not_citable():
    rows = harvested_operations(_harvest_record())
    assert len(rows) == 1
    op = rows[0]
    assert op["sources"] == [HARVEST_SOURCE]
    assert op["harvested_unsent"] is True and op["evidence_eligible"] is False
    assert "status" not in op and not op.get("capture_ids")
    assert op["fidelity"].startswith("stubbed_unsent:")
    assert {"body:title", "body:owner_id"} <= set(op["parameters"])
    assert op["harvest_request"]["sent"] is False
    assert is_harvested_unsent(op)


def test_merge_with_real_observation_clears_the_harvest_mark():
    from app.services.agent.runtime_mapper import merge_operations, normalize_request

    harvested = harvested_operations(_harvest_record())
    # A discovery-only row (no status) keeps the mark.
    discovery = normalize_request({"url": "https://app.test/api/items", "method": "POST"},
                                  source="capability_map")
    merged = merge_operations(harvested, discovery)
    assert merged[0]["harvested_unsent"] is True
    # A real response clears it.
    real = normalize_request({"url": "https://app.test/api/items", "method": "POST"})
    real[0]["status"] = 201
    merged = merge_operations(merged, real)
    assert merged[0]["harvested_unsent"] is False and merged[0]["evidence_eligible"] is True
    assert not is_harvested_unsent(merged[0])


def test_harvest_plan_covers_mass_assignment_write_authz_and_stored_xss():
    op = harvested_operations(_harvest_record())[0]
    plan = harvest_test_plan(op)
    kinds = {(p["test_type"], p["parameter"]) for p in plan}
    assert ("business_logic", "endpoint") in kinds
    assert ("authz", "body:owner_id") in kinds
    assert ("stored_xss", "body:title") in kinds
    # Secret, id and structural fields are not stored-XSS candidates.
    assert ("stored_xss", "body:password") not in kinds
    assert ("stored_xss", "body:owner_id") not in kinds
    # GETs carry no write plan.
    get_op = harvested_operations(_harvest_record("GET", "https://app.test/api/admin/users", ""))[0]
    assert harvest_test_plan(get_op) == []


def test_plan_classes_are_canonical():
    from app.services.agent.coverage_classes import is_builtin

    op = harvested_operations(_harvest_record("PATCH", "https://app.test/api/items/42"))[0]
    plan = harvest_test_plan(op)
    assert plan and all(is_builtin(p["test_type"]) for p in plan)
    assert any(p["test_type"] == "authz" for p in plan)


def test_ingest_seeds_hypotheses_and_coverage_cells():
    from app.services.agent.coverage_cells import migrate_coverage_cells
    from app.services.agent.engagement_brain import engagement_brain_from_dict
    from app.services.agent.runtime_mapper import ingest_operations, merge_operations

    brain = engagement_brain_from_dict({})
    brain.application_operations = merge_operations([], harvested_operations(_harvest_record()))
    ingest_operations(brain, [])
    specialists = {h.id: h.specialist for h in brain.hypotheses}
    op_id = brain.application_operations[0]["id"]
    # s9: mass assignment (BOPLA) is api_authz's, like the write_echoes_object lead.
    assert specialists[f"harvest-mass-{op_id}"] == "api_authz"
    assert specialists[f"harvest-authz-{op_id}"] == "api_authz"
    assert specialists[f"harvest-sxss-{op_id}"] == "xss"
    cells = migrate_coverage_cells(brain)
    harvest_cells = [c for c in cells if c.get("source") == "stubbed_harvest"]
    types = {(c["test_type"], c["parameter"]) for c in harvest_cells}
    assert ("business_logic", "endpoint") in types
    assert ("authz", "body:owner_id") in types
    assert ("stored_xss", "body:title") in types
    assert all("not sent" in c["reason"] for c in harvest_cells)
    assert all(not c.get("evidence_ids") for c in harvest_cells)
    by_type = {c["test_type"]: c["specialist"] for c in harvest_cells}
    assert by_type["stored_xss"] == "xss" and by_type["authz"] == "api_authz"
    assert by_type["business_logic"] == "api_authz"
    assert next(c for c in harvest_cells
                if c["test_type"] == "business_logic")["check"] == "mass_assignment"
    # Idempotent.
    ingest_operations(brain, [])
    assert len([h for h in brain.hypotheses if h.id.startswith("harvest-")]) == 3


# -- error-driven parameter inference --------------------------------------

@pytest.mark.parametrize("body,ctype,method,expected", [
    ({"detail": [{"loc": ["body", "email"], "msg": "field required"},
                 {"loc": ["query", "page"], "msg": "field required"}]},
     "application/json", "POST", {"body:email", "query:page"}),
    ({"errors": [{"param": "username", "msg": "Invalid value", "location": "body"}]},
     "application/json", "POST", {"body:username"}),
    ({"errors": [{"path": "email", "msg": "Invalid value"}]}, "application/json", "PUT",
     {"body:email"}),
    ({"errors": {"title": ["can't be blank"], "price": ["is not a number"]}},
     "application/json", "POST", {"body:title", "body:price"}),
    ({"name": ["This field is required."]}, "application/json", "POST", {"body:name"}),
    ([{"instancePath": "", "keyword": "required", "params": {"missingProperty": "sku"},
       "message": "must have required property 'sku'"}], "application/json", "POST", {"body:sku"}),
    ({"message": "\"category\" is required"}, "application/json", "GET", {"query:category"}),
    ("Missing required parameter: tenant_id", "text/plain", "GET", {"query:tenant_id"}),
    ("<html><body><p>The field 'zip' is required</p></body></html>", "text/html", "POST",
     {"body:zip"}),
])
def test_infer_parameters_from_error(body, ctype, method, expected):
    raw = json.dumps(body) if not isinstance(body, str) else body
    assert expected <= set(infer_parameters_from_error(raw, ctype, method=method, status=422))


def test_inference_ignores_success_and_noise():
    assert infer_parameters_from_error('{"name": ["required"]}', "application/json",
                                       method="POST", status=200) == []
    assert infer_parameters_from_error("Something went wrong", "text/plain", status=400) == []
    noisy = infer_parameters_from_error('{"message": "The value is required"}', "application/json",
                                        method="POST", status=400)
    assert "body:value" not in noisy and "body:The" not in noisy


def test_inferred_rows_merge_into_the_operation():
    from app.services.agent.runtime_mapper import merge_operations, normalize_request

    base = normalize_request({"url": "https://app.test/api/items?page=1", "method": "GET"})
    base[0]["status"] = 422
    rows = inferred_operation_rows("GET", "https://app.test/api/items?page=1", ["query:category"])
    merged = merge_operations(base, rows)
    assert len(merged) == 1
    assert "query:category" in merged[0]["parameters"]
    assert merged[0]["inferred_parameters"] == ["query:category"]


def test_apply_error_inference_on_brain():
    from app.services.agent.engagement_brain import engagement_brain_from_dict
    from app.services.agent.stubbed_harvest import apply_error_inference

    brain = engagement_brain_from_dict({})
    params = apply_error_inference(brain, "POST", "https://app.test/api/signup", 422,
                                   '{"errors": {"email": ["is required"]}}', "application/json")
    assert params == ["body:email"]
    assert "body:email" in brain.application_operations[0]["parameters"]


# -- real browser: nothing non-safe ever reaches the network -----------------

def _browser_available():
    try:
        import playwright  # noqa: F401
    except ImportError:
        return False
    from app.services.deep_crawl_service import _find_system_chromium, _managed_browser_present

    return bool(_find_system_chromium() or _managed_browser_present())


APP_PAGE = """<!doctype html><html><head><title>Items</title></head><body>
<a href="/items/5/delete">Delete item 5</a>
<a href="/logout">Log out</a>
<form method="post" action="/items">
  <input name="title"><textarea name="description"></textarea>
  <input name="owner_id" type="number"><input type="hidden" name="csrf_token" value="tok">
  <select name="visibility"><option value="">-</option><option value="public">Public</option></select>
  <button type="submit">Create item</button>
</form>
<form method="get" action="/search"><input name="q"></form>
<form method="post" action="OFFSITE/collect"><input name="newsletter_email" type="email">
  <button type="submit">Subscribe me</button></form>
<input id="draft" name="draft_title" placeholder="Draft title">
<button id="save" type="button">Save draft</button>
<div id="out"></div>
<script>
fetch('/api/validate').then(r => r.json()).catch(() => {});
document.getElementById('save').addEventListener('click', () => {
  fetch('/api/drafts', {method: 'POST', headers: {'Content-Type': 'application/json',
    'Authorization': 'Bearer test-token-123'},
    body: JSON.stringify({title: document.getElementById('draft').value, is_public: false})})
    .then(r => r.json()).then(d => { document.getElementById('out').textContent = d.id; });
  fetch('/api/drafts/7', {method: 'DELETE'});
  fetch('OFFSITE/beacon', {method: 'POST', body: 'x'});
  navigator.sendBeacon('/api/analytics', 'event=save');
});
</script></body></html>"""

SPA_PAGE = """<!doctype html><html><head><title>Console</title></head><body>
<div id="app">loading</div>
<script>
fetch('/api/me').then(r => r.ok ? r.json() : null).then(me => {
  if (!me || !me.user) { document.getElementById('app').textContent = 'login required'; return; }
  document.getElementById('app').innerHTML = '<button id="adm" type="button">Add user</button>';
  fetch('/api/admin/users?role=all').then(r => r.json()).then(() => {});
  document.getElementById('adm').addEventListener('click', () => {
    fetch('/api/admin/users', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({email: 'a@b.c', role: 'admin'})});
  });
});
</script></body></html>"""


def _start_server(pages, violations, received):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reject(self):
            violations.append(f"{self.command} {self.path}")
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            received.append(f"GET {self.path}")
            if is_non_safe("GET", "http://x" + self.path):
                return self._reject()
            if path == "/api/validate":
                body = json.dumps({"detail": [{"loc": ["query", "category"],
                                               "msg": "field required"}]}).encode()
                self.send_response(422)
                self.send_header("Content-Type", "application/json")
            elif path == "/api/me":
                body = b'{"error": "unauthenticated"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
            elif path.startswith("/api/"):
                body = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
            else:
                body = pages.get(path, pages.get("/", "")).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_PUT = do_PATCH = do_DELETE = _reject  # noqa: N815

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium required")
@pytest.mark.asyncio
@pytest.mark.parametrize("scoped", [True, False])
async def test_harvest_never_sends_a_write(monkeypatch, scoped):
    from app.core.config import settings
    from app.services.deep_crawl_service import run_deep_crawl

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    violations, received, off_violations, off_received = [], [], [], []
    offsite = _start_server({"/": "<p>offsite</p>"}, off_violations, off_received)
    off_base = f"http://127.0.0.1:{offsite.server_port}"
    page = APP_PAGE.replace("OFFSITE", off_base)
    server = _start_server({"/": page}, violations, received)
    # "localhost" and "127.0.0.1" are different origins on different ports.
    base = f"http://localhost:{server.server_port}"
    args = {"url": base + "/", "max_pages": 4, "depth": 2, "interact": True,
            "capture_js": False, "budget_sec": 90}
    if scoped:
        # No allowed_methods: the scope route alone would permit every write.
        args["allowed_origin"] = base
    try:
        result = await run_deep_crawl(args)
    finally:
        server.shutdown()
        offsite.shutdown()

    assert violations == [], violations
    assert off_violations == [], off_violations
    assert result["success"], result.get("output")
    harvest = result["stubbed_harvest"]
    assert harvest["forms_submitted"] >= 1
    recorded = {(r["method"], r["path"]) for r in result["harvested_requests"]}
    assert ("POST", "/items") in recorded
    assert ("POST", "/api/drafts") in recorded
    assert ("DELETE", "/api/drafts/7") in recorded
    assert ("GET", "/items/5/delete") in recorded or ("GET", "/logout") in recorded
    assert harvest["aborted_out_of_scope"] >= 1
    drafts = next(r for r in result["harvested_requests"] if r["path"] == "/api/drafts")
    assert drafts["headers"]["authorization"] == "[redacted]"
    assert json.loads(drafts["body"])["title"] == "prowl-harvest"
    ops = {(o["method"], o["path"]): o for o in result["application_operations"]}
    items = ops[("POST", "/items")]
    assert items["harvested_unsent"] is True and items.get("status") is None
    assert {"body:title", "body:owner_id", "body:description"} <= set(items["parameters"])
    assert items["harvest_request"]["sent"] is False
    # Real 422 named a query parameter.
    assert "query:category" in ops[("GET", "/api/validate")]["parameters"]
    assert result["inferred_parameters"] >= 1
    # Nothing stubbed appears as observed traffic.
    assert all(r["method"] in ("GET", "HEAD") for r in result["network_requests"])
    assert "recorded, NOT sent" in result["output"]


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium required")
@pytest.mark.asyncio
async def test_logged_in_stub_renders_guarded_views_without_credentials(monkeypatch):
    from app.core.config import settings
    from app.services.deep_crawl_service import run_deep_crawl

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    monkeypatch.setattr(settings, "AGENT_STUBBED_HARVEST", True)
    violations, received = [], []
    server = _start_server({"/": SPA_PAGE}, violations, received)
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        result = await run_deep_crawl({"url": base + "/", "max_pages": 1, "depth": 1,
                                       "interact": True, "capture_js": False, "budget_sec": 60,
                                       "allowed_origin": base, "stub_login": True})
    finally:
        server.shutdown()

    assert violations == [], violations
    # Without a real identity the SPA's API calls were answered locally, not
    # sent. (The crawl's separate reflection probe may still send its own
    # alphanumeric GET canary to a discovered parameter, as for any GET.)
    browser_api = [r for r in received if r.startswith("GET /api/") and "=aegis" not in r]
    assert browser_api == [], received
    assert "GET /api/me" not in received
    recorded = {(r["method"], r["path"], r["reason"]) for r in result["harvested_requests"]}
    assert ("GET", "/api/me", "auth_bootstrap") in recorded
    assert ("GET", "/api/admin/users", "logged_in_api") in recorded
    assert ("POST", "/api/admin/users", "write_method") in recorded
    assert result["stubbed_harvest"]["auth_stubs"] >= 1


def test_recorder_summary_shape():
    rec = HarvestRecorder(allowed_origin="https://app.test")
    summary = rec.summary()
    assert summary["caps"]["max_records_per_page"] == 25
    assert SimpleNamespace(**summary).requests_recorded == 0


def test_harvest_hypotheses_are_bounded():
    from app.services.agent.engagement_brain import engagement_brain_from_dict
    from app.services.agent.runtime_mapper import merge_operations

    brain = engagement_brain_from_dict({})
    rows = []
    for i in range(80):
        rows = merge_operations(rows, harvested_operations(
            _harvest_record(url=f"https://app.test/api/things{i}")))
    brain.application_operations = rows
    added = seed_harvest_hypotheses(brain)
    assert added == 150
    assert seed_harvest_hypotheses(brain) == 0
