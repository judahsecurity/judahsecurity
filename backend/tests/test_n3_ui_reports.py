"""n3: run report as HTML/PDF, identity-matrix grid API and analyzer routes."""

import re
import sys
import types
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.models.agent_engine_memory import AgentCoverageWaiver, AgentFact, AgentGraphNode
from app.models.agent_run_asset import AgentRunAsset
from app.models.user import UserRole
from app.models.vulnerability import Severity, Vulnerability
from tests.test_run_objects import env  # noqa: F401  (fixture)

XSS_TITLE = 'Stored XSS <script>alert(1)</script> <img src=x onerror="alert(2)">'
XSS_STEPS = '1. post <svg onload=alert(3)>\n</pre><script>steal()</script>\n" onerror="x'


@pytest.fixture
def n3_env(env):  # noqa: F811
    engine = env.factory.kw["bind"]
    for model in (AgentGraphNode, AgentFact, AgentCoverageWaiver, AgentRunAsset):
        model.__table__.create(engine, checkfirst=True)
    from app.services.agent import run_snapshot

    with env.factory() as db:
        db.add(Vulnerability(id=20, asset_id=1, title=XSS_TITLE, severity=Severity.HIGH,
                             detected_by="agent", steps_to_reproduce=XSS_STEPS,
                             impact="<b>bold</b> & 'quoted'",
                             metadata_={"session_id": "sess-a", "poe": {"level": 2}}))
        db.commit()
    snap = run_snapshot.load_run_snapshot(7, "sess-a")
    brain = snap["engagement_brain"]
    brain["coverage_cells"] = [
        {"method": "POST", "path": "/api/cart", "parameter": "<q onerror=1>", "test_type": "injection",
         "status": "untested", "reason": "not reached"},
    ] + _matrix_cells()
    brain["identity_matrix"] = {
        "identities": [
            {"name": "alice", "host": "app.example.com", "role": "user", "tenant": "t1",
             "status": "active", "reason": ""},
            {"name": "bob", "host": "app.example.com", "role": "user", "tenant": "t2",
             "status": "blocked", "reason": "/login 401"},
        ],
        "truncation": {"dropped": 4, "dropped_write_or_object": 1, "cap": 400,
                       "note": "identity matrix truncated: 4 cells not created"},
        "role_notes": {"op-admin": "GET /admin/users needs role admin"},
    }
    brain["application_operations"] = [
        {"id": "op-orders", "method": "GET", "host": "app.example.com", "path": "/api/orders/{id}"},
    ]
    run_snapshot.save_run_snapshot(7, "sess-a", snap)
    return env


def _cell(op, actor, **kw):
    base = {"id": f"c-{op}-{actor}", "source": "identity_matrix", "operation_id": op,
            "method": "GET", "host": "app.example.com", "path": "/api/" + op,
            "identity": actor, "matrix_actor": actor, "matrix_baseline_identity": "alice",
            "matrix_reasons": ["object_id"], "priority_rank": 0, "test_type": "authz",
            "status": "untested"}
    base.update(kw)
    return base


def _matrix_cells():
    ev = "a" * 32
    return [
        _cell("op-orders", "anonymous", status="tested_clean",
              matrix_replay={"status": "replayed", "outcome": "denied", "baseline_evidence_id": "b" * 32,
                             "actor_evidence_id": ev, "baseline_status": 200, "actor_status": 401}),
        _cell("op-orders", "bob", status="skipped", matrix_blocked=True,
              reason="identity_blocked: bob cannot authenticate: /login 401"),
        _cell("op-profile", "anonymous", status="in_focus", candidate_id="cand-1"),
        _cell("op-profile", "bob", status="untested",
              matrix_replay={"status": "needs_model", "reason": "writes are not allowed"}),
        _cell("op-admin", "anonymous", status="skipped", reason="no_identity_with_role:admin"),
        _cell("op-admin", "bob", status="skipped", reason="route not reachable from the UI"),
        _cell("op-export", "anonymous"),
        {"id": "other", "source": "parameter", "status": "untested", "operation_id": "op-orders"},
    ]


def _client(run_env, monkeypatch, *, role=UserRole.VIEWER, org=7, authenticated=True):
    from app.api.deps import get_current_user, get_db
    from app.api.routes import agent as agent_routes
    from app.api.routes import agent_run_insights, agent_runs

    user = SimpleNamespace(id=2, organization_id=org, is_superuser=False, role=role,
                           email="v@x.test", username="v", is_active=True)
    monkeypatch.setattr(agent_routes, "_resolve_agent_organization_id", lambda u, db: org)
    app = FastAPI()
    app.include_router(agent_runs.router)
    app.include_router(agent_run_insights.router)

    def db_dep():
        db = run_env.factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    if authenticated:
        app.dependency_overrides[get_current_user] = lambda: user
    return TestClient(app)


# ---------------------------------------------------------------- HTML report


def test_html_report_escapes_findings_and_is_self_contained(n3_env, monkeypatch):
    client = _client(n3_env, monkeypatch)
    r = client.get("/agent/sessions/sess-a/report", params={"format": "html"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/html")
    # Always an attachment, never rendered in the app origin; strict CSP header.
    assert r.headers["content-disposition"] == 'attachment; filename="run-report-sess-a.html"'
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "sandbox" in csp and "script-src" not in csp
    assert r.headers["x-content-type-options"] == "nosniff"
    doc = r.text
    assert doc.startswith("<!DOCTYPE html>")
    # Untrusted text is escaped: no tag or attribute from a finding survives.
    assert "<script" not in doc.lower()
    assert "<img" not in doc and "<svg" not in doc and "<q " not in doc and "<b>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc
    assert "&lt;img src=x onerror=&quot;alert(2)&quot;&gt;" in doc
    assert "&lt;/pre&gt;&lt;script&gt;steal()&lt;/script&gt;" in doc
    assert "&lt;b&gt;bold&lt;/b&gt; &amp; &#x27;quoted&#x27;" in doc
    # No real tag carries an event handler (the escaped text may mention one).
    assert not re.search(r"<[a-zA-Z][^>]*\son\w+\s*=", doc)
    assert "&lt;q onerror=1&gt;" in doc
    # No external resource, link, attribute from data or script of any kind.
    assert not re.search(r"<[a-zA-Z][^>]*\s(src|href|action)\s*=", doc)
    for needle in ("<link", "<iframe", "<object", "@import", "url(", "javascript:"):
        assert needle not in doc, needle
    # The inline stylesheet is pinned by hash in the meta CSP too.
    from app.services.agent.run_report_html import STYLE, STYLE_HASH

    assert f"style-src '{STYLE_HASH}'" in doc and f"<style>{STYLE}</style>" in doc
    # Same sections as the Markdown report.
    for section in ("<h2>Outcome</h2>", "<h2>Findings</h2>", "<h2>Coverage</h2>", "<h2>Gaps</h2>"):
        assert section in doc
    audits = [kw for a, kw in n3_env.audits if a == "agent.run.report"]
    assert audits[-1]["detail"]["format"] == "html" and audits[-1]["outcome"] == "success"


def test_escape_helpers_strip_controls_and_quote():
    from app.services.agent.run_report_html import esc, esc_block

    assert esc('a\x00"b\'<c>') == "a&quot;b&#x27;&lt;c&gt;"
    assert esc_block("</pre>\x07<x>") == "<pre>&lt;/pre&gt;&lt;x&gt;</pre>"
    assert esc("x" * 400).endswith("…") and len(esc("x" * 400)) == 300


def test_report_formats_share_auth_and_org_scope(n3_env, monkeypatch):
    for fmt in ("md", "html", "pdf"):
        # Another org's run: 404 before anything is built.
        other = _client(n3_env, monkeypatch)
        assert other.get("/agent/sessions/sess-o/report", params={"format": fmt}).status_code == 404
        anon = _client(n3_env, monkeypatch, authenticated=False)
        assert anon.get("/agent/sessions/sess-a/report", params={"format": fmt}).status_code == 401
    client = _client(n3_env, monkeypatch)
    assert client.get("/agent/sessions/sess-a/report", params={"format": "docx"}).status_code == 422
    md = client.get("/agent/sessions/sess-a/report")
    assert md.status_code == 200 and md.headers["content-type"].startswith("text/markdown")


def test_pdf_report_uses_weasyprint_with_no_url_access(n3_env, monkeypatch):
    seen = {}

    class FakeHTML:
        def __init__(self, string, url_fetcher=None, **kw):
            seen["html"] = string
            seen["fetcher"] = url_fetcher

        def write_pdf(self):
            return b"%PDF-1.7 fake"

    fake = types.ModuleType("weasyprint")
    fake.HTML = FakeHTML
    monkeypatch.setitem(sys.modules, "weasyprint", fake)
    monkeypatch.setitem(sys.modules, "weasyprint.urls", None)  # older API: function fetcher
    client = _client(n3_env, monkeypatch)
    r = client.get("/agent/sessions/sess-a/report", params={"format": "pdf", "download": 1})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"] == 'attachment; filename="run-report-sess-a.pdf"'
    assert r.content == b"%PDF-1.7 fake"
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in seen["html"] and "<script" not in seen["html"]
    with pytest.raises(ValueError):
        seen["fetcher"]("file:///etc/passwd")


def test_pdf_report_unavailable_is_a_clear_503(n3_env, monkeypatch):
    monkeypatch.setitem(sys.modules, "weasyprint", None)
    client = _client(n3_env, monkeypatch)
    r = client.get("/agent/sessions/sess-a/report", params={"format": "pdf"})
    assert r.status_code == 503
    assert "WeasyPrint" in r.json()["detail"]
    failed = [kw for a, kw in n3_env.audits if a == "agent.run.report"]
    assert failed[-1].get("outcome") == "failed"


# ---------------------------------------------------------------- identity matrix


def test_identity_matrix_grid_states_and_truncation(n3_env, monkeypatch):
    client = _client(n3_env, monkeypatch)
    r = client.get("/agent/sessions/sess-a/identity-matrix")
    assert r.status_code == 200, r.text
    view = r.json()
    assert view["source"] == "snapshot"
    assert view["actors"] == ["anonymous", "alice", "bob"]
    assert [p["name"] for p in view["roster"]] == ["alice", "bob"]
    assert view["roster"][1]["status"] == "blocked" and view["roster"][1]["reason"] == "/login 401"
    ops = {op["operation_id"]: op for op in view["operations"]}
    assert set(ops) == {"op-orders", "op-profile", "op-admin", "op-export"}
    state = {(o, a): c["state"] for o, op in ops.items() for a, c in op["cells"].items()}
    assert state == {
        ("op-orders", "anonymous"): "tested_clean",
        ("op-orders", "bob"): "identity_blocked",
        ("op-profile", "anonymous"): "candidate",
        ("op-profile", "bob"): "needs_model",
        ("op-admin", "anonymous"): "no_identity_with_role",
        ("op-admin", "bob"): "skipped",
        ("op-export", "anonymous"): "open",
    }
    clean = ops["op-orders"]["cells"]["anonymous"]
    assert clean["evidence_ids"] == ["b" * 32, "a" * 32]
    assert clean["replay"]["actor_status"] == 401 and clean["baseline"] == "alice"
    assert ops["op-admin"]["cells"]["bob"]["reason"] == "route not reachable from the UI"
    assert view["counts"]["open"] == 1 and view["cell_count"] == 7
    assert view["truncation"]["dropped"] == 4 and "truncated" in view["truncation"]["note"]
    assert view["role_notes"] == ["GET /admin/users needs role admin"]


def test_identity_matrix_scope_and_empty(n3_env, monkeypatch):
    client = _client(n3_env, monkeypatch)
    assert client.get("/agent/sessions/sess-o/identity-matrix").status_code == 404
    anon = _client(n3_env, monkeypatch, authenticated=False)
    assert anon.get("/agent/sessions/sess-a/identity-matrix").status_code == 401
    from app.services.agent.identity_matrix_view import build_view

    empty = build_view(None)
    assert empty["actors"] == ["anonymous"] and empty["operations"] == [] and empty["cell_count"] == 0


def test_identity_matrix_prefers_the_live_brain(n3_env, monkeypatch):
    from app.services.agent import traffic_workbench as tw

    live = {"identity_matrix": {"identities": [{"name": "carol", "status": "active"}]},
            "coverage_cells": [_cell("op-live", "carol")]}
    monkeypatch.setattr(tw, "live_bucket",
                        lambda org, sid, manager=None: {"_engagement_brain": live}
                        if (org, sid) == (7, "sess-a") else None)
    view = _client(n3_env, monkeypatch).get("/agent/sessions/sess-a/identity-matrix").json()
    assert view["source"] == "live" and view["actors"] == ["anonymous", "carol"]
    assert view["operations"][0]["cells"]["carol"]["state"] == "open"


# ---------------------------------------------------------------- analyzers


@pytest.fixture
def traffic(n3_env, monkeypatch, tmp_path):
    from app.services.agent.evidence_store import EvidenceStore, session_namespace

    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path / "evidence"))
    store = EvidenceStore(namespace=session_namespace(7, "sess-a"), organization_id=7)
    ids = {}

    def rec(name, method, url, status=200, body="", req_body="", headers=None, elapsed=0.05):
        payload = {"request": {"method": method, "url": url, "headers": headers or {}, "body": req_body},
                   "response": {"status": status, "headers": {"Content-Type": "application/json"},
                                "body": body, "length": len(body), "elapsed_s": elapsed}}
        ids[name] = store.record("http_exchange", payload, target=url, identity="anonymous")

    rec("orders", "GET", "https://app.example.com/api/orders/42", body='{"id": 42}')
    rec("chat", "POST", "https://app.example.com/v1/chat/completions",
        req_body='{"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}',
        body='{"choices": [{"message": {"role": "assistant", "content": "hello"}}]}')
    rec("b1", "GET", "https://app.example.com/search?q=zq81k", body="<p>no results</p>")
    rec("b2", "GET", "https://app.example.com/search?q=zq81k", body="<p>no results</p>")
    rec("p1", "GET", "https://app.example.com/search?q=zq81k%3Cx%3E", body="<p>zq81k<x> results</p>")
    store.index()  # make sure the index file exists on disk
    return SimpleNamespace(env=n3_env, ids=ids)


def test_analyzers_run_over_recorded_traffic(traffic, monkeypatch):
    client = _client(traffic.env, monkeypatch)
    surface = client.get("/agent/sessions/sess-a/analyzers/traffic_surface",
                         params={"host": "app.example.com"})
    assert surface.status_code == 200, surface.text
    result = surface.json()["result"]
    assert result["ok"] is True and result["route_count"] >= 3
    ai = client.get("/agent/sessions/sess-a/analyzers/ai_surface", params={"host": "app.example.com"})
    assert ai.status_code == 200 and ai.json()["result"]["ok"] is True
    assert "llm_chat" in ai.json()["result"]["categories"]
    flow = client.get("/agent/sessions/sess-a/analyzers/object_flow", params={"host": "app.example.com"})
    assert flow.status_code == 200 and flow.json()["result"]["ok"] is True
    ids = traffic.ids
    diff = client.get("/agent/sessions/sess-a/analyzers/blind_diff", params={
        "baseline_ids": f"{ids['b1']},{ids['b2']}", "probe_ids": [ids["p1"]], "canary": "zq81k<x>"})
    assert diff.status_code == 200, diff.text
    assert diff.json()["result"]["ok"] is True
    hits = diff.json()["result"]["reflection"]["hits"]
    assert hits and hits[0]["exchange_id"] == ids["p1"]


def test_analyzer_input_validation_and_scope(traffic, monkeypatch):
    client = _client(traffic.env, monkeypatch)
    assert client.get("/agent/sessions/sess-a/analyzers/nope", params={"host": "a"}).status_code == 404
    assert client.get("/agent/sessions/sess-a/analyzers/traffic_surface").status_code == 422
    bad = client.get("/agent/sessions/sess-a/analyzers/blind_diff", params={"baseline_ids": "../etc"})
    assert bad.status_code == 422
    many = ",".join(f"{i:032x}" for i in range(11))
    assert client.get("/agent/sessions/sess-a/analyzers/blind_diff",
                      params={"probe_ids": many}).status_code == 422
    assert client.get("/agent/sessions/sess-o/analyzers/traffic_surface",
                      params={"host": "o.example.net"}).status_code == 404
    anon = _client(traffic.env, monkeypatch, authenticated=False)
    assert anon.get("/agent/sessions/sess-a/analyzers/traffic_surface",
                    params={"host": "app.example.com"}).status_code == 401


def test_analyzer_without_recorded_traffic(n3_env, monkeypatch):
    monkeypatch.delenv("AEGIS_EVIDENCE_DIR", raising=False)
    client = _client(n3_env, monkeypatch)
    r = client.get("/agent/sessions/sess-a/analyzers/traffic_surface", params={"host": "app.example.com"})
    assert r.status_code == 200 and r.json()["result"]["ok"] is False


def test_pdf_fetcher_allows_no_protocol_with_current_weasyprint(monkeypatch):
    from app.services.agent import run_report_html

    made = {}

    class URLFetcher:
        def __init__(self, **kw):
            made.update(kw)

    urls = types.ModuleType("weasyprint.urls")
    urls.URLFetcher = URLFetcher
    monkeypatch.setitem(sys.modules, "weasyprint", types.ModuleType("weasyprint"))
    monkeypatch.setitem(sys.modules, "weasyprint.urls", urls)
    assert isinstance(run_report_html._refusing_fetcher(), URLFetcher)
    assert made == {"allowed_protocols": ()}
