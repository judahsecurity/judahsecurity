"""Egress card: per-session denials ring, allowlist, retry note (P12, T38)."""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import settings
from app.models.user import UserRole
from app.services.agent import egress_ledger
from app.services.agent.tools import current_organization_id, current_session_id


@pytest.fixture(autouse=True)
def clean():
    egress_ledger.reset()
    yield
    egress_ledger.reset()


def _sandbox_result():
    return {
        "egress": [
            {"method": "CONNECT", "host": "api.example.com", "port": 443, "allowed": True},
            {"method": "CONNECT", "host": "evil.test", "port": 443, "allowed": False,
             "reason": "host not in scope"},
            {"method": "GET", "host": "cdn.other.test", "port": 80, "allowed": False,
             "reason": "host not in scope"},
        ],
        "tcp": {"destinations": [
            {"host": "db.example.com", "port": 5432, "allowed": True, "count": 3, "reason": "open"},
            {"host": "10.0.0.5", "port": 22, "allowed": False, "count": 2, "reason": "host not in scope"},
        ]},
        "udp": {"destinations": [{"host": "ns.other.test", "port": 53, "allowed": False, "count": 1,
                                  "reason": "host not in scope"}]},
    }


def test_ingest_snapshot_and_counts():
    egress_ledger.ingest_sandbox_result("s1", _sandbox_result(), ["example.com"])
    snap = egress_ledger.snapshot("s1")
    assert snap["allowlist"] == ["example.com"]
    hosts = {h["host"]: h for h in snap["hosts"]}
    assert hosts["db.example.com"]["allowed"] == 3 and hosts["api.example.com"]["allowed"] == 1
    assert hosts["evil.test"]["denied"] == 1 and hosts["10.0.0.5"]["denied"] == 1
    assert {d["source"] for d in snap["denials"]} == {"sandbox_http", "sandbox_tcp", "sandbox_udp"}
    assert snap["denials"][0]["host"] == "ns.other.test"  # newest first
    assert snap["totals"]["denied"] == 4 and snap["totals"]["allowed"] == 4
    assert not any(d["approved_now"] for d in snap["denials"])


def test_ring_is_bounded_and_sessions_lru(monkeypatch):
    monkeypatch.setattr(egress_ledger, "MAX_SESSIONS", 3)
    for i in range(egress_ledger.MAX_DENIALS + 50):
        egress_ledger.record_denial("s1", f"h{i}.test", reason="x", source="scope_guard")
    assert len(egress_ledger.snapshot("s1")["denials"]) == egress_ledger.MAX_DENIALS
    for sid in ("s2", "s3", "s4"):
        egress_ledger.record_denial(sid, "a.test", reason="x", source="scope_guard")
    assert egress_ledger.snapshot("s1")["denials"] == []  # evicted


def test_agent_note_names_new_denials_once_and_retries_newly_approved_hosts():
    egress_ledger.ingest_sandbox_result("s1", _sandbox_result(), ["example.com"])
    first = egress_ledger.agent_note("s1")
    assert "evil.test" in first and "do not retry" in first
    assert egress_ledger.agent_note("s1") == ""  # nothing new
    # The operator approves evil.test: the next note says to retry it, once.
    egress_ledger.note_allowlist("s1", ["example.com", "evil.test"])
    second = egress_ledger.agent_note("s1")
    assert "retry" in second and "evil.test" in second and "cdn.other.test" not in second
    assert egress_ledger.agent_note("s1") == ""
    # Refused again later: noted again.
    egress_ledger.record_denial("s1", "evil.test", reason="DNS resolution failed", source="sandbox_http")
    assert "evil.test" in egress_ledger.agent_note("s1")


def test_wildcard_and_subdomain_coverage():
    assert egress_ledger.covered("a.example.com", ["example.com"])
    assert egress_ledger.covered("a.example.com", ["*.example.com"])
    assert not egress_ledger.covered("example.com", ["*.example.com"])
    assert not egress_ledger.covered("badexample.com", ["example.com"])


def test_in_process_scope_refusals_are_recorded():
    from app.services.agent.assessment_scope import assert_url_in_scope, register_scope

    manager = SimpleNamespace(_assessment_scope=set(), _fallback_target="")
    token = current_session_id.set("s-scope")
    try:
        register_scope(manager, "https://app.example.com")
        with pytest.raises(ValueError):
            assert_url_in_scope(manager, "https://evil.test/x")
        assert_url_in_scope(manager, "https://app.example.com/ok")
    finally:
        current_session_id.reset(token)
    snap = egress_ledger.snapshot("s-scope")
    assert "app.example.com" in snap["allowlist"]
    assert snap["denials"][0]["host"] == "evil.test" and snap["denials"][0]["source"] == "scope_guard"


def test_sandbox_results_feed_the_ledger_and_carry_the_note(monkeypatch):
    from app.services.agent import custom_probe

    async def fake_once(job, hosts, timeout, **_kw):
        return {"ok": True, "requests_sent": 1, **_sandbox_result()}

    monkeypatch.setattr(custom_probe, "_post_to_relay_once", fake_once)
    s_tok, o_tok = current_session_id.set("s-sbx"), current_organization_id.set(None)
    try:
        out = asyncio.run(custom_probe._post_to_relay({"command": "id"}, ["example.com"], 10))
    finally:
        current_session_id.reset(s_tok)
        current_organization_id.reset(o_tok)
    assert "evil.test" in out["egress_note"]
    assert egress_ledger.snapshot("s-sbx")["totals"]["denied"] == 4
    monkeypatch.setattr(settings, "AGENT_EGRESS_DENIAL_NOTES", False)
    egress_ledger.record_denial("s-sbx", "new.test", reason="x", source="scope_guard")
    s_tok = current_session_id.set("s-sbx")
    try:
        out = asyncio.run(custom_probe._post_to_relay({"command": "id"}, ["example.com"], 10))
    finally:
        current_session_id.reset(s_tok)
    assert "egress_note" not in out


def test_session_egress_route(monkeypatch):
    from app.api.deps import get_db, require_viewer
    from app.api.routes import sandbox_control

    user = SimpleNamespace(id=1, email="v@example.test", username="v", organization_id=7,
                           is_superuser=False, role=UserRole.VIEWER)
    monkeypatch.setattr(sandbox_control, "_session_org", lambda db, u, sid: 7)
    app = FastAPI()
    app.include_router(sandbox_control.router)
    app.dependency_overrides[get_db] = lambda: None
    app.dependency_overrides[require_viewer] = lambda: user
    client = TestClient(app)
    egress_ledger.record_denial("s-r", "evil.test", reason="host not in scope", source="scope_guard",
                                organization_id=7)
    egress_ledger.note_allowlist("s-r", ["example.com"])
    body = client.get("/agent/sessions/s-r/egress").json()
    assert body["allowlist"] == ["example.com"] and body["denials"][0]["host"] == "evil.test"
    assert "evil.test" in body["agent_note_preview"]
    # Preview does not consume the note.
    assert "evil.test" in egress_ledger.agent_note("s-r")
    # A ledger owned by another org is hidden.
    egress_ledger.record_denial("s-x", "a.test", reason="x", source="scope_guard", organization_id=8)
    assert client.get("/agent/sessions/s-x/egress").status_code == 404
