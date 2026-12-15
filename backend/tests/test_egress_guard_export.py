"""Egress-guard overlay export and MCP container profiles (P12: T39, P22)."""

import socket
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.models.sandbox_control import McpContainerProfile
from app.models.user import UserRole
from app.services.agent import egress_guard_export as guard
from app.services.agent import egress_ledger, mcp_containers


def fake_resolver(host, _port, type=None):  # noqa: A002 - getaddrinfo signature
    table = {"app.example.com": ["93.184.216.34", "2606:2800:220:1::1"],
             "internal.example.com": ["10.0.0.4"]}
    if host not in table:
        raise socket.gaierror("nope")
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in table[host]]


def test_resolve_keeps_public_addresses_and_reports_the_rest():
    out = guard.resolve(["app.example.com", "internal.example.com", "gone.example.com",
                         "*.example.com", "203.0.113.9"], resolver=fake_resolver)
    assert out["hosts"]["app.example.com"] == ["93.184.216.34", "2606:2800:220:1::1"]
    assert "203.0.113.9" not in out["hosts"]  # TEST-NET is reserved, not public
    reasons = {u["host"]: u["reason"] for u in out["unresolved"]}
    assert "non-public" in reasons["internal.example.com"]
    assert "DNS" in reasons["gone.example.com"] and "wildcard" in reasons["*.example.com"]
    lab = guard.resolve(["internal.example.com"], allow_private=True, resolver=fake_resolver)
    assert lab["hosts"]["internal.example.com"] == ["10.0.0.4"]


def test_nft_and_ipset_scripts():
    allowlist = guard.resolve(["app.example.com"], resolver=fake_resolver)
    nft = guard.nft_script(allowlist, source_cidr="172.30.250.7/24")
    assert "table inet prowl_egress {" in nft and "172.30.250.0/24" in nft
    assert "elements = { 93.184.216.34 }" in nft and "2606:2800:220:1::1" in nft
    assert nft.rstrip().endswith("}") and "log prefix \"PROWL-EGRESS-DENY \" counter name denied drop" in nft
    assert "accept" in guard.nft_script(allowlist, mode="log").splitlines()[-3]
    ipset = guard.ipset_script(allowlist)
    assert "ipset add prowl_allow-new 93.184.216.34 -exist" in ipset
    assert "-j REJECT" in ipset and "DOCKER-USER" in ipset and "2606" not in ipset


def test_collect_scope_from_session_and_org():
    egress_ledger.reset()
    egress_ledger.note_allowlist("s1", ["a.example.com"])
    egress_ledger.record_denial("s1", "x.test", reason="r", source="scope_guard", organization_id=7)
    egress_ledger.note_allowlist("s2", ["b.example.com"])
    egress_ledger.record_denial("s2", "x.test", reason="r", source="scope_guard", organization_id=8)
    assert guard.collect_scope(7, "s1") == ["a.example.com"]
    assert guard.collect_scope(7) == ["a.example.com"]
    assert guard.collect_scope(7, None, ["Extra.example.com."]) == ["a.example.com", "extra.example.com"]
    egress_ledger.reset()


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    McpContainerProfile.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    import app.services.platform_audit as platform_audit
    from app.services import mcp_registry

    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append(action))
    monkeypatch.setattr(mcp_registry, "_session", factory)
    return SimpleNamespace(factory=factory, audits=audits)


def test_egress_guard_route_formats(env, monkeypatch):
    from app.api.deps import get_db, require_admin
    from app.api.routes import sandbox_control

    admin = SimpleNamespace(id=1, email="a@example.test", username="a", organization_id=7,
                            is_superuser=False, role=UserRole.ADMIN)
    monkeypatch.setattr(guard, "resolve", lambda hosts, allow_private=False: {
        "hosts": {h: ["93.184.216.34"] for h in hosts}, "unresolved": [], "generated_at": "t"})
    app = FastAPI()
    app.include_router(sandbox_control.router)
    app.dependency_overrides[require_admin] = lambda: admin
    app.dependency_overrides[get_db] = lambda: None
    client = TestClient(app)
    body = client.get("/admin/sandbox/egress-guard", params={"extra_hosts": "app.example.com"}).json()
    assert body["hosts"] == {"app.example.com": ["93.184.216.34"]} and body["organization_id"] == 7
    nft = client.get("/admin/sandbox/egress-guard", params={"extra_hosts": "app.example.com",
                                                            "format": "nft"})
    assert nft.headers["content-type"].startswith("text/plain") and "prowl_egress" in nft.text
    assert client.get("/admin/sandbox/egress-guard", params={"source_cidr": "nope"}).status_code == 422
    assert env.audits.count("sandbox.egress_guard.export") == 2


def test_profile_validation():
    clean = mcp_containers.validate("Semgrep", "ghcr.io/acme/semgrep-mcp:1.2", ["semgrep-mcp", "--stdio"],
                                    512, ["*", "web"])
    assert clean["name"] == "semgrep" and clean["memory_mb"] == 512
    for bad in (("bad name", "img", [], 256, []), ("ok", "img;rm -rf", [], 256, []),
                ("ok", "img", "not-a-list", 256, []), ("ok", "img", [], 99999, []),
                ("ok", "img", [], 256, ["Bad Specialist"])):
        with pytest.raises(mcp_containers.ProfileError):
            mcp_containers.validate(*bad)


def test_profile_routes_and_registry_rows(env, monkeypatch):
    from app.api.deps import get_db, require_admin
    from app.api.routes import sandbox_control
    from app.services import mcp_registry
    from app.services.agent.tools import current_session_id

    admin = SimpleNamespace(id=1, email="a@example.test", username="a", organization_id=7,
                            is_superuser=False, role=UserRole.ADMIN)
    app = FastAPI()
    app.include_router(sandbox_control.router)

    def db_dep():
        db = env.factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[require_admin] = lambda: admin
    app.dependency_overrides[get_db] = db_dep
    client = TestClient(app)
    created = client.post("/admin/sandbox/mcp-profiles", json={
        "name": "semgrep", "image": "mcp/semgrep:1", "command": ["semgrep-mcp"], "memory_mb": 300,
        "allowed_specialists": ["web"]})
    assert created.status_code == 201 and created.json()["server_name"] == "ctr-semgrep"
    assert client.post("/admin/sandbox/mcp-profiles", json={"name": "semgrep", "image": "x"}).status_code == 409
    assert client.post("/admin/sandbox/mcp-profiles", json={"name": "x y", "image": "x"}).status_code == 422
    pid = created.json()["id"]
    assert client.put(f"/admin/sandbox/mcp-profiles/{pid}", json={
        "name": "semgrep", "image": "mcp/semgrep:2", "memory_mb": 256}).json()["image"] == "mcp/semgrep:2"
    assert len(client.get("/admin/sandbox/mcp-profiles").json()["profiles"]) == 1

    # Registry rows appear only with the flag on and a session in context.
    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_URL", "http://probe-egress:9000")
    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "r" * 30)
    token = current_session_id.set("sess-mcp")
    try:
        assert mcp_containers.session_rows(7) == []
        monkeypatch.setattr(settings, "AGENT_MCP_CONTAINERS", True)
        rows = mcp_containers.session_rows(7)
        assert len(rows) == 1 and rows[0].name == "ctr-semgrep"
        assert rows[0].url.startswith("http://probe-egress:9000/mcp/s-") and rows[0].url.endswith("/semgrep")
        assert mcp_registry.headers_of(rows[0]) == {"Authorization": "Bearer " + "r" * 30}
        assert mcp_containers.session_rows(8) == []
        started = []

        def post(payload):
            started.append(payload)
            return 200, {"ok": True}

        mcp_containers.ensure_started(rows[0], post=post)
        assert started[0]["profile"]["image"] == "mcp/semgrep:2"
        with pytest.raises(RuntimeError):
            mcp_containers.ensure_started(rows[0], post=lambda p: (409, {"error": "needs docker"}))
    finally:
        current_session_id.reset(token)
    assert client.delete(f"/admin/sandbox/mcp-profiles/{pid}").status_code == 204
    assert "sandbox.mcp_profile.delete" in env.audits
