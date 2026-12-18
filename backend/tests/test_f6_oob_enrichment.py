"""f6: OOB server pin (T47), SSRF verification URL, integration settings API, and
enrichment of agent-inserted assets (P41). No real network or interactsh-client."""

from __future__ import annotations

from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.core.config import settings
from app.db.database import Base
from app.models.asset import Asset, AssetType
from app.models.asset_scope_rule import AgentIntegrationSettings, AssetScopeRule
from app.models.organization import Organization
from app.models.scan import Scan
from app.models.user import UserRole
from app.services.agent import asset_enrichment, integration_settings as isettings

ORG = 1


@pytest.fixture(autouse=True)
def _no_context_org():
    # Other tests may leave an organization in the tool context; start clean.
    from app.services.agent.tools import current_organization_id

    token = current_organization_id.set(None)
    yield
    current_organization_id.reset(token)


@pytest.fixture
def world(monkeypatch):
    import app.db.database as database
    from app.services import platform_audit

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False)
    with factory() as db:
        db.add(Organization(id=ORG, name="Acme"))
        db.add(Organization(id=2, name="Other"))
        db.commit()
    monkeypatch.setattr(database, "SessionLocal", factory)
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    isettings.invalidate()
    yield SimpleNamespace(factory=factory, audits=audits)
    isettings.invalidate()
    engine.dispose()


def _save(world, org=ORG, **data):
    with world.factory() as db:
        return isettings.save(db, org, data, by="admin@example.com")


# --- validation ---------------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("OAST.Example.com", "oast.example.com"),
    ("https://oast.example.com/", "https://oast.example.com"),
    ("oast.example.com:8443", "oast.example.com:8443"),
    ("", ""),
])
def test_normalize_oob_server(raw, expected):
    assert isettings.normalize_oob_server(raw) == expected


@pytest.mark.parametrize("raw", [
    "a.example.com,b.example.com", "https://u:p@oast.example.com", "ftp://oast.example.com",
    "https://oast.example.com/path", "oast", "oast example.com", "https://oast.example.com:99999",
])
def test_normalize_oob_server_refuses(raw):
    with pytest.raises(ValueError):
        isettings.normalize_oob_server(raw)


def test_same_server_ignores_scheme_and_case():
    assert isettings.same_server("https://OAST.example.com/", "oast.example.com")
    assert not isettings.same_server("oast.example.com", "oast.example.org")


@pytest.mark.parametrize("raw,ok", [
    ("https://ssrf.example.com/hit?id=1", True), ("http://203.0.113.5:8080/x", True),
    ("", True), ("https://u:p@ssrf.example.com/", False), ("https://ssrf.example.com/#f", False),
    ("javascript:alert(1)", False), ("https://ssrf .example.com/", False),
    ("https://ssrf.example.com/​", False), ("https://" + "a" * 2050 + ".com", False),
    ("//ssrf.example.com/", False),
])
def test_validate_ssrf_url(raw, ok):
    if ok:
        assert isettings.validate_ssrf_url(raw) == raw
    else:
        with pytest.raises(ValueError):
            isettings.validate_ssrf_url(raw)


# --- storage and pin ------------------------------------------------------------------

def test_token_is_encrypted_and_masked(world):
    token = "oob-" + "t" * 20
    out = _save(world, oob_server="oast.example.com", oob_token=token)
    assert out["oob_pinned"] and out["has_oob_token"] and token not in str(out)
    with world.factory() as db:
        row = db.query(AgentIntegrationSettings).one()
        assert row.oob_token_encrypted and token not in row.oob_token_encrypted
    # Masked value sent back keeps the stored token.
    _save(world, oob_token=out["oob_token"])
    assert isettings.load(ORG)["oob_token"] == token
    with pytest.raises(ValueError):
        _save(world, oob_server="", oob_token=token)  # a token needs a server


def test_apply_pin(world):
    assert isettings.apply_oob_pin("any.example.com", "t", organization_id=ORG) == (
        "any.example.com", "t")  # nothing pinned
    _save(world, oob_server="oast.example.com", oob_token="pinned-token-123")
    assert isettings.apply_oob_pin(None, None, organization_id=ORG) == (
        "oast.example.com", "pinned-token-123")
    assert isettings.apply_oob_pin("https://oast.example.com", "pinned-token-123",
                                   organization_id=ORG)[0] == "oast.example.com"
    with pytest.raises(isettings.OobPinViolation):
        isettings.apply_oob_pin("oast.attacker.example", None, organization_id=ORG)
    with pytest.raises(isettings.OobPinViolation):
        isettings.apply_oob_pin(None, "other-token", organization_id=ORG)
    # No organization in context: untouched (scanner workers).
    assert isettings.apply_oob_pin("x.example.com", None) == ("x.example.com", None)


def test_apply_pin_fails_closed(monkeypatch):
    def broken(_org):
        raise RuntimeError("db down")

    monkeypatch.setattr(isettings, "load", broken)
    with pytest.raises(isettings.OobPinUnavailable):
        isettings.apply_oob_pin(None, None, organization_id=ORG)


def test_interactsh_register_uses_and_enforces_pin(world, monkeypatch):
    from app.services import interactsh_service
    from app.services.agent.tools import current_organization_id

    calls = []
    monkeypatch.setattr(interactsh_service, "_rpc_enabled", lambda: True)
    monkeypatch.setattr(interactsh_service, "_rpc_call",
                        lambda op, **kw: calls.append((op, kw)) or {"success": True})
    _save(world, oob_server="oast.example.com", oob_token="pinned-token-123")
    token = current_organization_id.set(ORG)
    try:
        assert interactsh_service.register()["success"]
        # q2: the RPC carries the owner; outside an agent session it is unbound.
        assert calls[-1] == ("register", {"server": "oast.example.com", "token": "pinned-token-123",
                                          "owner": ""})
        refused = interactsh_service.register("oast.attacker.example")
        assert not refused["success"] and "pins" in refused["error"]
        refused = interactsh_service.ensure_session(None, "other")
        assert not refused["success"]
        assert len(calls) == 1
        context = isettings.agent_oob_context()
        assert context["oob_server"] == "oast.example.com" and "pinned-token" not in str(context)
    finally:
        current_organization_id.reset(token)
    # Another org without a pin is unaffected.
    token = current_organization_id.set(2)
    try:
        assert interactsh_service.register("free.example.com")["success"]
        assert calls[-1][1]["server"] == "free.example.com"
    finally:
        current_organization_id.reset(token)


def test_ensure_session_does_not_reuse_default_server_session(monkeypatch):
    from app.services import interactsh_service

    proc = SimpleNamespace(poll=lambda: None)
    session = interactsh_service._Session(sid="s", proc=proc, output_file="", session_file=None,
                                          metadata_file=None, server=None)
    session.payload_domain = "abc.oast.fun"
    monkeypatch.setattr(interactsh_service, "_rpc_enabled", lambda: False)
    monkeypatch.setattr(interactsh_service, "_SESSIONS", {"s": session})
    monkeypatch.setattr(interactsh_service, "_reap_locked", lambda: None)
    registered = []
    monkeypatch.setattr(interactsh_service, "register",
                        lambda server=None, token=None, owner=None: registered.append(server) or {"success": True})
    interactsh_service.ensure_session("oast.example.com")
    assert registered == ["oast.example.com"]


# --- API ----------------------------------------------------------------------------

def _client(world, role=UserRole.ADMIN, org=ORG):
    from app.api.deps import get_current_active_user, get_current_user
    from app.api.routes import agent_integrations
    from app.db.database import get_db

    app = FastAPI()
    app.include_router(agent_integrations.router)

    def test_db():
        with world.factory() as db:
            yield db

    user = SimpleNamespace(id=3, organization_id=org, role=role, is_superuser=False,
                           email="admin@example.com", username="admin")
    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_current_active_user] = lambda: user
    return TestClient(app)


def test_settings_api(world):
    client = _client(world)
    assert client.get("/agent/integrations").json()["oob_pinned"] is False
    token = "secret-" + "x" * 16
    saved = client.put("/agent/integrations", json={
        "oob_server": "oast.example.com", "oob_token": token,
        "ssrf_verification_url": "https://ssrf.example.com/hit", "asset_enrichment": "off"})
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["oob_pinned"] and token not in saved.text and body["asset_enrichment"] == "off"
    assert client.put("/agent/integrations",
                      json={"ssrf_verification_url": "https://u:p@x.example.com"}).status_code == 422
    assert client.put("/agent/integrations", json={"oob_server": "a,b"}).status_code == 422
    audit = [kw for a, kw in world.audits if a == "agent.integrations.update"][0]
    assert audit["detail"]["oob_token"] == "changed" and token not in str(audit)
    assert _client(world, org=2).get("/agent/integrations").json()["oob_pinned"] is False
    viewer = _client(world, role=UserRole.VIEWER)
    assert viewer.get("/agent/integrations").status_code == 200
    assert viewer.put("/agent/integrations", json={"asset_enrichment": "on"}).status_code == 403


def test_oob_test_route_registers_polls_and_stops(world, monkeypatch):
    from app.services import interactsh_service

    seen = {}
    monkeypatch.setattr(interactsh_service, "register", lambda server=None, token=None: seen.update(
        server=server, token=token) or {"success": True, "session_id": "s1",
                                        "payload_domain": "abc.oast.example.com"})
    monkeypatch.setattr(interactsh_service, "poll",
                        lambda sid, only_new=True: {"success": True, "interactions": []})
    monkeypatch.setattr(interactsh_service, "stop", lambda sid: seen.update(stopped=sid) or {})
    _save(world, oob_server="oast.example.com", oob_token="pinned-token-123")
    out = _client(world).post("/agent/integrations/oob/test").json()
    assert out["ok"] and out["pinned"] and out["payload_domain"] == "abc.oast.example.com"
    assert seen == {"server": "oast.example.com", "token": "pinned-token-123", "stopped": "s1"}
    assert any(a == "agent.integrations.oob_test" for a, _ in world.audits)
    monkeypatch.setattr(interactsh_service, "register",
                        lambda server=None, token=None: {"success": False, "error": "nope"})
    failed = _client(world).post("/agent/integrations/oob/test").json()
    assert failed["ok"] is False and failed["error"] == "nope"


# --- enrichment -----------------------------------------------------------------------

def _asset(world, value="app.example.test", org=ORG, in_scope=True):
    with world.factory() as db:
        row = Asset(name=value, value=value, asset_type=AssetType.SUBDOMAIN, organization_id=org,
                    in_scope=in_scope)
        db.add(row)
        db.commit()
        return row.id


def test_enrichment_off_by_default(world):
    aid = _asset(world)
    assert asset_enrichment.enqueue(ORG, aid, "app.example.test")["queued"] is False
    with world.factory() as db:
        assert db.query(Scan).count() == 0


@pytest.fixture
def enrich_on(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_ASSET_ENRICHMENT", True)
    monkeypatch.setattr(settings, "AGENT_ASSET_ENRICHMENT_PER_HOUR", 2)
    from app.api.routes import scans

    monkeypatch.setattr(scans, "send_scan_to_sqs", lambda scan: False)


def test_enrichment_queues_dedupes_and_rate_limits(world, enrich_on):
    a1, a2, a3 = (_asset(world, v) for v in ("a.example.test", "b.example.test", "c.example.test"))
    now = datetime(2026, 12, 1, 12, 0, 0)
    first = asset_enrichment.enqueue(ORG, a1, "a.example.test", session_id="s1", now=now)
    assert first["queued"] and first["jobs"] == ["dns_resolution", "http_probe"]
    again = asset_enrichment.enqueue(ORG, a1, "a.example.test", now=now + timedelta(minutes=5))
    assert again["queued"] is False and "already" in again["reason"]
    assert asset_enrichment.enqueue(ORG, a2, "b.example.test", now=now)["queued"]
    limited = asset_enrichment.enqueue(ORG, a3, "c.example.test", now=now)
    assert limited["queued"] is False and "limit" in limited["reason"]
    with world.factory() as db:
        scans = db.query(Scan).all()
        assert len(scans) == 4 and {s.targets[0] for s in scans} == {"a.example.test", "b.example.test"}
        assert all(s.started_by == asset_enrichment.STARTED_BY for s in scans)
        assert db.get(Asset, a1).metadata_["enrichment"]["session_id"] == "s1"
    # A day later the first host may be queued again.
    later = asset_enrichment.enqueue(ORG, a1, "a.example.test", now=now + timedelta(hours=25))
    assert later["queued"]


def test_enrichment_gates(world, enrich_on):
    ip = _asset(world, "203.0.113.7")
    assert asset_enrichment.enqueue(ORG, ip, "203.0.113.7")["jobs"] == ["http_probe"]
    out_of_scope = _asset(world, "x.example.test", in_scope=False)
    assert asset_enrichment.enqueue(ORG, out_of_scope, "x.example.test")["queued"] is False
    blocked = _asset(world, "blocked.example.test")
    with world.factory() as db:
        db.add(AssetScopeRule(organization_id=ORG, action="block", kind="exact_host",
                              pattern="blocked.example.test", enabled=True))
        db.commit()
    assert asset_enrichment.enqueue(ORG, blocked, "blocked.example.test")["queued"] is False
    other_org = _asset(world, "y.example.test", org=2)
    assert asset_enrichment.enqueue(ORG, other_org, "y.example.test")["reason"] == "asset not found"
    _save(world, asset_enrichment="off")
    fresh = _asset(world, "z.example.test")
    assert asset_enrichment.enqueue(ORG, fresh, "z.example.test")["reason"] == "enrichment is off"


def test_enrichment_setting_unreadable_means_off(enrich_on, monkeypatch):
    monkeypatch.setattr(isettings, "load", lambda org: (_ for _ in ()).throw(RuntimeError("x")))
    assert isettings.enrichment_enabled(ORG) is False
