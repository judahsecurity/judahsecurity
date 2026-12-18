"""f6: asset block/allow rules, agent add_asset scope checks, ingest paths, routes."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401 - every mapper
import app.models.agent_engine_memory  # noqa: F401
from app.db.database import Base
from app.models.agent_note import AgentNote
from app.models.asset import Asset, AssetType
from app.models.asset_scope_rule import AssetScopeRule
from app.models.organization import Organization
from app.models.project_settings import MODULE_RULES_OF_ENGAGEMENT, ProjectSettings
from app.models.user import UserRole
from app.services import asset_scope_rules as rules_svc
from app.services.agent import agent_assets
from app.services.asset_scope_rules import AssetRulesUnavailable, compile_rows, validate_rule

ORG = 1


# --- rule validation and matching -------------------------------------------------

@pytest.mark.parametrize("action,kind,pattern,expected", [
    ("block", "domain_suffix", "*.Example.COM.", "example.com"),
    ("block", "domain_suffix", ".example.com", "example.com"),
    ("allow", "exact_host", "API.example.com", "api.example.com"),
    ("block", "exact_host", "2001:db8::1", "2001:db8::1"),
    ("block", "cidr", "10.1.2.3/8", "10.0.0.0/8"),
    ("block", "regex", r"^(dev|test)-", r"^(dev|test)-"),
])
def test_validate_rule_normalises(action, kind, pattern, expected):
    assert validate_rule(action, kind, pattern) == expected


@pytest.mark.parametrize("action,kind,pattern", [
    ("deny", "exact_host", "a.example.com"), ("block", "glob", "x"),
    ("block", "domain_suffix", "com"), ("block", "domain_suffix", "10.0.0.1"),
    ("block", "cidr", "not-a-net"), ("block", "exact_host", "bad host"),
    ("block", "regex", "("), ("block", "regex", "x" * 501),
    ("block", "exact_host", ""), ("block", "exact_host", "a\nb"),
])
def test_validate_rule_refuses(action, kind, pattern):
    with pytest.raises(ValueError):
        validate_rule(action, kind, pattern)


def _rules(*rows):
    return compile_rows([dict(id=i + 1, enabled=True, session_id=None, **row)
                         for i, row in enumerate(rows)])


def test_block_then_allow_semantics():
    rules = _rules({"action": "block", "kind": "domain_suffix", "pattern": "corp.example.com"},
                   {"action": "block", "kind": "cidr", "pattern": "203.0.113.0/24"},
                   {"action": "block", "kind": "regex", "pattern": r"^staging\."})
    assert not rules.allows("https://vpn.corp.example.com/x")
    assert not rules.allows("corp.example.com")
    assert rules.allows("notcorp.example.com")
    assert not rules.allows("203.0.113.9") and rules.allows("198.51.100.1")
    assert not rules.allows("staging.example.com") and rules.allows("prod.example.com")
    allow = _rules({"action": "allow", "kind": "domain_suffix", "pattern": "example.com"},
                   {"action": "block", "kind": "exact_host", "pattern": "admin.example.com"})
    assert allow.allows("api.example.com")
    assert not allow.allows("admin.example.com")  # block wins over allow
    ok, why, _ = allow.evaluate("other.org")
    assert not ok and "allow rule" in why
    disabled = compile_rows([{"id": 1, "enabled": False, "action": "block",
                              "kind": "exact_host", "pattern": "a.example.com"}])
    assert disabled.allows("a.example.com")


def test_regex_timeout_fails_closed(monkeypatch):
    from app.services.agent import safe_regex

    def boom(*_a, **_k):
        raise safe_regex.RegexTimeout("slow")

    monkeypatch.setattr(safe_regex, "search", boom)
    block = _rules({"action": "block", "kind": "regex", "pattern": "x"})
    assert not block.allows("x.example.com")
    allow = _rules({"action": "allow", "kind": "regex", "pattern": "x"})
    assert not allow.allows("x.example.com")


def test_invalid_stored_row_is_unavailable():
    with pytest.raises(AssetRulesUnavailable):
        compile_rows([{"id": 9, "enabled": True, "action": "block", "kind": "cidr",
                       "pattern": "garbage"}])


def test_load_rules_fails_closed_on_db_error():
    class Broken:
        def query(self, *_a, **_k):
            raise RuntimeError("db down")

    with pytest.raises(AssetRulesUnavailable):
        rules_svc.load_rules(Broken(), ORG)


# --- database world ---------------------------------------------------------------

@pytest.fixture
def world(monkeypatch):
    import app.db.database as database
    from app.services import platform_audit
    from app.services.agent import engine_store, tools

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False)
    with factory() as db:
        db.add(Organization(id=ORG, name="Acme"))
        db.add(Organization(id=2, name="Other"))
        db.add(Asset(name="example.test", value="example.test", asset_type=AssetType.DOMAIN,
                     organization_id=ORG, in_scope=True))
        db.commit()
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(tools, "SessionLocal", factory)
    monkeypatch.setattr(engine_store, "_session", factory)
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    from app.services.agent import integration_settings

    integration_settings.invalidate()
    yield SimpleNamespace(factory=factory, audits=audits)
    engine.dispose()


def _add_rule(world, **row):
    with world.factory() as db:
        rule = AssetScopeRule(organization_id=row.pop("org", ORG), enabled=True, **row)
        db.add(rule)
        db.commit()
        return rule.id


def _roe(world, **cfg):
    with world.factory() as db:
        ProjectSettings.set_config(db, ORG, MODULE_RULES_OF_ENGAGEMENT,
                                   {"enabled": True, "document_text": "roe", **cfg})
        db.commit()


# --- classification ---------------------------------------------------------------

def test_classify_decisions(world):
    _add_rule(world, action="block", kind="exact_host", pattern="blocked.example.test")
    with world.factory() as db:
        c = lambda v, hosts=("app.example.test",), sid="s1": agent_assets.classify(  # noqa: E731
            db, ORG, v, session_id=sid, run_hosts=hosts)
        assert c("https://app.example.test/login")["decision"] == "run_scope"
        assert c("api.app.example.test")["decision"] == "run_scope"
        assert c("other.example.test")["decision"] == "org_scope"
        assert c("blocked.example.test")["decision"] == "blocked"
        assert c("evil.invalid")["decision"] == "out_of_scope"
        assert c("")["decision"] == "out_of_scope"
        assert c("10.0.0.1", hosts=())["decision"] == "out_of_scope"
    # A run-level rule applies only to its run.
    _add_rule(world, action="block", kind="domain_suffix", pattern="app.example.test",
              session_id="s2")
    with world.factory() as db:
        assert agent_assets.classify(db, ORG, "app.example.test", session_id="s1",
                                     run_hosts=["app.example.test"])["decision"] == "run_scope"
        assert agent_assets.classify(db, ORG, "app.example.test", session_id="s2",
                                     run_hosts=["app.example.test"])["decision"] == "blocked"


def test_classify_roe_exclusion_beats_run_scope(world):
    _roe(world, scope_out=["secret.example.test"])
    with world.factory() as db:
        verdict = agent_assets.classify(db, ORG, "secret.example.test", session_id="s1",
                                        run_hosts=["secret.example.test"])
    assert verdict["decision"] == "out_of_scope" and "excluded" in verdict["reason"]


def test_classify_rules_unavailable(world, monkeypatch):
    def broken(*_a, **_k):
        raise AssetRulesUnavailable("no rules")

    monkeypatch.setattr(rules_svc, "load_rules", broken)
    with world.factory() as db:
        assert agent_assets.classify(db, ORG, "app.example.test",
                                     run_hosts=["app.example.test"])["decision"] == "rules_unavailable"


def test_in_run_scope():
    assert agent_assets.in_run_scope("a.b.example.com", ["*.example.com"])
    assert not agent_assets.in_run_scope("example.com", ["*.example.com"])
    assert agent_assets.in_run_scope("x.example.com", ["https://example.com/"])
    assert not agent_assets.in_run_scope("badexample.com", ["example.com"])
    assert agent_assets.in_run_scope("10.0.0.1", ["10.0.0.1"])
    assert not agent_assets.in_run_scope("10.0.0.1", ["0.1"])


# --- add_asset tool ---------------------------------------------------------------

class _Fake:
    from app.services.agent.tools import ASMToolsManager as _M

    _extract_hostname = _M._extract_hostname
    _resolve_asset_type = _M._resolve_asset_type
    _add_asset_gate_view = _M._add_asset_gate_view

    def __init__(self, hosts):
        self.hosts = list(hosts)

    def _run_scope_hosts(self):
        return self.hosts


def _add(fake, value, sid="s1", org=ORG, **kw):
    from app.services.agent.tools import ASMToolsManager, current_session_id, set_tenant_context

    set_tenant_context(1, org, sid)
    current_session_id.set(sid)
    return ASMToolsManager.add_asset.__wrapped__(fake, value, **kw)


def test_add_asset_in_run_scope_is_monitored(world):
    out = _add(_Fake(["app.example.test"]), "https://app.example.test/x")
    assert out.startswith("Asset added") and "monitored=yes" in out
    with world.factory() as db:
        row = db.query(Asset).filter(Asset.value == "app.example.test").one()
        assert row.is_monitored is True and row.in_scope is True
        assert "agent run s1" in (row.association_reason or "")


def test_add_asset_org_scope_is_unmonitored(world):
    out = _add(_Fake(["app.example.test"]), "mail.example.test")
    assert "monitored=no" in out
    with world.factory() as db:
        assert db.query(Asset).filter(Asset.value == "mail.example.test").one().is_monitored is False


def test_add_asset_out_of_scope_becomes_fact(world):
    out = _add(_Fake(["app.example.test"]), "evil.invalid", description="seen in JS")
    assert out.startswith("Not added") and "fact" in out
    with world.factory() as db:
        assert db.query(Asset).filter(Asset.value == "evil.invalid").count() == 0
        from app.models.agent_engine_memory import AgentFact

        fact = db.query(AgentFact).one()
        assert fact.host == "evil.invalid" and "not added" in fact.summary
    # Without a session it falls back to a note (no duplicate on repeat).
    _add(_Fake([]), "evil2.invalid", sid=None)
    _add(_Fake([]), "evil2.invalid", sid=None)
    with world.factory() as db:
        assert db.query(AgentNote).filter(AgentNote.target == "evil2.invalid").count() == 1


def test_add_asset_blocked_by_rule(world):
    _add_rule(world, action="block", kind="domain_suffix", pattern="app.example.test")
    out = _add(_Fake(["app.example.test"]), "api.app.example.test")
    assert out.startswith("Not added") and "blocked" in out
    with world.factory() as db:
        assert db.query(Asset).filter(Asset.value == "api.app.example.test").count() == 0


def test_add_asset_refuses_when_rules_unreadable(world, monkeypatch):
    def broken(*_a, **_k):
        raise AssetRulesUnavailable("x")

    monkeypatch.setattr(rules_svc, "load_rules", broken)
    out = _add(_Fake(["app.example.test"]), "app.example.test")
    assert out.startswith("Error:") and "fail closed" in out
    with world.factory() as db:
        assert db.query(Asset).filter(Asset.value == "app.example.test").count() == 0


def test_add_asset_flag_off_restores_old_behaviour(world, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_ADD_ASSET_SCOPE_CHECK", False)
    out = _add(_Fake([]), "evil.invalid")
    assert out.startswith("Asset added")


def test_gate_view_and_default_confirm_policy(world):
    from app.services.agent.confirmation_service import (
        CONFIRM_BY_DEFAULT_TOOLS, _explicit_decision, _resolve_decision,
    )
    from app.models.project_settings import default_agent_config
    from app.services.agent.tools import current_session_id, set_tenant_context

    set_tenant_context(1, ORG, "s1")
    current_session_id.set("s1")
    fake = _Fake(["app.example.test"])
    name, args = asyncio.run(fake._add_asset_gate_view({"value": "mail.example.test"}))
    assert name == agent_assets.OUT_OF_RUN_SCOPE_POLICY and args["scope_reason"]
    assert asyncio.run(fake._add_asset_gate_view({"value": "app.example.test"}))[0] == "add_asset"
    assert asyncio.run(fake._add_asset_gate_view({"value": "evil.invalid"}))[0] == "add_asset"
    assert name in CONFIRM_BY_DEFAULT_TOOLS
    policy = default_agent_config()["tool_confirmation_policy"]
    assert _resolve_decision(policy, name) == "confirm"
    assert _explicit_decision({"add_asset": "auto"}, name) is None


# --- ingest paths -------------------------------------------------------------------

def test_scan_ingest_skips_blocked_hosts(world):
    from app.services.agent import scan_ingest

    _add_rule(world, action="block", kind="exact_host", pattern="b.example.test")
    blocked = []
    out = scan_ingest.ensure_assets(ORG, ["a.example.test", "b.example.test"], {"example.test"},
                                    session_id="s1", blocked=blocked)
    assert "a.example.test" in out and "b.example.test" not in out and blocked == ["b.example.test"]


def test_scan_ingest_fails_closed(world, monkeypatch):
    from app.services.agent import scan_ingest

    monkeypatch.setattr(rules_svc, "load_rules",
                        lambda *a, **k: (_ for _ in ()).throw(AssetRulesUnavailable("x")))
    with pytest.raises(scan_ingest.IngestError):
        scan_ingest.ensure_assets(ORG, ["a.example.test"], {"example.test"})


def test_import_scope_applies_rules_for_bbot(world):
    from app.services import bbot_ingest

    _add_rule(world, action="block", kind="exact_host", pattern="www.example.test")
    lines = "\n".join(json.dumps({"type": "DNS_NAME", "data": host, "host": host,
                                  "scope_distance": 0})
                      for host in ("api.example.test", "www.example.test"))
    with world.factory() as db:
        result = bbot_ingest.import_bbot_file(db, ORG, lines)
    reasons = {o["host"]: o["reason"] for o in result["out_of_scope"]}
    assert "www.example.test" in reasons and "rule" in reasons["www.example.test"]
    with world.factory() as db:
        values = {a.value for a in db.query(Asset).all()}
    assert "api.example.test" in values and "www.example.test" not in values


def test_bbot_route_refuses_when_rules_unreadable(world, monkeypatch):
    from app.services import bbot_ingest
    from app.services.import_scope import ImportScope

    monkeypatch.setattr(ImportScope, "load",
                        classmethod(lambda cls, *a, **k: (_ for _ in ()).throw(AssetRulesUnavailable("x"))))
    with world.factory() as db:
        with pytest.raises(AssetRulesUnavailable):
            bbot_ingest.import_bbot_file(db, ORG, json.dumps({"type": "DNS_NAME"}))


def test_android_scope_uses_run_rules(world):
    from app.services.agent.android_ingest import _scope

    _add_rule(world, action="block", kind="exact_host", pattern="push.example.test",
              session_id="run-a")
    with world.factory() as db:
        assert not _scope(db, ORG, ["push.example.test"], "run-a").check("push.example.test")[0]
        assert _scope(db, ORG, ["push.example.test"], "run-b").check("push.example.test")[0]


# --- routes -----------------------------------------------------------------------

def _client(world, role=UserRole.ADMIN, org=ORG):
    from app.api.deps import get_current_active_user, get_current_user
    from app.api.routes import asset_scope_rules
    from app.db.database import get_db

    app = FastAPI()
    app.include_router(asset_scope_rules.router)

    def test_db():
        with world.factory() as db:
            yield db

    user = SimpleNamespace(id=3, organization_id=org, role=role, is_superuser=False,
                           email="admin@example.com", username="admin")
    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_current_active_user] = lambda: user
    return TestClient(app)


def test_routes_crud_test_audit_and_tenancy(world, monkeypatch):
    from app.services.agent import tenant_guard

    monkeypatch.setattr(tenant_guard, "session_owned_elsewhere",
                        lambda org, sid, db=None: sid == "foreign")
    client = _client(world)
    bad = client.post("/asset-rules", json={"kind": "cidr", "pattern": "nope"})
    assert bad.status_code == 422
    created = client.post("/asset-rules", json={"action": "block", "kind": "domain_suffix",
                                                "pattern": "*.Corp.example.test", "note": "corp"})
    assert created.status_code == 201, created.text
    rule = created.json()
    assert rule["pattern"] == "corp.example.test" and rule["created_by"] == "admin@example.com"
    run_rule = client.post("/asset-rules", json={"action": "allow", "kind": "exact_host",
                                                 "pattern": "a.example.test", "session_id": "s9"})
    assert run_rule.status_code == 201
    assert client.post("/asset-rules", json={"kind": "exact_host", "pattern": "x.example.test",
                                             "session_id": "foreign"}).status_code == 404
    assert len(client.get("/asset-rules").json()["rules"]) == 2  # every rule of the org
    assert len(client.get("/asset-rules?session_id=s9").json()["rules"]) == 2
    assert len(client.get("/asset-rules?session_id=s8").json()["rules"]) == 1
    tested = client.post("/asset-rules/test", json={"host": "vpn.corp.example.test"}).json()
    assert tested["allowed"] is False and tested["rule_id"] == rule["id"]
    ok = client.post("/asset-rules/test", json={"host": "www.example.test"}).json()
    assert ok["allowed"] is True and ok["org_scope"]["in_scope"] is True
    updated = client.put(f"/asset-rules/{rule['id']}", json={"enabled": False})
    assert updated.status_code == 200 and updated.json()["enabled"] is False
    assert client.put(f"/asset-rules/{rule['id']}", json={"pattern": "("}).status_code == 422
    other = _client(world, org=2)
    assert other.get("/asset-rules").json()["rules"] == []
    assert other.delete(f"/asset-rules/{rule['id']}").status_code == 404
    assert client.delete(f"/asset-rules/{rule['id']}").status_code == 204
    actions = [a for a, _ in world.audits]
    assert actions.count("asset.rule.create") == 2
    assert "asset.rule.update" in actions and "asset.rule.delete" in actions


def test_routes_roles(world):
    viewer = _client(world, role=UserRole.VIEWER)
    assert viewer.get("/asset-rules").status_code == 200
    assert viewer.post("/asset-rules/test", json={"host": "a.example.test"}).status_code == 200
    assert viewer.post("/asset-rules", json={"kind": "exact_host",
                                             "pattern": "a.example.test"}).status_code == 403
