"""E61 / T56: android_surface + ingest_android_surface tools, app assets, scope."""

import asyncio
import json

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401 — register every mapper
import app.models.agent_engine_memory  # noqa: F401
from app.core.config import settings
from app.db.database import Base
from app.models.agent_note import AgentNote
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.project_settings import (
    MODULE_RULES_OF_ENGAGEMENT,
    ProjectSettings,
    default_agent_config,
)
from app.services.agent import android_tools, session_workspace
from app.services.agent import confirmation_service as confirmation
from tests.android_apk_builder import sample_apk


@pytest.fixture
def maker(monkeypatch, tmp_path):
    import app.db.database as database
    import app.services.platform_audit as platform_audit

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False)
    with factory() as db:
        for name in ("Acme", "Other"):
            db.add(Organization(name=name))
        db.flush()
        db.add(Asset(name="example.test", value="example.test", asset_type=AssetType.DOMAIN,
                     organization_id=1, in_scope=True))
        db.commit()
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(settings, "AGENT_WORKSPACE_DIR", str(tmp_path / "ws"))
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    factory.audits = audits
    yield factory
    engine.dispose()


class _Tools(android_tools.AndroidSurfaceTools):
    def __init__(self, org=1, sid="sess-1"):
        self._ctx = (org, sid)
        self._assessment_scope = set()
        self._engagement_brain = {}
        self._fallback_target = ""

    def _memory_context(self):
        return self._ctx


def _upload(org=1, sid="sess-1", name="shop.apk", **kw):
    session_workspace.write_file(org, sid, name, sample_apk(**kw))


def _call(tools, name, **kw):
    return json.loads(asyncio.run(getattr(tools, name)(**kw)))


def test_android_surface_tool_summary_and_artifact(maker):
    _upload()
    out = _call(_Tools(), "android_surface", path="shop.apk")
    assert out["ok"] and out["package"] == "com.example.shop"
    assert out["counts"]["deep_links"] == 2
    assert out["artifact"].startswith("artifacts/android/com.example.shop-")
    saved = session_workspace.read_file(1, "sess-1", out["artifact"])
    assert json.loads(saved["data"])["schema"] == "android_surface.v1"


def test_android_surface_tool_refuses_paths_outside_workspace(maker):
    tools = _Tools()
    for bad in ("../x.apk", "/etc/passwd", "", "missing.apk"):
        assert _call(tools, "android_surface", path=bad)["ok"] is False
    _upload(sid="sess-2")
    assert _call(tools, "android_surface", path="shop.apk")["ok"] is False  # other session's file
    assert json.loads(asyncio.run(_Tools(None, "").android_surface(path="shop.apk")))["ok"] is False


def test_ingest_registers_app_scoped_hosts_facts_and_cells(maker):
    _upload()
    tools = _Tools()
    tools._assessment_scope = {"push.example.test"}
    out = _call(tools, "ingest_android_surface", path="shop.apk")
    assert out["ok"], out
    assert out["app_asset_value"] == "android:com.example.shop"
    assert set(out["in_scope_hosts"]) == {"api.example.test", "cdn.example.test", "push.example.test",
                                          "shop.example.test", "staging.example.test"}
    reasons = {h["host"]: h["reason"] for h in out["out_of_scope_hosts"]}
    assert reasons["shopproject.firebaseio.com"].startswith("third-party SDK host")
    assert out["facts_recorded"] == 3 and out["notes_recorded"] == 0
    with maker() as db:
        app_asset = db.query(Asset).filter(Asset.asset_type == AssetType.APP).one()
        assert (app_asset.bundle_id, app_asset.platform, app_asset.app_name) == (
            "com.example.shop", "android", "Example Shop")
        assert app_asset.metadata_["app"]["coverage_only"] is True
        values = {a.value for a in db.query(Asset).filter(Asset.organization_id == 1).all()}
        assert "graph.facebook.com" not in values and "sentry.io" not in values
        assert "api.example.test" in values
        api = db.query(Asset).filter(Asset.value == "api.example.test").one()
        assert api.discovery_source == "android_surface"
        assert api.metadata_["seen_in_apps"] == [app_asset.id]
        from app.models.agent_engine_memory import AgentFact

        facts = db.query(AgentFact).all()
        assert {f.host for f in facts} == {"shopproject.firebaseio.com", "graph.facebook.com",
                                           "sentry.io"}
        assert all(f.origin == "ingest" and f.asset_ids == [app_asset.id] for f in facts)
    assert [a for a in maker.audits if a[0] == "asset.ingest_android_surface"]

    all_cells = tools._engagement_brain["coverage_cells"]
    vectors = {c["vector"] for c in all_cells}
    # q3: in-scope API endpoints of the APK also get web cells.
    assert vectors == {"android_static", "device", "web"}
    assert out["coverage_cells_added"] == len(all_cells)
    cells = [c for c in all_cells if c["vector"] != "web"]
    types = {c["test_type"] for c in cells}
    # g1: app-level review classes are seeded for every APK (native_code: the
    # sample bundles native libraries).
    assert types == {"exported_component", "deeplink", "provider_access", "insecure_config",
                     "hardcoded_secret", "insecure_logging", "insecure_storage", "weak_crypto",
                     "webview", "native_code",
                     # q3: allowBackup on with no backup rules file
                     "backup_rules"}
    assert all(c["host"] == "android:com.example.shop" for c in cells)
    assert all(c["requires_device"] == (c["vector"] == "device") for c in cells)

    # Re-ingest is idempotent: no duplicate assets, facts or cells.
    again = _call(tools, "ingest_android_surface", path="shop.apk")
    assert again["coverage_cells_added"] == 0 and again["assets_created"] == 0
    assert again["facts_recorded"] == 0 and not again["app_asset_created"]
    with maker() as db:
        assert db.query(Asset).filter(Asset.asset_type == AssetType.APP).count() == 1


def test_ingest_honours_roe_exclusion(maker):
    with maker() as db:
        ProjectSettings.set_config(db, 1, MODULE_RULES_OF_ENGAGEMENT,
                                   {"scope_out": ["staging.example.test"]})
        db.commit()
    _upload()
    out = _call(_Tools(), "ingest_android_surface", path="shop.apk")
    assert "staging.example.test" not in out["in_scope_hosts"]
    reasons = {h["host"]: h["reason"] for h in out["out_of_scope_hosts"]}
    assert reasons["staging.example.test"] == (
        "excluded by the Rules of Engagement rule staging.example.test")


def test_out_of_scope_hosts_become_notes_when_facts_off(maker, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_ANDROID_INGEST_FACTS", False)
    _upload()
    out = _call(_Tools(), "ingest_android_surface", path="shop.apk")
    assert out["facts_recorded"] == 0 and out["notes_recorded"] == 3
    with maker() as db:
        notes = db.query(AgentNote).filter(AgentNote.category == "android_host").all()
        assert {n.target for n in notes} == {"shopproject.firebaseio.com", "graph.facebook.com",
                                             "sentry.io"}


def test_app_asset_is_never_a_network_host(maker):
    from app.services.agent.asset_frontier import in_scope_assets
    from app.services.import_scope import ImportScope
    from app.services.mcp_platform_server import in_scope_host

    _upload()
    _call(_Tools(), "ingest_android_surface", path="shop.apk")
    with maker() as db:
        assert in_scope_host(db, 1, "com.example.shop") == ""
        assert in_scope_host(db, 1, "x.com.example.shop") == ""
        assert not ImportScope.load(db, 1).allows("com.example.shop")
    assert all(a["type"] != "APP" for a in in_scope_assets(1, ["com.example.shop", "android"]))


def test_asset_create_schema_normalizes_app_value():
    from app.schemas.asset import AssetCreate

    made = AssetCreate(name="Shop", asset_type=AssetType.APP, value="com.example.shop",
                       organization_id=1)
    assert made.value == "android:com.example.shop"
    assert (made.bundle_id, made.platform) == ("com.example.shop", "android")
    ios = AssetCreate(name="Shop", asset_type=AssetType.APP, value="x", bundle_id="com.example.ios",
                      platform="ios", organization_id=1)
    assert ios.value == "ios:com.example.ios"
    with pytest.raises(ValidationError):
        AssetCreate(name="bad", asset_type=AssetType.APP, value="not a bundle", organization_id=1)
    plain = AssetCreate(name="d", asset_type=AssetType.DOMAIN, value="example.test", organization_id=1)
    assert plain.value == "example.test" and plain.bundle_id is None


def test_tools_registered_documented_and_ingest_confirm_gated(monkeypatch):
    from app.services.agent.prompts import TOOL_PHASE_MAP, get_phase_tools

    assert set(android_tools.ANDROID_TOOLS) <= set(TOOL_PHASE_MAP)
    assert "ingest_android_surface" in get_phase_tools("informational")
    store = confirmation.ConfirmationStore()
    monkeypatch.setattr(confirmation, "get_store", lambda: store)
    monkeypatch.setattr(confirmation, "_roe_requires_confirmation", lambda _org: False)
    monkeypatch.setattr(confirmation, "_load_policy", lambda _org: default_agent_config())
    # Unreadable session controls (no test DB) ask a person since D1; stub "none".
    monkeypatch.setattr("app.services.agent.interception_store.session_controls",
                        lambda _s: asyncio.sleep(0, result={"turbo": False, "rules": []}))
    assert asyncio.run(confirmation.gate("ingest_android_surface", {"path": "a.apk"}, 7, "s"))[
        "decision"] == "confirm"
    assert asyncio.run(confirmation.gate("android_surface", {"path": "a.apk"}, 7, "s"))[
        "decision"] == "auto"
    monkeypatch.setattr(settings, "AGENT_ANDROID_SURFACE_TOOLS", False)
    assert android_tools.tool_docs() == "" and not android_tools.enabled()
