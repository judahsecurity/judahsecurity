"""bbot output import: typed events, scope, dedupe, inert text, route."""

import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401 — register every mapper
from app.db.database import Base
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.port_service import PortService
from app.models.project_settings import MODULE_RULES_OF_ENGAGEMENT, ProjectSettings
from app.models.technology import Technology
from app.models.vulnerability import Vulnerability
from app.services import bbot_ingest
from app.services.import_scope import ImportScope

FIXTURE = Path(__file__).parent / "fixtures" / "p13b" / "bbot_output.ndjson"


@pytest.fixture
def maker():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False)
    with factory() as db:
        for name in ("Acme", "Other"):
            db.add(Organization(name=name))
        db.flush()
        db.add(Asset(name="acme.test", value="acme.test", asset_type=AssetType.DOMAIN,
                     organization_id=1, in_scope=True))
        db.add(Asset(name="other.test", value="other.test", asset_type=AssetType.DOMAIN,
                     organization_id=2, in_scope=True))
        db.commit()
    yield factory
    engine.dispose()


def _assets(db, org=1):
    return {a.value: a for a in db.query(Asset).filter(Asset.organization_id == org).all()}


def test_typed_import_scope_and_summary(maker):
    with maker() as db:
        result = bbot_ingest.import_bbot_file(db, 1, FIXTURE.read_bytes())
    assert result["invalid_lines"] == 1
    assert result["unsupported"] == {"STORAGE_BUCKET": 1}
    # cdn.thirdparty (distance 1, twice), evil.other.test (another org's domain)
    # and an IP that is no in-scope asset or netblock of the org.
    assert result["out_of_scope_count"] == 4
    reasons = {row["host"]: row["reason"] for row in result["out_of_scope"]}
    assert reasons["cdn.thirdparty.test"].startswith("bbot scope_distance=1")
    assert reasons["evil.other.test"] == "not under an in-scope domain"
    assert reasons["203.0.113.10"] == "IP not in an in-scope asset or netblock"
    assert result["by_type"]["OPEN_TCP_PORT"] == 2
    with maker() as db:
        assets = _assets(db)
        assert {"www.acme.test", "api.acme.test", "https://www.acme.test/"} <= set(assets)
        assert "evil.other.test" not in assets and "cdn.thirdparty.test" not in assets
        www = assets["www.acme.test"]
        assert www.asset_type == AssetType.SUBDOMAIN and www.discovery_source == "bbot"
        assert www.ip_addresses == ["203.0.113.10"]
        # The IP is not an in-scope asset/netblock of the org: reported, not imported.
        assert "203.0.113.10" not in assets
        ports = sorted(p.port for p in db.query(PortService).filter(PortService.asset_id == www.id))
        assert ports == [443, 8443]
        assert assets["https://www.acme.test/"].http_status == 200
        assert [t.name for t in db.query(Technology).all()] == ["nginx"]
        vulns = {v.title: v for v in db.query(Vulnerability).all()}
        git = next(v for t, v in vulns.items() if ".git" in t)
        assert git.severity.value == "high" and git.status.value == "open"
        listing = next(v for t, v in vulns.items() if "Directory listing" in t)
        # Stored as inert text: control characters dropped, markup kept verbatim
        # as text (never interpreted; the UI renders text).
        assert "\x07" not in listing.description
        assert listing.description.startswith("<script>alert(1)</script>")
        assert listing.severity.value == "info"
        # Other org untouched.
        assert set(_assets(db, 2)) == {"other.test"}


def test_reimport_dedupes(maker):
    with maker() as db:
        first = bbot_ingest.import_bbot_file(db, 1, FIXTURE.read_bytes())
    with maker() as db:
        second = bbot_ingest.import_bbot_file(db, 1, FIXTURE.read_bytes())
        assert second["assets_created"] == 0 and second["ports_created"] == 0
        assert second["urls_created"] == 0 and second["findings_created"] == 0
        assert second["findings_duplicate"] == first["findings_created"]
        assert second["technologies_linked"] == 0
        assert db.query(Asset).filter(Asset.value == "www.acme.test").count() == 1


def test_dry_run_writes_nothing(maker):
    with maker() as db:
        result = bbot_ingest.import_bbot_file(db, 1, FIXTURE.read_bytes(), dry_run=True)
    assert result["dry_run"] is True and result["assets_created"] > 0
    with maker() as db:
        assert set(_assets(db)) == {"acme.test"}


def test_json_array_and_roe_exclusion(maker):
    events = [
        {"type": "DNS_NAME", "data": "a.acme.test", "host": "a.acme.test", "scope_distance": 0},
        {"type": "DNS_NAME", "data": "secret.acme.test", "host": "secret.acme.test", "scope_distance": 0},
    ]
    with maker() as db:
        ProjectSettings.set_config(db, 1, MODULE_RULES_OF_ENGAGEMENT,
                                   {"scope_out": ["secret.acme.test"]})
        db.commit()
        result = bbot_ingest.import_bbot_file(db, 1, json.dumps(events).encode())
    assert result["imported"] == 1
    assert result["out_of_scope"][0]["reason"] == "matches excluded rule secret.acme.test"


def test_enforced_roe_scope_in_is_authoritative(maker):
    with maker() as db:
        ProjectSettings.set_config(db, 1, MODULE_RULES_OF_ENGAGEMENT,
                                   {"enabled": True, "scope_in": ["*.shop.acme.test", "198.51.100.0/24"]})
        db.commit()
        scope = ImportScope.load(db, 1)
    assert scope.allows("x.shop.acme.test")
    assert not scope.allows("www.acme.test")  # known root, but RoE is enforced
    assert scope.allows("198.51.100.7")
    assert scope.check("https://x.shop.acme.test:8443/path")[0]


def test_bad_array_is_rejected():
    with pytest.raises(bbot_ingest.BbotParseError):
        list(bbot_ingest.iter_raw_events(b"[1, 2", max_events=10))
    with pytest.raises(bbot_ingest.BbotParseError):
        list(bbot_ingest.iter_raw_events(b'[{"a": 1}]x', max_events=10))


def test_route_imports_and_audits(maker, monkeypatch):
    from app.api.deps import require_analyst
    from app.api.routes import asset_imports
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", maker)
    audits = []
    monkeypatch.setattr(asset_imports, "audit", lambda action, **kw: audits.append((action, kw)))
    app = FastAPI()
    app.include_router(asset_imports.router)
    user = SimpleNamespace(id=1, organization_id=1, is_superuser=False, email="a@acme.test")
    app.dependency_overrides[require_analyst] = lambda: user
    client = TestClient(app)
    resp = client.post("/imports/bbot", files={"file": ("output.json", io.BytesIO(FIXTURE.read_bytes()))})
    assert resp.status_code == 200, resp.text
    assert resp.json()["assets_created"] >= 2
    assert audits and audits[0][0] == "asset.import_bbot"
    # Another org is refused for non-superusers.
    resp = client.post("/imports/bbot", data={"organization_id": "2"},
                       files={"file": ("o.json", io.BytesIO(b"[]"))})
    assert resp.status_code == 403
    resp = client.post("/imports/bbot", files={"file": ("o.json", io.BytesIO(b"[oops"))})
    assert resp.status_code == 422
