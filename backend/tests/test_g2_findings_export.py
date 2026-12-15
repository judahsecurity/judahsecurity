"""g2: server-side findings export (CSV/JSON, org-scoped, streamed, capped)."""

import csv
import io
import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.db.database import Base
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus


@pytest.fixture
def env(monkeypatch):
    from app.api.deps import get_current_active_user
    from app.api.routes import vulnerabilities as routes
    from app.db.database import get_db
    from app.services import findings_export, platform_audit

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[Organization.__table__, Asset.__table__, Vulnerability.__table__])
    factory = sessionmaker(bind=engine)
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(findings_export, "BATCH", 2)  # several batches
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    with factory() as db:
        db.add_all([Organization(id=1, name="A"), Organization(id=2, name="B")])
        db.add(Asset(id=1, organization_id=1, name="a", value="app.a.test", asset_type=AssetType.SUBDOMAIN,
                     in_scope=True, root_domain="a.test"))
        db.add(Asset(id=2, organization_id=1, name="old", value="old.a.test", asset_type=AssetType.SUBDOMAIN,
                     in_scope=False, root_domain="a.test"))
        db.add(Asset(id=3, organization_id=2, name="b", value="app.b.test", asset_type=AssetType.SUBDOMAIN,
                     in_scope=True, root_domain="b.test"))
        rows = [
            (1, 1, "SQL injection in search", Severity.CRITICAL, "agent", {"delphi": {"kev": True}}, None),
            (2, 1, "=HYPERLINK(\"http://evil\")", Severity.HIGH, "nuclei", {}, "triaged"),
            (3, 1, "Verbose banner", Severity.LOW, "nuclei", {}, None),
            (4, 1, "Missing header", Severity.INFO, "nuclei", {}, None),
            (5, 1, "Old host issue", Severity.HIGH, "nuclei", {}, None),
            (6, 3, "Other org secret finding", Severity.CRITICAL, "agent", {"delphi": {"kev": True}}, None),
        ]
        for vid, asset, title, sev, det, meta, triage in rows:
            db.add(Vulnerability(id=vid, asset_id=asset if vid != 5 else 2, title=title, severity=sev,
                                 detected_by=det, metadata_=meta, sev_status=triage,
                                 status=VulnerabilityStatus.OPEN, description=f"desc {vid}"))
        db.commit()
    app = FastAPI()
    app.include_router(routes.router)

    def db_dep():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    state = {"user": SimpleNamespace(id=1, organization_id=1, is_superuser=False, role="viewer",
                                     email="a@a.test", is_active=True)}
    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[get_current_active_user] = lambda: state["user"]
    return SimpleNamespace(client=TestClient(app), audits=audits, state=state)


def _csv(text):
    return list(csv.DictReader(io.StringIO(text)))


def test_csv_exports_all_matching_findings_of_the_callers_org_only(env):
    r = env.client.get("/vulnerabilities/export")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/csv")
    assert r.headers["content-disposition"].startswith('attachment; filename="findings-')
    rows = _csv(r.text)
    ids = sorted(int(x["id"]) for x in rows)
    assert ids == [1, 2, 3, 4]  # in scope, org 1; not org 2's #6 nor out-of-scope #5
    assert "Other org" not in r.text
    assert r.headers["x-export-total"] == "4" and r.headers["x-export-truncated"] == "false"
    by_id = {int(x["id"]): x for x in rows}
    assert by_id[2]["title"].startswith("'=")  # formula neutralised
    assert by_id[1]["kev"] == "true" and by_id[1]["host"] == "app.a.test"
    action, detail = env.audits[-1]
    assert action == "findings.export" and detail["organization_id"] == 1
    assert detail["detail"]["rows"] == 4


def test_filters_match_the_list_and_extras(env):
    c = env.client
    assert [int(x["id"]) for x in _csv(c.get("/vulnerabilities/export", params={"severity": "critical"}).text)] == [1]
    assert {int(x["id"]) for x in _csv(c.get("/vulnerabilities/export", params={"detected_by": "nuclei"}).text)} == {2, 3, 4}
    assert [int(x["id"]) for x in _csv(c.get("/vulnerabilities/export", params={"q": "BANNER"}).text)] == [3]
    assert [int(x["id"]) for x in _csv(c.get("/vulnerabilities/export", params={"kev": True}).text)] == [1]
    assert 2 not in {int(x["id"]) for x in _csv(c.get("/vulnerabilities/export", params={"exclude_triaged": True}).text)}
    out = {int(x["id"]) for x in _csv(c.get("/vulnerabilities/export", params={"include_out_of_scope": True}).text)}
    assert out == {1, 2, 3, 4, 5}


def test_cap_truncates_and_says_so(env):
    r = env.client.get("/vulnerabilities/export", params={"limit": 3})
    assert len(_csv(r.text)) == 3
    assert r.headers["x-export-total"] == "4" and r.headers["x-export-truncated"] == "true"


def test_json_export(env):
    r = env.client.get("/vulnerabilities/export", params={"format": "json", "severity": "low"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    body = json.loads(r.text)
    assert body["organization_id"] == 1 and body["total"] == 1 and body["truncated"] is False
    assert body["filters"] == {"severity": "low"}
    assert [i["id"] for i in body["items"]] == [3] and body["items"][0]["evidence_stale"] == []
    empty = json.loads(env.client.get("/vulnerabilities/export", params={"format": "json", "q": "zzz"}).text)
    assert empty["items"] == []


def test_other_org_and_superuser_scoping(env):
    env.state["user"] = SimpleNamespace(id=2, organization_id=2, is_superuser=False, role="viewer",
                                        email="b@b.test", is_active=True)
    ids = [int(x["id"]) for x in _csv(env.client.get("/vulnerabilities/export").text)]
    assert ids == [6]
    # A user cannot pick another org.
    ids = [int(x["id"]) for x in _csv(env.client.get("/vulnerabilities/export",
                                                     params={"organization_id": 1}).text)]
    assert ids == [6]
    env.state["user"] = SimpleNamespace(id=9, organization_id=None, is_superuser=True, role="admin",
                                        email="root@x.test", is_active=True)
    assert env.client.get("/vulnerabilities/export").status_code == 400
    ids = sorted(int(x["id"]) for x in _csv(env.client.get("/vulnerabilities/export",
                                                           params={"organization_id": 1}).text))
    assert ids == [1, 2, 3, 4]


def test_export_route_is_not_shadowed_by_finding_detail(env):
    # /vulnerabilities/{id} must not capture /vulnerabilities/export.
    r = env.client.get("/vulnerabilities/export", params={"format": "xml"})
    assert r.status_code == 422 and r.json()["detail"][0]["loc"] == ["query", "format"]
