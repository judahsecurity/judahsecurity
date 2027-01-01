"""The live probe is queued for the scanner worker instead of run in the request."""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401 - registers every table
from app.api.routes import assets as routes
from app.db.database import Base
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.project_settings import MODULE_RULES_OF_ENGAGEMENT, ProjectSettings
from app.models.scan import Scan, ScanStatus, ScanType
from app.services import http_probe_service as probe
from app.workers import scanner_worker
from app.workers.scanner_worker import ScannerWorker

TABLES = [m.__table__ for m in (Organization, Asset, Scan, ProjectSettings)]


@pytest.fixture
def session(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'probe.sqlite'}")
    Base.metadata.create_all(engine, tables=TABLES)
    make = sessionmaker(bind=engine)
    with make() as db:
        db.add_all([Organization(id=1, name="One"), Organization(id=2, name="Two")])
        db.add_all([
            asset(1, "up.example"), asset(1, "Down.example", is_live=True), asset(1, "boom.example", is_live=True),
            asset(2, "down.example", is_live=True), asset(2, "Down.example", is_live=True),
        ])
        db.commit()
    monkeypatch.setattr(routes, "send_scan_to_sqs", lambda scan: False)
    monkeypatch.setattr(scanner_worker, "trigger_graph_sync", lambda *a, **k: None)
    return make


def asset(org, value, **kw):
    return Asset(organization_id=org, name=value, value=value, asset_type=AssetType.SUBDOMAIN, **kw)


def queue(db, org=1, user_org=1, asset_type=None):
    user = SimpleNamespace(is_superuser=False, organization_id=user_org, username="ana")
    return routes.probe_assets_live(org, asset_type, 500, db, user)


def run_worker(session, scan_id):
    worker = object.__new__(ScannerWorker)
    worker.get_db_session = session
    with session() as db:
        scan = db.get(Scan, scan_id)
        job = {"scan_id": scan.id, "organization_id": scan.organization_id,
               "targets": scan.targets, "config": scan.config}
    asyncio.run(worker.handle_http_probe(job))


async def fake_host(host, timeout=0):
    if host.startswith("boom"):
        raise RuntimeError("probe crashed")
    up = host.startswith("up")
    return {"host": host, "is_alive": up, "status_code": 200 if up else None, "title": "Hi" if up else None}


def test_request_only_queues_a_scan(session, monkeypatch):
    monkeypatch.setattr(probe, "_probe_single_host", None)  # any probe here would fail
    with session() as db:
        got = queue(db)
        scan = db.get(Scan, got["scan_id"])
        assert (scan.status, scan.scan_type, scan.organization_id) == (ScanStatus.PENDING, ScanType.HTTP_PROBE, 1)
        assert sorted(scan.targets) == ["Down.example", "boom.example", "up.example"]
        assert got["queued"] == 3


def test_worker_marks_hosts_live_and_not_live(session, monkeypatch):
    monkeypatch.setattr(probe, "_probe_single_host", fake_host)
    with session() as db:
        scan_id = queue(db)["scan_id"]
    run_worker(session, scan_id)
    with session() as db:
        scan = db.get(Scan, scan_id)
        assert scan.status == ScanStatus.COMPLETED and scan.progress == 100
        assert scan.results == {"targets": 3, "live": 1, "not_live": 1, "failed": 1}
        rows = {(a.organization_id, a.value): a for a in db.query(Asset)}
        assert rows[1, "up.example"].is_live and rows[1, "up.example"].http_title == "Hi"
        assert not rows[1, "Down.example"].is_live
        # A probe that crashed proves nothing, and other organizations are untouched.
        assert rows[1, "boom.example"].is_live
        assert rows[2, "down.example"].is_live and rows[2, "Down.example"].is_live


def test_second_click_returns_the_unfinished_probe(session):
    with session() as db:
        first = queue(db)
        again = queue(db)
        assert again["already_running"] and again["scan_id"] == first["scan_id"]
        assert queue(db, asset_type=AssetType.SUBDOMAIN)["scan_id"] != first["scan_id"]
        assert queue(db, org=2, user_org=2)["scan_id"] != first["scan_id"]
        db.get(Scan, first["scan_id"]).status = ScanStatus.COMPLETED
        db.commit()
        assert not queue(db)["already_running"]


def test_other_organizations_are_refused(session):
    with session() as db, pytest.raises(HTTPException) as err:
        queue(db, org=2, user_org=1)
    assert err.value.status_code == 403


def test_rules_of_engagement_drop_excluded_hosts(session):
    with session() as db:
        rules = ProjectSettings(organization_id=1, module=MODULE_RULES_OF_ENGAGEMENT, config={
            "enabled": True, "document_text": "ok", "scope_in": ["up.example"], "scope_out": []})
        db.add(rules)
        db.commit()
        got = queue(db)
        assert db.get(Scan, got["scan_id"]).targets == ["up.example"]
        assert (got["queued"], got["skipped"]) == (1, 2)
        db.get(Scan, got["scan_id"]).status = ScanStatus.COMPLETED
        rules.config = {**rules.config, "scope_in": ["elsewhere.example"]}
        db.commit()
        with pytest.raises(HTTPException) as err:
            queue(db)
        assert err.value.status_code == 403
