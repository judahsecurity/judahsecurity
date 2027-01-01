"""Transactions against a real PostgreSQL server.

SQLite does not show these faults. Skipped unless ``AGENT_TEST_POSTGRES_URL``
is set; the tests make and drop a database of their own on that server.
"""

import importlib
import os
import pkgutil
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

import app.db.database as database
import app.models
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.vulnerability import Vulnerability

POSTGRES_URL = os.environ.get("AGENT_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not POSTGRES_URL, reason="set AGENT_TEST_POSTGRES_URL")


@pytest.fixture(scope="module")
def engine():
    name = f"tx_test_{uuid.uuid4().hex[:8]}"
    admin = create_engine(POSTGRES_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"CREATE DATABASE {name}"))
    engine = create_engine(make_url(POSTGRES_URL).set(database=name), pool_pre_ping=True)
    for module in pkgutil.iter_modules(app.models.__path__):
        importlib.import_module(f"app.models.{module.name}")
    database.Base.metadata.create_all(engine)
    yield engine
    engine.dispose()
    with admin.connect() as conn:
        conn.execute(text(f"DROP DATABASE {name}"))
    admin.dispose()


@pytest.fixture
def make_session(engine):
    return sessionmaker(autocommit=False, autoflush=False, bind=engine)


@pytest.fixture
def org(make_session):
    with make_session() as db:
        row = Organization(name=f"Org {uuid.uuid4().hex[:8]}")
        db.add(row)
        db.commit()
        return row.id


def _asset(org_id, value):
    return Asset(organization_id=org_id, name=value, value=value, asset_type=AssetType.DOMAIN)


def _values(make_session, org_id):
    with make_session() as db:
        return {v for (v,) in db.query(Asset.value).filter(Asset.organization_id == org_id)}


def test_rollback_undoes_a_flushed_write_on_a_reused_connection(make_session, org):
    for name in ("a.example", "b.example"):  # the second one reuses the connection
        with make_session() as db:
            db.add(_asset(org, name))
            db.flush()
            assert _values(make_session, org) == set()  # not visible before the commit
            db.rollback()
    assert _values(make_session, org) == set()


def test_a_failed_savepoint_keeps_the_rest(make_session, org):
    with make_session() as db:
        db.add(_asset(org, "kept.example"))
        db.flush()
        with pytest.raises(Exception):
            with db.begin_nested():
                db.execute(text("SELECT missing_column FROM assets"))
        db.commit()
    assert _values(make_session, org) == {"kept.example"}


def _nuclei_result(host, **changes):
    from app.services.nuclei_service import NucleiResult

    fields = dict(template_id="t-1", template_name="T", severity="low", host=host, matched_at=f"https://{host}/")
    return NucleiResult(**{**fields, **changes})


def test_one_bad_nuclei_finding_does_not_undo_the_others(make_session, org, monkeypatch):
    from types import SimpleNamespace

    import app.services.oracle_enrichment_service as oracle
    from app.services.nuclei_findings_service import NucleiFindingsService

    seen = []

    def enqueue(vuln_id, **_):
        with make_session() as other:  # what the background thread does
            seen.append(other.get(Vulnerability, vuln_id) is not None)

    monkeypatch.setattr(oracle, "enqueue_background_enrichment", enqueue)
    scan = SimpleNamespace(findings=[
        _nuclei_result("one.example"),
        _nuclei_result("two.example", template_id="bad\x00id"),
        _nuclei_result("three.example"),
    ])
    with make_session() as db:
        summary = NucleiFindingsService(db).import_scan_results(scan, organization_id=org)

    assert summary["findings_created"] == 2 and len(summary["errors"]) == 1
    assert _values(make_session, org) == {"one.example", "three.example"}
    assert seen == [True, True]


def test_one_bad_ingested_finding_does_not_undo_the_others(make_session, org, monkeypatch):
    import app.services.oracle_enrichment_service as oracle
    from app.schemas.ingestion import IngestionBatchRequest
    from app.services.ingestion_service import process_ingestion_batch

    seen = []

    def enqueue(vuln_id, **_):
        with make_session() as other:
            seen.append(other.get(Vulnerability, vuln_id) is not None)

    monkeypatch.setattr(oracle, "enqueue_background_enrichment", enqueue)
    findings = [
        {"type": "vulnerability", "source": "test", "target": host, "host": host, "title": title, "severity": "low"}
        for host, title in (("one.example", "A"), ("two.example", "bad\x00"), ("three.example", "C"))
    ]
    with make_session() as db:
        response = process_ingestion_batch(db, IngestionBatchRequest(agent_id="test", findings=findings), org)

    assert [r.status for r in response.results] == ["created", "error", "created"]
    assert _values(make_session, org) == {"one.example", "three.example"}
    assert seen == [True, True]


def test_one_bad_port_does_not_undo_the_others(make_session, org):
    from app.models.port_service import PortService
    from app.services.port_scanner_service import PortResult, PortScannerService, ScannerType, ScanResult

    def port(host, number, **more):
        return PortResult(host=host, ip=host, port=number, protocol="tcp", state="open", **more)

    result = ScanResult(success=True, scanner=ScannerType.NAABU, targets_scanned=2, ports_found=[
        port("10.0.0.1", 80), port("10.0.0.1", 81, service_product="bad\x00"),
        port("10.0.0.1", 99999999999), port("10.0.0.2", 443),
    ])
    with make_session() as db:
        summary = PortScannerService().import_results_to_assets(db=db, scan_result=result, organization_id=org)
        saved = {(a, p) for a, p in db.query(Asset.value, PortService.port)
                 .join(PortService, PortService.asset_id == Asset.id).filter(Asset.organization_id == org)}

    assert saved == {("10.0.0.1", 80), ("10.0.0.2", 443)}
    assert summary["ports_imported"] == 2 and len(summary["errors"]) == 2


def test_new_findings_are_scored_after_the_commit_not_after_a_savepoint(make_session, org, monkeypatch):
    from sqlalchemy import event
    from sqlalchemy.orm import Session

    import app.services.scoring_pipeline as scoring

    submitted = []

    class Pipeline:
        _running = True

        def submit(self, vuln_id, **_):
            submitted.append(vuln_id)

    added = []
    listens_for = event.listens_for

    def remembering(target, name, **kw):
        def register(fn):
            added.append((target, name, fn))
            return listens_for(target, name, **kw)(fn)
        return register

    monkeypatch.setattr(event, "listens_for", remembering)
    monkeypatch.setattr(scoring, "get_scoring_pipeline", lambda: Pipeline())
    scoring.register_hooks()
    try:
        assert {t for t, _, _ in added} == {Vulnerability, Session}
        with make_session() as db:
            asset = _asset(org, "scored.example")
            db.add(asset)
            db.flush()
            with db.begin_nested():
                vuln = Vulnerability(title="V", severity="low", asset_id=asset.id)
                db.add(vuln)
            with pytest.raises(Exception):
                with db.begin_nested():
                    db.execute(text("SELECT missing_column FROM assets"))
            assert submitted == []
            db.commit()
            assert submitted == [vuln.id]
    finally:
        for target, name, fn in added:
            event.remove(target, name, fn)


def test_a_restart_does_not_wait_for_a_long_transaction(engine, make_session):
    from app.db.ddl import run_ddl

    statements = [
        "ALTER TABLE assets ADD COLUMN IF NOT EXISTS tx_probe JSON DEFAULT '[]'::json",
        "ALTER TABLE assets ALTER COLUMN tx_probe DROP NOT NULL",
        "ALTER TABLE assets DROP CONSTRAINT IF EXISTS tx_probe_key",
        "CREATE INDEX IF NOT EXISTS tx_probe_idx ON assets (name)",
    ]

    def migrate():
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '2s'"))
            for statement in statements:
                run_ddl(conn, statement)

    migrate()
    with engine.connect() as conn:
        assert conn.execute(text("SELECT to_regclass('tx_probe_idx') IS NOT NULL")).scalar()
        conn.execute(text("SELECT tx_probe FROM assets LIMIT 1"))
    with make_session() as scan:  # reads and writes, and stays open
        scan.execute(text("UPDATE assets SET name = name"))
        migrate()
