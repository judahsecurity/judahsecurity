"""Transactions must be real on PostgreSQL: rollback undoes, savepoints work.

``app.db.database`` used to send a literal ``ROLLBACK`` on every pool checkout.
psycopg2 then skipped the next BEGIN and the whole app ran in autocommit, which
SQLite tests cannot show. These tests need PostgreSQL and are skipped unless
``AGENT_TEST_POSTGRES_URL`` is set (CI sets it), e.g.
``AGENT_TEST_POSTGRES_URL=postgresql://postgres@127.0.0.1:5432/postgres``.
The role must be allowed to create databases: they use a throwaway one.
"""

import asyncio
import importlib
import os
import pkgutil
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

import app.models
from app.db import database
from app.db.url import sqlalchemy_database_url
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.vulnerability import Vulnerability

POSTGRES_URL = os.environ.get("AGENT_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(
    not POSTGRES_URL, reason="set AGENT_TEST_POSTGRES_URL to run PostgreSQL transaction tests",
)


@pytest.fixture(scope="module")
def database_url():
    admin_url = make_url(sqlalchemy_database_url(POSTGRES_URL))
    name = f"txn_test_{uuid.uuid4().hex[:12]}"
    admin = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield admin_url.set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture(scope="module")
def engine(database_url):
    engine = create_engine(database_url, pool_pre_ping=True, pool_reset_on_return="rollback")
    for module in pkgutil.iter_modules(app.models.__path__):  # register every table
        importlib.import_module(f"app.models.{module.name}")
    database.Base.metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE txn_probe (id integer PRIMARY KEY)"))
        conn.execute(text("CREATE SCHEMA oracle"))
        conn.execute(text("CREATE TABLE oracle.cves (cve_id text PRIMARY KEY, affected_packages jsonb)"))
    yield engine
    engine.dispose()


@pytest.fixture
def factory(engine):
    with engine.begin() as conn:
        conn.execute(text("TRUNCATE txn_probe, oracle.cves"))
    return sessionmaker(autocommit=False, autoflush=False, bind=engine)


@pytest.fixture
def org_id(factory):
    with factory() as db:
        org = Organization(name=f"org-{uuid.uuid4().hex}")
        db.add(org)
        db.commit()
        return org.id


def _probe_ids(factory):
    with factory() as db:
        return [i for (i,) in db.execute(text("SELECT id FROM txn_probe ORDER BY id"))]


def test_rollback_undoes_a_write_on_every_checkout(factory):
    with factory() as db:
        for value in (1, 2, 3):  # commit/rollback return the connection to the pool
            db.execute(text("INSERT INTO txn_probe VALUES (:v)"), {"v": value})
            db.rollback()
        db.execute(text("INSERT INTO txn_probe VALUES (4)"))
        db.commit()
        db.execute(text("INSERT INTO txn_probe VALUES (5)"))
        assert _probe_ids(factory) == [4]  # 5 is not visible before commit
        db.rollback()
    assert _probe_ids(factory) == [4]


def test_savepoint_undoes_only_its_own_writes(factory):
    with factory() as db:
        db.execute(text("INSERT INTO txn_probe VALUES (1)"))
        with pytest.raises(RuntimeError):
            with db.begin_nested():
                db.execute(text("INSERT INTO txn_probe VALUES (2)"))
                raise RuntimeError
        with db.begin_nested():
            db.execute(text("INSERT INTO txn_probe VALUES (3)"))
        db.commit()
    assert _probe_ids(factory) == [1, 3]


def test_load_affected_reads_and_survives_a_missing_column(factory, engine):
    from app.services.fix_status import load_affected

    package = {"name": "left-pad", "fixed": "1.2"}
    with factory() as db:
        db.execute(text("""INSERT INTO oracle.cves VALUES ('CVE-2024-1', '[{"name": "left-pad", "fixed": "1.2"}]')"""))
        assert load_affected(db, "cve-2024-1") == [package]
        db.rollback()

        db.execute(text("ALTER TABLE oracle.cves RENAME COLUMN affected_packages TO old_name"))
        db.execute(text("INSERT INTO txn_probe VALUES (1)"))
        assert load_affected(db, "cve-2024-1") is None
        assert db.execute(text("SELECT count(*) FROM txn_probe")).scalar() == 1
        db.rollback()


def test_screenshot_evidence_is_stored(factory, org_id, tmp_path, monkeypatch):
    from app.models.screenshot import Screenshot, ScreenshotStatus
    from app.services import sitemap_evidence_service as service

    monkeypatch.setattr(service, "capture_from_screenshot", lambda shot: {"requests": [
        {"url": shot.url, "resolved_url": shot.url, "method": "GET", "headers": {}, "body": "",
         "response": {"status_code": 200, "headers": {}, "body": "<html>hello</html>"}}]})
    with factory() as db:
        asset = Asset(organization_id=org_id, name="shot.example.com", value="shot.example.com",
                      asset_type=AssetType.SUBDOMAIN)
        db.add(asset)
        db.flush()
        shot = Screenshot(asset_id=asset.id, url="https://shot.example.com/", status=ScreenshotStatus.SUCCESS)
        db.add(shot)
        db.flush()
        assert service.record_screenshot_evidence(db, asset, shot) is not None
        db.commit()


def _nuclei_result(template_id, **kwargs):
    from app.services.nuclei_service import NucleiResult

    return NucleiResult(template_id=template_id, template_name=template_id, severity="low",
                        host="https://n.example.com", matched_at="https://n.example.com/", **kwargs)


def test_one_bad_nuclei_finding_keeps_the_others(factory, org_id, monkeypatch):
    """The good findings survive, and Oracle is queued only for committed rows."""
    from app.services import oracle_enrichment_service
    from app.services.nuclei_findings_service import NucleiFindingsService

    visible = []

    def enqueue(vuln_id, **_):
        with factory() as other:
            visible.append(other.get(Vulnerability, vuln_id) is not None)

    monkeypatch.setattr(oracle_enrichment_service, "enqueue_background_enrichment", enqueue)
    findings = [_nuclei_result("good-1"), _nuclei_result("bad", matcher_name="x" * 5000), _nuclei_result("good-2")]
    with factory() as db:
        summary = NucleiFindingsService(db).import_scan_results(SimpleNamespace(findings=findings), org_id)
    assert len(summary["errors"]) == 1
    assert summary["findings_created"] == 2
    with factory() as db:
        rows = db.query(Vulnerability.template_id).join(Asset).filter(Asset.organization_id == org_id)
        assert sorted(t for (t,) in rows) == ["good-1", "good-2"]
    assert visible == [True, True]


def test_scoring_waits_for_the_outer_commit(factory, org_id, monkeypatch):
    """after_commit also fires when a savepoint is released; nothing is durable yet."""
    from sqlalchemy import event

    from app.services import scoring_pipeline

    registered = []
    real_listens_for = event.listens_for

    def tracked(target, name):
        def wrap(fn):
            registered.append((target, name, fn))
            return real_listens_for(target, name)(fn)
        return wrap

    submitted = []
    pipeline = SimpleNamespace(_running=True, submit=lambda vuln_id, **_: submitted.append(vuln_id))
    monkeypatch.setattr(scoring_pipeline, "get_scoring_pipeline", lambda: pipeline)
    monkeypatch.setattr(event, "listens_for", tracked)
    scoring_pipeline.register_hooks()
    try:
        with factory() as db:
            asset = Asset(organization_id=org_id, name="s.example.com", value="s.example.com",
                          asset_type=AssetType.SUBDOMAIN)
            db.add(asset)
            db.flush()
            vuln = Vulnerability(title="t", severity="low", asset_id=asset.id)
            db.add(vuln)
            db.flush()
            with db.begin_nested():
                db.execute(text("SELECT 1"))
            with pytest.raises(RuntimeError):
                with db.begin_nested():
                    db.execute(text("SELECT 1"))
                    raise RuntimeError
            assert submitted == []
            db.commit()
            assert submitted == [vuln.id]
    finally:
        for target, name, fn in registered:
            event.remove(target, name, fn)


def test_sync_holds_no_row_locks_while_waiting_on_the_provider(factory, engine, org_id, monkeypatch):
    """Flush, await, commit would block every other writer of the same asset."""
    from app.services import censys_asm_service

    def touch_from_another_session():
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '500ms'"))
            assert conn.execute(text("UPDATE assets SET description = 'x' WHERE value = '192.0.2.7'")).rowcount == 1

    class Client:
        def __init__(self, _key):
            pass

        async def get_hosts(self):
            return [{"ip": "192.0.2.7"}]

        async def _wait(self):
            touch_from_another_session()
            return []

        get_domains = get_subdomains = get_certificates = _wait

    monkeypatch.setattr(censys_asm_service, "CensysAsmClient", Client)
    integration = SimpleNamespace(organization_id=org_id, get_api_key=lambda: "k", import_assets=True,
                                  import_vulnerabilities=False)
    with factory() as db:
        result = asyncio.run(censys_asm_service.sync_integration(db, integration))
    assert result["ok"], result


_STARTUP = """
from sqlalchemy import text
import app.main as main

with main.engine.begin() as conn:
    conn.execute(text("DROP TABLE jira_tickets CASCADE"))
    conn.execute(text("ALTER TABLE assets DROP COLUMN api_specs"))
main.apply_oracle_migrations()

# A worker in the middle of a scan: an open transaction that has read these tables.
reader = main.engine.connect()
for table in ("assets", "users", "vulnerabilities", "crowdstrike_asset_links", "agent_action_receipts"):
    reader.execute(text(f"SELECT count(*) FROM {table}"))
main.apply_integration_asset_migrations()
main.apply_agent_ledger_migrations()
main.apply_rbac_migrations()
main.apply_oracle_migrations()
reader.execute(text("SELECT api_specs FROM assets"))
print("STARTUP-OK")
"""


def test_startup_migrations_are_independent_and_do_not_wait_for_readers(database_url, engine):
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA oracle CASCADE"))
    try:
        run = subprocess.run(
            [sys.executable, "-c", _STARTUP], cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "DATABASE_URL": database_url, "PGOPTIONS": "-c lock_timeout=3s",
                 # Absolute: a relative PYTHONPATH does not survive the cwd change.
                 "PYTHONPATH": os.pathsep.join(os.path.abspath(p) for p in sys.path)},
            capture_output=True, text=True, timeout=180,
        )
        assert "STARTUP-OK" in run.stdout, run.stderr[-3000:]
        assert "lock timeout" not in run.stderr, run.stderr[-3000:]
        # Statements after the failing jira_tickets ones still ran.
        assert 'relation "jira_tickets" does not exist' in run.stderr
    finally:
        with engine.begin() as conn:
            conn.execute(text("CREATE SCHEMA IF NOT EXISTS oracle"))
            conn.execute(text("DROP TABLE IF EXISTS oracle.cves"))
            conn.execute(text("CREATE TABLE oracle.cves (cve_id text PRIMARY KEY, affected_packages jsonb)"))


def test_failed_severity_marking_does_not_abort_the_callers_write(factory, org_id, monkeypatch):
    from app.services import severity_dirty

    with factory() as db:
        asset = Asset(organization_id=org_id, name="a.example", value="a.example",
                      asset_type=AssetType.DOMAIN, is_public=False)
        db.add(asset)
        db.commit()

        calls = []

        def broken(conn, where):
            calls.append(where)
            conn.execute(text("SELECT * FROM no_such_table"))

        monkeypatch.setattr(severity_dirty, "mark_dirty", broken)
        asset.is_public = True
        db.commit()
        assert calls
        db.refresh(asset)
        assert asset.is_public is True
