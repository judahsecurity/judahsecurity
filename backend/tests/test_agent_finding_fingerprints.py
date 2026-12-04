"""One bug, one finding: deterministic fingerprints merge repeat findings."""

import asyncio

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.asset import Asset
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.services.agent import finding_fingerprint as ff
from app.services.agent import tools as tools_module
from app.services.agent.tools import ASMToolsManager


def test_fingerprint_prefers_cve_then_root_cause_then_title():
    cve = ff.fingerprint_key(title="Log4Shell", target="https://app.example.com/x",
                             cve_id="cve-2021-44228")
    assert cve == "cve|CVE-2021-44228|app.example.com"
    rc = ff.fingerprint_key(title="Reflected XSS in search", target="https://app.example.com/search",
                            vulnerability_class="xss", parameter="query:q")
    assert rc == "xss|app.example.com/search|q"
    title = ff.fingerprint_key(title="Verbose server banner (v2.4.1)",
                               target="https://app.example.com/")
    assert title.startswith("title|app.example.com/|verbose server banner")


def test_same_bug_reworded_or_on_another_object_id_gets_the_same_fingerprint():
    a = ff.fingerprint(title="Reflected XSS in search", target="https://app.example.com/search?q=1",
                       vulnerability_class="xss", parameter="q")
    b = ff.fingerprint(title="XSS via q on /search", target="https://app.example.com/search",
                       vulnerability_class="XSS", parameter="query:q")
    assert a == b
    assert ff.fingerprint(title="IDOR on order", target="https://app.example.com/api/orders/1001",
                          vulnerability_class="idor") == ff.fingerprint(
        title="Order IDOR", target="https://app.example.com/api/orders/2002",
        vulnerability_class="idor")
    assert a != ff.fingerprint(title="Reflected XSS in search",
                               target="https://app.example.com/search",
                               vulnerability_class="xss", parameter="sort")
    assert ff.fingerprint(title="Banner v1", target="a.example.com") == ff.fingerprint(
        title="Banner v2", target="a.example.com")


@pytest.fixture
def db_manager(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Asset.__table__.create(engine)
    Vulnerability.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(tools_module, "SessionLocal", factory)
    monkeypatch.setattr(ff, "enabled_for", lambda _org: True)
    # Tenant context is a context variable: set it for this test only.
    tokens = (tools_module.current_user_id.set(1),
              tools_module.current_organization_id.set(1))
    yield ASMToolsManager(), factory
    tools_module.current_organization_id.reset(tokens[1])
    tools_module.current_user_id.reset(tokens[0])


def _create(manager, **over):
    fields = dict(title="Verbose server banner", description="Server header shows nginx/1.18.0",
                  severity="low", target="https://app.example.com/",
                  evidence="Server: nginx/1.18.0")
    fields.update(over)
    return asyncio.run(manager.create_finding(**fields))


def _rows(factory):
    with factory() as db:
        return db.query(Vulnerability).order_by(Vulnerability.id).all()


def test_repeat_finding_is_merged_into_the_open_one(db_manager):
    manager, factory = db_manager
    first = _create(manager)
    assert "Already recorded" not in first
    second = _create(manager, title="Verbose Server banner")
    assert "Already recorded as finding #1" in second
    rows = _rows(factory)
    assert len(rows) == 1
    assert rows[0].metadata_["fingerprint"].startswith("fp1:")
    assert len(rows[0].metadata_["sightings"]) == 1


def test_dismissed_finding_is_not_reopened_or_duplicated(db_manager):
    manager, factory = db_manager
    _create(manager)
    with factory() as db:
        row = db.query(Vulnerability).one()
        row.status = VulnerabilityStatus.FALSE_POSITIVE
        db.commit()
    note = _create(manager)
    assert "marked false_positive" in note
    rows = _rows(factory)
    assert len(rows) == 1 and rows[0].status == VulnerabilityStatus.FALSE_POSITIVE


def test_resolved_finding_that_returns_is_a_new_recurrence(db_manager):
    manager, factory = db_manager
    _create(manager)
    with factory() as db:
        db.query(Vulnerability).one().status = VulnerabilityStatus.RESOLVED
        db.commit()
    _create(manager)
    rows = _rows(factory)
    assert len(rows) == 2 and rows[1].metadata_["recurrence_of"] == rows[0].id


def test_flag_off_keeps_inserting_but_stores_the_fingerprint(db_manager, monkeypatch):
    manager, factory = db_manager
    monkeypatch.setattr(ff, "enabled_for", lambda _org: False)
    _create(manager)
    _create(manager)
    rows = _rows(factory)
    assert len(rows) == 2
    assert rows[0].metadata_["fingerprint"] == rows[1].metadata_["fingerprint"]


def test_higher_severity_sighting_raises_an_open_finding():
    class Row:
        id, title, severity, status, metadata_, last_detected = (
            5, "Banner", Severity.LOW, VulnerabilityStatus.OPEN, {}, None)

    row = Row()
    note = ff.absorb(row, title="Banner", severity=Severity.MEDIUM)
    assert row.severity == Severity.MEDIUM and "raised to medium" in note
    note = ff.absorb(row, title="Banner", severity=Severity.LOW)
    assert row.severity == Severity.MEDIUM and "raised" not in note
