"""Final priority: OPES exploitability × ServiceNow business tier (Decision 3),
the CMDB gap (Decision 4), the backfill, the list filters and the gap queue."""

from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

pytest.importorskip("sqlalchemy")

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

import app.models  # noqa: E402,F401
from app.db.database import Base  # noqa: E402
from app.models.asset import Asset, AssetType  # noqa: E402
from app.models.business_application import BusinessApplication  # noqa: E402
from app.models.organization import Organization  # noqa: E402
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus  # noqa: E402
from app.services import final_priority as fp  # noqa: E402

SIGNED_OFF = {
    #      tier:  1           2           3           4
    "P0": ["critical", "critical", "critical", "high"],
    "P1": ["critical", "high", "high", "medium"],
    "P2": ["high", "medium", "medium", "low"],
    "P3": ["medium", "medium", "low", "low"],
    "P4": ["low", "info", "info", "info"],
}


def test_grid_and_deadlines_match_the_signed_off_decision():
    assert {band: [fp.GRID[band][t] for t in (1, 2, 3, 4)] for band in fp.GRID} == SIGNED_OFF
    assert fp.SLA_DAYS == {"critical": 7, "high": 30, "medium": 90, "low": None, "info": None}


def _vuln(oracle=None, delphi=None, app_level=None, first=datetime(2026, 12, 1)):
    meta = {}
    if oracle is not None:
        meta["oracle"] = oracle
    if delphi is not None:
        meta["delphi"] = {"priority": delphi}
    return SimpleNamespace(metadata_=meta, business_app=SimpleNamespace(criticality_level=app_level) if app_level
                           else None, business_app_id=None, asset=None, first_detected=first,
                           oracle_opes_category=None)


@pytest.mark.parametrize("vuln, level, band, source, tier, assumed", [
    (_vuln({"opes_category": "high", "opes_score": 7.4}, app_level=2), "high", "P1", "oracle", 2, False),
    (_vuln({"opes_category": "critical"}, app_level=3), "critical", "P0", "oracle", 3, False),
    (_vuln({"opes_category": "informational"}, app_level=1), "low", "P4", "oracle", 1, False),
    (_vuln({"opes_category": "medium"}), "medium", "P2", "oracle", 3, True),  # CMDB gap: assumed tier 3
    (_vuln(delphi="moderate", app_level=4), "low", "P3", "delphi", 4, False),  # gated: Delphi stands in
    (_vuln({"opes_category": "low"}, delphi="critical", app_level=1), "medium", "P3", "oracle", 1, False),
    (_vuln(), None, None, None, 3, True),
])
def test_each_finding_lands_in_its_cell(vuln, level, band, source, tier, assumed):
    result = fp.compute(vuln)
    assert (result["level"], result["exploitability"], result["exploitability_source"]) == (level, band, source)
    assert (result["impact_tier"], result["impact_assumed"]) == (tier, assumed)


def test_kev_floor_and_deadlines():
    result = fp.compute(_vuln({"opes_category": "critical", "opes_override": "kev_floor", "opes_score": 8.5},
                              app_level=4))
    assert result["level"] == "high" and "KEV" in result["exploitability_reason"]
    assert result["sla_days"] == 30 and result["due_at"] == "2026-12-31T00:00:00"
    backlog = fp.compute(_vuln({"opes_category": "low"}, app_level=4))
    assert (backlog["level"], backlog["sla_days"], backlog["due_at"]) == ("low", None, None)


# ── Database: evaluation, backfill, API ─────────────────────────────────────

@pytest.fixture()
def Session(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    import app.db.database as database
    monkeypatch.setattr(database, "SessionLocal", factory)
    s = factory()
    s.add(Organization(id=1, name="Acme"))
    s.add(BusinessApplication(id=5, organization_id=1, source="servicenow", external_id="pay", name="Payments",
                              criticality_level=1))
    s.add(Asset(id=10, organization_id=1, name="pay.acme.com", value="pay.acme.com",
                asset_type=AssetType.SUBDOMAIN, business_app_id=5))
    s.add(Asset(id=11, organization_id=1, name="old.acme.com", value="old.acme.com", asset_type=AssetType.SUBDOMAIN))
    s.add(Asset(id=12, organization_id=1, name="blog.acme.com", value="blog.acme.com", asset_type=AssetType.SUBDOMAIN))
    first = datetime.utcnow() - timedelta(days=2)
    s.add(Vulnerability(id=100, title="a", severity=Severity.HIGH, asset_id=10, first_detected=first,
                        metadata_={"oracle": {"opes_category": "high"}}))
    s.add(Vulnerability(id=101, title="b", severity=Severity.CRITICAL, asset_id=11, first_detected=first,
                        oracle_opes_score=9.1, metadata_={"oracle": {"opes_category": "critical", "opes_score": 9.1}}))
    s.add(Vulnerability(id=102, title="c", severity=Severity.LOW, asset_id=12, first_detected=first,
                        metadata_={"delphi": {"priority": "low"}}))
    s.add(Vulnerability(id=103, title="d", severity=Severity.LOW, asset_id=12, first_detected=first,
                        status=VulnerabilityStatus.RESOLVED, metadata_={"oracle": {"opes_category": "critical"}}))
    s.commit()
    s.close()
    return factory


def test_backfill_sets_columns_without_re_evaluating_severity(Session):
    from app.services.severity_evaluation import run_final_priority_backfill

    assert run_final_priority_backfill(Session)["selected"] == 4
    assert run_final_priority_backfill(Session)["selected"] == 0  # done once per grid version
    s = Session()
    got = {v.id: (v.final_priority, v.cmdb_gap) for v in s.query(Vulnerability)}
    assert got == {100: ("critical", False), 101: ("critical", True), 102: ("info", True), 103: ("critical", True)}
    v100 = s.get(Vulnerability, 100)
    assert v100.sev_evaluated_at is None  # severity untouched
    assert (v100.final_priority_due_at - v100.first_detected).days == 7
    assert v100.metadata_["final_priority"]["impact_reason"] == "Business application (Payments) tier 1 (ServiceNow)"


def test_severity_evaluation_refreshes_final_priority_when_the_app_link_changes(Session):
    from app.services.severity_evaluation import evaluate_finding

    s = Session()
    v = s.get(Vulnerability, 101)
    evaluate_finding(s, v)
    assert (v.final_priority, v.cmdb_gap) == ("critical", True)
    s.add(BusinessApplication(id=6, organization_id=1, source="servicenow", external_id="int", name="Intranet",
                              criticality_level=4))
    s.get(Asset, 11).business_app_id = 6
    s.flush()
    evaluate_finding(s, v)
    assert (v.final_priority, v.cmdb_gap) == ("high", False)  # P0 × tier 4


@pytest.fixture()
def client(Session):
    from app.api import deps
    from app.api.routes import business_apps, vulnerabilities
    from app.db.database import get_db
    from app.models.user import User, UserRole
    from app.services.severity_evaluation import run_final_priority_backfill

    run_final_priority_backfill(Session)
    api = FastAPI()
    api.include_router(vulnerabilities.router)
    api.include_router(business_apps.router)

    def db_override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    user = User(id=1, email="a@acme.com", username="a", hashed_password="x", organization_id=1,
                is_superuser=False, role=UserRole.ANALYST)
    api.dependency_overrides[get_db] = db_override
    api.dependency_overrides[deps.get_current_active_user] = lambda: user
    api.dependency_overrides[deps.require_analyst] = lambda: user
    return TestClient(api)


def test_list_filters_and_sorts_by_final_priority(client):
    rows = client.get("/vulnerabilities/", params={"sort": "priority", "limit": 10}).json()
    assert [r["final_priority"] for r in rows] == ["critical", "critical", "critical", "info"]
    assert rows[-1]["id"] == 102
    assert rows[0]["final_priority_detail"]["version"] == fp.VERSION
    crit = client.get("/vulnerabilities/", params={"final_priority": "critical", "status": "open"}).json()
    assert sorted(r["id"] for r in crit) == [100, 101]
    gap = client.get("/vulnerabilities/", params={"cmdb_gap": "true"}).json()
    assert sorted(r["id"] for r in gap) == [101, 102, 103]


def test_cmdb_gap_queue_puts_the_most_urgent_unlinked_asset_first(client):
    queue = client.get("/business-apps/cmdb-gap").json()
    assert [(q["asset"], q["top_priority"], q["open_findings"]) for q in queue] == [
        ("old.acme.com", "critical", 1),
        ("blog.acme.com", "info", 1),  # the resolved critical doesn't count
    ]
