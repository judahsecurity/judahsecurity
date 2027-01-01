"""Stats endpoints aggregate in SQL. Needs Postgres: set AGENT_TEST_POSTGRES_URL."""

import os
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401 - registers every table
from app.api.deps import get_current_active_user
from app.api.routes.assets import router as assets_router
from app.api.routes.assets import get_assets_geo_stats_early, get_technology_statistics
from app.api.routes.vulnerabilities import get_remediation_efficiency
from app.db.database import Base, get_db
from app.db.url import sqlalchemy_database_url
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.technology import Technology
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus

POSTGRES_URL = os.environ.get("AGENT_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not POSTGRES_URL, reason="set AGENT_TEST_POSTGRES_URL")

ADMIN = SimpleNamespace(is_superuser=True, organization_id=None)


@pytest.fixture
def db():
    schema = f"stats_{uuid.uuid4().hex[:12]}"
    url = sqlalchemy_database_url(POSTGRES_URL)
    admin = create_engine(url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"CREATE SCHEMA {schema}"))
    engine = create_engine(url, connect_args={"options": f"-csearch_path={schema}"})
    try:
        Base.metadata.create_all(engine)
        session = sessionmaker(bind=engine)()
        session.add_all([Organization(id=1, name="One"), Organization(id=2, name="Two")])
        session.commit()
        yield session
        session.close()
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        admin.dispose()


def user(org):
    return SimpleNamespace(is_superuser=False, organization_id=org)


def asset(org, value, **kw):
    return Asset(organization_id=org, name=value, value=value, asset_type=AssetType.DOMAIN, **kw)


def query_count(db, call):
    statements = []

    def record(conn, cursor, statement, *args):
        statements.append(statement)

    event.listen(db.get_bind(), "before_cursor_execute", record)
    try:
        call()
    finally:
        event.remove(db.get_bind(), "before_cursor_execute", record)
    return len(statements)


def test_geo_stats(db):
    here = {"latitude": "1", "longitude": "2"}
    db.add_all([
        asset(1, "a", country="France", city="Paris", region="EMEA", **here),
        asset(1, "b", country="France", city="Paris", region="EMEA", **here),
        asset(1, "c", country="", country_code="DE", city="", region="", **here),
        asset(1, "d", **here),
        asset(1, "e", country="France", latitude="", longitude="2"),
        asset(1, "f", country="France"),
        asset(2, "g", country="Japan", city="Tokyo", region="APAC", **here),
    ])
    db.commit()

    got = get_assets_geo_stats_early(None, db, user(1))
    assert (got["total"], got["with_geo"], got["without_geo"]) == (6, 4, 2)
    assert got["by_country"] == {"France": 2, "DE": 1, "Unknown": 1}
    assert got["by_region"] == {"EMEA": 2, "Unknown": 2}
    assert got["by_city"] == {"Paris, France": 2}
    assert got["coverage_percent"] == 66.7
    assert get_assets_geo_stats_early(None, db, ADMIN)["total"] == 7
    assert get_assets_geo_stats_early(2, db, ADMIN)["by_country"] == {"Japan": 1}


def test_technology_stats_do_not_query_per_asset(db):
    nginx = Technology(name="nginx", slug="nginx", categories=["Web servers", "Caching"])
    php = Technology(name="PHP", slug="php", categories=[])
    db.add_all([asset(1, f"a{i}", technologies=[nginx]) for i in range(20)])
    db.add_all([asset(1, "both", technologies=[nginx, php]), asset(1, "none"),
                asset(2, "other", technologies=[nginx])])
    db.commit()

    got = get_technology_statistics(None, db, user(1))
    assert got["total_assets_with_technology"] == 21
    assert got["unique_technologies"] == 2
    assert got["technologies"][0] == {
        "name": "nginx", "count": 21, "slug": "nginx", "categories": ["Web servers", "Caching"]}
    assert got["by_category"] == {"Web servers": 21, "Caching": 21, "Other": 1}
    assert get_technology_statistics(None, db, ADMIN)["total_assets_with_technology"] == 22
    assert query_count(db, lambda: get_technology_statistics(None, db, user(1))) == 2


def test_remediation_efficiency_average(db):
    now = datetime.utcnow()
    one, two = asset(1, "a"), asset(2, "b")

    def resolved(target, first, ago=1):
        return Vulnerability(title="t", severity=Severity.HIGH, asset=target, first_detected=first,
                             resolved_at=now - timedelta(days=ago), status=VulnerabilityStatus.RESOLVED)

    missing = resolved(one, now)
    db.add_all([
        resolved(one, now - timedelta(days=3)),   # 2 days
        resolved(one, now - timedelta(days=5)),   # 4 days
        resolved(one, now),                       # resolved before detected: not averaged
        missing,
        resolved(one, now - timedelta(days=90), ago=60),  # outside the period
        resolved(two, now - timedelta(days=11)),  # other organization
    ])
    db.commit()
    missing.first_detected = None
    db.commit()

    got = get_remediation_efficiency(30, db, user(1))
    assert got["resolved_findings"] == 4
    assert got["mttr_days"] == got["avg_resolution_time_days"] == 3.0
    assert get_remediation_efficiency(30, db, user(99))["mttr_days"] is None


def test_scans_have_an_index_for_the_scan_list(db):
    indexes = {i["name"]: i["column_names"] for i in inspect(db.get_bind()).get_indexes("scans")}
    assert indexes["ix_scans_org_created"] == ["organization_id", "created_at"]


def client(db, org, role="analyst"):
    api = FastAPI()
    api.include_router(assets_router)
    who = SimpleNamespace(is_superuser=False, organization_id=org, role=role, is_active=True)
    api.dependency_overrides[get_current_active_user] = lambda: who
    api.dependency_overrides[get_db] = lambda: db
    return TestClient(api)


def test_literal_asset_routes_are_reachable_and_scoped(db):
    db.add_all([
        asset(1, "mine.example", region="Europe", country="France", root_domain="mine.example"),
        asset(2, "other.example", region="Europe", country="France", root_domain="other.example"),
        Asset(organization_id=1, name="192.0.2.1", value="192.0.2.1", asset_type=AssetType.IP_ADDRESS),
    ])
    db.commit()
    mine = client(db, 1)

    def get(path, **params):
        response = mine.get(f"/assets{path}", params=params)
        assert response.status_code == 200, (path, response.text)
        return response.json()

    assert get("/technology-stats")["total_assets_with_technology"] == 0
    assert [d["root_domain"] for d in get("/domain-stats")["domains"]] == ["mine.example"]
    assert [a["value"] for a in get("/by-country", country="France")["items"]] == ["mine.example"]
    assert get("/by-region", region="Europe")["targets"] == ["mine.example"]
    assert get("/regions")["total_with_region"] == 1
    assert [i["ip"] for i in get("/ip-assets", organization_id=1)["ips"]] == ["192.0.2.1"]
    assert mine.get("/assets/ip-assets", params={"organization_id": 2}).status_code == 403

    # A user with no organization sees nothing, not every organization's totals.
    nobody = client(db, None)
    assert nobody.get("/assets/regions").json()["total_with_region"] == 0
    assert nobody.get("/assets/domain-stats").json()["domains"] == []

    asset_id = db.query(Asset.id).filter(Asset.value == "mine.example").scalar()
    assert get(f"/{asset_id}")["value"] == "mine.example"


def test_bulk_out_of_scope_delete_stays_unreachable(db):
    """It is irreversible and has never been reachable; enabling it is a separate decision."""
    db.add(asset(1, "keep", in_scope=False))
    db.commit()
    response = client(db, 1).delete("/assets/out-of-scope", params={"organization_id": 1, "confirm": True})
    assert response.status_code == 422
    assert db.query(Asset).count() == 1
