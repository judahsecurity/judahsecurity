"""Remediation routes only expose findings in the caller's organization."""

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.api import deps  # noqa: E402
from app.api.routes import remediation  # noqa: E402
from app.db.database import Base, get_db  # noqa: E402
import app.models  # noqa: E402,F401
from app.models.asset import Asset, AssetType  # noqa: E402
from app.models.netblock import Netblock  # noqa: E402
from app.models.organization import Organization  # noqa: E402
from app.models.user import User  # noqa: E402
from app.models.vulnerability import Severity, Vulnerability  # noqa: E402

ACME_FINDING = 100
GLOBEX_FINDING = 200


@pytest.fixture()
def setup():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, Netblock.__table__, Asset.__table__, Vulnerability.__table__,
    ])
    Session = sessionmaker(bind=engine)
    s = Session()
    s.add_all([Organization(id=1, name="Acme"), Organization(id=2, name="Globex")])
    s.add_all([
        Asset(id=10, name="acme.com", value="acme.com", asset_type=AssetType.DOMAIN, organization_id=1),
        Asset(id=20, name="globex.com", value="globex.com", asset_type=AssetType.DOMAIN, organization_id=2),
    ])
    s.add_all([
        Vulnerability(id=ACME_FINDING, title="SSH exposed", severity=Severity.HIGH, asset_id=10,
                      detected_by="nuclei", remediation="acme fix", metadata_={"port": 22}),
        Vulnerability(id=GLOBEX_FINDING, title="Globex secret panel", severity=Severity.CRITICAL,
                      asset_id=20, detected_by="nuclei", remediation="globex internal notes",
                      metadata_={}),
    ])
    s.commit()
    s.close()

    app = FastAPI()
    app.include_router(remediation.router)

    def db_override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_override
    state = {"user": None}
    app.dependency_overrides[deps.get_current_active_user] = lambda: state["user"]

    def as_user(org_id, superuser=False):
        state["user"] = User(id=org_id or 99, email=f"u{org_id}@x.test", username=f"u{org_id}",
                             hashed_password="x", organization_id=org_id, is_superuser=superuser)
        return TestClient(app)

    return as_user, Session


def test_get_remediation_for_other_org_finding_is_404(setup):
    as_user, _ = setup
    client = as_user(1)
    assert client.get(f"/remediation/for-finding/{ACME_FINDING}").status_code == 200
    resp = client.get(f"/remediation/for-finding/{GLOBEX_FINDING}")
    assert resp.status_code == 404
    assert "globex" not in resp.text.lower()


def test_assign_playbook_to_other_org_finding_is_404_and_unchanged(setup):
    as_user, Session = setup
    client = as_user(1)
    ok = client.post(f"/remediation/for-finding/{ACME_FINDING}/assign", params={"playbook_id": "exposed-ssh"})
    assert ok.status_code == 200 and ok.json()["success"] is True

    resp = client.post(f"/remediation/for-finding/{GLOBEX_FINDING}/assign", params={"playbook_id": "exposed-ssh"})
    assert resp.status_code == 404

    s = Session()
    try:
        assert s.get(Vulnerability, GLOBEX_FINDING).remediation == "globex internal notes"
        assert s.get(Vulnerability, ACME_FINDING).metadata_["assigned_playbook"] == "exposed-ssh"
    finally:
        s.close()


def test_superuser_can_reach_any_finding(setup):
    as_user, _ = setup
    client = as_user(None, superuser=True)
    assert client.get(f"/remediation/for-finding/{GLOBEX_FINDING}").status_code == 200


def test_user_without_org_cannot_reach_findings(setup):
    as_user, _ = setup
    client = as_user(None)
    assert client.get(f"/remediation/for-finding/{ACME_FINDING}").status_code == 404


def test_stats_only_count_own_org(setup):
    as_user, _ = setup
    assert as_user(1).get("/remediation/stats").json()["total_findings"] == 1
    assert as_user(1).get("/remediation/stats", params={"organization_id": 2}).status_code == 403
    assert as_user(None, superuser=True).get("/remediation/stats").json()["total_findings"] == 2


@pytest.mark.parametrize("path", ["/remediation/workload", "/remediation/prioritized-list"])
def test_workload_and_prioritized_list_are_org_scoped(setup, path):
    as_user, _ = setup
    client = as_user(1)
    body = client.get(path).json()
    assert "Globex" not in str(body) and "SSH exposed" in str(body)
    assert client.get(path, params={"organization_id": 2}).status_code == 403

    su = as_user(None, superuser=True)
    assert "Globex" in str(su.get(path, params={"organization_id": 2}).json())
