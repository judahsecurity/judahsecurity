"""Severity evaluation + business application API flow for an analyst."""

import pytest
from datetime import datetime

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.api import deps  # noqa: E402
from app.api.routes import business_apps, vulnerabilities  # noqa: E402
from app.db.database import Base, get_db  # noqa: E402
import app.models  # noqa: E402,F401
from app.models.asset import Asset, AssetType  # noqa: E402
from app.models.business_application import BusinessApplication  # noqa: E402
from app.models.exposure_evidence import FindingSourceEvidence  # noqa: E402
from app.models.netblock import Netblock  # noqa: E402
from app.models.organization import Organization  # noqa: E402
from app.models.screenshot import Screenshot  # noqa: E402
from app.models.user import User  # noqa: E402
from app.models.vulnerability import Severity, Vulnerability  # noqa: E402
from app.models.vulnerability import VulnerabilityStatus  # noqa: E402
from app.models.jira_integration import JiraIntegration, JiraTicket  # noqa: E402
from app.models.servicenow_integration import ServiceNowIntegration, ServiceNowDelivery  # noqa: E402


@pytest.fixture()
def client(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, Netblock.__table__, BusinessApplication.__table__, Asset.__table__,
        Vulnerability.__table__, FindingSourceEvidence.__table__, Screenshot.__table__,
        JiraIntegration.__table__, JiraTicket.__table__,
        ServiceNowIntegration.__table__, ServiceNowDelivery.__table__,
    ])
    Session = sessionmaker(bind=engine)
    import app.db.database as database
    monkeypatch.setattr(database, "SessionLocal", Session)  # background backfill sessions
    from app.services import graph_service
    graph_refreshes = []
    monkeypatch.setattr(graph_service, "sync_business_layer", lambda *args: graph_refreshes.append(args))
    s = Session()
    s.add_all([Organization(id=1, name="Acme"), Organization(id=2, name="Globex")])
    s.add(Netblock(organization_id=1, inetnum="145.97.0.0 - 145.97.255.255", start_ip="145.97.0.0",
                   end_ip="145.97.255.255", cidr_notation="145.97.0.0/16", is_owned=True, in_scope=True))
    asset = Asset(id=10, name="portal.acme.com", value="portal.acme.com", asset_type=AssetType.DOMAIN,
                  organization_id=1, ip_address="145.97.10.10", is_public=True)
    other = Asset(id=20, name="globex.com", value="globex.com", asset_type=AssetType.DOMAIN, organization_id=2)
    s.add_all([asset, other])
    s.add(Vulnerability(id=100, title="Exposed admin panel", severity=Severity.HIGH, asset_id=10,
                        detected_by="nuclei", template_id="exposed-panels/admin", metadata_={}))
    s.add(Vulnerability(id=101, title="Old jQuery", severity=Severity.LOW, asset_id=10,
                        detected_by="nuclei", template_id="tech/jquery", metadata_={}))
    s.add(BusinessApplication(id=5, organization_id=1, source="servicenow", external_id="sys1",
                              app_id="APM0001234", name="Customer Portal",
                              business_criticality="1 - most critical", criticality_level=1))
    s.add(BusinessApplication(id=6, organization_id=2, source="servicenow", external_id="sys2",
                              app_id="APM0009999", name="Globex App", criticality_level=1))
    s.commit()
    s.close()

    app = FastAPI()
    app.include_router(vulnerabilities.router)
    app.include_router(business_apps.router)

    def db_override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    analyst = User(id=1, email="a@acme.com", username="a", hashed_password="x", organization_id=1, is_superuser=False)
    app.dependency_overrides[get_db] = db_override
    app.dependency_overrides[deps.get_current_active_user] = lambda: analyst
    app.dependency_overrides[deps.require_analyst] = lambda: analyst
    app.dependency_overrides[deps.require_admin] = lambda: analyst
    test_client = TestClient(app)
    test_client.graph_refreshes = graph_refreshes
    test_client.session_factory = Session
    return test_client


def test_worklist_queues_and_ticket_links(client):
    session = client.session_factory()
    session.query(Vulnerability).filter(Vulnerability.id == 100).update({"last_validation_verdict": "confirmed"})
    session.add_all([
        Vulnerability(id=102, title="Closed critical", severity=Severity.CRITICAL, asset_id=10,
                      status=VulnerabilityStatus.RESOLVED, metadata_={}),
        Vulnerability(id=103, title="Refuted high", severity=Severity.HIGH, asset_id=10,
                      last_validation_verdict="false_positive", metadata_={}),
        Vulnerability(id=104, title="Open port", severity=Severity.INFO, asset_id=10,
                      detected_by="port_scanner", metadata_={}),
        Vulnerability(id=105, title="Other tenant", severity=Severity.CRITICAL, asset_id=20,
                      metadata_={}),
        JiraIntegration(id=1, organization_id=1, hostname="acme.atlassian.net",
                        email="analyst@acme.com", api_token="test"),
        ServiceNowIntegration(id=1, organization_id=1,
                              webhook_url="https://acme.service-now.com/api/test"),
    ])
    session.flush()
    session.add_all([
        JiraTicket(integration_id=1, vulnerability_id=100, jira_issue_key="SEC-42",
                   jira_issue_url="https://acme.atlassian.net/browse/SEC-42", jira_project_key="SEC"),
        ServiceNowDelivery(integration_id=1, vulnerability_id=100, snow_number="INC123",
                           snow_url="https://acme.service-now.com/inc123", http_status=201),
        JiraTicket(integration_id=1, vulnerability_id=101, jira_issue_key="SEC-OLD",
                   jira_issue_url="https://acme.atlassian.net/browse/SEC-OLD", jira_project_key="SEC",
                   disconnected_at=datetime.utcnow()),
    ])
    session.commit()
    session.close()

    work = client.get("/vulnerabilities/worklist").json()
    assert work["counts"] == {"work": 2, "exposure": 1, "refuted": 1, "closed": 1}
    assert {row["id"] for row in work["items"]} == {100, 101}
    assert {ticket["key"] for row in work["items"] for ticket in row["tickets"]} == {"SEC-42", "INC123"}
    assert client.get("/vulnerabilities/worklist", params={"status": "demonstrated"}).json()["items"][0]["id"] == 100
    assert client.get("/vulnerabilities/worklist", params={"status": "detected"}).json()["items"][0]["id"] == 101
    assert client.get("/vulnerabilities/worklist", params={"queue": "refuted"}).json()["items"][0]["id"] == 103
    assert client.get("/vulnerabilities/worklist", params={"queue": "closed"}).json()["items"][0]["id"] == 102
    assert client.get("/vulnerabilities/worklist", params={"queue": "exposure", "severity": "exposure"}).json()["items"][0]["id"] == 104
    assert client.get("/vulnerabilities/worklist", params={"limit": 1, "skip": 1}).json()["total"] == 2


def test_analyst_flow(client):
    # "Evaluate severity" queues the findings; the severity worker scores them.
    assert client.post("/vulnerabilities/severity-evaluation/run", json={"only_missing": True}).json()["queued"] == 2
    import app.db.database as database
    from app.workers.severity_worker import tick
    assert tick(database.SessionLocal)["evaluated"] == 2
    summary = client.get("/vulnerabilities/severity-evaluation/summary").json()
    assert summary["triage"]["needs_analyst"] == 2 and summary["triage"]["not_evaluated"] == 0

    # The table shows the fields and filters to the triage queue.
    rows = client.get("/vulnerabilities/", params={"triage": "needs_analyst", "sort": "risk"}).json()
    assert len(rows) == 2
    row = next(r for r in rows if r["id"] == 100)
    assert row["sev_network_location"] == 4 and row["sev_status"] == "needs_analyst" and row["sev_pending"] >= 1

    # Linking the asset to its business application scores Business Impact for both findings.
    apps = client.get("/business-apps", params={"q": "APM0001"}).json()
    assert [a["app_id"] for a in apps] == ["APM0001234"]
    res = client.put("/business-apps/assets/10", json={"business_app_id": 5}).json()
    assert res["findings_updated"] == 2
    view = client.get("/vulnerabilities/100/risk-factors").json()
    bi = view["factors"]["business_impact"]
    assert (bi["score"], bi["source"]) == (4, "auto") and "Customer Portal" in bi["reason"]
    assert view["factors"]["network_location"]["rating"] == "Acme Hosted"

    # Analyst scores what's left → triaged, and the column follows.
    left = view["needs_analyst"]
    view = client.put("/vulnerabilities/100/risk-factors",
                      json={"factors": {k: {"score": 3, "note": "checked"} for k in left}}).json()
    assert view["status"] == "triaged"
    # Analysts choose ratings on findings; weights are only changed in organization settings.
    assert client.put("/vulnerabilities/100/risk-factors",
                      json={"weights": {"network_location": 4}}).status_code == 422
    assert client.get("/vulnerabilities/100/risk-factors").json()["score"] == view["score"]

    rows = client.get("/vulnerabilities/", params={"triage": "triaged"}).json()
    assert [r["id"] for r in rows] == [100]
    assert rows[0]["sev_score"] == pytest.approx(view["score"])
    assert rows[0]["business_app"]["app_id"] == "APM0001234" and rows[0]["business_app"]["inherited_from_asset"]


def test_analyst_link_sticks_until_handed_back_to_cmdb(client):
    res = client.put("/business-apps/assets/10", json={"business_app_id": 5}).json()
    assert res["link_source"] == "manual"
    assert client.graph_refreshes == [(1, [10])]  # attack paths pick up the new tier
    row = client.get("/vulnerabilities/100").json()
    assert row["business_app"]["link_source"] == "manual"

    # Clearing is also an analyst decision: CMDB must not re-link the asset.
    res = client.put("/business-apps/assets/10", json={"business_app_id": None}).json()
    assert (res["business_app"], res["link_source"]) == (None, "manual")

    # Handing it back keeps the current link until the next CMDB sync decides.
    client.put("/business-apps/assets/10", json={"business_app_id": 5})
    res = client.put("/business-apps/assets/10", json={"follow_cmdb": True}).json()
    assert (res["business_app"]["id"], res["link_source"]) == (5, "cmdb")
    row = client.get("/vulnerabilities/100").json()
    assert row["business_app"]["link_source"] == "cmdb"


def test_cannot_link_another_orgs_app(client):
    assert client.put("/business-apps/findings/100", json={"business_app_id": 6}).status_code == 404
    assert client.put("/business-apps/assets/20", json={"business_app_id": 5}).status_code == 403


def test_rating_options_and_saved_values_match_the_sheet(client):
    view = client.get("/vulnerabilities/100/risk-factors").json()
    for key, options in view["ratings"].items():
        assert set(options) == ({"2", "4"} if key == "network_location" else {"1", "2", "3", "4"})
        for score, rating in options.items():
            res = client.put("/vulnerabilities/100/risk-factors", json={"factors": {key: {"score": int(score)}}})
            assert res.status_code == 200
            factor = res.json()["factors"][key]
            assert (factor["score"], factor["rating"]) == (int(score), rating)


@pytest.mark.parametrize("bad", [0, -1, 5, 1.5, 2.0, True, False, "2", None])
def test_invalid_factor_scores_are_rejected_without_changing_the_finding(client, bad):
    before = client.get("/vulnerabilities/100/risk-factors").json()
    for key in before["ratings"]:
        res = client.put("/vulnerabilities/100/risk-factors", json={"factors": {key: {"score": bad}}})
        assert res.status_code == 422
    assert client.get("/vulnerabilities/100/risk-factors").json() == before


def test_network_rating_only_accepts_hosting_choices(client):
    for bad in (1, 3):
        assert client.put("/vulnerabilities/100/risk-factors",
                          json={"factors": {"network_location": {"score": bad}}}).status_code == 422


def test_opening_old_evaluation_refreshes_the_rating_scale(client):
    import app.db.database as database
    from app.services.severity_evaluation import EVALUATOR_VERSION

    client.get("/vulnerabilities/100/risk-factors")
    with database.SessionLocal() as db:
        v = db.get(Vulnerability, 100)
        meta = dict(v.metadata_)
        meta["severity_eval"] = {**meta["severity_eval"], "version": "sev/v1", "factors": {
            **meta["severity_eval"]["factors"], "vulnerability_severity": {"score": 0, "rating": "Informational"},
        }}
        meta["risk_overrides"] = {"factors": {"network_location": {"score": 1, "note": "Internal only"}}}
        v.metadata_ = meta
        db.commit()

    view = client.get("/vulnerabilities/100/risk-factors").json()
    assert view["auto_version"] == EVALUATOR_VERSION
    assert view["factors"]["vulnerability_severity"]["score"] == 3
    assert view["factors"]["network_location"]["score"] == 4
    assert "network_location" in view["needs_analyst"]
    with database.SessionLocal() as db:
        v = db.get(Vulnerability, 100)
        assert v.sev_vulnerability_severity == 3 and v.sev_network_location == 4
        assert v.metadata_["risk_overrides"]["factors"]["network_location"]["score"] == 1


def test_org_default_weights(client):
    import app.db.database as database
    from app.workers.severity_worker import tick

    client.post("/vulnerabilities/severity-evaluation/run", json={"only_missing": True})
    tick(database.SessionLocal)
    before = client.get("/vulnerabilities/101/risk-factors").json()
    assert before["weights"]["network_location"] == {"weight": 1, "source": "default", "default": 1}

    got = client.put("/vulnerabilities/severity-evaluation/weights", json={"weights": {"network_location": 4}}).json()
    assert got["weights"]["network_location"]["source"] == "organization"
    assert client.get("/vulnerabilities/severity-evaluation/weights").json()["weights"]["network_location"]["weight"] == 4
    assert client.put("/vulnerabilities/severity-evaluation/weights",
                      json={"weights": {"network_location": 0}}).status_code == 422

    # The org change queues its findings; the worker re-scores them.
    assert tick(database.SessionLocal)["evaluated"] == 2
    after = client.get("/vulnerabilities/101/risk-factors").json()
    assert after["weights"]["network_location"]["source"] == "organization"
    assert after["score"] != before["score"]

    # Resetting returns to the platform default.
    client.put("/vulnerabilities/severity-evaluation/weights", json={"weights": {"network_location": None}})
    assert client.get("/vulnerabilities/severity-evaluation/weights").json()["weights"]["network_location"]["source"] == "default"


def test_finding_detail_preserves_business_application_context(client):
    assert client.put("/business-apps/assets/10", json={"business_app_id": 5}).status_code == 200
    detail = client.get("/vulnerabilities/100").json()
    assert detail["business_app"]["app_id"] == "APM0001234"
    assert detail["business_app"]["inherited_from_asset"] is True
    assert detail["analyst_triage"]["pending"] == 4


def test_analyst_review_persists_and_rejects_stale_writes(client):
    detail = client.get("/vulnerabilities/100").json()
    review = detail["analyst_triage"]
    payload = {
        "task_id": "evidence", "expected_revision": review["revision"],
        "evidence_version": review["evidence_version"], "state": "reviewed", "decision": "confirm",
        "rationale": "Compared the recorded service response", "correction": "",
        "evidence_references": ["Finding #100: recorded response"],
    }
    result = client.put("/vulnerabilities/100/triage", json=payload)
    assert result.status_code == 200, result.text
    saved = client.get("/vulnerabilities/100/triage").json()
    assert saved["revision"] == review["revision"] + 1
    assert saved["pending"] == 3
    assert saved["history"][0]["reviewer_id"] == 1
    assert client.get("/vulnerabilities/100").json()["status"] == detail["status"]
    assert client.put("/vulnerabilities/100/triage", json=payload).status_code == 409
    payload["expected_revision"] = saved["revision"]
    assert client.put("/vulnerabilities/100/risk-factors", json={"factors": {"business_impact": {"score": 4}}}).status_code == 200
    assert client.put("/vulnerabilities/100/triage", json=payload).status_code == 409


def test_review_and_asset_context_respect_organization_access(client):
    import app.db.database as database
    with database.SessionLocal() as db:
        db.add(Vulnerability(id=200, title="Other organization finding", severity=Severity.HIGH, asset_id=20, metadata_={}))
        db.commit()
    for suffix in ("triage", "asset-context"):
        assert client.get(f"/vulnerabilities/200/{suffix}").status_code == 403
        assert client.get(f"/vulnerabilities/999/{suffix}").status_code == 404
    review = client.get("/vulnerabilities/100/triage").json()
    payload = {"task_id": "evidence", "expected_revision": review["revision"],
               "evidence_version": review["evidence_version"], "state": "draft"}
    assert client.put("/vulnerabilities/200/triage", json=payload).status_code == 403
    assert client.put("/vulnerabilities/100/triage", json={**payload, "reviewer_id": 99}).status_code == 422


def test_viewer_can_read_review_but_cannot_save(client):
    from app.models.user import UserRole
    viewer = client.app.dependency_overrides[deps.get_current_active_user]()
    viewer.role = UserRole.VIEWER
    del client.app.dependency_overrides[deps.require_analyst]
    review = client.get("/vulnerabilities/100/triage").json()
    payload = {"task_id": "evidence", "expected_revision": review["revision"],
               "evidence_version": review["evidence_version"], "state": "draft"}
    assert client.put("/vulnerabilities/100/triage", json=payload).status_code == 403
    assert client.get("/vulnerabilities/100/triage").json()["revision"] == review["revision"]


def test_mentioned_asset_links_stay_in_the_findings_organization(client):
    import app.db.database as database
    with database.SessionLocal() as db:
        db.add(Asset(id=30, name="192.0.2.30", value="192.0.2.30", asset_type=AssetType.IP_ADDRESS, organization_id=1))
        db.add(Asset(id=40, name="192.0.2.30", value="192.0.2.30", asset_type=AssetType.IP_ADDRESS, organization_id=2))
        db.get(Vulnerability, 100).description = "Endpoints: 192.0.2.30 and 192.0.2.99"
        db.commit()
    response = client.get("/vulnerabilities/100/asset-context")
    assert response.status_code == 200
    rows = response.json()["assets"]
    assert rows[0] == {"value": "portal.acme.com", "asset_id": 10, "relationship": "linked"}
    assert {"value": "192.0.2.30", "asset_id": 30, "relationship": "mentioned"} in rows
    assert {"value": "192.0.2.99", "asset_id": None, "relationship": "mentioned"} in rows
    assert not any(row["asset_id"] == 40 for row in rows)
