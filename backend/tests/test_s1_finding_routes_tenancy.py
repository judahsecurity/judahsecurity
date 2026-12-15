"""s1-tenancy-auth item 4: finding-by-id and scan/job-by-id routes check the org."""

import pytest

from _tenancy_harness import build
from app.api.routes import delphi, llm_red_team, mitre, recon, remediation, scoring
from app.models.asset import Asset, AssetType
from app.models.scan import Scan, ScanStatus, ScanType
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.services import recon_jobs_service as jobs

DENIED = (403, 404)


class _Pipeline:
    def __init__(self):
        self.ids = []

    def submit(self, vuln_id, severity=None, force=False):
        self.ids.append(vuln_id)
        return True


class _Enricher:
    def __init__(self):
        self.ids = []

    def enrich_and_update(self, vuln_id):
        self.ids.append(vuln_id)
        return {"error": "stub"}


@pytest.fixture()
def t(monkeypatch):
    t = build(remediation.router, scoring.router, delphi.router, mitre.router,
              llm_red_team.router, recon.router)
    db = t.db
    t.asset_a = Asset(name="a.example", value="a.example", asset_type=AssetType.DOMAIN,
                      organization_id=t.org_a.id)
    t.asset_b = Asset(name="b.example", value="b.example", asset_type=AssetType.DOMAIN,
                      organization_id=t.org_b.id)
    db.add_all([t.asset_a, t.asset_b])
    db.flush()
    t.vuln_a = Vulnerability(title="SQLi A", severity=Severity.HIGH, asset_id=t.asset_a.id,
                             status=VulnerabilityStatus.OPEN, remediation="original")
    t.vuln_b = Vulnerability(title="SQLi B", severity=Severity.HIGH, asset_id=t.asset_b.id,
                             status=VulnerabilityStatus.OPEN)
    t.scan_a = Scan(name="LLM A", scan_type=ScanType.LLM_RED_TEAM, organization_id=t.org_a.id,
                    targets=["https://a.example"], config={"endpoints": [{"auth_token": "tok"}]},
                    status=ScanStatus.COMPLETED)
    db.add_all([t.vuln_a, t.vuln_b, t.scan_a])
    db.commit()
    t.pipeline = _Pipeline()
    monkeypatch.setattr(scoring, "get_scoring_pipeline", lambda: t.pipeline)
    t.delphi = _Enricher()
    monkeypatch.setattr(delphi, "get_delphi_service", lambda: t.delphi)
    t.mitre = _Enricher()
    monkeypatch.setattr(mitre, "get_mitre_service", lambda: t.mitre)
    return t


def test_remediation_for_finding(t):
    c, vid = t.client, t.vuln_a.id
    assert c.get(f"/api/v1/remediation/for-finding/{vid}", headers=t.h(t.user_b)).status_code in DENIED
    from app.services.remediation_playbook_service import REMEDIATION_PLAYBOOKS

    pid = next(iter(REMEDIATION_PLAYBOOKS)) if isinstance(REMEDIATION_PLAYBOOKS, dict) \
        else REMEDIATION_PLAYBOOKS[0].id
    r = c.post(f"/api/v1/remediation/for-finding/{vid}/assign", params={"playbook_id": pid},
               headers=t.h(t.user_b))
    assert r.status_code in DENIED
    t.db.expire_all()
    assert t.db.get(Vulnerability, vid).remediation == "original"

    assert c.get(f"/api/v1/remediation/for-finding/{vid}", headers=t.h(t.user_a)).status_code == 200
    r = c.post(f"/api/v1/remediation/for-finding/{vid}/assign", params={"playbook_id": pid},
               headers=t.h(t.user_a))
    assert r.status_code == 200


def test_remediation_aggregates_scoped(t):
    c = t.client
    assert c.get("/api/v1/remediation/stats", headers=t.h(t.user_b)).json()["total_findings"] == 1
    rows = c.get("/api/v1/remediation/prioritized-list", headers=t.h(t.user_b)).json()
    assert {f["id"] for f in rows["findings"]} == {t.vuln_b.id}
    assert c.get(f"/api/v1/remediation/prioritized-list?organization_id={t.org_a.id}",
                 headers=t.h(t.user_b)).status_code == 403
    assert c.get(f"/api/v1/remediation/workload?organization_id={t.org_a.id}",
                 headers=t.h(t.user_b)).status_code == 403


def test_scoring_routes(t):
    c, vid = t.client, t.vuln_a.id
    assert c.post(f"/api/v1/scoring/submit/{vid}", headers=t.h(t.user_b)).status_code in DENIED
    assert c.post("/api/v1/scoring/batch", json={"organization_id": t.org_a.id},
                  headers=t.h(t.user_b)).status_code == 403
    assert c.post(f"/api/v1/scoring/rescore-all/{t.org_a.id}", headers=t.h(t.user_b)).status_code == 403
    assert t.pipeline.ids == []
    assert c.post(f"/api/v1/scoring/submit/{vid}", headers=t.h(t.user_a)).status_code == 200
    r = c.post("/api/v1/scoring/batch", json={}, headers=t.h(t.user_b))
    assert r.status_code == 200
    assert t.pipeline.ids == [vid, t.vuln_b.id]


def test_delphi_and_mitre_enrich(t):
    c, vid = t.client, t.vuln_a.id
    assert c.post(f"/api/v1/delphi/enrich/{vid}", headers=t.h(t.user_b)).status_code in DENIED
    assert c.post(f"/api/v1/mitre/enrich/{vid}", headers=t.h(t.user_b)).status_code in DENIED
    assert t.delphi.ids == [] and t.mitre.ids == []
    c.post(f"/api/v1/delphi/enrich/{vid}", headers=t.h(t.user_a))
    c.post(f"/api/v1/mitre/enrich/{vid}", headers=t.h(t.user_a))
    assert t.delphi.ids == [vid] and t.mitre.ids == [vid]


def test_llm_red_team_scan(t):
    c, sid = t.client, t.scan_a.id
    assert c.get(f"/api/v1/llm-red-team/scan/{sid}", headers=t.h(t.user_b)).status_code == 404
    r = c.get(f"/api/v1/llm-red-team/scan/{sid}", headers=t.h(t.user_a))
    assert r.status_code == 200 and r.json()["name"] == "LLM A"
    r = c.post("/api/v1/llm-red-team/scan", json={"target_url": "https://x.example",
                                                  "organization_id": t.org_a.id},
               headers=t.h(t.user_b))
    assert r.status_code == 403


def test_recon_job(t, monkeypatch):
    view = jobs.JobView(id="job-1", url="https://a.example", status="done",
                        organization_id=t.org_a.id, session_id="sess-a",
                        result={"auth_session": {"cookie": "x"}})
    monkeypatch.setattr(jobs, "get_job", lambda job_id: view if job_id == "job-1" else None)
    c = t.client
    assert c.get("/api/v1/recon/jobs/job-1", headers=t.h(t.user_b)).status_code == 404
    assert c.get("/api/v1/recon/jobs/job-1", headers=t.h(t.user_a)).json()["session_id"] == "sess-a"
    # an analyst JWT acting as a worker cannot complete another org's job
    r = c.post("/api/v1/recon/jobs/job-1/complete", json={"success": False, "error": "x"},
               headers=t.h(t.user_b))
    assert r.status_code == 404

    seen = {}

    def fake_claim(*, worker_kind, worker_id, organization_id=None):
        seen["org"] = organization_id
        return None

    monkeypatch.setattr(jobs, "claim_next_job", fake_claim)
    c.get("/api/v1/recon/jobs/next", params={"worker": "ubuntu", "worker_id": "w"}, headers=t.h(t.user_b))
    assert seen["org"] == t.org_b.id
