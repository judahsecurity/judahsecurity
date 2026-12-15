"""s1-tenancy-auth item 2: acquisitions stay inside the caller's organization."""

import pytest

from _tenancy_harness import build
from app.api.routes.acquisitions import router
from app.models.acquisition import Acquisition
from app.models.api_config import APIConfig


@pytest.fixture()
def t():
    t = build(router)
    t.acq_a = Acquisition(organization_id=t.org_a.id, target_name="Target A", target_domains=[])
    t.acq_b = Acquisition(organization_id=t.org_b.id, target_name="Target B", target_domains=[])
    t.db.add_all([t.acq_a, t.acq_b])
    t.db.commit()
    return t


def test_by_id_routes_cross_org_404(t):
    c, aid, hb, ha = t.client, t.acq_a.id, t.h(t.user_b), t.h(t.user_a)
    assert c.get(f"/api/v1/acquisitions/{aid}", headers=hb).status_code == 404
    assert c.put(f"/api/v1/acquisitions/{aid}", json={"target_name": "x"}, headers=hb).status_code == 404
    assert c.post(f"/api/v1/acquisitions/{aid}/add-domain", params={"domain": "evil.example"},
                  headers=hb).status_code == 404
    assert c.post(f"/api/v1/acquisitions/{aid}/discover-domains", headers=hb).status_code == 404
    assert c.get(f"/api/v1/acquisitions/{aid}/assets", headers=hb).status_code == 404
    assert c.delete(f"/api/v1/acquisitions/{aid}", headers=hb).status_code == 404
    t.db.expire_all()
    row = t.db.get(Acquisition, aid)
    assert row is not None and row.target_name == "Target A" and not row.target_domains

    assert c.get(f"/api/v1/acquisitions/{aid}", headers=ha).status_code == 200
    assert c.put(f"/api/v1/acquisitions/{aid}", json={"target_name": "A2"}, headers=ha).status_code == 200
    r = c.post(f"/api/v1/acquisitions/{aid}/add-domain", params={"domain": "a.example"}, headers=ha)
    assert r.status_code == 200 and "a.example" in r.json()["domains"]
    assert c.get(f"/api/v1/acquisitions/{aid}/assets", headers=ha).status_code == 200
    assert c.delete(f"/api/v1/acquisitions/{aid}", headers=ha).status_code == 204


def test_list_summary_and_create_pinned_to_caller_org(t):
    c, hb = t.client, t.h(t.user_b)
    assert [a["id"] for a in c.get("/api/v1/acquisitions/", headers=hb).json()] == [t.acq_b.id]
    assert c.get(f"/api/v1/acquisitions/?organization_id={t.org_a.id}", headers=hb).status_code == 403
    assert c.get("/api/v1/acquisitions/summary", headers=hb).json()["total_acquisitions"] == 1
    assert c.get(f"/api/v1/acquisitions/summary?organization_id={t.org_a.id}",
                 headers=hb).status_code == 403
    r = c.post("/api/v1/acquisitions/", json={"organization_id": t.org_a.id, "target_name": "Implant"},
               headers=hb)
    assert r.status_code == 403
    r = c.post("/api/v1/acquisitions/", json={"target_name": "Own"}, headers=hb)
    assert r.status_code == 201 and r.json()["organization_id"] == t.org_b.id
    # superuser override is kept
    r = c.post("/api/v1/acquisitions/", json={"organization_id": t.org_a.id, "target_name": "Admin"},
               headers=t.h(t.superuser))
    assert r.status_code == 201 and r.json()["organization_id"] == t.org_a.id


def test_tracxn_import_uses_only_callers_key(t, monkeypatch):
    seen = {}

    async def fake_fetch(org_name, api_key, limit=50):
        seen["key"] = api_key
        return {"acquisitions": [{"target_name": "Imported", "tracxn_id": "tx-1"}]}

    import app.services.tracxn_service as tracxn

    monkeypatch.setattr(tracxn, "fetch_acquisitions_for_org", fake_fetch)
    cfg = APIConfig(organization_id=t.org_a.id, service_name="tracxn")
    cfg.set_api_key("org-a-tracxn-key")
    t.db.add(cfg)
    t.db.commit()
    c = t.client

    # org B has no key: refused, and org A's key is never used
    r = c.post("/api/v1/acquisitions/import-from-tracxn", params={"organization_name": "Acme"},
               headers=t.h(t.user_b))
    assert r.status_code == 400 and "key" not in seen
    r = c.post("/api/v1/acquisitions/import-from-tracxn",
               params={"organization_name": "Acme", "organization_id": t.org_a.id}, headers=t.h(t.user_b))
    assert r.status_code == 403 and "key" not in seen

    r = c.post("/api/v1/acquisitions/import-from-tracxn", params={"organization_name": "Acme"},
               headers=t.h(t.user_a))
    assert r.status_code == 200 and r.json()["imported"] == 1
    assert seen["key"] == "org-a-tracxn-key"
    names = {a.target_name for a in t.db.query(Acquisition).filter_by(organization_id=t.org_a.id)}
    assert "Imported" in names
