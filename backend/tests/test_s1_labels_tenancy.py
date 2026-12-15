"""s1-tenancy-auth item 1: label routes stay inside the caller's organization."""

import pytest

from _tenancy_harness import build
from app.api.routes.labels import router
from app.models.asset import Asset, AssetType
from app.models.label import Label


@pytest.fixture()
def t():
    t = build(router)
    db = t.db
    t.asset_a = Asset(name="a.example", value="a.example", asset_type=AssetType.DOMAIN,
                      organization_id=t.org_a.id)
    t.asset_b = Asset(name="b.example", value="b.example", asset_type=AssetType.DOMAIN,
                      organization_id=t.org_b.id)
    t.label_a = Label(name="crown", organization_id=t.org_a.id)
    t.label_b = Label(name="secret-b", organization_id=t.org_b.id)
    db.add_all([t.asset_a, t.asset_b, t.label_a, t.label_b])
    db.commit()
    t.label_a.assets.append(t.asset_a)
    t.label_b.assets.append(t.asset_b)
    db.commit()
    return t


def test_list_is_scoped_and_org_override_refused(t):
    c = t.client
    names = {row["name"] for row in c.get("/api/v1/labels/", headers=t.h(t.user_b)).json()}
    assert names == {"secret-b"}
    assert c.get(f"/api/v1/labels/?organization_id={t.org_a.id}", headers=t.h(t.user_b)).status_code == 403
    names = {row["name"] for row in c.get("/api/v1/labels/", headers=t.h(t.user_a)).json()}
    assert names == {"crown"}
    # superuser keeps the explicit override and sees all without one
    assert {r["name"] for r in c.get(f"/api/v1/labels/?organization_id={t.org_a.id}",
                                     headers=t.h(t.superuser)).json()} == {"crown"}
    assert len(c.get("/api/v1/labels/", headers=t.h(t.superuser)).json()) == 2


def test_get_update_delete_cross_org_404(t):
    c, lid = t.client, t.label_a.id
    hb, ha = t.h(t.user_b), t.h(t.user_a)
    assert c.get(f"/api/v1/labels/{lid}", headers=hb).status_code == 404
    assert c.put(f"/api/v1/labels/{lid}", json={"name": "pwned"}, headers=hb).status_code == 404
    assert c.delete(f"/api/v1/labels/{lid}", headers=hb).status_code == 404
    assert c.post(f"/api/v1/labels/{lid}/assets", json=[t.asset_b.id], headers=hb).status_code == 404
    assert c.delete(f"/api/v1/labels/{lid}/assets", params={"asset_ids": [t.asset_a.id]},
                    headers=hb).status_code == 404
    assert c.get(f"/api/v1/labels/by-asset/{t.asset_a.id}", headers=hb).status_code == 404

    assert c.get(f"/api/v1/labels/{lid}", headers=ha).json()["asset_ids"] == [t.asset_a.id]
    assert c.get(f"/api/v1/labels/by-asset/{t.asset_a.id}", headers=ha).status_code == 200
    assert c.put(f"/api/v1/labels/{lid}", json={"name": "jewels"}, headers=ha).json()["name"] == "jewels"
    assert c.delete(f"/api/v1/labels/{lid}", headers=ha).status_code == 204


def test_assign_refuses_foreign_assets(t):
    c, ha = t.client, t.h(t.user_a)
    r = c.post(f"/api/v1/labels/{t.label_a.id}/assets", json=[t.asset_a.id, t.asset_b.id], headers=ha)
    assert r.status_code == 404
    t.db.expire_all()
    assert [a.id for a in t.db.get(Label, t.label_a.id).assets] == [t.asset_a.id]


def test_bulk_assign_refuses_foreign_assets_and_labels(t):
    c, ha, hb = t.client, t.h(t.user_a), t.h(t.user_b)
    # org B tagging org A's asset with its own label
    r = c.post("/api/v1/labels/bulk-assign", headers=hb,
               json={"asset_ids": [t.asset_a.id], "add_labels": [t.label_b.id]})
    assert r.status_code == 404
    # org B removing org A's label from org A's asset
    r = c.post("/api/v1/labels/bulk-assign", headers=hb,
               json={"asset_ids": [t.asset_a.id], "remove_labels": [t.label_a.id]})
    assert r.status_code == 404
    # org A using org B's label on its own asset
    r = c.post("/api/v1/labels/bulk-assign", headers=ha,
               json={"asset_ids": [t.asset_a.id], "add_labels": [t.label_b.id]})
    assert r.status_code == 404
    t.db.expire_all()
    assert [lb.id for lb in t.db.get(Asset, t.asset_a.id).labels] == [t.label_a.id]

    r = c.post("/api/v1/labels/bulk-assign", headers=ha,
               json={"asset_ids": [t.asset_a.id], "remove_labels": [t.label_a.id]})
    assert r.status_code == 200 and r.json()["assets_updated"] == 1


def test_search_assets_scoped(t):
    c = t.client
    r = c.get("/api/v1/labels/search-assets", params={"label_ids": [t.label_a.id, t.label_b.id]},
              headers=t.h(t.user_b))
    assert r.status_code == 200
    assert [a["id"] for a in r.json()["assets"]] == [t.asset_b.id]
    r = c.get("/api/v1/labels/search-assets",
              params={"label_ids": [t.label_a.id], "organization_id": t.org_a.id}, headers=t.h(t.user_b))
    assert r.status_code == 403
    r = c.get("/api/v1/labels/search-assets", params={"label_ids": [t.label_a.id]}, headers=t.h(t.user_a))
    assert [a["id"] for a in r.json()["assets"]] == [t.asset_a.id]


def test_create_and_quick_create_pin_org(t):
    c, hb = t.client, t.h(t.user_b)
    assert c.post("/api/v1/labels/", json={"name": "x", "organization_id": t.org_a.id},
                  headers=hb).status_code == 403
    assert c.post("/api/v1/labels/quick-create",
                  params={"name": "crown", "organization_id": t.org_a.id}, headers=hb).status_code == 403
    # quick-create of an existing name in another org must not return that org's label
    r = c.post("/api/v1/labels/quick-create", params={"name": "crown"}, headers=hb)
    assert r.status_code == 200 and r.json()["organization_id"] == t.org_b.id
    assert r.json()["id"] != t.label_a.id
    r = c.post("/api/v1/labels/", json={"name": "new"}, headers=t.h(t.user_a))
    assert r.status_code == 201 and r.json()["organization_id"] == t.org_a.id
    r = c.post("/api/v1/labels/", json={"name": "new", "organization_id": t.org_a.id},
               headers=t.h(t.superuser))
    assert r.status_code == 400  # duplicate in org A, so superuser override targets org A
