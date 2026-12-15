"""s1-tenancy-auth item 3: custom Nuclei templates stay inside the caller's organization."""

import pytest

from _tenancy_harness import build
from app.api.routes import custom_templates
from app.models.custom_nuclei_template import CustomNucleiTemplate

YAML = "id: t-a\ninfo:\n  name: a\n  severity: low\n"


@pytest.fixture()
def t(monkeypatch):
    monkeypatch.setattr(custom_templates, "sync_template_file", lambda *a, **k: None)
    monkeypatch.setattr(custom_templates, "remove_template_file", lambda *a, **k: None)
    t = build(custom_templates.router)
    t.tpl_a = CustomNucleiTemplate(organization_id=t.org_a.id, template_id="t-a", name="A",
                                   template_yaml=YAML, status="draft")
    t.tpl_b = CustomNucleiTemplate(organization_id=t.org_b.id, template_id="t-b", name="B",
                                   template_yaml=YAML, status="draft")
    t.db.add_all([t.tpl_a, t.tpl_b])
    t.db.commit()
    return t


def _base(t):
    prefix = custom_templates.router.prefix
    return f"/api/v1{prefix}"


def test_by_id_routes_cross_org_404(t):
    c, base, tid = t.client, _base(t), t.tpl_a.id
    hb, ha = t.h(t.user_b), t.h(t.user_a)
    assert c.get(f"{base}/{tid}", headers=hb).status_code == 404
    assert c.put(f"{base}/{tid}", json={"template_yaml": "pwned"}, headers=hb).status_code == 404
    assert c.post(f"{base}/{tid}/activate?skip_validation=true", headers=hb).status_code == 404
    assert c.post(f"{base}/{tid}/disable", headers=hb).status_code == 404
    assert c.delete(f"{base}/{tid}", headers=hb).status_code == 404
    t.db.expire_all()
    row = t.db.get(CustomNucleiTemplate, tid)
    assert row.template_yaml == YAML and row.status == "draft"

    assert c.get(f"{base}/{tid}", headers=ha).json()["name"] == "A"
    assert c.put(f"{base}/{tid}", json={"name": "A2"}, headers=ha).json()["name"] == "A2"
    assert c.post(f"{base}/{tid}/activate?skip_validation=true", headers=ha).json() == {"status": "active"}
    assert c.post(f"{base}/{tid}/disable", headers=ha).status_code == 200
    assert c.delete(f"{base}/{tid}", headers=ha).json() == {"deleted": True}


def test_list_and_create_pinned_to_caller_org(t):
    c, base, hb = t.client, _base(t), t.h(t.user_b)
    assert [r["id"] for r in c.get(base, headers=hb).json()] == [t.tpl_b.id]
    assert c.get(f"{base}?organization_id={t.org_a.id}", headers=hb).status_code == 403
    body = {"template_id": "x", "name": "x", "template_yaml": YAML}
    assert c.post(base, json={**body, "organization_id": t.org_a.id}, headers=hb).status_code == 403
    r = c.post(base, json=body, headers=hb)
    assert r.status_code == 200 and r.json()["organization_id"] == t.org_b.id
    r = c.post(f"{base}/generate", json={"organization_id": t.org_a.id, "vulnerability_description": "x"},
               headers=hb)
    assert r.status_code == 403
    r = c.post(f"{base}/refine", json={"organization_id": t.org_a.id, "template_logic_issue": "x",
                                       "template_id": "t-a"}, headers=hb)
    assert r.status_code == 403
