"""s1-tenancy-auth item 5: two-org tests for the routes the sweep fixed."""

import pytest

from _tenancy_harness import build
from app.api.routes import (
    app_structure,
    discovery,
    external_discovery,
    netblocks,
    screenshots,
    users,
    vulnerabilities,
)
from app.models.asset import Asset, AssetType
from app.models.netblock import Netblock
from app.models.scan import Scan, ScanStatus, ScanType
from app.models.user import User, UserRole
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus

DENIED = (403, 404)


@pytest.fixture()
def t():
    t = build(users.router, vulnerabilities.router, discovery.router, external_discovery.router,
              netblocks.router, app_structure.router, screenshots.router)
    db = t.db
    t.asset_a = Asset(name="a.example", value="a.example", asset_type=AssetType.DOMAIN,
                      organization_id=t.org_a.id, metadata_={"whois": {"registrar": "x"}})
    db.add(t.asset_a)
    db.flush()
    t.vuln_a = Vulnerability(title="XSS", severity=Severity.HIGH, asset_id=t.asset_a.id,
                             status=VulnerabilityStatus.OPEN)
    t.victim = User(email="v@example.com", username="victim", hashed_password="x",
                    role=UserRole.VIEWER, organization_id=t.org_a.id, is_active=True)
    t.nb_a = Netblock(organization_id=t.org_a.id, inetnum="192.0.2.0 - 192.0.2.255",
                      start_ip="192.0.2.0", end_ip="192.0.2.255", cidr_notation="192.0.2.0/24",
                      in_scope=True)
    t.scan_a = Scan(name="katana A", scan_type=ScanType.KATANA, organization_id=t.org_a.id,
                    status=ScanStatus.COMPLETED, results={"urls": ["https://a.example/secret"]})
    db.add_all([t.vuln_a, t.victim, t.nb_a, t.scan_a])
    db.commit()
    return t


def test_org_admin_cannot_manage_other_orgs_users(t):
    c, hb, ha = t.client, t.h(t.user_b), t.h(t.user_a)
    vid = t.victim.id
    assert c.post(f"/api/v1/users/{vid}/force-password-reset", headers=hb).status_code == 404
    assert c.delete(f"/api/v1/users/{vid}", headers=hb).status_code == 404
    t.db.expire_all()
    victim = t.db.get(User, vid)
    assert victim is not None and not victim.must_change_password

    body = {"email": "plant@example.com", "username": "plant", "password": "Password-123",
            "role": "admin", "organization_id": t.org_a.id}
    assert c.post("/api/v1/users/", json=body, headers=hb).status_code == 403
    r = c.post("/api/v1/users/", json={**body, "organization_id": None}, headers=hb)
    assert r.status_code == 201 and r.json()["organization_id"] == t.org_b.id

    assert c.post(f"/api/v1/users/{vid}/force-password-reset", headers=ha).status_code == 200
    assert c.delete(f"/api/v1/users/{vid}", headers=ha).status_code == 204


def test_org_admin_cannot_manage_superuser(t):
    t.superuser.organization_id = t.org_a.id
    t.db.commit()
    c = t.client
    assert c.delete(f"/api/v1/users/{t.superuser.id}", headers=t.h(t.user_a)).status_code == 403


def test_related_findings_cross_org(t):
    c, vid = t.client, t.vuln_a.id
    assert c.get(f"/api/v1/vulnerabilities/{vid}/related", headers=t.h(t.user_b)).status_code in DENIED
    assert c.get(f"/api/v1/vulnerabilities/{vid}/related", headers=t.h(t.user_a)).status_code == 200


def test_discovery_routes_cross_org(t):
    c, hb = t.client, t.h(t.user_b)
    assert c.get(f"/api/v1/discovery/login-portals/{t.org_a.id}", headers=hb).status_code == 403
    assert c.post("/api/v1/discovery/login-portals",
                  params={"domain": "a.example", "organization_id": t.org_a.id}, headers=hb).status_code == 403
    assert c.post("/api/v1/discovery/subdomains/a.example",
                  params={"organization_id": t.org_a.id}, headers=hb).status_code == 403
    assert c.get(f"/api/v1/discovery/login-portals/{t.org_a.id}", headers=t.h(t.user_a)).status_code == 200


def test_external_discovery_cross_org(t):
    c, aid, hb = t.client, t.asset_a.id, t.h(t.user_b)
    assert c.get(f"/api/v1/external-discovery/whois/{aid}", headers=hb).status_code == 404
    assert c.get(f"/api/v1/external-discovery/dns/{aid}", headers=hb).status_code == 404
    assert c.post("/api/v1/external-discovery/enrich-dns",
                  params={"organization_id": t.org_a.id}, headers=hb).status_code == 403
    assert c.post("/api/v1/external-discovery/enrich-whois",
                  params={"organization_id": t.org_a.id}, headers=hb).status_code == 403
    assert c.get(f"/api/v1/external-discovery/whois/{aid}", headers=t.h(t.user_a)).status_code == 200
    # without a key configured, org B's own enrichment is refused for the key, not for the org
    r = c.post("/api/v1/external-discovery/enrich-dns", headers=hb)
    assert r.status_code == 400 and "key" in r.json()["detail"]


def test_netblock_targets_cross_org(t):
    c, hb = t.client, t.h(t.user_b)
    assert c.get(f"/api/v1/netblocks/targets/by-org/{t.org_a.id}", headers=hb).status_code == 403
    assert c.post("/api/v1/netblocks/discover", json={"organization_id": t.org_a.id, "search_terms": ["A"]},
                  headers=hb).status_code == 403
    r = c.post("/api/v1/netblocks/targets/by-ids", json=[t.nb_a.id], headers=hb)
    assert r.status_code == 200 and r.json()["targets"] == []
    r = c.get(f"/api/v1/netblocks/targets/by-org/{t.org_a.id}", headers=t.h(t.user_a))
    assert r.json()["targets"] == ["192.0.2.0/24"]


def test_app_structure_org_admin_is_not_global(t):
    c, hb = t.client, t.h(t.user_b)
    assert c.get(f"/api/v1/app-structure/scans?organization_id={t.org_a.id}", headers=hb).status_code == 403
    assert c.get("/api/v1/app-structure/scans", headers=hb).json() == []
    assert c.get("/api/v1/app-structure/summary", headers=hb).json()["scans_included"] == 0
    assert [s["id"] for s in c.get("/api/v1/app-structure/scans", headers=t.h(t.user_a)).json()] == [t.scan_a.id]
    assert c.get(f"/api/v1/app-structure/by-asset/{t.asset_a.id}", headers=hb).status_code == 403
