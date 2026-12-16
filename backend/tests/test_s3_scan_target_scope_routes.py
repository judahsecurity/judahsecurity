"""s3: platform scan routes only target hosts in the caller organization's scope."""

import httpx
import pytest

from _tenancy_harness import build
from app.api.routes import custom_templates, discovery, llm_red_team
from app.models.asset import Asset, AssetType
from app.services import platform_audit, target_scope

IN_SCOPE = "https://app.org-a.test/chat"
OUT_OF_SCOPE = "https://unrelated.test/"
METADATA = "http://169.254.169.254/latest/meta-data/"
OTHER_ORG = "https://portal.org-b.test/"


@pytest.fixture()
def t(monkeypatch):
    t = build(llm_red_team.router, discovery.router, custom_templates.router)
    t.db.add_all([
        Asset(name="org-a.test", value="org-a.test", asset_type=AssetType.DOMAIN,
              organization_id=t.org_a.id, in_scope=True),
        Asset(name="10.20.0.0/24", value="10.20.0.0/24", asset_type=AssetType.IP_RANGE,
              organization_id=t.org_a.id, in_scope=True),
        Asset(name="org-b.test", value="org-b.test", asset_type=AssetType.DOMAIN,
              organization_id=t.org_b.id, in_scope=True),
    ])
    t.db.commit()
    t.audits = []
    monkeypatch.setattr(platform_audit, "record",
                        lambda action, **kw: t.audits.append((action, kw)))
    t.sent = []
    return t


def _refused(r, host):
    assert r.status_code == 403, r.text
    detail = r.json()["detail"]
    assert host in detail and "outside this organization's approved scope" in detail


# ---------------------------------------------------------------------------
# shared check
# ---------------------------------------------------------------------------

def test_shared_check_rule(t):
    org = t.org_a.id
    assert target_scope.check_target_in_org_scope(t.db, org, IN_SCOPE)[0]
    assert target_scope.check_target_in_org_scope(t.db, org, "org-a.test")[0]
    assert target_scope.check_target_in_org_scope(t.db, org, "10.20.0.7:8443")[0]
    assert target_scope.check_target_in_org_scope(t.db, org, "10.20.0.0/26")[0]
    for target in (OUT_OF_SCOPE, METADATA, OTHER_ORG, "http://127.0.0.1:8080/", "localhost",
                   "metadata.google.internal", "10.20.1.1", "10.20.0.0/16", "169.254.0.0/16", ""):
        ok, reason = target_scope.check_target_in_org_scope(t.db, org, target)
        assert not ok and reason, target
    # org B's asset is in scope for org B only
    assert target_scope.check_target_in_org_scope(t.db, t.org_b.id, OTHER_ORG)[0]


def test_roe_scope_out_and_asset_block_rule_refuse(t):
    from app.models.asset_scope_rule import AssetScopeRule
    from app.services import roe_service

    org = t.org_a.id
    t.db.add(AssetScopeRule(organization_id=org, action="block", kind="exact_host",
                            pattern="blocked.org-a.test", enabled=True))
    t.db.commit()
    ok, reason = target_scope.check_target_in_org_scope(t.db, org, "blocked.org-a.test")
    assert not ok and "blocked" in reason
    roe = roe_service.load_roe(t.db, org) or {}
    roe = {**roe, "scope_out": ["legacy.org-a.test"]}
    from app.models.project_settings import ProjectSettings

    ProjectSettings.set_config(t.db, org, roe_service.MODULE_RULES_OF_ENGAGEMENT, roe)
    t.db.commit()
    ok, reason = target_scope.check_target_in_org_scope(t.db, org, "https://legacy.org-a.test/x")
    assert not ok and "legacy.org-a.test" in reason
    assert target_scope.check_target_in_org_scope(t.db, org, "www.org-a.test")[0]


def test_target_gate_exemption_is_the_only_approval(t):
    from app.models.agent_target_gate import AgentTargetExemption

    org = t.org_a.id
    assert not target_scope.check_target_in_org_scope(t.db, org, "partner-api.test")[0]
    t.db.add(AgentTargetExemption(organization_id=org, host="partner-api.test", active=True,
                                  reason="sso", created_by="admin"))
    t.db.commit()
    ok, reason = target_scope.check_target_in_org_scope(t.db, org, "https://partner-api.test/")
    assert ok and "exemption" in reason
    # never-listed addresses stay refused whatever the scope says
    assert not target_scope.check_target_in_org_scope(t.db, org, METADATA)[0]


# ---------------------------------------------------------------------------
# LLM red team
# ---------------------------------------------------------------------------

def _fake_discover(t):
    async def fake(target_url, timeout=30, request_hook=None, transport_factory=None):
        t.sent.append(target_url)
        return []
    return fake


def test_llm_red_team_discover_scoped(t, monkeypatch):
    monkeypatch.setattr(llm_red_team, "discover_chat_endpoints", _fake_discover(t))
    url = "/api/v1/llm-red-team/discover"
    ha = t.h(t.user_a)
    assert t.client.post(url, json={"target_url": IN_SCOPE}, headers=ha).status_code == 200
    for target, host in ((OUT_OF_SCOPE, "unrelated.test"), (METADATA, "169.254.169.254"),
                         (OTHER_ORG, "portal.org-b.test")):
        _refused(t.client.post(url, json={"target_url": target}, headers=ha), host)
    assert t.sent == [IN_SCOPE]
    refusals = [a for a in t.audits if a[0] == "llm_red_team.target_refused"]
    assert len(refusals) == 3 and refusals[0][1]["outcome"] == "refused"
    # superuser: no bypass, scope of the organization it names
    hs = t.h(t.superuser)
    _refused(t.client.post(url, json={"target_url": OTHER_ORG, "organization_id": t.org_a.id},
                           headers=hs), "portal.org-b.test")
    assert t.client.post(url, json={"target_url": OTHER_ORG, "organization_id": t.org_b.id},
                         headers=hs).status_code == 200


def test_llm_red_team_scan_scoped_before_scan_row(t, monkeypatch):
    from app.models.scan import Scan
    from app.services.llm_red_team.scanner import ScanResult

    calls = []

    async def fake_run(config):
        calls.append(config)
        return ScanResult(target_url=config.target_url)

    monkeypatch.setattr(llm_red_team, "run_scan", fake_run)
    monkeypatch.setattr(llm_red_team, "SessionLocal", lambda: t.client.app.dependency_overrides[
        llm_red_team.get_db]().__next__())
    url = "/api/v1/llm-red-team/scan"
    ha = t.h(t.user_a)
    r = t.client.post(url, json={"target_url": IN_SCOPE, "auto_discover": False}, headers=ha)
    assert r.status_code == 200, r.text
    assert calls and calls[0].request_hook is not None
    before = t.db.query(Scan).count()
    for target, host in ((OUT_OF_SCOPE, "unrelated.test"), (METADATA, "169.254.169.254"),
                         (OTHER_ORG, "portal.org-b.test")):
        _refused(t.client.post(url, json={"target_url": target}, headers=ha), host)
    # a manual endpoint outside scope is refused too
    _refused(t.client.post(url, json={"target_url": IN_SCOPE,
                                      "endpoints": [{"url": "https://unrelated.test/api/chat"}]},
                           headers=ha), "unrelated.test")
    assert len(calls) == 1
    t.db.expire_all()
    assert t.db.query(Scan).count() == before


@pytest.mark.asyncio
async def test_redirect_hop_out_of_scope_is_refused(t):
    scope = target_scope.OrgTargetScope.load(t.db, t.org_a.id)
    hook = target_scope.redirect_guard(scope)
    await hook(httpx.Request("GET", IN_SCOPE))
    for target in (OUT_OF_SCOPE, METADATA, OTHER_ORG):
        with pytest.raises(httpx.RequestError):
            await hook(httpx.Request("GET", target))


# ---------------------------------------------------------------------------
# discovery
# ---------------------------------------------------------------------------

def test_discovery_subdomains_scoped(t, monkeypatch):
    class FakeSubs:
        async def enumerate_subdomains(self, domain, use_crtsh=True):
            t.sent.append(domain)
            return []

    monkeypatch.setattr(discovery, "SubdomainService", FakeSubs)
    ha = t.h(t.user_a)
    r = t.client.post("/api/v1/discovery/subdomains/org-a.test?create_assets=false", headers=ha)
    assert r.status_code == 200, r.text
    for domain in ("unrelated.test", "169.254.169.254", "org-b.test"):
        _refused(t.client.post(f"/api/v1/discovery/subdomains/{domain}", headers=ha), domain)
    assert t.sent == ["org-a.test"]
    assert [a[0] for a in t.audits].count("discovery.target_refused") == 3


def test_discovery_login_portals_and_technology_scoped(t, monkeypatch):
    import app.services.login_portal_service as lps

    async def fake_portals(domain, include_subdomains=True, use_wayback=True, scope=None):
        t.sent.append(domain)
        return {"portals": []}

    monkeypatch.setattr(lps, "scan_domain_for_login_portals", fake_portals)

    class FakeWap:
        async def analyze_url(self, url, **kwargs):
            t.sent.append(url)
            return []

    monkeypatch.setattr(discovery, "WappalyzerService", FakeWap)
    ha = t.h(t.user_a)
    assert t.client.post("/api/v1/discovery/login-portals?domain=org-a.test",
                         headers=ha).status_code == 200
    _refused(t.client.post("/api/v1/discovery/login-portals?domain=org-b.test", headers=ha),
             "org-b.test")
    assert t.client.post("/api/v1/discovery/technology", json={"urls": [IN_SCOPE]},
                         headers=ha).status_code == 200
    _refused(t.client.post("/api/v1/discovery/technology",
                           json={"urls": [IN_SCOPE, METADATA]}, headers=ha), "169.254.169.254")
    assert t.sent == ["org-a.test", IN_SCOPE]


def test_discovery_full_scoped(t, monkeypatch):
    ha = t.h(t.user_a)
    for domain in ("unrelated.test", "169.254.169.254", "org-b.test"):
        r = t.client.post("/api/v1/discovery/full",
                          json={"domain": domain, "organization_id": t.org_a.id}, headers=ha)
        _refused(r, domain)


# ---------------------------------------------------------------------------
# custom template refine re-check
# ---------------------------------------------------------------------------

def test_custom_template_refine_recheck_scoped(t, monkeypatch):
    from app.models.custom_nuclei_template import CustomNucleiTemplate

    async def fake_refine(db, **kw):
        row = CustomNucleiTemplate(organization_id=kw["organization_id"], template_id="r1",
                                   name="r1", template_yaml="id: r1\n", status="draft")
        db.add(row)
        db.commit()
        return row

    async def fake_recheck(yaml, target, timeout_sec=60):
        t.sent.append(target)
        return {"ran": True, "still_fires": False, "match_count": 0, "error": None}

    monkeypatch.setattr(custom_templates.ai, "refine_template", fake_refine)
    monkeypatch.setattr(custom_templates.ai, "recheck_template_against_target", fake_recheck)
    url = "/api/v1" + custom_templates.router.prefix + "/refine"
    ha = t.h(t.user_a)
    body = {"template_logic_issue": "too broad", "original_yaml": "id: x\n"}
    r = t.client.post(url, json={**body, "target": IN_SCOPE}, headers=ha)
    assert r.status_code == 200, r.text
    for target, host in ((OUT_OF_SCOPE, "unrelated.test"), (METADATA, "169.254.169.254"),
                         (OTHER_ORG, "portal.org-b.test")):
        _refused(t.client.post(url, json={**body, "target": target}, headers=ha), host)
    # without a re-check nothing is sent, so the target is only prompt context
    assert t.client.post(url, json={**body, "target": OTHER_ORG, "recheck": False},
                         headers=ha).status_code == 200
    assert t.sent == [IN_SCOPE]


# ---------------------------------------------------------------------------
# other launchers: scans, scan schedules, tool test, port verify
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("module", ["scans", "scan_schedules"])
def test_scan_launch_guard_scopes_targets(t, module):
    import importlib

    from fastapi import HTTPException

    mod = importlib.import_module(f"app.api.routes.{module}")
    with t.client.app.dependency_overrides[mod.get_db]().__next__() as db:
        mod.enforce_rules_of_engagement(db, t.org_a.id, ["org-a.test", "10.20.0.0/28",
                                                         "https://www.org-a.test/"], "nuclei")
        for target, host in (("unrelated.test", "unrelated.test"),
                             ("169.254.169.254", "169.254.169.254"),
                             ("portal.org-b.test", "portal.org-b.test")):
            with pytest.raises(HTTPException) as exc:
                mod.enforce_rules_of_engagement(db, t.org_a.id, ["org-a.test", target], "nuclei")
            assert exc.value.status_code == 403 and host in exc.value.detail


def test_tool_test_and_port_verify_scoped(t, monkeypatch):
    import subprocess

    from app.api.routes import ports, tools

    t.client.app.include_router(tools.router, prefix="/api/v1")
    t.client.app.include_router(ports.router, prefix="/api/v1")
    ran = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: ran.append(cmd) or
                        subprocess.CompletedProcess(cmd, 0, "", ""))
    ha = t.h(t.user_a)
    for target in ("example.com", "169.254.169.254", "portal.org-b.test"):
        _refused(t.client.post(f"/api/v1/tools/nmap/test?target={target}", headers=ha), target)
        if target[0].isdigit():
            _refused(t.client.post("/api/v1/ports/verify",
                                   json={"ip": target, "port": 80}, headers=ha), target)
    _refused(t.client.post("/api/v1/ports/verify", json={"ip": "10.20.9.9", "port": 80},
                           headers=ha), "10.20.9.9")
    r = t.client.post("/api/v1/ports/verify", json={"ip": "10.20.0.9", "port": 80}, headers=ha)
    assert r.status_code != 403 and ran
