"""n2 (P77): operator host mappings (admin, audited, scope-checked) and pinned screenshots."""

import asyncio
import socket
from types import SimpleNamespace

import pytest

import app.models.sandbox_host_mapping  # noqa: F401 - table for the harness
from _tenancy_harness import build
from app.api.routes import sandbox_host_mappings as routes
from app.models.asset import Asset, AssetType
from app.models.user import UserRole
from app.services import platform_audit, target_scope
from app.services.agent import sandbox_host_mappings as mappings

API = "/api/v1/agent/sandbox/host-mappings"


@pytest.fixture()
def t(monkeypatch):
    tenants = build(routes.router)
    db = tenants.db
    db.add_all([
        Asset(name="org-a.test", value="org-a.test", asset_type=AssetType.DOMAIN,
              organization_id=tenants.org_a.id, in_scope=True),
        Asset(name="203.0.113.0/28", value="203.0.113.0/28", asset_type=AssetType.IP_RANGE,
              organization_id=tenants.org_a.id, in_scope=True),
        Asset(name="old.org-a.test", value="old.org-a.test", asset_type=AssetType.SUBDOMAIN,
              organization_id=tenants.org_a.id, in_scope=False),
        Asset(name="org-b.test", value="org-b.test", asset_type=AssetType.DOMAIN,
              organization_id=tenants.org_b.id, in_scope=True),
    ])
    db.commit()
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    tenants.audits = audits
    return tenants


def _scope(t, org=None):
    return target_scope.OrgTargetScope.load(t.db, org or t.org_a.id)


# -- rules -----------------------------------------------------------------------

def test_mapping_rules(t):
    scope = _scope(t)
    host, checked = mappings.check_mapping(scope, "Staging.Org-A.test.", ["93.184.216.34", "203.0.113.5"])
    assert host == "staging.org-a.test"
    assert checked == [{"address": "93.184.216.34", "private": False},
                       {"address": "203.0.113.5", "private": True}]  # documentation range, covered
    refusals = {
        ("evil.test", "93.184.216.34"): "outside the organization's scope",
        ("old.org-a.test", "93.184.216.34"): "out of scope",
        ("staging.org-a.test", "10.0.0.5"): "not covered by the organization's scope",
        ("staging.org-a.test", "169.254.169.254"): "",
        ("staging.org-a.test", "127.0.0.1"): "",
        ("staging.org-a.test", "::ffff:169.254.169.254"): "",
        ("staging.org-a.test", "nope"): "not an IP address",
        ("93.184.216.34", "93.184.216.34"): "host name",
        ("metadata.google.internal", "93.184.216.34"): "",
        ("org-b.test", "93.184.216.34"): "outside",
    }
    for (name, address), why in refusals.items():
        with pytest.raises(mappings.MappingRefused, match=why or None):
            mappings.check_mapping(scope, name, [address])
    with pytest.raises(mappings.MappingRefused, match="at most"):
        mappings.check_mapping(scope, "a.org-a.test", [f"93.184.216.{i}" for i in range(9)])


# -- routes ------------------------------------------------------------------------

def test_admin_creates_lists_updates_deletes_with_audit(t):
    h = t.h(t.user_a)
    resp = t.client.post(API, json={"hostname": "staging.org-a.test", "addresses": ["203.0.113.7"],
                                    "reason": "staging vhost"}, headers=h)
    assert resp.status_code == 201, resp.text
    row = resp.json()
    assert row["hostname"] == "staging.org-a.test" and row["addresses"] == ["203.0.113.7"]
    assert row["created_by"] == "a@example.com" and row["session_id"] is None
    assert t.client.get(API, headers=h).json()["mappings"][0]["id"] == row["id"]
    resp = t.client.put(f"{API}/{row['id']}", json={"hostname": "staging.org-a.test",
                                                     "addresses": ["93.184.216.34"]}, headers=h)
    assert resp.status_code == 200 and resp.json()["addresses"] == ["93.184.216.34"]
    assert t.client.delete(f"{API}/{row['id']}", headers=h).status_code == 204
    actions = [a for a, _ in t.audits]
    assert actions == ["agent.sandbox_host_mapping.create", "agent.sandbox_host_mapping.update",
                       "agent.sandbox_host_mapping.delete"]
    assert t.audits[1][1]["detail"]["changed"]["addresses"] == {"from": ["203.0.113.7"],
                                                                "to": ["93.184.216.34"]}


def test_refusals_are_audited_and_duplicates_refused(t):
    h = t.h(t.user_a)
    resp = t.client.post(API, json={"hostname": "intranet.org-a.test", "addresses": ["10.0.0.5"]}, headers=h)
    assert resp.status_code == 422 and "not covered" in resp.json()["detail"]
    assert t.audits[-1][0] == "agent.sandbox_host_mapping.refused"
    assert t.audits[-1][1]["outcome"] == "denied"
    body = {"hostname": "app.org-a.test", "addresses": ["93.184.216.34"]}
    assert t.client.post(API, json=body, headers=h).status_code == 201
    dup = t.client.post(API, json=body, headers=h)
    assert dup.status_code == 422 and "already mapped" in dup.json()["detail"]
    check = t.client.post(f"{API}/validate", json={"hostname": "evil.test", "addresses": ["93.184.216.34"]},
                          headers=h).json()
    assert check["ok"] is False and "outside" in check["error"]


def test_other_org_cannot_see_or_change_a_mapping(t):
    row = t.client.post(API, json={"hostname": "app.org-a.test", "addresses": ["93.184.216.34"]},
                        headers=t.h(t.user_a)).json()
    hb = t.h(t.user_b)
    assert t.client.get(API, headers=hb).json()["mappings"] == []
    assert t.client.put(f"{API}/{row['id']}", json={"hostname": "app.org-a.test",
                                                     "addresses": ["93.184.216.35"]}, headers=hb).status_code == 404
    assert t.client.delete(f"{API}/{row['id']}", headers=hb).status_code == 404
    # org B cannot map org A's host either: it is not in org B's scope.
    assert t.client.post(API, json={"hostname": "app.org-a.test", "addresses": ["93.184.216.34"]},
                         headers=hb).status_code == 422


def test_viewers_read_but_cannot_change(monkeypatch):
    tenants = build(routes.router, role=UserRole.VIEWER)
    h = tenants.h(tenants.user_a)
    assert tenants.client.get(API, headers=h).status_code == 200
    resp = tenants.client.post(API, json={"hostname": "a.org-a.test", "addresses": ["93.184.216.34"]}, headers=h)
    assert resp.status_code == 403


# -- per job ------------------------------------------------------------------------

def _add(t, host, addresses, session_id=None, enabled=True):
    return mappings.save(t.db, t.org_a.id, hostname=host, addresses=addresses, session_id=session_id,
                         enabled_=enabled, actor="test")


def test_job_fields_only_hosts_in_the_job_scope_and_current_rules(t, monkeypatch):
    factory = lambda: t.db.__class__(bind=t.db.get_bind(), expire_on_commit=False)  # noqa: E731
    _add(t, "staging.org-a.test", ["203.0.113.7"])
    _add(t, "api.org-a.test", ["93.184.216.34"])
    _add(t, "off.org-a.test", ["93.184.216.35"], enabled=False)
    _add(t, "sess.org-a.test", ["93.184.216.36"], session_id="sess-1")
    out = mappings.job_fields(t.org_a.id, ["staging.org-a.test"], "sess-2", db_factory=factory)
    assert out == {"host_map": {"staging.org-a.test": {"addresses": ["203.0.113.7"], "private_ok": True}}}
    out = mappings.job_fields(t.org_a.id, ["org-a.test"], "sess-1", db_factory=factory)
    assert set(out["host_map"]) == {"staging.org-a.test", "api.org-a.test", "sess.org-a.test"}
    assert out["host_map"]["api.org-a.test"]["private_ok"] is False
    assert mappings.job_fields(t.org_a.id, ["other.test"], "", db_factory=factory) == {}
    # The host left the scope after the mapping was saved: dropped, reported.
    asset = t.db.query(Asset).filter(Asset.value == "org-a.test").one()
    t.db.add(Asset(name="api.org-a.test", value="api.org-a.test", asset_type=AssetType.SUBDOMAIN,
                   organization_id=t.org_a.id, in_scope=False))
    t.db.commit()
    out = mappings.job_fields(t.org_a.id, ["org-a.test"], "", db_factory=factory)
    assert "api.org-a.test" not in out["host_map"]
    assert out["host_map_dropped"][0]["hostname"] == "api.org-a.test"
    assert asset.in_scope is True
    monkeypatch.setattr(mappings, "enabled", lambda: False)
    assert mappings.job_fields(t.org_a.id, ["org-a.test"], "", db_factory=factory) == {}


def test_job_fields_fail_closed_when_the_scope_cannot_be_read(t, monkeypatch):
    factory = lambda: t.db.__class__(bind=t.db.get_bind(), expire_on_commit=False)  # noqa: E731
    _add(t, "staging.org-a.test", ["203.0.113.7"])

    def broken(*a, **k):
        raise RuntimeError("rules unavailable")

    monkeypatch.setattr(target_scope.OrgTargetScope, "load", classmethod(lambda cls, *a, **k: broken()))
    with pytest.raises(mappings.MappingRefused, match="could not be checked"):
        mappings.job_fields(t.org_a.id, ["org-a.test"], "", db_factory=factory)


def test_relay_job_carries_the_host_map(monkeypatch):
    from app.core.config import settings
    from app.services.agent import custom_probe

    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_URL", "http://relay.test:9000", raising=False)
    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "x" * 24, raising=False)
    monkeypatch.setattr(custom_probe, "_session_context", lambda: ("sess-9", 7))
    monkeypatch.setattr(mappings, "job_fields", lambda org, hosts, sid: {
        "host_map": {"staging.org-a.test": {"addresses": ["203.0.113.7"], "private_ok": True}}})
    sent = {}

    class Response:
        status_code = 200

        def json(self):
            return {"ok": True, "stdout": "", "landlock": {"mode": "best_effort", "abi": 7, "applied": True}}

    class Client:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, json=None, headers=None):
            sent.update(json)
            return Response()

    import httpx

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    result = asyncio.run(custom_probe._post_to_relay_once({"command": "true"}, ["staging.org-a.test"], 10))
    assert sent["host_map"]["staging.org-a.test"]["addresses"] == ["203.0.113.7"]
    assert result["host_map"] == ["staging.org-a.test"] and result["landlock"]["applied"] is True

    def refuse(*a):
        raise mappings.MappingRefused("the organization's scope could not be checked (OperationalError)")

    monkeypatch.setattr(mappings, "job_fields", refuse)
    sent.clear()
    result = asyncio.run(custom_probe._post_to_relay_once({"command": "true"}, ["staging.org-a.test"], 10))
    assert result["ok"] is False and result["error"] == "host_mappings_unverified" and not sent


# -- pinned browser screenshots ------------------------------------------------------

def _answers(mapping):
    def resolve(host, port, family=0, type=0):
        if host not in mapping:
            raise socket.gaierror("no such name")
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))
                for ip in mapping[host]]
    return resolve


def test_browser_rules_pin_the_checked_address(t):
    from app.services.playwright_screenshot import pinned_resolver_rules

    scope = _scope(t)
    resolve = _answers({"app.org-a.test": ["10.0.0.9", "93.184.216.34"],
                        "meta.org-a.test": ["169.254.169.254"],
                        "lan.org-a.test": ["10.0.0.9"], "v6.org-a.test": ["2606:2800:220:1::1"]})
    args, why = pinned_resolver_rules(scope, "https://app.org-a.test/login", resolve=resolve)
    assert args == ["--host-resolver-rules=MAP app.org-a.test 93.184.216.34, MAP * ~NOTFOUND"] and not why
    args, _ = pinned_resolver_rules(scope, "https://v6.org-a.test/", resolve=resolve)
    assert args == ["--host-resolver-rules=MAP v6.org-a.test [2606:2800:220:1::1], MAP * ~NOTFOUND"]
    for url in ("https://meta.org-a.test/", "https://lan.org-a.test/", "https://gone.org-a.test/",
                "http://169.254.169.254/", "http://10.0.0.9/", "http://127.0.0.1:8080/"):
        args, why = pinned_resolver_rules(scope, url, resolve=resolve)
        assert args == [] and why, url
    args, why = pinned_resolver_rules(scope, "http://203.0.113.5/", resolve=resolve)
    assert args == ["--host-resolver-rules=MAP * ~NOTFOUND"] and not why


def test_scoped_screenshots_pass_the_scope_and_never_fall_back_to_eyewitness(t, monkeypatch):
    from app.services import playwright_screenshot, screenshot_service

    seen = {}

    async def fake_capture(urls, organization_id, **kw):
        seen.update(kw)
        return []

    monkeypatch.setattr(playwright_screenshot, "_check_playwright_available", lambda: True)
    monkeypatch.setattr(playwright_screenshot, "capture_screenshots_playwright", fake_capture)
    monkeypatch.setattr(screenshot_service, "_process_capture_results", lambda *a, **k: (0, 0, 0))
    asyncio.run(screenshot_service._capture_screenshots_async(
        t.db, organization_id=t.org_a.id, hosts=["app.org-a.test"]))
    assert isinstance(seen.get("scope"), target_scope.OrgTargetScope)

    monkeypatch.setattr(playwright_screenshot, "_check_playwright_available", lambda: False)
    monkeypatch.setattr(screenshot_service, "get_eyewitness_service",
                        lambda: pytest.fail("EyeWitness must not run while pinning is on"))
    result = asyncio.run(screenshot_service._capture_screenshots_async(
        t.db, organization_id=t.org_a.id, hosts=["app.org-a.test"]))
    assert "Playwright" in result["error"] and result["screenshots_captured"] == 0


def test_single_capture_refuses_eyewitness_while_pinned(t, monkeypatch):
    from fastapi import HTTPException

    from app.api.routes import screenshots
    from app.services import playwright_screenshot

    asset = Asset(name="app.org-a.test", value="app.org-a.test", asset_type=AssetType.SUBDOMAIN,
                  organization_id=t.org_a.id, in_scope=True)
    t.db.add(asset)
    t.db.commit()
    monkeypatch.setattr(playwright_screenshot, "_check_playwright_available", lambda: False)
    user = SimpleNamespace(organization_id=t.org_a.id, is_superuser=False, username="a")
    with pytest.raises(HTTPException) as exc:
        asyncio.run(screenshots.capture_asset_screenshot(asset.id, timeout=30, url=None, db=t.db,
                                                         current_user=user))
    assert exc.value.status_code == 503 and "EyeWitness cannot be pinned" in exc.value.detail


def test_unreadable_mapping_table_sends_no_mappings():
    class Broken:
        def query(self, *a):
            raise RuntimeError("no such table")

        def close(self):
            pass

    assert mappings.job_fields(1, ["org-a.test"], "", db_factory=Broken) == {}
