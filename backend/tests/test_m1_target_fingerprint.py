"""m1 (G10): target fingerprint and vhost warnings."""

from types import SimpleNamespace

import httpx
import pytest

from app.core.config import settings
from app.services.agent import discovery_gate, target_fingerprint as tf
from app.services.agent.engagement_brain import (
    engagement_brain_from_dict,
    format_engagement_brain_for_prompt,
)
from app.services.agent.tools import ASMToolsManager, current_organization_id, current_session_id

NGINX = "<html><head><title>Welcome to nginx!</title></head><body>default</body></html>"
CLOUDFLARE = "<title>Attention Required! | Cloudflare</title><div id='cf-error-details'>blocked</div>"
PARKED = "<h1>example.test</h1><p>This domain is for sale! Buy this domain today.</p>"


@pytest.fixture(autouse=True)
def _flag(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_TARGET_FINGERPRINT", True, raising=False)


def _mgr(scope=("app.test",)):
    return SimpleNamespace(_engagement_brain={}, _assessment_scope=set(scope))


@pytest.mark.parametrize("status,body,location,kind", [
    (200, NGINX, "", "default_vhost"),
    (404, "default backend - 404", "", "default_vhost"),
    (403, CLOUDFLARE, "", "waf_block"),
    (200, PARKED, "", "parking"),
    (302, "", "https://login.other.test/", "offhost_redirect"),
    (200, '<link rel="canonical" href="https://www.other.test/x">', "", "canonical_elsewhere"),
    (200, "<title>Shop</title>", "", ""),
    (302, "", "/login", ""),
    (301, "", "https://app.test/home", ""),
])
def test_page_kinds(status, body, location, kind):
    assert tf.page_kind("https://app.test/", status, body, location)[0] == kind


def test_warns_once_per_host_with_evidence_and_resolves_on_the_real_app():
    mgr = _mgr()
    assert tf.observe(mgr, "GET", "https://app.test/", 200, body=NGINX, evidence_id="ev1") == "warned"
    assert tf.observe(mgr, "GET", "https://app.test/x", 200, body=NGINX, evidence_id="ev2") is None
    rows = tf.open_warnings(mgr._engagement_brain)
    assert len(rows) == 1 and rows[0]["kinds"]["default_vhost"]["evidence_id"] == "ev1"
    assert engagement_brain_from_dict(mgr._engagement_brain).target_fingerprint
    text = format_engagement_brain_for_prompt(mgr._engagement_brain)
    assert text.count("Target check: app.test") == 1 and "ev1" in text
    # Route exhaustion on that host is held; other hosts are not.
    assert "real application" in tf.exhaustion_refusal(mgr, ["app.test"])
    assert tf.exhaustion_refusal(mgr, ["api.test"]) == ""
    # A request reaches the real app (right Host / path): resolved, claim free.
    assert tf.observe(mgr, "GET", "https://app.test/app/", 200, body="<title>Shop</title>",
                      evidence_id="ev3") == "resolved"
    assert tf.open_warnings(mgr._engagement_brain) == []
    assert tf.exhaustion_refusal(mgr, ["app.test"]) == ""
    assert "Target check" not in format_engagement_brain_for_prompt(mgr._engagement_brain)


def test_catch_all_error_page_for_every_path():
    mgr = _mgr()
    for n in range(tf.CATCH_ALL_PATHS - 1):
        assert tf.observe(mgr, "GET", f"https://app.test/p{n}", 404,
                          body=f"Not Found: request {n} failed") is None
    assert tf.observe(mgr, "GET", "https://app.test/last", 404,
                      body="Not Found: request 99 failed", evidence_id="e") == "warned"
    assert "catch_all" in tf.open_warnings(mgr._engagement_brain)[0]["kinds"]
    # The same page again does not resolve it; a different page does.
    assert tf.observe(mgr, "GET", "https://app.test/z", 404, body="Not Found: request 7 failed") is None
    assert tf.observe(mgr, "GET", "https://app.test/api", 401, body='{"error":"token"}') == "resolved"


def test_no_warning_once_the_real_app_was_seen():
    mgr = _mgr()
    tf.observe(mgr, "GET", "https://app.test/", 200, body="<title>Shop</title>")
    assert tf.observe(mgr, "GET", "https://app.test/x", 403, body=CLOUDFLARE) is None
    assert tf.open_warnings(mgr._engagement_brain) == []


def test_suggestions_only_name_in_scope_hosts(monkeypatch):
    from app.services.agent import assessment_scope

    def scope(manager, url):
        if "evil.test" in url:
            raise ValueError("out of scope")

    monkeypatch.setattr(assessment_scope, "assert_url_in_scope", scope)
    mgr = _mgr(scope=("app.test", "www.app.test", "*.app.test", "10.0.0.1"))
    tf.observe(mgr, "GET", "https://app.test/", 302, location="https://www.app.test/")
    row = tf.open_warnings(mgr._engagement_brain)[0]
    assert "www.app.test, which is in scope" in row["suggestion"]
    mgr2 = _mgr()
    tf.observe(mgr2, "GET", "https://app.test/", 302, location="https://evil.test/")
    assert "NOT in scope: do not follow" in tf.open_warnings(mgr2._engagement_brain)[0]["suggestion"]
    mgr3 = _mgr(scope=("app.test", "www.app.test", "*.app.test", "10.0.0.1"))
    tf.observe(mgr3, "GET", "https://app.test/", 200, body=NGINX)
    suggestion = tf.open_warnings(mgr3._engagement_brain)[0]["suggestion"]
    assert "Host header" in suggestion and "www.app.test" in suggestion
    assert "*.app.test" not in suggestion and "10.0.0.1" not in suggestion


def test_canonical_elsewhere_is_a_note_not_a_hold():
    mgr = _mgr()
    tf.observe(mgr, "GET", "https://app.test/", 200,
               body='<link rel="canonical" href="https://www.other.test/">')
    assert tf.open_warnings(mgr._engagement_brain)[0]["blocking"] is False
    assert tf.exhaustion_refusal(mgr, ["app.test"]) == ""


def test_flag_off_does_nothing(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_TARGET_FINGERPRINT", False, raising=False)
    mgr = _mgr()
    assert tf.observe(mgr, "GET", "https://app.test/", 200, body=NGINX) is None
    assert tf.open_warnings(mgr._engagement_brain) == []


def test_discovery_gate_holds_exhaustion_claim(monkeypatch):
    mgr = _mgr()
    tf.observe(mgr, "GET", "https://app.test/", 403, body=CLOUDFLARE, evidence_id="waf1")
    monkeypatch.setattr(discovery_gate, "enabled", lambda: True)
    monkeypatch.setattr(discovery_gate, "missing_checks", lambda manager, text="": [])
    monkeypatch.setattr(discovery_gate, "claim_hosts", lambda manager, text: ["app.test"])
    claim = "Route space exhausted for https://app.test"
    refusal = discovery_gate.refusal_for_claim(mgr, claim)
    assert "CDN/WAF block" in refusal
    tf.observe(mgr, "GET", "https://app.test/home", 200, body="<title>Shop</title>")
    assert discovery_gate.refusal_for_claim(mgr, claim) == ""


@pytest.mark.asyncio
async def test_real_http_exchange_feeds_the_fingerprint(monkeypatch):
    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(
        **{**kw, "transport": httpx.MockTransport(
            lambda req: httpx.Response(200, text=PARKED, headers={"content-type": "text/html"}))}))
    org = current_organization_id.set(4545)
    session = current_session_id.set("m1-target-fingerprint")
    try:
        manager = ASMToolsManager()
        manager._assessment_scope.update({"app.test"})
        out = await manager._http_exchange(method="GET", url="https://app.test/")
        rows = tf.open_warnings(manager._engagement_brain)
        assert rows and rows[0]["kinds"]["parking"]["evidence_id"] == out["evidence_id"]
    finally:
        current_session_id.reset(session)
        current_organization_id.reset(org)
