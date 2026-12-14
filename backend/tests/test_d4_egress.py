"""d4 (P49/E54): org-wide per-host pacing, runtime org profile, cross-process
slots, sandbox pacing in probe-egress, bot checkpoint detection + cool-down."""

from __future__ import annotations

import asyncio
import contextvars
import importlib.util
import sys
import time
from pathlib import Path

import httpx
import pytest

from app.core.config import settings
from app.services.agent import bot_checkpoint, egress_governor
from app.services.agent.egress_governor import PROFILES, EgressProfile, GovernedAsyncTransport

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"
_spec = importlib.util.spec_from_file_location("probe_egress_d4_t", _DIR / "egress.py")
egress = importlib.util.module_from_spec(_spec)
sys.modules["probe_egress_d4_t"] = egress
_spec.loader.exec_module(egress)

SLOW = EgressProfile("d4slow", rate_per_second=5.0, burst=1, max_concurrent=4, jitter_ms=0,
                     backoff_base_seconds=0.1, backoff_cap_seconds=0.2)


@pytest.fixture
def profile(monkeypatch):
    monkeypatch.setitem(PROFILES, SLOW.name, SLOW)
    monkeypatch.setattr(settings, "AGENT_EGRESS_PROFILE", SLOW.name)
    monkeypatch.setattr(egress_governor, "_load_org_profile", lambda org: None)
    egress_governor.reset()
    yield SLOW
    egress_governor.reset()


def _governor(org, session, run):
    from app.services.agent.action_ledger import active_run_id
    from app.services.agent.tools import current_organization_id, current_session_id

    def inner():
        current_organization_id.set(org)
        current_session_id.set(session)
        active_run_id.set(run)
        return egress_governor.current_governor()
    return contextvars.copy_context().run(inner)


def test_two_runs_of_one_org_share_the_host_bucket(profile):
    a, b = _governor(1, "s1", "r1"), _governor(1, "s2", "r2")
    other = _governor(2, "s1", "r1")
    assert a is not b and a.table is b.table and other.table is not a.table
    started = time.monotonic()
    a.acquire_sync("https://t.test/")
    b.acquire_sync("https://t.test/")      # waits for the shared bucket (5/s)
    assert time.monotonic() - started >= 0.15
    assert other.acquire_sync("https://t.test/") < 0.05  # another org is independent
    # a cooldown from one run holds for the other run of the same org
    a.release("https://t.test/", 429, "1")
    assert b._try_admit(egress_governor.host_key("https://t.test/")) > 0.5


def test_run_scope_flag_keeps_the_old_behaviour(profile, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_EGRESS_PACE_SCOPE", "run")
    a, b = _governor(1, "s1", "r1"), _governor(1, "s2", "r2")
    assert a.table is not b.table


def test_org_profile_overrides_env_at_runtime(profile, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_EGRESS_PROFILE", "passthrough")
    assert egress_governor.active_profile(5).name == "passthrough"
    egress_governor.set_org_profile(5, "quiet")
    assert egress_governor.active_profile(5).name == "quiet"
    assert egress_governor.active_profile(6).name == "passthrough"
    egress_governor.set_org_profile(5, None)
    assert egress_governor.active_profile(5).name == "passthrough"


def test_org_profile_lookup_never_blocks_the_event_loop(profile, monkeypatch):
    calls = []

    def slow(org):
        calls.append(org)
        time.sleep(0.3)
        return "aggressive"

    monkeypatch.setattr(egress_governor, "_load_org_profile", slow)

    async def run():
        started = time.monotonic()
        first = egress_governor.org_profile_name(42)
        elapsed = time.monotonic() - started
        await asyncio.sleep(0.5)
        return first, elapsed, egress_governor.org_profile_name(42)

    first, elapsed, later = asyncio.run(run())
    assert first is None and elapsed < 0.1 and later == "aggressive" and calls == ["42"]


def test_settings_api_changes_profile_and_audits(monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "shaping_routes_d4_t", Path(__file__).with_name("test_traffic_shaping_routes.py"))
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    env = next(helpers.env.__wrapped__(monkeypatch))
    client = env.client
    assert client.put("/agent/traffic-settings", json={"egress_profile": "loud"}).status_code == 422
    body = client.put("/agent/traffic-settings", json={"egress_profile": "quiet"}).json()
    assert body["egress_profile"] == "quiet" and body["effective_egress_profile"] == "quiet"
    assert {p["name"] for p in body["egress_profiles"]} >= {"passthrough", "quiet", "balanced"}
    actions = [a for a, _ in env.audits]
    assert "agent.egress_profile.change" in actions
    change = next(k for a, k in env.audits if a == "agent.egress_profile.change")
    assert change["detail"]["to"] == "quiet" and change["detail"]["from"] is None
    assert egress_governor.org_profile_name(helpers.ORG) == "quiet"
    # unchanged profile: no second change audit
    client.put("/agent/traffic-settings", json={"egress_profile": "quiet"})
    assert [a for a, _ in env.audits].count("agent.egress_profile.change") == 1
    egress_governor.reset()


def test_distributed_slots_pace_across_processes(profile, monkeypatch):
    from app.services import coordination

    backend = coordination.MemoryBackend()
    proc_a = coordination.Coordinator(backend, process_id="A", distributed=True)
    proc_b = coordination.Coordinator(backend, process_id="B", distributed=True)
    now = 1000.0
    with coordination.as_process(proc_a):
        d1 = egress_governor.global_slot_delay("k", 2.0, now=now)
    with coordination.as_process(proc_b):
        d2 = egress_governor.global_slot_delay("k", 2.0, now=now)
        d3 = egress_governor.global_slot_delay("k", 2.0, now=now)
    assert (d1, d2, d3) == (0.0, 0.5, 1.0)
    with coordination.as_process(proc_a):
        egress_governor.publish_cooldown("k2", 30.0)
    with coordination.as_process(proc_b):
        assert egress_governor.global_slot_delay("k2", 2.0) >= 29.0
    # a broken store means local pacing only, never an exception
    with coordination.as_process(proc_a):
        monkeypatch.setattr(backend, "set", lambda *a, **k: (_ for _ in ()).throw(OSError("down")))
        assert egress_governor.global_slot_delay("k3", 2.0) == 0.0


CLOUDFLARE = ("<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>"
              "<script>window._cf_chl_opt={cvId:'3'};</script></body></html>")
CASES = [
    (403, {"Server": "cloudflare", "cf-mitigated": "challenge"}, "", "cloudflare"),
    (503, {"Server": "cloudflare"}, CLOUDFLARE, "cloudflare"),
    (403, {}, '<div id="sec-if-cpt-container">', "akamai"),
    (403, {}, '<div id="px-captcha"></div><script>window._pxAppId="PX1"</script>', "perimeterx"),
    (403, {"X-DataDome": "protected"}, "<script src='https://ct.captcha-delivery.com/c.js'>", "datadome"),
    (403, {"X-Iinfo": "1-2-3"}, "", "imperva"),
    (200, {"Server": "cloudflare"}, "<html>" + "x" * 30000 + "/cdn-cgi/challenge-platform/scripts/jsd/main.js",
     None),
    (200, {"X-DataDome": "protected"}, "<html>normal page</html>", None),
    (404, {"cf-mitigated": "challenge"}, CLOUDFLARE, None),
]


@pytest.mark.parametrize("status,headers,body,vendor", CASES)
def test_checkpoint_detection_backend_and_relay_agree(status, headers, body, vendor):
    found = bot_checkpoint.detect(status, headers, body)
    assert (found or {}).get("vendor") == vendor
    relay = egress.detect_checkpoint(status, list(headers.items()), body.encode())
    assert relay == found


def test_relay_marker_table_matches_backend():
    assert egress.CHECKPOINT_MARKERS == bot_checkpoint.MARKERS
    assert egress.CHECKPOINT_STATUSES == bot_checkpoint.CHALLENGE_STATUSES
    assert egress.CHECKPOINT_WEAK_HEADER_VENDORS == bot_checkpoint.WEAK_HEADER_VENDORS
    assert egress.CHECKPOINT_SENSOR_ONLY == bot_checkpoint.SENSOR_ONLY
    assert egress.CHECKPOINT_SMALL_PAGE == bot_checkpoint.SMALL_PAGE


def test_governed_transport_surfaces_checkpoint_and_cools_down(profile, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_EGRESS_CHECKPOINT_COOLDOWN_SECONDS", 20.0)
    sent = []

    def handler(request):
        sent.append(request.url)
        return httpx.Response(403, headers={"content-type": "text/html", "server": "cloudflare"},
                              content=CLOUDFLARE.encode(), request=request)

    async def run():
        from app.services.agent.tools import current_organization_id, current_session_id

        current_organization_id.set(3)
        current_session_id.set("s")
        transport = GovernedAsyncTransport(httpx.MockTransport(handler))
        async with httpx.AsyncClient(transport=transport) as client:
            response = await client.get("https://shop.test/")
        return response

    response = asyncio.run(run())
    signal = response.extensions["bot_checkpoint"]
    assert signal["vendor"] == "cloudflare" and signal["cooldown_seconds"] == 20.0
    assert "slow down" in signal["note"]
    assert response.text.startswith("<!DOCTYPE html>")  # body still readable
    governor = _governor(3, "s", None)
    key = egress_governor.host_key("https://shop.test/")
    assert governor._try_admit(key) > 15  # cooling down
    snap = egress_governor.snapshot(3, "s")
    host = snap["runs"][0]["hosts"][0]
    assert host["checkpoints"] == 1 and host["last_checkpoint"]["vendor"] == "cloudflare"
    assert host["slowed_seconds"] > 100


def test_checkpoint_signal_without_governor():
    out = egress_governor.checkpoint_signal(403, {"cf-mitigated": "challenge"}, "")
    assert out["vendor"] == "cloudflare" and "do not retry" in out["note"]
    assert egress_governor.checkpoint_signal(200, {}, "<html>ok</html>") is None


def test_sandbox_pace_is_fed_by_the_org_profile(profile, monkeypatch):
    egress_governor.set_org_profile(9, "quiet")
    pace = egress_governor.sandbox_pace(9)
    assert pace["profile"] == "quiet" and pace["rate_per_second"] == PROFILES["quiet"].rate_per_second
    assert len(pace["key"]) == 16 and "9" not in pace["key"][:0]
    parsed = egress.parse_pace(pace)
    assert parsed["rate"] == PROFILES["quiet"].rate_per_second and parsed["burst"] == 2
    assert egress.parse_pace({"key": "not hex!"}) is None


def test_relay_pacing_shares_buckets_per_org_and_cools_down():
    egress._pace_hosts.clear()
    pace = egress.parse_pace({"key": "ab" * 8, "rate_per_second": 4, "burst": 1,
                              "max_concurrent": 1, "checkpoint_cooldown_seconds": 50})
    job_a, job_b = {"pace": pace}, {"pace": pace}
    other = {"pace": egress.parse_pace({"key": "cd" * 8, "rate_per_second": 4, "burst": 1})}
    slept = []
    assert egress.pace_acquire(job_a, "h.test", sleep=slept.append) == (True, 0.0)
    egress.pace_release(job_a, "h.test", 200)
    ok, waited = egress.pace_acquire(job_b, "H.test.", sleep=lambda s: (slept.append(s), time.sleep(s)))
    assert ok and waited > 0.1  # same org, same host: paced
    egress.pace_release(job_b, "h.test", 200)
    assert egress.pace_acquire(other, "h.test", sleep=slept.append)[0]  # another org is not
    # a checkpoint cools the host down past the max wait: refused, not hammered
    assert egress.pace_checkpoint(job_a, "h.test") == 50
    assert egress.pace_acquire(job_b, "h.test", sleep=lambda s: None) == (False, 0.0)
    assert job_b["paced_wait"] > 0.1


def test_custom_probe_sends_pace_and_returns_checkpoints(profile, monkeypatch):
    from app.services.agent import custom_probe

    captured = {}

    class FakeResponse:
        status_code = 200

        def json(self):
            return {"ok": True, "exit_code": 0, "stdout": "", "bot_checkpoints": [
                {"vendor": "datadome", "host": "x.test"}], "paced_wait_seconds": 1.5}

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, json=None, headers=None):
            captured.update(json)
            return FakeResponse()

    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_URL", "http://relay", raising=False)
    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "t" * 30, raising=False)
    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(custom_probe, "_session_context", lambda: ("s1", 11))
    egress_governor.set_org_profile(11, "balanced")

    result = asyncio.run(custom_probe._post_to_relay_once({"script": "print(1)"}, ["x.test"], 10))
    assert captured["pace"]["profile"] == "balanced"
    assert result["bot_checkpoints"][0]["vendor"] == "datadome"
    assert result["paced_wait_seconds"] == 1.5
