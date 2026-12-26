"""Per-host egress governor shared by concurrent specialists (Phase 4a)."""

from __future__ import annotations

import asyncio
import contextvars
import io
import time
from urllib.error import HTTPError
from urllib.request import Request

import httpx
import pytest

from app.core.config import settings
from app.services.agent import egress_governor
from app.services.agent.assessment_proxy import (
    assessment_governed_opener,
    assessment_httpx_options,
)
from app.services.agent.egress_governor import (
    PROFILES,
    EgressProfile,
    GovernedAsyncTransport,
    GovernedOpener,
    host_key,
    parse_retry_after,
)

TEST_PROFILE = EgressProfile("test", rate_per_second=20.0, burst=2, max_concurrent=2,
                             jitter_ms=0, backoff_base_seconds=0.2,
                             backoff_cap_seconds=0.5, cache_ttl_seconds=5.0)


@pytest.fixture
def profile(monkeypatch):
    def use(value: EgressProfile):
        monkeypatch.setitem(PROFILES, value.name, value)
        monkeypatch.setattr(settings, "AGENT_EGRESS_PROFILE", value.name)
        return value

    egress_governor.reset()
    yield use
    egress_governor.reset()


class _Recorder:
    """Target stand-in: records send times and the peak in-flight count."""

    def __init__(self, delay: float = 0.03, responses=None):
        self.delay = delay
        self.sent: list[float] = []
        self.in_flight = 0
        self.peak = 0
        self.responses = list(responses or [])

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(time.monotonic())
        self.in_flight += 1
        self.peak = max(self.peak, self.in_flight)
        try:
            await asyncio.sleep(self.delay)
        finally:
            self.in_flight -= 1
        if self.responses:
            status, headers = self.responses.pop(0)
            return httpx.Response(status, headers=headers, request=request)
        return httpx.Response(200, headers={"content-length": "2"}, content=b"ok",
                              request=request)


async def _specialist(transport, url: str, count: int) -> list[int]:
    async with httpx.AsyncClient(transport=transport) as client:
        return [(await client.get(url)).status_code for _ in range(count)]


def _max_in_window(times: list[float], window: float) -> int:
    times = sorted(times)
    return max(sum(1 for t in times if start <= t < start + window) for start in times)


def test_concurrent_specialists_share_one_host_budget(profile):
    profile(TEST_PROFILE)
    recorder = _Recorder()
    transport = GovernedAsyncTransport(httpx.MockTransport(recorder))

    async def run():
        # Four specialists, each with its own client, as fireteam runs them.
        await asyncio.gather(*(_specialist(transport, "https://app.test/x", 5) for _ in range(4)))

    started = time.monotonic()
    asyncio.run(run())
    elapsed = time.monotonic() - started
    assert len(recorder.sent) == 20
    assert recorder.peak <= TEST_PROFILE.max_concurrent
    # Token bucket: burst + rate * t requests by time t. 20 requests at 20/s with
    # a burst of 2 need at least (20 - 2) / 20 seconds.
    assert elapsed >= (20 - TEST_PROFILE.burst) / TEST_PROFILE.rate_per_second - 0.05
    # Any one-second window holds at most rate + burst sends.
    assert _max_in_window(recorder.sent, 1.0) <= TEST_PROFILE.rate_per_second + TEST_PROFILE.burst


def test_hosts_have_independent_buckets(profile):
    profile(EgressProfile("slow", rate_per_second=2.0, burst=1, max_concurrent=1))
    recorder = _Recorder(delay=0.0)
    transport = GovernedAsyncTransport(httpx.MockTransport(recorder))

    async def run():
        await asyncio.gather(_specialist(transport, "https://a.test/", 1),
                             _specialist(transport, "https://b.test/", 1),
                             _specialist(transport, "https://a.test:8443/", 1))

    started = time.monotonic()
    asyncio.run(run())
    assert time.monotonic() - started < 0.3
    assert host_key("https://A.test/x") == "https://a.test:443"
    assert host_key("http://a.test:8080/") == "http://a.test:8080"


def test_retry_after_delays_the_next_request(profile):
    profile(TEST_PROFILE)
    recorder = _Recorder(delay=0.0, responses=[(429, {"retry-after": "1"})])
    transport = GovernedAsyncTransport(httpx.MockTransport(recorder))

    async def run():
        async with httpx.AsyncClient(transport=transport) as client:
            first = await client.get("https://app.test/a")
            # Another specialist's client, same run: it waits too.
            async with httpx.AsyncClient(transport=transport) as other:
                second = await other.get("https://app.test/b")
            return first.status_code, second.status_code

    assert asyncio.run(run()) == (429, 200)  # the 429 is returned, not retried
    assert recorder.sent[1] - recorder.sent[0] >= 0.95
    governor = egress_governor.current_governor()
    assert governor.events[-1]["source"] == "retry-after"
    assert governor.stats["backoffs"] == 1


def test_503_without_retry_after_backs_off_exponentially_with_cap(profile):
    profile(TEST_PROFILE)
    governor = egress_governor.current_governor()
    delays = []
    for _ in range(4):
        assert governor.acquire_sync("https://app.test/") < 0.6
        delays.append(governor.release("https://app.test/", 503)["delay_seconds"])
    assert delays == [0.2, 0.4, 0.5, 0.5]
    governor.acquire_sync("https://app.test/")
    assert governor.release("https://app.test/", 200) is None
    assert governor._hosts["https://app.test:443"].failures == 0


def test_retry_after_forms_and_clamp():
    assert parse_retry_after("7") == 7.0
    assert parse_retry_after("") is None and parse_retry_after("soon") is None
    now = time.time()
    http_date = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(now + 30))
    assert 28 <= parse_retry_after(http_date, now=now) <= 31
    governor = egress_governor.EgressGovernor(profile=TEST_PROFILE)
    governor.acquire_sync("https://app.test/")
    event = governor.release("https://app.test/", 429, "86400")
    assert event["delay_seconds"] == egress_governor.RETRY_AFTER_MAX_SECONDS


def test_passthrough_adds_no_delay_and_no_wrapper(profile, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_EGRESS_PROFILE", "passthrough")
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    monkeypatch.delenv("AEGIS_ALLOW_INSECURE_TLS", raising=False)
    monkeypatch.delenv("AEGIS_ASSESSMENT_CA_BUNDLE", raising=False)
    from app.services.agent.assessment_proxy import (
        _guard_redirect_scope, _note_bot_checkpoint, _record_write_response,
    )

    options = assessment_httpx_options()
    # The write ledger and redirect-scope hooks are the only additions: no transport wrapper.
    assert options.pop("event_hooks") == {"response": [_record_write_response,
                                                       _guard_redirect_scope,
                                                       _note_bot_checkpoint]}
    assert options == {"verify": True, "trust_env": False}
    sentinel = object()
    assert assessment_governed_opener(sentinel) is sentinel
    assert egress_governor.current_governor() is None

    recorder = _Recorder(delay=0.0, responses=[(429, {"retry-after": "5"})] * 3)
    transport = GovernedAsyncTransport(httpx.MockTransport(recorder))

    async def run():
        await asyncio.gather(*(_specialist(transport, "https://app.test/", 10) for _ in range(5)))

    started = time.monotonic()
    asyncio.run(run())
    assert time.monotonic() - started < 0.5
    assert recorder.peak == 5


def test_enabled_profile_puts_governed_transport_on_clients(profile, monkeypatch):
    profile(PROFILES["balanced"])
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    monkeypatch.delenv("AEGIS_ALLOW_INSECURE_TLS", raising=False)
    options = assessment_httpx_options()
    assert isinstance(options["transport"], GovernedAsyncTransport)
    assert "proxies" not in options and "proxy" not in options
    assert "transport" not in assessment_httpx_options(governed=False)
    assert isinstance(assessment_governed_opener(object()), GovernedOpener)


def test_enabled_profile_keeps_proxy_and_ca_on_inner_transport(profile, monkeypatch, tmp_path):
    profile(PROFILES["quiet"])
    bundle = tmp_path / "ca.crt"
    bundle.write_text("placeholder")
    monkeypatch.setenv("AEGIS_ASSESSMENT_PROXY_URL", "http://caido-assessment:8082")
    monkeypatch.setenv("AEGIS_ASSESSMENT_CA_BUNDLE", str(bundle))
    monkeypatch.delenv("AEGIS_ALLOW_INSECURE_TLS", raising=False)
    seen = {}

    class _Inner:
        def __init__(self, **kwargs):
            seen.update(kwargs)

    monkeypatch.setattr(httpx, "AsyncHTTPTransport", _Inner)
    options = assessment_httpx_options()
    assert options["verify"] == str(bundle)
    assert seen["verify"] == str(bundle) and seen["trust_env"] is False
    assert str(seen["proxy"].url).rstrip("/") == "http://caido-assessment:8082"


def test_governors_do_not_leak_across_runs_sessions_or_orgs(profile):
    from app.services.agent.action_ledger import active_run_id
    from app.services.agent.tools import current_organization_id, current_session_id

    profile(TEST_PROFILE)

    def governor_for(org, session, run):
        def inner():
            current_organization_id.set(org)
            current_session_id.set(session)
            active_run_id.set(run)
            return egress_governor.current_governor()
        return contextvars.copy_context().run(inner)

    base = governor_for(1, "s1", "r1")
    assert base.scope == (1, "s1", "r1")
    assert governor_for(1, "s1", "r1") is base
    assert governor_for(2, "s1", "r1") is not base
    assert governor_for(1, "s2", "r1") is not base
    assert governor_for(1, "s1", "r2") is not base
    # A 429 cooldown in one org does not delay another.
    base.acquire_sync("https://shared.test/")
    base.release("https://shared.test/", 429, "30")
    assert governor_for(2, "s1", "r1").acquire_sync("https://shared.test/") < 0.1


def test_specialist_tasks_inherit_the_run_governor(profile):
    from app.services.agent.action_ledger import active_run_id

    profile(TEST_PROFILE)

    async def run():
        active_run_id.set("run-shared")
        governors = await asyncio.gather(*(
            asyncio.create_task(asyncio.to_thread(egress_governor.current_governor))
            for _ in range(3)
        ), egress_governor_async())
        return governors

    async def egress_governor_async():
        return egress_governor.current_governor()

    governors = asyncio.run(run())
    assert len({id(g) for g in governors}) == 1


# -- GET cache ----------------------------------------------------------------
def test_get_cache_is_opt_in_and_keyed_by_identity(profile):
    profile(TEST_PROFILE)
    calls = []

    def handler(request):
        calls.append(request.headers.get("cookie"))
        return httpx.Response(200, headers={"content-length": "4"}, content=b"page",
                              request=request)

    transport = GovernedAsyncTransport(httpx.MockTransport(handler))

    async def run():
        async with httpx.AsyncClient(transport=transport) as client:
            await client.get("https://app.test/p")
            await client.get("https://app.test/p")  # not opted in: sent again
            cached = {"egress_cache": True}
            first = await client.get("https://app.test/p", extensions=cached)
            hit = await client.get("https://app.test/p", extensions=cached)
            alice = await client.get("https://app.test/p", extensions=cached,
                                     headers={"Cookie": "sid=alice"})
            await client.get("https://app.test/p", extensions=cached,
                             headers={"X-Aegis-Verify": "nonce"})
            await client.get("https://app.test/p", extensions=cached,
                             headers={"X-Aegis-Verify": "nonce"})
            return first, hit, alice

    first, hit, alice = asyncio.run(run())
    assert hit.content == b"page" and hit.extensions.get("egress_cache_hit")
    assert not first.extensions.get("egress_cache_hit")
    assert not alice.extensions.get("egress_cache_hit")
    # 2 uncached + 1 cache fill + alice + 2 verifier requests.
    assert len(calls) == 6


def test_get_cache_skips_unsafe_responses_and_verification(profile):
    from app.services.agent.evidence_store import VerificationRun, verification_run

    profile(TEST_PROFILE)
    governor = egress_governor.current_governor()
    key = governor.cache_key("GET", "https://app.test/", {})
    assert key and governor.cache_key("POST", "https://app.test/", {}) is None
    assert not governor.cache_put(key, 200, [("Set-Cookie", "a=b")], b"x")
    assert not governor.cache_put(key, 200, [("Cache-Control", "no-store")], b"x")
    assert not governor.cache_put(key, 500, [], b"x")
    assert governor.cache_get(key) is None
    token = verification_run.set(VerificationRun.__new__(VerificationRun))
    try:
        assert governor.cache_key("GET", "https://app.test/", {}) is None
    finally:
        verification_run.reset(token)
    profile(PROFILES["aggressive"])
    assert egress_governor.current_governor().cache_key("GET", "https://app.test/", {}) is None


# -- urllib -------------------------------------------------------------------
class _FakeOpener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.sent: list[float] = []

    def open(self, request, data=None, timeout=None):
        from http.client import HTTPMessage
        from urllib.response import addinfourl

        self.sent.append(time.monotonic())
        status, headers, body = self.responses.pop(0) if self.responses else (200, {}, b"ok")
        message = HTTPMessage()
        for name, value in headers.items():
            message[name] = value
        if status >= 400:
            raise HTTPError(request.full_url, status, "err", message, io.BytesIO(body))
        return addinfourl(io.BytesIO(body), message, request.full_url, status)


def test_urllib_opener_honors_retry_after_and_caches_opted_in_get(profile):
    profile(TEST_PROFILE)
    fake = _FakeOpener([(429, {"Retry-After": "1"}, b""),
                        (200, {"Content-Length": "4"}, b"body")])
    opener = assessment_governed_opener(fake)
    with pytest.raises(HTTPError) as error:
        opener.open(Request("https://app.test/a"), timeout=5)
    assert error.value.code == 429
    request = Request("https://app.test/b")
    request.egress_cache = True
    with opener.open(request, timeout=5) as response:
        assert response.read() == b"body"
        assert response.egress_wait_s >= 0.9
    assert fake.sent[1] - fake.sent[0] >= 0.95
    request = Request("https://app.test/b")
    request.egress_cache = True
    with opener.open(request, timeout=5) as response:
        assert response.egress_cache_hit and response.read() == b"body"
    assert len(fake.sent) == 2


def test_observe_get_excludes_governor_wait_from_elapsed(profile, monkeypatch):
    from app.services.agent.scoped_assessment import http_observe

    profile(TEST_PROFILE)
    fake = _FakeOpener([(200, {"Content-Type": "text/plain"}, b"hello")] * 2)
    monkeypatch.setattr(http_observe, "build_opener", lambda *handlers: fake)
    governor = egress_governor.current_governor()
    governor.acquire_sync("https://app.test/")
    governor.release("https://app.test/", 503, "1")
    result = http_observe.observe_get("https://app.test/x", ["https://app.test"], None)
    assert result["status"] == 200
    assert result["elapsed_ms"] < 500  # the one-second cooldown is not server time


def test_urllib_on_event_loop_is_not_paced(profile):
    profile(TEST_PROFILE)
    governor = egress_governor.current_governor()
    governor.acquire_sync("https://app.test/")
    governor.release("https://app.test/", 429, "30")
    fake = _FakeOpener([])
    opener = assessment_governed_opener(fake)

    async def on_loop():
        started = time.monotonic()
        opener.open(Request("https://app.test/"), timeout=5).close()
        return time.monotonic() - started

    assert asyncio.run(on_loop()) < 0.5


def test_in_process_requests_reach_the_egress_audit(profile, monkeypatch):
    from app.services.agent import egress_audit

    profile(TEST_PROFILE)
    recorded = []
    monkeypatch.setattr(egress_audit, "record", lambda **kw: recorded.append(kw))
    transport = GovernedAsyncTransport(httpx.MockTransport(_Recorder()))

    async def run():
        async with httpx.AsyncClient(transport=transport) as client:
            await client.post("https://app.test:8443/login", content=b"x")

    asyncio.run(run())
    assert [(r["source"], r["host"], r["port"], r["method"], r["allowed"]) for r in recorded] == [
        ("in_process", "app.test", 8443, "POST", True)]
