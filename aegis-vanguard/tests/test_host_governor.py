"""Per-host governor: pacing, in-flight cap, 429/503 backoff, and wiring into
scanners.run_send_http_request."""

import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import scanners  # noqa: E402
from agent import host_governor  # noqa: E402
from agent.host_governor import (  # noqa: E402
    HostGovernor,
    NoiseProfile,
    host_key,
    parse_retry_after,
)


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def _gov(clock, **overrides):
    base = dict(
        name="test", min_interval_s=0.0, jitter_s=0.0, max_in_flight=4,
        backoff_base_s=2.0, backoff_max_s=60.0, max_retries=2,
    )
    base.update(overrides)
    return HostGovernor(NoiseProfile(**base), clock=clock, sleep=clock.sleep)


# --- unit ------------------------------------------------------------------

def test_host_key_includes_port_and_lowercases():
    assert host_key("https://Example.COM/a") == "example.com"
    assert host_key("http://example.com:8080/x") == "example.com:8080"
    assert host_key("not a url") == ""


def test_parse_retry_after_seconds_and_http_date():
    assert parse_retry_after("7") == 7.0
    assert parse_retry_after(" 0 ") == 0.0
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:10 GMT",
                             now=1445412480.0) == pytest.approx(10.0)
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT",
                             now=1445412490.0) == 0.0  # past date
    assert parse_retry_after("garbage") is None
    assert parse_retry_after(None) is None


def test_min_interval_paces_same_host_only():
    clock = FakeClock()
    gov = _gov(clock, min_interval_s=0.5)
    for _ in range(3):
        with gov.slot("https://a.test/"):
            pass
    with gov.slot("https://b.test/"):
        pass
    assert clock.sleeps == [pytest.approx(0.5), pytest.approx(0.5)]


def test_429_uses_retry_after_and_cools_down_host():
    clock = FakeClock()
    gov = _gov(clock)
    assert gov.report("https://a.test/x", 429, "5") == 5.0
    assert gov.cooldown_remaining("https://a.test/other") == pytest.approx(5.0)
    with gov.slot("https://a.test/y"):
        pass
    assert clock.sleeps == [pytest.approx(5.0)]
    # other hosts are unaffected
    assert gov.cooldown_remaining("https://b.test/") == 0.0


def test_backoff_is_exponential_capped_and_decays():
    clock = FakeClock()
    gov = _gov(clock, backoff_base_s=2.0, backoff_max_s=5.0)
    assert gov.report("https://a.test/", 503) == 2.0
    assert gov.report("https://a.test/", 503) == 4.0
    assert gov.report("https://a.test/", 503) == 5.0  # capped
    # Retry-After is capped too
    assert gov.report("https://a.test/", 429, "3600") == 5.0
    # successes decay strikes
    for _ in range(4):
        gov.report("https://a.test/", 200)
    assert gov.report("https://a.test/", 503) == 2.0


def test_in_flight_cap_with_real_threads():
    gov = HostGovernor(NoiseProfile("t", 0.0, 0.0, 2, 1.0, 1.0, 0))
    lock = threading.Lock()
    state = {"cur": 0, "peak": 0}

    def work():
        with gov.slot("https://a.test/"):
            with lock:
                state["cur"] += 1
                state["peak"] = max(state["peak"], state["cur"])
            time.sleep(0.02)
            with lock:
                state["cur"] -= 1

    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert state["peak"] == 2


def test_profile_from_env(monkeypatch):
    monkeypatch.setenv("AEGIS_NOISE_PROFILE", "QUIET")
    assert host_governor.profile_from_env().name == "quiet"
    monkeypatch.setenv("AEGIS_NOISE_PROFILE", "bogus")
    assert host_governor.profile_from_env().name == "balanced"
    monkeypatch.delenv("AEGIS_NOISE_PROFILE")
    assert host_governor.profile_from_env().name == "balanced"


# --- wiring into run_send_http_request -------------------------------------

def _curl_response(status, extra_headers="", body="ok"):
    return (
        f"HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\n{extra_headers}"
        f"\r\n{body}"
    )


@pytest.fixture
def wired(monkeypatch):
    clock = FakeClock()
    gov = _gov(clock)
    host_governor.reset_governor(gov)
    monkeypatch.setattr(scanners, "_tool_available", lambda _name: True)
    calls = []
    responses = []

    def fake_run(cmd, timeout=600):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=responses.pop(0), stderr="")

    monkeypatch.setattr(scanners, "_run", fake_run)
    yield clock, gov, calls, responses
    host_governor.reset_governor(None)


def _send(method="GET"):
    return scanners.run_send_http_request(
        method=method, url="https://target.test/item?id=1", headers_json="{}",
        body="", follow_redirects=False, bridge=None, timeout=5,
    )


def test_429_is_retried_after_retry_after(wired):
    clock, _gov_, calls, responses = wired
    responses += [_curl_response(429, "Retry-After: 3\r\n"), _curl_response(200)]
    result = _send()
    assert result["status"] == 200
    assert len(calls) == 2
    assert result["throttle_retries"] == 1
    assert result["backoff_s"] == 3.0
    assert "throttled" not in result
    assert clock.sleeps == [pytest.approx(3.0)]


def test_persistent_429_is_flagged_inconclusive(wired):
    _clock, _gov_, calls, responses = wired
    responses += [_curl_response(429)] * 3
    result = _send()
    assert len(calls) == 3  # first try + max_retries
    assert result["throttled"] is True
    assert "rate_limited" in result["response_classes"]
    assert any("INCONCLUSIVE" in h for h in result["adaptive_hints"])


def test_post_503_is_not_retried(wired):
    _clock, _gov_, calls, responses = wired
    responses += [_curl_response(503)]
    result = _send("POST")
    assert len(calls) == 1
    assert result["status"] == 503
    # no Retry-After: may be the probe's own effect, not throttling
    assert "throttled" not in result
    assert "server_error" in result["response_classes"]


def test_get_503_with_retry_after_is_retried(wired):
    _clock, _gov_, calls, responses = wired
    responses += [_curl_response(503, "Retry-After: 1\r\n"), _curl_response(200)]
    result = _send("GET")
    assert len(calls) == 2
    assert result["status"] == 200


def test_elapsed_excludes_governor_wait(wired, monkeypatch):
    clock, gov, _calls, responses = wired
    # a long cooldown would show up as a huge elapsed_ms if timing included it
    gov.report("https://target.test/", 429, "30")
    responses += [_curl_response(200)]
    real_sleep_calls = []
    monkeypatch.setattr(gov, "_sleep", lambda s: (real_sleep_calls.append(s), clock.sleep(s)))
    result = _send()
    assert real_sleep_calls == [pytest.approx(30.0)]
    assert result["elapsed_ms"] < 1000


def test_retry_after_parsed_from_httpx_headers():
    assert scanners._response_retry_after({"headers": {"Retry-After": "9"}}) == "9"
    assert scanners._response_retry_after(
        {"raw_headers": "HTTP/1.1 429 X\r\nretry-after:  12 \r\nX: y"}
    ) == "12"
    assert scanners._response_retry_after({"raw_headers": "HTTP/1.1 200 OK"}) is None
