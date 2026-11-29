"""Model-provider retry: 429 / overload / 5xx must not silently end a hunter.

Regression for the failure mode seen in a public ARTEX run on Juice Shop, where
seven workers died on provider HTTP 429 before their first tool call and the
gap looked like a skill gap.
"""
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import agent.core as core
from agent.core import (
    AgentRunner,
    _is_rate_limit_error,
    _is_transient_model_error,
    _retry_after_seconds,
)


class FakeAPIError(Exception):
    def __init__(self, msg, status=None, headers=None):
        super().__init__(msg)
        self.status_code = status
        self.response = SimpleNamespace(status_code=status, headers=headers or {})


class RateLimitError(FakeAPIError):
    pass


def test_classifies_transient_errors():
    assert _is_transient_model_error(FakeAPIError("x", 429))
    assert _is_transient_model_error(FakeAPIError("x", 529))
    assert _is_transient_model_error(FakeAPIError("x", 503))
    assert _is_transient_model_error(Exception("Overloaded"))
    assert not _is_transient_model_error(FakeAPIError("bad request", 400))
    # Billing problems take the Ollama fallback path, not retries.
    assert not _is_transient_model_error(FakeAPIError("credit balance is too low", 400))
    assert not _is_transient_model_error(FakeAPIError("x", 401))


def test_rate_limit_detection_and_retry_after():
    assert _is_rate_limit_error(RateLimitError("slow down"))
    assert _is_rate_limit_error(FakeAPIError("x", 429))
    assert not _is_rate_limit_error(FakeAPIError("x", 500))
    assert _retry_after_seconds(FakeAPIError("x", 429, {"retry-after": "7"})) == 7.0
    assert _retry_after_seconds(FakeAPIError("x", 429, {"retry-after-ms": "1500"})) == 1.5
    assert _retry_after_seconds(FakeAPIError("x", 429)) is None


def _bare_runner(call_model):
    runner = object.__new__(AgentRunner)
    runner._model_cooldown_lock = threading.Lock()
    runner._model_cooldown_until = 0.0
    runner.model_retry_stats = {"retries": 0, "rate_limit_hits": 0, "failures": 0}
    runner._call_model = call_model
    return runner


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    slept = []
    monkeypatch.setattr(core.time, "sleep", lambda s: slept.append(s))
    return slept


def test_retries_rate_limit_then_succeeds(no_sleep):
    calls = {"n": 0}

    def call_model(**_):
        calls["n"] += 1
        if calls["n"] < 3:
            raise RateLimitError("429", 429, {"retry-after": "5"})
        return "ok"

    runner = _bare_runner(call_model)
    resp, stats = runner._call_model_with_retry(agent=SimpleNamespace(name="h"))
    assert resp == "ok"
    assert stats == {"retries": 2, "rate_limit_hits": 2}
    assert runner.model_retry_stats["rate_limit_hits"] == 2
    # retry-after is honoured (each backoff sleep is at least 5s).
    assert [s for s in no_sleep if s >= 5]


def test_gives_up_after_max_retries(monkeypatch):
    monkeypatch.setattr(core, "_MODEL_MAX_RETRIES", 2)

    def call_model(**_):
        raise FakeAPIError("429", 429)

    runner = _bare_runner(call_model)
    with pytest.raises(FakeAPIError) as ei:
        runner._call_model_with_retry(agent=SimpleNamespace(name="h"))
    assert ei.value._vanguard_retry_stats == {"retries": 2, "rate_limit_hits": 3}


def test_non_transient_error_is_not_retried():
    calls = {"n": 0}

    def call_model(**_):
        calls["n"] += 1
        raise FakeAPIError("invalid request", 400)

    runner = _bare_runner(call_model)
    with pytest.raises(FakeAPIError):
        runner._call_model_with_retry(agent=SimpleNamespace(name="h"))
    assert calls["n"] == 1
