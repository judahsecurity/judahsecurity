"""Consecutive transport failures warn, then pause the host; a success clears it."""

from app.services.agent import target_health as th


class Manager:
    pass


ARGS = {"url": "https://shop.test/x"}


def _fail():
    return {"success": False, "error": "ConnectTimeout", "output": "Error: timed out"}


def test_streak_warns_then_pauses_then_probes(monkeypatch):
    manager = Manager()
    clock = [1000.0]
    monkeypatch.setattr(th.time, "monotonic", lambda: clock[0])
    for i in range(th.WARN_AFTER - 1):
        assert "TARGET HEALTH" not in th.after_call(manager, "t", ARGS, _fail())["output"]
    warned = th.after_call(manager, "t", ARGS, _fail())
    assert "TARGET HEALTH" in warned["output"] and warned["target_health"]["consecutive_failures"] == 6
    for _ in range(th.PAUSE_AFTER - th.WARN_AFTER):
        th.after_call(manager, "t", ARGS, _fail())
    refusal = th.before_call(manager, "replay_http_request", ARGS)
    assert refusal["error"] == "target_paused" and "shop.test" in refusal["output"]
    assert th.before_call(manager, "t", {"url": "https://other.test/"}) is None
    clock[0] += th.PAUSE_SECONDS + 1
    assert th.before_call(manager, "t", ARGS) is None          # the probe goes through
    th.after_call(manager, "t", ARGS, {"success": True, "output": "200"})
    assert manager._target_health["shop.test"]["streak"] == 0


def test_target_answers_are_not_health_failures():
    assert not th.is_transport_failure({"success": False, "error": "HTTP 403", "output": "Forbidden"})
    assert not th.is_transport_failure({"success": True, "output": "connection refused text in page"})
    assert th.is_transport_failure({"success": False, "error": "", "output": "502 Bad Gateway"})
    assert not th.is_transport_failure({"success": False, "blocked": True, "output": "timed out"})
