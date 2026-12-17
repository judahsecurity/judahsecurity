"""Repeat-loop fixes: identical probes and loops across specialist rounds.

A ginandjuice.shop run spent ~4,900 of its 5,000-request ceiling re-running the
same scripts (one 4-credential login loop ran ~100 times) because each
specialist round started with an empty loop-guard history and evidence ids
made identical answers look different.
"""
import asyncio
import json

from app.core.config import settings
from app.services.agent.loop_guard import (
    Attempt,
    check_before_call,
    engagement_history,
    record_engagement_attempts,
)


def _out(evidence_id: str) -> str:
    return json.dumps({"stdout": "login 200 7980", "exchanges": [{"evidence_id": evidence_id}]})


def test_identical_answers_match_despite_fresh_evidence_ids():
    args = {"command": "curl -s https://t.example/login"}
    history = [Attempt("sandbox_shell", args, True, output=_out(eid)) for eid in (
        "26671f0fcea54c7aa3dacd921fc39895",
        "79146e1760724aaabb2feef7cfdd87a7",
        "d4846d064f4845e38160ccd3b6590dce",
    )]
    verdict = check_before_call("sandbox_shell", args, history)
    assert verdict is not None and verdict.kind == "no_progress"


def test_engagement_history_blocks_failures_but_not_repeat_successes():
    class Manager:
        pass

    manager = Manager()
    fail_args = {"urls": "/x.js"}
    record_engagement_attempts(manager, [
        Attempt("scan_js_urls_for_secrets", fail_args, False, error="No valid http(s) URLs in input")
        for _ in range(3)
    ])
    ok_args = {"command": "echo hi"}
    record_engagement_attempts(manager, [Attempt("sandbox_shell", ok_args, True, output="hi")] * 3)
    shared = engagement_history(manager)

    verdict = check_before_call("scan_js_urls_for_secrets", fail_args, shared, no_progress=False)
    assert verdict is not None and verdict.kind == "fail_loop"
    # Another specialist never saw "hi", so it is not refused the call.
    assert check_before_call("sandbox_shell", ok_args, shared, no_progress=False) is None


def test_refusals_are_not_recorded_as_attempts():
    class Manager:
        pass

    manager = Manager()
    record_engagement_attempts(manager, [Attempt("t", {}, False, error="loop_guard:fail_loop")])
    assert engagement_history(manager) == []


def test_sweep_refusal_quotes_the_last_answer():
    history = [Attempt("http_request", {"url": f"https://t.example/stock?id={i}"}, True,
                       output="in stock") for i in range(5)]
    verdict = check_before_call("http_request", {"url": "https://t.example/stock?id=9"}, history)
    assert verdict is not None and verdict.kind == "sweep_loop"
    assert "Last answer: in stock" in verdict.message()


def _shell_manager():
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager.__new__(ASMToolsManager)
    manager._scoped_policy_applied = False
    manager._fallback_target = "https://app.example.com"
    manager._capability_map = {}
    return manager


def _fake_relay(monkeypatch):
    from app.services.agent import custom_probe

    monkeypatch.setattr(settings, "AGENT_CUSTOM_PROBE_MODE", "isolated")
    monkeypatch.setattr(settings, "AGENT_SANDBOX_SHELL", True)
    sent = []

    async def relay(job, hosts, timeout, **_policy):
        sent.append(job)
        return {"ok": True, "exit_code": 0, "stdout": "200", "exchanges": [{
            "request": {"method": "GET", "url": "https://app.example.com/", "headers": {}},
            "response": {"status": 200, "headers": {}, "body": "hi", "length": 2},
        }]}

    monkeypatch.setattr(custom_probe, "_post_to_relay", relay)
    return sent


def test_identical_shell_probe_is_reused_without_sending(monkeypatch):
    sent = _fake_relay(monkeypatch)
    manager = _shell_manager()
    cmd = "curl -s https://app.example.com/"
    first = json.loads(asyncio.run(manager.sandbox_shell(cmd)))
    second = json.loads(asyncio.run(manager.sandbox_shell(cmd)))
    assert len(sent) == 1
    assert second["reused"] is True
    assert second["exchanges"][0]["evidence_id"] == first["exchanges"][0]["evidence_id"]

    asyncio.run(manager.sandbox_shell(cmd, rerun_reason="logged in since"))
    assert len(sent) == 2
    asyncio.run(manager.sandbox_shell("curl -s https://app.example.com/?q=2"))
    assert len(sent) == 3


def test_failed_probe_is_not_reused(monkeypatch):
    from app.services.agent import custom_probe

    monkeypatch.setattr(settings, "AGENT_CUSTOM_PROBE_MODE", "isolated")
    monkeypatch.setattr(settings, "AGENT_SANDBOX_SHELL", True)
    calls = []

    async def relay(job, hosts, timeout, **_policy):
        calls.append(job)
        return {"ok": False, "exit_code": 7, "stdout": ""}

    monkeypatch.setattr(custom_probe, "_post_to_relay", relay)
    manager = _shell_manager()
    for _ in range(2):
        asyncio.run(manager.sandbox_shell("curl -s https://app.example.com/"))
    assert len(calls) == 2


def test_script_file_runs_are_reused_only_when_written_inline():
    from app.services.agent.tools import ASMToolsManager

    reusable = ASMToolsManager._probe_reusable
    assert reusable("curl -s https://t.example/")
    assert reusable("cat > p.py <<'EOF'\nprint(1)\nEOF\npython3 p.py")
    assert reusable("python3 -c 'import requests'")
    assert not reusable("python3 probe.py")
    assert not reusable("bash ./run.sh https://t.example/")
