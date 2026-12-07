"""Hard loop guards: fail loops are refused, constant-response routes gate."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.services.agent import loop_guard
from app.services.agent.orchestrator import AgentOrchestrator, _is_loop_guard_refusal

KEY = "run:test"


def _fail(msg="connection refused to 10.0.0.1:443 after 1234ms"):
    return {"success": False, "error": "tool_error", "output": msg}


def test_same_call_same_error_is_blocked_after_limit():
    args = {"url": "https://a.example/x"}
    for _ in range(2):
        loop_guard.observe_result(KEY, "replay_http_request", args, _fail())
        assert loop_guard.check_call(KEY, "replay_http_request", args) is None
    # Volatile parts (ports, timings) are normalised: still "the same error".
    loop_guard.observe_result(KEY, "replay_http_request", args,
                              _fail("connection refused to 10.0.0.1:8443 after 99ms"))
    refusal = loop_guard.check_call(KEY, "replay_http_request", args)
    assert refusal and refusal["error"] == loop_guard.FAIL_LOOP_ERROR
    assert refusal["success"] is False
    assert "not executed" in refusal["output"]
    # Different arguments are a different call.
    assert loop_guard.check_call(KEY, "replay_http_request", {"url": "https://a.example/y"}) is None
    # JSON-string args canonicalise to the same call.
    assert loop_guard.check_call(KEY, "replay_http_request",
                                 {"url": "https://a.example/x"}) is not None


def test_success_or_different_error_resets_the_streak():
    args = {"q": 1}
    loop_guard.observe_result(KEY, "t", args, _fail())
    loop_guard.observe_result(KEY, "t", args, _fail())
    loop_guard.observe_result(KEY, "t", args, {"success": True, "output": "ok"})
    loop_guard.observe_result(KEY, "t", args, _fail())
    assert loop_guard.check_call(KEY, "t", args) is None

    loop_guard.observe_result(KEY, "t", args, _fail("timeout"))
    loop_guard.observe_result(KEY, "t", args, _fail("permission denied"))
    loop_guard.observe_result(KEY, "t", args, _fail("timeout"))
    assert loop_guard.check_call(KEY, "t", args) is None


def test_error_string_in_successful_envelope_counts_as_failure():
    args = {"url": "u"}
    for _ in range(3):
        loop_guard.observe_result(KEY, "replay_http_request", args,
                                  {"success": True, "output": "Error replaying request: boom"})
    assert loop_guard.check_call(KEY, "replay_http_request", args)


def test_fail_loop_disabled(monkeypatch):
    monkeypatch.setattr(loop_guard.settings, "AGENT_FAIL_LOOP_LIMIT", 0)
    for _ in range(5):
        loop_guard.observe_result(KEY, "t", {}, _fail())
    assert loop_guard.check_call(KEY, "t", {}) is None


def _exchange(url, status=403, body="<h1>Forbidden</h1>", key=KEY, **kw):
    return loop_guard.gate_observe(key, method="GET", url=url, identity="anonymous",
                                   status=status, body_text=body, **kw)


def test_route_with_identical_responses_gates_and_refuses_new_inputs():
    base = "https://shop.example/api/item"
    facts = [_exchange(f"{base}?id={i}") for i in range(5)]
    assert facts[:4] == [None] * 4
    gate = facts[4]
    assert gate and gate["status"] == 403 and gate["inputs"] == 5

    refusal = loop_guard.gate_check(KEY, method="GET", url=f"{base}?id=999",
                                    identity="anonymous")
    assert refusal and refusal.startswith(loop_guard.GATE_CONSTANT_ERROR)
    # Replaying an input already seen is allowed (e.g. a deliberate retest).
    assert loop_guard.gate_check(KEY, method="GET", url=f"{base}?id=1",
                                 identity="anonymous") is None
    # Another identity, method or path is a different route.
    assert loop_guard.gate_check(KEY, method="GET", url=f"{base}?id=999", identity="alice") is None
    assert loop_guard.gate_check(KEY, method="POST", url=f"{base}?id=999",
                                 identity="anonymous") is None
    assert loop_guard.gate_check(KEY, method="GET", url="https://shop.example/api/other?id=9",
                                 identity="anonymous") is None
    assert "Gated routes" in loop_guard.format_gate_facts(KEY)


def test_route_with_any_differing_response_never_gates():
    base = "https://shop.example/api/item"
    _exchange(f"{base}?id=1", status=200, body="item one")
    for i in range(2, 10):
        assert _exchange(f"{base}?id={i}") is None
    assert loop_guard.gate_check(KEY, method="GET", url=f"{base}?id=50",
                                 identity="anonymous") is None


def test_reflected_input_is_a_signal_not_a_gate():
    base = "https://shop.example/search"
    for word in ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"]:
        assert _exchange(f"{base}?q={word}", status=200, body=f"No results for {word}") is None


def test_volatile_tokens_do_not_prevent_gating():
    base = "https://shop.example/login"
    for i in range(5):
        fact = _exchange(f"{base}?u=user{i}", status=401,
                         body=f"denied request-id={i:032x} at 2026-12-07T10:00:0{i}Z")
    assert fact is not None


def test_runs_are_isolated():
    base = "https://shop.example/x"
    for i in range(5):
        _exchange(f"{base}?i={i}", key="run:a")
    assert loop_guard.gate_check("run:b", method="GET", url=f"{base}?i=99",
                                 identity="anonymous") is None


@pytest.mark.asyncio
async def test_tool_manager_refuses_blocked_call_without_executing(monkeypatch):
    from app.services.agent import action_ledger
    from app.services.agent.action_ledger import active_run_id
    from app.services.agent.tools import ASMToolsManager

    actions = []
    monkeypatch.setattr(action_ledger, "append_action",
                        lambda *a, **k: actions.append((a[2], k.get("detail"))))

    manager = ASMToolsManager.__new__(ASMToolsManager)
    impl = AsyncMock(return_value=_fail())
    monkeypatch.setattr(manager, "_execute_impl", impl, raising=False)
    monkeypatch.setattr(manager, "record_invocation", lambda *a, **k: None, raising=False)
    from app.services.agent import evidence_store as es
    monkeypatch.setattr(es, "evidence_store",
                        lambda _m: SimpleNamespace(record=lambda *a, **k: "ev-1"))
    token = active_run_id.set("guard-run")
    try:
        for _ in range(3):
            result = await manager._execute_recorded("replay_http_request", {"url": "u"})
            assert result["error"] == "tool_error"
        result = await manager._execute_recorded("replay_http_request", {"url": "u"})
    finally:
        active_run_id.reset(token)
    assert result["error"] == loop_guard.FAIL_LOOP_ERROR
    assert impl.await_count == 3
    assert actions[-1] == ("skipped", "Blocked by fail-loop guard")


def test_is_loop_guard_refusal():
    assert _is_loop_guard_refusal({"error_message": "fail_loop_blocked"})
    assert _is_loop_guard_refusal({"success": True, "tool_output":
                                   "Error replaying request: gate_constant_blocked: GET ..."})
    assert not _is_loop_guard_refusal({"success": False, "error_message": "timeout"})


def test_think_node_asks_operator_after_consecutive_refusals():
    refused = {"tool_name": "replay_http_request", "success": False,
               "error_message": "fail_loop_blocked", "tool_output": "Blocked: ..."}
    orchestrator = AgentOrchestrator()
    orchestrator._emit_status = AsyncMock()
    result = asyncio.run(orchestrator._think_node({
        "user_id": "1", "session_id": "guard-escalate", "mode": "agent",
        "current_iteration": 5, "current_phase": "exploitation",
        "execution_trace": [refused, dict(refused)],
    }))
    assert result["awaiting_user_question"] is True
    assert "loop guard" in result["pending_question"]["question"]
    assert result["_decision"]["action"] == "ask_user"
