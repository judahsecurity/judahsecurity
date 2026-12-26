"""Operator rules (allow/deny/ask), remember-for-run approvals, risk on every card."""

import asyncio
import json

import pytest

from app.services.agent import confirmation_service as cs
from app.services.agent import operator_rules as orules

RULES = [
    {"name": "no prod db", "action": "deny", "pattern": r"db\.prod\.", "priority": 10,
     "reminder": "Production database hosts are off limits."},
    {"name": "ask on admin", "action": "ask", "pattern": r"/admin\b", "tools": ["replay_http_request"],
     "priority": 20},
    {"name": "httpx ok", "action": "allow", "pattern": "httpx", "tools": ["execute_httpx"]},
    {"name": "broken", "action": "ask", "pattern": "("},          # skipped, never breaks the gate
]


def _gate(monkeypatch, tool, args, **policy):
    monkeypatch.setattr(cs, "_load_policy", lambda org: {
        "tool_confirmation_policy": {"execute_httpx": "confirm", "replay_http_request": "auto",
                                     "execute_nuclei": "confirm"},
        "tool_rules": RULES, **policy})
    monkeypatch.setattr(cs, "_roe_requires_confirmation", lambda org: False)
    return asyncio.run(cs.gate(tool, args, 1, "sess-rules"))


def test_deny_rule_matches_nested_and_encoded_arguments(monkeypatch):
    out = _gate(monkeypatch, "sandbox_shell", {"command": "psql -h db%2Eprod.example.com"})
    assert out["decision"] == "deny" and "off limits" in out["reason"] and out["rule"] == "no prod db"


def test_ask_rule_always_reaches_a_person(monkeypatch):
    out = _gate(monkeypatch, "replay_http_request", {"url": "https://shop.test/admin"},
                tool_confirmation_enabled=False, tool_confirmation_reviewer="ai")
    assert out["decision"] == "confirm" and out["ai_review"] is False
    # The tools filter: another tool with the same URL is not affected.
    assert _gate(monkeypatch, "compare_requests", {"url": "https://shop.test/admin"})["decision"] == "auto"


def test_allow_rule_lifts_a_policy_confirm(monkeypatch):
    assert _gate(monkeypatch, "execute_httpx", {"args": "-u https://shop.test"})["decision"] == "auto"


def test_priority_decides_and_bad_rules_are_skipped():
    rules = orules.compile_operator_rules([
        {"name": "late allow", "action": "allow", "pattern": "x", "priority": 50},
        {"name": "early deny", "action": "deny", "pattern": "x", "priority": 1},
        {"name": "bad", "action": "maybe", "pattern": "x"},
        {"name": "off", "action": "deny", "pattern": "x", "enabled": False},
    ])
    assert [r.name for r in rules] == ["early deny", "late allow"]
    assert orules.match("t", {"a": "x"}, rules).rule.name == "early deny"


@pytest.mark.parametrize("raw, ok", [
    ([], True), (RULES[:3], True), ("nope", False),
    ([{"action": "deny"}], False), ([{"action": "block", "pattern": "x"}], False),
    ([{"action": "deny", "pattern": "("}], False),
    ([{"action": "deny", "pattern": "x", "tools": "a"}], False),
    ([{"action": "deny", "pattern": "x", "priority": "high"}], False),
])
def test_settings_validation(raw, ok):
    assert (orules.validate_rules(raw) == "") is ok


def test_approve_for_this_run_skips_later_prompts_for_the_same_hosts(monkeypatch):
    first = _gate(monkeypatch, "execute_nuclei", {"args": "-u https://shop.test"})
    assert first["decision"] == "confirm"
    store = cs.get_store()
    pc = store.get(first["token"])
    store.decide(first["token"], approved=True, decided_by="analyst", reason="")
    assert store.remember(pc) is True
    again = _gate(monkeypatch, "execute_nuclei", {"args": "-u https://shop.test -t x"})
    assert again["decision"] == "auto" and again.get("remembered")
    other_host = _gate(monkeypatch, "execute_nuclei", {"args": "-u https://other.test"})
    assert other_host["decision"] == "confirm"
    store.forget_session("sess-rules")
    assert _gate(monkeypatch, "execute_nuclei", {"args": "-u https://shop.test"})["decision"] == "confirm"


def test_riskiest_tools_deletes_and_scope_are_never_remembered():
    for tool in ("execute_sqlmap", "run_custom_probe", cs.DELETE_APPROVAL_TOOL, cs.SCOPE_APPROVAL_TOOL):
        assert cs.remember_key("s", tool, {"url": "https://shop.test"}) is None
    assert cs.remember_key(None, "execute_nuclei", {}) is None


def test_confirmation_list_carries_a_risk_score():
    from app.api.routes.agent_confirmations import _risk

    pc = cs.get_store().create(tool_name="sandbox_shell",
                               tool_args={"command": "curl -X DELETE https://shop.test/api/users/1"},
                               organization_id=1, session_id="s-risk")
    risk = _risk(pc)
    assert set(risk) == {"score", "level", "reasons"} and risk["score"] > 0


def test_ai_judge_uses_the_operator_policy_and_times_out(monkeypatch):
    from types import SimpleNamespace

    from app.services.agent import approval_reviewer as ar

    answers = {q: {"answer": "yes" if q in ar.REQUIRED_YES else "no"} for q, _ in ar.QUESTIONS}
    forbids = {**answers, "operator_policy": {"answer": "yes", "evidence": "policy forbids nuclei"}}

    class LLM:
        def __init__(self, reply, delay=0.0):
            self.reply, self.delay, self.prompt = reply, delay, ""

        async def ainvoke(self, messages):
            self.prompt = messages[0].content
            await asyncio.sleep(self.delay)
            return SimpleNamespace(content=json.dumps({"answers": self.reply}))

    llm = LLM(forbids)
    verdict = asyncio.run(ar.review(llm, tool_name="execute_nuclei", tool_args={}, scope=["s"],
                                    objective="o", operator_policy="No nuclei scans on Fridays."))
    assert verdict["decision"] == "escalate" and verdict["reason"].startswith("operator_policy")
    assert "No nuclei scans on Fridays." in llm.prompt
    # Without a policy the code answers that question itself.
    no_policy = asyncio.run(ar.review(LLM({k: v for k, v in answers.items() if k != "operator_policy"}),
                                      tool_name="execute_nuclei", tool_args={}, scope=["s"],
                                      objective="o"))
    assert no_policy["decision"] == "approve"
    monkeypatch.setattr(ar, "REVIEW_TIMEOUT_SECONDS", 0.05)
    slow = asyncio.run(ar.review(LLM(answers, delay=1), tool_name="t", tool_args={}, scope=[],
                                 objective="o"))
    assert slow == {"decision": "escalate", "reason": "Reviewer timed out."}
