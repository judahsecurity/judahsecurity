import asyncio
from types import SimpleNamespace

from local_harness.product_agent import assess


def test_adapter_drives_product_invocation_and_stops_on_user_input(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("AEGIS_FINDINGS_SINK", str(tmp_path / "findings.jsonl"))
    args = SimpleNamespace(
        target="https://app.test/",
        scope="app.test",
        user_id=1,
        organization_id=2,
        identities=None,
        max_turns=3,
        max_iterations=8,
        price_limit_usd=1.0,
    )
    calls = []

    async def invoke(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(
            task_complete=False,
            error=None,
            awaiting_question=True,
            awaiting_approval=False,
        )

    orch = SimpleNamespace(tool_manager=object(), invoke=invoke)
    assert asyncio.run(assess(args, orch)) == 3
    assert len(calls) == 1
    assert calls[0]["organization_id"] == 2
    assert calls[0]["assessment_mode"] == "standard"
    assert "Scope: app.test" in calls[0]["question"]
    assert (tmp_path / "product_assessment.json").exists()


def test_adapter_can_require_custom_oast(monkeypatch):
    monkeypatch.setattr(
        "app.services.interactsh_service.health",
        lambda: {"success": False, "error": "interactsh-client missing"},
    )
    args = SimpleNamespace(
        target="https://app.test/",
        scope="app.test",
        user_id=1,
        organization_id=2,
        identities=None,
        max_turns=1,
        max_iterations=1,
        price_limit_usd=1.0,
        require_oast=True,
    )
    orch = SimpleNamespace(tool_manager=object())
    try:
        asyncio.run(assess(args, orch))
    except ValueError as exc:
        assert "Custom OAST is required but unavailable" in str(exc)
    else:
        raise AssertionError("required OAST preflight should fail closed")


def test_adapter_drives_david_mode_in_one_goal_shaped_turn(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_FINDINGS_SINK", str(tmp_path / "findings.jsonl"))
    args = SimpleNamespace(
        target="https://app.test/",
        scope="app.test",
        user_id=1,
        organization_id=2,
        identities=None,
        max_turns=4,
        max_iterations=8,
        price_limit_usd=1.5,
        mode="david",
    )
    calls = []

    async def invoke(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(
            task_complete=False, error=None,
            awaiting_question=False, awaiting_approval=False,
            cost_usd=0.42, token_usage={"total_tokens": 1000},
        )

    orch = SimpleNamespace(tool_manager=object(), invoke=invoke)
    assert asyncio.run(assess(args, orch)) == 3
    assert len(calls) == 1  # David loops internally; no "continue" turns
    assert calls[0]["mode"] == "david"
    assert calls[0]["price_limit_usd"] == 1.5
    q = calls[0]["question"]
    assert q.startswith("Prove whether the authorized target https://app.test/")
    assert "Scope: app.test" in q

    import json
    summary = json.loads((tmp_path / "product_assessment.json").read_text())
    assert summary["mode"] == "david"
    assert summary["cost_usd"] == 0.42


def test_david_prompt_passes_davids_goal_gate():
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
    from app.services.agent.david.goals import goal_ambiguity_reason
    from local_harness.product_agent import DAVID_PROMPT

    prompt = DAVID_PROMPT.format(target="https://app.test/", scope="app.test")
    assert goal_ambiguity_reason(prompt) == ""


def test_unknown_mode_is_rejected():
    from local_harness.product_agent import agent_mode

    try:
        agent_mode(SimpleNamespace(mode="pilot"))
    except ValueError:
        pass
    else:
        raise AssertionError("unknown mode must fail")


def test_compare_reports_modes_and_cost():
    from local_harness.agent_eval import compare_ledger_assessments

    base = {"target": "t", "scope": "s", "max_turns": 4, "max_iterations": 8,
            "price_limit_usd": 1.0, "mode": "agent", "cost_usd": 0.9,
            "ledger_metrics": {"receipt_complete": True, "published_findings": 1}}
    cand = dict(base, mode="david", cost_usd=0.7,
                ledger_metrics={"receipt_complete": True, "published_findings": 2})
    out = compare_ledger_assessments(base, cand)
    assert out["modes"] == {"baseline": "agent", "candidate": "david"}
    assert out["cost_usd"] == {"baseline": 0.9, "candidate": 0.7}
    assert out["delta"]["published_findings"] == 1
