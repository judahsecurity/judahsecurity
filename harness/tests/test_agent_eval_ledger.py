"""Product-agent evaluation compares actual work under matching budgets."""

import pytest

from local_harness.agent_eval import compare_ledger_assessments, summarize_run_ledgers


def _assessment(test_actions, *, target="https://lab.example"):
    return {
        "target": target, "scope": target, "max_turns": 2,
        "max_iterations": 30, "price_limit_usd": 5.0,
        "ledger_metrics": {
            "receipt_complete": True, "actions": test_actions + 1,
            "test_actions": test_actions, "repeated_tool_target_actions": 0,
            "fingerprinted_tool_calls": test_actions,
            "exact_repeated_tool_calls": 0,
            "timeout_runs": 0, "published_findings": 0,
            "duration_seconds": 30,
        },
    }


def test_ledger_metrics_detect_complete_and_incomplete_runs():
    complete = summarize_run_ledgers([{
        "run_id": "run-1", "status": "partial",
        "actions": [{"id": "a", "status": "completed"}],
        "coverage": {"actions": 1, "model_calls": 1, "test_actions": 0,
                     "fingerprinted_tool_calls": 1, "exact_repeated_tool_calls": 0,
                     "duration_seconds": 30},
    }])
    assert complete["receipt_complete"] is True
    assert complete["actions"] == 1
    assert complete["fingerprinted_tool_calls"] == 1
    assert summarize_run_ledgers([{
        "run_id": "run-2", "status": "timeout",
        "actions": [{"id": "a", "status": "running"}],
        "coverage": {"actions": 1},
    }])["receipt_complete"] is False


def test_comparison_rejects_different_targets_or_budgets():
    baseline = _assessment(1)
    candidate = _assessment(3)
    assert compare_ledger_assessments(baseline, candidate)["delta"]["test_actions"] == 2
    with pytest.raises(ValueError, match="target"):
        compare_ledger_assessments(baseline, _assessment(3, target="https://other.example"))
    candidate["price_limit_usd"] = 10.0
    with pytest.raises(ValueError, match="price_limit_usd"):
        compare_ledger_assessments(baseline, candidate)


def test_time_to_first_reads_candidates_and_ledger():
    from local_harness.agent_eval import time_to_first

    brain = {"candidates": [
        {"id": "a", "status": "refuted", "created_at": "2026-11-29T10:00:30+00:00"},
        {"id": "b", "status": "confirmed", "created_at": "2026-11-29T10:01:00+00:00",
         "verified_at": "2026-11-29T10:01:20+00:00", "finding_id": "f1",
         "published_at": "2026-11-29T10:01:25+00:00"},
    ]}
    runs = [{"actions": [
        {"tool_name": "create_finding", "status": "completed",
         "ended_at": "2026-11-29T10:05:00"},
        {"tool_name": "create_finding", "status": "failed",
         "ended_at": "2026-11-29T10:00:10"},
    ]}]
    assert time_to_first(brain, runs, "2026-11-29T10:00:00+00:00") == {
        "candidate_seconds": 30.0, "verified_seconds": 80.0, "published_seconds": 85.0,
        "candidates": 2, "confirmed_candidates": 1,
    }


def test_time_to_first_reports_none_when_nothing_happened():
    from local_harness.agent_eval import time_to_first

    result = time_to_first({}, [], "2026-11-29T10:00:00+00:00")
    assert result["candidate_seconds"] is None and result["published_seconds"] is None


def test_compare_reports_time_to_first_delta():
    from local_harness.agent_eval import compare_ledger_assessments

    base = {"target": "t", "ledger_metrics": {"receipt_complete": True},
            "time_to_first": {"candidate_seconds": 300.0, "verified_seconds": 700.0,
                              "published_seconds": None}}
    new = {"target": "t", "ledger_metrics": {"receipt_complete": True},
           "time_to_first": {"candidate_seconds": 120.0, "verified_seconds": 140.0,
                             "published_seconds": 150.0}}
    delta = compare_ledger_assessments(base, new)["time_to_first"]["delta"]
    assert delta == {"candidate_seconds": -180.0, "verified_seconds": -560.0,
                     "published_seconds": None}
