"""Run outcome and skill gaps, served by the agent API (ARTEX task_outcome/skill_gaps)."""

from app.services.agent import run_outcome


def test_outcome_summarises_one_session(monkeypatch):
    snapshot = {
        "reported_cost_usd": 3.0,
        "target_requests": {"used": 120, "refused": 0, "limit": 500},
        "cache_by_agent": {"sqli": {"calls": 2, "input_tokens": 1000, "cache_read_tokens": 600}},
        "engagement_brain": {
            "candidates": [
                {"id": "c1", "status": "confirmed", "severity": "high"},
                {"id": "c2", "status": "refuted", "severity": "medium"},
                {"id": "c3", "status": "confirmed", "severity": "high"},
            ],
            "gate_events": {"environment_blocked_tools": 2, "negations_scoped": 1},
            "tool_gaps": {"xss:sandbox_browser": 4},
        },
    }
    monkeypatch.setattr(run_outcome, "raw_snapshot", lambda org, sid: snapshot)
    monkeypatch.setattr(run_outcome, "_run_info", lambda org, sid: {"runs": 1, "status": "completed"})
    out = run_outcome.outcome(7, "s1")
    assert out["snapshot_found"] and out["run"]["status"] == "completed"
    assert out["findings"] == {"by_status": {"confirmed": 2, "refuted": 1},
                               "by_severity": {"high": 2}, "total": 3}
    assert out["cost"]["spend_usd"] == 3.0 and out["cost"]["requests_per_confirmed"] == 60.0
    assert out["cost"]["cache_read_ratio_by_agent"] == {"sqli": 0.6}
    assert out["gates"]["tool_gaps"] == {"xss:sandbox_browser": 4}
    assert out["environment_blocked"] == 2


def test_outcome_without_a_snapshot_is_empty_not_an_error(monkeypatch):
    monkeypatch.setattr(run_outcome, "raw_snapshot", lambda org, sid: {})
    monkeypatch.setattr(run_outcome, "_run_info", lambda org, sid: {})
    out = run_outcome.outcome(7, "missing")
    assert out["snapshot_found"] is False and out["findings"]["total"] == 0


def test_skill_gaps_sum_over_recent_runs(monkeypatch):
    payloads = [
        {"engagement_brain": {"tool_gaps": {"xss:sandbox_browser": 2, "sqli:run_custom_probe": 1},
                              "gate_events": {"environment_blocked_tools": 1}}},
        {"engagement_brain": {"tool_gaps": {"xss:sandbox_browser": 3}}},
        {"engagement_brain": None},
    ]
    monkeypatch.setattr(run_outcome, "_recent_payloads", lambda org, limit: payloads)
    gaps = run_outcome.skill_gaps(7)
    assert gaps["sessions"] == 2 and gaps["environment_blocked_tools"] == 1
    assert gaps["tool_gaps"][0] == {"specialist": "xss", "tool": "sandbox_browser",
                                    "calls_refused": 5}


def test_api_routes_are_registered():
    from app.api.routes.agent import router

    paths = {route.path for route in router.routes}
    assert "/agent/sessions/{session_id}/outcome" in paths
    assert "/agent/skill-gaps" in paths
