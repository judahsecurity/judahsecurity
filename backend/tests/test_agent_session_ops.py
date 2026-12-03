"""CAI-style compact, prior-hunt brief, and spend-cap helpers."""

import json

from app.services.agent.session_ops import (
    compact_execution_trace,
    format_prior_hunt_brief,
    over_budget,
    prior_identical_browser_action,
    price_limit_usd,
    should_auto_compact,
)


def test_compact_keeps_recent_and_summarizes_older():
    trace = [
        {
            "iteration": i,
            "phase": "reconnaissance",
            "tool_name": "execute_httpx" if i % 2 == 0 else "execute_nuclei",
            "thought": f"step {i}",
            "actionable_findings": [f"note-{i}"] if i == 1 else [],
        }
        for i in range(20)
    ]
    compacted, brief = compact_execution_trace(trace, keep_recent=8)
    assert compacted[0]["tool_name"] == "compact_context"
    assert len(compacted) == 9  # 1 summary + 8 recent
    assert "execute_httpx" in brief
    assert "note-1" in brief
    assert compacted[-1]["iteration"] == 19


def test_auto_compact_threshold():
    assert should_auto_compact([{"a": 1}] * 24, threshold=24)
    assert not should_auto_compact([{"a": 1}] * 10, threshold=24)
    assert not should_auto_compact([], threshold=0)


def test_spend_cap():
    assert over_budget({"cost_usd": 5.0}, 5.0)
    assert not over_budget({"cost_usd": 4.99}, 5.0)
    assert not over_budget({"cost_usd": 99.0}, 0)
    assert price_limit_usd(2.5) == 2.5
    assert price_limit_usd(-1) == 0.0


def test_identical_passive_browser_action_is_detected():
    actions = [
        {"action": "navigate", "url": "https://ginandjuice.shop/catalog"},
        {"action": "get_source"},
    ]
    args = {"args": json.dumps({"actions": actions})}
    prior = {"tool_name": "execute_browser", "tool_args": args,
             "success": True, "tool_output": "HTTP 200"}
    assert prior_identical_browser_action([prior], args) is prior
    assert prior_identical_browser_action([prior], {
        "args": json.dumps({"actions": [actions[0]]}),
    }) is None
    assert prior_identical_browser_action([{**prior, "success": False}], args) is None
    assert prior_identical_browser_action([
        prior, {"tool_name": "execute_curl", "success": True},
    ], args) is None


def test_fresh_xss_proof_and_stateful_browser_actions_are_not_reused():
    for action in (
        {"action": "check_xss", "url": "https://ginandjuice.shop/catalog?searchTerm=%3Cimg%3E"},
        {"action": "execute_js", "script": "fetch('/catalog/subscribe',{method:'POST'})"},
        {"action": "submit_form", "selector": "form"},
    ):
        args = {"args": json.dumps({"actions": [action]})}
        prior = {"tool_name": "execute_browser", "tool_args": args,
                 "success": True, "tool_output": "HTTP 200"}
        assert prior_identical_browser_action([prior], args) is None


def test_pilot_reuses_passive_seed_after_other_work_and_compaction():
    args = {"args": json.dumps({"actions": [
        {"action": "navigate", "url": "https://ginandjuice.shop/"},
        {"action": "get_source"},
    ]})}
    seed = {"tool_name": "execute_browser", "tool_args": args,
            "success": True, "tool_output": "HTTP 200"}
    intervening = [{"tool_name": "compare_requests", "success": True}] * 14
    assert prior_identical_browser_action([seed, *intervening], args) is None
    assert prior_identical_browser_action([seed, *intervening], args,
                                          across_run=True) is seed
    compacted, _ = compact_execution_trace([seed, *intervening], keep_recent=8)
    assert prior_identical_browser_action(compacted, args, across_run=True) is compacted[0]
    xss = {"args": json.dumps({"actions": [
        {"action": "check_xss", "url": "https://ginandjuice.shop/catalog?searchTerm=x"},
    ]})}
    assert prior_identical_browser_action(compacted, xss, across_run=True) is None


def test_prior_hunt_brief_includes_replay_and_last_prompt():
    brief = format_prior_hunt_brief(
        source_session_id="abc123456789",
        title="GraphQL hunt",
        execution_summary="Found introspection open",
        engagement_replay=[
            {"tool_name": "execute_httpx", "thought": "Probe /graphql", "evidence": ["200 OK"]},
        ],
        messages=[{"role": "user", "content": "Focus on GraphQL, skip /admin"}],
    )
    assert "abc123456789"[:12] in brief
    assert "GraphQL hunt" in brief
    assert "execute_httpx" in brief
    assert "Focus on GraphQL" in brief
    assert "Do not re-run" in brief


def _step(i, **extra):
    return {"iteration": i, "phase": "informational", "tool_name": "execute_nuclei",
            "thought": f"step {i}", "success": True, **extra}


def test_compact_keeps_evidence_refs_and_dead_ends():
    trace = [_step(i, artifact_id=f"art{i}", tool_args={"target": f"https://h{i}.example.test"})
             for i in range(16)]
    trace[2] = _step(2, tool_name="execute_ffuf", success=False,
                     error_message="timeout after 300s",
                     tool_args={"url": "https://app.example.test/FUZZ"})
    compacted, brief = compact_execution_trace(trace, keep_recent=8)
    summary = compacted[0]
    assert [r["id"] for r in summary["evidence_refs"]][:2] == ["art0", "art1"]
    assert "art7" in brief and "art8" not in brief  # recent steps keep their own output
    assert "search_evidence_lines" in brief
    assert summary["dead_ends"] == ["execute_ffuf https://app.example.test/FUZZ: timeout after 300s"]
    assert "Failed attempts" in brief


def test_repeated_compaction_accumulates_instead_of_forgetting():
    first, _ = compact_execution_trace(
        [_step(i, artifact_id=f"a{i}", actionable_findings=["admin panel at /admin"] if i == 0 else [])
         for i in range(16)],
        keep_recent=8,
    )
    more = first + [_step(100 + i, tool_name="execute_httpx", artifact_id=f"b{i}") for i in range(8)]
    second, brief = compact_execution_trace(more, keep_recent=8)
    summary = second[0]
    ids = [r["id"] for r in summary["evidence_refs"]]
    assert "a0" in ids and "b0" not in ids and "a15" in ids
    assert summary["tool_counts"]["execute_nuclei"] == 16
    assert "admin panel at /admin" in brief


def test_auto_compact_on_trace_size_before_step_limit():
    small = [_step(i, tool_output="x" * 100) for i in range(14)]
    big = [_step(i, tool_output="x" * 20000) for i in range(14)]
    assert not should_auto_compact(small, threshold=24, char_threshold=120000)
    assert should_auto_compact(big, threshold=24, char_threshold=120000)
    # Too few steps to fold anything: size alone never triggers.
    assert not should_auto_compact(big[:10], threshold=24, char_threshold=120000)
    assert not should_auto_compact(big, threshold=24, char_threshold=0)
