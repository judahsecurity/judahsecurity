"""The run export used by the Gin & Juice scorecard reads the ledger and snapshot."""

import json

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.organization import Organization  # noqa: F401 - ledger FK metadata
from app.models.user import User  # noqa: F401 - ledger FK metadata
from app.models.agent_conversation import AgentConversation
from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage, AgentRunLedger
from app.services.agent import action_ledger, run_snapshot


def test_export_finds_the_latest_run_for_a_target(monkeypatch, tmp_path):
    import app.db.database as database
    from scripts import export_agent_run

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (AgentRunLedger, AgentActionReceipt, AgentHypothesisCoverage, AgentConversation):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(action_ledger, "SessionLocal", factory)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(run_snapshot, "_DIR", tmp_path)

    run_id = action_ledger.start_run(session_id="gj-1", organization_id=5, user_id=9,
                                     objective="https://ginandjuice.shop", mode="agent",
                                     budget_seconds=3600)
    for tool in ("execute_deep_crawl", "check_exposures", "run_hunt_engine"):
        action_ledger.append_action(run_id, f"a-{tool}", "started", tool)
        action_ledger.append_action(run_id, f"a-{tool}", "completed", tool)
    action_ledger.append_action(run_id, "a-num", "started", "scoped_numeric_sqli")
    action_ledger.append_action(run_id, "a-num", "failed", "scoped_numeric_sqli",
                                detail="Numeric input is not an observed link")
    action_ledger.finish_run(run_id, "timeout", "Request ceiling reached")
    run_snapshot.save_run_snapshot(5, "gj-1", {
        "engagement_brain": {
            "candidates": [{"id": "c1", "title": "SQLi", "vulnerability_class": "sql_injection",
                            "status": "confirmed", "target": "https://ginandjuice.shop/catalog",
                            "nonce": "internal"}],
            "coverage_cells": [{"test_type": "sqli", "first_pass_outcome": "proof_signal"},
                               {"test_type": "xss"}],
        },
        "capability_map": {"pages_visited": ["/", "/catalog"], "value_flows": [{"producer": "x"}]},
    })

    data = export_agent_run.export_run(target="ginandjuice.shop")
    assert data["schema"] == "prowl-run-export/1" and data["session_id"] == "gj-1"
    assert data["run"]["status"] == "timeout" and "ceiling" in data["run"]["reason"]
    assert data["candidates"] == [{"id": "c1", "title": "SQLi", "vulnerability_class": "sql_injection",
                                   "status": "confirmed", "target": "https://ginandjuice.shop/catalog"}]
    assert data["coverage"]["by_test_type"] == {"sqli": 1, "xss": 1}
    assert data["coverage"]["tested_test_types"] == ["sqli"]
    assert data["tools"]["runs"] == {"execute_deep_crawl": 1, "check_exposures": 1,
                                     "run_hunt_engine": 1, "scoped_numeric_sqli": 1}
    assert data["failed_actions"][0]["tool"] == "scoped_numeric_sqli"
    assert data["failed_actions"][0]["detail"] == "Numeric input is not an observed link"
    assert data["map"] == {"pages": 2, "api_endpoints": 0, "forms": 0, "value_flows": 1}
    json.dumps(data, default=str)


def test_a_session_with_several_runs_is_exported_whole(monkeypatch, tmp_path, capsys):
    """A continued scan gets one run record per segment; the export used to
    read only the newest, so tools from earlier segments looked like they
    never ran. --list shows the sessions to choose from."""
    import app.db.database as database
    from scripts import export_agent_run

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (AgentRunLedger, AgentActionReceipt, AgentHypothesisCoverage, AgentConversation):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(action_ledger, "SessionLocal", factory)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(run_snapshot, "_DIR", tmp_path)

    first = action_ledger.start_run(session_id="gj-long", organization_id=5, user_id=9,
                                    objective="https://ginandjuice.shop", mode="agent",
                                    budget_seconds=3600)
    action_ledger.append_action(first, "crawl", "started", "execute_deep_crawl")
    action_ledger.finish_run(first, "timeout", "turn budget")
    second = action_ledger.start_run(session_id="gj-long", organization_id=5, user_id=9,
                                     objective="https://ginandjuice.shop", mode="agent",
                                     budget_seconds=3600)
    action_ledger.append_action(second, "hunt", "started", "run_hunt_engine")
    action_ledger.finish_run(second, "cancelled", "Stopped by operator")
    run_snapshot.save_run_snapshot(5, "gj-long", {"engagement_brain": {
        "candidates": [{"id": "c1", "status": "confirmed", "title": "SQLi"}],
        "coverage_cells": [{"test_type": "sqli"}]}})
    # A newer, empty session for the same target (the operator stopped it early).
    empty = action_ledger.start_run(session_id="gj-empty", organization_id=5, user_id=9,
                                    objective="https://ginandjuice.shop", mode="agent",
                                    budget_seconds=3600)
    action_ledger.finish_run(empty, "cancelled", "Stopped by operator")

    data = export_agent_run.export_run(session_id="gj-long")
    assert data["run"]["runs"] == 2 and len(data["run"]["segments"]) == 2
    assert data["tools"]["runs"] == {"execute_deep_crawl": 1, "run_hunt_engine": 1}
    assert data["snapshot_found"] is True

    assert export_agent_run.main(["--list", "ginandjuice.shop"]) == 0
    listing = capsys.readouterr().out.splitlines()
    assert listing[0].startswith("gj-empty") and "candidates=0" in listing[0]
    assert listing[1].startswith("gj-long") and "runs=2" in listing[1]
    assert "(confirmed 1)" in listing[1]
    assert export_agent_run.export_run(target="ginandjuice.shop")["snapshot_found"] is False


def test_export_prices_the_run_and_counts_gates():
    from scripts.export_agent_run import _cost_summary, _gate_summary

    brain = {
        "candidates": [
            {"id": "c1", "status": "confirmed", "verified_at": "2026-12-01T10:12:00+00:00"},
            {"id": "c2", "status": "confirmed", "verified_at": "2026-12-01T10:05:00Z"},
            {"id": "c3", "status": "refuted"},
        ],
        "hypotheses": [
            {"id": "h1", "status": "killed", "untested_dimensions": ["identity:admin"]},
            {"id": "h2", "status": "killed", "untested_dimensions": []},
            {"id": "h3", "status": "open", "source": "passive_signal"},
            {"id": "h4", "status": "killed", "source": "passive_signal", "reopen_log": [{"at": "x"}]},
        ],
        "gate_events": {"reopen_refused": 2, "killed_variant_refused": 1},
    }
    cost = _cost_summary({"reported_cost_usd": "4.5"}, brain, {"started_at": "2026-12-01 10:00:00"})
    assert cost == {"spend_usd": 4.5, "confirmed": 2, "usd_per_confirmed": 2.25,
                    "seconds_to_first_confirmed": 300.0, "requests_used": None,
                    "requests_counted": None, "requests_refused": None,
                    "requests_per_confirmed": None, "cache_read_ratio_by_agent": {}}
    counted = _cost_summary({"reported_cost_usd": "4.5",
                             "target_requests": {"used": 300, "refused": 7, "limit": 500}},
                            brain, {})
    assert (counted["requests_used"], counted["requests_refused"],
            counted["requests_per_confirmed"]) == (300, 7, 150.0)
    assert _cost_summary({}, {}, {})["usd_per_confirmed"] is None
    gates = _gate_summary(brain)
    assert gates["events"] == {"killed_variant_refused": 1, "reopen_refused": 2}
    assert gates["hypotheses"] == {"killed": 3, "open": 1}
    assert gates["blindspots_open"] == 1 and gates["reopened"] == 1
    assert gates["passive_leads"] == {"open": 1, "killed": 1}
    assert gates["tool_gaps"] == {}
    from app.services.agent.engagement_brain import count_tool_gap

    for _ in range(3):
        count_tool_gap(brain, "xss", "sandbox_browser")
    count_tool_gap(brain, "sqli", "run_custom_probe")
    count_tool_gap(None, "sqli", "x")  # no brain: ignored
    assert _gate_summary(brain)["tool_gaps"] == {"xss:sandbox_browser": 3,
                                                 "sqli:run_custom_probe": 1}


def test_uncapped_runs_count_in_process_requests():
    import asyncio
    import urllib.request

    from app.services.agent import request_budget as rb, run_snapshot
    from scripts.export_agent_run import _cost_summary

    tally = rb.tally_for_session(9, "uncapped")
    token = rb.current_request_tally.set(tally)
    try:
        rb.acquire()
        asyncio.run(rb.acquire_async())
        hooks = rb.httpx_event_hooks()
        asyncio.run(hooks["request"][0](None))
        handler = rb.urllib_handler()
        handler.http_request(urllib.request.Request("http://a.test/"))
    finally:
        rb.current_request_tally.reset(token)
    assert tally.sent == 4
    assert rb.httpx_event_hooks() == {} and rb.urllib_handler() is None
    snap = run_snapshot._target_requests(9, "uncapped")
    assert snap == {"used": 4, "lower_bound": 1}
    cost = _cost_summary({"target_requests": snap}, {}, {})
    assert cost["requests_used"] == 4 and cost["requests_counted"] == "lower_bound"


def test_snapshot_carries_the_request_ceiling_counter(monkeypatch, tmp_path):
    from app.services.agent import request_budget, run_snapshot

    assert run_snapshot._target_requests(9, "no-ceiling") is None
    budget = request_budget.budget_for_session(9, "with-ceiling", 50)
    budget.acquire()
    budget.acquire()
    counted = run_snapshot._target_requests(9, "with-ceiling")
    assert counted["used"] == 2 and counted["limit"] == 50


def test_cache_read_ratio_per_specialist_flows_to_the_export():
    from app.services.agent.observability import add_usage_records
    from scripts.export_agent_run import _cost_summary

    bucket = {}
    add_usage_records(bucket, [
        {"agent": "sqli", "input_tokens": 1000, "cache_read_tokens": 0},
        {"agent": "sqli", "input_tokens": 1000, "cache_read_tokens": 800},
        {"agent": "xss", "input_tokens": 500, "cache_read_tokens": 0},
        {"input_tokens": 99},   # commander call, no agent
    ])
    by_agent = bucket["token_usage"]["cache_by_agent"]
    assert by_agent["sqli"] == {"calls": 2, "input_tokens": 2000, "cache_read_tokens": 800}
    ratios = _cost_summary({"cache_by_agent": by_agent}, {}, {})["cache_read_ratio_by_agent"]
    assert ratios == {"sqli": 0.4, "xss": 0.0}
