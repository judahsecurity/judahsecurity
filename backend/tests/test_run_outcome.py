"""Run outcome records and the skill-gap backlog."""

from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.organization import Organization  # noqa: F401 - resolve ledger FK metadata
from app.models.user import User  # noqa: F401 - resolve ledger FK metadata
from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage, AgentRunLedger
from app.services.agent import action_ledger, run_outcome
from app.services.agent.action_ledger import active_run_id
from app.services.agent.observability import record_llm_usage


@pytest.fixture(autouse=True)
def _clean():
    run_outcome.reset()
    yield
    run_outcome.reset()


@pytest.fixture
def ledger(monkeypatch):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    for model in (AgentRunLedger, AgentActionReceipt, AgentHypothesisCoverage):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(action_ledger, "SessionLocal", factory)
    monkeypatch.setattr(
        "app.services.chat_notifier.notify_run_finished", lambda *a, **k: None,
        raising=False,
    )
    return factory


def _response(inp, out):
    return SimpleNamespace(
        usage_metadata={"input_tokens": inp, "output_tokens": out},
        response_metadata={},
    )


def test_finished_run_records_outcome(ledger):
    run_id = action_ledger.start_run(
        session_id="s1", organization_id=1, user_id=1,
        objective="https://demo.example", mode="agent", budget_seconds=3600,
    )
    token = active_run_id.set(run_id)
    try:
        record_llm_usage({}, _response(1000, 200), task="offensive", model="anthropic:x")
        record_llm_usage({}, _response(500, 100), task="recon", model="openai:y")
        run_outcome.note_miss("unknown_tool", "execute_gobuster")
        run_outcome.note_miss("unknown_tool", "execute_gobuster")
        run_outcome.note_miss("missing_binary", "execute_wpscan")
        run_outcome.note_miss("not_a_kind", "ignored")
        run_outcome.note_finding(17, "HIGH", "exploit_verified")
        run_outcome.note_finding(18, "low", "")
        run_outcome.note_finding_refused("missing_proof")
        run_outcome.note_retest("reproduced")
    finally:
        active_run_id.reset(token)
    action_ledger.append_action(run_id, "a1", "started", "execute_nuclei")
    action_ledger.append_action(run_id, "a1", "completed", "execute_nuclei")
    action_ledger.append_action(run_id, "a2", "started", "execute_sqlmap")
    action_ledger.append_action(run_id, "a2", "failed", "execute_sqlmap", detail="boom")
    action_ledger.append_action(run_id, "a3", "started", "execute_ffuf")
    action_ledger.record_hypotheses(run_id, {"open": [
        {"id": "h1", "status": "confirmed"}, {"id": "h2", "status": "pending"},
    ]})
    action_ledger.finish_run(run_id, "completed", "done")

    with ledger() as db:
        row = db.query(AgentRunLedger).filter(AgentRunLedger.id == run_id).one()
        out = row.outcome
    assert out["status"] == "completed"
    assert out["wall_seconds"] is not None
    assert out["tool_calls"]["by_event"] == {"completed": 1, "failed": 1, "interrupted": 1}
    assert out["tool_calls"]["most_failed"] == [{"tool": "execute_sqlmap", "failed": 1}]
    assert out["hypotheses"] == {"total": 2, "by_status": {"confirmed": 1, "pending": 1}}
    assert out["findings"]["filed"] == 2
    assert out["findings"]["by_severity"] == {"high": 1, "low": 1}
    assert out["findings"]["by_verification"] == {"exploit_verified": 1, "none": 1}
    assert out["findings"]["refused"] == {"missing_proof": 1}
    assert out["retests"] == {"reproduced": 1}
    assert out["tokens"]["input"] == 1500 and out["tokens"]["output"] == 300
    assert out["tokens"]["calls_by_task"] == {"offensive": 1, "recon": 1}
    assert out["tokens"]["counted"] is True
    assert {"kind": "unknown_tool", "name": "execute_gobuster", "count": 2} in out["skill_misses"]
    assert all(m["kind"] != "not_a_kind" for m in out["skill_misses"])
    assert "AGENT_LOOP_GUARD" in out["flags"]
    # live counters are released once written
    assert run_outcome.take(run_id) is None


def test_outcome_survives_a_restart_without_live_counters(ledger):
    run_id = action_ledger.start_run(
        session_id="s2", organization_id=1, user_id=1,
        objective="demo.example", mode="agent", budget_seconds=3600,
    )
    run_outcome.reset()  # process restart
    action_ledger.finish_run(run_id, "error", "restart")
    with ledger() as db:
        out = db.query(AgentRunLedger).filter(AgentRunLedger.id == run_id).one().outcome
    assert out["tokens"]["counted"] is False
    assert out["findings"]["filed"] == 0


def test_recording_outside_a_run_is_a_noop():
    run_outcome.note_miss("unknown_tool", "x")
    run_outcome.note_finding(1, "high")
    record_llm_usage({}, _response(10, 10), task="t", model="m")
    assert not run_outcome._LIVE


def test_flag_snapshot_excludes_secrets():
    fake = SimpleNamespace(
        AGENT_HUNT_ENGINE=False, AGENT_PROBE_RUNNER_TOKEN="s3cret",
        AGENT_PROBE_RUNNER_URL="http://x", AGENT_EGRESS_PROFILE="passthrough",
        AGENT_TOOL_GUARD_RULES="r", OTHER=1,
    )
    flags = run_outcome.flag_snapshot(fake)
    assert flags == {"AGENT_EGRESS_PROFILE": "passthrough", "AGENT_HUNT_ENGINE": False}


def test_outcome_matches_flag():
    out = {"flags": {"AGENT_HUNT_ENGINE": True, "AGENT_FINDING_LESSONS": "inject"}}
    assert run_outcome.outcome_matches_flag(out, "AGENT_HUNT_ENGINE=true")
    assert run_outcome.outcome_matches_flag(out, "AGENT_HUNT_ENGINE=1")
    assert not run_outcome.outcome_matches_flag(out, "AGENT_HUNT_ENGINE=false")
    assert run_outcome.outcome_matches_flag(out, "AGENT_FINDING_LESSONS=INJECT")
    assert not run_outcome.outcome_matches_flag(out, "AGENT_MISSING=1")
    assert not run_outcome.outcome_matches_flag(out, "garbage")


def test_skill_gaps_ranks_by_runs_and_scopes_by_org(ledger):
    def outcome(*misses):
        return {"skill_misses": [{"kind": k, "name": n, "count": c} for k, n, c in misses]}

    now = datetime.utcnow()
    rows = [
        (1, outcome(("unknown_tool", "gobuster", 3), ("missing_skill", "graphql", 1)), now),
        (1, outcome(("missing_skill", "graphql", 2)), now),
        (1, outcome(("missing_skill", "graphql", 9)), now - timedelta(days=90)),
        (2, outcome(("unknown_tool", "other_org_tool", 5)), now),
    ]
    with ledger() as db:
        for i, (org, out, started) in enumerate(rows):
            db.add(AgentRunLedger(
                id=f"r{i}", session_id="s", organization_id=org, user_id=1,
                started_at=started, ended_at=started + timedelta(minutes=5), outcome=out,
            ))
        db.commit()
        report = run_outcome.skill_gaps(db, 1, days=30)
    assert report["runs_with_outcome"] == 2
    assert report["gaps"] == [
        {"kind": "missing_skill", "name": "graphql", "runs": 2, "requests": 3},
        {"kind": "unknown_tool", "name": "gobuster", "runs": 1, "requests": 3},
    ]


def test_unknown_tool_in_describe_tools_is_counted():
    import asyncio

    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager.__new__(ASMToolsManager)
    manager.tools = {}
    run_outcome.begin("run-x")
    token = active_run_id.set("run-x")
    try:
        text = asyncio.run(manager.describe_tools(["no_such_tool"]))
    finally:
        active_run_id.reset(token)
    assert "Unknown tools: no_such_tool" in text
    live = run_outcome.take("run-x")
    assert live.misses[("unknown_tool", "no_such_tool")] == 1
