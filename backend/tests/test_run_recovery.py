"""A run whose process died (out-of-memory kill, restart) is closed instead of
showing as running forever; the memory report has the run's sizes."""

from datetime import datetime, timedelta

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage, AgentRunLedger
from app.models.organization import Organization  # noqa: F401
from app.models.user import User  # noqa: F401
from app.services.agent import action_ledger


def test_dead_runs_are_closed_and_live_ones_kept(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (AgentRunLedger, AgentActionReceipt, AgentHypothesisCoverage):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(action_ledger, "SessionLocal", factory)
    dead = action_ledger.start_run(session_id="dead", organization_id=1, user_id=1,
                                   objective="https://shop.test", mode="agent", budget_seconds=14000)
    live = action_ledger.start_run(session_id="live", organization_id=1, user_id=1,
                                   objective="https://shop.test", mode="agent", budget_seconds=14000)
    action_ledger.append_action(dead, "a1", "started", "execute_browser")
    action_ledger.append_action(live, "a2", "started", "run_hunt_engine")
    with factory() as db:  # the dead run's last event is an hour old
        for row in db.query(AgentActionReceipt).filter(AgentActionReceipt.run_id == dead):
            row.created_at = datetime.utcnow() - timedelta(hours=1)
        db.query(AgentRunLedger).filter(AgentRunLedger.id == dead).update(
            {"started_at": datetime.utcnow() - timedelta(hours=3)})
        db.commit()
    assert action_ledger.close_stalled_runs() == [dead]
    with factory() as db:
        rows = {r.id: r for r in db.query(AgentRunLedger)}
        assert rows[dead].status == "error" and "stopped responding" in rows[dead].reason
        assert rows[live].status == "running"
        # The interrupted action is closed too.
        assert db.query(AgentActionReceipt).filter(AgentActionReceipt.run_id == dead,
                                                   AgentActionReceipt.event != "started").count() == 1


def test_memory_report_has_the_run_sizes():
    from app.services.agent.memory_watch import snapshot
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    manager._engagement_brain = {"candidates": [{"id": "c"}], "coverage_cells": [{}, {}]}
    report = snapshot(manager)
    assert report["candidates"] == 1 and report["coverage_cells"] == 2 and "evidence_mb" in report
