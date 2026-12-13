"""Cross-run tool stats and command history from the action ledger."""

from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.db.database import Base
from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger
from app.models.organization import Organization
from app.models.user import User, UserRole
from app.services.agent import tool_stats

NOW = datetime.utcnow().replace(microsecond=0)


@pytest.fixture
def maker():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add_all([Organization(name="A"), Organization(name="B")])
        db.flush()
        db.add_all([User(email="a@a.test", username="a", hashed_password="x", organization_id=1,
                         role=UserRole.ANALYST),
                    User(email="b@b.test", username="b", hashed_password="x", organization_id=2,
                         role=UserRole.ANALYST)])
        db.flush()
        db.add_all([
            AgentRunLedger(id="r1", session_id="s1", organization_id=1, user_id=1, started_at=NOW),
            AgentRunLedger(id="r2", session_id="s2", organization_id=1, user_id=1, started_at=NOW),
            AgentRunLedger(id="r3", session_id="s3", organization_id=2, user_id=2, started_at=NOW),
        ])

        def action(run, aid, tool, latency_ms, status, ago_days=0, target="https://acme.test"):
            start = NOW - timedelta(days=ago_days, minutes=5)
            db.add(AgentActionReceipt(run_id=run, action_id=aid, event="started", tool_name=tool,
                                      target=target, phase="recon", created_at=start))
            if status:
                db.add(AgentActionReceipt(run_id=run, action_id=aid, event=status, tool_name=tool,
                                          target=target, phase="recon", detail="boom" if status == "failed" else "",
                                          created_at=start + timedelta(milliseconds=latency_ms)))

        for i, ms in enumerate([100, 200, 300, 400, 1000]):
            action("r1", f"h{i}", "execute_httpx", ms, "completed")
        action("r2", "h5", "execute_httpx", 5000, "failed", ago_days=2)
        action("r2", "n1", "execute_nuclei", 0, None, target="https://api.acme.test")  # still running
        action("r1", "old", "execute_nuclei", 10, "completed", ago_days=60)
        action("r3", "x1", "execute_httpx", 50, "completed", target="https://other.test")
        db.commit()
    yield factory
    engine.dispose()


def test_aggregates_per_tool_and_period(maker):
    with maker() as db:
        out = tool_stats.tool_stats(db, organization_id=1, since=NOW - timedelta(days=30))
    tools = {t["tool"]: t for t in out["tools"]}
    httpx = tools["execute_httpx"]
    assert httpx["calls"] == 6 and httpx["errors"] == 1
    assert httpx["p50_ms"] == 350.0 and httpx["max_ms"] == 5000
    assert httpx["p95_ms"] == pytest.approx(4000.0)
    assert tools["execute_nuclei"] == {**tools["execute_nuclei"], "calls": 1, "running": 1,
                                       "p50_ms": None}
    assert out["totals"] == {"calls": 7, "errors": 1, "tools": 2, "runs": 2}
    assert sum(p["calls"] for p in out["timeline"]) == 7 and len(out["timeline"]) == 2
    assert out["organizations"] == []


def test_all_orgs_breakdown(maker):
    with maker() as db:
        out = tool_stats.tool_stats(db, organization_id=None, since=NOW - timedelta(days=30),
                                    by_org=True, period="week")
    assert {o["organization_id"]: o["calls"] for o in out["organizations"]} == {1: 7, 2: 1}


def test_command_history_filters(maker):
    with maker() as db:
        out = tool_stats.command_history(db, organization_id=1, since=NOW - timedelta(days=7))
        assert out["total"] == 7 and out["items"][0]["started_at"] >= out["items"][-1]["started_at"]
        failed = tool_stats.command_history(db, organization_id=1, since=NOW - timedelta(days=7),
                                            status="failed")
        assert [i["action_id"] for i in failed["items"]] == ["h5"]
        assert failed["items"][0]["duration_ms"] == 5000 and failed["items"][0]["detail"] == "boom"
        api = tool_stats.command_history(db, organization_id=1, since=NOW - timedelta(days=7),
                                         target="api.")
        assert [i["tool"] for i in api["items"]] == ["execute_nuclei"]
        session = tool_stats.command_history(db, organization_id=1, since=NOW - timedelta(days=7),
                                             session_id="s1", limit=2)
        assert session["total"] == 5 and len(session["items"]) == 2


def test_routes_scope_by_org(maker, monkeypatch):
    from app.api.deps import require_analyst
    from app.api.routes import agent_tool_stats
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", maker)
    current = {"u": SimpleNamespace(id=2, organization_id=2, is_superuser=False)}
    app = FastAPI()
    app.include_router(agent_tool_stats.router)
    app.dependency_overrides[require_analyst] = lambda: current["u"]
    client = TestClient(app)
    body = client.get("/agent/analytics/tools").json()
    assert body["totals"]["calls"] == 1
    assert client.get("/agent/analytics/tools", params={"organization_id": 1}).status_code == 403
    assert client.get("/agent/analytics/commands", params={"all_orgs": True}).status_code == 403
    current["u"] = SimpleNamespace(id=9, organization_id=None, is_superuser=True)
    body = client.get("/agent/analytics/tools", params={"all_orgs": True}).json()
    assert body["totals"]["calls"] == 8 and len(body["organizations"]) == 2
    body = client.get("/agent/analytics/commands", params={"organization_id": 1, "status": "failed"}).json()
    assert body["total"] == 1
    assert client.get("/agent/analytics/commands", params={"status": "bogus"}).status_code == 422
