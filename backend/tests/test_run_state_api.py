"""Session run goals (operator spec) and the run-state view."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.agent_autonomy_work import AgentRunSnapshot
from app.models.agent_conversation import AgentConversation
from app.models.agent_run_ledger import (
    AgentActionReceipt, AgentHypothesisCoverage, AgentRunGoalSpec, AgentRunLedger,
)
from app.services.agent import egress_audit, run_goals, run_snapshot


@pytest.fixture
def env(monkeypatch, tmp_path):
    from app.api.deps import get_current_active_user
    from app.api.routes import agent as routes
    from app.db import database as db_module
    from app.db.database import get_db

    monkeypatch.setattr(run_snapshot, "_DIR", tmp_path / "sessions")
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for table in (AgentConversation, AgentRunGoalSpec, AgentRunLedger, AgentActionReceipt,
                  AgentHypothesisCoverage, AgentRunSnapshot):
        table.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(db_module, "SessionLocal", factory)
    run_goals._spec_cache.clear()
    with factory() as db:
        db.add(AgentConversation(session_id="s1", user_id=7, organization_id=12,
                                 messages=[], mode="agent"))
        db.add(AgentRunLedger(id="run-1", session_id="s1", organization_id=12, user_id=7,
                              objective="Assess https://shop.test", mode="agent",
                              status="completed"))
        db.commit()
    egress_audit.forget("run-1")
    egress_audit.record(source="forward_proxy", host="shop.test", port=443, allowed=True,
                        run_id="run-1")
    egress_audit.record(source="forward_proxy", host="evil.test", port=443, allowed=False,
                        reason="host not in scope", run_id="run-1")
    egress_audit.flush()
    run_snapshot.save_run_snapshot(12, "s1", {
        "engagement_brain": {"candidates": [
            {"id": "C1", "title": "DOM XSS in search", "status": "confirmed",
             "vulnerability_class": "xss", "target": "https://shop.test/#/search",
             "evidence_ids": ["ev-1"]}]},
        "capability_map": {"target": "https://shop.test"},
    })
    app = FastAPI()
    app.include_router(routes.router)

    def test_db():
        with factory() as db:
            yield db

    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_active_user] = lambda: SimpleNamespace(id=7, organization_id=12)
    yield SimpleNamespace(client=TestClient(app), factory=factory)
    egress_audit.forget("run-1")
    run_goals._spec_cache.clear()


def test_run_state_shows_template_goals_graph_and_egress(env):
    body = env.client.get("/agent/sessions/s1/run-state").json()
    assert body["goals"]["total"] == 5 and body["goal_spec"] is None
    assert body["exploration"]["graph"]["counts"]["finding"] == 1
    assert body["egress"] == {"rows": 2, "allowed": 1, "denied": 1, "intact": True,
                              "problems": []}
    assert body["run_in_progress"] is False


def test_operator_goals_replace_the_template(env):
    spec = [{"title": "Prove XSS anywhere", "classes": ["xss"]},
            {"id": "admin", "title": "Reach /administration", "classes": ["authorization"],
             "pattern": "administration"}]
    saved = env.client.put("/agent/sessions/s1/run-goals", json={"goals": spec}).json()
    assert [g["id"] for g in saved["goals"]] == ["G1", "ADMIN"] and saved["version"]
    body = env.client.get("/agent/sessions/s1/run-state").json()
    assert [g["title"] for g in body["goals"]["goals"]] == ["Prove XSS anywhere",
                                                          "Reach /administration"]
    # The next evaluation uses them and closes G1 with the confirmed XSS.
    brain = {"candidates": [{"id": "C1", "title": "DOM XSS", "status": "confirmed",
                             "vulnerability_class": "xss", "evidence_ids": ["ev-1"]}]}
    goals = run_goals.update_brain(brain, lambda e: True, session_id="s1")
    assert [g.status for g in goals] == ["met", "open"]
    assert brain["run_goals"]["spec_version"] == saved["version"]
    # A new spec version starts the goals over; removing it goes back to the template.
    env.client.put("/agent/sessions/s1/run-goals", json={"goals": spec[:1]})
    assert len(run_goals.update_brain(brain, lambda e: True, session_id="s1")) == 1
    assert env.client.delete("/agent/sessions/s1/run-goals").status_code == 204
    assert len(run_goals.update_brain(brain, lambda e: True, session_id="s1")) == 5


@pytest.mark.parametrize("goals,detail", [
    ([], "non-empty"),
    ([{"title": "x", "classes": ["telepathy"]}], "unknown: telepathy"),
    ([{"title": "", "classes": ["xss"]}], "title is required"),
    ([{"title": "x", "classes": ["xss"], "pattern": "("}], "bad pattern"),
    ([{"id": "a", "title": "x", "classes": ["xss"]}, {"id": "A", "title": "y",
                                                       "classes": ["xss"]}], "used twice"),
    ([{"title": f"g{i}", "classes": ["xss"]} for i in range(11)], "at most 10"),
])
def test_bad_goal_lists_are_refused(env, goals, detail):
    response = env.client.put("/agent/sessions/s1/run-goals", json={"goals": goals})
    assert response.status_code == 422 and detail in response.json()["detail"]


def test_goals_cannot_change_during_a_run(env, monkeypatch):
    from app.api.routes import agent as routes

    monkeypatch.setattr(routes, "_run_in_progress", lambda sid: True)
    response = env.client.put("/agent/sessions/s1/run-goals",
                              json={"goals": [{"title": "x", "classes": ["xss"]}]})
    assert response.status_code == 409


def test_other_users_sessions_are_not_found(env):
    from app.api.deps import get_current_active_user

    env.client.app.dependency_overrides[get_current_active_user] = lambda: SimpleNamespace(
        id=8, organization_id=12)
    assert env.client.get("/agent/sessions/s1/run-state").status_code == 404
    assert env.client.put("/agent/sessions/s1/run-goals",
                          json={"goals": [{"title": "x", "classes": ["xss"]}]}).status_code == 404
