"""g2: batch pause/resume (P36) with per-run org checks."""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_db, require_analyst, require_viewer
from app.models.agent_run_pause import AgentRunPause
from app.services.agent import run_control, run_pause

ORG_A, ORG_B = 7, 8


@pytest.fixture
def api(monkeypatch, tmp_path):
    from app.api.routes import agent_run_work as routes
    from app.models.agent_autonomy_work import AgentRunSnapshot
    from app.models.agent_conversation import AgentConversation
    from app.models.agent_run_ledger import AgentRunLedger
    from app.models.organization import Organization  # noqa: F401
    from app.models.user import User  # noqa: F401

    engine = create_engine(f"sqlite:///{tmp_path / 'batch.db'}",
                           connect_args={"check_same_thread": False, "timeout": 30})
    for model in (AgentConversation, AgentRunLedger, AgentRunPause, AgentRunSnapshot):
        model.__table__.create(engine, checkfirst=True)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(run_pause, "_db_factory", factory)
    monkeypatch.setattr(run_pause, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(routes, "_halted", lambda org: False)
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    with factory() as db:
        for sid, org in (("a-1", ORG_A), ("a-2", ORG_A), ("b-1", ORG_B)):
            db.add(AgentConversation(session_id=sid, user_id=1, organization_id=org, mode="agent"))
        db.commit()
    user = SimpleNamespace(id=1, email="lead@example.test", username="lead", organization_id=ORG_A,
                           is_superuser=False, role="analyst")
    app = FastAPI()
    app.include_router(routes.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    for dep in (require_viewer, require_analyst):
        app.dependency_overrides[dep] = lambda: user
    with TestClient(app) as client:
        tasks = {}

        def live(sid, org):
            async def _register():
                task = asyncio.get_running_loop().create_task(asyncio.sleep(3600))
                run_control.register_run(sid, task, org)
                return task
            tasks[sid] = client.portal.call(_register)

        yield SimpleNamespace(client=client, audits=audits, live=live)
        for sid, task in tasks.items():
            task.cancel()
            run_control.unregister_run(sid, task)
            run_control.clear_stop(sid)
            run_pause.purge_session_state(sid)


def test_batch_pause_and_resume_only_touch_the_callers_org(api):
    for sid, org in (("a-1", ORG_A), ("a-2", ORG_A), ("b-1", ORG_B)):
        api.live(sid, org)
    r = api.client.post("/agent/sessions/batch-pause",
                        json={"session_ids": ["a-1", "b-1", "a-2", "a-1", "nope"], "reason": "window"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert [d["session_id"] for d in body["paused"]] == ["a-1", "a-2"]
    refused = {x["session_id"]: x["status"] for x in body["refused"]}
    assert refused["b-1"] == 404  # another org's run: not even acknowledged
    assert refused["nope"] == 409  # ours to ask about, but not running
    assert run_pause.is_paused("a-1") and run_pause.is_paused("a-2")
    assert not run_pause.is_paused("b-1")
    actions = [a for a, _ in api.audits]
    assert actions.count("agent.run.pause") == 2 and "agent.run.batch_pause" in actions
    batch = [k for a, k in api.audits if a == "agent.run.batch_pause"][0]
    assert batch["organization_id"] == ORG_A

    r = api.client.post("/agent/sessions/batch-resume", json={"session_ids": ["a-1", "a-2", "b-1"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert [d["session_id"] for d in body["resumed"]] == ["a-1", "a-2"]
    assert all(d["resume_mode"] == "live" for d in body["resumed"])
    assert [x["session_id"] for x in body["refused"]] == ["b-1"]
    assert not run_pause.is_paused("a-1")
    assert "agent.run.batch_resume" in [a for a, _ in api.audits]


def test_batch_validation_and_flag(api, monkeypatch):
    assert api.client.post("/agent/sessions/batch-pause", json={"session_ids": []}).status_code == 422
    r = api.client.post("/agent/sessions/batch-pause", json={"session_ids": ["x" * 80]})
    assert r.status_code == 200 and r.json()["refused"][0]["status"] == 400
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_RUN_PAUSE_ENABLED", False)
    assert api.client.post("/agent/sessions/batch-pause", json={"session_ids": ["a-1"]}).status_code == 404
    assert api.client.post("/agent/sessions/batch-resume", json={"session_ids": ["a-1"]}).status_code == 404
