"""f4a: safe archive restore, archive delete/hold/retention, operator goal CRUD,
run concurrency cap + FIFO queue, bulk ops (docs/parity/f4a-runs-archives-queue.md)."""

import asyncio
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from app.db.database import Base
from app.models.agent_conversation import AgentConversation
from app.models.agent_run_ledger import AgentRunLedger
from app.models.agent_run_objects import AgentRunArchive, AgentRunArchiveSchedule
from app.models.agent_run_queue import AgentRunConcurrency, AgentRunQueueEntry
from app.models.user import UserRole
from tests.test_run_objects import env  # noqa: F401  (fixture)


def _client(e, monkeypatch, user_id=1, role=UserRole.ADMIN):
    from types import SimpleNamespace

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.deps import get_current_user, get_db, require_admin, require_analyst, require_viewer
    from app.api.routes import agent as agent_routes
    from app.api.routes import agent_run_queue, agent_runs

    user = SimpleNamespace(id=user_id, organization_id=7, is_superuser=False, role=role,
                           email="a@x.test", username="a", is_active=True,
                           must_change_password=False)
    monkeypatch.setattr(agent_routes, "_resolve_agent_organization_id", lambda u, db: 7)
    app = FastAPI()
    for module in (agent_runs, agent_routes, agent_run_queue):
        app.include_router(module.router)

    def db_dep():
        db = e.factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    for dep in (require_admin, require_analyst, require_viewer, get_current_user):
        app.dependency_overrides[dep] = lambda: user
    return TestClient(app)


@pytest.fixture
def fenv(env, monkeypatch):  # noqa: F811
    with env.factory() as db:
        engine = db.get_bind()
    Base.metadata.create_all(engine, tables=[AgentRunArchiveSchedule.__table__,
                                             AgentRunConcurrency.__table__,
                                             AgentRunQueueEntry.__table__])
    from app.services.agent import kill_switch, run_control

    monkeypatch.setattr(run_control, "has_running_task", lambda sid: False)
    monkeypatch.setattr(kill_switch, "is_halted", lambda org: False)
    steers = []
    monkeypatch.setattr(run_control, "queue_steer", lambda sid, msg: steers.append((sid, msg)) or False)
    env.steers = steers
    return env


def _conv(e, sid="sess-a"):
    with e.factory() as db:
        conv = db.query(AgentConversation).filter_by(session_id=sid).one()
        db.expunge(conv)
        return conv


# -- 1. restore never overwrites newer state -----------------------------------

def test_restore_after_untrimmed_archive_keeps_newer_conversation(fenv, monkeypatch):
    """Audit scenario: archive (no trim), the run continues, restore -> nothing lost."""
    client = _client(fenv, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={"trim": False}).json()
    with fenv.factory() as db:
        conv = db.query(AgentConversation).filter_by(session_id="sess-a").one()
        conv.messages = list(conv.messages) + [{"role": "user", "content": "continue"},
                                               {"role": "agent", "content": "newer finding"}]
        conv.cost_usd = 9.0
        conv.token_usage = {"input_tokens": 5000, "output_tokens": 900}
        conv.execution_summary = "newer summary"
        conv.is_active = True
        db.commit()
    resp = client.post(f"/agent/archives/{archive['id']}/restore")
    assert resp.status_code == 200, resp.text
    assert resp.json()["restored"]["conversation"] == "kept"
    conv = _conv(fenv)
    assert len(conv.messages) == 9 and conv.messages[-1]["content"] == "newer finding"
    assert conv.cost_usd == 9.0 and conv.token_usage["input_tokens"] == 5000
    assert conv.execution_summary == "newer summary" and conv.is_active is True


def test_restore_trimmed_then_continued_run_merges_messages(fenv, monkeypatch):
    client = _client(fenv, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={"trim": True}).json()
    with fenv.factory() as db:
        conv = db.query(AgentConversation).filter_by(session_id="sess-a").one()
        assert len(conv.messages) == 3
        conv.messages = list(conv.messages) + [{"role": "agent", "content": "after trim"}]
        conv.cost_usd = 0.2  # lower than the archived 1.5
        db.commit()
    result = client.post(f"/agent/archives/{archive['id']}/restore").json()
    assert result["restored"]["conversation"] == "refilled"
    assert result["restored"]["messages_kept_newer"] == 1
    conv = _conv(fenv)
    contents = [m["content"] for m in conv.messages]
    assert len(contents) == 8 and contents[-1] == "after trim"
    assert not any("Restore it to see them" in c for c in contents)
    assert conv.cost_usd == 1.5 and conv.archived_at is None


def test_restore_refused_while_run_is_live(fenv, monkeypatch):
    from app.services.agent import run_control

    client = _client(fenv, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={}).json()
    monkeypatch.setattr(run_control, "has_running_task", lambda sid: sid == "sess-a")
    resp = client.post(f"/agent/archives/{archive['id']}/restore")
    assert resp.status_code == 409 and "live" in resp.json()["detail"]


# -- 2. archive get / hold / delete / batch / retention -------------------------

def test_archive_get_hold_and_delete(fenv, monkeypatch):
    client = _client(fenv, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={}).json()
    got = client.get(f"/agent/archives/{archive['id']}").json()
    assert got["hold"] is False and any(f["path"] == "data/conversation.json" for f in got["manifest_files"])
    assert client.get("/agent/archives/9999").status_code == 404
    assert client.patch(f"/agent/archives/{archive['id']}", json={"hold": True}).json()["hold"] is True
    resp = client.delete(f"/agent/archives/{archive['id']}")
    assert resp.status_code == 409 and "hold" in resp.json()["detail"]
    assert Path(archive["location"]).exists()
    client.patch(f"/agent/archives/{archive['id']}", json={"hold": False})
    assert client.delete(f"/agent/archives/{archive['id']}").status_code == 200
    assert not Path(archive["location"]).exists()
    with fenv.factory() as db:
        assert db.query(AgentRunArchive).count() == 0
    actions = [a[0] for a in fenv.audits]
    assert "agent.run.archive_hold" in actions and actions.count("agent.run.archive_delete") == 2


def test_batch_archive_by_ids_and_batch_delete(fenv, monkeypatch):
    client = _client(fenv, monkeypatch)
    resp = client.post("/agent/archives/batch", json={"session_ids": ["sess-a", "sess-o", "nope"]})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert [a["session_id"] for a in body["archived"]] == ["sess-a"]
    assert {s["session_id"] for s in body["skipped"]} == {"sess-o", "nope"}  # other org = not found
    assert client.post("/agent/archives/batch", json={}).status_code == 422
    again = client.post("/agent/archives/batch", json={"session_ids": ["sess-a"]}).json()
    assert again["skipped"][0]["reason"] == "already archived"
    archive_id = body["archived"][0]["id"]
    deleted = client.post("/agent/archives/batch-delete", json={"archive_ids": [archive_id, 4242]}).json()
    assert [d["id"] for d in deleted["deleted"]] == [archive_id]
    assert deleted["refused"] == [{"id": 4242, "reason": "not found"}]


def test_retention_purges_old_unheld_archives(fenv, monkeypatch):
    from app.services.agent import run_archive, run_archive_schedule

    client = _client(fenv, monkeypatch)
    first = client.post("/agent/sessions/sess-a/archive", json={}).json()
    second = client.post("/agent/sessions/sess-a/archive", json={}).json()
    client.patch(f"/agent/archives/{second['id']}", json={"hold": True})
    with fenv.factory() as db:
        for row in db.query(AgentRunArchive).all():
            row.created_at = datetime.utcnow() - timedelta(days=40)
        db.commit()
    assert run_archive.purge_expired(7, 0)["deleted"] == []  # off
    saved = client.put("/agent/archives/schedule", json={"retention_days": 30}).json()
    assert saved["retention_days"] == 30 and saved["enabled"] is False
    summary = run_archive_schedule.run_org(7)
    assert summary["purged"] == 1 and summary["archived"] == 0  # archiving itself stays off
    with fenv.factory() as db:
        assert [r.id for r in db.query(AgentRunArchive).all()] == [second["id"]]
    assert not Path(first["location"]).exists() and Path(second["location"]).exists()


# -- 3. operator goal CRUD ----------------------------------------------------

def test_goal_add_edit_withdraw_steers_planner(fenv, monkeypatch):
    client = _client(fenv, monkeypatch)
    resp = client.post("/agent/sessions/sess-a/goals",
                       json={"title": "Check password reset for token reuse",
                             "verify": "a reused token logs in", "scope": {"hosts": ["app.example.com"]}})
    assert resp.status_code == 201, resp.text
    goal = resp.json()
    assert goal["id"] == "G2" and goal["source"] == "operator" and goal["steer_queued"] is True
    assert goal["scope"]["hosts"] == ["app.example.com"]
    assert fenv.steers[-1][0] == "sess-a" and "Added G2" in fenv.steers[-1][1]
    bad = client.post("/agent/sessions/sess-a/goals",
                      json={"title": "Out of scope", "scope": {"hosts": ["legacy.example.com"]}})
    assert bad.status_code == 422
    other_org = client.post("/agent/sessions/sess-o/goals", json={"title": "Not ours at all"})
    assert other_org.status_code in (403, 404)
    edited = client.patch("/agent/sessions/sess-a/goals/g2", json={"title": "Reset token reuse"}).json()
    assert edited["title"] == "Reset token reuse" and "Changed G2" in fenv.steers[-1][1]
    assert client.patch("/agent/sessions/sess-a/goals/G1", json={"title": "Proven goal"}).status_code == 409
    withdrawn = client.delete("/agent/sessions/sess-a/goals/G2", params={"reason": "covered elsewhere"}).json()
    assert withdrawn["status"] == "withdrawn" and "Withdrew G2" in fenv.steers[-1][1]
    from app.services.agent import run_goals

    monkeypatch.setattr(run_goals, "goals_enabled", lambda: True)
    assert run_goals.completion_block(7, "sess-a") is None  # withdrawn goals do not block
    assert "G2" not in run_goals.goals_block(run_goals.list_goals(7, "sess-a"))
    actions = [a[0] for a in fenv.audits]
    assert {"agent.goal.add", "agent.goal.edit", "agent.goal.withdraw"} <= set(actions)


def test_goal_add_revives_ended_run(fenv, monkeypatch):
    from app.api.routes import agent_run_work

    revived = []

    async def fake_revive(sid, org, conv, note):
        revived.append((sid, org, note))
        return True

    monkeypatch.setattr(agent_run_work, "revive_run", fake_revive)
    # The emergency-stop table is not in this test database; an unreadable
    # state fails closed (s2), so report "not halted" explicitly.
    monkeypatch.setattr(agent_run_work, "_halted", lambda org: "")
    client = _client(fenv, monkeypatch)
    resp = client.post("/agent/sessions/sess-a/goals", json={"title": "Try the export API", "revive": True})
    assert resp.status_code == 201 and resp.json()["revived"] is True
    assert revived and revived[0][0] == "sess-a" and "Added G2" in revived[0][2]
    assert resp.json()["steer_queued"] is False  # the revive carries the note itself
    with fenv.factory() as db:
        db.query(AgentConversation).filter_by(session_id="sess-a").update(
            {"archived_at": datetime.utcnow()})
        db.commit()
    refused = client.post("/agent/sessions/sess-a/goals", json={"title": "Another goal", "revive": True})
    assert refused.status_code == 409 and "archived" in refused.json()["detail"]


# -- 4. concurrency cap and queue ------------------------------------------------

def _running(e, sid, org=7):
    with e.factory() as db:
        db.add(AgentRunLedger(id=f"run-{sid}", session_id=sid, organization_id=org, user_id=1,
                              objective="x", mode="agent", status="running",
                              started_at=datetime.utcnow(),
                              deadline_at=datetime.utcnow() + timedelta(hours=1)))
        db.commit()


def _finish(e, sid):
    with e.factory() as db:
        row = db.get(AgentRunLedger, f"run-{sid}")
        row.status, row.ended_at = "completed", datetime.utcnow()
        db.commit()


def test_no_cap_means_no_queue_rows(fenv):
    from app.services.agent import run_queue

    assert run_queue.admit_launch(7, "s1", 1, kind="http", payload={})["status"] == "started"
    with fenv.factory() as db:
        assert db.query(AgentRunQueueEntry).count() == 0


def test_cap_queues_fifo_and_admits_when_slot_frees(fenv, monkeypatch):
    from app.services.agent import run_queue

    client = _client(fenv, monkeypatch)
    assert client.put("/agent/run-queue/settings", json={"max_running_runs": 1}).json()["max_running_runs"] == 1
    first = run_queue.admit_launch(7, "s1", 1, kind="http", payload={"question": "q1"})
    assert first["status"] == "started"  # slot record written
    _running(fenv, "s1")
    second = run_queue.admit_launch(7, "s2", 1, kind="trigger", payload={"question": "q2", "mode": "agent"})
    third = run_queue.admit_launch(7, "s3", 1, kind="ws", payload={"question": "q3"})
    assert (second["status"], second["position"]) == ("queued", 1)
    assert (third["status"], third["position"]) == ("queued", 2)
    with pytest.raises(run_queue.QueueRefused):
        run_queue.admit_launch(7, "s2", 1, kind="http", payload={})
    # Another org is not affected by org 7's cap.
    assert run_queue.admit_launch(8, "o1", 1, kind="http", payload={})["status"] == "started"
    # Slot still held: the admitted slot record ages out, the ledger row keeps it.
    later = datetime.utcnow() + timedelta(seconds=run_queue.ADMIT_GRACE_SECONDS + 5)
    assert run_queue.admit_due(now=later) == []
    state = client.get("/agent/run-queue").json()
    assert [q["session_id"] for q in state["queued"]] == ["s2", "s3"]
    assert state["queued"][0]["position"] == 1 and state["running"] == 1
    _finish(fenv, "s1")
    admitted = run_queue.admit_due(now=later)
    assert [a["session_id"] for a in admitted] == ["s2"]  # FIFO, one slot
    assert admitted[0]["payload"]["question"] == "q2"
    assert run_queue.admit_due(now=later) == []  # s2's admission holds the slot


def test_queue_cancel_and_emergency_stop(fenv, monkeypatch):
    from app.services.agent import kill_switch, run_queue

    client = _client(fenv, monkeypatch)
    client.put("/agent/run-queue/settings", json={"max_running_runs": 1})
    _running(fenv, "s1")
    entry = run_queue.admit_launch(7, "s2", 1, kind="http", payload={"question": "q", "mode": "agent"})
    other = run_queue.admit_launch(7, "s3", 1, kind="http", payload={"question": "q"})
    resp = client.delete(f"/agent/run-queue/{entry['id']}")
    assert resp.status_code == 200 and resp.json()["status"] == "cancelled"
    assert client.delete(f"/agent/run-queue/{entry['id']}").status_code == 409
    assert any(a[0] == "agent.run_queue.cancel" for a in fenv.audits)
    # Emergency stop holds admission ...
    _finish(fenv, "s1")
    monkeypatch.setattr(kill_switch, "is_halted", lambda org: org == 7)
    assert run_queue.admit_due() == []
    # ... and engaging it clears the org's queue.
    assert run_queue.cancel_org(7, by="admin", reason="emergency stop engaged") == 1
    with fenv.factory() as db:
        assert db.get(AgentRunQueueEntry, other["id"]).status == "cancelled"


def test_global_cap(fenv, monkeypatch):
    from app.core.config import settings
    from app.services.agent import run_queue

    monkeypatch.setattr(settings, "AGENT_MAX_RUNNING_RUNS", 1)
    _running(fenv, "s1", org=8)
    queued = run_queue.admit_launch(7, "s2", 1, kind="http", payload={"question": "q"})
    assert queued["status"] == "queued"
    _finish(fenv, "s1")
    assert [a["session_id"] for a in run_queue.admit_due()] == ["s2"]


def test_expired_entries_never_start(fenv, monkeypatch):
    from app.services.agent import run_queue

    _client(fenv, monkeypatch).put("/agent/run-queue/settings", json={"max_running_runs": 1})
    _running(fenv, "s1")
    entry = run_queue.admit_launch(7, "s2", 1, kind="http", payload={})
    _finish(fenv, "s1")
    assert run_queue.admit_due(now=datetime.utcnow() + timedelta(days=2)) == []
    with fenv.factory() as db:
        assert db.get(AgentRunQueueEntry, entry["id"]).status == "expired"


def test_query_route_queues_past_cap_and_worker_starts_it(fenv, monkeypatch):
    from app.api.routes import agent as agent_routes
    from app.services.agent import run_queue

    monkeypatch.setattr(agent_routes, "_agent_runtime_available", lambda: True)
    client = _client(fenv, monkeypatch, role=UserRole.ADMIN)
    client.put("/agent/run-queue/settings", json={"max_running_runs": 1})
    _running(fenv, "busy")
    resp = client.post("/agent/query", json={"question": "Summarize the findings so far",
                                             "mode": "assist", "session_id": "sess-a"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["current_phase"] == "queued" and body["running"] is False
    assert body["queue"]["position"] == 1
    again = client.post("/agent/query", json={"question": "again", "mode": "assist",
                                              "session_id": "sess-a"})
    assert again.status_code == 409
    _finish(fenv, "busy")
    started = []

    async def fake_launch(org, sid, user_id, payload, ws=False):
        started.append((org, sid, user_id, payload["mode"], payload["question"]))

    monkeypatch.setattr(run_queue, "launch_background", fake_launch)
    assert asyncio.run(run_queue.process_once()) == 1
    assert started == [(7, "sess-a", 1, "assist", "Summarize the findings so far")]
    with fenv.factory() as db:
        assert db.query(AgentRunQueueEntry).filter_by(session_id="sess-a").one().status == "started"


def test_revive_queues_past_cap(fenv, monkeypatch):
    from app.api.routes import agent as agent_routes
    from app.api.routes.agent_run_work import revive_run

    monkeypatch.setattr(agent_routes, "_agent_runtime_available", lambda: True)
    _client(fenv, monkeypatch).put("/agent/run-queue/settings", json={"max_running_runs": 1})
    _running(fenv, "busy")
    conv = _conv(fenv)
    conv.mode = "agent"
    assert asyncio.run(revive_run("sess-a", 7, conv, "[operator rerun] continue")) == "queued"
    with fenv.factory() as db:
        row = db.query(AgentRunQueueEntry).filter_by(session_id="sess-a").one()
        assert row.kind == "revive" and row.payload["mode"] == "agent"


# -- 5. bulk ops ---------------------------------------------------------------

def test_batch_set_category(fenv, monkeypatch):
    client = _client(fenv, monkeypatch)
    category = client.post("/agent/run-categories", json={"name": "Q4"}).json()
    resp = client.post("/agent/conversations/batch-category",
                       json={"session_ids": ["sess-a", "sess-o"], "category_id": category["id"]})
    body = resp.json()
    assert body["updated"] == ["sess-a"] and body["refused"][0]["session_id"] == "sess-o"
    assert _conv(fenv).category_id == category["id"]
    client.post("/agent/conversations/batch-category", json={"session_ids": ["sess-a"], "category_id": None})
    assert _conv(fenv).category_id is None
    assert client.post("/agent/conversations/batch-category",
                       json={"session_ids": ["sess-a"], "category_id": 999}).status_code == 404


def test_bulk_update_sets_report_state(fenv, monkeypatch):
    from app.api.deps import get_current_active_user, get_db, require_analyst
    from app.api.routes import vulnerabilities
    from app.models.vulnerability import Vulnerability
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from types import SimpleNamespace

    user = SimpleNamespace(id=1, organization_id=7, is_superuser=False, role=UserRole.ADMIN,
                           email="a@x.test", username="a")
    monkeypatch.setattr(vulnerabilities, "check_org_access", lambda db, u, asset_id: asset_id in (1, 3))
    app = FastAPI()
    app.include_router(vulnerabilities.router)

    def db_dep():
        db = fenv.factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    for dep in (require_analyst, get_current_active_user):
        app.dependency_overrides[dep] = lambda: user
    client = TestClient(app)
    bad = client.post("/vulnerabilities/bulk-update", json={"vulnerability_ids": [10], "report_state": "nope"})
    assert bad.status_code == 422
    resp = client.post("/vulnerabilities/bulk-update",
                       json={"vulnerability_ids": [10, 12], "report_state": "submitted",
                             "report_note": "HackerOne #1"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["report_state_changed"] == 2
    with fenv.factory() as db:
        vuln = db.get(Vulnerability, 10)
        assert vuln.report_state == "submitted"
        assert vuln.metadata_["report_state_history"][-1]["note"] == "HackerOne #1"
        assert vuln.metadata_["session_id"] == "sess-a"  # other metadata kept
    assert any(a[0] == "finding.report_state_bulk" for a in fenv.audits)
