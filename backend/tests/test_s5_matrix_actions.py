"""s5: analyst actions on identity-matrix cells (skip, reopen, re-queue)."""

from datetime import datetime

import pytest

from app.models.user import UserRole
from app.services.agent import identity_matrix_actions as actions
from app.services.agent import run_work
from tests.test_n3_ui_reports import _cell, _client, n3_env  # noqa: F401  (fixture)
from tests.test_run_objects import env  # noqa: F401  (fixture)

URL = "/agent/sessions/sess-a/identity-matrix/cells/{}/action"


def _brain():
    return {"coverage_cells": [
        _cell("op-x", "anonymous"),
        _cell("op-x", "bob", matrix_replay={"status": "needs_model"}),
        _cell("op-y", "anonymous", status="skipped", matrix_blocked=True,
              reason="identity_blocked: anonymous"),
        _cell("op-y", "bob", candidate_id="cand"),
        _cell("op-z", "anonymous", lease_id="lease-1"),
        _cell("op-z", "bob", status="tested_clean",
              matrix_replay={"status": "replayed", "outcome": "denied"}),
        {"id": "plain", "source": "parameter", "status": "untested"},
    ]}


def test_allowed_actions_by_state():
    cells = {c["id"]: c for c in _brain()["coverage_cells"]}
    assert actions.allowed_actions(cells["c-op-x-anonymous"]) == ["skip"]
    assert actions.allowed_actions(cells["c-op-x-bob"]) == ["skip", "requeue"]
    assert actions.allowed_actions(cells["c-op-y-anonymous"]) == ["reopen", "requeue"]
    assert actions.allowed_actions(cells["c-op-y-bob"]) == []          # candidate
    assert actions.allowed_actions(cells["c-op-z-anonymous"]) == []    # leased
    assert actions.allowed_actions(cells["c-op-z-bob"]) == ["reopen", "requeue"]


def test_apply_actions_in_place():
    brain = _brain()
    cell = actions.apply_action(brain, "c-op-x-anonymous", "skip", reason="out of scope route",
                                by="ana@x.test", at=5.0)
    assert cell["status"] == "skipped" and cell["matrix_analyst_skip"] is True
    assert cell["reason"] == "Analyst skip by ana@x.test: out of scope route"
    assert cell["matrix_analyst_actions"][-1] == {"action": "skip", "by": "ana@x.test",
                                                  "reason": "out of scope route",
                                                  "from": "untested", "at": 5.0}
    cell = actions.apply_action(brain, "c-op-x-anonymous", "reopen", by="ana")
    assert cell["status"] == "untested" and not cell["matrix_analyst_skip"]
    cell = actions.apply_action(brain, "c-op-z-bob", "requeue", reason="token rotated")
    assert cell["status"] == "untested" and "matrix_replay" not in cell
    assert "token rotated" in cell["reason"]
    # A blocked-identity skip reopened by an analyst is no longer marked blocked.
    cell = actions.apply_action(brain, "c-op-y-anonymous", "reopen")
    assert cell["matrix_blocked"] is False
    with pytest.raises(ValueError, match="candidate or finding"):
        actions.apply_action(brain, "c-op-y-bob", "skip", reason="x")
    with pytest.raises(ValueError, match="specialist holds"):
        actions.apply_action(brain, "c-op-z-anonymous", "skip", reason="x")
    with pytest.raises(ValueError, match="reason is required"):
        actions.apply_action(brain, "c-op-x-bob", "skip", reason="  ")
    with pytest.raises(LookupError):
        actions.apply_action(brain, "plain", "skip", reason="x")
    with pytest.raises(ValueError, match="unknown action"):
        actions.apply_action(brain, "c-op-x-bob", "delete")
    with pytest.raises(ValueError, match="cannot reopen"):
        actions.apply_action(brain, "c-op-x-bob", "reopen")


def test_history_is_bounded():
    brain = _brain()
    for i in range(15):
        actions.apply_action(brain, "c-op-z-bob", "requeue" if i % 2 == 0 else "skip", reason=f"r{i}")
    cell = actions.find_cell(brain, "c-op-z-bob")
    assert len(cell["matrix_analyst_actions"]) == actions.MAX_HISTORY


# ---------------------------------------------------------------- route, finished run


def _snapshot_cell(cell_id):
    from app.services.agent.run_snapshot import load_run_snapshot

    brain = load_run_snapshot(7, "sess-a")["engagement_brain"]
    return actions.find_cell(brain, cell_id)


def test_view_lists_actions_and_running(n3_env, monkeypatch):  # noqa: F811
    view = _client(n3_env, monkeypatch).get("/agent/sessions/sess-a/identity-matrix").json()
    assert view["running"] is False
    cells = {(r["operation_id"], a): c for r in view["operations"] for a, c in r["cells"].items()}
    assert cells["op-profile", "anonymous"]["actions"] == []       # candidate
    assert cells["op-export", "anonymous"]["actions"] == ["skip"]
    assert cells["op-orders", "bob"]["actions"] == ["reopen", "requeue"]


def test_route_skip_reopen_requeue_on_a_finished_run(n3_env, monkeypatch):  # noqa: F811
    client = _client(n3_env, monkeypatch, role=UserRole.ANALYST)
    r = client.post(URL.format("c-op-export-anonymous"),
                    json={"action": "skip", "reason": "<b>admin-only</b> route"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["applied"] == "snapshot" and body["cell"]["state"] == "skipped"
    assert body["cell"]["analyst_actions"][-1]["by"] == "v@x.test"
    assert _snapshot_cell("c-op-export-anonymous")["status"] == "skipped"
    audit = [kw for a, kw in n3_env.audits if a == "agent.identity_matrix.cell"][-1]
    assert audit["detail"]["cell_action"] == "skip" and audit["detail"]["applied"] == "snapshot"
    assert audit["organization_id"] == 7

    r = client.post(URL.format("c-op-export-anonymous"), json={"action": "reopen"})
    assert r.status_code == 200 and _snapshot_cell("c-op-export-anonymous")["status"] == "untested"
    r = client.post(URL.format("c-op-orders-anonymous"), json={"action": "requeue"})
    assert r.status_code == 200
    assert "matrix_replay" not in _snapshot_cell("c-op-orders-anonymous")


def test_route_refusals_are_audited(n3_env, monkeypatch):  # noqa: F811
    client = _client(n3_env, monkeypatch, role=UserRole.ANALYST)
    r = client.post(URL.format("c-op-profile-anonymous"), json={"action": "skip", "reason": "x"})
    assert r.status_code == 409 and "candidate" in r.json()["detail"]
    r = client.post(URL.format("missing"), json={"action": "skip", "reason": "x"})
    assert r.status_code == 404
    r = client.post(URL.format("c-op-export-anonymous"), json={"action": "skip"})
    assert r.status_code == 422
    assert client.post(URL.format("c-op-export-anonymous"),
                       json={"action": "erase"}).status_code == 422
    refused = [kw for a, kw in n3_env.audits if a == "agent.identity_matrix.cell_refused"]
    assert len(refused) == 3 and all(kw["outcome"] == "denied" for kw in refused)


def test_route_auth_scope_archive_and_pause(n3_env, monkeypatch):  # noqa: F811
    viewer = _client(n3_env, monkeypatch, role=UserRole.VIEWER)
    assert viewer.post(URL.format("c-op-export-anonymous"),
                       json={"action": "reopen"}).status_code == 403
    other = _client(n3_env, monkeypatch, role=UserRole.ANALYST, org=8)
    assert other.post(URL.format("c-op-export-anonymous"),
                      json={"action": "skip", "reason": "x"}).status_code == 404
    client = _client(n3_env, monkeypatch, role=UserRole.ANALYST)
    from app.services.agent import run_pause

    monkeypatch.setattr(run_pause, "pause_state", lambda org, sid: "paused")
    r = client.post(URL.format("c-op-export-anonymous"), json={"action": "skip", "reason": "x"})
    assert r.status_code == 409 and "paused" in r.json()["detail"]
    monkeypatch.setattr(run_pause, "pause_state", lambda org, sid: None)
    from app.models.agent_conversation import AgentConversation

    with n3_env.factory() as db:
        conv = db.query(AgentConversation).filter_by(session_id="sess-a").first()
        conv.archived_at = datetime.utcnow()
        db.commit()
    r = client.post(URL.format("c-op-export-anonymous"), json={"action": "skip", "reason": "x"})
    assert r.status_code == 409 and "archived" in r.json()["detail"]
    assert _snapshot_cell("c-op-export-anonymous")["status"] == "untested"


# ---------------------------------------------------------------- route, live run


def test_route_queues_for_a_live_run_and_the_think_turn_applies_it(n3_env, monkeypatch):  # noqa: F811
    from app.services.agent import run_control
    from app.services.agent import traffic_workbench as tw

    live = _brain()
    monkeypatch.setattr(run_control, "has_running_task", lambda sid: sid == "sess-a")
    monkeypatch.setattr(tw, "live_bucket", lambda org, sid, manager=None:
                        {"_engagement_brain": live} if (org, sid) == (7, "sess-a") else None)
    run_work.purge_session_state("sess-a")
    client = _client(n3_env, monkeypatch, role=UserRole.ANALYST)
    try:
        # Before the run published its work view, nothing can be queued.
        r = client.post(URL.format("c-op-x-anonymous"), json={"action": "skip", "reason": "x"})
        assert r.status_code == 404
        run_work.publish("sess-a", 7, live)
        r = client.post(URL.format("c-op-x-anonymous"),
                        json={"action": "skip", "reason": "decoy route"})
        assert r.status_code == 200 and r.json()["applied"] == "next_turn"
        # Checked against the live brain at queue time.
        r = client.post(URL.format("c-op-z-anonymous"), json={"action": "skip", "reason": "x"})
        assert r.status_code == 409 and "specialist" in r.json()["detail"]
        # One queued command per cell.
        r = client.post(URL.format("c-op-x-anonymous"), json={"action": "reopen"})
        assert r.status_code == 409
        # The snapshot is not touched while the run owns the brain.
        assert _snapshot_cell("c-op-x-anonymous") is None
        # A specialist leases the cell before the turn: the apply re-checks it.
        live["coverage_cells"].append(_cell("op-w", "anonymous"))
        r = client.post(URL.format("c-op-w-anonymous"), json={"action": "skip", "reason": "x"})
        assert r.status_code == 200
        actions.find_cell(live, "c-op-w-anonymous")["lease_id"] = "lease-9"
        new_brain, results = run_work.apply_commands("sess-a", live)
        assert actions.find_cell(new_brain, "c-op-x-anonymous")["status"] == "skipped"
        assert actions.find_cell(live, "c-op-x-anonymous")["status"] == "untested"  # copy
        by_id = {r["item_id"]: r for r in results}
        assert by_id["c-op-x-anonymous"]["ok"] is True
        assert by_id["c-op-w-anonymous"]["ok"] is False
        note = run_work.commands_note(results)
        assert "Analyst-skipped identity-matrix cells are closed" in note
    finally:
        run_work.purge_session_state("sess-a")
