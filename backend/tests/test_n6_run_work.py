"""N6 run control: live rerun (E65), delayed work (E66), run deadline (E68)."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, require_analyst, require_viewer
from app.services.agent import penetration_task_graph as ptg
from app.services.agent import run_work

ORG = 7
SID = "sess-n6"


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(ptg, "_clock", c)
    monkeypatch.setattr(run_work, "now", c)
    yield c
    run_work.purge_session_state(SID)


def node(nid, specialist="sqli", **kw):
    base = ptg.TaskNode(id=nid, title=f"card {nid}", specialist=specialist, status="ready")
    for k, v in kw.items():
        setattr(base, k, v)
    return base


def brain_of(*nodes, **extra):
    return {"task_graph": ptg.PenetrationTaskGraph(nodes={n.id: n for n in nodes}).to_dict(), **extra}


def states(brain):
    return {i["id"]: i["state"] for i in run_work.work_items(brain)}


# ---------------------------------------------------------------- E65 rerun


def test_work_items_classify_blocked_exhausted_and_dependency_waits(clock):
    brain = brain_of(
        node("a", status="blocked", blocked_reason="Stopped by operator"),
        node("b", status="retry", attempts=2, max_attempts=2, last_failure="Budget exhausted"),
        node("c", status="retry", attempts=1, max_attempts=2),
        node("d", status="blocked"),
        node("e", status="blocked", recovery_required=True, blocked_reason="lease expired"),
        node("f", status="proven"),
    )
    s = states(brain)
    assert s == {"a": "blocked", "b": "exhausted", "c": "retry", "d": "waiting_dependency",
                 "e": "blocked", "f": "proven"}
    rerunnable = {i["id"] for i in run_work.work_items(brain) if i["rerunnable"]}
    assert rerunnable == {"a", "b", "e"}


def test_rerun_grants_a_small_allowance_and_the_item_can_be_claimed(clock):
    brain = brain_of(node("b", status="retry", attempts=2, max_attempts=2))
    item = run_work.rerun_in_brain(brain, "b", allowance=1, by="ana")
    assert item["state"] == "ready" and item["max_attempts"] == 3 and item["reruns"] == 1
    graph = ptg.graph_from_dict(brain["task_graph"])
    lease = ptg.claim_next(graph)
    assert lease is not None and lease.hypothesis_id == "b"
    # Allowance is capped.
    assert run_work.rerun_allowance(50) == run_work.MAX_RERUN_ALLOWANCE


def test_rerun_refusals(clock):
    brain = brain_of(
        node("ready"),
        node("q", status="blocked", recovery_required=True, blocked_reason="tool in flight"),
        node("m", status="blocked", blocked_reason="authz"),
        node("x", status="blocked", blocked_reason="r", reruns=run_work.MAX_RERUNS_PER_ITEM),
        authorization_matrix=[{"hypothesis_id": "m", "status": "blocked", "reason": "authz"}],
    )
    with pytest.raises(ValueError, match="not blocked or exhausted"):
        run_work.rerun_in_brain(brain, "ready")
    with pytest.raises(PermissionError):
        run_work.rerun_in_brain(brain, "q")
    assert run_work.rerun_in_brain(brain, "q", acknowledge_reconciliation=True)["state"] == "ready"
    with pytest.raises(ValueError, match="authorization matrix"):
        run_work.rerun_in_brain(brain, "m")
    with pytest.raises(ValueError, match="already rerun"):
        run_work.rerun_in_brain(brain, "x")
    with pytest.raises(LookupError):
        run_work.rerun_in_brain(brain, "nope")


class _Budget:
    def __init__(self, ok=True):
        self.ok = ok

    def admit_specialist(self):
        return (self.ok, "" if self.ok else "run budget is in wrap-up (cost)")


def test_live_commands_respect_the_live_budget_and_apply_at_the_think_turn(clock, monkeypatch):
    brain = brain_of(node("a", status="blocked", blocked_reason="Stopped by operator"),
                     node("b", status="retry", attempts=2, max_attempts=2))
    budget = _Budget(ok=False)
    import app.services.agent.run_budget as rb

    monkeypatch.setattr(rb, "current_run_budget", lambda manager: budget)
    run_work.publish(SID, ORG, brain, manager=object())
    with pytest.raises(ValueError, match="live budget"):
        run_work.queue_command(SID, {"kind": "rerun", "item_id": "a", "organization_id": ORG})
    budget.ok = True
    run_work.publish(SID, ORG, brain, manager=object())
    assert run_work.queue_command(SID, {"kind": "rerun", "item_id": "a",
                                        "organization_id": ORG})["queued"]
    with pytest.raises(ValueError, match="already queued"):
        run_work.queue_command(SID, {"kind": "rerun", "item_id": "a", "organization_id": ORG})
    with pytest.raises(LookupError):
        run_work.queue_command(SID, {"kind": "rerun", "item_id": "a", "organization_id": 99})
    run_work.queue_command(SID, {"kind": "rerun", "item_id": "b", "organization_id": ORG})
    # The budget tightens before the turn: the second rerun is refused at apply.
    new_brain, results = run_work.apply_commands(SID, brain, manager=object())
    assert [r["ok"] for r in results] == [True, True]
    assert states(new_brain)["a"] == "ready" and states(brain)["a"] == "blocked"  # copy
    run_work.queue_command(SID, {"kind": "rerun", "item_id": "b", "organization_id": ORG})
    budget.ok = False
    _, results = run_work.apply_commands(SID, brain, manager=object())
    assert results[0]["ok"] is False and "live budget" in results[0]["message"]
    assert "fireteam_dispatch" not in run_work.commands_note(results)


def test_view_is_shared_across_processes(clock, monkeypatch):
    brain = brain_of(node("a", status="blocked", blocked_reason="r"))
    shared = {"organization_id": ORG, "items": run_work.work_items(brain), "live": True}
    monkeypatch.setattr(run_work, "shared_view", lambda sid: dict(shared))
    view = run_work.view_for(SID, ORG)
    assert view["source"] == "shared" and view["items"][0]["id"] == "a"
    with pytest.raises(LookupError):
        run_work.view_for(SID, 99)


# ---------------------------------------------------------------- E66 delayed work


def test_delayed_items_are_not_claimable_until_due_and_do_not_starve_others(clock):
    graph = ptg.PenetrationTaskGraph(nodes={
        "late": node("late", "sqli", priority="critical", not_before=clock.t + 600),
        "now": node("now", "xss", priority="low"),
    })
    assert ptg.ready_wave(graph, max_specialists=1) == ["xss"]
    assert ptg.claim_task_leases(graph, ["sqli"]) == {}
    lease = ptg.claim_next(graph)
    assert lease.hypothesis_id == "now"
    prompt = ptg.format_graph_for_scheduler(graph)
    assert "waiting=1" in prompt and "waiting until" in prompt
    assert ptg.claim_next(graph) is None
    clock.t += 601
    assert ptg.claim_next(graph).hypothesis_id == "late"


def test_parse_not_before_bounds_and_rounding(clock, monkeypatch):
    assert run_work.parse_not_before("+600") == clock.t + 600
    assert run_work.parse_not_before(10.2) == clock.t + 11  # rounds up
    assert run_work.parse_not_before("") == 0.0
    assert run_work.parse_not_before(-5) == 0.0
    with pytest.raises(ValueError, match="timezone"):
        run_work.parse_not_before("2027-01-01T00:00:00")
    with pytest.raises(ValueError, match="AGENT_MAX_WORK_DELAY_SECONDS"):
        run_work.parse_not_before("+999999")
    from datetime import datetime, timezone

    iso = datetime.fromtimestamp(clock.t + 120, tz=timezone.utc).isoformat()
    assert run_work.parse_not_before(iso) == clock.t + 120


def test_schedule_command_sets_and_clears_a_delay(clock):
    brain = brain_of(node("a"), node("r", status="running"))
    item = run_work.schedule_in_brain(brain, "a", clock.t + 60)
    assert item["state"] == "delayed" and item["waiting_until"]
    assert run_work.schedule_in_brain(brain, "a", 0)["state"] == "ready"
    with pytest.raises(ValueError):
        run_work.schedule_in_brain(brain, "r", clock.t + 60)


def test_delay_survives_graph_round_trip_and_sync(clock):
    brain = brain_of(node("a"), node("b", "xss"))
    due = run_work.parse_not_before("+300")
    run_work.schedule_in_brain(brain, "a", due)
    graph = ptg.graph_from_dict(brain["task_graph"])
    assert graph.nodes["a"].not_before == due
    assert ptg.ready_wave(graph) == ["xss"]


# ---------------------------------------------------------------- E68 deadline


def test_deadline_arms_expires_and_extends_with_a_cap(clock, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_RUN_MAX_SECONDS", 0)
    assert run_work.arm_deadline(SID, ORG, None) is None  # unset: no deadline
    monkeypatch.setattr(settings, "AGENT_RUN_MAX_EXTENSION_SECONDS", 900)
    view = run_work.arm_deadline(SID, ORG, 600)
    assert view["remaining_seconds"] == 600
    clock.t += 599
    assert run_work.deadline_reason(SID) is None
    clock.t += 2
    assert "Run deadline reached" in run_work.deadline_reason(SID)
    out = run_work.extend_deadline(SID, 600, by="ana", organization_id=ORG)
    assert out["extended_seconds"] == 600 and run_work.deadline_reason(SID) is None
    with pytest.raises(ValueError, match="exceed 900"):
        run_work.extend_deadline(SID, 400, organization_id=ORG)
    with pytest.raises(LookupError):
        run_work.extend_deadline(SID, 10, organization_id=99)
    run_work.clear_deadline(SID)
    with pytest.raises(LookupError, match="no deadline"):
        run_work.extend_deadline(SID, 10)


def test_orchestrator_routes_to_wrap_up_on_deadline(clock):
    from app.services.agent.orchestrator import AgentOrchestrator

    run_work.arm_deadline(SID, ORG, 60)
    state = {"session_id": SID, "current_iteration": 1, "max_iterations": 50, "token_usage": {}}
    orch = AgentOrchestrator.__new__(AgentOrchestrator)
    assert orch._route_after_analyze(state) == "think"
    clock.t += 61
    assert orch._route_after_analyze(state) == "generate_response"
    assert "Run deadline" in AgentOrchestrator._run_deadline_reason(state)


def test_template_flag_run_max_seconds_validated():
    from app.services.agent import run_templates

    assert "run_max_seconds" in run_templates.FLAG_KEYS
    template = SimpleNamespace(targets=["https://a.test"], flags={"run_max_seconds": 900}, mode="agent",
                               assessment_mode=None, playbook_id=None, llm_profile_ids=[],
                               llm_rotate=False, assessment_policy=None, id=1, category_id=None,
                               objective_template="test {target}")
    assert run_templates.request_fields(template)["run_max_seconds"] == 900


# ---------------------------------------------------------------- routes


@pytest.fixture
def api(monkeypatch, clock):
    from app.api.routes import agent_run_work as routes
    from app.models.agent_conversation import AgentConversation
    from app.models.agent_run_ledger import AgentRunLedger
    from app.models.organization import Organization  # noqa: F401
    from app.models.user import User, UserRole  # noqa: F401

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (AgentConversation, AgentRunLedger):
        model.__table__.create(engine, checkfirst=True)
    factory = sessionmaker(bind=engine)
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    monkeypatch.setattr(routes, "_org", lambda db, user, sid: ORG)
    flags = {"halted": False, "live": False}
    monkeypatch.setattr(routes, "_halted", lambda org: flags["halted"])
    monkeypatch.setattr(routes, "_live", lambda sid: flags["live"])
    snaps = {}
    import app.services.agent.run_snapshot as rs

    monkeypatch.setattr(rs, "load_run_snapshot", lambda org, sid: snaps.get((org, sid), {}))
    monkeypatch.setattr(rs, "save_run_snapshot", lambda org, sid, st: snaps.__setitem__((org, sid), st))
    revived = []

    async def fake_revive(sid, org, conv, note):
        revived.append((sid, note))
        return True

    monkeypatch.setattr(routes, "revive_run", fake_revive)
    user = SimpleNamespace(id=1, email="lead@example.test", username="lead", organization_id=ORG,
                           is_superuser=False)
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
    yield SimpleNamespace(client=TestClient(app), factory=factory, audits=audits, flags=flags,
                          snaps=snaps, revived=revived)


def test_route_reruns_an_ended_run_in_its_snapshot_and_revives(api):
    api.snaps[(ORG, SID)] = {"engagement_brain": brain_of(
        node("a", status="blocked", blocked_reason="Stopped by operator"),
        node("b", status="retry", attempts=2, max_attempts=2),
        node("q", status="blocked", recovery_required=True, blocked_reason="tool in flight"))}
    listed = api.client.get(f"/agent/sessions/{SID}/work").json()
    assert listed["source"] == "snapshot" and listed["counts"]["blocked"] == 2
    r = api.client.post(f"/agent/sessions/{SID}/work/a/rerun", json={})
    assert r.status_code == 200 and r.json()["applied"] == "snapshot" and r.json()["revived"]
    assert api.audits[-1][0] == "agent.work.rerun"
    r = api.client.post(f"/agent/sessions/{SID}/work/a/rerun", json={})
    assert r.status_code == 409  # now ready, not blocked
    r = api.client.post(f"/agent/sessions/{SID}/work/q/rerun", json={})
    assert r.status_code == 428
    r = api.client.post(f"/agent/sessions/{SID}/work/rerun-blocked", json={"revive": False})
    body = r.json()
    assert body["count"] == 1 and {s["id"] for s in body["skipped"]} == {"q"}
    assert states(api.snaps[(ORG, SID)]["engagement_brain"])["b"] == "ready"


def test_route_queues_for_a_live_run(api):
    api.flags["live"] = True
    run_work.publish(SID, ORG, brain_of(node("a", status="blocked", blocked_reason="x")))
    r = api.client.post(f"/agent/sessions/{SID}/work/a/rerun", json={})
    assert r.status_code == 200 and r.json()["applied"] == "next_turn"
    r = api.client.post(f"/agent/sessions/{SID}/work/a/schedule", json={"not_before": "+120"})
    assert r.status_code == 200 and r.json()["not_before"]
    assert len(run_work.drain_commands(SID)) == 2
    r = api.client.post(f"/agent/sessions/{SID}/work/a/schedule", json={"not_before": "+9999999"})
    assert r.status_code == 422


def test_route_refuses_halted_archived_and_stopped_runs(api):
    from datetime import datetime

    from app.models.agent_conversation import AgentConversation
    from app.models.agent_run_ledger import AgentRunLedger

    api.flags["halted"] = True
    r = api.client.post(f"/agent/sessions/{SID}/work/a/rerun", json={})
    assert r.status_code == 409 and "emergency stop" in r.json()["detail"]
    assert api.audits[-1][0] == "agent.work.rerun_refused"
    api.flags["halted"] = False
    with api.factory() as db:
        db.add(AgentRunLedger(id="r1", session_id=SID, organization_id=ORG, user_id=1,
                              status="cancelled", started_at=datetime.utcnow()))
        db.commit()
    r = api.client.post(f"/agent/sessions/{SID}/extend", json={"seconds": 60})
    assert r.status_code == 409 and "stopped" in r.json()["detail"]
    with api.factory() as db:
        db.add(AgentConversation(session_id=SID, user_id=1, organization_id=ORG,
                                 archived_at=datetime.utcnow()))
        db.commit()
    r = api.client.post(f"/agent/sessions/{SID}/work/rerun-blocked", json={})
    assert r.status_code == 409 and "archived" in r.json()["detail"]


def test_route_extend_live_deadline(api, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_RUN_MAX_EXTENSION_SECONDS", 600)
    run_work.arm_deadline(SID, ORG, 300)
    r = api.client.post(f"/agent/sessions/{SID}/extend", json={"seconds": 300})
    assert r.status_code == 200 and r.json()["remaining_seconds"] == 600
    assert api.audits[-1][0] == "agent.run.extend"
    r = api.client.post(f"/agent/sessions/{SID}/extend", json={"seconds": 301})
    assert r.status_code == 409 and api.audits[-1][0] == "agent.run.extend_refused"


# ---------------------------------------------------------------- h1: remove the deadline


def test_remove_deadline_is_idempotent_scoped_and_refused_after_expiry(clock):
    assert run_work.remove_deadline(SID, organization_id=ORG)["removed"] is False
    run_work.arm_deadline(SID, ORG, 600)
    with pytest.raises(LookupError):
        run_work.remove_deadline(SID, organization_id=99)
    out = run_work.remove_deadline(SID, by="ana", organization_id=ORG)
    assert out["removed"] is True and out["previous"]["base_seconds"] == 600
    assert run_work.deadline_view(SID) is None
    clock.t += 10_000
    assert run_work.deadline_reason(SID) is None  # no longer expires
    assert run_work.remove_deadline(SID, organization_id=ORG)["removed"] is False
    run_work.arm_deadline(SID, ORG, 60)
    clock.t += 61
    with pytest.raises(ValueError, match="already reached"):
        run_work.remove_deadline(SID, organization_id=ORG)
    # A paused run's clock is stopped: its deadline can still be removed.
    run_work.arm_deadline(SID, ORG, 60)
    run_work.pause_deadline(SID)
    clock.t += 120
    assert run_work.remove_deadline(SID, organization_id=ORG)["removed"] is True


def test_route_remove_deadline(api):
    run_work.arm_deadline(SID, ORG, 300)
    r = api.client.delete(f"/agent/sessions/{SID}/deadline")
    assert r.status_code == 200 and r.json()["removed"] is True
    assert api.audits[-1][0] == "agent.run.deadline_remove"
    r = api.client.delete(f"/agent/sessions/{SID}/deadline")
    assert r.status_code == 200 and r.json()["removed"] is False
    r = api.client.post(f"/agent/sessions/{SID}/extend", json={"seconds": 60})
    assert r.status_code == 404
