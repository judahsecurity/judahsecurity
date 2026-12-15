"""P5 routes, side questions (read-only), and the hypothesis close/reopen gate."""

import copy
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, require_analyst, require_viewer
from app.api.routes import agent_run_control
from app.models.agent_operator_control import (
    AgentDeepenRequest, AgentOperatorConstraint, AgentSessionCredential, AgentSideQuestion,
)
from app.models.user import UserRole
from app.services.agent import (
    operator_constraints, operator_deepen, run_control, session_credentials, side_questions,
)


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    from app.models.agent_run_pause import AgentRunPause, AgentSideConversation
    from app.services.agent import run_pause

    for model in (AgentOperatorConstraint, AgentDeepenRequest, AgentSessionCredential,
                  AgentSideQuestion, AgentSideConversation, AgentRunPause):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    for module in (operator_constraints, operator_deepen, session_credentials, side_questions):
        monkeypatch.setattr(module, "_session", factory)
    monkeypatch.setattr(run_pause, "_db_factory", factory)
    operator_constraints.invalidate()
    monkeypatch.setattr(agent_run_control, "_session_org",
                        lambda db, user, sid: user.organization_id)
    audits = []
    import app.services.platform_audit as platform_audit
    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append(action))

    user = SimpleNamespace(id=1, email="analyst@example.test", username="analyst",
                           organization_id=7, is_superuser=False, role=UserRole.ANALYST)
    app = FastAPI()
    app.include_router(agent_run_control.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_analyst] = lambda: user
    app.dependency_overrides[require_viewer] = lambda: user
    return SimpleNamespace(client=TestClient(app), factory=factory, audits=audits)


def test_constraints_api_crud(env):
    c = env.client
    created = c.post("/agent/sessions/s1/constraints", json={"kind": "deny", "text": "No /billing"})
    assert created.status_code == 201 and created.json()["origin"] == "human"
    assert created.json()["created_by"] == "analyst@example.test"
    assert c.post("/agent/sessions/s1/constraints", json={"kind": "maybe", "text": "x"}).status_code == 422
    listed = c.get("/agent/sessions/s1/constraints").json()
    assert len(listed["constraints"]) == 1 and "No /billing" in listed["prompt_block"]
    cid = created.json()["id"]
    patched = c.patch(f"/agent/sessions/s1/constraints/{cid}", json={"active": False})
    assert patched.json()["active"] is False
    assert c.get("/agent/sessions/s1/constraints").json()["prompt_block"] == ""
    assert c.delete(f"/agent/sessions/s1/constraints/{cid}").json()["deleted"] is True
    assert c.delete(f"/agent/sessions/s1/constraints/{cid}").status_code == 404
    assert "agent.constraint_added" in env.audits and "agent.constraint_deleted" in env.audits


def test_credentials_api_masks_everything(env):
    c = env.client
    created = c.post("/agent/sessions/s1/credentials", json={
        "name": "alice", "target": "https://app.example.test", "username": "alice",
        "password": "Hunter2-secret", "headers": {"Authorization": "Bearer tok-abc"}})
    assert created.status_code == 201, created.text
    body = created.text + c.get("/agent/sessions/s1/credentials").text
    assert "Hunter2-secret" not in body and "tok-abc" not in body
    cred_id = created.json()["id"]
    rotated = c.post(f"/agent/sessions/s1/credentials/{cred_id}/rotate",
                     json={"password": "next-secret-9"})
    assert rotated.json()["version"] == 2 and "next-secret-9" not in rotated.text
    assert c.post("/agent/sessions/s1/credentials/nope/rotate", json={"password": "x"}).status_code == 404
    assert c.post("/agent/sessions/s1/credentials", json={
        "name": "bad name!", "target": "https://a.test", "password": "x"}).status_code == 422
    assert c.delete(f"/agent/sessions/s1/credentials/{cred_id}").json()["deleted"] is True


def test_deepen_and_specialist_routes(env, monkeypatch):
    c = env.client
    queued = c.post("/agent/sessions/s1/findings/deepen",
                    json={"title": "IDOR on /api/orders/{id}", "note": "try other tenants"})
    assert queued.status_code == 202 and queued.json()["status"] == "pending"
    assert c.get("/agent/sessions/s1/findings/deepen").json()["requests"][0]["title"].startswith("IDOR")
    assert c.post("/agent/sessions/s1/specialists/abc/kill", json={}).status_code == 404
    assert c.post("/agent/sessions/s1/specialists/abc/steer", json={"message": "x"}).status_code == 404
    view = c.get("/agent/sessions/s1/run-control").json()
    assert view["specialists"] == [] and view["deepen_requests"][0]["status"] == "pending"
    assert view["flags"]["specialist_ask_operator"] is False


def test_side_question_does_not_touch_the_run(env, monkeypatch):
    snapshot = {
        "engagement_brain": {"phase": "attack", "hypotheses": [
            {"id": "h1", "title": "SQLi in search", "status": "open", "specialist": "sqli"}],
            "confirmed_findings": ["Reflected XSS"], "credentials": [{"secret": "never-shown"}]},
        "current_phase": "exploitation", "original_objective": "Assess app.example.test",
    }
    pristine = copy.deepcopy(snapshot)
    from app.services.agent import run_snapshot

    monkeypatch.setattr(run_snapshot, "load_run_snapshot", lambda org, sid: copy.deepcopy(snapshot))
    monkeypatch.setattr(side_questions, "_recent_actions",
                        lambda org, sid: {"run": {"status": "running"}, "actions": [
                            {"tool": "fireteam_dispatch", "event": "started"}]})
    operator_constraints.add_constraint(7, "s1", kind="deny", text="No /billing")
    saved = []
    monkeypatch.setattr(run_snapshot, "save_run_snapshot", lambda *a, **k: saved.append(a))
    prompts = []

    class FakeLLM:
        model_name = "cheap-model"

        async def ainvoke(self, messages):
            prompts.append(messages[-1].content)
            return SimpleNamespace(content="It is testing SQLi in search.")

    monkeypatch.setattr(side_questions, "_resolve_llm", lambda org: FakeLLM())
    steers_before = dict(run_control._steers)
    response = env.client.post("/agent/sessions/s1/side-questions",
                               json={"question": "What now?", "wait": True})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["answer"] == "It is testing SQLi in search." and body["model"] == "cheap-model"
    assert "SQLi in search" in prompts[0] and "No /billing" in prompts[0]
    assert "fireteam_dispatch" in prompts[0]
    assert "never-shown" not in prompts[0]
    # Read-only: no snapshot write, no steer queued, the source state unchanged.
    assert saved == [] and run_control._steers == steers_before
    assert snapshot == pristine
    history = env.client.get("/agent/sessions/s1/side-questions").json()["items"]
    assert [h["question"] for h in history] == ["What now?"]
    # The next question carries the earlier exchange.
    env.client.post("/agent/sessions/s1/side-questions", json={"question": "And then?", "wait": True})
    assert "Earlier side question: What now?" in prompts[1]


def test_side_question_model_failure_is_stored_not_raised(env, monkeypatch):
    from app.services.agent import run_snapshot

    monkeypatch.setattr(run_snapshot, "load_run_snapshot", lambda org, sid: {})
    monkeypatch.setattr(side_questions, "_recent_actions", lambda org, sid: {"run": None, "actions": []})

    def no_model(_org):
        raise RuntimeError("no provider")

    monkeypatch.setattr(side_questions, "_resolve_llm", no_model)
    body = env.client.post("/agent/sessions/s1/side-questions",
                           json={"question": "?", "wait": True}).json()
    assert body["status"] == "failed" and "unavailable" in body["answer"]


# ----------------------------------------------------------------- E14


def _brain():
    from app.services.agent.engagement_brain import EngagementBrain, Hypothesis

    return EngagementBrain(target="https://a.test", hypotheses=[Hypothesis(
        id="h1", title="SQL injection in search parameter q", assumption="a", test="t",
        pass_criteria="p", kill_criteria="k", specialist="sqli", target="https://a.test",
        parameter="q")])


def test_close_records_reason_and_gate_requires_it():
    from app.services.agent.engagement_brain import HypothesisGateError, update_hypothesis

    brain = _brain()
    with pytest.raises(HypothesisGateError):
        update_hypothesis(brain, "h1", status="killed", evidence="e", gate=True)
    hyp = update_hypothesis(brain, "h1", status="killed", evidence="e",
                            close_reason="parameter is cast to int server-side", gate=True)
    assert hyp.close_reason == "parameter is cast to int server-side" and hyp.closed_at
    # Internal callers without a reason still leave one on record.
    other = _brain()
    assert update_hypothesis(other, "h1", status="killed", evidence="no error on quote").close_reason \
        == "no error on quote"


def test_reopen_gate():
    from app.services.agent.engagement_brain import HypothesisGateError, update_hypothesis
    from app.services.agent.penetration_task_graph import sync_graph_from_brain

    brain = _brain()
    update_hypothesis(brain, "h1", status="killed", evidence="e", close_reason="cast to integer")
    sync_graph_from_brain(brain)
    assert brain.task_graph["nodes"]["h1"]["status"] == "killed"
    with pytest.raises(HypothesisGateError):
        update_hypothesis(brain, "h1", status="open", gate=True)
    hyp = update_hypothesis(brain, "h1", status="open", gate=True,
                            new_evidence="500 error with a quote on /v2/search",
                            reopen_reason="v2 endpoint does not cast the input")
    assert hyp.reopen_count == 1 and hyp.close_reason == "" and "v2" in hyp.reopen_evidence
    graph = sync_graph_from_brain(brain)
    assert graph.nodes["h1"].status in ("ready", "pending")


def test_adding_a_closed_variant_needs_new_evidence():
    from app.services.agent.engagement_brain import Hypothesis, add_hypothesis_checked, update_hypothesis

    brain = _brain()
    update_hypothesis(brain, "h1", status="killed", evidence="e", close_reason="cast to integer")

    def variant(hid="h2", **kw):
        return Hypothesis(id=hid, title=kw.get("title", "SQL injection in the search parameter q"),
                          assumption="a", test="t", pass_criteria="p", kill_criteria="k",
                          specialist="sqli", target="https://a.test/", parameter=kw.get("parameter", "q"))

    refused = add_hypothesis_checked(brain, variant(), gate=True)
    assert refused["closed_variant"] == "h1" and "new_evidence" in refused["error"]
    assert len(brain.hypotheses) == 1
    ok = add_hypothesis_checked(brain, variant(), gate=True, new_evidence="quote -> 500 on v2",
                                reopen_reason="new endpoint version")
    assert ok["closed_variant"] == "h1" and ok["added"].reopen_reason == "new endpoint version"
    # A different parameter is not a variant.
    fresh = add_hypothesis_checked(brain, variant("h3", parameter="sort"), gate=True)
    assert fresh["closed_variant"] == ""
    # Gate off: allowed, still linked to the closed card.
    loose = add_hypothesis_checked(_closed(), variant("h4"), gate=False)
    assert loose["closed_variant"] == "h1"


def _closed():
    from app.services.agent.engagement_brain import update_hypothesis

    brain = _brain()
    update_hypothesis(brain, "h1", status="killed", evidence="e", close_reason="cast to integer")
    return brain


@pytest.mark.asyncio
async def test_update_hypothesis_tool_enforces_gate_when_flag_on(monkeypatch):
    import json

    from app.core.config import settings
    from app.services.agent.tools import ASMToolsManager

    monkeypatch.setattr(settings, "AGENT_HYPOTHESIS_REOPEN_GATE", True)
    manager = ASMToolsManager()
    manager._engagement_brain = _closed().to_dict()
    out = json.loads(await manager.update_hypothesis("h1", "open"))
    assert "new_evidence" in out["error"]
    out = json.loads(await manager.update_hypothesis(
        "h1", "open", new_evidence="500 with quote on v2", reopen_reason="v2 does not cast"))
    assert out["updated"]["reopen_count"] == 1


def test_commander_prompt_carries_the_constraints_block(monkeypatch):
    import asyncio
    from unittest.mock import AsyncMock

    from app.core.config import settings
    from app.services.agent import orchestrator, recon_workers, tester_loop

    block = operator_constraints.format_block(
        [{"id": 1, "kind": "deny", "text": "Never call /billing", "origin": "human", "active": True}])
    asked = []

    async def fake_block(org_id, session_id):
        asked.append((org_id, session_id))
        return block

    async def no_recon(*_args, **_kwargs):
        return []

    class ModelCalled(Exception):
        pass

    def resolve_llm(*_args, **_kwargs):
        raise ModelCalled

    prompts = []
    real_render = orchestrator.render_system_prompt_parts

    def capture(**kwargs):
        prompts.append(kwargs.get("knowledge_context", ""))
        return real_render(**kwargs)

    monkeypatch.setattr(operator_constraints, "constraints_block_async", fake_block)
    monkeypatch.setattr(settings, "AGENT_STEERING_MODE", "advisory")
    monkeypatch.setattr(recon_workers, "drain_completed", no_recon)
    monkeypatch.setattr(tester_loop, "forced_next_step", lambda _s: None)
    monkeypatch.setattr(orchestrator, "render_system_prompt_parts", capture)
    orch = orchestrator.AgentOrchestrator()
    orch._emit_status = AsyncMock()
    orch._resolve_llm = resolve_llm
    state = {
        "user_id": "7", "session_id": "p5-cmd", "organization_id": 7, "mode": "agent",
        "current_iteration": 3, "current_phase": "exploitation", "execution_trace": [],
        "target_info": {"primary_target": "https://app.example.com"},
        "capability_map": {"target": "https://app.example.com"},
        "original_objective": "Assess https://app.example.com",
    }
    with pytest.raises(ModelCalled):
        asyncio.run(orch._think_node(state))
    assert (7, "p5-cmd") in asked
    assert operator_constraints.BLOCK_BEGIN in prompts[-1] and "Never call /billing" in prompts[-1]
