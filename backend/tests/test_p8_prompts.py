"""Prompt editor (P33): overrides per role, preview, reset, rendering."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, require_admin
from app.api.routes import agent_prompts
from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.project_settings import ProjectSettings
from app.services.agent import prompt_overrides as po
from app.services.agent.prompts import render_system_prompt_parts

CONTEXT = dict(current_phase="informational", available_tools="TOOLS", iteration=1,
               max_iterations=10, objective="obj", objective_history_summary="", execution_trace="",
               todo_list="", target_info="{}", capability_map="", engagement_brain="",
               session_notes="", knowledge_context="", qa_history="", tool_recommendations="",
               pilot_web_only=False)


def test_commander_override_replace_and_append():
    default_static, _, _ = render_system_prompt_parts(mode="assist", **CONTEXT)
    static, tools, dynamic = render_system_prompt_parts(
        mode="assist", role_override={"mode": "replace", "text": "ORG RULES phase={current_phase} {json}"},
        **CONTEXT)
    assert static.startswith("ORG RULES phase=informational {json}")
    # Code-owned proof guidance and the per-step state stay.
    assert "ORG RULES" in static and len(static) < len(default_static)
    assert tools.endswith("TOOLS") and dynamic
    appended, _, _ = render_system_prompt_parts(
        mode="assist", role_override={"mode": "append", "text": "Be brief."}, **CONTEXT)
    assert appended.startswith(default_static.split("\n", 1)[0]) and "Be brief." in appended
    pilot = render_system_prompt_parts(mode="pilot", role_override={"mode": "replace", "text": "ORGX"},
                                       **CONTEXT)
    assert "ORGX" not in pilot[2]


def test_specialist_role_prompt(monkeypatch):
    from app.services.agent.fireteam_service import get_specialist

    profile = get_specialist("api_authz")
    monkeypatch.setattr(po, "load_overrides", lambda org: {
        "api_authz": {"mode": "append", "text": "Use tenant {target} only."}} if org == 7 else {})
    text = po.specialist_role_prompt(profile, 7, {"target": "app.test"})
    assert text.startswith(profile.system_prompt_suffix.strip()[:40]) and "Use tenant app.test only." in text
    assert po.specialist_role_prompt(profile, 8) == profile.system_prompt_suffix.strip()


def test_legacy_string_override_means_replace():
    out = po.overrides_from_config({"custom_system_prompts": {"commander": "hi", "x": ""}})
    assert list(out) == ["commander"] and out["commander"]["mode"] == "replace"


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (Organization, ProjectSettings):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    import app.services.platform_audit as platform_audit
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    user = SimpleNamespace(id=1, email="admin@example.test", organization_id=7, is_superuser=False)
    app = FastAPI()
    app.include_router(agent_prompts.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_admin] = lambda: user
    return SimpleNamespace(client=TestClient(app), user=user, audits=audits, factory=factory)


def test_routes_override_preview_reset(env):
    roles = env.client.get("/agent/prompts").json()["roles"]
    assert roles[0]["role"] == "commander" and any(r["role"] == "api_authz" for r in roles)
    detail = env.client.get("/agent/prompts/api_authz").json()
    assert detail["default"] and detail["override"] is None

    assert env.client.put("/agent/prompts/api_authz", json={"mode": "sideways", "text": "x"}).status_code == 422
    assert env.client.put("/agent/prompts/api_authz", json={"mode": "append", "text": "  "}).status_code == 422
    assert env.client.put("/agent/prompts/nobody", json={"mode": "append", "text": "x"}).status_code == 404
    resp = env.client.put("/agent/prompts/api_authz",
                          json={"mode": "append", "text": "Only test {target}."})
    assert resp.status_code == 200
    detail = env.client.get("/agent/prompts/api_authz").json()
    assert detail["override"]["mode"] == "append"
    assert "Only test app.example.com." in detail["effective"]

    preview = env.client.post("/agent/prompts/preview", json={
        "role": "commander", "mode": "replace", "text": "Phase {current_phase}; {unknown} kept",
        "variables": {"current_phase": "exploitation"}}).json()
    assert preview["effective"] == "Phase exploitation; {unknown} kept"

    # Another org does not see it.
    env.user.organization_id = 8
    assert env.client.get("/agent/prompts/api_authz").json()["override"] is None
    env.user.organization_id = 7
    assert env.client.delete("/agent/prompts/api_authz").status_code == 204
    assert env.client.get("/agent/prompts/api_authz").json()["override"] is None
    actions = [a for a, _ in env.audits]
    assert actions == ["agent.prompt.override", "agent.prompt.reset"]
    with env.factory() as db:
        assert ProjectSettings.get_config(db, 7, "agent")["custom_system_prompts"] == {}
