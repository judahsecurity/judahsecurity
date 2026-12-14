"""G3: outcome card skill misses (P8 skill events) and the pilot goals decision."""

from app.db.database import Base
from app.models.agent_skill_library import AgentSkillEvent
from tests import test_run_objects as _run_objects

_client = _run_objects._client
env = _run_objects.env  # shared fixture


def test_outcome_reports_skill_misses_for_the_session(env, monkeypatch):
    Base.metadata.create_all(env.factory.kw["bind"], tables=[AgentSkillEvent.__table__])
    with env.factory() as db:
        for agent in ("commander", "idor", "commander"):
            db.add(AgentSkillEvent(organization_id=7, session_id="sess-a", agent=agent,
                                   skill_name="graphql-batching", category="skill", kind="miss"))
        db.add(AgentSkillEvent(organization_id=7, session_id="sess-a", agent="commander",
                               skill_name="web_ssrf_cloud", category="methodology", kind="miss"))
        db.add(AgentSkillEvent(organization_id=7, session_id="sess-a", agent="commander",
                               skill_name="idor", category="skill", kind="load", source="bundled"))
        db.add(AgentSkillEvent(organization_id=7, session_id="sess-b", agent="commander",
                               skill_name="other-run", category="skill", kind="miss"))
        db.add(AgentSkillEvent(organization_id=8, session_id="sess-a", agent="commander",
                               skill_name="other-org", category="skill", kind="miss"))
        db.commit()
    client = _client(env, monkeypatch)
    misses = client.get("/agent/sessions/sess-a/outcome").json()["skill_misses"]
    assert misses["total"] == 4 and misses["distinct"] == 2
    top = misses["items"][0]
    assert top["name"] == "graphql-batching" and top["count"] == 3 and top["agents"] == ["commander", "idor"]
    assert {i["name"] for i in misses["items"]} == {"graphql-batching", "web_ssrf_cloud"}


def test_outcome_skill_misses_empty_and_unavailable(env, monkeypatch):
    client = _client(env, monkeypatch)
    # No agent_skill_events table in this database: the card still renders.
    assert client.get("/agent/sessions/sess-a/outcome").json()["skill_misses"] is None
    Base.metadata.create_all(env.factory.kw["bind"], tables=[AgentSkillEvent.__table__])
    assert client.get("/agent/sessions/sess-a/outcome").json()["skill_misses"] == {
        "total": 0, "distinct": 0, "items": []}


def test_pilot_runs_have_no_goal_tools():
    """Pilot goals are deliberately off (docs/parity/g3-functional.md): a pilot cannot
    prove or cite goals, so an open-goal completion gate could never be satisfied."""
    from app.services.agent.pilot_policy import PILOT_ALLOWED_TOOLS

    assert not {"prove_goal", "fireteam_dispatch"} & set(PILOT_ALLOWED_TOOLS)
