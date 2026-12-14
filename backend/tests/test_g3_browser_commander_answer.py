"""G3: a hand-back note answers the commander's paused ask_user about the browser hold."""

import asyncio

from app.core.config import settings
from app.services.agent import shared_browser as sb
from tests.test_shared_browser_takeover import CAPTCHA_HTML, NAV, SPEC, _session, env, user  # noqa: F401


def _captcha(s):
    async def chain(context, page, spec, actions, *, configure_scope, listen, interrupted):
        page.html = CAPTCHA_HTML
        page.url = "https://app.example.test/login"
        return {"success": True, "output": "navigated"}
    return sb.run_agent_call(s, SPEC, NAV, chain)


def _fake_resume(monkeypatch, delivered, ok=True):
    import app.api.routes.agent as agent_routes

    async def resume(session_id, organization_id, answer, *, by=""):
        delivered.append((session_id, organization_id, answer, by))
        return ok

    monkeypatch.setattr(agent_routes, "resume_answer_in_background", resume)


def test_note_answers_paused_commander_question(env, monkeypatch):  # noqa: F811
    delivered = []
    _fake_resume(monkeypatch, delivered)

    async def run():
        s, _ = await _session()
        await _captcha(s)
        hold = sb.note_commander_question("sess-1", "q1", "Please solve the CAPTCHA")
        assert hold and hold["challenge"]["kind"] == "captcha"
        alice = user(1)
        await sb.take_over("sess-1", 7, alice)
        view = await sb.hand_back("sess-1", 7, alice, note="solved, logged in as alice")
        assert view["answered_commander"] is True
        assert sb.commander_question("sess-1") is None
    asyncio.run(run())
    (sid, org, answer, by) = delivered[0]
    assert sid == "sess-1" and org == 7 and "solved, logged in as alice" in answer and by
    audit = [kw for action, kw in env.audits if action == "agent.browser_handback"][-1]
    assert audit["detail"]["answered_commander"] is True


def test_no_note_or_no_hold_leaves_commander_waiting(env, monkeypatch):  # noqa: F811
    delivered = []
    _fake_resume(monkeypatch, delivered)

    async def run():
        s, _ = await _session()
        # Asked with no challenge and no operator hold: not a browser question.
        assert sb.note_commander_question("sess-1", "q0", "Which tenant?") is None
        await _captcha(s)
        sb.note_commander_question("sess-1", "q1", "Please solve the CAPTCHA")
        alice = user(1)
        await sb.take_over("sess-1", 7, alice)
        view = await sb.hand_back("sess-1", 7, alice)  # no note
        assert view["answered_commander"] is False
        assert sb.commander_question("sess-1") is not None  # still waiting for a person
        sb.clear_commander_question("sess-1")
    asyncio.run(run())
    assert delivered == []


def test_flag_off_never_marks_questions(env, monkeypatch):  # noqa: F811
    async def run():
        s, _ = await _session()
        await _captcha(s)
        monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", False, raising=False)
        assert sb.note_commander_question("sess-1", "q1", "Solve it") is None
        assert sb.commander_question("sess-1") is None
    asyncio.run(run())


def test_resume_refused_while_a_run_is_in_flight(monkeypatch):
    import app.api.routes.agent as agent_routes
    from app.services.agent import run_control

    monkeypatch.setattr(run_control, "has_running_task", lambda sid: True)
    assert asyncio.run(agent_routes.resume_answer_in_background("sess-x", 7, "note")) is False


def test_resume_runs_as_session_owner_in_its_org(monkeypatch, tmp_path):
    from types import SimpleNamespace

    import app.api.routes.agent as agent_routes
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.db.database import Base
    from app.models.agent_conversation import AgentConversation

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[AgentConversation.__table__])
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(AgentConversation(session_id="sess-q", user_id=5, organization_id=7, messages=[]))
        db.commit()
    monkeypatch.setattr(agent_routes, "SessionLocal", factory)
    saved, resumed = [], []
    monkeypatch.setattr(agent_routes, "_save_conversation",
                        lambda db, sid, uid, org, role, content, *a, **k: saved.append((sid, uid, org, role, content)))

    class Orch:
        async def resume_after_answer(self, **kw):
            resumed.append(kw)
            return SimpleNamespace(answer="continuing")

    async def get_orch():
        return Orch()

    monkeypatch.setattr(agent_routes, "get_agent_orchestrator", get_orch)

    async def run():
        assert await agent_routes.resume_answer_in_background("sess-q", 8, "x") is False  # other org
        assert await agent_routes.resume_answer_in_background("nope", 7, "x") is False
        assert await agent_routes.resume_answer_in_background("sess-q", 7, "done", by="u1@x") is True
        await asyncio.gather(*list(agent_routes._background_answers))
    asyncio.run(run())
    assert resumed[0]["user_id"] == "5" and resumed[0]["organization_id"] == 7 and resumed[0]["answer"] == "done"
    assert saved[0][:4] == ("sess-q", 5, 7, "user") and "u1@x" in saved[0][4]
    assert saved[-1][3] == "agent"
