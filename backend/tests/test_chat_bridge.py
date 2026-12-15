"""Two-way chat bridge: allowlists, linked users, permissions, commands, transports."""

import hashlib
import hmac
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import DAVID_MODELS
from app.models.project_settings import MODULE_NOTIFICATIONS, ProjectSettings
from app.models.user import User, UserRole
from app.services import chat_bridge as CB
from app.services.agent.confirmation_service import ConfirmationStore
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S

CHAT = "telegram:-1001"


@pytest.fixture
def db(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in [*DAVID_MODELS, ProjectSettings, User]:
        model.__table__.create(engine)
    s = sessionmaker(bind=engine)()
    for uid, role, org in ((1, UserRole.ADMIN, 1), (2, UserRole.ANALYST, 1), (3, UserRole.VIEWER, 1),
                           (4, UserRole.ADMIN, 2)):
        s.add(User(id=uid, email=f"u{uid}@example.com", username=f"u{uid}", hashed_password="x",
                   role=role, organization_id=org, is_active=True))
    s.commit()
    users, why = CB.normalize_bridge_users(s, 1, "telegram:11 u1@example.com\ntelegram:22 u2@example.com\n"
                                                 "telegram:33 u3@example.com\nslack:U0ADMIN1 u1@example.com")
    assert not why
    ProjectSettings.set_config(s, 1, MODULE_NOTIFICATIONS, {
        "bridge_enabled": True, "bridge_chats": [CHAT, "slack:C0CHAN01"], "bridge_users": users})
    s.commit()
    store = ConfirmationStore()
    monkeypatch.setattr("app.services.agent.confirmation_service._STORE", store)
    audits = []
    monkeypatch.setattr("app.services.platform_audit.record", lambda action, **kw: audits.append((action, kw)))
    s.info["store"], s.info["audits"] = store, audits
    yield s
    s.close()


def say(db, text, user="11", chat="-1001", transport="telegram", sent_at=None):
    return CB.handle(db, CB.Update(transport=transport, chat_id=chat, user_id=user, text=text,
                                   sent_at=sent_at))


def _run(db, user_id=2, session="sess-2"):
    run = gs.create_run(db, session_id=session, organization_id=1, user_id=user_id, objective="https://app.example.com")
    gs.add_node(db, run.id, kind=S.KIND_GOAL, vuln_class="ssti", payload={"statement": "Prove SSTI"})
    return run


def test_unknown_chat_and_unlinked_user_are_refused(db):
    assert "telegram:-999 under Settings" in say(db, "/runs", chat="-999")
    assert "link telegram:77" in say(db, "/runs", user="77")
    assert "Judah bridge commands" in say(db, "/help")
    assert say(db, "/runs", sent_at=time.time() - 3600) is None  # stale: ignored
    assert say(db, "hello everyone", chat="-999") is None  # group chatter: silent
    assert "No active" in say(db, "runs", chat="C0CHAN01", user="U0ADMIN1", transport="slack")


def test_chat_claimed_by_two_orgs_serves_neither(db):
    ProjectSettings.set_config(db, 2, MODULE_NOTIFICATIONS, {"bridge_enabled": True, "bridge_chats": [CHAT]})
    db.commit()
    assert "not connected" in say(db, "/runs")


def test_bridge_users_must_belong_to_the_org(db):
    _, why = CB.normalize_bridge_users(db, 1, [{"chat_user": "telegram:44", "email": "u4@example.com"}])
    assert "no user" in why
    _, why = CB.normalize_bridge_users(db, 1, "telegram:abc u1@example.com")
    assert "not a chat user" in why


def test_runs_status_and_visibility(db):
    mine = _run(db, user_id=2)
    other = _run(db, user_id=1, session="sess-1")
    admin_view = say(db, "/runs", user="11")
    analyst_view = say(db, "/runs", user="22")
    assert CB._short(mine.id) in admin_view and CB._short(other.id) in admin_view
    assert CB._short(mine.id) in analyst_view and CB._short(other.id) not in analyst_view
    status = say(db, f"/status {CB._short(mine.id)}", user="22")
    assert "Goals met: 0/1" in status and "Verified findings: 0" in status
    assert "no run" in say(db, f"/status {CB._short(other.id)}", user="22")


def test_answer_a_question(db):
    run = _run(db)
    q = gs.add_node(db, run.id, kind=S.KIND_INTENT, state=S.INTENT_PAUSED,
                    payload={"summary": "login", "question": "Which account should I use?"})
    ref = CB._short(run.id)
    assert "no run" in say(db, f"/answer {ref} use alice", user="33")  # viewer: not their run
    reply = say(db, f"/answer {ref} use the alice test account", user="22")
    assert reply.startswith("Answer sent")
    node = gs.get_node(db, run.id, q.id)
    assert node.state == S.INTENT_OPEN and node.payload["operator_answer"] == "use the alice test account"
    assert "no question waiting" in say(db, f"/answer {ref} again", user="22")
    assert db.info["audits"][-1][0] == "chat_bridge.answer"
    assert db.info["audits"][-1][1]["detail"]["chat_user"] == "telegram:22"


def test_approvals_listing_and_decisions(db):
    run = _run(db)
    store = db.info["store"]
    pc = store.create("execute_sqlmap", {"url": "https://app.example.com/?id=1"}, 1, run.session_id)
    store.create("execute_nmap", {"target": "x"}, 1, "not-a-david-session")
    store.create("execute_nmap", {}, 2, "other-org")
    listing = say(db, "/approvals", user="22")
    assert "execute_sqlmap" in listing and "app.example.com" not in listing  # no tool arguments
    assert "execute_nmap" not in listing  # analyst: only their own runs' calls
    assert "execute_nmap" in say(db, "/approvals", user="11")  # admin sees non-David calls of the org
    assert "role can't" in say(db, "/approve 1", user="33")
    assert say(db, "/approve 1 looks fine", user="22").startswith("Approved: execute_sqlmap")
    assert pc.status == "approved" and pc.decided_by == "u2@example.com (chat)"
    assert "No approvals waiting" in say(db, "/approvals", user="22")
    assert "No such approval" in say(db, "/deny 1", user="22")


def test_pause_and_stop(db):
    run = _run(db)
    ref = CB._short(run.id)
    assert "no run" in say(db, f"/stop {ref}", user="33")
    assert say(db, f"/pause {ref}", user="22").startswith("Done")
    db.refresh(run)
    assert run.status == "paused"
    assert say(db, f"/stop {ref}", user="11").startswith("Done")
    db.refresh(run)
    assert run.status == "stopped"


@pytest.fixture
def client(db, monkeypatch):
    from app.api.routes import chat_bridge as routes
    from app.core.config import settings
    from app.db.database import get_db

    monkeypatch.setattr(settings, "TELEGRAM_WEBHOOK_SECRET", "tg-secret-0123456789", raising=False)
    monkeypatch.setattr(settings, "SLACK_SIGNING_SECRET", "slack-secret", raising=False)
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_db] = lambda: db
    return TestClient(app)


def _tg(text, user=11):
    return {"update_id": 1, "message": {"message_id": 5, "date": int(time.time()), "text": text,
                                        "chat": {"id": -1001, "type": "group"},
                                        "from": {"id": user, "is_bot": False}}}


def test_telegram_webhook_requires_secret_and_replies_inline(client):
    assert client.post("/chat-bridge/telegram", json=_tg("/help")).status_code == 403
    bad = client.post("/chat-bridge/telegram", json=_tg("/help"),
                      headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"})
    assert bad.status_code == 403
    ok = client.post("/chat-bridge/telegram", json=_tg("/help"),
                     headers={"X-Telegram-Bot-Api-Secret-Token": "tg-secret-0123456789"})
    body = ok.json()
    assert body["method"] == "sendMessage" and body["chat_id"] == -1001 and "/runs" in body["text"]


def test_bridge_is_off_without_secrets(client, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "TELEGRAM_WEBHOOK_SECRET", "", raising=False)
    monkeypatch.setattr(settings, "SLACK_SIGNING_SECRET", "", raising=False)
    assert client.post("/chat-bridge/telegram", json=_tg("/help")).status_code == 404
    assert client.post("/chat-bridge/slack/command", content=b"x").status_code == 404


def _slack(body: bytes, ts=None, secret="slack-secret"):
    ts = str(int(ts if ts is not None else time.time()))
    sig = "v0=" + hmac.new(secret.encode(), b"v0:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()
    return {"X-Slack-Request-Timestamp": ts, "X-Slack-Signature": sig,
            "Content-Type": "application/x-www-form-urlencoded"}


def test_slack_command_signature(client):
    body = b"team_id=T1&channel_id=C0CHAN01&user_id=U0ADMIN1&command=%2Fjudah&text=runs"
    ok = client.post("/chat-bridge/slack/command", content=body, headers=_slack(body))
    assert ok.status_code == 200 and ok.json()["text"] == "No active David runs."
    assert ok.json()["response_type"] == "ephemeral"
    assert client.post("/chat-bridge/slack/command", content=body,
                       headers=_slack(body, secret="nope")).status_code == 403
    assert client.post("/chat-bridge/slack/command", content=body,
                       headers=_slack(body, ts=time.time() - 3600)).status_code == 403
    tampered = body.replace(b"text=runs", b"text=stop")
    assert client.post("/chat-bridge/slack/command", content=tampered, headers=_slack(body)).status_code == 403
