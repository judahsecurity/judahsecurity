"""Inbound chat bridge: text filter, allowlists, commands, one-time approval buttons."""

import time
from datetime import datetime
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.db.database import Base
from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger
from app.models.asset import Asset, AssetType
from app.models.chat_bridge import ChatApprovalMessage, ChatBridgeChat, ChatBridgeConfig
from app.models.organization import Organization
from app.models.vulnerability import Severity, Vulnerability
from app.services import chat_bridge as cb
from app.services.agent.confirmation_service import ConfirmationStore

PRIVATE = "4242"   # private chat: chat id == user id
GROUP = "-100777"
MEMBER = "555"
STRANGER = "999"


class FakeApi:
    def __init__(self):
        self.sent, self.edits, self.answers = [], [], []
        self._mid = 100

    def send_message(self, chat_id, text, reply_markup=None):
        self._mid += 1
        self.sent.append({"chat_id": chat_id, "text": text, "markup": reply_markup, "message_id": self._mid})
        return {"message_id": self._mid}

    def edit_message_text(self, chat_id, message_id, text):
        self.edits.append((chat_id, message_id, text))

    def answer_callback_query(self, callback_id, text):
        self.answers.append(text)


class Clock:
    def __init__(self):
        self.now = time.time()

    def __call__(self):
        return self.now


@pytest.fixture(autouse=True)
def _no_audit(monkeypatch):
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda *a, **k: None)


@pytest.fixture
def env():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, Asset.__table__, Vulnerability.__table__, AgentRunLedger.__table__,
        AgentActionReceipt.__table__, ChatBridgeConfig.__table__, ChatBridgeChat.__table__,
        ChatApprovalMessage.__table__])
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add_all([Organization(id=7, name="Acme"), Organization(id=8, name="Other")])
        db.add(Asset(id=1, organization_id=7, name="app", value="app.example.com", asset_type=AssetType.SUBDOMAIN))
        db.add(Asset(id=2, organization_id=8, name="o", value="o.example.com", asset_type=AssetType.SUBDOMAIN))
        db.add(AgentRunLedger(id="run-a", session_id="sess-aaaa1111", organization_id=7, user_id=1,
                              objective="Assess app.example.com password=hunter2", status="running"))
        db.add(AgentRunLedger(id="run-o", session_id="sess-other99", organization_id=8, user_id=2,
                              objective="other org", status="running"))
        db.add(Vulnerability(id=1, asset_id=1, title="SQL injection", severity=Severity.CRITICAL,
                             detected_by="agent", metadata_={"session_id": "sess-aaaa1111"}))
        db.add(Vulnerability(id=2, asset_id=2, title="Other org bug", severity=Severity.HIGH,
                             detected_by="agent", metadata_={"session_id": "sess-other99"}))
        # Stored settings: button presses re-read them and bind config_version (d3).
        db.add(ChatBridgeConfig(organization_id=7, kind="telegram", enabled=True,
                                allowed_chat_ids=[PRIVATE, GROUP], allowed_user_ids=[MEMBER],
                                config_version=1))
        db.add(ChatBridgeConfig(organization_id=8, kind="telegram", enabled=True,
                                allowed_chat_ids=["-200"], allowed_user_ids=[], config_version=1))
        db.commit()
    cfg = cb.BridgeConfig(organization_id=7, token="t", allowed_chats={PRIVATE, GROUP},
                          allowed_users={MEMBER})
    other = cb.BridgeConfig(organization_id=8, token="t", allowed_chats={"-200"}, allowed_users=set())
    store = ConfirmationStore(persist=False)
    api = FakeApi()
    clock = Clock()
    calls = SimpleNamespace(stopped=[], steered=[], running={"sess-aaaa1111"}, paused=[],
                            resumed=[], asked=[])

    def pause_run(org, sid, by):
        if sid not in calls.running:
            raise LookupError("the run is not running")
        calls.paused.append((org, sid, by))
        return {"state": "pausing"}

    def resume_run(org, sid, by):
        if not any(p[1] == sid for p in calls.paused):
            raise LookupError("the run is not paused")
        calls.resumed.append((org, sid, by))
        return {"state": "running", "resume_mode": "live"}

    def ask(org, sid, question):
        calls.asked.append((org, sid, question))
        return {"status": "answered",
                "answer": "It is testing /admin with password=hunter2.\n```\nGET /x\n```"}

    bridge = cb.Bridge([cfg, other], api, session_factory=factory, store=store, clock=clock,
                       stop_run=lambda sid: calls.stopped.append(sid) or True,
                       steer=lambda sid, text: calls.steered.append((sid, text)) or True,
                       running=lambda sid: sid in calls.running,
                       pause_run=pause_run, resume_run=resume_run, ask=ask)
    return SimpleNamespace(bridge=bridge, api=api, store=store, clock=clock, factory=factory,
                           calls=calls, cfg=cfg)


def msg(env, chat, user, text, chat_type=None, age=0):
    return {"chat": {"id": int(chat), "type": chat_type or ("private" if chat == user else "supergroup")},
            "from": {"id": int(user)}, "text": text, "date": int(env.clock.now - age)}


def last(env):
    return env.api.sent[-1]["text"]


# -- outbound filter --------------------------------------------------------

def test_filter_drops_code_and_masks_secrets():
    text = ("Found it.\n```http\nGET /admin HTTP/1.1\nAuthorization: Bearer abc.def\n```\n"
            "Login with password=hunter2 and token: 'zzzz1234' at https://bob:s3cr3t@app.example.com/\n"
            "Header: Authorization: Basic dXNlcjpwYXNz\n"
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlMTIz key AKIAABCDEFGHIJKLMNOP\n"
            "    indented code line\n"
            "~~~\nunclosed fence with sk_live_ABCDEFGHIJKLMNOP")
    out = cb.filter_text(text, extra_secrets=["app.example.com"])
    assert "GET /admin" not in out and "[code omitted]" in out
    for leaked in ("hunter2", "zzzz1234", "s3cr3t", "dXNlcjpwYXNz", "eyJhbGciOiJIUzI1NiJ9",
                   "AKIAABCDEFGHIJKLMNOP", "indented code", "sk_live", "app.example.com"):
        assert leaked not in out, leaked
    assert cb.filter_text("a" * 5000).endswith("…") and len(cb.filter_text("a" * 5000)) == 1500


# -- access control ---------------------------------------------------------

def test_authorize_rules(env):
    cfg = env.cfg
    assert cb.authorize(cfg, PRIVATE, "private", PRIVATE)[0]
    assert cb.authorize(cfg, GROUP, "supergroup", MEMBER)[0]
    ok, why = cb.authorize(cfg, GROUP, "supergroup", STRANGER)
    assert not ok and STRANGER in why
    ok, why = cb.authorize(cfg, "-1", "group", MEMBER)
    assert not ok and "-1" in why


def test_unlisted_chat_refused_once_and_stale_messages_dropped(env):
    env.bridge.handle_message(msg(env, "31337", "31337", "/runs"))
    env.bridge.handle_message(msg(env, "31337", "31337", "/runs"))
    assert len(env.api.sent) == 1 and "31337" in last(env)
    env.bridge.handle_message(msg(env, PRIVATE, PRIVATE, "/whoami", age=600))
    assert len(env.api.sent) == 1
    env.bridge.handle_message(msg(env, GROUP, STRANGER, "/runs"))
    assert "not allowed" in last(env) and STRANGER in last(env)


# -- commands ---------------------------------------------------------------

def test_commands_are_tenant_scoped(env):
    env.bridge.handle_message(msg(env, PRIVATE, PRIVATE, "/whoami"))
    assert f"Chat ID: {PRIVATE}" in last(env)
    env.bridge.handle_message(msg(env, PRIVATE, PRIVATE, "/runs"))
    assert "sess-aaa" in last(env) and "sess-oth" not in last(env)
    assert "hunter2" not in last(env)  # objectives hidden unless share_text
    env.bridge.handle_message(msg(env, PRIVATE, PRIVATE, "/run sess-other99"))
    assert "No such run" in last(env)
    env.bridge.handle_message(msg(env, PRIVATE, PRIVATE, "/run sess-aaa"))
    assert last(env).startswith("Selected.")
    env.bridge.handle_message(msg(env, PRIVATE, PRIVATE, "/findings"))
    assert "SQL injection" in last(env) and "Other org" not in last(env)
    env.bridge.handle_message(msg(env, PRIVATE, PRIVATE, "focus on the admin API"))
    assert env.calls.steered == [("sess-aaaa1111", "focus on the admin API")]
    env.bridge.handle_message(msg(env, PRIVATE, PRIVATE, "/stop"))
    assert env.calls.stopped == ["sess-aaaa1111"]
    env.calls.running.clear()
    env.bridge.handle_message(msg(env, PRIVATE, PRIVATE, "more"))
    assert "not running" in last(env) and len(env.calls.steered) == 1
    env.bridge.handle_message(msg(env, PRIVATE, PRIVATE, "/stop sess-other99"))
    assert env.calls.stopped == ["sess-aaaa1111"]


# -- approvals --------------------------------------------------------------

def pending(env, session="sess-aaaa1111", org=7, timeout=300):
    return env.store.create(tool_name="execute_sqlmap", tool_args={"args": "-u https://app.example.com/?id=1"},
                            organization_id=org, session_id=session, timeout_seconds=timeout)


def select(env, chat):
    with env.factory() as db:
        db.add(ChatBridgeChat(organization_id=7, chat_id=chat, selected_session_id="sess-aaaa1111"))
        db.commit()


def press(env, sent, action="a", chat=None, user=None, message_id=None, nonce=None):
    data = sent["markup"]["inline_keyboard"][0][0 if action == "a" else 1]["callback_data"]
    if nonce is not None:
        data = f"{action}:{nonce}"
    chat = chat or sent["chat_id"]
    user = user or (PRIVATE if chat == PRIVATE else MEMBER)
    return env.bridge.handle_callback({
        "id": "cb1", "data": data, "from": {"id": int(user)},
        "message": {"message_id": message_id or sent["message_id"], "text": sent["text"],
                    "chat": {"id": int(chat), "type": "private" if chat == PRIVATE else "supergroup"}}})


def test_approval_buttons_decide_once_as_human(env):
    select(env, PRIVATE)
    pc = pending(env)
    pending(env, session="other-session")  # not selected by any chat
    assert env.bridge.announce_pending() == 1
    assert env.bridge.announce_pending() == 0  # one message per approval and chat
    sent = env.api.sent[-1]
    nonce = sent["markup"]["inline_keyboard"][0][0]["callback_data"][2:]
    with env.factory() as db:
        row = db.query(ChatApprovalMessage).one()
        assert row.nonce_hash == cb.nonce_hash(nonce) and nonce not in row.nonce_hash
    outcome = press(env, sent, "a")
    assert outcome.startswith("Allowed by telegram:")
    decided = env.store.get(pc.token)
    assert (decided.status, decided.decided_by, decided.decided_by_kind) == (
        "approved", f"telegram:{PRIVATE}", "human")
    assert env.api.edits and "Allowed" in env.api.edits[-1][2]
    # A second press (or a replay of the deny button) cannot act again.
    assert "expired or was already used" in press(env, sent, "d")
    assert env.store.get(pc.token).status == "approved"


def test_approval_button_expires(env):
    select(env, PRIVATE)
    pc = pending(env, timeout=3600)
    env.bridge.announce_pending()
    sent = env.api.sent[-1]
    with env.factory() as db:
        row = db.query(ChatApprovalMessage).one()
        # Capped at 30 minutes even though the approval lasts an hour.
        assert (row.expires_at - datetime.utcfromtimestamp(env.clock.now)).total_seconds() <= cb.APPROVAL_MAX_SECONDS
    env.clock.now += cb.APPROVAL_MAX_SECONDS + 1
    assert "expired" in press(env, sent, "a")
    assert env.store.get(pc.token).status == "pending"
    assert env.bridge.sweep() == 1
    assert "Expired" in env.api.edits[-1][2]


def test_approval_press_enforces_allowlist_chat_and_message(env):
    select(env, GROUP)
    pc = pending(env)
    env.bridge.announce_pending()
    sent = env.api.sent[-1]
    assert sent["chat_id"] == GROUP
    assert STRANGER in press(env, sent, "a", user=STRANGER)  # not an allowed user
    assert "expired or was already used" in press(env, sent, "a", message_id=sent["message_id"] + 50)
    assert "expired or was already used" in press(env, sent, "a", nonce="A" * 22)
    assert env.store.get(pc.token).status == "pending"
    # The right person on the right message still can.
    assert press(env, sent, "d").startswith("Denied by telegram:")
    assert env.store.get(pc.token).status == "denied"


def test_group_without_allowed_users_gets_no_buttons_and_sweep_closes_decided(env):
    env.cfg.allowed_users.clear()
    select(env, GROUP)
    pending(env)
    assert env.bridge.announce_pending() == 0
    env.cfg.allowed_users.add(MEMBER)
    select(env, PRIVATE)
    pc = pending(env)
    env.bridge.announce_pending()
    env.store.decide(pc.token, False, decided_by="alice@example.test", kind="human")
    assert env.bridge.sweep() >= 1
    assert any("Denied by alice@example.test" in e[2] for e in env.api.edits)


def test_press_cannot_decide_another_orgs_approval(env):
    select(env, PRIVATE)
    pc = pending(env)
    env.bridge.announce_pending()
    sent = env.api.sent[-1]
    # Same token, but the approval now claims another org: refused at decide time.
    env.store.get(pc.token).organization_id = 8
    assert press(env, sent, "a") == "Already decided in Prowl or expired."
    assert env.store.get(pc.token).status == "pending"
