"""Operator rule: every request type is allowed, created records are logged, and
nothing is deleted without a person's approval."""

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.models.organization import Organization  # noqa: F401 - ledger FK metadata
from app.models.user import User  # noqa: F401 - ledger FK metadata
from app.models.agent_conversation import AgentConversation
from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage, AgentRunLedger
from app.services.agent import action_ledger, confirmation_service, write_ledger
from app.services.agent.assessment_scope import assert_method_allowed
from app.services.agent.tools import ASMToolsManager, current_organization_id, current_session_id
from probe_sandbox import egress


def _manager(scoped=True, allow=False, approved=()):
    return SimpleNamespace(_scoped_policy_applied=scoped, _scoped_allow_writes=allow,
                           _approved_delete_paths=set(approved))


# -- methods -------------------------------------------------------------------

@pytest.mark.parametrize("scoped,allow", [(True, True), (True, False), (False, False)])
def test_delete_always_needs_approval(scoped, allow):
    with pytest.raises(ValueError, match="needs operator approval"):
        assert_method_allowed(_manager(scoped, allow), "https://t.example/api/Users/7", "DELETE")
    assert_method_allowed(_manager(scoped, allow, {"/api/Users/7"}),
                          "https://t.example/api/Users/7", "DELETE")
    with pytest.raises(ValueError):  # approval is for the exact path only
        assert_method_allowed(_manager(scoped, allow, {"/api/Users/7"}),
                              "https://t.example/api/Users/8", "DELETE")


def test_writes_are_open_with_allow_writes_and_in_unscoped_runs():
    for method in ("POST", "PUT", "PATCH"):
        assert_method_allowed(_manager(True, True), "https://t.example/api/BasketItems/3", method)
        assert_method_allowed(_manager(False), "https://t.example/api/BasketItems/3", method)
        with pytest.raises(ValueError, match="operator-approved path"):
            assert_method_allowed(_manager(True, False), "https://t.example/api/BasketItems/3", method)


def test_policy_flag_and_setting(monkeypatch):
    manager = ASMToolsManager()
    monkeypatch.setattr(settings, "AGENT_ALLOW_WRITES", True, raising=False)
    manager.set_scoped_assessment_policy({})
    assert manager._scoped_allow_writes is True
    manager.set_scoped_assessment_policy({"allow_writes": False})
    assert manager._scoped_allow_writes is False
    policy = manager._probe_method_policy()
    assert policy.get("allow_writes") is not True
    manager.set_scoped_assessment_policy({"allow_writes": True})
    manager._approved_delete_paths = {"/api/Users/7"}
    policy = manager._probe_method_policy()
    assert policy["allow_writes"] is True and policy["approved_delete_paths"] == ["/api/Users/7"]


def test_sandbox_relay_enforces_the_same_rules():
    open_policy = egress.parse_method_policy({"allow_writes": True,
                                              "approved_delete_paths": ["/api/Users/7"]})
    assert egress.method_allowed(open_policy, "PUT", "/api/Addresss/1")[0]
    assert egress.method_allowed(open_policy, "PATCH", "/x")[0]
    assert egress.method_allowed(open_policy, "DELETE", "/api/Users/7")[0]
    ok, why = egress.method_allowed(open_policy, "DELETE", "/api/Users/8")
    assert not ok and "approval" in why
    # Raw TCP: allowed to non-web ports under allow_writes, never to web ports.
    assert egress.tcp_allowed(open_policy, 22)[0] and egress.tcp_allowed(open_policy, 6379)[0]
    assert not egress.tcp_allowed(open_policy, 443)[0]
    assert not egress.tcp_allowed(egress.parse_method_policy({}), 22)[0]
    assert egress.tcp_allowed(None, 443)[0]


def test_only_an_explicit_grant_opens_deletes():
    every = egress.parse_method_policy({"allow_writes": True, "allow_deletes": True})
    for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND"):
        assert egress.method_allowed(every, method, "/api/Users/8")[0], method
    for policy in ({"allow_writes": True}, {"allow_deletes": True},
                   {"allow_writes": True, "allow_deletes": "yes"}):
        assert not egress.method_allowed(egress.parse_method_policy(policy), "DELETE", "/x")[0]
    # Prowl never asks for it.
    manager = ASMToolsManager()
    manager.set_scoped_assessment_policy({"allow_writes": True})
    assert "allow_deletes" not in manager._probe_method_policy()


# -- delete approval -------------------------------------------------------------

def test_delete_request_always_reaches_a_human(monkeypatch):
    """No policy, autonomous mode or AI reviewer can grant a delete."""
    monkeypatch.setattr(confirmation_service, "_load_policy", lambda org: {
        "tool_confirmation_enabled": False, "agent_autonomous_auto_approve": True,
        "tool_confirmation_reviewer": "ai",
        "tool_confirmation_policy": {"request_delete_approval": "auto"}})
    token = confirmation_service._autonomous_mode.set(True)
    try:
        decision = asyncio.run(confirmation_service.gate(
            "request_delete_approval", {"url": "https://t.example/api/Users/7"}, 1, "s1"))
    finally:
        confirmation_service._autonomous_mode.reset(token)
    assert decision["decision"] == "confirm" and decision["ai_review"] is False


def test_delete_tool_refuses_without_a_recorded_human_approval():
    from app.services.agent.assessment_scope import register_scope

    manager = ASMToolsManager()
    register_scope(manager, "t.example")
    refused = asyncio.run(manager.request_delete_approval("https://t.example/api/Users/7", "cleanup"))
    assert refused["success"] is False and not manager._approved_delete_paths
    token = confirmation_service.human_approved_tool.set("request_delete_approval")
    try:
        ok = asyncio.run(manager.request_delete_approval("https://t.example/api/Users/7", "cleanup"))
    finally:
        confirmation_service.human_approved_tool.reset(token)
    assert ok["success"] and manager._approved_delete_paths == {"/api/Users/7"}


@pytest.mark.parametrize("approved", [True, False])
def test_inline_delete_approval(monkeypatch, approved):
    seen = []

    async def decide(token, timeout=None):
        seen.append(confirmation_service.get_store().get(token).tool_args)
        return approved

    monkeypatch.setattr(confirmation_service, "wait_for_decision", decide)
    manager = _manager(scoped=False)
    result = asyncio.run(write_ledger.ensure_delete_approved(
        manager, "https://t.example/api/Users/7?token=secret"))
    assert result is approved
    assert seen[0]["method"] == "DELETE" and "secret" not in json.dumps(seen[0])
    assert ("/api/Users/7" in manager._approved_delete_paths) is approved


# -- created records -------------------------------------------------------------

def test_created_ids_and_value_free_urls():
    assert write_ledger.created_ids('{"status":"success","data":{"id":21,"email":"x"}}') == ["id=21"]
    assert write_ledger.created_ids("", {"Location": "/api/Users/22?x=1"}) == ["location:/api/Users/22"]
    assert write_ledger.created_ids('[{"BasketId": 4}]') == ["BasketId=4"]
    assert write_ledger.value_free_url("https://t.example/rest/x?q=secret&id=1") == \
        "https://t.example/rest/x?id=…&q=…"


@pytest.fixture
def ledger(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (AgentRunLedger, AgentActionReceipt, AgentHypothesisCoverage, AgentConversation):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(action_ledger, "SessionLocal", factory)
    import app.db.database as database
    monkeypatch.setattr(database, "SessionLocal", factory)
    run_id = action_ledger.start_run(session_id="s-w", organization_id=3, user_id=4,
                                     objective="https://t.example", mode="agent", budget_seconds=600)
    token = action_ledger.active_run_id.set(run_id)
    yield run_id
    action_ledger.active_run_id.reset(token)


def test_writes_are_recorded_and_listed(ledger):
    assert write_ledger.record_write("GET", "https://t.example/a", 200) is None
    assert write_ledger.record_write("POST", "https://t.example/a", 401) is None
    row = write_ledger.record_write("POST", "https://t.example/api/Users?token=secret", 201,
                                    body='{"data":{"id":21}}', source="http_exchange",
                                    evidence_id="ev-1")
    assert row["ids"] == ["id=21"]
    write_ledger.record_exchanges([{
        "evidence_id": "ev-2",
        "request": {"method": "PUT", "url": "https://t.example/api/Addresss/3"},
        "response": {"status": 200, "body": '{"id":3}', "headers": {}},
    }], source="probe_sandbox")
    rows = write_ledger.list_created_records("s-w", 3)
    assert [r["detail"] for r in rows] == ["POST /api/Users -> 201; ids: id=21",
                                          "PUT /api/Addresss/3 -> 200; ids: id=3"]
    assert rows[0]["evidence_ids"] == ["ev-1"] and "secret" not in json.dumps(rows)

    manager = ASMToolsManager()
    tokens = [current_session_id.set("s-w"), current_organization_id.set(3)]
    try:
        listed = asyncio.run(manager.list_created_records())
    finally:
        current_organization_id.reset(tokens[1])
        current_session_id.reset(tokens[0])
    assert "2 records created" in listed["output"]


def test_httpx_client_writes_are_recorded(monkeypatch):
    """Any counted httpx client records its writes; the agent's own exchanges
    (marked) record theirs with the body instead."""
    from app.services.agent.assessment_proxy import assessment_httpx_options

    recorded = []
    monkeypatch.setattr(write_ledger, "record_write",
                        lambda *a, **kw: recorded.append((a, kw)) or {"ok": True})

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(201)
            self.send_header("Location", "/items/9")
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/items"

    async def send():
        async with httpx.AsyncClient(**assessment_httpx_options()) as client:
            await client.post(url, content=b"x")
            marked = client.build_request("POST", url, content=b"y")
            marked.extensions["prowl_write_recorded"] = True
            await client.send(marked)

    try:
        asyncio.run(send())
    finally:
        server.shutdown()
    assert len(recorded) == 1
    args, kwargs = recorded[0]
    assert args[0] == "POST" and args[2] == 201 and kwargs["source"] == "http_client"


# -- body replay and callbacks under the write rule ------------------------------

def test_replay_is_approved_for_any_path_when_writes_are_open():
    assert write_ledger.replay_approved(_manager(True, True), "/catalog/product/stock")
    # No scope policy: only explicitly approved paths (agent runs always apply one).
    assert not write_ledger.replay_approved(_manager(False), "/catalog/product/stock")
    closed = _manager(True, False)
    assert not write_ledger.replay_approved(closed, "/catalog/product/stock")
    closed._scoped_body_replay_paths = {"/catalog/product/stock"}
    assert write_ledger.replay_approved(closed, "/catalog/product/stock")


def test_first_pass_no_longer_blocks_post_inputs_when_writes_are_open(monkeypatch):
    """The first pass used to block every POST input ("POST replay path requires
    operator approval"), so the stock checker's XML body was never tested."""
    from app.services.agent import observed_input_batch as oib

    source = open(oib.__file__, encoding="utf-8").read()
    assert "approved_post_paths" not in source and "post_approved(" in source


def test_oob_callbacks_follow_the_operator_switch(monkeypatch):
    from app.services.agent.run_permissions import oob_callbacks_allowed

    monkeypatch.setattr(settings, "AGENT_ALLOW_OOB_CALLBACKS", False, raising=False)
    assert not oob_callbacks_allowed("Assess https://t.example")
    monkeypatch.setattr(settings, "AGENT_ALLOW_OOB_CALLBACKS", True, raising=False)
    assert oob_callbacks_allowed("Assess https://t.example")
    # The run's own words or policy can still refuse callbacks.
    assert not oob_callbacks_allowed("Assess https://t.example, no out-of-band callbacks")
    assert not oob_callbacks_allowed("Assess https://t.example", {"oob_callbacks_allowed": False})
