"""sec3: server-issued session ids (POST /agent/sessions and /agent/ws/new)."""

from __future__ import annotations

import asyncio
import uuid

from app.models.user import UserRole
from tests.test_sec2_tenant_isolation import ORG_B, _client, _Socket, _user


def test_post_sessions_issues_a_fresh_uuid_for_analysts_only():
    from app.api.routes import agent as agent_routes

    client = _client(agent_routes.router, user=_user(UserRole.ANALYST))
    first, second = client.post("/agent/sessions"), client.post("/agent/sessions")
    assert first.status_code == 201
    ids = {first.json()["session_id"], second.json()["session_id"]}
    assert len(ids) == 2 and all(uuid.UUID(i).version == 4 for i in ids)
    viewer = _client(agent_routes.router, user=_user(UserRole.VIEWER))
    assert viewer.post("/agent/sessions").status_code == 403


def test_permission_map_covers_new_routes():
    from app.core.permissions import route_permission

    assert route_permission("POST", "/agent/sessions") == "agent.run"
    assert route_permission("POST", "/mcp/call") == "agent.active_testing"
    assert route_permission("POST", "/mcp/execute/execute_nuclei") == "agent.active_testing"


def test_websocket_new_gets_a_server_issued_id(monkeypatch):
    from app.api.routes import agent as agent_routes

    monkeypatch.setattr(agent_routes, "_authenticate_ws_token",
                        lambda _token: (_user(UserRole.VIEWER), ORG_B))
    socket = _Socket([{"type": "init", "token": "t"}])
    asyncio.run(agent_routes.agent_websocket(socket, "new"))
    connected = [m for m in socket.sent if m.get("type") == "connected"][0]
    assert connected["session_id"] != "new" and uuid.UUID(connected["session_id"]).version == 4
    # A client-chosen id is still used as given.
    socket = _Socket([{"type": "init", "token": "t"}])
    asyncio.run(agent_routes.agent_websocket(socket, "client-chosen-id"))
    assert [m for m in socket.sent if m.get("type") == "connected"][0]["session_id"] == "client-chosen-id"
