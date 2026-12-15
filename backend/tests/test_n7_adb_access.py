"""T57: ADB endpoint registry, agent tool planning, gate wiring and ledger audit."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.agent_adb import AgentAdbEndpoint
from app.models.user import UserRole
from app.services.agent import adb_access, egress_ledger
from app.services.agent.adb_access import CallRefused, EndpointRefused, validate_endpoint

ORG = 31
DNS = {"lab.example": ["192.168.7.9"], "meta.example": ["169.254.169.254"],
       "loop.example": ["127.0.0.1"]}


def _resolver(host):
    if host in DNS:
        return DNS[host]
    raise OSError("no such host")


# --- validation --------------------------------------------------------------

@pytest.mark.parametrize("host,why", [
    ("169.254.169.254", "metadata"), ("fd00:ec2::254", "metadata"), ("100.100.100.200", "metadata"),
    ("metadata.google.internal", "metadata"), ("meta.example", "metadata"),
    ("127.0.0.1", "loopback"), ("::1", "loopback"), ("loop.example", "loopback"),
    ("localhost", "loopback"), ("169.254.3.3", "link-local"), ("fe80::1", "link-local"),
    ("0.0.0.0", "this-network"), ("0.1.2.3", "this-network"), ("224.0.0.1", "multicast"),
    ("240.0.0.1", "reserved"), ("nx.example", "does not resolve"), ("10.0.0.0/8", "one host"),
    ("*.example", "one host"),
])
def test_endpoint_refusals(host, why):
    with pytest.raises(EndpointRefused, match=why):
        validate_endpoint(name="lab", host=host, serials=["emulator-5554"], resolver=_resolver)


def test_private_endpoints_are_accepted_and_loopback_needs_a_lab_reason():
    ok = validate_endpoint(name="lab", host="lab.example", serials=["emulator-5554"], resolver=_resolver)
    assert ok["resolved"] == ["192.168.7.9"] and ok["port"] == 5037
    dev = validate_endpoint(name="pixel", host="10.0.0.8", mode="device", resolver=_resolver)
    assert dev["port"] == 5555 and dev["serials"] == []
    with pytest.raises(EndpointRefused, match="reason"):
        validate_endpoint(name="emu", host="127.0.0.1", serials=["e"], lab_loopback=True)
    lab = validate_endpoint(name="emu", host="127.0.0.1", serials=["e"], lab_loopback=True,
                            reason="emulator on the egress host")
    assert lab["lab_loopback"] is True
    # metadata stays refused even for a lab
    with pytest.raises(EndpointRefused, match="metadata"):
        validate_endpoint(name="x", host="169.254.169.254", serials=["e"], lab_loopback=True, reason="lab")
    for bad in ({"serials": []}, {"serials": ["a b"]}, {"mode": "usb"}, {"port": 70000},
                {"push_prefixes": ["/data/../"]}, {"forward_ports": [0]}):
        kwargs = {"name": "x", "host": "10.0.0.8", "serials": ["e"], **bad}
        with pytest.raises(EndpointRefused):
            validate_endpoint(**kwargs)


# --- planning and gate view --------------------------------------------------

ENDPOINT = {"id": 4, "name": "lab", "host": "10.0.0.8", "port": 5037, "mode": "server",
            "serials": ["emulator-5554"], "allow_install": False, "forward_ports": [],
            "push_prefixes": None, "lab_loopback": False, "reason": ""}


def test_plan_shell_pins_the_gated_command():
    planned = adb_access.plan({"op": "shell", "command": "pm list packages -3"}, ENDPOINT)
    assert planned["serial"] == "emulator-5554"  # the endpoint's only serial
    assert planned["policy"]["commands"] == ["pm list packages -3"]
    assert planned["command_line"] == "adb -s emulator-5554 shell 'pm list packages -3'"
    assert planned["policy"]["allow_install"] is False
    name, view = adb_access.gate_view("adb", {"op": "shell", "command": " pm list packages -3 ",
                                              "endpoint": "lab", "_confirm_token": "t"})
    assert name == "adb_shell" and view["command"] == "pm list packages -3"
    assert view["_confirm_token"] == "t"


def test_plan_logcat_matches_the_gate_view():
    planned = adb_access.plan({"op": "logcat", "command": "-s ActivityManager"}, ENDPOINT)
    _, view = adb_access.gate_view("adb", {"op": "logcat", "command": "-s ActivityManager"})
    assert planned["policy"]["commands"] == [view["command"]] == ["logcat -d -s ActivityManager"]
    for bad in ("-c", "-f /sdcard/x", "-G 16M", "; reboot"):
        with pytest.raises(CallRefused):
            adb_access.plan({"op": "logcat", "command": bad}, ENDPOINT)


@pytest.mark.parametrize("args,why", [
    ({"op": "shell"}, "required"),
    ({"op": "shell", "command": "a\nb"}, "one line"),
    ({"op": "shell", "command": "id", "serial": "other"}, "not registered"),
    ({"op": "install", "path": "app.apk"}, "does not allow"),
    ({"op": "push", "path": "../etc/passwd", "remote": "/data/local/tmp/x"}, "workspace"),
    ({"op": "pull", "path": "relative"}, "absolute"),
    ({"op": "reboot"}, "op must be"),
])
def test_plan_refusals(args, why):
    with pytest.raises(CallRefused, match=why):
        adb_access.plan(args, ENDPOINT)


def test_install_only_where_allowed_and_gated_as_install():
    planned = adb_access.plan({"op": "install", "path": "build/app.apk"}, dict(ENDPOINT, allow_install=True))
    assert planned["policy"]["allow_install"] is True and planned["approved"] == []
    assert adb_access.gate_view("adb", {"op": "install", "path": "build/app.apk"})[0] == "adb_install"
    assert adb_access.gate_view("adb", {"op": "devices"})[0] == "adb"


# --- executor wiring: the existing gate sees the device command --------------

@pytest.mark.asyncio
async def test_executor_gates_adb_as_the_device_command(monkeypatch):
    import app.services.agent.confirmation_service as confirmation
    from app.services.agent.tools import ASMToolsManager, current_organization_id, current_session_id

    seen = []

    async def deny(name, args, org, session):
        seen.append((name, dict(args), org, session))
        return {"decision": "deny", "reason": "operator rule: no package listing"}

    monkeypatch.setattr(confirmation, "gate", deny)
    org = current_organization_id.set(ORG)
    sess = current_session_id.set("n7-adb-gate")
    try:
        manager = ASMToolsManager()
        result = await manager._execute_impl("adb", {"endpoint": "lab", "op": "shell",
                                                     "command": "pm list packages"})
    finally:
        current_session_id.reset(sess)
        current_organization_id.reset(org)
    assert seen and seen[0][0] == "adb_shell" and seen[0][1]["command"] == "pm list packages"
    assert result["error"] == "policy_denied"


# --- run: relay result -> egress ledger --------------------------------------

@pytest.mark.asyncio
async def test_run_sends_the_policy_and_audits_decisions(monkeypatch):
    from app.services.agent import custom_probe

    egress_ledger.reset()
    monkeypatch.setattr(adb_access, "enabled", lambda: True)
    monkeypatch.setattr(adb_access, "find_for_org", lambda org, ref: dict(ENDPOINT) if org == ORG else None)
    sent = []

    async def relay(job, hosts, timeout):
        sent.append(job)
        return {"ok": True, "exit_code": 0, "stdout": "package:com.example\n",
                "adb": {"decisions": [
                    {"decision": "allow_adb", "kind": "transport", "request": "host:transport:emulator-5554",
                     "serial": "emulator-5554"},
                    {"decision": "deny_adb", "kind": "shell", "request": "shell:id",
                     "reason": "command was not approved through the interception gate"}]}}

    monkeypatch.setattr(custom_probe, "_post_to_relay", relay)
    result = await adb_access.run({"endpoint": "lab", "op": "shell", "command": "pm list packages"},
                                  organization_id=ORG, session_id="n7-run")
    job = sent[0]
    assert job["adb"]["endpoint"] == "10.0.0.8:5037" and job["adb"]["commands"] == ["pm list packages"]
    assert job["command"].startswith("adb -s emulator-5554 shell")
    assert result["error"] == "adb_denied" and result["success"] is False
    decisions = egress_ledger.adb_decisions("n7-run")
    assert {d["decision"] for d in decisions} == {"allow_adb", "deny_adb"}
    snap = egress_ledger.snapshot("n7-run")
    assert snap["adb"] and any(d["reason"].startswith("deny_adb") for d in snap["denials"])
    # another org cannot use the endpoint
    other = await adb_access.run({"endpoint": "lab", "op": "devices"}, organization_id=ORG + 1,
                                 session_id="n7-run")
    assert other["error"] == "adb_endpoint_unknown"


@pytest.mark.asyncio
async def test_run_refusal_before_sending_is_recorded(monkeypatch):
    from app.services.agent import custom_probe

    egress_ledger.reset()
    monkeypatch.setattr(adb_access, "enabled", lambda: True)
    monkeypatch.setattr(adb_access, "find_for_org", lambda org, ref: dict(ENDPOINT))

    async def relay(*_a, **_k):  # pragma: no cover - must not be called
        raise AssertionError("sent")

    monkeypatch.setattr(custom_probe, "_post_to_relay", relay)
    result = await adb_access.run({"endpoint": "lab", "op": "shell", "command": "id", "serial": "x"},
                                  organization_id=ORG, session_id="n7-refuse")
    assert result["error"] == "adb_refused"
    assert egress_ledger.adb_decisions("n7-refuse")[0]["decision"] == "deny_adb"


@pytest.mark.asyncio
async def test_run_is_off_without_the_flag():
    result = await adb_access.run({"endpoint": "lab", "op": "devices"}, organization_id=ORG,
                                  session_id="n7-off")
    assert result["error"] == "adb_disabled"


# --- routes -----------------------------------------------------------------

@pytest.fixture
def world(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    AgentAdbEndpoint.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    audits = []
    from app.services import platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    monkeypatch.setattr(adb_access, "_resolve", _resolver)
    return SimpleNamespace(factory=factory, audits=audits)


def _client(world, role=UserRole.ADMIN, org=ORG):
    from app.api.deps import get_current_active_user, get_current_user
    from app.api.routes import agent_adb
    from app.db.database import get_db

    app = FastAPI()
    app.include_router(agent_adb.router)

    def test_db():
        with world.factory() as db:
            yield db

    user = SimpleNamespace(id=3, organization_id=org, role=role, is_superuser=False,
                           email="admin@example.com", username="admin")
    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_current_active_user] = lambda: user
    return TestClient(app)


def test_routes_register_update_delete_with_audit(world):
    client = _client(world)
    refused = client.post("/agent/adb/endpoints", json={"name": "meta", "host": "169.254.169.254",
                                                        "serials": ["e"]})
    assert refused.status_code == 422 and "metadata" in refused.json()["detail"]
    assert world.audits[-1][0] == "agent.adb_endpoint.refused"
    assert world.audits[-1][1]["outcome"] == "denied"
    made = client.post("/agent/adb/endpoints", json={"name": "lab", "host": "lab.example",
                                                     "serials": ["emulator-5554"]})
    assert made.status_code == 201, made.text
    body = made.json()
    assert body["resolved"] == ["192.168.7.9"] and body["allow_install"] is False
    assert world.audits[-1][0] == "agent.adb_endpoint.create"
    assert client.post("/agent/adb/endpoints", json={"name": "lab", "host": "10.0.0.9",
                                                     "serials": ["e"]}).status_code == 422
    updated = client.put(f"/agent/adb/endpoints/{body['id']}",
                         json={"name": "lab", "host": "lab.example", "serials": ["emulator-5554"],
                               "allow_install": True})
    assert updated.status_code == 200 and updated.json()["allow_install"] is True
    assert world.audits[-1][1]["detail"]["changed"]["allow_install"] == {"from": False, "to": True}
    listed = client.get("/agent/adb/endpoints").json()
    assert [e["name"] for e in listed["endpoints"]] == ["lab"] and listed["enabled"] is False
    # another org sees nothing and cannot change it
    other = _client(world, org=ORG + 1)
    assert other.get("/agent/adb/endpoints").json()["endpoints"] == []
    assert other.delete(f"/agent/adb/endpoints/{body['id']}").status_code == 404
    assert client.post("/agent/adb/endpoints/validate",
                       json={"name": "x", "host": "127.0.0.1", "serials": ["e"]}).json()["ok"] is False
    assert client.delete(f"/agent/adb/endpoints/{body['id']}").status_code == 204
    assert world.audits[-1][0] == "agent.adb_endpoint.delete"


def test_routes_need_admin_to_change(world):
    viewer = _client(world, role=UserRole.VIEWER)
    assert viewer.get("/agent/adb/endpoints").status_code == 200
    assert viewer.post("/agent/adb/endpoints", json={"name": "lab", "host": "10.0.0.8",
                                                     "serials": ["e"]}).status_code == 403


def test_relay_result_passes_adb_decisions_through():
    import inspect

    from app.services.agent import custom_probe

    assert '"adb": result["adb"]' in inspect.getsource(custom_probe._post_to_relay_once)


def test_tool_hidden_unless_enabled():
    from app.services.agent import device_re_tools

    assert "adb" not in device_re_tools.tool_names()
    assert asyncio.iscoroutinefunction(device_re_tools.DeviceReTools.adb)
