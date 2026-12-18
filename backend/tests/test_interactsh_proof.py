"""Interactsh is the OOB collaborator — poll proof, not Canarytokens."""

from __future__ import annotations

import asyncio
import json
import time

from app.models.project_settings import default_nuclei_config
from app.services.agent.independent_verify import FindingCandidate, verifier_mission
from app.services.agent.interactsh_proof import (
    has_interactsh_proof,
    has_ssrf_proof,
    is_oob_finding,
    mailbox_for_domain,
)
from app.services.agent.methodology_catalog import methodologies_from_capability_map


def test_nuclei_interactsh_on_by_default():
    assert default_nuclei_config()["interactsh"] is True


def test_mailbox_and_finding_vs_foothold():
    assert mailbox_for_domain("abc123.oast.fun") == "aegis@abc123.oast.fun"
    foothold = "Webhook URL-fetch exists on /api/v1/actions/execute (possible SSRF)"
    assert is_oob_finding(foothold)
    assert not has_ssrf_proof(foothold)
    assert not has_interactsh_proof("canarytokens.org nest DNS token fired")
    poll = (
        "SSRF via requestUrl. execute_interactsh poll xyz "
        'new_interactions=1 "protocol": "dns" payload_domain=abc.oast.fun'
    )
    assert has_interactsh_proof(poll)
    assert has_ssrf_proof(poll)
    internal = (
        "Grafana datasource proxy SSRF returned prometheus /api/v1/targets "
        "internal body without Interactsh"
    )
    assert is_oob_finding(internal)
    assert has_ssrf_proof(internal)


def test_deborah_mission_forces_interactsh_poll():
    cand = FindingCandidate(
        id="ssrf1",
        title="Unauthenticated SSRF via Appsmith actions/execute",
        description="Server fetches requestUrl",
        evidence="webhook url-fetch 200",
        target="https://appsmith.example.com",
        nonce="ab",
    )
    mission = verifier_mission(cand)
    assert "execute_interactsh" in mission
    assert "payload_url" in mission
    assert "Canarytokens" in mission or "canarytokens" in mission.lower()
    other = FindingCandidate(
        id="xyz",
        title="IDOR on /api/users",
        target="https://app.example.com",
        nonce="aa",
    )
    other_mission = verifier_mission(other)
    assert "payload_url" not in other_mission


def test_ssrf_methodology_names_interactsh_register_poll():
    cmap = {
        "target": "https://appsmith.example.com",
        "pages_visited": ["https://appsmith.example.com/"],
        "param_rich_paths": ["https://appsmith.example.com/api/v1/actions/execute?url="],
        "api_samples": [{"url": "/api/v1/actions/execute", "method": "POST"}],
        "api_endpoints": [],
        "forms": [],
        "js_files": [],
    }
    methods = methodologies_from_capability_map(cmap)
    ssrf = next(m for m in methods if m.id == "ssrf_url_fetch")
    assert "execute_interactsh" in ssrf.test
    assert "poll" in ssrf.test.lower()
    assert "canarytokens" in ssrf.test.lower()


def test_ensure_session_reuses_live_payload_domain():
    from app.services import interactsh_service as ish

    class _Alive:
        def poll(self):
            return None

    sid = "reuse1"
    session = ish._Session(
        sid=sid,
        proc=_Alive(),
        output_file="/tmp/interactsh_reuse_test.jsonl",
        payload_domain="xyz.oast.fun",
    )
    ish._SESSIONS[sid] = session
    try:
        first = ish.ensure_session()
        assert first["success"] is True
        assert first["reused"] is True
        assert first["session_id"] == sid
        assert first["payload_domain"] == "xyz.oast.fun"
        assert first["payload_url"] == "https://xyz.oast.fun"
        assert first["payload_email"] == "aegis@xyz.oast.fun"
        assert "Canarytokens" in first["next"]
        second = ish.ensure_session()
        assert second["session_id"] == sid
    finally:
        ish._SESSIONS.pop(sid, None)


def test_health_reports_configured_binary(monkeypatch, tmp_path):
    from app.services import interactsh_service as ish

    binary = tmp_path / "interactsh-client"
    binary.write_text("placeholder")
    binary.chmod(0o755)
    monkeypatch.setenv("AEGIS_INTERACTSH_CLIENT_BIN", str(binary))

    class _Result:
        returncode = 0
        stdout = "interactsh-client v1.3.1"
        stderr = ""

    monkeypatch.setattr(ish.subprocess, "run", lambda *args, **kwargs: _Result())
    result = ish.health()
    assert result["success"] is True
    assert result["binary"] == str(binary)
    assert "v1.3.1" in result["version_output"]


def test_persisted_interactsh_session_recovers_after_worker_restart(monkeypatch, tmp_path):
    from app.services import interactsh_service as ish

    class _Alive:
        def __init__(self):
            self.stdout = []

        def poll(self):
            return None

        def terminate(self):
            return None

        def wait(self, timeout=None):
            return 0

    sid = "abc123def456"
    monkeypatch.setenv("AEGIS_INTERACTSH_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(ish, "_binary", lambda: "/usr/local/bin/interactsh-client")
    monkeypatch.setattr(ish.subprocess, "Popen", lambda *args, **kwargs: _Alive())
    (tmp_path / f"{sid}.session").write_text("saved-session")
    (tmp_path / f"{sid}.jsonl").write_text("")
    (tmp_path / f"{sid}.metadata.json").write_text(
        json.dumps(
            {
                "sid": sid,
                "payload_domain": "abc123def456.oast.fun",
                "created_at": time.time() - 5,
                "last_used": time.time(),
                "read_offset": 0,
            }
        )
    )
    ish._SESSIONS.clear()
    try:
        result = ish.recover_sessions()
        assert result == {"success": True, "recovered": 1}
        assert ish.list_sessions()["sessions"][0]["payload_domain"] == "abc123def456.oast.fun"
    finally:
        ish._SESSIONS.clear()


def test_mcp_health_passes_availability_and_censor_gates(monkeypatch):
    from app.services import interactsh_service as ish
    from app.services.mcp.server import MCPServer

    monkeypatch.setattr(ish, "_binary", lambda: "/project/.tools/bin/interactsh-client")
    monkeypatch.setattr(
        ish,
        "health",
        lambda: {"success": True, "installed": True, "version_output": "v1.3.1"},
    )
    server = MCPServer()
    assert server.tool_binary_available("execute_interactsh") is True
    result = asyncio.run(server.call_tool("execute_interactsh", {"args": "health"}))
    assert result["success"] is True
    assert '"installed": true' in result["output"]


def test_ensure_session_registers_when_empty(monkeypatch):
    from app.services import interactsh_service as ish

    ish._SESSIONS.clear()

    def fake_register(server=None, token=None, owner=None):
        return {
            "success": True,
            "session_id": "new1",
            "payload_domain": "abc.oast.fun",
            "reused": False,
        }

    monkeypatch.setattr(ish, "register", fake_register)
    out = ish.ensure_session()
    assert out["session_id"] == "new1"
    assert out["payload_domain"] == "abc.oast.fun"


def test_generate_payloads_auto_fills_interactsh_collaborator(monkeypatch):
    monkeypatch.setattr(
        "app.services.interactsh_service.ensure_session",
        lambda: {
            "success": True,
            "session_id": "sid1",
            "payload_domain": "abc.oast.fun",
            "payload_url": "https://abc.oast.fun",
            "payload_email": "aegis@abc.oast.fun",
        },
    )
    from app.services.agent.injection_payloads import generate_payloads

    out = generate_payloads("ssrf")
    blob = "\n".join(out["payloads"])
    assert "http://abc.oast.fun/" in blob
    assert "COLLABORATOR" not in blob
    assert out["collaborator_url"] == "abc.oast.fun"
    assert out["interactsh"]["session_id"] == "sid1"
    assert out["interactsh"]["next"] == "execute_interactsh poll sid1"


def test_generate_payloads_keeps_placeholder_when_oob_unavailable(monkeypatch):
    monkeypatch.setattr(
        "app.services.interactsh_service.ensure_session",
        lambda: {"success": False, "error": "interactsh-client not installed"},
    )
    from app.services.agent.injection_payloads import generate_payloads

    out = generate_payloads("ssrf")
    assert any("COLLABORATOR" in p for p in out["payloads"])
    assert "interactsh" not in out


def test_generate_payloads_supplied_collaborator_skips_provision(monkeypatch):
    def boom():
        raise AssertionError("must not provision when collaborator_url is set")

    monkeypatch.setattr("app.services.interactsh_service.ensure_session", boom)
    from app.services.agent.injection_payloads import generate_payloads

    out = generate_payloads("xxe", collaborator_url="planted.oast.fun")
    assert any("planted.oast.fun" in p for p in out["payloads"])
    assert "COLLABORATOR" not in "".join(out["payloads"])
    assert "interactsh" not in out
