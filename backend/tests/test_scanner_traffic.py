"""CLI scanner traffic goes through a recording probe-egress session."""

import asyncio
import base64
import importlib.util
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from app.core.config import settings
from app.services.agent import scanner_traffic
from app.services.agent.scanner_traffic import ProxySession, apply_proxy

_EGRESS_PATH = Path(__file__).resolve().parents[1] / "probe_sandbox" / "egress.py"
_spec = importlib.util.spec_from_file_location("probe_egress_sessions", _EGRESS_PATH)
egress = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(egress)

SESSION = ProxySession(tool_name="execute_nuclei", session="sid", host="probe-egress",
                       port=3128, user="job", token="TOKEN123")


def _active(session):
    return scanner_traffic._ACTIVE.set(session)


# --- argument rewriting -------------------------------------------------------


@pytest.mark.parametrize("tool,command,expected_tail", [
    ("execute_nuclei", ["nuclei", "-u", "https://a"],
     ["-proxy", "http://job:TOKEN123@probe-egress:3128"]),
    ("execute_httpx", ["/opt/projectdiscovery/httpx", "-u", "https://a"],
     ["-http-proxy", "http://job:TOKEN123@probe-egress:3128"]),
    ("execute_ffuf", ["ffuf", "-u", "https://a/FUZZ", "-p", "0.1"],
     ["-x", "http://job:TOKEN123@probe-egress:3128"]),
    ("execute_feroxbuster", ["feroxbuster", "-u", "https://a"],
     ["--proxy", "http://job:TOKEN123@probe-egress:3128", "-k"]),
    ("execute_sqlmap", ["sqlmap", "-u", "https://a/?id=1", "--batch"],
     ["--proxy", "http://probe-egress:3128", "--proxy-cred", "job:TOKEN123"]),
    ("execute_wpscan", ["wpscan", "--url", "https://a"],
     ["--proxy", "http://probe-egress:3128", "--proxy-auth", "job:TOKEN123",
      "--disable-tls-checks"]),
])
def test_each_scanner_gets_its_proxy_flag(tool, command, expected_tail):
    token = _active(ProxySession(**{**SESSION.__dict__, "tool_name": tool}))
    try:
        out = apply_proxy(command)
    finally:
        scanner_traffic._ACTIVE.reset(token)
    assert out[: len(command)] == command
    assert out[len(command):] == expected_tail


def test_model_proxy_flags_are_dropped():
    token = _active(SESSION)
    try:
        out = apply_proxy(["nuclei", "-u", "https://a", "-proxy", "http://evil:8080",
                           "-p=http://evil2:1", "--proxy", "http://evil3:1"])
    finally:
        scanner_traffic._ACTIVE.reset(token)
    assert not any("evil" in part for part in out)
    assert out.count("-proxy") == 1


def test_sqlmap_tor_and_ignore_proxy_are_dropped():
    token = _active(ProxySession(**{**SESSION.__dict__, "tool_name": "execute_sqlmap"}))
    try:
        out = apply_proxy(["sqlmap", "-u", "https://a", "--tor", "--ignore-proxy",
                           "--proxy-cred=x:y", "--batch"])
    finally:
        scanner_traffic._ACTIVE.reset(token)
    assert "--tor" not in out and "--ignore-proxy" not in out and "--proxy-cred=x:y" not in out
    assert "--batch" in out


def test_other_binaries_and_no_session_are_unchanged():
    assert apply_proxy(["nuclei", "-u", "https://a"]) == ["nuclei", "-u", "https://a"]
    token = _active(SESSION)
    try:
        assert apply_proxy(["nuclei-helper", "-x"]) == ["nuclei-helper", "-x"]
        assert apply_proxy([]) == []
    finally:
        scanner_traffic._ACTIVE.reset(token)


def test_existing_insecure_flag_is_not_duplicated():
    token = _active(ProxySession(**{**SESSION.__dict__, "tool_name": "execute_feroxbuster"}))
    try:
        out = apply_proxy(["feroxbuster", "-k", "-u", "https://a"])
    finally:
        scanner_traffic._ACTIVE.reset(token)
    assert out.count("-k") == 1


# --- run_recorded -------------------------------------------------------------


@pytest.fixture
def record_mode(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SCANNER_TRAFFIC", "record", raising=False)
    monkeypatch.setattr("app.services.agent.assessment_scope.allowed_hosts",
                        lambda manager: {"app.example.com"})


def test_off_mode_runs_the_call_directly(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SCANNER_TRAFFIC", "off", raising=False)

    async def call():
        return {"success": True}

    result, recording = asyncio.run(scanner_traffic.run_recorded(None, "execute_nuclei", call))
    assert result == {"success": True} and recording is None


def test_unproxied_tools_are_untouched(record_mode):
    async def call():
        return {"success": True}

    result, recording = asyncio.run(scanner_traffic.run_recorded(None, "execute_naabu", call))
    assert recording is None


def test_relay_failure_runs_unproxied_and_says_why(record_mode, monkeypatch):
    async def boom(path, payload, timeout=20.0):
        raise RuntimeError("relay down")

    monkeypatch.setattr(scanner_traffic, "_post", boom)
    seen = {}

    async def call():
        seen["cmd"] = apply_proxy(["nuclei", "-u", "https://a"])
        return {"success": True}

    result, recording = asyncio.run(scanner_traffic.run_recorded(None, "execute_nuclei", call))
    assert seen["cmd"] == ["nuclei", "-u", "https://a"]
    assert recording == {"recorded": False, "reason": "relay down"}


def test_session_wraps_the_call_and_returns_the_recording(record_mode, monkeypatch):
    posts = []

    async def fake_post(path, payload, timeout=20.0):
        posts.append((path, payload))
        if path == "/session":
            return {"session": "s1", "proxy_host": "probe-egress", "proxy_port": 3128,
                    "proxy_user": "job", "proxy_token": "SECRETTOK"}
        return {"exchanges": [{"request": {"url": "https://app.example.com/"}}],
                "exchanges_dropped": 1, "requests_sent": 5, "refused": 2}

    monkeypatch.setattr(scanner_traffic, "_post", fake_post)
    seen = {}

    async def call():
        seen["cmd"] = apply_proxy(["nuclei", "-u", "https://app.example.com"])
        return {"success": True, "output": "[INF] Using proxy http://job:SECRETTOK@probe-egress"}

    result, recording = asyncio.run(scanner_traffic.run_recorded(None, "execute_nuclei", call))
    assert "http://job:SECRETTOK@probe-egress:3128" in seen["cmd"]
    assert "SECRETTOK" not in json.dumps(result)
    assert posts[0][1]["allowed_hosts"] == ["app.example.com"]
    assert posts[1] == ("/session/close", {"session": "s1"})
    assert recording["recorded"] is True and recording["requests_sent"] == 5
    assert recording["exchanges_dropped"] == 1 and recording["refused"] == 2
    # the session is not active after the call
    assert apply_proxy(["nuclei"]) == ["nuclei"]


def test_store_scanner_recording_makes_evidence():
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager.__new__(ASMToolsManager)
    summary = manager._store_scanner_recording("execute_nuclei", {
        "recorded": True, "requests_sent": 1, "exchanges_dropped": 0, "refused": 0,
        "exchanges": [{
            "request": {"method": "GET", "url": "https://app.example.com/.git/config",
                        "headers": {}, "body": "", "length": 0},
            "response": {"status": 200, "url": "https://app.example.com/.git/config",
                         "headers": {}, "body": "[core]", "length": 6},
        }],
    })
    assert summary["exchanges"] == 1 and len(summary["evidence_ids"]) == 1
    record = evidence_store(manager).records[summary["evidence_ids"][0]]
    assert record["kind"] == "http_exchange" and record["test_type"] == "execute_nuclei"
    assert record["payload"]["source"] == "execute_nuclei"
    assert manager._store_scanner_recording("execute_nuclei", {
        "recorded": False, "reason": "relay down"}) == {"recorded": False, "reason": "relay down"}


# --- probe-egress sessions ------------------------------------------------------


@pytest.fixture
def session_proxy(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    seen = []

    class Target(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen.append(dict(self.headers))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), egress.ProxyHandler)
    for server in (target, proxy):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    yield proxy.server_address[1], target.server_address[1], seen
    with egress._jobs_lock:
        egress._jobs.clear()
        egress._sessions.clear()
    target.shutdown()
    proxy.shutdown()


def _get(proxy_port, target_port, token, path="/"):
    auth = base64.b64encode(f"job:{token}".encode()).decode()
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    sock.sendall((f"GET http://127.0.0.1:{target_port}{path} HTTP/1.1\r\n"
                  f"Host: 127.0.0.1:{target_port}\r\nProxy-Authorization: Basic {auth}\r\n"
                  "Connection: close\r\n\r\n").encode())
    data = b""
    while chunk := sock.recv(4096):
        data += chunk
    sock.close()
    return int(data.split(b" ", 2)[1])


def test_session_records_and_closes(session_proxy):
    proxy_port, target_port, seen = session_proxy
    opened = egress.open_session({"allowed_hosts": ["127.0.0.1"], "ttl_sec": 60})
    assert opened["proxy_user"] == "job" and "BEGIN CERTIFICATE" in opened["ca_pem"]
    assert _get(proxy_port, target_port, opened["proxy_token"], "/a") == 200
    result = egress.close_session(opened["session"])
    assert result["requests_sent"] == 1 and len(result["exchanges"]) == 1
    assert result["exchanges"][0]["request"]["url"].endswith("/a")
    # closed: the credential no longer works, and a second close finds nothing
    assert _get(proxy_port, target_port, opened["proxy_token"]) == 407
    assert egress.close_session(opened["session"]) is None


def test_proxy_credential_never_reaches_the_target_or_the_record(session_proxy):
    proxy_port, target_port, seen = session_proxy
    opened = egress.open_session({"allowed_hosts": ["127.0.0.1"]})
    assert _get(proxy_port, target_port, opened["proxy_token"]) == 200
    assert not any(k.lower() == "proxy-authorization" for k in seen[0])
    result = egress.close_session(opened["session"])
    headers = result["exchanges"][0]["request"]["headers"]
    assert not any(k.lower() == "proxy-authorization" for k in headers)
    assert opened["proxy_token"] not in json.dumps(result)


def test_expired_session_is_refused_and_reaped(session_proxy):
    proxy_port, target_port, _seen = session_proxy
    opened = egress.open_session({"allowed_hosts": ["127.0.0.1"], "ttl_sec": 10})
    token = egress._sessions[opened["session"]]
    egress._jobs[token]["expires_at"] = time.time() - 1
    assert _get(proxy_port, target_port, opened["proxy_token"]) == 407
    egress._reap_sessions(now=time.time() + 120)
    assert opened["session"] not in egress._sessions


def test_session_out_of_scope_is_refused_and_counted(session_proxy):
    proxy_port, target_port, _seen = session_proxy
    opened = egress.open_session({"allowed_hosts": ["app.example.com"]})
    assert _get(proxy_port, target_port, opened["proxy_token"]) == 403
    result = egress.close_session(opened["session"])
    assert result["refused"] == 1 and result["requests_sent"] == 0


def test_session_caps_are_larger_than_a_sandbox_job():
    opened = egress.open_session({"allowed_hosts": ["a.example"]})
    job = egress._jobs[egress._sessions[opened["session"]]]
    assert job["max_log"] == egress.MAX_REQUESTS_PER_SESSION > egress.MAX_REQUESTS_PER_JOB
    assert job["max_recorded"] == egress.MAX_RECORDED_PER_SESSION
    egress.close_session(opened["session"])
    with pytest.raises(ValueError):
        egress.open_session({"allowed_hosts": []})


def test_session_count_is_bounded(monkeypatch):
    monkeypatch.setattr(egress, "MAX_SESSIONS", 1)
    first = egress.open_session({"allowed_hosts": ["a.example"]})
    try:
        with pytest.raises(OverflowError):
            egress.open_session({"allowed_hosts": ["a.example"]})
    finally:
        egress.close_session(first["session"])
