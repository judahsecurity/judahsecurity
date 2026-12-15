"""f8: the org's rewrite rules (T9) and signing hooks (T10) on sandbox traffic.

The probe sandbox's egress relay receives the full rule set and the hooks
with each job (``traffic_rules_core`` wire format, secrets sealed to the
relay token and the job id) and applies them, after its own scope,
never-list and method checks, to plain and TLS-intercepted HTTP and to
WebSocket upgrade requests. These tests start the relay's proxy against
small upstream servers on 127.0.0.1.
"""

import base64
import hashlib
import hmac
import importlib.util
import json
import logging
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from app.core.config import settings
from app.services.agent import rewrite_rules, traffic_rules_core, traffic_shaping
from app.services.agent import traffic_shaping_store as store
from app.services.agent.traffic_rules_core import CompiledHook, build_wire

ROOT = Path(__file__).resolve().parents[1]
_SANDBOX = ROOT / "probe_sandbox"
_spec = importlib.util.spec_from_file_location("probe_egress_f8_t", _SANDBOX / "egress.py")
egress = importlib.util.module_from_spec(_spec)
sys.modules["probe_egress_f8_t"] = egress
_spec.loader.exec_module(egress)

TOKEN = "relay-token-" + "f8" * 8
JOB = "job-f8-" + "0" * 12
SECRET = "hk-" + "q" * 22  # built at runtime: a fake key, never provider-shaped


# ---------------------------------------------------------------------------
# Shared files
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["traffic_rules_core.py", "safe_regex.py"])
def test_relay_copies_are_identical(name):
    platform = ROOT / "app" / "services" / "agent" / name
    assert platform.read_bytes() == (_SANDBOX / name).read_bytes(), (
        f"backend/probe_sandbox/{name} must be a byte copy of app/services/agent/{name}")


def test_relay_loads_the_evaluator_without_backend_code(tmp_path):
    """``python -I`` in the egress image: no ``app`` package on the path."""
    script = (
        "import importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('eg', {str(_SANDBOX / 'egress.py')!r})\n"
        "m = importlib.util.module_from_spec(spec); sys.modules['eg'] = m\n"
        "spec.loader.exec_module(m)\n"
        "assert 'app' not in sys.modules\n"
        "assert m.rules_core.safe_regex is sys.modules['prowl_safe_regex']\n"
        "rule = m.rules_core.validate_rule({'name': 'x', 'actions': [{'type': 'set_header',"
        " 'name': 'X-A', 'value': '1'}], 'match': {'path_regex': '^/a'}})\n"
        "print('ok', rule['phase'])\n")
    out = subprocess.run([sys.executable, "-I", "-c", script], cwd=tmp_path,
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "ok request"


def test_backend_wrappers_use_the_shared_evaluator():
    assert rewrite_rules.CompiledRule is traffic_rules_core.CompiledRule
    from app.services.agent import signing_hooks

    assert signing_hooks.run_steps is traffic_rules_core.run_steps


# ---------------------------------------------------------------------------
# Wire format
# ---------------------------------------------------------------------------


def _rule(rule_id, **data):
    clean = rewrite_rules.validate_rule({"name": f"r{rule_id}", "enabled": True, **data})
    return rewrite_rules.CompiledRule.from_dict(rule_id, clean)


def _hmac_hook(hook_id=11, fail_mode="closed", match=None, secret=SECRET):
    spec = traffic_rules_core.validate_spec({"steps": [
        {"type": "timestamp", "var": "ts", "format": "unix", "header": "X-Ts"},
        {"type": "hmac", "var": "sig", "algorithm": "sha256", "secret": "api_secret",
         "template": "{method}\n{path}\n{ts}\n{body_sha256}", "encoding": "hex",
         "header": "X-Signature"}]}, {"api_secret"})
    return CompiledHook(id=hook_id, version=3, name="sign", fail_mode=fail_mode, priority=0,
                        match=match or {}, spec=spec, secrets={"api_secret": secret})


def test_wire_round_trip_seals_secrets_to_token_and_job():
    sensitive = "tok-" + "z" * 18
    rules = [_rule(1, actions=[{"type": "set_header", "name": "X-Env", "value": "qa"}]),
             _rule(2, actions=[{"type": "set_header", "name": "X-Api", "value": sensitive,
                                "sensitive": True}])]
    wire = build_wire(rules, [_hmac_hook()], token=TOKEN, job_id=JOB,
                      fingerprint_key=b"k" * 32)
    text = json.dumps(wire)
    assert SECRET not in text and sensitive not in text and wire["version"] == 2
    parsed = egress.rules_core.parse_wire(json.loads(text), token=TOKEN, job_id=JOB)
    assert not parsed.errors
    assert [r.id for r in parsed.rules] == [1, 2]
    assert parsed.rules[1].actions[0]["value"] == sensitive
    assert parsed.hooks[0].secrets == {"api_secret": SECRET}
    assert set(parsed.secret_values) == {SECRET, sensitive}
    # Another job, or another relay token, cannot open the secrets.
    other = egress.rules_core.parse_wire(json.loads(text), token=TOKEN, job_id="job-other-1")
    assert other.hooks[0].secrets == {"api_secret": ""} and other.errors
    assert egress.rules_core.parse_wire(json.loads(text), token="nope", job_id=JOB).errors


def test_wire_is_size_capped_and_revalidated():
    big = [_rule(i, actions=[{"type": "set_header", "name": f"X-H{j}", "value": "v" * 4000}
                             for j in range(20)]) for i in range(5)]
    with pytest.raises(traffic_rules_core.WireTooLarge):
        build_wire(big, [], token=TOKEN, job_id=JOB)
    # The relay re-validates: a protected header, an unknown action and a
    # nested-quantifier-free but invalid regex are dropped and named.
    raw = {"version": 2, "hooks": [], "rules": [
        {"id": 1, "name": "host", "phase": "request",
         "actions": [{"type": "set_header", "name": "Host", "value": "169.254.169.254"}]},
        {"id": 2, "name": "url", "phase": "request",
         "actions": [{"type": "set_host", "value": "http://169.254.169.254/"}]},
        {"id": 3, "name": "re", "phase": "request", "match": {"path_regex": "("},
         "actions": [{"type": "set_header", "name": "X-A", "value": "1"}]},
        {"id": 4, "name": "ok", "phase": "request",
         "actions": [{"type": "set_header", "name": "X-A", "value": "1"}]}]}
    parsed = egress.rules_core.parse_wire(raw, token=TOKEN, job_id=JOB)
    assert [r.id for r in parsed.rules] == [4]
    assert len(parsed.errors) == 3
    assert egress.rules_core.parse_wire({"version": 99}, token=TOKEN, job_id=JOB).errors


def test_sandbox_spec_ships_the_full_set_and_flag_off_keeps_header_rules(monkeypatch):
    policy = store.ShapingPolicy(
        rules=[_rule(1, actions=[{"type": "set_header", "name": "X-Env", "value": "qa"}]),
               _rule(2, phase="response", actions=[{"type": "remove_header",
                                                     "name": "Content-Security-Policy"}])],
        hooks=[_hmac_hook()], user_agent="Acme/1.0")
    monkeypatch.setattr(store, "peek_policy", lambda org, session: policy)
    monkeypatch.setattr(traffic_shaping, "current_context", lambda: (7, "s1"))
    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_TOKEN", TOKEN)
    monkeypatch.setattr(settings, "AGENT_SANDBOX_TRAFFIC_RULES", True)
    spec = traffic_shaping.sandbox_spec(["app.example.test"], job_id=JOB)
    assert spec["version"] == 2 and len(spec["rules"]) == 2 and len(spec["hooks"]) == 1
    assert spec["user_agent"] == "Acme/1.0" and SECRET not in json.dumps(spec)
    monkeypatch.setattr(settings, "AGENT_SANDBOX_TRAFFIC_RULES", False)
    legacy = traffic_shaping.sandbox_spec(["app.example.test"], job_id=JOB)
    assert "version" not in legacy and [r["id"] for r in legacy["rules"]] == [1]
    assert "hooks" not in legacy
    assert traffic_shaping.sandbox_rule_reach({"phase": "response", "actions": []})["applies"] is False
    assert traffic_shaping.sandbox_hook_reach()["applies"] is False
    monkeypatch.setattr(settings, "AGENT_SANDBOX_TRAFFIC_RULES", True)
    assert traffic_shaping.sandbox_rule_reach({"phase": "response", "actions": []})["applies"]
    assert traffic_shaping.sandbox_hook_reach()["applies"]


# ---------------------------------------------------------------------------
# Guard on the rewritten request
# ---------------------------------------------------------------------------


def test_rewritten_request_is_rechecked_against_scope_never_list_and_policy(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    job = {"allowed": ["app.example.test", "169.254.169.254"], "oob": [],
           "policy": egress.parse_method_policy({"approved_post_paths": ["/cart"]})}
    refuse = egress.rewritten_request_refusal
    base = ("http", "app.example.test", 80)
    assert refuse(job, *base, "GET", "http://app.example.test/x?y=1") == ""
    assert "destination" in refuse(job, *base, "GET", "http://other.test/x")
    assert "destination" in refuse(job, *base, "GET", "http://app.example.test:8080/x")
    assert "destination" in refuse(job, *base, "GET", "https://app.example.test/x")
    # Even with the original host rewritten into an in-scope metadata literal.
    meta = ("http", "169.254.169.254", 80)
    assert "never" in refuse(job, *meta, "GET", "http://169.254.169.254/latest/meta-data")
    out = {"allowed": ["app.example.test"], "oob": [], "policy": None}
    assert "scope" in refuse(out, "http", "evil.test", 80, "GET", "http://evil.test/")
    assert "operator-approved" in refuse(job, *base, "POST", "http://app.example.test/checkout")
    assert refuse(job, *base, "POST", "http://app.example.test/cart") == ""
    assert "WebSocket" in refuse(job, *base, "HEAD", "http://app.example.test/ws", websocket=True)


# ---------------------------------------------------------------------------
# Relay end to end
# ---------------------------------------------------------------------------


class Upstream:
    """One HTTP/1.1 request per connection; records it and sends ``reply``."""

    def __init__(self, tls_context=None, reply=None):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.tls = tls_context
        self.reply = reply or (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                               b"Content-Security-Policy: default-src 'none'\r\n"
                               b"Content-Length: 11\r\nConnection: close\r\n\r\nhello world")
        self.requests = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        try:
            if self.tls is not None:
                conn = self.tls.wrap_socket(conn, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            headers = {}
            for line in lines[1:]:
                name, _, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()
            length = int(headers.get("content-length") or 0)
            while len(body) < length:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                body += chunk
            self.requests.append({"start": lines[0], "headers": headers, "body": body})
            conn.sendall(self.reply)
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.sock.close()


@pytest.fixture
def relay(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    monkeypatch.setattr(egress, "ALLOW_LOOPBACK_FOR_TESTS", True)
    monkeypatch.setattr(egress, "UPSTREAM_VERIFY", False)
    monkeypatch.setattr(egress, "RELAY_TOKEN", TOKEN)
    server = ThreadingHTTPServer(("127.0.0.1", 0), egress.ProxyHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tokens = []

    def register(rules=(), hooks=(), job_id=JOB, policy=None, wire=None):
        if wire is None:
            wire = build_wire(list(rules), list(hooks), token=TOKEN, job_id=JOB,
                              fingerprint_key=b"f" * 32)
        job = {"allowed": ["127.0.0.1"], "oob": [], "log": [], "exchanges": [],
               "recorded_bytes": 0, "dropped": 0, "tcp": {}, "tcp_count": 0,
               "policy": policy, "max_requests": 50, "sent": 0, "job_id": job_id,
               "session_key": "s-f8-0001", "streams": [], "checkpoints": [],
               "websockets": [], "shaping": egress.parse_shaping(json.loads(json.dumps(wire)),
                                                                  job_id)}
        token = "f8-token-" + os.urandom(6).hex()
        with egress._jobs_lock:
            egress._jobs[token] = job
        tokens.append(token)
        return token, job

    yield server.server_address[1], register
    with egress._jobs_lock:
        for token in tokens:
            egress._jobs.pop(token, None)
    server.shutdown()


def _auth(token):
    return base64.b64encode(f"job:{token}".encode()).decode()


def _read_all(sock):
    data = b""
    while True:
        try:
            chunk = sock.recv(65536)
        except (OSError, ssl.SSLError):
            break
        if not chunk:
            break
        data += chunk
    return data


def _plain(proxy_port, token, upstream_port, method="GET", path="/", body=b"",
           headers=()):
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    lines = [f"{method} http://127.0.0.1:{upstream_port}{path} HTTP/1.1",
             f"Host: 127.0.0.1:{upstream_port}", f"Proxy-Authorization: Basic {_auth(token)}",
             "User-Agent: curl/8.0", f"Content-Length: {len(body)}", *headers]
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
    data = _read_all(sock)
    sock.close()
    return data


def _tls(proxy_port, token, upstream_port, method="GET", path="/", body=b"", headers=()):
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    sock.sendall((f"CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\n"
                  f"Host: 127.0.0.1:{upstream_port}\r\n"
                  f"Proxy-Authorization: Basic {_auth(token)}\r\n\r\n").encode())
    head = b""
    while b"\r\n\r\n" not in head:
        head += sock.recv(1)
    assert head.startswith(b"HTTP/1.1 200"), head
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(cadata=egress.certificate_authority().cert_pem)
    ctx.check_hostname = False
    tls = ctx.wrap_socket(sock, server_hostname="127.0.0.1")
    lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{upstream_port}",
             "User-Agent: curl/8.0", f"Content-Length: {len(body)}", *headers]
    tls.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
    data = _read_all(tls)
    tls.close()
    return data


def _upstream_tls():
    return egress.CertificateAuthority().context_for("127.0.0.1")


HEADER_RULE = dict(actions=[{"type": "set_header", "name": "X-Env", "value": "qa"},
                            {"type": "remove_header", "name": "X-Debug"}])


@pytest.mark.parametrize("path_kind", ["plain", "tls"])
def test_header_rewrite_applies_on_plain_and_intercepted_paths(relay, path_kind):
    port, register = relay
    upstream = Upstream(tls_context=_upstream_tls() if path_kind == "tls" else None)
    token, job = register([_rule(5, match={"path_regex": "^/api/"}, **HEADER_RULE),
                           _rule(6, phase="response", actions=[
                               {"type": "remove_header", "name": "Content-Security-Policy"},
                               {"type": "replace_body", "pattern": "world", "value": "prowl"}])])
    send = _plain if path_kind == "plain" else _tls
    data = send(port, token, upstream.port, path="/api/items", headers=["X-Debug: 1"])
    assert data.startswith(b"HTTP/1.1 200"), data[:200]
    # The client sees the rewritten response.
    assert data.endswith(b"hello prowl") and b"content-security-policy" not in data.lower()
    seen = upstream.requests[0]
    assert seen["headers"]["x-env"] == "qa" and "x-debug" not in seen["headers"]
    exchange = job["exchanges"][0]
    assert exchange["rewritten_by"] == [5, 6]
    assert {t["part"] for t in exchange["rewrite_trace"]} >= {"header:x-env", "body"}
    assert exchange["request"]["headers"]["X-Env"] == "qa"
    entry = [e for e in job["log"] if e.get("allowed")][0]
    assert entry["rewritten_by"] == [5, 6]
    # A request the rule does not match goes out untouched.
    send(port, token, upstream.port, path="/static/app.js", headers=["X-Debug: 1"])
    assert "x-env" not in upstream.requests[1]["headers"]
    assert upstream.requests[1]["headers"]["x-debug"] == "1"
    upstream.close()


def test_body_query_and_path_rewrites_reframe_the_request(relay):
    port, register = relay
    upstream = Upstream()
    token, job = register([
        _rule(1, actions=[{"type": "replace_body", "pattern": "role=user", "value": "role=admin"}]),
        _rule(2, match={"methods": ["GET"]}, actions=[
            {"type": "set_query_param", "name": "debug", "value": "1"},
            {"type": "rewrite_path", "pattern": "^/v1/", "value": "/v2/"}])])
    _plain(port, token, upstream.port, method="POST", path="/form",
           body=b"name=a&role=user")
    seen = upstream.requests[0]
    assert seen["body"] == b"name=a&role=admin"
    assert seen["headers"]["content-length"] == str(len(b"name=a&role=admin"))
    _plain(port, token, upstream.port, path="/v1/users?x=2")
    assert upstream.requests[1]["start"] == "GET /v2/users?x=2&debug=1 HTTP/1.1"
    assert job["exchanges"][1]["request"]["url"].endswith("/v2/users?x=2&debug=1")
    upstream.close()


def test_host_rewrite_to_metadata_or_out_of_scope_never_leaves_the_relay(relay):
    port, register = relay
    upstream = Upstream()
    wire = build_wire([_rule(9, **HEADER_RULE)], [], token=TOKEN, job_id=JOB)
    # Rules a hostile or buggy platform could send: the relay drops each one.
    wire["rules"] += [
        {"id": 20, "name": "host", "phase": "request",
         "actions": [{"type": "set_header", "name": "Host", "value": "169.254.169.254"}]},
        {"id": 21, "name": "url", "phase": "request",
         "actions": [{"type": "set_url", "value": "http://169.254.169.254/latest/meta-data"}]},
        {"id": 22, "name": "proxy", "phase": "request",
         "actions": [{"type": "set_header", "name": "Proxy-Target", "value": "evil.test"}]}]
    token, job = register(wire=wire)
    assert [r.id for r in job["shaping"]["wire"].rules] == [9]
    assert len(job["shaping"]["errors"]) == 3
    data = _plain(port, token, upstream.port, path="/")
    assert data.startswith(b"HTTP/1.1 200")
    seen = upstream.requests[0]
    assert seen["headers"]["host"] == f"127.0.0.1:{upstream.port}"
    assert "proxy-target" not in seen["headers"]
    # A path rewrite is a path on the same host, never an authority.
    token2, _job2 = register([_rule(23, actions=[
        {"type": "rewrite_path", "pattern": "^/.*", "value": "//169.254.169.254/latest"}])])
    _plain(port, token2, upstream.port, path="/x")
    assert upstream.requests[1]["start"] == "GET //169.254.169.254/latest HTTP/1.1"
    assert upstream.requests[1]["headers"]["host"] == f"127.0.0.1:{upstream.port}"
    upstream.close()


def test_catastrophic_regex_leaves_the_request_unchanged_within_the_bound(relay, caplog):
    port, register = relay
    upstream = Upstream()
    token, job = register([
        _rule(31, match={"path_regex": "(a+)+$"},
              actions=[{"type": "set_header", "name": "X-Hit", "value": "path"}]),
        _rule(32, actions=[{"type": "replace_body", "pattern": "(a|aa)+$", "value": "b"}])])
    evil = "a" * 5000 + "!"
    caplog.set_level(logging.WARNING, logger="probe-egress.shaping")
    started = time.monotonic()
    data = _plain(port, token, upstream.port, method="POST", path="/" + evil,
                  body=evil.encode())
    elapsed = time.monotonic() - started
    assert data.startswith(b"HTTP/1.1 200")
    assert elapsed < 5, elapsed  # per-search 0.25 s and per-substitution 0.5 s budgets
    seen = upstream.requests[0]
    assert "x-hit" not in seen["headers"] and seen["body"] == evil.encode()
    assert "rewritten_by" not in job["exchanges"][0]
    errors = {e["rule"]: e["error"] for e in job["shaping_errors"]}
    assert "timed out" in errors[31] and "failed" in errors[32]
    assert "rule 31" in caplog.text and "rule 32" in caplog.text


def test_hmac_tamper_signs_and_the_key_never_reaches_records_or_logs(relay, caplog):
    port, register = relay
    upstream = Upstream(tls_context=_upstream_tls())
    token, job = register([_rule(40, **HEADER_RULE)], [_hmac_hook()])
    caplog.set_level(logging.DEBUG)
    body = b'{"amount": 5}'
    data = _tls(port, token, upstream.port, method="POST", path="/pay?x=1", body=body,
                headers=["Content-Type: application/json"])
    assert data.startswith(b"HTTP/1.1 200"), data[:200]
    seen = upstream.requests[0]["headers"]
    canonical = f"POST\n/pay\n{seen['x-ts']}\n{hashlib.sha256(body).hexdigest()}"
    expected = hmac.new(SECRET.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    assert seen["x-signature"] == expected and seen["x-env"] == "qa"
    exchange = job["exchanges"][0]
    assert exchange["signed_by"] == [{"hook": 11, "version": 3}]
    assert exchange["request"]["headers"]["X-Signature"] == "[redacted]"
    recorded = json.dumps({"exchanges": job["exchanges"], "log": job["log"],
                           "errors": job.get("shaping_errors")})
    assert SECRET not in recorded and expected not in recorded
    assert SECRET not in caplog.text
    # The job's end drops the key from the relay's memory.
    egress.forget_secrets(job)
    assert job["shaping"]["wire"].hooks[0].secrets == {}
    upstream.close()


def test_fail_closed_hook_without_its_key_refuses_the_request(relay):
    port, register = relay
    upstream = Upstream()
    # Sealed for another job: the relay cannot open the key.
    wire = build_wire([], [_hmac_hook()], token=TOKEN, job_id="job-elsewhere-1")
    token, job = register(wire=wire)
    data = _plain(port, token, upstream.port, path="/pay")
    assert data.startswith(b"HTTP/1.1 403") and b"fail-closed" in data
    assert upstream.requests == [] and job["sent"] == 0
    # Fail-open: sent unsigned, the error recorded.
    wire = build_wire([], [_hmac_hook(fail_mode="open")], token=TOKEN, job_id="job-elsewhere-1")
    token, job = register(wire=wire)
    assert _plain(port, token, upstream.port, path="/pay").startswith(b"HTTP/1.1 200")
    assert "x-signature" not in upstream.requests[0]["headers"]
    assert job["exchanges"][0]["signing_errors"][0]["hook"] == 11
    upstream.close()


def test_websocket_upgrade_request_is_rewritten_and_signed(relay):
    port, register = relay
    upstream = Upstream(reply=(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                               b"Connection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n"))
    token, job = register([_rule(50, **HEADER_RULE)], [_hmac_hook()])
    key = base64.b64encode(os.urandom(16)).decode()
    data = _plain(port, token, upstream.port, path="/chat",
                  headers=["Upgrade: websocket", "Connection: Upgrade",
                           f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13"])
    assert data.startswith(b"HTTP/1.1 101"), data[:200]
    seen = upstream.requests[0]["headers"]
    assert seen["x-env"] == "qa" and len(seen["x-signature"]) == 64
    end = time.time() + 5
    while time.time() < end and not job["websockets"]:
        time.sleep(0.02)
    record = job["websockets"][0]
    assert record["rewritten_by"] == [50] and record["signed_by"][0]["hook"] == 11
    assert record["request_headers"]["X-Signature"] == "[redacted]"
    upstream.close()


def test_flag_off_wire_keeps_the_header_only_behaviour(relay):
    port, register = relay
    upstream = Upstream()
    legacy = {"rules": [{"id": 4, "priority": 0, "match": {},
                         "actions": [{"type": "set_header", "name": "X-Env", "value": "qa"}]}],
              "user_agent": "Acme/1.0", "header_name": "X-Pentest-ID", "header_value": "e1",
              "default_user_agents": []}
    token, job = register(wire=legacy)
    _plain(port, token, upstream.port, path="/")
    seen = upstream.requests[0]["headers"]
    assert seen["x-env"] == "qa" and seen["user-agent"] == "Acme/1.0"
    assert seen["x-pentest-id"] == "e1" and job["exchanges"][0]["rewritten_by"] == [4]
    upstream.close()


# ---------------------------------------------------------------------------
# Backend side: provenance in evidence, rule stats, endpoints
# ---------------------------------------------------------------------------


def test_relay_provenance_feeds_the_traffic_filter_and_rule_stats():
    rewrite_rules.take_stats()
    out = traffic_shaping.sandbox_provenance({
        "rewritten_by": [77], "signed_by": [{"hook": 11, "version": 3, "extra": "x"}],
        "rewrite_trace": [{"rule": 77, "part": "header:x-env"}]})
    assert out["signed_by"] == [{"hook": 11, "version": 3}]
    assert out["rewrite_trace"][0]["rule"] == 77
    assert rewrite_rules.peek_stats(77)["hits"] == 1
    result = {"ok": True, "shaping": {"rules": 1},
              "shaping_errors": [{"rule": 77, "error": "path_regex timed out"}]}
    traffic_shaping.note_sandbox_result(result)
    assert "shaping" not in result and "shaping_errors" not in result
    assert "sandbox: path_regex timed out" in rewrite_rules.peek_stats(77)["last_error"]
    rewrite_rules.take_stats()
    # traffic_index marks signed sandbox exchanges as rewritten for the filter.
    from app.services.agent import traffic_index

    source = Path(traffic_index.__file__).read_text()
    assert 'payload.get("signed_by")' in source


def test_record_probe_exchanges_keeps_signed_by(monkeypatch):
    from app.services.agent.tools import ASMToolsManager

    recorded = []

    class FakeStore:
        def record(self, kind, payload, **kwargs):
            recorded.append(payload)
            return "ev-1"

    monkeypatch.setattr("app.services.agent.evidence_store.evidence_store", lambda m: FakeStore())
    monkeypatch.setattr("app.services.agent.write_ledger.record_write", lambda *a, **k: None)
    monkeypatch.setattr("app.services.agent.live_hunt.observe_response", lambda *a, **k: None)
    monkeypatch.setattr("app.services.app_graph.observe_exchange", lambda *a, **k: None)
    manager = ASMToolsManager.__new__(ASMToolsManager)
    manager._record_probe_exchanges([{
        "request": {"method": "POST", "url": "https://app.example.test/pay",
                    "headers": {"X-Signature": "[redacted]"}},
        "response": {"status": 200, "headers": {}, "body": "ok"},
        "rewritten_by": [5], "signed_by": [{"hook": 11, "version": 3}]}])
    assert recorded[0]["rewritten_by"] == [5]
    assert recorded[0]["signed_by"] == [{"hook": 11, "version": 3}]
    rewrite_rules.take_stats()


def test_rule_test_and_hook_preview_say_whether_the_sandbox_applies_them(monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "shaping_routes_f8", Path(__file__).with_name("test_traffic_shaping_routes.py"))
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    env = next(helpers.env.__wrapped__(monkeypatch))
    sample = {"method": "GET", "url": "https://app.example.test/", "status": 200}
    rule = {"name": "csp", "phase": "response",
            "actions": [{"type": "remove_header", "name": "Content-Security-Policy"}]}
    monkeypatch.setattr(settings, "AGENT_SANDBOX_TRAFFIC_RULES", True)
    out = env.client.post("/agent/traffic-rules/test", json={"rule": rule, "sample": sample})
    assert out.status_code == 200 and out.json()["sandbox"]["applies"] is True
    monkeypatch.setattr(settings, "AGENT_SANDBOX_TRAFFIC_RULES", False)
    out = env.client.post("/agent/traffic-rules/test", json={"rule": rule, "sample": sample})
    assert out.json()["sandbox"]["applies"] is False
    preview = env.client.post("/agent/signing-hooks/preview", json={
        "spec": {"steps": [{"type": "nonce", "var": "n", "header": "X-Nonce"}]},
        "sample": sample})
    assert preview.json()["ok"] and preview.json()["sandbox"]["applies"] is False
    noise = env.client.get("/agent/sessions/s1/noise")
    assert noise.json()["shaping"]["sandbox_rules"] is False
