"""P11 traffic shaping: rewrite rules, signing DSL, identification, scope
requests, evidence encryption and retention, WebSocket/SSE, noise status."""

import asyncio
import base64
import json
import os
import sqlite3
import time
from types import SimpleNamespace

import httpx
import pytest

from app.core.config import settings
from app.services.agent import traffic_shaping
from app.services.agent import traffic_shaping_store as store
from app.services.agent.rewrite_rules import CompiledRule, Message, apply_rules, validate_rule
from app.services.agent.signing_hooks import (
    SigningError, SigningRefused, jwt_sign, run_steps, validate_spec,
)
from app.services.agent.tools import current_organization_id, current_session_id


def rule(rule_id, **data):
    data.setdefault("name", f"r{rule_id}")
    return CompiledRule.from_dict(rule_id, validate_rule({"enabled": True, **data}))


# ---------------------------------------------------------------------------
# Rewrite rules
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [
    {"phase": "request", "actions": [{"type": "set_header", "name": "Host", "value": "x"}]},
    {"phase": "request", "actions": [{"type": "remove_header", "name": "Proxy-Authorization"}]},
    {"phase": "request", "match": {"status": ["4xx"]},
     "actions": [{"type": "remove_header", "name": "X-A"}]},
    {"phase": "response", "actions": [{"type": "set_query_param", "name": "a", "value": "b"}]},
    {"phase": "request", "actions": [{"type": "set_header", "name": "X-A", "value": "a\r\nB: c"}]},
    {"phase": "request", "actions": []},
    {"phase": "request", "match": {"path_regex": "("},
     "actions": [{"type": "remove_header", "name": "X-A"}]},
])
def test_invalid_rules_are_refused(bad):
    with pytest.raises(ValueError):
        validate_rule({"name": "bad", **bad})


def test_new_rule_is_disabled_unless_enabled():
    assert validate_rule({"name": "n", "actions": [{"type": "remove_header", "name": "X"}]})[
        "enabled"] is False


def test_rules_match_host_glob_path_and_method_in_priority_order():
    rules = [
        rule(1, priority=5, match={"host": "*.example.test", "path_regex": "^/api/",
                                   "methods": ["POST"]},
             actions=[{"type": "set_header", "name": "X-Env", "value": "late"}]),
        rule(2, priority=1, match={"host": "*.example.test"},
             actions=[{"type": "set_header", "name": "X-Env", "value": "early"},
                      {"type": "set_query_param", "name": "debug", "value": "1"}]),
        rule(3, match={"host": "other.test"},
             actions=[{"type": "set_header", "name": "X-Other", "value": "1"}]),
    ]
    message = Message("POST", "https://app.example.test/api/x?a=1", [("X-Env", "orig")], b"{}")
    shaped, applied = apply_rules(rules, message, "request")
    assert applied == [2, 1]  # ascending priority; the highest has the last word
    assert shaped.header("x-env") == "late"
    assert shaped.url == "https://app.example.test/api/x?a=1&debug=1"
    get = Message("GET", "https://app.example.test/api/x", [], b"")
    assert apply_rules(rules, get, "request")[1] == [2]
    # A glob *.example.test does not match the apex.
    apex = Message("POST", "https://example.test/api/x", [], b"")
    assert apply_rules(rules, apex, "request")[1] == []


def test_rule_is_atomic_and_skips_binary_bodies():
    r = rule(1, actions=[{"type": "set_header", "name": "X-A", "value": "1"},
                         {"type": "replace_body", "pattern": "secret", "value": "x"}])
    binary = Message("POST", "https://a.test/", [], b"\xff\xfe\x00secret")
    shaped, applied = apply_rules([r], binary, "request")
    assert applied == [] and shaped.header("x-a") == ""
    text = Message("POST", "https://a.test/", [], b"a secret b")
    shaped, applied = apply_rules([r], text, "request")
    assert applied == [1] and shaped.body == b"a x b" and shaped.header("X-A") == "1"


def test_response_rule_removes_csp_and_rewrites_body():
    r = rule(9, phase="response", match={"status": ["2xx"]},
             actions=[{"type": "remove_header", "name": "Content-Security-Policy"},
                      {"type": "replace_body", "pattern": r"nonce-(\w+)", "value": r"nonce-[\1]"}])
    message = Message("GET", "https://a.test/", [("Content-Security-Policy", "default-src 'none'"),
                                                 ("Content-Type", "text/html")],
                      b"<script nonce-abc>", 200)
    shaped, applied = apply_rules([r], message, "response")
    assert applied == [9]
    assert shaped.header("content-security-policy") == ""
    assert shaped.body == b"<script nonce-[abc]>"
    assert apply_rules([r], Message("GET", "https://a.test/", message.headers, b"", 404),
                       "response")[1] == []


# ---------------------------------------------------------------------------
# Signing DSL vectors
# ---------------------------------------------------------------------------


def _sign(steps, secrets, message=None, **kwargs):
    spec = validate_spec({"steps": steps}, set(secrets))
    return run_steps(spec, secrets, message or Message("GET", "https://a.test/p?b=2&a=1", [], b""),
                     **kwargs)


def test_hmac_sha256_and_sha1_known_vectors():
    # RFC 4231 test case 2 / RFC 2202 test case 2: key "Jefe".
    steps = [{"type": "hmac", "var": "sig", "secret": "k", "algorithm": "sha256",
              "template": "what do ya want for nothing?", "header": "X-Sig"}]
    signed, trace = _sign(steps, {"k": "Jefe"})
    assert signed.header("X-Sig") == \
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    steps[0]["algorithm"] = "sha1"
    signed, _ = _sign(steps, {"k": "Jefe"})
    assert signed.header("X-Sig") == "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    assert "Jefe" not in json.dumps(trace)


def test_hmac_over_request_template_with_timestamp_and_nonce():
    steps = [
        {"type": "timestamp", "var": "ts", "header": "X-Ts"},
        {"type": "nonce", "var": "n", "bytes": 8, "header": "X-Nonce"},
        {"type": "hmac", "var": "sig", "secret": "k", "encoding": "base64",
         "template": "{method}\n{path}\n{sorted_query}\n{ts}\n{n}\n{body_sha256}"},
        {"type": "set_header", "header": "Authorization", "value": "HMAC t={ts},s={sig}"},
    ]
    message = Message("POST", "https://a.test/v1/pay?b=2&a=1", [], b'{"x":1}')
    signed, trace = _sign(steps, {"k": "s3cret"}, message, now=1700000000,
                          nonce_source=lambda n: b"\x01" * n)
    canonical = "POST\n/v1/pay\na=1&b=2\n1700000000\n0101010101010101\n" + \
        __import__("hashlib").sha256(b'{"x":1}').hexdigest()
    assert trace["steps"][2]["canonical"] == canonical
    import hashlib
    import hmac as hmac_module

    expected = base64.b64encode(hmac_module.new(b"s3cret", canonical.encode(),
                                                hashlib.sha256).digest()).decode()
    assert signed.header("Authorization") == f"HMAC t=1700000000,s={expected}"
    assert signed.header("X-Ts") == "1700000000"
    assert signed.header("X-Nonce") == "0101010101010101"


def test_jwt_known_vector_and_resign():
    token = jwt_sign({"alg": "HS256", "typ": "JWT"},
                     {"sub": "1234567890", "name": "John Doe", "iat": 1516239022},
                     "your-256-bit-secret")
    assert token == ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                     "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
                     "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
    # Re-sign the request's own token: keep its claims, refresh iat/exp.
    old = jwt_sign({"alg": "HS256", "typ": "JWT"}, {"sub": "tester", "role": "user", "iat": 1}, "old")
    message = Message("GET", "https://a.test/", [("Authorization", f"Bearer {old}")], b"")
    steps = [{"type": "jwt", "secret": "key", "source_header": "Authorization",
              "header": "Authorization", "prefix": "Bearer ",
              "claims": {"iat": "$now", "exp": "$now+300"}}]
    signed, _ = _sign(steps, {"key": "new-secret"}, message, now=1700000000)
    new = signed.header("Authorization")[len("Bearer "):]
    payload = json.loads(base64.urlsafe_b64decode(new.split(".")[1] + "=="))
    assert payload == {"sub": "tester", "role": "user", "iat": 1700000000, "exp": 1700000300}
    assert new == jwt_sign({"alg": "HS256", "typ": "JWT"}, payload, "new-secret")


def test_spec_validation_rejects_unknown_vars_and_secrets():
    with pytest.raises(ValueError, match="unknown variable"):
        validate_spec({"steps": [{"type": "set_header", "header": "X", "value": "{nope}"}]}, set())
    with pytest.raises(ValueError, match="not defined"):
        validate_spec({"steps": [{"type": "hmac", "var": "s", "secret": "k", "template": "x"}]},
                      set())
    with pytest.raises(ValueError):
        validate_spec({"steps": [{"type": "set_header", "header": "Host", "value": "x"}]}, set())
    with pytest.raises(SigningError):
        _sign([{"type": "jwt", "secret": "k", "source_header": "Authorization",
                "header": "Authorization"}], {"k": "x"})


def _policy(**kwargs):
    return store.ShapingPolicy(**kwargs)


def _hook(fail_mode, steps, secrets):
    return store.HookRuntime(id=4, version=2, name="h", fail_mode=fail_mode, priority=0,
                             match={}, spec=validate_spec({"steps": steps}, set(secrets)),
                             secrets=secrets)


def test_fail_closed_refuses_and_fail_open_records_error():
    steps = [{"type": "jwt", "secret": "k", "source_header": "Authorization",
              "header": "Authorization"}]
    message = Message("GET", "https://a.test/", [], b"")
    with pytest.raises(SigningRefused):
        traffic_shaping.shape_request(_policy(hooks=[_hook("closed", steps, {"k": "x"})]), message)
    shaped, provenance = traffic_shaping.shape_request(
        _policy(hooks=[_hook("open", steps, {"k": "x"})]), message)
    assert shaped.header("authorization") == ""
    assert provenance["signing_errors"][0]["hook"] == 4
    ok = _hook("closed", [{"type": "set_header", "header": "X-S", "value": "{method}"}], {})
    _, provenance = traffic_shaping.shape_request(_policy(hooks=[ok]), message)
    assert provenance["signed_by"] == [{"hook": 4, "version": 2}]


# ---------------------------------------------------------------------------
# Transport: provenance, scope, identification
# ---------------------------------------------------------------------------


@pytest.fixture
def shaping_ctx(monkeypatch):
    policy_box = {}
    monkeypatch.setattr(settings, "AGENT_TRAFFIC_SHAPING", True)
    monkeypatch.setattr(store, "load_policy", lambda org, sid: policy_box["policy"])
    monkeypatch.setattr(store, "peek_policy", lambda org, sid: policy_box.get("policy"))
    scope = {"hosts": {"app.example.test"}}
    monkeypatch.setattr(traffic_shaping, "scope_checker",
                        lambda url: httpx.URL(url).host in scope["hosts"])
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    monkeypatch.delenv("AEGIS_ALLOW_INSECURE_TLS", raising=False)
    org_token = current_organization_id.set(7)
    sid_token = current_session_id.set("s1")
    yield SimpleNamespace(policy=policy_box, scope=scope)
    current_session_id.reset(sid_token)
    current_organization_id.reset(org_token)


async def _send(handler, method="GET", url="https://app.example.test/api/x", **kwargs):
    from app.services.agent.assessment_proxy import assessment_httpx_options

    options = assessment_httpx_options()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), **options) as client:
        return await client.request(method, url, **kwargs)


def test_transport_rewrites_and_records_provenance(shaping_ctx):
    shaping_ctx.policy["policy"] = _policy(rules=[
        rule(11, actions=[{"type": "set_header", "name": "X-Test-Env", "value": "qa"},
                          {"type": "replace_body", "pattern": "alice", "value": "bob"}]),
        rule(12, phase="response",
             actions=[{"type": "remove_header", "name": "Content-Security-Policy"}]),
    ])
    seen = {}

    def handler(request):
        seen["headers"] = dict(request.headers)
        seen["body"] = request.content
        seen["host"] = request.url.host
        return httpx.Response(200, headers={"Content-Security-Policy": "default-src 'none'"},
                              text="ok")

    response = asyncio.run(_send(handler, "POST", content=b"user=alice"))
    assert seen["headers"]["x-test-env"] == "qa"
    assert seen["body"] == b"user=bob" and seen["headers"]["content-length"] == "8"
    assert seen["host"] == "app.example.test"
    assert "content-security-policy" not in response.headers
    provenance = traffic_shaping.provenance_of(response)
    assert provenance["rewritten_by"] == [11, 12]


def test_out_of_scope_requests_are_never_shaped(shaping_ctx):
    shaping_ctx.policy["policy"] = _policy(
        rules=[rule(1, actions=[{"type": "set_header", "name": "X-A", "value": "1"}])],
        user_agent="Acme-Pentest/1.0 (engagement 42)", header_name="X-Pentest-ID",
        header_value="eng-42")
    seen = {}

    def handler(request):
        seen[request.url.host] = dict(request.headers)
        return httpx.Response(200)

    asyncio.run(_send(handler, url="https://elsewhere.test/"))
    assert "x-a" not in seen["elsewhere.test"] and "x-pentest-id" not in seen["elsewhere.test"]
    assert seen["elsewhere.test"]["user-agent"].startswith("python-httpx")
    response = asyncio.run(_send(handler))
    inside = seen["app.example.test"]
    assert inside["user-agent"] == "Acme-Pentest/1.0 (engagement 42)"
    assert inside["x-pentest-id"] == "eng-42" and inside["x-a"] == "1"
    assert traffic_shaping.provenance_of(response)["identified"] is True


def test_identification_keeps_a_deliberate_user_agent(shaping_ctx):
    shaping_ctx.policy["policy"] = _policy(user_agent="Acme/1.0")
    seen = {}

    def handler(request):
        seen["ua"] = request.headers["user-agent"]
        return httpx.Response(200)

    asyncio.run(_send(handler, headers={"User-Agent": "Mozilla/5.0 (Victim Simulation)"}))
    assert seen["ua"] == "Mozilla/5.0 (Victim Simulation)"
    asyncio.run(_send(handler, headers={"User-Agent": traffic_shaping.default_user_agent()}))
    assert seen["ua"] == "Acme/1.0"


def test_cli_identity_only_in_scope(shaping_ctx):
    shaping_ctx.policy["policy"] = _policy(user_agent="Acme/1.0", header_name="X-Pentest-ID",
                                           header_value="eng 42")
    args = traffic_shaping.cli_args_with_identity("execute_nuclei", "-u https://app.example.test/")
    assert "-H 'User-Agent: Acme/1.0'" in args and "'X-Pentest-ID: eng 42'" in args
    out = traffic_shaping.cli_args_with_identity("execute_nuclei", "-u https://elsewhere.test/")
    assert out == "-u https://elsewhere.test/"
    mixed = "-u https://app.example.test/ -u https://elsewhere.test/"
    assert traffic_shaping.cli_args_with_identity("execute_ffuf", mixed) == mixed
    kept = traffic_shaping.cli_args_with_identity(
        "execute_sqlmap", "-u https://app.example.test/?id=1 --user-agent=Custom")
    assert "Acme" not in kept and "--headers" in kept
    assert traffic_shaping.identification_for("https://elsewhere.test/") == {}


def test_signing_refusal_stops_the_request(shaping_ctx):
    shaping_ctx.policy["policy"] = _policy(hooks=[_hook(
        "closed", [{"type": "jwt", "secret": "k", "source_header": "Authorization",
                    "header": "Authorization"}], {"k": "x"})])
    sent = []

    def handler(request):
        sent.append(request)
        return httpx.Response(200)

    with pytest.raises(SigningRefused):
        asyncio.run(_send(handler))
    assert sent == []


def test_pin_mismatch_blocks_request(shaping_ctx, monkeypatch):
    shaping_ctx.policy["policy"] = _policy(pins={"app.example.test": ["203.0.113.5"]})

    async def fake_getaddrinfo(host, port, **kwargs):
        return [(2, 1, 6, "", ("198.51.100.9", 0))]

    loop_holder = {}

    async def run():
        loop = asyncio.get_running_loop()
        loop_holder["loop"] = loop
        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        return await _send(lambda request: httpx.Response(200))

    with pytest.raises(traffic_shaping.PinMismatch):
        asyncio.run(run())


def test_urllib_handler_shapes_in_scope_requests(shaping_ctx):
    from urllib.request import Request, build_opener

    shaping_ctx.policy["policy"] = _policy(
        rules=[rule(5, actions=[{"type": "set_header", "name": "X-B", "value": "2"}])],
        user_agent="Acme/1.0")
    handler = traffic_shaping.urllib_handler()
    captured = {}

    from urllib.request import BaseHandler

    class Capture(BaseHandler):
        handler_order = 50  # answers before any network handler

        def https_open(self, request):
            captured.update({k.lower(): v for k, v in request.header_items()})
            from io import BytesIO
            from email.message import Message as EmailMessage
            from urllib.response import addinfourl

            response = addinfourl(BytesIO(b"ok"), EmailMessage(), request.full_url, 200)
            response.msg = "OK"
            return response

    def run():
        from urllib.request import ProxyHandler

        opener = build_opener(ProxyHandler({}), handler, Capture())
        return opener.open(Request("https://app.example.test/x"))

    import contextvars

    response = contextvars.copy_context().run(run)
    assert captured["x-b"] == "2" and captured["user-agent"] == "Acme/1.0"
    assert response.read() == b"ok"


# ---------------------------------------------------------------------------
# Index + workbench: rewritten filter, WebSocket and SSE
# ---------------------------------------------------------------------------


def test_rewritten_filter_websocket_and_sse_in_workbench(tmp_path, monkeypatch):
    from app.services.agent import traffic_workbench as tw
    from app.services.agent.evidence_store import EvidenceStore
    from app.services.agent.websocket_recording import add_frame, new_session, record_session

    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    store_ = EvidenceStore(namespace="a" * 32, organization_id=7)
    plain = store_.record("http_exchange", {
        "request": {"method": "GET", "url": "https://a.test/plain", "headers": {}},
        "response": {"status": 200, "headers": {}, "body": "x"}}, target="https://a.test/plain")
    changed = store_.record("http_exchange", {
        "request": {"method": "GET", "url": "https://a.test/r", "headers": {}},
        "response": {"status": 200, "headers": {"Content-Type": "text/event-stream"},
                     "body": "event: tick\ndata: 1\n\n: comment\ndata: a\ndata: b\nid: 7\n\n"},
        "rewritten_by": [3]}, target="https://a.test/r")
    session = new_session("wss://a.test/socket")
    add_frame(session, "sent", '{"op":"subscribe"}')
    add_frame(session, "received", b"\x00\x01binary")
    ws_id = record_session(store_, session, identity="alice")

    rewritten = tw.list_exchanges(store_, rewritten="true")
    assert [r["evidence_id"] for r in rewritten["items"]] == [changed]
    assert rewritten["items"][0]["rewritten"] is True
    others = tw.list_exchanges(store_, rewritten="false")
    assert {r["evidence_id"] for r in others["items"]} == {plain, ws_id}
    detail = tw.exchange_detail(store_, changed)
    assert detail["rewritten_by"] == [3]
    assert detail["sse_events"] == [{"event": "tick", "data": "1"}, {"data": "a\nb", "id": "7"}]
    ws = tw.exchange_detail(store_, ws_id)
    assert ws["source"] == "websocket" and ws["response"]["status"] == 101
    assert [f["direction"] for f in ws["websocket"]["frames"]] == ["sent", "received"]
    assert ws["websocket"]["frames"][1]["opcode"] == 2
    assert tw.list_exchanges(store_, source="websocket")["total"] == 1


# ---------------------------------------------------------------------------
# Encryption at rest
# ---------------------------------------------------------------------------


def _exchange(url="https://app.test/account?token=abc", body="CANARY-BODY-7781 hello"):
    return {"request": {"method": "GET", "url": url, "headers": {}},
            "response": {"status": 200, "headers": {"Server": "nginx"}, "body": body}}


def test_records_and_index_are_encrypted_and_still_searchable(tmp_path, monkeypatch):
    from app.services.agent.evidence_store import (
        EvidenceStore, read_persisted_record, session_namespace,
    )

    monkeypatch.setattr(settings, "AGENT_EVIDENCE_ENCRYPT_AT_REST", True)
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    namespace = session_namespace(7, "sess")
    first = EvidenceStore(namespace=namespace, organization_id=7)
    artifact_id = first.record("http_exchange", _exchange(), target="https://app.test/account")
    first.index()._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    raw = b"".join(p.read_bytes() for p in (tmp_path / namespace).iterdir() if p.is_file())
    assert b"CANARY-BODY-7781" not in raw and b"/account?token" not in raw
    envelope = json.loads((tmp_path / namespace / f"{artifact_id}.json").read_text())
    assert envelope["prowl_enc"] == 1 and "payload" not in envelope
    assert json.loads((tmp_path / namespace / "_owner.json").read_text()) == {"organization_id": 7}

    # Round trip through a fresh store (disk index + back-filled full text).
    second = EvidenceStore(namespace=namespace, organization_id=7, preload=False)
    assert second.records[artifact_id]["payload"]["response"]["body"].startswith("CANARY")
    hits = second.index().search("CANARY-BODY-7781")
    assert [h["evidence_id"] for h in hits["matches"]] == [artifact_id]
    assert hits["matches"][0]["url"].startswith("https://app.test/account")
    assert read_persisted_record(7, "sess", artifact_id)["id"] == artifact_id
    # Another organization's key does not open it.
    assert read_persisted_record(8, "sess", artifact_id) is None
    wrong = EvidenceStore(namespace=namespace, organization_id=8, preload=False)
    assert artifact_id not in wrong.records


def test_tampered_ciphertext_is_rejected(tmp_path, monkeypatch):
    from app.services.agent.evidence_store import EvidenceStore

    monkeypatch.setattr(settings, "AGENT_EVIDENCE_ENCRYPT_AT_REST", True)
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    store_ = EvidenceStore(namespace="n" * 32, organization_id=1)
    artifact_id = store_.record("oob_poll", {"interactions": []})
    path = tmp_path / ("n" * 32) / f"{artifact_id}.json"
    envelope = json.loads(path.read_text())
    data = bytearray(base64.b64decode(envelope["c"]))
    data[5] ^= 1
    envelope["c"] = base64.b64encode(bytes(data)).decode()
    path.write_text(json.dumps(envelope))
    assert artifact_id not in EvidenceStore(namespace="n" * 32, organization_id=1).records


def test_legacy_plaintext_records_and_index_are_read_and_migrated(tmp_path, monkeypatch):
    from app.services.agent.evidence_store import EvidenceStore, session_namespace

    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    namespace = session_namespace(3, "old")
    monkeypatch.setattr(settings, "AGENT_EVIDENCE_ENCRYPT_AT_REST", False)
    legacy = EvidenceStore(namespace=namespace, organization_id=3)
    artifact_id = legacy.record("http_exchange", _exchange(), target="https://app.test/account")
    legacy.index().close()
    assert "payload" in json.loads((tmp_path / namespace / f"{artifact_id}.json").read_text())

    monkeypatch.setattr(settings, "AGENT_EVIDENCE_ENCRYPT_AT_REST", True)
    upgraded = EvidenceStore(namespace=namespace, organization_id=3)
    assert upgraded.records[artifact_id]["payload"]["response"]["body"].startswith("CANARY")
    index = upgraded.index()
    assert [h["evidence_id"] for h in index.search("CANARY-BODY-7781")["matches"]] == [artifact_id]
    db = sqlite3.connect(str(tmp_path / namespace / "_traffic.sqlite"))
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master")}
    assert "meta" not in tables and "bodies" not in tables
    (url,) = db.execute("SELECT url FROM exchanges").fetchone()
    assert url.startswith("enc1:")
    db.close()
    browse = index.browse()["items"][0]
    assert browse["url"] == "https://app.test/account?token=[redacted]"


# ---------------------------------------------------------------------------
# Retention
# ---------------------------------------------------------------------------


def test_org_retention_is_bounded_and_bound_evidence_is_kept(tmp_path, monkeypatch):
    from app.services.agent import evidence_store as es

    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setattr(store, "org_retention_seconds", lambda org: {1: 10, 2: 7200}.get(org))
    assert es.evidence_retention_seconds(1) == es.RETENTION_MIN_SECONDS
    assert es.evidence_retention_seconds(2) == 7200
    assert es.evidence_retention_seconds(None) == 86400

    namespace = tmp_path / ("b" * 32)
    namespace.mkdir()
    (namespace / "_owner.json").write_text(json.dumps({"organization_id": 2}))
    bound, loose, fresh = "1" * 32, "2" * 32, "3" * 32
    stale = time.time() - 3 * 3600
    for name in (bound, loose, fresh):
        (namespace / f"{name}.json").write_text("{}")
    for name in (bound, loose):
        os.utime(namespace / f"{name}.json", (stale, stale))
    monkeypatch.setattr(es, "_bound_evidence_ids", lambda org: {bound} if org == 2 else set())
    assert es.prune_expired_evidence() == 1
    assert (namespace / f"{bound}.json").exists() and (namespace / f"{fresh}.json").exists()
    assert not (namespace / f"{loose}.json").exists()


# ---------------------------------------------------------------------------
# Noise status
# ---------------------------------------------------------------------------


def test_noise_snapshot_reports_live_counters(monkeypatch):
    from app.services.agent import egress_governor

    monkeypatch.setattr(settings, "AGENT_EGRESS_PROFILE", "quiet")
    egress_governor.reset()
    org_token = current_organization_id.set(5)
    sid_token = current_session_id.set("noisy")
    try:
        governor = egress_governor.current_governor()
        governor.acquire_sync("https://a.test/")
        governor.release("https://a.test/", 429, "3")
    finally:
        current_session_id.reset(sid_token)
        current_organization_id.reset(org_token)
    snap = egress_governor.snapshot(5, "noisy")
    assert snap["profile"]["name"] == "quiet"
    host = snap["runs"][0]["hosts"][0]
    assert host["host"] == "https://a.test:443" and host["cooldown_seconds"] > 0
    assert snap["runs"][0]["stats"]["backoffs"] == 1
    assert egress_governor.snapshot(6, "noisy")["runs"] == []
    egress_governor.reset()


# ---------------------------------------------------------------------------
# Probe sandbox header shaping
# ---------------------------------------------------------------------------


def test_sandbox_egress_applies_header_rules_and_identification():
    from probe_sandbox import egress

    shaping = egress.parse_shaping({
        "rules": [{"id": 4, "priority": 0, "match": {"host": "*.example.test"},
                   "actions": [{"type": "set_header", "name": "X-Env", "value": "qa"},
                               {"type": "set_header", "name": "Host", "value": "evil"}]}],
        "user_agent": "Acme/1.0", "header_name": "X-Pentest-ID", "header_value": "eng-1",
        "default_user_agents": []})
    headers, applied = egress.shape_headers(shaping, "app.example.test", "GET", "/x",
                                            [("Host", "app.example.test"),
                                             ("User-Agent", "curl/8.0")])
    assert applied == [4]
    assert ("Host", "app.example.test") in headers and ("X-Env", "qa") in headers
    assert ("User-Agent", "Acme/1.0") in headers and ("X-Pentest-ID", "eng-1") in headers
    _, applied = egress.shape_headers(shaping, "other.test", "GET", "/", [])
    assert applied == []
