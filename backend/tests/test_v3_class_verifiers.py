"""v3: class verifiers for in-band XXE, GraphQL batching, IDOR/BFLA and CSWSH.

Each class has a hunter tool that records a receipt, a ``receipt_check`` that
re-derives the verdict from the stored exchanges only, and a scripted verifier
that repeats the sequence with fresh values. The class-lab twins run on
loopback. The end-to-end benchmark (real ``fireteam_dispatch``, verifier,
publish gate and scorer) lives in test_v2_routing_fixes.py.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.services.agent import (
    authz_replay_proof,
    class_proof_common,
    cswsh_proof,
    graphql_batch_proof,
    inband_xxe_proof,
)
from app.services.agent.engagement_brain import engagement_brain_from_dict
from app.services.agent.evidence_store import evidence_store
from app.services.agent.independent_verify import (
    candidate_from_dict,
    publication_severity,
    run_independent_verifiers,
)
from app.services.agent.proof_policy import (
    PROOFS_BY_CLASS,
    inferred_vulnerability_class,
    proof_kind_allowed,
    validate_proof,
)
from tests.test_s9_logic_routing import _Twin

GRAPHQL_OP = 'redeem(code: "{{canary}}") { ok grant }'


async def _manager(base, *, writes_open=True, delete_paths=(), check=True):
    from app.services.agent.assessment_scope import register_scope
    from app.services.agent.assessment_sessions import identity_registry
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    register_scope(manager, base)
    if not writes_open:
        manager._scoped_policy_applied = True
        manager._scoped_allow_writes = False
    manager._approved_delete_paths = set(delete_paths)
    registry = identity_registry(manager)
    for name in ("A", "B"):
        registry.register(name, base, cookies={"lab_session": name})
        if check:
            out = json.loads(await manager.check_test_identity(
                name, url=base + "/whoami", field="principal_id", expected=name))
            assert out["authenticated"], out
    return manager


def _submit(manager, klass, title, target, receipt_id, severity="medium"):
    from app.services.agent.independent_verify import submit_candidate

    brain = engagement_brain_from_dict(manager._engagement_brain)
    cand = submit_candidate(brain, title=title, target=target, severity=severity,
                            vulnerability_class=klass, evidence_ids=[receipt_id])
    manager._engagement_brain = brain.to_dict()
    return cand


def _live(manager, cid):
    brain = engagement_brain_from_dict(manager._engagement_brain)
    return next(c for c in (candidate_from_dict(r) for r in brain.candidates) if c and c.id == cid)


@pytest.fixture
def no_model(monkeypatch):
    """No model verifier and no publish re-check in these tests."""
    async def stub(*_a, **_k):
        from app.services.agent.fireteam_service import SpecialistReport

        return SpecialistReport(specialist="independent_verifier", role="", mission="",
                                summary="no model in this test")

    monkeypatch.setattr("app.services.agent.fireteam_service._run_specialist", stub)
    monkeypatch.setattr("app.services.agent.independent_verify.publish_recheck_required",
                        lambda c: False)


def _xxe_ref(manager, base):
    manager._sample_refs = {"s1": {"method": "POST", "url": base + "/api/v2/items",
                                   "headers": {"content-type": "application/json"},
                                   "body": json.dumps({"sku": "A-100", "note": "hi"})}}
    return "s1"


async def _xxe(manager, base):
    return json.loads(await manager.inband_xxe_probe(_xxe_ref(manager, base), "/etc/passwd"))


async def _graphql(manager, base, identity="A", **extra):
    return await manager.test_graphql_batch(
        url=base + "/graphql", mode="limit", operation=GRAPHQL_OP, operation_type="mutation",
        count=9, identity=identity, **extra)


async def _idor(manager, base, **extra):
    return await manager.test_authz_replay(mode="read", url=base + "/api/objects/1", owner="A",
                                           actor="B", **extra)


async def _bfla(manager, base, **extra):
    return await manager.test_authz_replay(
        mode="function", url=base + "/api/accounts/B/suspend", owner="A", actor="B",
        readback_url=base + "/api/accounts/B", readback_field="status",
        cleanup={"method": "DELETE", "url": base + "/api/accounts/B/suspend"}, **extra)


async def _cswsh(manager, base):
    # w1: the operator's login is on record, so the SameSite=None; Secure session
    # cookie the lab issues makes the hijack cross-site (capped at high, not medium).
    for name in ("A", "B"):
        await manager._http_exchange("POST", base + "/login", body={"username": name},
                                     use_auth_session=False)
    return await manager.test_websocket_origin(url=base.replace("http://", "ws://") + "/live",
                                               identity="A")


# ------------------------------------------------------------- proof policy

def test_proof_kinds_classes_and_inference():
    from types import SimpleNamespace

    assert "xxe_inband_file" in PROOFS_BY_CLASS["xxe"]
    assert PROOFS_BY_CLASS["graphql_batching"] == {"graphql_batch_limit"}
    assert PROOFS_BY_CLASS["cswsh"] == {"cswsh_handshake"}
    assert {"object_authz_replay", "function_authz_replay",
            "graphql_batch_field_authz"} <= PROOFS_BY_CLASS["authorization"]
    for title, klass in (
            ("Cross-site WebSocket hijacking on /live", "cswsh"),
            ("CSWSH: foreign Origin accepted", "cswsh"),
            ("GraphQL batching bypasses the redeem attempt limit", "graphql_batching"),
            ("BFLA: a member can suspend accounts", "authorization"),
            ("IDOR on /api/objects/1", "authorization"),
            ("CSRF on profile update", "csrf")):
        assert inferred_vulnerability_class(SimpleNamespace(title=title, description="")) == klass
    cand = SimpleNamespace(title="Cross-site WebSocket hijacking", description="",
                           vulnerability_class="cswsh")
    assert proof_kind_allowed(cand, "cswsh_handshake") == (True, "")
    assert not proof_kind_allowed(cand, "quoted_replay")[0]


@pytest.mark.parametrize("flag,kind,klass", [
    ("AGENT_INBAND_XXE_PROOF", "xxe_inband_file", "xxe"),
    ("AGENT_GRAPHQL_BATCH_PROOF", "graphql_batch_limit", "graphql_batching"),
    ("AGENT_AUTHZ_REPLAY_PROOF", "object_authz_replay", "authorization"),
    ("AGENT_CSWSH_PROOF", "cswsh_handshake", "cswsh"),
])
def test_flags_off_refuse_the_proof_kind(monkeypatch, flag, kind, klass):
    from types import SimpleNamespace

    from app.core.config import settings

    cand = SimpleNamespace(title="x", description="", vulnerability_class=klass)
    assert proof_kind_allowed(cand, kind)[0]
    monkeypatch.setattr(settings, flag, False)
    assert not proof_kind_allowed(cand, kind)[0]


@pytest.mark.asyncio
async def test_flags_off_tools_refuse_and_xxe_records_no_receipt(monkeypatch):
    from app.core.config import settings

    for flag in ("AGENT_INBAND_XXE_PROOF", "AGENT_GRAPHQL_BATCH_PROOF",
                 "AGENT_AUTHZ_REPLAY_PROOF", "AGENT_CSWSH_PROOF"):
        monkeypatch.setattr(settings, flag, False)
    twin = _Twin("xxe", True)
    try:
        manager = await _manager(twin.base)
        out = await _xxe(manager, twin.base)
        assert out["ok"] and "receipt_id" not in out
        assert (await _graphql(manager, twin.base))["error"] == "graphql_batch_disabled"
        assert (await _idor(manager, twin.base))["error"] == "authz_replay_disabled"
        assert (await _cswsh(manager, twin.base))["error"] == "cswsh_disabled"
    finally:
        twin.close()


# --------------------------------------------------------- hunter receipts

@pytest.mark.asyncio
@pytest.mark.parametrize("bug_class", ["xxe", "graphql_batching", "idor", "bfla", "cswsh"])
async def test_hunter_tools_prove_positives_and_refute_near_misses(bug_class):
    run = {"xxe": _xxe, "graphql_batching": _graphql, "idor": _idor, "bfla": _bfla, "cswsh": _cswsh}
    expected_refusal = {
        "xxe": "signature is not in the attack response",
        "graphql_batching": "limiter applied inside the batch",
        "idor": "actor's request was refused",
        "bfla": "actor's request was refused",
        "cswsh": "foreign-Origin handshake was not accepted",
    }
    for vulnerable in (True, False):
        twin = _Twin(bug_class, vulnerable)
        try:
            manager = await _manager(twin.base, delete_paths={"/api/accounts/B/suspend"})
            out = await run[bug_class](manager, twin.base)
            reason = out.get("proof_reason", out.get("reason"))
            assert out["proof_confirmed"] is vulnerable, out
            if not vulnerable:
                assert expected_refusal[bug_class] in reason
            receipt_id = out.get("receipt_id") or out["evidence_id"]
            receipt = evidence_store(manager).records[receipt_id]
            assert receipt["payload"]["proof_confirmed"] is vulnerable
            if bug_class == "bfla":
                # The function was undone either way (positive: suspended then restored).
                assert receipt["payload"]["cleanup_confirmed"] is True
                assert json.loads(twin.call("GET", "/api/accounts/B")[1])["status"] == "active"
        finally:
            twin.close()


@pytest.mark.asyncio
async def test_receipt_checks_recompute_from_exchanges_not_flags():
    twin = _Twin("idor", True)
    try:
        manager = await _manager(twin.base)
        out = await _idor(manager, twin.base)
        store = evidence_store(manager)
        payload = json.loads(json.dumps(store.records[out["evidence_id"]]["payload"]))
        assert authz_replay_proof.receipt_check(store, payload) == (True, "")
        for bad, why in (
                ({**payload, "quotes": ['"owner_id": "B"']}, "not in both"),
                ({**payload, "quotes": []}, "Quote"),
                ({**payload, "owner": "B", "actor": "A"}, "not sent as"),
                ({**payload, "steps": {**payload["steps"], "anonymous": payload["steps"]["actor"]}},
                 "own recorded exchange")):
            ok, reason = authz_replay_proof.receipt_check(store, bad)
            assert not ok and why in reason, reason
        # A forged response body is what the check reads; the flag is not.
        actor = dict(store.records[payload["steps"]["actor"]])
        actor["payload"] = json.loads(json.dumps(actor["payload"]))
        actor["payload"]["response"]["body"] = actor["payload"]["response"]["body"].replace(
            '"A"', '"B"')
        store._remember(actor)
        assert payload["proof_confirmed"] is True
        assert not authz_replay_proof.receipt_check(store, payload)[0]
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_xxe_receipt_needs_one_local_entity_and_a_clean_control():
    twin = _Twin("xxe", True)
    try:
        manager = await _manager(twin.base)
        out = await _xxe(manager, twin.base)
        store = evidence_store(manager)
        payload = json.loads(json.dumps(store.records[out["receipt_id"]]["payload"]))
        assert inband_xxe_proof.receipt_check(store, payload) == (True, "")
        for bad, why in (({**payload, "file_path": "/etc/hostname"}, "no stable signature"),
                         ({**payload, "entity": "other"}, "allowlisted file"),
                         ({**payload, "steps": {"attack": payload["steps"]["control"],
                                                "control": payload["steps"]["attack"]}},
                          "exactly one external entity"),
                         ({**payload, "quotes": ["hello world!"]}, "not in the attack")):
            ok, reason = inband_xxe_proof.receipt_check(store, bad)
            assert not ok and why in reason, reason
        # The control (no DTD) shows the signature too: not a file read.
        control = dict(store.records[payload["steps"]["control"]])
        control["payload"] = json.loads(json.dumps(control["payload"]))
        control["payload"]["response"]["body"] = "root:x:0:0:root:/root:/bin/bash"
        store._remember(control)
        assert "control response also" in inband_xxe_proof.receipt_check(store, payload)[1]
    finally:
        twin.close()


def test_frame_parser_and_accept_key():
    from harness.local_harness.benchmark.class_lab_twins import ws_accept, ws_frame

    key = "dGhlIHNhbXBsZSBub25jZQ=="
    assert cswsh_proof.accept_for(key) == ws_accept(key)
    data = ws_frame(b'{"a": 1}') + ws_frame((1000).to_bytes(2, "big"), opcode=0x8) + b"tail"
    frames, closed = cswsh_proof.parse_frames(data)
    assert closed and frames[0]["payload"] == '{"a": 1}' and frames[1]["close_code"] == 1000
    # A partial frame is left for the next read.
    assert cswsh_proof.parse_frames(ws_frame(b"x" * 300)[:50]) == ([], False)
    masked = cswsh_proof.client_text_frame("subscribe")
    assert masked[1] & 0x80 and cswsh_proof.parse_frames(masked)[0][0]["payload"] == "subscribe"


# ------------------------------------------------------------- verifiers

VERIFY_CASES = {
    # bug class: (hunter, claim class, title, target path, proof kind)
    "xxe": (_xxe, "xxe", "XXE: external entity reads files on item update", "/api/v2/items",
            "xxe_inband_file"),
    "graphql_batching": (_graphql, "graphql_batching",
                         "GraphQL batching bypasses the redeem attempt limit", "/graphql",
                         "graphql_batch_limit"),
    "idor": (_idor, "authorization", "IDOR: another user reads object 1", "/api/objects/1",
             "object_authz_replay"),
    "bfla": (_bfla, "authorization", "BFLA: a member can suspend accounts",
             "/api/accounts/B/suspend", "function_authz_replay"),
    "cswsh": (_cswsh, "cswsh", "Cross-site WebSocket hijacking on /live", "/live", "cswsh_handshake"),
}
PROBE = {"xxe": inband_xxe_proof.PROBE_KIND, "graphql_batching": graphql_batch_proof.PROBE_KIND,
         "idor": authz_replay_proof.PROBE_KIND, "bfla": authz_replay_proof.PROBE_KIND,
         "cswsh": cswsh_proof.PROBE_KIND}
FRESH_KEY = {"xxe": "entity", "graphql_batching": "salt", "cswsh": "foreign_origin"}


@pytest.mark.asyncio
@pytest.mark.parametrize("bug_class", list(VERIFY_CASES))
async def test_verifier_confirms_with_fresh_values_and_caps_severity(no_model, bug_class):
    hunt, klass, title, path, kind = VERIFY_CASES[bug_class]
    twin = _Twin(bug_class, True)
    try:
        manager = await _manager(twin.base, delete_paths={"/api/accounts/B/suspend"})
        out = await hunt(manager, twin.base)
        receipt_id = out.get("receipt_id") or out["evidence_id"]
        cand = _submit(manager, klass, title, twin.base + path, receipt_id, severity="critical")
        results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        assert results[0]["status"] == "confirmed", results
        live = _live(manager, cand.id)
        assert live.verified_severity == "high" and publication_severity(live) == "high"
        store = evidence_store(manager)
        fresh = [store.records[e] for e in live.evidence_ids
                 if store.records.get(e, {}).get("kind") == PROBE[bug_class] and e != receipt_id]
        assert len(fresh) == 1 and fresh[0]["verifier_run_id"] == live.verifier_run_id
        hunter = store.records[receipt_id]["payload"]
        if bug_class in FRESH_KEY:
            assert fresh[0]["payload"][FRESH_KEY[bug_class]] != hunter[FRESH_KEY[bug_class]]
        proof = {"kind": kind, "hunter_artifact_id": receipt_id, "artifact_id": fresh[0]["id"]}
        assert validate_proof(store, live, proof, [fresh[0]["id"]]) == (True, "")
        # The pair rule fails closed: one receipt for both halves, or reversed.
        assert not validate_proof(store, live, {**proof, "artifact_id": receipt_id}, [receipt_id])[0]
        assert not validate_proof(store, live, {**proof, "hunter_artifact_id": fresh[0]["id"],
                                                "artifact_id": receipt_id}, [receipt_id])[0]
        if bug_class == "bfla":
            assert fresh[0]["payload"]["cleanup_confirmed"] is True
            assert json.loads(twin.call("GET", "/api/accounts/B")[1])["status"] == "active"
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_verifier_steps_aside_without_a_confirmed_receipt():
    twin = _Twin("idor", False)
    try:
        manager = await _manager(twin.base)
        out = await _idor(manager, twin.base)
        cand = _submit(manager, "authorization", "IDOR on object 1", twin.base + "/api/objects/1",
                       out["evidence_id"])
        from app.services.agent.evidence_store import VerificationRun

        run = VerificationRun("r1", cand.id, cand.revision, cand.nonce)
        for module in (inband_xxe_proof, graphql_batch_proof, authz_replay_proof, cswsh_proof):
            assert await module.verify_candidate(manager, cand, run) is None
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_graphql_verifier_moves_to_another_registered_identity_when_the_limiter_is_spent(no_model):
    twin = _Twin("graphql_batching", True)
    try:
        manager = await _manager(twin.base)
        out = await _graphql(manager, twin.base)
        cand = _submit(manager, "graphql_batching", "GraphQL batching bypasses the attempt limit",
                       twin.base + "/graphql", out["evidence_id"])
        results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        assert results[0]["status"] == "confirmed", results
        store = evidence_store(manager)
        receipts = [r for r in store.records.values() if r.get("kind") == graphql_batch_proof.PROBE_KIND]
        # Hunter as A; the verifier's A run is refused before any operation (429),
        # then B (registered) reproduces.
        assert [r["identity"] for r in receipts] == ["A", "A", "B"]
        assert receipts[1]["payload"]["proof_confirmed"] is False
        assert receipts[1]["payload"]["statuses"]["batch"] == 429
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_verifier_needs_write_permission_for_mutations_and_functions(no_model):
    for bug_class, hunt, klass, title, path in (
            ("graphql_batching", _graphql, "graphql_batching", "GraphQL batching bypass", "/graphql"),
            ("bfla", _bfla, "authorization", "BFLA: member suspends", "/api/accounts/B/suspend")):
        twin = _Twin(bug_class, True)
        try:
            manager = await _manager(twin.base, delete_paths={"/api/accounts/B/suspend"})
            out = await hunt(manager, twin.base)
            cand = _submit(manager, klass, title, twin.base + path, out["evidence_id"])
            manager._scoped_policy_applied = True
            manager._scoped_allow_writes = False
            sent = len(evidence_store(manager).exchange_ids())
            results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
            assert results[0]["status"] == "inconclusive"
            assert "needs write permission" in _live(manager, cand.id).proof_gap["reason"]
            # No verifier request was sent for the closed write (identity checks
            # and the post-verification reproduction are GETs elsewhere).
            new = [evidence_store(manager).records[e] for e in evidence_store(manager).exchange_ids()[sent:]]
            assert not [r for r in new if r["payload"]["request"]["method"] != "GET"]
        finally:
            twin.close()


@pytest.mark.asyncio
async def test_function_attempt_needs_write_rules_and_an_approved_undo(monkeypatch):
    import app.services.agent.write_ledger as write_ledger

    twin = _Twin("bfla", True)
    try:
        closed = await _manager(twin.base, writes_open=False)
        out = await _bfla(closed, twin.base)
        assert out["error"] == "needs_write_permission"
        assert "POST /api/accounts/B/suspend" in out["reason"]

        async def decline(*_a, **_k):
            return False

        monkeypatch.setattr(write_ledger, "ensure_delete_approved", decline)
        unapproved = await _manager(twin.base)
        before = len(evidence_store(unapproved).exchange_ids())
        out = await _bfla(unapproved, twin.base)
        assert out["error"] == "needs_write_permission" and "approval" in out["reason"]
        # Nothing was attempted: the account is untouched.
        assert len(evidence_store(unapproved).exchange_ids()) == before
        assert json.loads(twin.call("GET", "/api/accounts/B")[1])["status"] == "active"
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_authz_replay_uses_registry_identities_only_and_needs_verified_sessions():
    twin = _Twin("idor", True)
    try:
        manager = await _manager(twin.base)
        out = await manager.test_authz_replay(mode="read", url=twin.base + "/api/objects/1",
                                              owner="A", actor="C")
        assert out["error"] == "authz_replay_refused" and "Unknown test identity" in out["output"]
        out = await manager.test_authz_replay(mode="read", url=twin.base + "/api/objects/1",
                                              owner="A", actor="anonymous")
        assert out["error"] == "invalid_arguments"
        unchecked = await _manager(twin.base, check=False)
        out = await _idor(unchecked, twin.base)
        assert out["proof_confirmed"] is False and "Verify both identities" in out["reason"]
        # Read mode is read-only.
        out = await manager.test_authz_replay(mode="read", method="POST", url=twin.base + "/x",
                                              owner="A", actor="B")
        assert out["error"] == "invalid_arguments"
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_websocket_victim_session_is_cookies_only():
    from app.services.agent.assessment_sessions import identity_registry

    twin = _Twin("cswsh", True)
    try:
        manager = await _manager(twin.base)
        # An identity authenticated by a header cannot be hijacked cross-site:
        # the handshake never sends it, so the socket sees no session.
        registry = identity_registry(manager)
        registry.register("H", twin.base, headers={"X-Lab-Identity": "A"})
        out = await manager.test_websocket_origin(url=twin.base.replace("http", "ws") + "/live",
                                                  identity="H")
        assert out["proof_confirmed"] is False
        assert out["statuses"]["foreign"] == 401
    finally:
        twin.close()


def test_ledger_rows_for_function_attempts_and_graphql_mutations(monkeypatch):
    from app.services.agent.action_ledger import active_run_id

    rows = []
    monkeypatch.setattr("app.services.agent.action_ledger.append_action",
                        lambda run, aid, event, tool, **kw: rows.append((event, tool, kw["detail"])))
    token = active_run_id.set("run-v3")
    try:
        authz_replay_proof.ledger_record({
            "mode": "function", "url": "http://a.test/api/accounts/B/suspend", "method": "POST",
            "actor": "B", "statuses": {"anonymous": 401, "actor": 200},
            "readback_url": "http://a.test/api/accounts/B", "readback_field": "status",
            "cleanup_confirmed": False,
            "residual": [{"field": "status", "now": "suspended", "original": "active",
                          "reason": "x"}]}, "ev1")
        graphql_batch_proof.ledger_record({
            "operation_type": "mutation", "url": "http://a.test/graphql", "field": "redeem",
            "count": 9, "salt": "ab12", "steps": {"batch": "e1", "singles": ["e2", "e3"]}}, "ev2")
        graphql_batch_proof.ledger_record({"operation_type": "query", "steps": {}}, "ev3")
    finally:
        active_run_id.reset(token)
    assert [r[0] for r in rows] == ["authz_function_canary", "authz_function_cleanup",
                                    "graphql_batch_canary", "graphql_batch_cleanup"]
    assert "as B -> 200" in rows[0][2] and "RESIDUAL" in rows[1][2]
    assert "3 mutation request(s)" in rows[2][2]


# ------------------------------------------------- GraphQL per-operation authz

class _FieldAuthz(BaseHTTPRequestHandler):
    """A resolver that checks authorization once per HTTP request, on the first
    operation only (vulnerable), or per operation (fixed)."""

    vulnerable = True

    def log_message(self, *_a):
        pass

    def do_GET(self):
        who = "A" if "lab_session=A" in self.headers.get("Cookie", "") else "B" if (
            "lab_session=B" in self.headers.get("Cookie", "")) else "anonymous"
        self._send(200 if who != "anonymous" else 401, {"principal_id": who})

    def _send(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"null")
        query = data.get("query") if isinstance(data, dict) else ""
        import re

        out = {}
        errors = []
        for index, match in enumerate(re.finditer(r"(?:(\w+)\s*:\s*)?(me|vault)\s*\{[^}]*\}", query)):
            alias, field = match.group(1) or match.group(2), match.group(2)
            if field == "me":
                out[alias] = {"id": "B"}
            elif index == 0 or not self.vulnerable:
                out[alias] = None
                errors.append({"message": "forbidden"})
            else:
                out[alias] = {"code": "vault-code-8842-delta"}
        self._send(200, {"data": out, **({"errors": errors} if errors else {})})


@pytest.mark.asyncio
@pytest.mark.parametrize("vulnerable", [True, False])
async def test_graphql_field_authz_mode(no_model, vulnerable):
    handler = type("H", (_FieldAuthz,), {"vulnerable": vulnerable})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        manager = await _manager(base)
        out = await manager.test_graphql_batch(url=base + "/graphql", mode="field_authz",
                                               field_query="vault { code }", companion="me { id }",
                                               data_path="code", identity="B")
        assert out["proof_confirmed"] is vulnerable, out
        if not vulnerable:
            return
        assert any("vault-code-8842-delta" in q for q in out["quotes"])
        cand = _submit(manager, "authorization", "Per-operation authorization bypass in a GraphQL batch",
                       base + "/graphql", out["evidence_id"])
        results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        assert results[0]["status"] == "confirmed", results
        # Mutations are refused in this mode.
        bad = await manager.test_graphql_batch(url=base + "/graphql", mode="field_authz",
                                               field_query="mutation { drop }", companion="me { id }",
                                               data_path="code", identity="B")
        assert bad["error"] == "invalid_arguments"
    finally:
        server.shutdown()
        server.server_close()


def test_common_helpers():
    assert class_proof_common.http_origin("ws://H.test:80/live") == "http://h.test"
    assert class_proof_common.http_origin("wss://h.test:8443/x") == "https://h.test:8443"
    assert class_proof_common.json_member_quote('{"owner_id": "A", "x": 1}', "owner_id", "A") \
        == '"owner_id": "A"'
    leaks = authz_replay_proof.private_leaks(
        json.dumps({"owner_id": "A", "secret": "[redacted]", "email": "a@lab.test", "n": 1}),
        json.dumps({"owner_id": "A", "secret": "[redacted]", "email": "a@lab.test", "n": 1}),
        owner_principal="A", actor_principal="B", exclude_text=["GET /api/x"])
    assert {p for p, _v in leaks} == {"owner_id", "email"}


def test_root_cause_duplicate_keeps_the_twins_trace_binding():
    """Bug: a reworded duplicate from another cell rebound the confirmed twin's
    operation, identity and hypothesis while its coverage cell stayed, so the
    publication invariant refused it (independent_verify.submit_candidate)."""
    from app.services.agent.engagement_brain import EngagementBrain
    from app.services.agent.independent_verify import submit_candidate

    brain = EngagementBrain(target="https://app.test")
    target = "https://app.test/api/accounts/B/suspend"
    first = submit_candidate(brain, title="BFLA: member suspends accounts", target=target,
                             vulnerability_class="authorization", evidence_ids=["e1"],
                             coverage_cell_id="cov-post", operation_id="op-post", identity="B",
                             hypothesis_id="operation-post")
    second = submit_candidate(brain, title="BFLA: suspend reachable by members", target=target,
                              vulnerability_class="authorization", evidence_ids=["e2"],
                              coverage_cell_id="cov-delete", operation_id="op-delete",
                              identity="anonymous", hypothesis_id="operation-delete")
    assert second.id == first.id
    live = next(c for c in (candidate_from_dict(r) for r in brain.candidates) if c.id == first.id)
    assert (live.coverage_cell_id, live.operation_id, live.identity, live.hypothesis_id) == (
        "cov-post", "op-post", "B", "operation-post")
    assert set(live.evidence_ids) == {"e1", "e2"}


def test_matrix_replay_does_not_count_redacted_placeholders_as_leaks():
    """Bug: identity_matrix_replay.leaked_fields compared stored (redacted)
    bodies, so each principal's own token, both "[redacted]", read as a leak."""
    from app.services.agent.identity_matrix_replay import leaked_fields

    owner = json.dumps({"user_id": "u-alice-01", "token": "[redacted]"})
    actor = json.dumps({"user_id": "u-bob-002", "token": "[redacted]"})
    assert leaked_fields(owner, actor, "GET /api/me") == []
    # A real repeat of the owner's value still counts.
    assert leaked_fields(owner, owner, "GET /api/me") == ["user_id"]
