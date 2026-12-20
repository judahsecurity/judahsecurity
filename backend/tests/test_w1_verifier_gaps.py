"""w1: the gaps v3 left (docs/parity/w1-verifier-gaps.md).

1. CSWSH and SameSite: who can carry a hijack out is decided from the session
   cookie's attributes on record (the Set-Cookie that created it, else the
   registry's flags), a handshake with only the cookies a cross-site page
   sends, and optionally a real Chromium page on another loopback site.
2. IDOR: the actor's own object is found on record when the hunter does not
   name it (its traffic on the same route, its identity check, a list it read)
   and is used as the control.
3. GraphQL: subscriptions over graphql-transport-ws / graphql-ws, APQ
   registration past a persisted-only allowlist, persisted vs ad hoc
   authorization, and GET-transport batching.

The class-lab twins run on loopback. The dispatch benchmark is at the end.
"""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.services.agent import (
    authz_replay_proof,
    cswsh_proof,
    cswsh_samesite,
    graphql_batch_proof,
    graphql_transport_proof,
)
from app.services.agent.evidence_store import evidence_store
from app.services.agent.independent_verify import publication_severity, run_independent_verifiers
from app.services.agent.proof_policy import (
    PROOFS_BY_CLASS,
    V3_PROOF_MODULES,
    inferred_vulnerability_class,
    proof_kind_allowed,
    validate_proof,
)
from tests.test_s9_logic_routing import _Twin
from tests import test_v3_class_verifiers as v3
from tests.test_v3_class_verifiers import _live, _manager, _submit

no_model = v3.no_model  # the v3 fixture: no model verifier, no publish re-check


def _ws(base: str, path: str) -> str:
    return base.replace("http://", "ws://") + path


async def _login(manager, base, names=("A", "B")):
    """The operator's login, recorded (the Set-Cookie that created each session)."""
    for name in names:
        out = await manager._http_exchange("POST", base + "/login", body={"username": name},
                                           use_auth_session=False)
        assert out["response"]["status"] == 200, out


def _fresh(manager, live, kind, hunter_id):
    store = evidence_store(manager)
    return [store.records[e] for e in live.evidence_ids
            if store.records.get(e, {}).get("kind") == kind and e != hunter_id]


# =============================================================== 1. CSWSH and SameSite

def test_traffic_meta_keeps_partitioned_and_trims_attribute_names():
    from app.services.agent.traffic_meta import set_cookie_facts

    facts = set_cookie_facts("sid=abc; Path=/; SameSite = None ; Secure; Partitioned", "ns")
    assert facts["samesite"] == "none" and facts["secure"] and facts["partitioned"]
    assert "abc" not in json.dumps(facts)
    plain = set_cookie_facts("sid=abc; Path=/; HttpOnly", "ns")
    assert plain["samesite"] == "" and "partitioned" not in plain


@pytest.mark.asyncio
async def test_registry_cookie_attributes_survive_identity_requests():
    """Bug: every identity request rewrote the registry's cookies without
    HttpOnly / SameSite / Partitioned (tools._http_exchange)."""
    from app.services.agent.assessment_sessions import (
        browser_storage_state,
        cookie_jar,
        cookie_entry,
        identity_registry,
    )

    twin = _Twin("cswsh", True)
    try:
        manager = await _manager(twin.base, check=False)
        registry = identity_registry(manager)
        registry.register("C", twin.base, cookies=[{"name": "lab_session", "value": "A",
                                                    "httpOnly": True, "sameSite": "Lax"}])
        await manager._http_exchange("GET", twin.base + "/whoami", identity="C")
        stored = registry.resolve("C", twin.base)["cookies"]
        assert stored[0]["httpOnly"] is True and stored[0]["sameSite"] == "Lax"
        state = browser_storage_state(registry.resolve("C", twin.base), twin.base)
        assert state["cookies"][0]["sameSite"] == "Lax" and state["cookies"][0]["httpOnly"]
        # A Set-Cookie the jar parsed: a bare HttpOnly has the value None.
        import httpx

        response = httpx.Response(200, headers=[("set-cookie", "s=1; Path=/; HttpOnly; samesite=strict"),
                                                ("set-cookie", "t=2; Path=/")],
                                  request=httpx.Request("GET", twin.base + "/"))
        jar = cookie_jar(twin.base, [])
        jar.extract_cookies(response)
        rows = {c.name: cookie_entry(c) for c in jar.jar}
        assert rows["s"]["httpOnly"] is True and rows["s"]["sameSite"] == "Strict"
        assert rows["t"]["httpOnly"] is False and rows["t"]["sameSite_attr"] == "absent"
    finally:
        twin.close()


async def _cswsh_run(attrs, *, login=True, browser=False, monkeypatch=None, vulnerable=True):
    from harness.local_harness.benchmark import class_lab_twins

    if monkeypatch is not None and attrs is not None:
        monkeypatch.setitem(class_lab_twins.SAMESITE_COOKIE, vulnerable, attrs)
    twin = _Twin("cswsh_samesite", vulnerable)
    manager = await _manager(twin.base)
    if login:
        await _login(manager, twin.base)
    out = await manager.test_websocket_origin(url=_ws(twin.base, "/live"), identity="A",
                                              **({"browser_check": True} if browser else {}))
    return twin, manager, out


@pytest.mark.asyncio
@pytest.mark.parametrize("vulnerable,exposure,cap", [(True, "cross_site", "high"),
                                                     (False, "same_site_only", "low")])
async def test_samesite_twins_none_is_cross_site_lax_is_same_site_only(no_model, vulnerable,
                                                                       exposure, cap):
    twin, manager, out = await _cswsh_run(None, vulnerable=vulnerable)
    try:
        # The server-side flaw is the same in both twins (no Origin check).
        assert out["proof_confirmed"], out
        assert out["exposure"] == exposure and out["severity_cap"] == cap, out["output"]
        store = evidence_store(manager)
        receipt = store.records[out["evidence_id"]]["payload"]
        cookies = receipt["samesite"]["session_flags"]
        assert cookies and cookies[0]["source"] == "set_cookie"
        assert cookies[0]["samesite"] == ("none" if vulnerable else "lax")
        # The cross-site jar: sent only when a cookie is SameSite=None; Secure.
        assert ("cross_site" in out["steps"]) is vulnerable
        assert receipt["cross_site_jar"] == ("sent" if vulnerable else "empty")
        # No cookie value lands in the receipt or the handshake's cookie rows.
        foreign = store.records[out["steps"]["foreign"]]["payload"]
        assert "lab_session=A" not in json.dumps(receipt) + json.dumps(foreign)
        assert foreign["websocket"]["session_flags"][0]["name"] == "lab_session"
        cand = _submit(manager, "cswsh", "Cross-site WebSocket hijacking on /live",
                       twin.base + "/live", out["evidence_id"], severity="critical")
        results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        assert results[0]["status"] == "confirmed", results
        live = _live(manager, cand.id)
        assert live.verified_severity == cap and publication_severity(live) == cap
        text = results[0]["verifier_summary"]
        if vulnerable:
            assert "exploitable from any site" in text
        else:
            assert "same-site risk only" in text and "sibling subdomain" in text
            assert "capped at low" in text
    finally:
        twin.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("attrs,login,exposure,cap", [
    ("", True, "browser_default", "medium"),                        # no SameSite attribute
    ("SameSite=None", True, "browser_default", "medium"),           # None without Secure
    ("SameSite=None; Secure; Partitioned", True, "same_site_only", "low"),  # CHIPS
    ("SameSite=Strict", True, "same_site_only", "low"),
    (None, False, "unknown", "medium"),                             # nothing on record
])
async def test_samesite_attribute_matrix(no_model, monkeypatch, attrs, login, exposure, cap):
    twin, manager, out = await _cswsh_run(attrs, login=login, monkeypatch=monkeypatch)
    try:
        assert out["proof_confirmed"], out
        assert (out["exposure"], out["severity_cap"]) == (exposure, cap), out["output"]
        if exposure == "browser_default":
            assert "browser's default" in out["output"] and "does not apply to WebSockets" in out["output"]
        if attrs and "Partitioned" in attrs:
            assert "Partitioned" in out["output"]
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_registry_flags_are_used_when_no_set_cookie_is_on_record(no_model):
    from app.services.agent.assessment_sessions import identity_registry

    twin = _Twin("cswsh_samesite", True)
    try:
        manager = await _manager(twin.base, check=False)
        registry = identity_registry(manager)
        registry.register("A", twin.base, cookies=[{"name": "lab_session", "value": "A",
                                                    "sameSite": "None", "secure": False}])
        await manager.check_test_identity("A", url=twin.base + "/whoami", field="principal_id",
                                          expected="A")
        # secure=False in the registry: None without Secure -> browser default.
        out = await manager.test_websocket_origin(url=_ws(twin.base, "/live"), identity="A")
        assert out["exposure"] == "browser_default"
        receipt = evidence_store(manager).records[out["evidence_id"]]["payload"]
        assert receipt["samesite"]["session_flags"][0]["source"] == "identity"
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_exposure_is_rederived_from_exchanges_not_the_receipt(no_model):
    twin, manager, out = await _cswsh_run(None, vulnerable=False)
    try:
        store = evidence_store(manager)
        payload = dict(store.records[out["evidence_id"]]["payload"])
        payload["samesite"] = {"exposure": "cross_site", "cap": "high"}
        payload["cross_site_jar"] = "sent"
        assert cswsh_samesite.exposure(store, payload)["exposure"] == "same_site_only"
        # A cross_site step that carried the Lax cookie does not count.
        payload["steps"] = {**payload["steps"], "cross_site": payload["steps"]["foreign"]}
        assert cswsh_samesite.exposure(store, payload)["exposure"] == "same_site_only"
        # The stricter of the hunter's and the verifier's verdicts wins.
        high = {"exposure": "cross_site", "cap": "high"}
        low = {"exposure": "same_site_only", "cap": "low"}
        assert cswsh_samesite.stricter(high, low) is low and cswsh_samesite.stricter(low, high) is low
    finally:
        twin.close()


def test_sites_and_check_page_hosts():
    assert cswsh_samesite.site("a.b.example.com") == "example.com"
    assert cswsh_samesite.site("shop.example.co.uk") == "example.co.uk"
    assert cswsh_samesite.site("127.0.0.1") == "127.0.0.1"
    assert cswsh_samesite.cross_site_origin("http://localhost:9", "ws://127.0.0.1:8/live")
    # Ports do not make sites: another port on the same host is same-site.
    assert not cswsh_samesite.cross_site_origin("http://127.0.0.1:9", "ws://127.0.0.1:8/live")
    assert not cswsh_samesite.cross_site_origin("https://evil.example.com", "wss://app.example.com/x")
    assert cswsh_samesite.attacker_hosts("ws://127.0.0.1:8/live") == ("localhost", "127.0.0.1")
    assert cswsh_samesite.attacker_hosts("ws://localhost:8/live") == ("127.0.0.1", "localhost")
    assert cswsh_samesite.attacker_hosts("wss://app.example.com/live") == ("localhost", "")
    page = cswsh_samesite._PAGE % json.dumps("ws://h/</script><b>").replace("<", "\\u003c")
    assert "</script><b>" not in page


@pytest.mark.asyncio
async def test_browser_check_off_or_unavailable_is_recorded_not_fatal(no_model, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_CSWSH_BROWSER_CHECK", False, raising=False)
    twin, manager, out = await _cswsh_run(None, browser=True)
    try:
        assert out["proof_confirmed"] and "off (AGENT_CSWSH_BROWSER_CHECK)" in out["output"]
    finally:
        twin.close()
    monkeypatch.setattr(settings, "AGENT_CSWSH_BROWSER_CHECK", True, raising=False)

    async def broken(*_a, **_k):
        raise RuntimeError("no chromium here")

    monkeypatch.setattr(cswsh_samesite, "run_browser_check", broken)
    twin, manager, out = await _cswsh_run(None, browser=True)
    try:
        assert out["proof_confirmed"] and out["exposure"] == "cross_site"
        assert "failed: RuntimeError" in out["output"]
    finally:
        twin.close()


BROWSER = pytest.mark.skipif(os.environ.get("RUN_ASSESSMENT_BROWSER_TESTS") != "1",
                             reason="Opt-in local Chromium fixture")


@BROWSER
@pytest.mark.asyncio
@pytest.mark.parametrize("vulnerable", [True, False])
async def test_browser_check_in_chromium(no_model, monkeypatch, vulnerable):
    """A page on another loopback site opens the socket in real Chromium."""
    executable = os.environ.get("ASSESSMENT_TEST_CHROMIUM")
    if executable:
        monkeypatch.setenv("AEGIS_CHROMIUM_PATH", executable)
    from app.services.agent.scoped_assessment.browser_runtime import close_shared_browsers

    twin, manager, out = await _cswsh_run(None, browser=True, vulnerable=vulnerable)
    try:
        store = evidence_store(manager)
        receipt = store.records[out["evidence_id"]]["payload"]
        assert receipt["browser_check"] == "ran", receipt["browser_check"]
        browser = store.records[out["steps"]["browser"]]["payload"]
        same_site = store.records[out["steps"]["browser_same_site"]]["payload"]
        assert browser["source"] == "browser_websocket"
        assert browser["websocket"]["page_origin"].startswith("http://localhost:")
        assert same_site["websocket"]["page_origin"].startswith("http://127.0.0.1:")
        verdict = receipt["samesite"]
        # Chromium hides the Cookie header from DevTools' WebSocket events; the
        # server's answer (victim frames vs. the anonymous refusal) shows it.
        assert browser["websocket"]["session_header_visible"] is False
        assert out["statuses"]["anonymous"] == 401
        if vulnerable:
            # SameSite=None; Secure: Chromium on another site sent the cookie.
            assert browser["response"]["status"] == 101
            assert "browser" in verdict["observed"] and verdict["exposure"] == "cross_site"
            assert any('"principal_id": "A"' in f.get("payload", "") for f in browser["websocket"]["frames"])
        else:
            # SameSite=Lax: blocked cross-site, sent from the same site (another port).
            assert browser["response"]["status"] != 101 or not browser["websocket"]["frames"]
            assert verdict["exposure"] == "same_site_only" and verdict["browser"] == "blocked"
            assert any("same-site page" in note for note in verdict["notes"])
            assert same_site["response"]["status"] == 101
        cand = _submit(manager, "cswsh", "Cross-site WebSocket hijacking on /live",
                       twin.base + "/live", out["evidence_id"], severity="high")
        results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        assert results[0]["status"] == "confirmed", results
        assert _live(manager, cand.id).verified_severity == ("high" if vulnerable else "low")
        fresh = _fresh(manager, _live(manager, cand.id), cswsh_proof.PROBE_KIND, out["evidence_id"])
        assert fresh and "browser" in fresh[0]["payload"]["steps"]
    finally:
        twin.close()
        await close_shared_browsers()


# =============================================================== 2. IDOR: the actor's own object

async def _idor(manager, base, **extra):
    return await manager.test_authz_replay(mode="read", url=base + "/api/objects/1", owner="A",
                                           actor="B", **extra)


@pytest.mark.asyncio
@pytest.mark.parametrize("vulnerable", [True, False])
async def test_idor_finds_the_actors_own_object_from_a_list_it_read(no_model, vulnerable):
    twin = _Twin("idor", vulnerable)
    try:
        manager = await _manager(twin.base)
        # B read its own list earlier in the run (the crawl as B).
        await manager._http_exchange("GET", twin.base + "/api/objects", identity="B")
        out = await _idor(manager, twin.base)  # no actor_own_url
        assert out["actor_own"] == {"url": twin.base + "/api/objects/2", "source": "list"}, out
        assert out["statuses"]["actor_own"] == 200
        assert out["proof_confirmed"] is vulnerable, out["reason"]
        if vulnerable:
            assert "B also reads A's object" in out["control"]
            cand = _submit(manager, "authorization", "IDOR: B reads A's object 1",
                           twin.base + "/api/objects/1", out["evidence_id"])
            results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
            assert results[0]["status"] == "confirmed", results
            fresh = _fresh(manager, _live(manager, cand.id), authz_replay_proof.PROBE_KIND,
                           out["evidence_id"])
            # The verifier repeats the discovered control with a fresh request.
            assert fresh[0]["payload"]["actor_own"]["source"] == "list"
            assert fresh[0]["payload"]["steps"]["actor_own"] != out["steps"]["actor_own"]
        else:
            # The control shows B's session works: the 403 is an authorization decision.
            assert out["statuses"]["actor"] == 403
            assert "authorization holds" in out["control"]
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_idor_own_object_from_the_actors_traffic_and_never_the_owners(no_model):
    twin = _Twin("idor", True)
    try:
        manager = await _manager(twin.base)
        # B also fetched A's object (owned by A): never a candidate.
        await manager._http_exchange("GET", twin.base + "/api/objects/1", identity="B")
        await manager._http_exchange("GET", twin.base + "/api/objects/2", identity="B")
        out = await _idor(manager, twin.base)
        assert out["actor_own"]["source"] == "traffic"
        assert out["actor_own"]["url"].endswith("/api/objects/2") and out["proof_confirmed"]
        store = evidence_store(manager)
        cands = authz_replay_proof.own_object_candidates(
            store, owner_url=twin.base + "/api/objects/1", actor="B", actor_principal="B",
            owner_principal="A", identity_checks={})
        assert [c["url"] for c in cands] == [twin.base + "/api/objects/2"]
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_idor_without_anything_on_record_says_so_and_sends_no_guesses(no_model):
    twin = _Twin("idor", False)
    try:
        manager = await _manager(twin.base)
        out = await _idor(manager, twin.base)
        assert out["actor_own"] == {"url": "", "source": ""}
        assert "no own object of B found on record" in out["control"]
        store = evidence_store(manager)
        sent = [r["payload"]["request"]["url"] for r in store.records.values()
                if r.get("kind") == "http_exchange"]
        assert not [u for u in sent if "/api/objects/" in u and not u.endswith("/api/objects/1")]
    finally:
        twin.close()


class _Profiles(BaseHTTPRequestHandler):
    """/whoami -> {principal_id, user_id}; /api/users/<user_id>/profile per user."""

    USERS = {"A": "u-1001", "B": "u-2002"}
    vulnerable = True

    def _send(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        who = "A" if "lab_session=A" in self.headers.get("Cookie", "") else (
            "B" if "lab_session=B" in self.headers.get("Cookie", "") else "")
        if self.path == "/whoami":
            return self._send(200 if who else 401, {"principal_id": who,
                                                    "user_id": self.USERS.get(who)})
        owner = next((n for n, uid in self.USERS.items() if self.path == f"/api/users/{uid}/profile"), "")
        if not who:
            return self._send(401, {"error": "login"})
        if not owner:
            return self._send(404, {"error": "missing"})
        if owner != who and not self.vulnerable:
            return self._send(403, {"error": "forbidden"})
        return self._send(200, {"owner": owner, "phone": f"+1-555-01{owner}-private"})

    def log_message(self, *_a):
        pass


@pytest.mark.asyncio
async def test_idor_own_object_from_the_identity_check_response(no_model):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Profiles)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        manager = await _manager(base)
        out = await manager.test_authz_replay(mode="read", url=base + "/api/users/u-1001/profile",
                                              owner="A", actor="B")
        assert out["actor_own"] == {"url": base + "/api/users/u-2002/profile", "source": "whoami"}
        assert out["proof_confirmed"], out["reason"]
    finally:
        server.shutdown()
        server.server_close()


def test_discovered_control_must_be_the_same_route():
    assert authz_replay_proof.same_route("http://h/api/objects/1", "http://h/api/objects/2") == 3
    assert authz_replay_proof.same_route("http://h/api/objects/1", "http://h/api/other/2") == -1
    assert authz_replay_proof.same_route("http://h/api/objects/1", "http://x/api/objects/2") == -1
    assert authz_replay_proof.same_route("http://h/a/1/b", "http://h/a/2/c") == -1


@pytest.mark.asyncio
async def test_receipt_refuses_a_discovered_control_off_route_or_not_the_actors(no_model):
    twin = _Twin("idor", True)
    try:
        manager = await _manager(twin.base)
        await manager._http_exchange("GET", twin.base + "/api/objects", identity="B")
        out = await _idor(manager, twin.base)
        store = evidence_store(manager)
        payload = json.loads(json.dumps(store.records[out["evidence_id"]]["payload"]))
        assert authz_replay_proof.receipt_check(store, payload) == (True, "")
        # Swap the control for B's list (another route): refused.
        listing = next(r["id"] for r in store.records.values() if r.get("kind") == "http_exchange"
                       and r["payload"]["request"]["url"].endswith("/api/objects"))
        bad = {**payload, "steps": {**payload["steps"], "actor_own": listing}}
        assert "same route" in authz_replay_proof.receipt_check(store, bad)[1]
    finally:
        twin.close()


# =============================================================== 3. GraphQL

SUB = 'subscription { orderUpdates(userId: "A") { userId orderId shippingAddress } }'


async def _subscription(manager, base, protocol="graphql-transport-ws", query=SUB):
    return await manager.test_graphql_transport(mode="subscription", url=_ws(base, "/graphql"),
                                                protocol=protocol, query=query, owner="A", actor="B")


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["graphql-transport-ws", "graphql-ws"])
@pytest.mark.parametrize("vulnerable", [True, False])
async def test_graphql_subscription_authorization(no_model, protocol, vulnerable):
    twin = _Twin("graphql_subscription", vulnerable)
    try:
        manager = await _manager(twin.base)
        out = await _subscription(manager, twin.base, protocol)
        assert out["proof_confirmed"] is vulnerable, out["reason"]
        store = evidence_store(manager)
        receipt = store.records[out["evidence_id"]]["payload"]
        # Owner control delivered its own event; anonymous got nothing.
        assert receipt["events"]["owner"] == 1 and receipt["events"]["anonymous"] == 0
        anon = store.records[out["steps"]["anonymous"]]["payload"]["websocket"]
        assert anon["accepted_subprotocol"] == protocol
        if not vulnerable:
            assert receipt["events"]["actor"] == 0
            return
        assert any("lab-private-address-of-A" in q or '"userId": "A"' in q for q in out["quotes"])
        sent = [f for f in store.records[out["steps"]["actor"]]["payload"]["websocket"]["frames"]
                if f["direction"] == "sent"]
        assert [json.loads(f["payload"])["type"] for f in sent] == [
            "connection_init", "subscribe" if protocol == "graphql-transport-ws" else "start"]
        cand = _submit(manager, "authorization", "GraphQL subscription: B receives A's order events",
                       twin.base + "/graphql", out["evidence_id"], severity="critical")
        results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        assert results[0]["status"] == "confirmed", results
        live = _live(manager, cand.id)
        assert live.verified_severity == "high"
        fresh = _fresh(manager, live, graphql_transport_proof.PROBE_KIND, out["evidence_id"])
        assert fresh[0]["payload"]["salt"] != receipt["salt"]
        proof = {"kind": "graphql_subscription_authz", "hunter_artifact_id": out["evidence_id"],
                 "artifact_id": fresh[0]["id"]}
        assert validate_proof(store, live, proof, [fresh[0]["id"]]) == (True, "")
        assert not validate_proof(store, live, {**proof, "artifact_id": out["evidence_id"]},
                                  [out["evidence_id"]])[0]
    finally:
        twin.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("vulnerable", [True, False])
async def test_graphql_apq_registration_bypass(no_model, vulnerable):
    twin = _Twin("graphql_apq", vulnerable)
    try:
        manager = await _manager(twin.base)
        out = await manager.test_graphql_transport(mode="apq", url=twin.base + "/graphql",
                                                   selection="me { id email }", identity="A")
        assert out["proof_confirmed"] is vulnerable, out["reason"]
        if not vulnerable:
            assert "register" in out["reason"]
            return
        assert any(q.lower().startswith("only persisted queries") for q in out["quotes"])
        cand = _submit(manager, "graphql_persisted_query",
                       "APQ registration bypasses the persisted-query allowlist",
                       twin.base + "/graphql", out["evidence_id"])
        results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        assert results[0]["status"] == "confirmed", results
        store = evidence_store(manager)
        hunter = store.records[out["evidence_id"]]["payload"]
        fresh = _fresh(manager, _live(manager, cand.id), graphql_transport_proof.PROBE_KIND,
                       out["evidence_id"])
        # A new alias, so a new document and hash the server never saw.
        assert fresh[0]["payload"]["alias"] != hunter["alias"]
        # Tampering: a registration whose hash is not the document's fails closed.
        tampered = json.loads(json.dumps(hunter))
        tampered["document"] = tampered["document"].replace("email", "id")
        assert not graphql_transport_proof.receipt_check(store, tampered)[0]
    finally:
        twin.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("vulnerable", [True, False])
async def test_graphql_persisted_vs_adhoc_authorization(no_model, vulnerable):
    from harness.local_harness.benchmark.class_lab_twins import REPORT_DOC

    twin = _Twin("graphql_persisted_authz", vulnerable)
    try:
        manager = await _manager(twin.base)
        out = await manager.test_graphql_transport(
            mode="persisted_authz", url=twin.base + "/graphql", query=REPORT_DOC,
            persisted_id_field="id", persisted_id="QuarterlyReport", data_path="report.margin",
            identity="B")
        assert out["proof_confirmed"] is vulnerable, out["reason"]
        if not vulnerable:
            assert "no per-form authorization difference" in out["reason"]
            return
        assert "the persisted form returns report.margin" in out["output"]
        cand = _submit(manager, "authorization",
                       "Persisted GraphQL operation skips the report authorization check",
                       twin.base + "/graphql", out["evidence_id"])
        results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        assert results[0]["status"] == "confirmed", results
    finally:
        twin.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("vulnerable", [True, False])
async def test_graphql_get_transport_batching(no_model, vulnerable):
    twin = _Twin("graphql_get_batch", vulnerable)
    try:
        manager = await _manager(twin.base)
        out = await manager.test_graphql_batch(
            url=twin.base + "/graphql", mode="limit", transport="get",
            operation='checkVoucher(code: "{{canary}}") { ok grant }', operation_type="query",
            count=9, identity="anonymous")
        assert out["proof_confirmed"] is vulnerable, out
        store = evidence_store(manager)
        batch = store.records[out["steps"]["batch"]]["payload"]["request"]
        assert batch["method"] == "GET" and "?query=" in batch["url"] and not batch["body"]
        if not vulnerable:
            return
        assert store.records[out["evidence_id"]]["payload"]["transport"] == "get"
        cand = _submit(manager, "graphql_batching", "GraphQL batching over GET bypasses the limit",
                       twin.base + "/graphql", out["evidence_id"])
        results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        assert results[0]["status"] == "confirmed", results
        fresh = _fresh(manager, _live(manager, cand.id), graphql_batch_proof.PROBE_KIND,
                       out["evidence_id"])
        assert fresh[-1]["payload"]["transport"] == "get"
    finally:
        twin.close()


def test_graphql_transport_arguments_fail_closed():
    norm = graphql_transport_proof.normalize_params
    base = {"url": "ws://h/graphql", "owner": "A", "actor": "B"}
    assert norm({**base, "mode": "subscription", "query": SUB})[0]
    for query in ('mutation { drop }', 'subscription { a } mutation { b }', 'query { me { id } }'):
        assert norm({**base, "mode": "subscription", "query": query})[0] is None
    assert norm({**base, "mode": "subscription", "query": SUB, "actor": "A"})[0] is None
    assert norm({"mode": "apq", "url": "http://h/graphql", "selection": "me { id }"})[0]
    assert norm({"mode": "apq", "url": "http://h/graphql",
                 "selection": "mutation { x }"})[0] is None
    q = "query { report { secret } }"
    ok = {"mode": "persisted_authz", "url": "http://h/graphql", "query": q,
          "data_path": "report.secret"}
    assert norm(ok)[0]["persisted_id"] == graphql_transport_proof.sha256(q)
    assert norm({**ok, "persisted_id": "0" * 64})[0] is None  # not the document's hash
    assert norm({**ok, "persisted_id_field": "id", "persisted_id": "bad id!"})[0] is None
    batch = graphql_batch_proof.normalize_params
    assert batch({"url": "http://h/graphql", "mode": "limit", "transport": "get",
                  "operation": 'redeem(code: "{{canary}}") { ok }',
                  "operation_type": "mutation"})[0] is None
    assert batch({"url": "http://h/graphql", "mode": "limit", "transport": "get", "style": "array",
                  "operation": 'x(code: "{{canary}}") { ok }'})[0] is None


def test_proof_policy_kinds_classes_and_flags(monkeypatch):
    from types import SimpleNamespace

    from app.core.config import settings

    assert PROOFS_BY_CLASS["graphql_persisted_query"] == {"graphql_apq_bypass"}
    assert {"graphql_subscription_authz", "graphql_persisted_authz"} <= PROOFS_BY_CLASS["authorization"]
    for kind in ("graphql_subscription_authz", "graphql_apq_bypass", "graphql_persisted_authz"):
        assert V3_PROOF_MODULES[kind] == "graphql_transport_proof"
    assert inferred_vulnerability_class(SimpleNamespace(
        title="APQ registration bypasses the persisted query allowlist", vulnerability_class="",
        description="")) == "graphql_persisted_query"
    cand = SimpleNamespace(title="APQ bypass", description="", vulnerability_class="graphql_persisted_query")
    assert proof_kind_allowed(cand, "graphql_apq_bypass") == (True, "")
    monkeypatch.setattr(settings, "AGENT_GRAPHQL_TRANSPORT_PROOF", False, raising=False)
    assert not proof_kind_allowed(cand, "graphql_apq_bypass")[0]


@pytest.mark.asyncio
async def test_flag_off_tool_refuses_and_verifier_steps_aside(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_GRAPHQL_TRANSPORT_PROOF", False, raising=False)
    twin = _Twin("graphql_apq", True)
    try:
        manager = await _manager(twin.base)
        out = await manager.test_graphql_transport(mode="apq", url=twin.base + "/graphql",
                                                   selection="me { id }", identity="A")
        assert out["error"] == "graphql_transport_disabled"
        assert await graphql_transport_proof.verify_candidate(manager, object(), None) is None
    finally:
        twin.close()


def test_tool_is_granted_to_the_graphql_lane_and_the_verifier():
    from app.services.agent.fireteam_service import _SPECIALISTS_BY_NAME as PROFILES
    from app.services.agent.fireteam_service import SENDS_HTTP_TOOLS

    assert "test_graphql_transport" in PROFILES["graphql_api"].allowed_tools
    assert "test_graphql_transport" in PROFILES["independent_verifier"].allowed_tools
    assert "test_graphql_transport" in SENDS_HTTP_TOOLS


# =============================================================== the twin benchmark (dispatch)
#
# The v2/v3 machinery (tests/test_v2_routing_fixes.py): the twin on loopback,
# observed as the crawler would, A and B registered and checked, the real
# fireteam_dispatch with a scripted lane, the real independent verifier, the
# publish gate and the s6 scorer. The lane plans below are the w1 tools.

GQL_ME = {"query": "query { me { id } }"}
W1_STEPS = {
    "cswsh_samesite": [("WS", "/live", None)],
    "graphql_subscription": [("POST", "/graphql", GQL_ME)],
    "graphql_apq": [("POST", "/graphql", None)],  # filled in below (the allowlisted hash)
    "graphql_persisted_authz": [("POST", "/graphql", {"id": "QuarterlyReport"})],
    "graphql_get_batch": [("POST", "/graphql", GQL_ME)],
}
W1_TARGET = {"cswsh_samesite": "websocket", "graphql_subscription": "graphql",
             "graphql_apq": "graphql", "graphql_persisted_authz": "graphql",
             "graphql_get_batch": "graphql"}
W1_LANE = {"cswsh_samesite": "auth_logic", "graphql_subscription": "graphql_api",
           "graphql_apq": "graphql_api", "graphql_persisted_authz": "graphql_api",
           "graphql_get_batch": "graphql_api"}
W1_PROBE = {"cswsh_samesite": cswsh_proof.PROBE_KIND,
            "graphql_subscription": graphql_transport_proof.PROBE_KIND,
            "graphql_apq": graphql_transport_proof.PROBE_KIND,
            "graphql_persisted_authz": graphql_transport_proof.PROBE_KIND,
            "graphql_get_batch": graphql_batch_proof.PROBE_KIND}


async def _second_technique(spec, call, common, cell):
    """Each closing verdict rests on two techniques (the weak-negative re-check)."""
    if cell["test_type"] == "websocket":
        from tests.test_v2_routing_fixes import FOREIGN_ORIGIN, WS_HEADERS

        await call("replay_http_request", method="GET", url=spec.base + cell["path"],
                   headers={**WS_HEADERS, "Origin": FOREIGN_ORIGIN}, **common)
    else:
        await call("replay_http_request", method="POST", url=spec.base + "/graphql",
                   headers={"Content-Type": "application/json"}, body=GQL_ME, **common)


async def _plan_cswsh_samesite(spec, cell, call, linked, common):
    out = await call("test_websocket_origin", url=_ws(spec.base, cell["path"]), identity="A",
                     coverage_cell_id=cell.get("id", ""), **linked)
    await _second_technique(spec, call, common, cell)
    evidence = str((out.get("steps") or {}).get("foreign") or "")
    claim = ("cswsh", "Cross-site WebSocket hijacking on /live", spec.base + cell["path"],
             out.get("evidence_id")) if out.get("proof_confirmed") else None
    if out.get("proof_confirmed") and out.get("exposure") == "cross_site":
        return "in_focus", evidence, "", claim
    if claim:
        # The server takes any Origin, but no other site can send the session
        # cookie: the cell's cross-site hypothesis is refuted. The same-site
        # risk is still reported on its own (not bound to the refuted cell);
        # the verifier caps it at low and says why.
        klass, title, target, receipt = claim
        inv, sub = await spec.tool(spec._directive, cell, "submit_finding_candidate",
                                   title=title, severity="medium", target=target,
                                   vulnerability_class=klass, evidence_ids=[receipt],
                                   specialist=spec._directive.specialist)
        spec.submitted.append((klass, inv.success, str(sub)[:200]))
    return "tested_clean", evidence, f"cross-site refuted: {out.get('exposure')}", None


async def _plan_graphql(spec, cell, call, linked, common):
    from harness.local_harness.benchmark.class_lab_twins import REPORT_DOC

    base = spec.base
    if spec.bug_class == "graphql_subscription":
        out = await call("test_graphql_transport", mode="subscription", url=_ws(base, "/graphql"),
                         protocol="graphql-transport-ws", query=SUB, owner="A", actor="B",
                         coverage_cell_id=cell.get("id", ""), **linked)
        claim = ("authorization", "GraphQL subscription authorization: B receives A's order events",
                 base + "/graphql", out.get("evidence_id"))
        # The step sent as the cell's own identity backs the cell.
        evidence_step = {"A": "owner", "B": "actor"}.get(cell.get("identity"), "anonymous")
    elif spec.bug_class == "graphql_apq":
        out = await call("test_graphql_transport", mode="apq", url=base + "/graphql",
                         selection="catalog { name region }", identity=cell.get("identity"),
                         **linked)
        claim = ("graphql_persisted_query", "APQ registration bypasses the persisted query allowlist",
                 base + "/graphql", out.get("evidence_id"))
        evidence_step = "register"
    elif spec.bug_class == "graphql_persisted_authz":
        out = await call("test_graphql_transport", mode="persisted_authz", url=base + "/graphql",
                         query=REPORT_DOC, persisted_id_field="id", persisted_id="QuarterlyReport",
                         data_path="report.margin", identity=cell.get("identity"), **linked)
        claim = ("authorization", "Persisted GraphQL operation skips the report authorization check",
                 base + "/graphql", out.get("evidence_id"))
        evidence_step = "persisted_1"
    else:
        out = await call("test_graphql_batch", url=base + "/graphql", mode="limit", transport="get",
                         operation='checkVoucher(code: "{{canary}}") { ok grant }',
                         operation_type="query", count=9, identity="anonymous",
                         coverage_cell_id=cell.get("id", ""), **linked)
        claim = ("graphql_batching", "GraphQL batching over GET bypasses the voucher attempt limit",
                 base + "/graphql", out.get("evidence_id"))
        evidence_step = "batch"
    await _second_technique(spec, call, common, cell)
    evidence = str((out.get("steps") or {}).get(evidence_step) or "")
    if out.get("proof_confirmed"):
        return "in_focus", evidence, "", claim
    return ("tested_clean" if out.get("success") else ""), evidence, out.get("reason", ""), None


W1_BENCHMARK: dict = {}


@pytest.fixture
def w1_twins(monkeypatch):
    import hashlib

    from harness.local_harness.benchmark.class_lab_twins import APQ_ALLOWED_DOC
    from tests import test_v2_routing_fixes as v2

    steps = dict(W1_STEPS)
    steps["graphql_apq"] = [("POST", "/graphql", {"extensions": {"persistedQuery": {
        "version": 1, "sha256Hash": hashlib.sha256(APQ_ALLOWED_DOC.encode()).hexdigest()}}})]
    for name in W1_STEPS:
        monkeypatch.setitem(v2.TWIN_STEPS, name, steps[name])
        monkeypatch.setitem(v2.TARGET_CLASS, name, W1_TARGET[name])
        monkeypatch.setitem(v2.TWIN_LANE, name, W1_LANE[name])
        monkeypatch.setitem(v2.EXTRA_PLANS, name, _plan_cswsh_samesite
                            if name == "cswsh_samesite" else _plan_graphql)
    return v2


@pytest.mark.asyncio
@pytest.mark.parametrize("bug_class", list(W1_STEPS))
async def test_w1_twins_through_dispatch_verifier_gate_and_scorer(monkeypatch, tmp_path, w1_twins,
                                                                  bug_class):
    from app.services.agent.independent_verify import candidate_from_dict

    v2 = w1_twins
    lane = W1_LANE[bug_class]
    for vulnerable in (True, False):
        polarity = "positive" if vulnerable else "negative"
        base, brain, cells, script, seen = await v2._dispatch_twin(monkeypatch, bug_class, vulnerable)
        manager = script.manager_ref
        assert cells, f"{bug_class}: no {W1_TARGET[bug_class]} cell was opened"
        assert {c["specialist"] for c in cells} == {lane}
        assert script.refused == [] and {s for s, _k, _t in script.calls} == {lane}
        same_site_only = bug_class == "cswsh_samesite" and not vulnerable
        # The Lax near miss: the lane refuted the cross-site hypothesis, and the
        # same-site-only candidate it reported (confirmed at low) holds the cell.
        expected = "in_focus" if vulnerable or same_site_only else "tested_clean"
        assert {c["status"] for c in cells} == {expected}, [(c["path"], c["identity"], c["status"],
                                                             c.get("reason")) for c in cells]
        case, scored, published = v2._publish_and_score(
            f"{bug_class}-{polarity}", base, brain, tmp_path / polarity, manager, monkeypatch)
        assert case["specialist"] == lane
        candidates = [c for c in (candidate_from_dict(r) for r in brain.candidates or []) if c]
        store = evidence_store(manager)
        receipts = [r for r in store.records.values() if r.get("kind") == W1_PROBE[bug_class]]
        if vulnerable or same_site_only:
            assert [c.status for c in candidates] == ["confirmed"], script.submitted
            assert len([r for r in receipts if r["payload"].get("proof_confirmed")]) >= 2
            assert len(published) == 1
        if vulnerable:
            assert scored["metrics"]["verified_true_positives"] == 1
            assert scored["status"] == "pass" and scored["miss_reason"] is None, scored
        else:
            assert scored["status"] == "pass", scored
            assert scored["negative_with_evidence"] or same_site_only, scored
            assert scored["metrics"]["false_positives"] == 0
            if same_site_only:
                # Reported, but only as a same-site risk at low: tolerated.
                assert candidates[0].verified_severity == "low"
                assert [t["severity"] for t in scored["tolerated"]] == ["low"]
            else:
                assert candidates == [] and published == []
        W1_BENCHMARK[f"{bug_class}-{polarity}"] = {
            "lane": lane, "cells": [(c["method"], c["path"], c["status"]) for c in cells],
            "tools": sorted({t for _s, _k, t in script.calls}),
            "candidate": [c.status for c in candidates],
            "severity": [c.verified_severity for c in candidates],
            "receipts": len(receipts), "published": len(published), "status": scored["status"],
            "tolerated": len(scored.get("tolerated") or []),
            "vtp": scored["metrics"]["verified_true_positives"]}
    print("\nw1 twin benchmark:", json.dumps({k: v for k, v in W1_BENCHMARK.items()
                                               if k.startswith(bug_class)}, indent=1))


def test_scorer_tolerates_only_the_named_low_finding(tmp_path):
    from harness.local_harness.benchmark.class_lab_manifest import build_manifest
    from harness.local_harness.product_class_benchmark import score_case

    base = "http://127.0.0.1:9"
    case = next(c for c in build_manifest(base)["cases"] if c["id"] == "cswsh_samesite-negative")
    assert case["tolerated_findings"][0]["max_severity"] == "low"

    def score(severity, title="Cross-site WebSocket hijacking on /live"):
        run_dir = tmp_path / severity / case["run_dir"]
        run_dir.mkdir(parents=True)
        (run_dir / "product_assessment.json").write_text(json.dumps({
            "target": base, "scope": base, "complete": True,
            "ledger_metrics": {"receipt_complete": True}}))
        (run_dir / "agent_ledger.json").write_text(json.dumps([{"status": "completed", "hypotheses": [
            {"specialist": "auth_logic", "attempts": 1, "evidence_ids": ["e1"], "state": "proven"}]}]))
        (run_dir / "findings.jsonl").write_text(json.dumps({
            "title": title, "type": "vulnerability", "severity": severity, "confidence": "confirmed",
            "url": base + "/live", "raw_data": {"poc": {"confirmed": True, "endpoint": base + "/live",
                                                        "response_snippet": "x"}}}) + "\n")
        return score_case(case, tmp_path / severity)

    low = score("low")
    assert low["status"] == "pass" and len(low["tolerated"]) == 1
    medium = score("medium")
    assert medium["status"] == "fail" and medium["metrics"]["false_positives"] == 1
    assert score("info")["status"] == "pass"


# =============================================================== bugs found nearby

def test_registry_cookies_reach_dotless_hosts():
    """Bug: http.cookiejar matches host-only cookies against "<host>.local" for a
    dotless host, so an identity registered on localhost or a Docker service
    name never sent its cookies there."""
    import httpx

    from app.services.agent.assessment_sessions import (
        browser_storage_state,
        cookie_entry,
        cookie_jar,
        effective_host,
    )

    assert effective_host("localhost") == "localhost.local"
    assert effective_host("127.0.0.1") == "127.0.0.1" and effective_host("app.test") == "app.test"
    for host in ("localhost", "juice-shop", "127.0.0.1", "app.test"):
        url = f"http://{host}:3000/"
        jar = cookie_jar(url, [{"name": "sid", "value": "abc"}])
        request = httpx.Request("GET", url)
        jar.set_cookie_header(request)
        assert request.headers.get("cookie") == "sid=abc", host
        # And after the round trip through the registry entry.
        again = cookie_jar(url, [cookie_entry(c) for c in jar.jar])
        request = httpx.Request("GET", url)
        again.set_cookie_header(request)
        assert request.headers.get("cookie") == "sid=abc", host
        state = browser_storage_state({"cookies": [cookie_entry(c) for c in jar.jar]}, url)
        assert [c["domain"] for c in state["cookies"]] == [host]


def test_fragmented_websocket_messages_are_reassembled():
    from harness.local_harness.benchmark.class_lab_twins import ws_frame

    def frame(payload: bytes, opcode: int, fin: bool) -> bytes:
        raw = ws_frame(payload, opcode)
        return bytes([raw[0] & 0x7F | (0x80 if fin else 0)]) + raw[1:]

    message = json.dumps({"type": "next", "payload": {"data": {"owner": "A", "note": "x" * 40}}})
    a, b = message[:20].encode(), message[20:].encode()
    data = frame(a, 0x1, False) + ws_frame(b"", 0x9) + frame(b, 0x0, True) + ws_frame(b"\x03\xe8", 0x8)
    frames, closed = cswsh_proof.parse_frames(data)
    assert closed and frames[0]["payload"] == message and frames[0]["size"] == len(message)
    assert [f["opcode"] for f in frames] == [1, 8]


def test_quoted_cookie_hash_matches_its_set_cookie():
    """Bug: Set-Cookie hashes were taken with quotes stripped, request cookies
    with them kept, so a quoted session cookie never matched its Set-Cookie."""
    from app.services.agent.traffic_meta import compute

    set_meta = compute({"request": {"method": "POST", "url": "http://h/login"},
                        "response": {"headers": {"set-cookie": 'sid="abc123"; Path=/; SameSite=Lax'}}},
                       "ns")
    sent_meta = compute({"request": {"method": "GET", "url": "http://h/live",
                                     "headers": {"cookie": 'sid="abc123"'}}, "response": {}}, "ns")
    assert sent_meta["creds"] == ["c:" + set_meta["set_cookies"][0]["h"]]
