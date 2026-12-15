"""GraphQL, WebSocket and gRPC assessment tools against local fake servers."""

from __future__ import annotations

import base64
import json
import re
from urllib.parse import parse_qs

import httpx
import pytest
import pytest_asyncio

from app.services.agent import request_budget
from app.services.agent.assessment_scope import register_scope
from app.services.agent.assessment_sessions import identity_registry
from app.services.agent.evidence_store import VerificationRun, evidence_store, verification_run
from app.services.agent.protocol_common import PROTOCOL_SPECIALIST_TOOLS, PROTOCOL_TOOLS
from app.services.agent.tools import ASMToolsManager

GQL = "https://app.test/graphql"


# ---------------------------------------------------------------------------
# Fake GraphQL server (httpx MockTransport)
# ---------------------------------------------------------------------------

def _t(kind, name=None, of=None):
    return {"kind": kind, "name": name, "ofType": of}


def _field(name, type_ref, args=()):
    return {"name": name, "type": type_ref, "args": [{"name": a, "type": t} for a, t in args]}


INTROSPECTION = {"__schema": {
    "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "subscriptionType": None,
    "types": [
        {"kind": "OBJECT", "name": "Query", "fields": [
            _field("user", _t("OBJECT", "User"), [("id", _t("NON_NULL", of=_t("SCALAR", "ID")))]),
            _field("me", _t("OBJECT", "User")),
            _field("search", _t("LIST", of=_t("OBJECT", "User")), [("term", _t("SCALAR", "String"))]),
        ], "inputFields": None, "enumValues": None, "possibleTypes": None},
        {"kind": "OBJECT", "name": "Mutation", "fields": [
            _field("updateUser", _t("OBJECT", "User"), [("id", _t("NON_NULL", of=_t("SCALAR", "ID"))),
                                                        ("name", _t("NON_NULL", of=_t("SCALAR", "String")))]),
        ], "inputFields": None, "enumValues": None, "possibleTypes": None},
        {"kind": "OBJECT", "name": "User", "fields": [
            _field("id", _t("SCALAR", "ID")), _field("name", _t("SCALAR", "String")),
            _field("email", _t("SCALAR", "String")), _field("friend", _t("OBJECT", "User")),
        ], "inputFields": None, "enumValues": None, "possibleTypes": None},
        {"kind": "SCALAR", "name": "ID", "fields": None, "inputFields": None, "enumValues": None,
         "possibleTypes": None},
        {"kind": "SCALAR", "name": "String", "fields": None, "inputFields": None, "enumValues": None,
         "possibleTypes": None},
    ]}}
ROOT = {"Query": {"user": "User", "me": "User", "search": "[User]"}, "Mutation": {"updateUser": "User"}}
USER_FIELDS = {"id", "name", "email", "friend"}


class FakeGraphQL:
    def __init__(self):
        self.vulnerable = True
        self.introspection = True
        self.requests = []
        self.users = {"1": {"id": "1", "name": "Alice Owner", "email": "alice@corp.test", "owner": "a"},
                      "2": {"id": "2", "name": "Bob Other", "email": "bob@corp.test", "owner": "b"}}

    def public(self, user):
        return {k: v for k, v in user.items() if k != "owner"}

    def suggestion_errors(self, root, words):
        errors, data = [], {}
        for word in words:
            known = ROOT[root].get(word)
            if known:
                errors.append({"message": f'Field "{word}" of type "{known}" must have a selection of '
                                          f'subfields. Did you mean "{word} {{ ... }}"?'})
                if word in ("user", "updateUser"):
                    errors.append({"message": f'Field "{word}" argument "id" of type "ID!" is required, '
                                              "but it was not provided."})
                continue
            close = [f for f in ROOT[root] if f[:3].lower() == word[:3].lower()]
            hint = (" Did you mean " + " or ".join(f'"{c}"' for c in close) + "?") if close else ""
            errors.append({"message": f'Cannot query field "{word}" on type "{root}".{hint}'})
        return {"errors": errors, "data": data or None}

    def execute(self, query, variables, identity):
        if "__schema" in query and "AegisIntrospection" in query:
            if not self.introspection:
                return {"errors": [{"message": "GraphQL introspection is not allowed"}]}
            return {"data": INTROSPECTION}
        aliases = re.findall(r"(a\d+): __typename", query)
        if aliases:
            return {"data": {a: "Query" for a in aliases}}
        if re.fullmatch(r"\s*query \{ __typename \}\s*", query):
            return {"data": {"__typename": "Query"}}
        nested = re.fullmatch(r"\{\s*(\w+)(?:\([^)]*\))?\s*\{([^}]*)\}\s*\}", query.strip())
        if nested and "$" not in query:
            bad = [w for w in nested.group(2).split() if w not in USER_FIELDS]
            return {"errors": [{"message": f'Cannot query field "{w}" on type "User".'} for w in bad],
                    "data": None}
        bare = re.fullmatch(r"\s*(mutation\s*)?\{([\w\s]+)\}\s*", query)
        if bare:
            return self.suggestion_errors("Mutation" if bare.group(1) else "Query", bare.group(2).split())
        if "updateUser(" in query:
            user = self.users[str(variables["id"])]
            if not self.vulnerable and user["owner"] != identity:
                return {"errors": [{"message": "Forbidden"}], "data": {"updateUser": None}}
            user["name"] = variables["name"]
            return {"data": {"updateUser": self.public(user)}}
        if "search(" in query:
            term = str(variables.get("term"))
            if "'" in term:
                return {"errors": [{"message": "You have an error in your SQL syntax near ''"}]}
            match = re.fullmatch(r"\{\{(\d+)\*(\d+)\}\}", term)
            if match:
                term = str(int(match.group(1)) * int(match.group(2)))
            return {"data": {"search": [{"id": "0", "name": f"No results for {term}"}]}}
        if re.search(r"\bme\b", query):
            if identity == "anonymous":
                return {"errors": [{"message": "Unauthenticated"}], "data": {"me": None}}
            user = next(u for u in self.users.values() if u["owner"] == identity)
            depth = query.count("friend {")
            node = {"__typename": "User"}
            for _ in range(depth):
                node = {"friend": node}
            return {"data": {"me": {**self.public(user), **node}}}
        if "user(" in query:
            user = self.users.get(str(variables.get("id")))
            if user is None:
                return {"errors": [{"message": "Not found"}], "data": {"user": None}}
            if identity == "anonymous" or (not self.vulnerable and user["owner"] != identity):
                return {"errors": [{"message": "Forbidden"}], "data": {"user": None}}
            return {"data": {"user": self.public(user)}}
        return {"errors": [{"message": "Unsupported test query"}]}

    def handle(self, request: httpx.Request) -> httpx.Response:
        cookie = request.headers.get("cookie", "")
        identity = "a" if "sid=a" in cookie else "b" if "sid=b" in cookie else "anonymous"
        if request.url.path == "/me":
            return httpx.Response(200, json={"principal": identity})
        if request.url.host == "grpcweb.test":
            return grpc_web_handler(request)
        self.requests.append((request.method, identity))
        if request.method == "GET":
            params = parse_qs(request.url.query.decode())
            body = {"query": params["query"][0],
                    "variables": json.loads(params.get("variables", ["{}"])[0])}
        else:
            body = json.loads(request.content)
        if isinstance(body, list):
            return httpx.Response(200, json=[self.execute(b["query"], b.get("variables") or {}, identity)
                                             for b in body])
        return httpx.Response(200, json=self.execute(body["query"], body.get("variables") or {}, identity))


@pytest.fixture
def graphql(monkeypatch):
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    server = FakeGraphQL()
    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient",
                        lambda **kw: original(transport=httpx.MockTransport(server.handle), **kw))
    manager = ASMToolsManager()
    register_scope(manager, "app.test", "grpcweb.test", "127.0.0.1")
    return manager, server


async def _identities(manager, target="https://app.test"):
    for name in ("a", "b"):
        await manager.register_test_identity(
            name, target, cookies=[{"name": "sid", "value": name, "sameSite": "None"}])
        result = json.loads(await manager.check_test_identity(name, f"{target}/me", "principal", name))
        assert result["authenticated"]


USER_QUERY = "query GetUser($id: ID!) { user(id: $id) { id name email } }"


def test_protocol_tools_are_registered_documented_and_granted():
    from app.services.agent.content_shield import TARGET_CONTENT_TOOLS
    from app.services.agent.fireteam_service import get_specialist
    from app.services.agent.prompts import TOOL_PHASE_MAP, all_tool_docs, is_tool_allowed_in_phase

    manager = ASMToolsManager()
    docs = all_tool_docs()
    for name in PROTOCOL_TOOLS:
        assert callable(manager.get_tool(name)), name
        assert name in docs and name in TOOL_PHASE_MAP and name in TARGET_CONTENT_TOOLS
    assert is_tool_allowed_in_phase("graphql_introspect", "informational")
    assert not is_tool_allowed_in_phase("graphql_authz_compare", "informational")
    for specialist, tools in PROTOCOL_SPECIALIST_TOOLS.items():
        profile = get_specialist(specialist)
        assert profile is not None, specialist
        assert set(tools) <= set(profile.allowed_tools)
        assert all(profile.allowed_tools.count(name) == 1 for name in tools)


@pytest.mark.asyncio
async def test_graphql_introspection_operations_and_evidence(graphql):
    manager, _ = graphql
    result = json.loads(await manager.graphql_introspect(GQL))
    assert result["introspection"] == "enabled"
    assert {"kind": "query", "field": "user", "id_args": ["id"]} in result["id_argument_targets"]
    store = evidence_store(manager)
    assert store.records[result["evidence_ids"][0]]["kind"] == "http_exchange"
    ops = json.loads(await manager.graphql_operations(GQL, kind="all"))
    user_op = next(op for op in ops["operations"] if op["field"] == "user")
    assert user_op["variables"] == {"id": "1"}
    assert "user(id: $id)" in user_op["query"] and "email" in user_op["query"]
    mutation = next(op for op in ops["operations"] if op["field"] == "updateUser")
    assert mutation["kind"] == "mutation" and mutation["string_args"] == ["name"]
    sent = json.loads(await manager.graphql_request(GQL, user_op["query"], user_op["variables"]))
    assert sent["errors"] == ["Forbidden"] and sent["transport"] == "POST"


@pytest.mark.asyncio
async def test_graphql_field_suggestion_fallback(graphql):
    manager, server = graphql
    server.introspection = False
    result = json.loads(await manager.graphql_introspect(GQL))
    assert result["introspection"] == "disabled"
    schema = result["schema"]
    assert schema["source"] == "field_suggestions"
    assert any(f.startswith("user(id: ID!)") for f in schema["query_fields"])
    assert any(f.startswith("search") for f in schema["query_fields"])
    assert any(f.startswith("updateUser") for f in schema["mutation_fields"])
    assert len(result["evidence_ids"]) <= 14


@pytest.mark.asyncio
async def test_graphql_authz_compare_proves_cross_identity_read(graphql):
    manager, server = graphql
    await _identities(manager)
    result = json.loads(await manager.graphql_authz_compare(
        GQL, USER_QUERY, owner_identity="a", other_identities=["b"], variables={"id": "1"}))
    rows = {row["identity"]: row for row in result["comparisons"]}
    assert rows["anonymous"]["verdict"] == "denied"
    assert rows["b"]["verdict"] == "same_data" and rows["b"]["proof_confirmed"]
    assert result["proof_confirmed"]
    proof = evidence_store(manager).records[result["proof_evidence_id"]]
    assert proof["kind"] == "scoped_protocol_proof" and proof["payload"]["proof_confirmed"] is True

    server.vulnerable = False
    patched = json.loads(await manager.graphql_authz_compare(
        GQL, USER_QUERY, owner_identity="a", other_identities=["b"], variables={"id": "1"}))
    assert not patched["proof_confirmed"]
    assert {r["identity"]: r for r in patched["comparisons"]}["b"]["verdict"] == "denied"


@pytest.mark.asyncio
async def test_graphql_proof_record_passes_verifier_gate(graphql):
    manager, _ = graphql
    await _identities(manager)
    run = VerificationRun("verify-run", "cand-1", 1, "nonce-1")
    token = verification_run.set(run)
    try:
        result = json.loads(await manager.graphql_authz_compare(
            GQL, USER_QUERY, owner_identity="a", other_identities=["b"], variables={"id": "1"},
            include_anonymous=False))
    finally:
        verification_run.reset(token)
    ok, reason = evidence_store(manager).validate(
        [result["proof_evidence_id"]], candidate_id="cand-1", revision=1, run_id="verify-run", target=GQL)
    assert ok, reason


@pytest.mark.asyncio
async def test_graphql_mutation_readback_and_idor(graphql):
    manager, server = graphql
    await _identities(manager)
    mutation = "mutation Up($id: ID!, $name: String!) { updateUser(id: $id, name: $name) { id name } }"
    result = json.loads(await manager.graphql_authz_compare(
        GQL, mutation, owner_identity="a", other_identities=["b"], include_anonymous=False,
        variables={"id": "1", "name": "aegis-marker-1234"},
        readback={"query": USER_QUERY, "variables": {"id": "1"}, "marker": "aegis-marker-1234"}))
    attacker = {r["identity"]: r for r in result["comparisons"]}["b"]
    assert attacker["owner_readback_has_marker"] and result["proof_confirmed"]

    idor = json.loads(await manager.graphql_idor_probe(
        GQL, USER_QUERY, id_variable="id", candidate_ids=["1", "3"], identity="b", owner_identity="a",
        variables={"id": "2"}))
    rows = {row["id"]: row for row in idor["results"]}
    assert rows["1"]["proof_confirmed"] and not rows["3"].get("proof_confirmed")
    assert idor["proof_confirmed"]


@pytest.mark.asyncio
async def test_graphql_queries_use_get_when_writes_are_closed(graphql):
    manager, server = graphql
    manager._scoped_policy_applied = True  # operator policy without allow_writes
    result = json.loads(await manager.graphql_request(GQL, USER_QUERY, {"id": "1"}))
    assert result["transport"] == "GET" and server.requests[-1][0] == "GET"
    with pytest.raises(ValueError, match="operator-approved"):
        await manager.graphql_request(
            GQL, "mutation { updateUser(id: \"1\", name: \"x\") { id } }")
    with pytest.raises(ValueError, match="Out-of-scope"):
        await manager.graphql_request("https://evil.test/graphql", USER_QUERY, {"id": "1"})


@pytest.mark.asyncio
async def test_graphql_injection_and_abuse_probes(graphql):
    manager, _ = graphql
    await _identities(manager)
    await manager.graphql_introspect(GQL)
    injected = json.loads(await manager.graphql_injection_probe(
        GQL, "query S($term: String) { search(term: $term) { id name } }", variable="term",
        variables={"term": "shoes"}))
    kinds = {s["signal"] for s in injected["signals"]}
    assert {"sql_error", "template_evaluation"} <= kinds and injected["proof_confirmed"]
    abuse = json.loads(await manager.graphql_abuse_probe(GQL, identity="a", max_batch=5, max_aliases=20,
                                                         max_depth=6))
    assert abuse["results"]["batch"]["batching_accepted"]
    assert abuse["results"]["alias"]["alias_limit_enforced"] is False
    assert abuse["results"]["depth"]["executed"]
    assert set(abuse["weaknesses"]) == {"batch", "alias", "depth"}


# ---------------------------------------------------------------------------
# WebSocket (real local websockets server)
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def ws_server():
    pytest.importorskip("websockets")
    from websockets.asyncio.server import serve
    from websockets.http11 import Response
    from websockets.datastructures import Headers

    state = {"strict_origin": False, "handshakes": []}
    profiles = {"a": {"id": "1", "email": "alice@corp.test", "balance": 4242},
                "b": {"id": "2", "email": "bob@corp.test", "balance": 1717}}

    def process_request(connection, request):
        origin = request.headers.get("Origin")
        state["handshakes"].append({"origin": origin, "cookie": request.headers.get("Cookie", "")})
        if state["strict_origin"] and origin != f"http://127.0.0.1:{state['port']}":
            return Response(403, "Forbidden", Headers([("Content-Length", "0")]), b"")
        return None

    async def handler(connection):
        cookie = connection.request.headers.get("Cookie", "")
        who = "a" if "sid=a" in cookie else "b" if "sid=b" in cookie else None
        await connection.send(json.dumps({"type": "hello"}))
        async for raw in connection:
            message = json.loads(raw)
            if message.get("action") == "whoami":
                await connection.send(json.dumps(profiles[who] if who else {"error": "unauthenticated"}))
            elif message.get("action") == "profile":
                owner = next((k for k, v in profiles.items() if v["id"] == message.get("id")), None)
                await connection.send(json.dumps(profiles[owner] if owner and who else {"error": "denied"}))

    async with serve(handler, "127.0.0.1", 0, process_request=process_request) as server:
        state["port"] = server.sockets[0].getsockname()[1]
        yield state


async def _ws_manager(state, monkeypatch):
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    manager = ASMToolsManager()
    register_scope(manager, "127.0.0.1")
    target = f"http://127.0.0.1:{state['port']}"
    for name in ("a", "b"):
        await manager.register_test_identity(
            name, target, cookies=[{"name": "sid", "value": name, "sameSite": "None"}])
        # Identity verification has its own HTTP tests; mark these verified.
        identity_registry(manager).resolve(name, target)["authenticated"] = True
    return manager, f"ws://127.0.0.1:{state['port']}/socket"


@pytest.mark.asyncio
async def test_websocket_session_replay_and_metering(ws_server, monkeypatch):
    manager, url = await _ws_manager(ws_server, monkeypatch)
    budget = request_budget.RequestBudget(limit=100, reserve=0)
    token = request_budget.current_request_budget.set(budget)
    try:
        session = json.loads(await manager.websocket_session(url, messages=[{"action": "whoami"}],
                                                              identity="a", receive_timeout=0.5))
        assert budget.used == 2  # handshake + one message
    finally:
        request_budget.current_request_budget.reset(token)
    assert session["accepted"] and session["status"] == 101
    assert {"type": "hello"} in session["received"]
    assert ws_server["handshakes"][-1]["cookie"] == "sid=a"
    assert ws_server["handshakes"][-1]["origin"] == f"http://127.0.0.1:{ws_server['port']}"
    record = evidence_store(manager).records[session["evidence_id"]]
    assert record["kind"] == "http_exchange"
    assert record["payload"]["request"]["protocol"] == "websocket"
    assert record["payload"]["request"]["headers"]["Cookie"] == "[redacted]"

    replay = json.loads(await manager.websocket_replay(
        session["capture_id"], mutations=[{"index": 0, "message": {"action": "profile", "id": "2"}}],
        identity="a"))
    assert not replay["same_replies"] and replay["new_reply_values"] > 0


@pytest.mark.asyncio
async def test_websocket_authz_compare_and_cswsh(ws_server, monkeypatch):
    manager, url = await _ws_manager(ws_server, monkeypatch)
    compared = json.loads(await manager.websocket_authz_compare(
        url, [{"action": "profile", "id": "1"}], owner_identity="a", other_identities=["b"],
        receive_timeout=0.5))
    rows = {row["identity"]: row for row in compared["comparisons"]}
    assert rows["b"]["proof_confirmed"] and rows["anonymous"]["verdict"] in ("different", "denied")

    hijack = json.loads(await manager.websocket_origin_check(url, identity="a", messages=[{"action": "whoami"}],
                                                             receive_timeout=0.5))
    assert hijack["verdict"] == "cswsh_confirmed" and hijack["proof_confirmed"]
    assert ws_server["handshakes"][-2]["origin"] == "https://aegis-cswsh-probe.invalid"

    ws_server["strict_origin"] = True
    fixed = json.loads(await manager.websocket_origin_check(url, identity="a", messages=[{"action": "whoami"}],
                                                            receive_timeout=0.5))
    assert fixed["verdict"] == "origin_enforced" and not fixed["proof_confirmed"]
    assert fixed["foreign"]["status"] == 403


@pytest.mark.asyncio
async def test_websocket_scope_and_write_rules(ws_server, monkeypatch):
    manager, url = await _ws_manager(ws_server, monkeypatch)
    with pytest.raises(ValueError, match="Out-of-scope"):
        await manager.websocket_session("ws://localhost:1/socket")
    manager._scoped_policy_applied = True
    with pytest.raises(ValueError, match="operator-approved"):
        await manager.websocket_session(url, messages=["hi"])
    passive = json.loads(await manager.websocket_session(url, receive_timeout=0.3))
    assert passive["accepted"]


# ---------------------------------------------------------------------------
# gRPC: native in-process server with reflection, and gRPC-Web over MockTransport
# ---------------------------------------------------------------------------

def _grpc_descriptors():
    from google.protobuf import descriptor_pb2, descriptor_pool
    from google.protobuf.message_factory import GetMessageClass

    proto = descriptor_pb2.FileDescriptorProto(name="aegis/users.proto", package="aegis.test", syntax="proto3")
    request = proto.message_type.add(name="GetUserRequest")
    request.field.add(name="id", number=1, type=descriptor_pb2.FieldDescriptorProto.TYPE_STRING,
                      label=descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL)
    user = proto.message_type.add(name="User")
    for number, name in enumerate(("id", "name", "email"), start=1):
        user.field.add(name=name, number=number, type=descriptor_pb2.FieldDescriptorProto.TYPE_STRING,
                       label=descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL)
    service = proto.service.add(name="UserService")
    service.method.add(name="GetUser", input_type=".aegis.test.GetUserRequest", output_type=".aegis.test.User")
    pool = descriptor_pool.DescriptorPool()
    pool.Add(proto)
    return (proto, pool, GetMessageClass(pool.FindMessageTypeByName("aegis.test.GetUserRequest")),
            GetMessageClass(pool.FindMessageTypeByName("aegis.test.User")))


GRPC_USERS = {"1": ("Alice Owner", "alice@corp.test", "a"), "2": ("Bob Other", "bob@corp.test", "b")}


def grpc_web_handler(request: httpx.Request) -> httpx.Response:
    from grpc_reflection.v1alpha import reflection_pb2

    from app.services.agent.grpc_assessment import grpc_web_decode, grpc_web_frame

    proto, _, Request, User = _grpc_descriptors()
    messages, _ = grpc_web_decode(request.content.decode())
    if request.url.path.endswith("/ServerReflectionInfo"):
        if ".v1." in request.url.path:
            body = grpc_web_frame(b"grpc-status: 12\r\ngrpc-message: unknown service\r\n", 0x80)
            return httpx.Response(200, content=base64.b64encode(body), headers={"content-type": "application/grpc-web-text"})
        ask = reflection_pb2.ServerReflectionRequest.FromString(messages[0])
        reply = reflection_pb2.ServerReflectionResponse()
        if ask.list_services:
            reply.list_services_response.service.add(name="aegis.test.UserService")
        else:
            reply.file_descriptor_response.file_descriptor_proto.append(proto.SerializeToString())
        payload = reply.SerializeToString()
    else:
        cookie = request.headers.get("cookie", "")
        who = "a" if "sid=a" in cookie else "b" if "sid=b" in cookie else None
        user_id = Request.FromString(messages[0]).id
        if not who:
            body = grpc_web_frame(b"grpc-status: 16\r\ngrpc-message: login required\r\n", 0x80)
            return httpx.Response(200, content=base64.b64encode(body))
        name, email, _ = GRPC_USERS[user_id]
        payload = User(id=user_id, name=name, email=email).SerializeToString()
    body = grpc_web_frame(payload) + grpc_web_frame(b"grpc-status: 0\r\n", 0x80)
    return httpx.Response(200, content=base64.b64encode(body), headers={"content-type": "application/grpc-web-text"})


@pytest.mark.asyncio
async def test_grpc_web_reflection_invoke_and_authz(graphql):
    pytest.importorskip("google.protobuf")
    pytest.importorskip("grpc_reflection")
    manager, _ = graphql
    await _identities(manager, "https://grpcweb.test")
    listing = json.loads(await manager.grpc_list_services("https://grpcweb.test", transport="grpc-web"))
    assert listing["reflection"] == "enabled"
    method = listing["services"][0]["methods"][0]
    assert method["method"] == "aegis.test.UserService/GetUser"
    assert method["request_template"] == {"id": "aegis"}
    called = json.loads(await manager.grpc_invoke("https://grpcweb.test", "aegis.test.UserService/GetUser",
                                                  {"id": "1"}, identity="b"))
    assert called["grpc_status"] == "OK" and called["response"]["email"] == "alice@corp.test"
    assert evidence_store(manager).records[called["evidence_id"]]["kind"] == "http_exchange"
    compared = json.loads(await manager.grpc_authz_compare(
        "https://grpcweb.test", "aegis.test.UserService/GetUser", owner_identity="a",
        other_identities=["b"], message={"id": "1"}))
    rows = {row["identity"]: row for row in compared["comparisons"]}
    assert rows["anonymous"]["verdict"] == "denied" and rows["anonymous"]["grpc_status"] == "UNAUTHENTICATED"
    assert rows["b"]["proof_confirmed"] and compared["proof_confirmed"]


@pytest.mark.asyncio
async def test_grpc_native_reflection_and_invoke(monkeypatch):
    grpc = pytest.importorskip("grpc")
    from grpc_reflection.v1alpha import reflection

    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    _, pool, Request, User = _grpc_descriptors()
    seen = []

    async def get_user(request, context):
        metadata = dict(context.invocation_metadata())
        seen.append(metadata.get("cookie", ""))
        if "sid=" not in metadata.get("cookie", ""):
            await context.abort(grpc.StatusCode.UNAUTHENTICATED, "login required")
        name, email, _ = GRPC_USERS[request.id]
        return User(id=request.id, name=name, email=email)

    server = grpc.aio.server()
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler("aegis.test.UserService", {
        "GetUser": grpc.unary_unary_rpc_method_handler(
            get_user, request_deserializer=Request.FromString, response_serializer=User.SerializeToString),
    }),))
    reflection.enable_server_reflection(("aegis.test.UserService", reflection.SERVICE_NAME), server, pool=pool)
    port = server.add_insecure_port("127.0.0.1:0")
    await server.start()
    try:
        manager = ASMToolsManager()
        register_scope(manager, "127.0.0.1")
        target = f"http://127.0.0.1:{port}"
        for name in ("a", "b"):
            await manager.register_test_identity(name, target, cookies={"sid": name})
            identity_registry(manager).resolve(name, target)["authenticated"] = True
        budget = request_budget.RequestBudget(limit=100, reserve=0)
        token = request_budget.current_request_budget.set(budget)
        try:
            listing = json.loads(await manager.grpc_list_services(target, transport="grpc"))
            reflection_calls = budget.used
        finally:
            request_budget.current_request_budget.reset(token)
        assert listing["transport"] == "grpc" and reflection_calls >= 2
        assert any(s["service"] == "aegis.test.UserService" for s in listing["services"])
        called = json.loads(await manager.grpc_invoke(target, "aegis.test.UserService/GetUser", {"id": "2"},
                                                      identity="a", transport="grpc"))
        assert called["response"] == {"id": "2", "name": "Bob Other", "email": "bob@corp.test"}
        assert seen[-1] == "sid=a"
        record = evidence_store(manager).records[called["evidence_id"]]
        assert record["payload"]["request"]["url"].endswith("/aegis.test.UserService/GetUser")
        assert record["payload"]["response"]["status"] == 200
        denied = json.loads(await manager.grpc_invoke(target, "aegis.test.UserService/GetUser", {"id": "2"},
                                                      transport="grpc"))
        assert denied["grpc_status"] == "UNAUTHENTICATED"
        assert evidence_store(manager).records[denied["evidence_id"]]["payload"]["response"]["status"] == 401
        manager._scoped_policy_applied = True
        with pytest.raises(ValueError, match="operator-approved"):
            await manager.grpc_invoke(target, "aegis.test.UserService/GetUser", {"id": "2"}, transport="grpc")
    finally:
        await server.stop(None)
