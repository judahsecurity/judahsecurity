"""Shared plumbing for the GraphQL, WebSocket and gRPC assessment tools.

Every protocol request goes through the same controls as the HTTP probes:

* scope: ``assert_url_in_scope`` on the HTTP(S) equivalent of the target URL
  (``ws://`` -> ``http://``, ``wss://`` -> ``https://``, gRPC targets are
  given as ``http(s)://host:port``), plus ``assert_method_allowed`` for
  anything that can change state (GraphQL mutations and POST transport,
  WebSocket message sends, every gRPC method call: gRPC is always HTTP POST);
* metering: HTTP traffic uses ``ASMToolsManager._http_exchange`` (budget hooks
  on the assessment httpx client); WebSocket and native gRPC traffic acquire
  one request-budget unit and one egress-governor slot per handshake, message
  or call (``metered``);
* proxy: ``assessment_httpx_options`` for HTTP, and the same
  ``AEGIS_ASSESSMENT_PROXY_URL`` / CA bundle for WebSocket (``proxy=``) and
  native gRPC (``grpc.http_proxy``);
* evidence: each exchange is an ``http_exchange`` record (``protocol`` says
  which), and comparisons add one ``scoped_protocol_proof`` record whose
  ``proof_confirmed`` the finding gate's verifier path checks.

This module imports nothing heavy so ``prompts.py`` and ``fireteam_service.py``
can read the catalog constants below cheaply.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

# ---------------------------------------------------------------------------
# Tool catalog (registered by tools.py, documented by prompts.py, granted to
# specialists by fireteam_service.py)
# ---------------------------------------------------------------------------

GRAPHQL_TOOLS = (
    "graphql_introspect",
    "graphql_operations",
    "graphql_request",
    "graphql_authz_compare",
    "graphql_idor_probe",
    "graphql_injection_probe",
    "graphql_abuse_probe",
    "graphql_subscribe",
    "graphql_subscription_authz_compare",
)
WEBSOCKET_TOOLS = (
    "websocket_session",
    "websocket_replay",
    "websocket_authz_compare",
    "websocket_origin_check",
)
GRPC_TOOLS = (
    "grpc_list_services",
    "grpc_invoke",
    "grpc_authz_compare",
)
PROTOCOL_TOOLS = GRAPHQL_TOOLS + WEBSOCKET_TOOLS + GRPC_TOOLS

_DISCOVERY = ("graphql_introspect", "graphql_operations", "graphql_request", "graphql_subscribe",
              "websocket_session", "grpc_list_services")
PROTOCOL_TOOL_PHASES = {
    name: (["informational", "exploitation", "post_exploitation"] if name in _DISCOVERY
           else ["exploitation", "post_exploitation"])
    for name in PROTOCOL_TOOLS
}

_AUTHZ = ("graphql_authz_compare", "graphql_idor_probe", "graphql_subscription_authz_compare",
          "websocket_authz_compare", "grpc_authz_compare")
_READ = ("graphql_introspect", "graphql_operations", "graphql_request", "graphql_subscribe",
         "websocket_session", "websocket_replay", "grpc_list_services", "grpc_invoke")
_INJECT = ("graphql_introspect", "graphql_operations", "graphql_request", "graphql_subscribe",
           "graphql_injection_probe", "websocket_session", "websocket_replay",
           "grpc_list_services", "grpc_invoke")
PROTOCOL_SPECIALIST_TOOLS = {
    "graphql_api": PROTOCOL_TOOLS,
    "api_authz": _READ + _AUTHZ,
    "auth_logic": _READ + _AUTHZ + ("websocket_origin_check",),
    "business_logic": _READ + _AUTHZ,
    "app_mapper": ("graphql_introspect", "graphql_operations", "websocket_session",
                   "grpc_list_services"),
    "injection": _INJECT,
    "sqli": _INJECT,
    "server_injection": _INJECT,
    "independent_verifier": _READ + _AUTHZ + ("graphql_injection_probe",
                                              "websocket_origin_check"),
}

PROTOCOL_TOOL_DOCS = """
### GraphQL / WebSocket / gRPC protocol tools
Every request is scope-checked, counted against the request ceiling, sent through the assessment proxy and recorded as an http_exchange (cite its evidence_id). Comparison tools also record a scoped_protocol_proof; proof_confirmed=true is still only a candidate for independent verification. State-changing sends (GraphQL mutations/POST, WebSocket messages, gRPC calls) follow the operator write rules; GraphQL queries fall back to GET when POST is not allowed. Identities are names from register_test_identity ("anonymous", "legacy" also accepted); verify them with check_test_identity before an authorization proof.
- **graphql_introspect**: Fetch and store the schema of a GraphQL endpoint. Args: url, identity?. Falls back to field-suggestion probing ("Did you mean") when introspection is disabled; returns root fields, ID-like args and evidence_ids.
- **graphql_operations**: Generate schema-aware query/mutation/subscription documents with variable templates from the stored schema (no traffic). Args: url, kind? (query|mutation|subscription|all), field?, limit?.
- **graphql_request**: Send one GraphQL query or mutation over HTTP. Args: url, query, variables?, operation_name?, identity?, hypothesis_id?. Subscriptions use graphql_subscribe.
- **graphql_authz_compare**: Run the same query or mutation as owner_identity and each of other_identities (and anonymous unless include_anonymous=false) and compare data; a non-owner receiving the owner's distinctive values is proof_confirmed. For a mutation pass readback={query, variables?, marker} so a write by another identity is proven by the owner's readback. A subscription document is handed to graphql_subscription_authz_compare. Args: url, query, variables?, owner_identity, other_identities, readback?, hypothesis_id?.
- **graphql_subscribe**: Run one GraphQL subscription over WebSocket (graphql-transport-ws or legacy subscriptions-transport-ws, negotiated; connection_init/ack, ping/pong handled) as an identity and collect events. Args: url (ws(s):// or the http(s) endpoint), document (or field from the stored schema), variables?, identity?, protocol? (auto|graphql-transport-ws|graphql-ws), max_messages? (<=50), max_seconds? (<=30), connection_params? (no credentials), hypothesis_id?.
- **graphql_subscription_authz_compare**: Subscribe as owner_identity, other_identities and anonymous at the same time; once all are acknowledged, optionally run trigger={query, variables?, identity? (default owner), url?} over HTTP so the server publishes an event; a non-owner receiving the owner's distinctive event values is proof_confirmed. Args: url, owner_identity, other_identities, document (or field), variables?, trigger?, max_messages?, max_seconds?, hypothesis_id?.
- **graphql_idor_probe**: Swap an ID argument through candidate_ids (max 10) as identity; with owner_identity each ID is first read as the owner and compared. Args: url, query, variables, id_variable, candidate_ids, identity, owner_identity?, hypothesis_id?.
- **graphql_injection_probe**: Bounded SQL/NoSQL/template payloads in one string variable against a baseline; SQL error families and boolean differentials are leads, a computed template product is proof. Args: url, query, variables, variable, identity?, hypothesis_id?.
- **graphql_abuse_probe**: Bounded checks for array batching, alias amplification and missing depth limits (one request each). Args: url, identity?, checks? (batch, alias, depth), max_batch? (<=25), max_aliases? (<=100), max_depth? (<=10). Hardening observations, not impact proof.
- **websocket_session**: Connect to a ws(s):// URL as an identity (cookies/headers), capture the handshake, send messages (strings or JSON) and collect replies. Returns capture_id for replay. Args: url, messages?, identity?, origin? (default same origin), subprotocols?, receive_timeout?, max_receive?, hypothesis_id?.
- **websocket_replay**: Replay a captured session's sent messages, optionally as another identity, with mutations [{index, message} | {index, replace:[old,new]} | {index, set:{"/json/pointer": value}}]; reports how replies changed. Args: capture_id, mutations?, identity?, origin?, hypothesis_id?.
- **websocket_authz_compare**: Send the same messages as owner_identity and other_identities over separate connections and compare replies (proof when a non-owner receives the owner's distinctive values). Args: url, messages, owner_identity, other_identities, origin?, hypothesis_id?.
- **websocket_origin_check**: Cross-site WebSocket hijacking check: handshake as a cookie-authenticated identity with its own Origin, a foreign Origin and anonymously; proof when the foreign-origin connection is accepted and receives the identity's data. Args: url, identity, messages?, foreign_origin?, hypothesis_id?.
- **grpc_list_services**: List gRPC services and methods (call_type unary/server_streaming/client_streaming/bidi_streaming) with JSON request templates, from server reflection or, without reflection, from an operator-uploaded kind=proto artifact (FileDescriptorSet or .proto files; no traffic). Args: target (http(s)://host:port, or a gRPC-Web base URL), transport? (auto|grpc|grpc-web), identity?, descriptor_artifact_id?.
- **grpc_invoke**: Call one method with JSON-mapped message(s). Unary and server-streaming take message; client-streaming and bidi take messages=[...] (<=25, native gRPC only); streaming responses are collected up to max_responses (<=50) within max_seconds (<=30). gRPC-Web carries unary and server-streaming only. Args: target, method ("pkg.Service/Method"), message?, messages?, identity?, transport?, metadata?, max_responses?, max_seconds?, descriptor_artifact_id?, hypothesis_id?.
- **grpc_authz_compare**: Call the same method (unary or streaming) as owner_identity and other_identities and compare responses (all collected stream messages). Args: target, method, message or messages, owner_identity, other_identities, transport?, max_responses?, max_seconds?, descriptor_artifact_id?, hypothesis_id?.
"""

MAX_COMPARE_IDENTITIES = 4
PREVIEW_CHARS = 4000


# ---------------------------------------------------------------------------
# URLs and scope
# ---------------------------------------------------------------------------

def http_equivalent(url: str) -> str:
    """ws(s):// -> http(s):// so the HTTP scope, origin and evidence rules apply."""
    parts = urlsplit(str(url or "").strip())
    scheme = {"ws": "http", "wss": "https"}.get(parts.scheme.lower(), parts.scheme.lower())
    return urlunsplit((scheme, parts.netloc, parts.path or "/", parts.query, ""))


def check_scope(manager, url: str, method: str = "GET") -> str:
    """Scope + operator method rules for a protocol URL; returns the HTTP equivalent."""
    from app.services.agent.assessment_scope import assert_method_allowed, assert_url_in_scope
    from app.services.agent.evidence_store import origin

    http_url = http_equivalent(url)
    origin(http_url)
    assert_url_in_scope(manager, http_url)
    if method.upper() != "GET":
        assert_method_allowed(manager, http_url, method)
    return http_url


def method_allowed(manager, http_url: str, method: str) -> bool:
    from app.services.agent.assessment_scope import assert_method_allowed

    try:
        assert_method_allowed(manager, http_url, method)
    except ValueError:
        return False
    return True


@asynccontextmanager
async def metered(http_url: str):
    """One request-budget unit plus an egress-governor slot for non-httpx traffic.

    Yields a dict; set ``status`` to an HTTP-like status so a 429/503 starts the
    governor's per-host cooldown.
    """
    from app.services.agent import request_budget
    from app.services.agent.egress_governor import current_governor

    await request_budget.acquire_async()
    governor = current_governor()
    if governor is not None:
        await governor.acquire_async(http_url)
    outcome: dict = {"status": None}
    try:
        yield outcome
    finally:
        if governor is not None:
            governor.release(http_url, outcome.get("status"))


async def meter_extra(http_url: str) -> None:
    """One more request-budget unit for a further message on an already metered stream."""
    from app.services.agent import request_budget

    await request_budget.acquire_async()


async def proxy_ready(http_url: str) -> None:
    from app.services.agent.assessment_proxy import assessment_proxy_url
    from app.services.agent.assessment_proxy_bootstrap import ensure_assessment_proxy_ready

    if assessment_proxy_url():
        await ensure_assessment_proxy_ready(http_url)


def verification_headers() -> dict:
    from app.services.agent.evidence_store import verification_run

    run = verification_run.get()
    return {"X-Aegis-Verify": run.nonce} if run else {}


# ---------------------------------------------------------------------------
# Identities
# ---------------------------------------------------------------------------

def identity_material(manager, identity: str, http_url: str) -> tuple[dict, str, dict]:
    """(headers, cookie header, info) for a non-httpx transport.

    ``info`` says whether the identity was verified with check_test_identity and
    whether it authenticates by cookie (what a browser would attach cross-site).
    """
    import httpx

    from app.services.agent.assessment_sessions import cookie_jar, identity_registry
    from app.services.agent.evidence_store import origin

    name = str(identity or "anonymous")
    if name == "anonymous":
        return {}, "", {"identity": name, "verified": False, "auth_via": "none"}
    if name == "legacy":
        session = getattr(manager, "_auth_session", None) or {}
        try:
            same = origin(str(session.get("target") or "")) == origin(http_url)
        except ValueError:
            same = False
        if session.get("authenticated") is not True or not same:
            raise ValueError("Legacy identity requires an authenticated session on this origin")
    else:
        session = identity_registry(manager).resolve(name, http_url)
    headers = {str(k): str(v) for k, v in (session.get("headers") or {}).items()
               if str(k).lower() not in {"host", "content-length", "connection", "upgrade"}}
    jar = cookie_jar(http_url, session.get("cookies") or [])
    request = httpx.Request("GET", http_url)
    jar.set_cookie_header(request)
    cookie = request.headers.get("cookie", "")
    auth_via = "cookie" if cookie else ("header" if headers else "none")
    if cookie and any(k.lower() == "authorization" for k in headers):
        auth_via = "cookie+header"
    return headers, cookie, {"identity": name, "verified": bool(session.get("authenticated")),
                             "auth_via": auth_via}


def identity_verified(manager, identity: str, http_url: str) -> bool:
    try:
        return bool(identity_material(manager, identity, http_url)[2]["verified"])
    except ValueError:
        return False


def compare_identities(owner: str, others: Iterable[str], include_anonymous: bool) -> list[str]:
    owner = str(owner or "").strip()
    if not owner or owner == "anonymous":
        raise ValueError("owner_identity must be a registered test identity")
    rows = []
    for name in list(others or []) + (["anonymous"] if include_anonymous else []):
        name = str(name or "").strip()
        if name and name != owner and name not in rows:
            rows.append(name)
    if not rows:
        raise ValueError("At least one identity other than the owner is required")
    return rows[:MAX_COMPARE_IDENTITIES]


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

def record_exchange(manager, *, protocol: str, http_url: str, method: str,
                    request_headers: dict, request_body: Any, status: int,
                    response_headers: dict, response_body: Any, identity: str,
                    hypothesis_id: str = "", success: bool = True,
                    extra: dict | None = None) -> str:
    """Record a WebSocket / native gRPC exchange in the same shape as _http_exchange."""
    from app.services.agent.evidence_store import evidence_store

    def text(value):
        return value if isinstance(value, str) else json.dumps(value, default=str)

    request_text, response_text = text(request_body), text(response_body)
    exchange = {
        "request": {"method": method, "url": http_url, "identity": identity,
                    "protocol": protocol, "headers": dict(request_headers or {}),
                    "body": request_text, "body_len": len(request_text)},
        "response": {"status": int(status or 0), "url": http_url,
                     "headers": dict(response_headers or {}), "body": response_text,
                     "body_preview": response_text[:PREVIEW_CHARS],
                     "length": len(response_text)},
    }
    if extra:
        exchange["protocol_detail"] = extra
    artifact_id = evidence_store(manager).record(
        "http_exchange", exchange, target=http_url, identity=identity,
        hypothesis_id=hypothesis_id, success=success)
    if method.upper() in {"POST", "PUT", "PATCH"}:
        from app.services.agent.write_ledger import record_write

        record_write(method, http_url, int(status or 0), headers=response_headers,
                     body=response_text, source=protocol, evidence_id=artifact_id)
    return artifact_id


def record_proof(manager, *, protocol: str, check: str, http_url: str, identity: str,
                 proof_confirmed: bool, evidence_ids: list, detail: dict,
                 hypothesis_id: str = "") -> str:
    from app.services.agent.evidence_store import evidence_store

    payload = {"protocol": protocol, "check": check, "target": http_url,
               "proof_confirmed": bool(proof_confirmed),
               "evidence_ids": [e for e in evidence_ids if e], **detail}
    return evidence_store(manager).record(
        "scoped_protocol_proof", payload, target=http_url, identity=identity,
        hypothesis_id=hypothesis_id, test_type=f"{protocol}_{check}",
        success=bool(proof_confirmed))


# ---------------------------------------------------------------------------
# Response comparison
# ---------------------------------------------------------------------------

def leaves(value: Any, path: str = "", out: dict | None = None, limit: int = 4000) -> dict:
    """Flatten JSON into {json_pointer: scalar}."""
    out = {} if out is None else out
    if len(out) >= limit:
        return out
    if isinstance(value, dict):
        for key, item in value.items():
            leaves(item, f"{path}/{key}", out, limit)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            leaves(item, f"{path}/{index}", out, limit)
    elif value is not None:
        out[path or "/"] = value
    return out


def _distinctive(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return abs(value) >= 2
    return isinstance(value, str) and len(value.strip()) >= 3


def value_set(value: Any) -> set:
    return {str(v) for v in leaves(value).values()}


# Protocol envelope fields (message type, event name, status) are the same for
# every caller; sharing them is not sharing the owner's data.
ENVELOPE_KEYS = frozenset({
    "type", "event", "action", "op", "opcode", "status", "kind", "code", "__typename",
    "channel", "topic", "jsonrpc", "method", "message_type", "operationname",
})


def compare_owner_data(owner: Any, other: Any, exclude: Iterable[Any] = ()) -> dict:
    """How much of the owner's response another identity also received.

    Values the caller supplied (variables, message text), values seen by a
    control identity and connection banners go in ``exclude``: echoing input
    or public content is not a disclosure.
    """
    skip = {str(v) for v in exclude}
    owner_leaves = {p: v for p, v in leaves(owner).items()
                    if _distinctive(v) and str(v) not in skip
                    and p.rsplit("/", 1)[-1].lower() not in ENVELOPE_KEYS}
    other_values = value_set(other)
    shared = sorted(p for p, v in owner_leaves.items() if str(v) in other_values)
    if not owner_leaves:
        verdict = "owner_empty"
    elif owner == other:
        verdict = "same_data"
    elif shared:
        verdict = "overlap"
    else:
        verdict = "different"
    return {"verdict": verdict, "owner_distinctive_values": len(owner_leaves),
            "shared_values": len(shared), "shared_paths": shared[:8]}


def json_or_text(text: str) -> Any:
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return text


def preview(value: Any, limit: int = PREVIEW_CHARS) -> Any:
    encoded = value if isinstance(value, str) else json.dumps(value, default=str)
    if len(encoded) <= limit:
        return value
    return {"truncated": True, "preview": encoded[:limit], "length": len(encoded)}
