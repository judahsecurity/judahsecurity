"""GraphQL subscriptions over WebSocket: graphql-transport-ws and legacy subscriptions-transport-ws.

Both sub-protocols are driven by one bounded client:

* ``graphql-transport-ws`` (the ``graphql-ws`` library): ``connection_init`` ->
  ``connection_ack``, ``subscribe`` -> ``next`` / ``error`` / ``complete``,
  ``ping`` answered with ``pong``; the client stops with ``complete``.
* legacy ``subscriptions-transport-ws`` (sub-protocol name ``graphql-ws``):
  ``connection_init`` -> ``connection_ack`` (``ka`` keep-alives ignored),
  ``start`` -> ``data`` / ``error`` / ``complete``; the client stops with
  ``stop`` then ``connection_terminate``.

Controls are those of the WebSocket tools: the ws(s) URL is scope-checked as
its http(s) equivalent, sending frames follows the operator write rules (POST
on the socket path), the handshake and every sent frame take one request-budget
unit and an egress-governor slot (``protocol_common.metered``), the connection
uses the assessment proxy and CA bundle, and each connection is one
``http_exchange`` record with ``protocol: graphql_subscription``. Events,
duration, pings answered and received bytes are capped.

``graphql_subscription_authz_compare`` subscribes as the owner and the other
identities at the same time, optionally fires a trigger operation over HTTP once
every subscription is acknowledged, and compares the events like
``graphql_authz_compare`` compares reads (``scoped_protocol_proof`` record).
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

from app.services.agent.protocol_common import (
    compare_identities, compare_owner_data, http_equivalent, metered, preview, record_exchange, record_proof,
    value_set,
)

TRANSPORT_WS = "graphql-transport-ws"
LEGACY_WS = "graphql-ws"  # subscriptions-transport-ws
PROTOCOL_ALIASES = {
    "auto": (TRANSPORT_WS, LEGACY_WS), "": (TRANSPORT_WS, LEGACY_WS),
    TRANSPORT_WS: (TRANSPORT_WS,), "graphql-ws-transport": (TRANSPORT_WS,),
    LEGACY_WS: (LEGACY_WS,), "subscriptions-transport-ws": (LEGACY_WS,), "legacy": (LEGACY_WS,),
}
MAX_EVENTS = 50
MAX_SECONDS = 30.0
ACK_TIMEOUT = 10.0
MAX_PONGS = 10
MAX_RECEIVED_BYTES = 2 * 1024 * 1024
SUBSCRIPTION_ID = "1"
_CREDENTIAL_PARAMS = {"authorization", "cookie", "token", "authtoken", "auth_token", "access_token",
                      "accesstoken", "x-api-key", "apikey", "api_key", "password", "jwt", "bearer"}


def ws_url_for(url: str) -> str:
    """http(s):// GraphQL endpoint -> ws(s):// (ws/wss unchanged)."""
    parts = urlsplit(str(url or "").strip())
    scheme = {"http": "ws", "https": "wss"}.get(parts.scheme.lower(), parts.scheme.lower())
    if scheme not in ("ws", "wss"):
        raise ValueError("url must be ws(s):// or the http(s):// GraphQL endpoint")
    return urlunsplit((scheme, parts.netloc, parts.path or "/", parts.query, ""))


def _frames(protocol: str) -> dict:
    if protocol == LEGACY_WS:
        return {"start": "start", "event": "data", "stop": "stop", "terminate": "connection_terminate"}
    return {"start": "subscribe", "event": "next", "stop": "complete", "terminate": None}


def _redact_init(payload: dict, secret_keys: set) -> dict:
    return {k: ("[redacted]" if k in secret_keys else v) for k, v in payload.items()}


class GraphQLSubscriptions:
    """graphql_subscribe and graphql_subscription_authz_compare (mixed into ASMToolsManager)."""

    async def _gql_subscription_run(self, url: str, document: str, *, variables: Optional[dict] = None,
                                    operation_name: str = "", identity: str = "anonymous",
                                    protocol: str = "auto", max_messages: int = 10,
                                    max_seconds: float = 10.0, connection_params: Optional[dict] = None,
                                    auth_in_init: bool = True, origin: str = "",
                                    hypothesis_id: str = "", check: str = "subscribe",
                                    ready: Optional[asyncio.Event] = None) -> dict:
        import websockets

        from app.services.agent.graphql_assessment import operation_type

        kind = operation_type(document, operation_name)
        if kind != "subscription":
            raise ValueError(f"The document is a {kind}; use graphql_request for queries and mutations")
        offered = PROTOCOL_ALIASES.get(str(protocol or "auto").strip().lower())
        if offered is None:
            raise ValueError("protocol must be auto, graphql-transport-ws or graphql-ws (legacy)")
        params = {str(k): v for k, v in (connection_params or {}).items()}
        if any(k.lower() in _CREDENTIAL_PARAMS for k in params):
            raise ValueError("Credentials come from the identity argument, not connection_params")
        limit = max(1, min(int(max_messages or 10), MAX_EVENTS))
        duration = max(0.5, min(float(max_seconds or 10.0), MAX_SECONDS))
        ws_url = ws_url_for(url)
        prep = self._ws_prepare(ws_url, identity=identity, origin=origin, headers=None, sends=True)
        http_url, info = prep["http_url"], prep["info"]
        secret_keys: set = set()
        if auth_in_init:
            # Apollo / graphql-ws servers often read credentials from connectionParams.
            for key, value in prep["identity_headers"].items():
                if key.lower() == "authorization":
                    params["Authorization"] = params["authorization"] = value
                    secret_keys |= {"Authorization", "authorization"}
        deadline = time.monotonic() + duration
        transcript: list = []
        events: list = []
        errors: list = []
        state = {"acknowledged": False, "completed": False, "stop_reason": "", "received_bytes": 0,
                 "pongs": 0, "sent": 0}
        websocket, handshake, error = await self._ws_connect(prep, list(offered))
        chosen = (handshake.get("subprotocol") or offered[0]) if websocket is not None else None
        frames = _frames(chosen or TRANSPORT_WS)

        async def send(message: dict, view: Optional[dict] = None) -> None:
            async with metered(http_url):
                await websocket.send(json.dumps(message, separators=(",", ":")))
            state["sent"] += 1
            transcript.append({"direction": "sent", "message": view if view is not None else message})

        async def receive(window: float) -> Optional[dict]:
            frame = await asyncio.wait_for(websocket.recv(), max(0.05, window))
            size = len(frame)
            state["received_bytes"] += size
            if isinstance(frame, (bytes, bytearray)):
                transcript.append({"direction": "received", "message": {"binary_bytes": size}})
                return {}
            try:
                message = json.loads(frame)
            except ValueError:
                message = {"type": "unparsed", "text": frame[:500]}
            if not isinstance(message, dict):
                message = {"type": "unparsed", "value": message}
            transcript.append({"direction": "received", "message": message})
            if message.get("type") == "ping" and chosen == TRANSPORT_WS and state["pongs"] < MAX_PONGS:
                state["pongs"] += 1
                await send({"type": "pong"})
            return message

        try:
            if websocket is not None:
                init = {"type": "connection_init", "payload": params}
                await send(init, {"type": "connection_init", "payload": _redact_init(params, secret_keys)})
                while not state["acknowledged"]:
                    remaining = min(deadline - time.monotonic(), ACK_TIMEOUT)
                    if remaining <= 0:
                        state["stop_reason"] = "no_connection_ack"
                        break
                    message = await receive(remaining)
                    kind_seen = message.get("type")
                    if kind_seen == "connection_ack":
                        state["acknowledged"] = True
                    elif kind_seen in ("connection_error", "error"):
                        errors.append(preview(message.get("payload"), 500))
                        state["stop_reason"] = "connection_error"
                        break
                if state["acknowledged"]:
                    payload = {"query": document, "variables": variables or {}}
                    if operation_name:
                        payload["operationName"] = operation_name
                    await send({"id": SUBSCRIPTION_ID, "type": frames["start"], "payload": payload})
                if ready is not None:
                    ready.set()
                while state["acknowledged"] and not state["stop_reason"]:
                    if len(events) >= limit:
                        state["stop_reason"] = "max_messages"
                        break
                    if state["received_bytes"] >= MAX_RECEIVED_BYTES:
                        state["stop_reason"] = "max_bytes"
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        state["stop_reason"] = "max_seconds"
                        break
                    message = await receive(remaining)
                    if message.get("id") not in (None, SUBSCRIPTION_ID):
                        continue
                    kind_seen = message.get("type")
                    if kind_seen == frames["event"]:
                        body = message.get("payload") if isinstance(message.get("payload"), dict) else {}
                        events.append(body)
                        for item in body.get("errors") or []:
                            errors.append(str(item.get("message") if isinstance(item, dict) else item)[:300])
                    elif kind_seen == "error":
                        payload = message.get("payload")
                        items = payload if isinstance(payload, list) else [payload]
                        errors.extend(str(i.get("message") if isinstance(i, dict) else i)[:300]
                                      for i in items if i is not None)
                        state["stop_reason"] = "subscription_error"
                    elif kind_seen == "complete":
                        state["completed"] = True
                        state["stop_reason"] = "server_complete"
                    elif kind_seen == "connection_error":
                        errors.append(str(message.get("payload"))[:300])
                        state["stop_reason"] = "connection_error"
        except asyncio.TimeoutError:
            state["stop_reason"] = state["stop_reason"] or ("max_seconds" if state["acknowledged"]
                                                            else "no_connection_ack")
        except websockets.exceptions.ConnectionClosed as exc:
            code = exc.rcvd.code if exc.rcvd else ""
            reason = exc.rcvd.reason if exc.rcvd else ""
            error = f"closed: {code} {reason}".strip()
            state["stop_reason"] = state["stop_reason"] or "closed_by_server"
        finally:
            if ready is not None:
                ready.set()
            if websocket is not None:
                try:
                    if state["acknowledged"] and not state["completed"]:
                        await send({"id": SUBSCRIPTION_ID, "type": frames["stop"]})
                    if state["acknowledged"] and frames["terminate"]:
                        await send({"type": frames["terminate"]})
                except websockets.exceptions.ConnectionClosed:
                    pass
                await websocket.close()
        status = int(handshake["status"] or 0)
        data = [event.get("data") for event in events if event.get("data") is not None]
        evidence_id = record_exchange(
            self, protocol="graphql_subscription", http_url=http_url, method="GET",
            request_headers=handshake["request_headers"] or prep["request_headers"],
            request_body=[t["message"] for t in transcript if t["direction"] == "sent"],
            status=status, response_headers=handshake["response_headers"],
            response_body=events if status == 101 else handshake.get("body", error),
            identity=info["identity"], hypothesis_id=hypothesis_id,
            success=status == 101 and state["acknowledged"],
            extra={"ws_url": ws_url, "origin": prep["origin"], "check": check, "subprotocol": chosen,
                   "negotiated_subprotocol": handshake.get("subprotocol"),
                   "acknowledged": state["acknowledged"], "stop_reason": state["stop_reason"],
                   "event_count": len(events), "received_bytes": state["received_bytes"],
                   "transcript": transcript[:200], "error": error})
        return {"url": ws_url, "http_url": http_url, "identity": info["identity"],
                "identity_verified": info["verified"], "auth_via": info["auth_via"], "status": status,
                "accepted": status == 101, "subprotocol": chosen, "acknowledged": state["acknowledged"],
                "events": events, "data": data, "errors": errors[:10], "completed": state["completed"],
                "stop_reason": state["stop_reason"] or ("handshake_failed" if status != 101 else ""),
                "frames_sent": state["sent"], "received_bytes": state["received_bytes"],
                "error": error, "evidence_id": evidence_id}

    @staticmethod
    def _gql_subscription_public(run: dict) -> dict:
        keys = ("identity", "identity_verified", "status", "accepted", "subprotocol", "acknowledged",
                "completed", "stop_reason", "errors", "frames_sent", "error", "evidence_id")
        return {k: run[k] for k in keys} | {"event_count": len(run["events"]), "events": preview(run["events"])}

    def _gql_subscription_document(self, url: str, document: str, field: str, variables: Optional[dict]):
        if document:
            return document, variables, ""
        if not field:
            raise ValueError("document (or field, from the stored schema) is required")
        from app.services.agent.graphql_assessment import build_operation
        from app.services.agent.protocol_common import check_scope

        schema = self._graphql_schemas.get(self._graphql_key(check_scope(self, http_equivalent(url))))
        if not schema or not schema.get("subscription_type"):
            raise ValueError("No stored subscription schema for this endpoint: call graphql_introspect "
                             "or pass document")
        operation = build_operation(schema, "subscription", field)
        return operation["query"], variables if variables is not None else operation["variables"], \
            operation["operation_name"]

    async def graphql_subscribe(self, url: str, document: str = "", variables: Optional[dict] = None,
                                identity: str = "anonymous", operation_name: str = "",
                                protocol: str = "auto", max_messages: int = 10, max_seconds: float = 10.0,
                                field: str = "", connection_params: Optional[dict] = None,
                                auth_in_init: bool = True, origin: str = "",
                                hypothesis_id: str = "") -> str:
        """Run one GraphQL subscription over WebSocket and collect up to max_messages events."""
        document, variables, generated = self._gql_subscription_document(url, document, field, variables)
        run = await self._gql_subscription_run(
            url, document, variables=variables, operation_name=operation_name or generated,
            identity=identity, protocol=protocol, max_messages=max_messages, max_seconds=max_seconds,
            connection_params=connection_params, auth_in_init=auth_in_init, origin=origin,
            hypothesis_id=hypothesis_id)
        return json.dumps({"url": run["url"], "document": document, "variables": variables or {},
                           **self._gql_subscription_public(run)})

    async def graphql_subscription_authz_compare(
            self, url: str, owner_identity: str, other_identities: Optional[list] = None,
            document: str = "", variables: Optional[dict] = None, operation_name: str = "",
            include_anonymous: bool = True, trigger: Optional[dict] = None, protocol: str = "auto",
            max_messages: int = 10, max_seconds: float = 10.0, field: str = "",
            hypothesis_id: str = "") -> str:
        """Subscribe as owner and other identities at once; a non-owner receiving the owner's events is proof."""
        from app.services.agent.protocol_common import identity_verified

        document, variables, generated = self._gql_subscription_document(url, document, field, variables)
        operation_name = operation_name or generated
        others = compare_identities(owner_identity, other_identities, include_anonymous)
        if "anonymous" in others:
            others = ["anonymous"] + [o for o in others if o != "anonymous"]
        if trigger is not None and (not isinstance(trigger, dict) or not trigger.get("query")):
            raise ValueError("trigger must be {query, variables?, operation_name?, identity?, url?}")
        names = [owner_identity] + others
        readies = [asyncio.Event() for _ in names]
        async def subscribe(name: str, ready: asyncio.Event) -> dict:
            try:
                return await self._gql_subscription_run(
                    url, document, variables=variables, operation_name=operation_name, identity=name,
                    protocol=protocol, max_messages=max_messages, max_seconds=max_seconds,
                    hypothesis_id=hypothesis_id, check="subscription_authz", ready=ready)
            finally:
                ready.set()  # a failed connection must not hold up the trigger

        tasks = [asyncio.create_task(subscribe(name, ready)) for name, ready in zip(names, readies)]
        trigger_row = None
        try:
            await asyncio.wait_for(asyncio.gather(*(r.wait() for r in readies)),
                                   min(float(max_seconds or 10.0), MAX_SECONDS) + ACK_TIMEOUT)
        except asyncio.TimeoutError:
            pass
        try:
            if trigger:
                trigger_url = str(trigger.get("url") or "") or http_equivalent(ws_url_for(url))
                result = await self._graphql_run(
                    trigger_url, trigger["query"], trigger.get("variables"), trigger.get("operation_name", ""),
                    str(trigger.get("identity") or owner_identity), hypothesis_id)
                trigger_row = {"identity": str(trigger.get("identity") or owner_identity),
                               "kind": result["kind"], "status": result["status"],
                               "errors": result["errors"][:2], "evidence_id": result["evidence_id"]}
        finally:
            runs = await asyncio.gather(*tasks, return_exceptions=True)
        for run in runs:
            if isinstance(run, BaseException):
                raise run
        owner, rest = runs[0], dict(zip(others, runs[1:]))
        http_url = owner["http_url"]
        owner_ok = identity_verified(self, owner_identity, http_url)
        exclude = value_set(variables or {})
        evidence = [owner["evidence_id"]] + ([trigger_row["evidence_id"]] if trigger_row else [])
        rows, proof = [], False
        for name in others:
            other = rest[name]
            evidence.append(other["evidence_id"])
            denied = not other["acknowledged"] or not other["data"]
            compared = ({"verdict": "denied"} if denied
                        else compare_owner_data(owner["data"], other["data"], exclude))
            if name == "anonymous" and not denied:
                exclude = exclude | value_set(other["data"])
            verified = name == "anonymous" or identity_verified(self, name, http_url)
            confirmed = bool(owner_ok and verified and owner["data"]
                             and compared["verdict"] in ("same_data", "overlap")
                             and compared.get("shared_values"))
            proof |= confirmed
            rows.append({"identity": name, "status": other["status"], "acknowledged": other["acknowledged"],
                         "event_count": len(other["events"]), "errors": other["errors"][:2],
                         "stop_reason": other["stop_reason"], "identity_verified": verified, **compared,
                         "proof_confirmed": confirmed, "evidence_id": other["evidence_id"]})
        rows.insert(0, {"identity": owner_identity, "role": "owner", "status": owner["status"],
                        "acknowledged": owner["acknowledged"], "event_count": len(owner["events"]),
                        "errors": owner["errors"][:2], "stop_reason": owner["stop_reason"],
                        "identity_verified": owner_ok, "evidence_id": owner["evidence_id"]})
        note = ""
        if not owner_ok:
            note = "Verify the owner (check_test_identity) before this can confirm a proof."
        elif not owner["data"]:
            note = ("The owner received no events: pass a trigger operation that makes the server "
                    "publish one, or raise max_seconds.")
        proof_id = record_proof(self, protocol="graphql", check="subscription_authz_compare",
                                http_url=http_url, identity=owner_identity, proof_confirmed=proof,
                                evidence_ids=evidence,
                                detail={"operation_kind": "subscription", "subprotocol": owner["subprotocol"],
                                        "trigger": trigger_row, "comparisons": rows},
                                hypothesis_id=hypothesis_id)
        return json.dumps({"url": owner["url"], "kind": "subscription", "subprotocol": owner["subprotocol"],
                           "trigger": trigger_row, "comparisons": rows, "proof_confirmed": proof,
                           "note": note or ("Confirm the events are private to the owner before submitting; "
                                            "cite proof_evidence_id and the exchanges."),
                           "proof_evidence_id": proof_id, "evidence_ids": evidence})


__all__ = ["GraphQLSubscriptions", "ws_url_for", "TRANSPORT_WS", "LEGACY_WS"]
