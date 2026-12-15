"""WebSocket testing: identity sessions, handshake capture, replay/mutation, authz and CSWSH.

Uses the ``websockets`` asyncio client. Every handshake and every sent message
is scope-checked, costs one request-budget unit (``protocol_common.metered``),
goes through ``AEGIS_ASSESSMENT_PROXY_URL`` when set (never the process
environment's proxy), and each connection is recorded as an ``http_exchange``
(``protocol: websocket``; handshake status, sent and received frames).

Sending messages can change state, so it follows the operator write rules
(``assert_method_allowed`` with POST on the socket path). A handshake with
passive receive is a GET.
"""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import ssl
from typing import Any, Optional
from urllib.parse import urlsplit

from app.services.agent.protocol_common import (
    check_scope, compare_identities, compare_owner_data, identity_material,
    json_or_text, metered, preview, proxy_ready, record_exchange, record_proof, value_set,
    verification_headers,
)
from app.services.agent.session_runtime import SessionValue

MAX_MESSAGES = 20
MAX_RECEIVE = 50
MAX_FRAME_BYTES = 1024 * 1024
MAX_CAPTURES = 50
DEFAULT_FOREIGN_ORIGIN = "https://aegis-cswsh-probe.invalid"
_RESERVED_HEADERS = {"host", "cookie", "authorization", "origin", "connection", "upgrade",
                     "sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions",
                     "sec-websocket-protocol", "content-length"}


def _encode(message: Any) -> str:
    return message if isinstance(message, str) else json.dumps(message, separators=(",", ":"))


def _decode(frame: Any) -> Any:
    if isinstance(frame, (bytes, bytearray)):
        return {"binary_b64": base64.b64encode(bytes(frame)).decode()}
    return json_or_text(frame)


def _ssl_context(url: str):
    from app.services.agent.assessment_proxy import assessment_ca_bundle, assessment_proxy_url

    if urlsplit(url).scheme != "wss":
        return None
    verify = assessment_ca_bundle(assessment_proxy_url())
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def apply_mutations(messages: list, mutations: Optional[list]) -> list:
    """{index, message} replaces, {index, replace:[old,new]} edits text, {index, set:{ptr: v}} edits JSON."""
    from app.services.agent.graphql_assessment import set_pointer

    out = list(messages)
    for mutation in mutations or []:
        if not isinstance(mutation, dict):
            raise ValueError("Each mutation must be an object with an index")
        index = int(mutation.get("index", 0))
        if not 0 <= index < len(out):
            raise ValueError(f"Mutation index {index} is outside the captured messages")
        if "message" in mutation:
            out[index] = mutation["message"]
        if "replace" in mutation:
            old, new = mutation["replace"]
            out[index] = _encode(out[index]).replace(str(old), str(new))
        if "set" in mutation:
            value = out[index] if not isinstance(out[index], str) else json_or_text(out[index])
            if not isinstance(value, (dict, list)):
                raise ValueError("set mutations need a JSON message")
            for pointer, new in dict(mutation["set"]).items():
                value = set_pointer(value, pointer, new)
            out[index] = value
    return out


class WebSocketAssessment:
    _ws_captures = SessionValue(dict)

    def _ws_prepare(self, url: str, *, identity: str, origin: Optional[str], headers: Optional[dict],
                    sends: bool) -> dict:
        """Scope, operator write rules and identity material for one WebSocket connection."""
        if urlsplit(str(url or "")).scheme not in ("ws", "wss"):
            raise ValueError("A ws:// or wss:// URL is required")
        http_url = check_scope(self, url, "POST" if sends else "GET")
        id_headers, cookie, info = identity_material(self, identity, http_url)
        extra = {str(k): str(v) for k, v in (headers or {}).items()}
        if any(k.lower() in _RESERVED_HEADERS for k in extra):
            raise ValueError("Credentials, Origin and handshake headers come from identity/origin arguments")
        request_headers = {**extra, **id_headers, **verification_headers()}
        if cookie:
            request_headers["Cookie"] = cookie
        parts = urlsplit(http_url)
        if origin is None or origin == "":
            origin = f"{parts.scheme}://{parts.netloc}"
        return {"url": url, "http_url": http_url, "request_headers": request_headers, "info": info,
                "identity_headers": id_headers, "origin": None if origin == "none" else origin}

    async def _ws_connect(self, prep: dict, subprotocols: Optional[list] = None):
        """Metered handshake through the assessment proxy: (websocket or None, handshake, error)."""
        import websockets
        from websockets.asyncio.client import connect

        from app.services.agent.assessment_proxy import assessment_proxy_url

        url, http_url, request_headers = prep["url"], prep["http_url"], prep["request_headers"]
        await proxy_ready(http_url)
        proxy = assessment_proxy_url()
        handshake = {"status": 0, "request_headers": {}, "response_headers": {}}
        websocket, error = None, ""
        async with metered(http_url) as outcome:
            try:
                websocket = await connect(
                    url, origin=prep["origin"], additional_headers=request_headers,
                    subprotocols=subprotocols or None, open_timeout=10, ping_interval=None,
                    max_size=MAX_FRAME_BYTES, proxy=proxy, ssl=_ssl_context(url),
                    user_agent_header="Aegis-Assessment")
                handshake = {"status": websocket.response.status_code,
                             "request_headers": dict(websocket.request.headers.raw_items()),
                             "response_headers": dict(websocket.response.headers.raw_items()),
                             "subprotocol": websocket.subprotocol}
            except websockets.exceptions.InvalidStatus as exc:
                response = exc.response
                handshake = {"status": response.status_code,
                             "request_headers": request_headers,
                             "response_headers": dict(response.headers.raw_items()),
                             "body": (response.body or b"")[:4000].decode("utf-8", "replace")}
            except (OSError, asyncio.TimeoutError, websockets.exceptions.WebSocketException) as exc:
                error = f"{type(exc).__name__}: {str(exc)[:200]}"
            outcome["status"] = handshake["status"] or None
        return websocket, handshake, error

    async def _ws_run(self, url: str, *, identity: str = "anonymous", messages: Optional[list] = None,
                      origin: Optional[str] = None, subprotocols: Optional[list] = None,
                      headers: Optional[dict] = None, receive_timeout: float = 3.0,
                      max_receive: int = 20, hypothesis_id: str = "", check: str = "session") -> dict:
        import websockets

        messages = list(messages or [])
        if len(messages) > MAX_MESSAGES:
            raise ValueError(f"At most {MAX_MESSAGES} messages per session")
        prep = self._ws_prepare(url, identity=identity, origin=origin, headers=headers, sends=bool(messages))
        http_url, request_headers, info = prep["http_url"], prep["request_headers"], prep["info"]
        sent_origin = prep["origin"]
        timeout = max(0.2, min(float(receive_timeout or 3.0), 15.0))
        limit = max(1, min(int(max_receive or 20), MAX_RECEIVE))
        transcript, received = [], []
        websocket, handshake, error = await self._ws_connect(prep, subprotocols)

        async def collect(window: float) -> None:
            while len(received) < limit:
                try:
                    frame = await asyncio.wait_for(websocket.recv(), window)
                except (asyncio.TimeoutError, websockets.exceptions.ConnectionClosed):
                    return
                value = _decode(frame)
                received.append(value)
                transcript.append({"direction": "received", "message": value})

        sent, greeting = [], []
        if websocket is not None:
            try:
                await collect(min(timeout, 1.0))
                greeting = list(received)
                for message in messages:
                    async with metered(http_url):
                        await websocket.send(_encode(message))
                    sent.append(message)
                    transcript.append({"direction": "sent", "message": message})
                    await collect(timeout)
            except websockets.exceptions.ConnectionClosed as exc:
                error = f"closed: {exc.rcvd.code if exc.rcvd else ''} {exc.rcvd.reason if exc.rcvd else ''}".strip()
            finally:
                await websocket.close()
        status = int(handshake["status"] or 0)
        evidence_id = record_exchange(
            self, protocol="websocket", http_url=http_url, method="GET",
            request_headers=handshake["request_headers"] or request_headers, request_body=sent,
            status=status, response_headers=handshake["response_headers"],
            response_body=received if status == 101 else handshake.get("body", error),
            identity=info["identity"], hypothesis_id=hypothesis_id, success=status == 101,
            extra={"ws_url": url, "origin": sent_origin, "check": check, "transcript": transcript,
                   "subprotocol": handshake.get("subprotocol"), "error": error})
        return {"url": url, "http_url": http_url, "identity": info["identity"],
                "identity_verified": info["verified"], "auth_via": info["auth_via"],
                "origin": sent_origin, "status": status, "accepted": status == 101, "greeting": greeting,
                "subprotocol": handshake.get("subprotocol"), "sent": sent, "received": received,
                "error": error, "evidence_id": evidence_id,
                "response_headers": handshake["response_headers"]}

    def _ws_remember(self, run: dict, extra: dict) -> str:
        capture_id = "ws_" + secrets.token_hex(6)
        captures = self._ws_captures
        while len(captures) >= MAX_CAPTURES:
            captures.pop(next(iter(captures)))
        captures[capture_id] = {"url": run["url"], "identity": run["identity"], "origin": run["origin"],
                                "messages": run["sent"], "received": run["received"], **extra}
        return capture_id

    @staticmethod
    def _ws_public(run: dict) -> dict:
        return {key: run[key] for key in ("identity", "identity_verified", "auth_via", "origin", "status",
                                          "accepted", "subprotocol", "error", "evidence_id")} | {
            "received_count": len(run["received"]), "received": preview(run["received"])}

    async def websocket_session(self, url: str, messages: Optional[list] = None,
                                identity: str = "anonymous", origin: str = "",
                                subprotocols: Optional[list] = None, headers: Optional[dict] = None,
                                receive_timeout: float = 3.0, max_receive: int = 20,
                                hypothesis_id: str = "") -> str:
        """Connect as an identity, capture the handshake, send messages, collect replies."""
        run = await self._ws_run(url, identity=identity, messages=messages, origin=origin,
                                 subprotocols=subprotocols, headers=headers,
                                 receive_timeout=receive_timeout, max_receive=max_receive,
                                 hypothesis_id=hypothesis_id)
        capture_id = self._ws_remember(run, {"subprotocols": subprotocols, "headers": headers or {},
                                             "receive_timeout": receive_timeout})
        return json.dumps({"url": url, "capture_id": capture_id, **self._ws_public(run),
                           "handshake_response_headers": run["response_headers"],
                           "sent_count": len(run["sent"])})

    async def websocket_replay(self, capture_id: str, mutations: Optional[list] = None,
                               identity: str = "", origin: str = "", hypothesis_id: str = "") -> str:
        """Replay a captured session (optionally mutated / as another identity) and diff replies."""
        capture = self._ws_captures.get(capture_id)
        if capture is None:
            raise ValueError("Unknown capture_id in this session: run websocket_session first")
        messages = apply_mutations(capture["messages"], mutations)
        run = await self._ws_run(capture["url"], identity=identity or capture["identity"],
                                 messages=messages, origin=origin or capture["origin"] or "none",
                                 subprotocols=capture.get("subprotocols"), headers=capture.get("headers"),
                                 receive_timeout=capture.get("receive_timeout", 3.0),
                                 hypothesis_id=hypothesis_id, check="replay")
        before, after = value_set(capture["received"]), value_set(run["received"])
        new_capture = self._ws_remember(run, {k: capture.get(k) for k in ("subprotocols", "headers",
                                                                         "receive_timeout")})
        return json.dumps({"url": capture["url"], "source_capture_id": capture_id, "capture_id": new_capture,
                           "mutated": bool(mutations), **self._ws_public(run),
                           "same_replies": run["received"] == capture["received"],
                           "new_reply_values": len(after - before), "missing_reply_values": len(before - after)})

    async def websocket_authz_compare(self, url: str, messages: list, owner_identity: str,
                                      other_identities: Optional[list] = None,
                                      include_anonymous: bool = True, origin: str = "",
                                      receive_timeout: float = 3.0, hypothesis_id: str = "") -> str:
        """Same messages on separate connections per identity; compare what each receives."""
        others = compare_identities(owner_identity, other_identities, include_anonymous)
        if "anonymous" in others:
            others = ["anonymous"] + [o for o in others if o != "anonymous"]
        owner = await self._ws_run(url, identity=owner_identity, messages=messages, origin=origin,
                                   receive_timeout=receive_timeout, hypothesis_id=hypothesis_id, check="authz")
        exclude = value_set(messages) | value_set(owner["greeting"])
        rows, evidence, proof = [], [owner["evidence_id"]], False
        for name in others:
            other = await self._ws_run(url, identity=name, messages=messages, origin=origin,
                                       receive_timeout=receive_timeout, hypothesis_id=hypothesis_id, check="authz")
            evidence.append(other["evidence_id"])
            exclude = exclude | value_set(other["greeting"])
            compared = ({"verdict": "denied"} if not other["accepted"] or not other["received"]
                        else compare_owner_data(owner["received"], other["received"], exclude))
            if name == "anonymous" and other["accepted"]:
                exclude = exclude | value_set(other["received"])
            verified = name == "anonymous" or other["identity_verified"]
            confirmed = bool(owner["identity_verified"] and verified and owner["received"]
                             and compared["verdict"] in ("same_data", "overlap") and compared.get("shared_values"))
            proof |= confirmed
            rows.append({"identity": name, "status": other["status"], "received_count": len(other["received"]),
                         "identity_verified": verified, **compared, "proof_confirmed": confirmed,
                         "evidence_id": other["evidence_id"]})
        rows.insert(0, {"identity": owner_identity, "role": "owner", "status": owner["status"],
                        "received_count": len(owner["received"]),
                        "identity_verified": owner["identity_verified"], "evidence_id": owner["evidence_id"]})
        proof_id = record_proof(self, protocol="websocket", check="authz_compare", http_url=owner["http_url"],
                                identity=owner_identity, proof_confirmed=proof, evidence_ids=evidence,
                                detail={"comparisons": rows}, hypothesis_id=hypothesis_id)
        return json.dumps({"url": url, "comparisons": rows, "proof_confirmed": proof,
                           "proof_evidence_id": proof_id, "evidence_ids": evidence,
                           "note": "" if owner["identity_verified"] else
                           "Verify the owner with check_test_identity before this can confirm a proof."})

    async def websocket_origin_check(self, url: str, identity: str, messages: Optional[list] = None,
                                     foreign_origin: str = DEFAULT_FOREIGN_ORIGIN,
                                     receive_timeout: float = 3.0, hypothesis_id: str = "") -> str:
        """Cross-site WebSocket hijacking: does a foreign Origin get the identity's session?"""
        from app.services.agent.assessment_sessions import identity_registry

        if identity in ("anonymous", "", None):
            raise ValueError("CSWSH needs a cookie-authenticated test identity")
        foreign = str(foreign_origin or DEFAULT_FOREIGN_ORIGIN)
        if urlsplit(foreign).scheme not in ("http", "https") and foreign != "null":
            raise ValueError("foreign_origin must be an http(s) origin or null")
        legit = await self._ws_run(url, identity=identity, messages=messages, receive_timeout=receive_timeout,
                                   hypothesis_id=hypothesis_id, check="origin_legit")
        cross = await self._ws_run(url, identity=identity, messages=messages, origin=foreign,
                                   receive_timeout=receive_timeout, hypothesis_id=hypothesis_id,
                                   check="origin_foreign")
        anonymous = await self._ws_run(url, identity="anonymous", messages=messages,
                                       receive_timeout=receive_timeout, hypothesis_id=hypothesis_id,
                                       check="origin_anonymous")
        samesite = []
        if identity != "legacy":
            session = identity_registry(self).resolve(identity, legit["http_url"])
            samesite = sorted({str(c.get("sameSite") or "unknown") for c in session.get("cookies") or []
                               if isinstance(c, dict)})
        exclude = (value_set(messages or []) | value_set(anonymous["received"])
                   | value_set(legit["greeting"]) | value_set(cross["greeting"]))
        compared = (compare_owner_data(legit["received"], cross["received"], exclude)
                    if cross["accepted"] and legit["received"] else {"verdict": "no_data"})
        cookie_auth = "cookie" in legit["auth_via"]
        origin_ignored = cross["accepted"] and legit["accepted"]
        session_data = compared["verdict"] in ("same_data", "overlap") and bool(compared.get("shared_values"))
        cross_site_cookie = "None" in samesite
        proof = bool(origin_ignored and cookie_auth and session_data and legit["identity_verified"]
                     and cross_site_cookie)
        if not origin_ignored:
            verdict = "origin_enforced" if legit["accepted"] else "handshake_rejected"
        elif proof:
            verdict = "cswsh_confirmed"
        else:
            verdict = "origin_not_validated"
        notes = []
        if origin_ignored and not cookie_auth:
            notes.append("The identity authenticates by header; a browser would not attach it cross-site.")
        if origin_ignored and cookie_auth and not cross_site_cookie:
            notes.append("Browsers send only SameSite=None cookies on a cross-site handshake; the identity's "
                         f"cookies are {samesite or ['unknown']}. Show the session cookie is SameSite=None.")
        if origin_ignored and not session_data:
            notes.append("Send messages that return the identity's own data to show impact.")
        evidence = [legit["evidence_id"], cross["evidence_id"], anonymous["evidence_id"]]
        proof_id = record_proof(self, protocol="websocket", check="cswsh", http_url=legit["http_url"],
                                identity=identity, proof_confirmed=proof, evidence_ids=evidence,
                                detail={"verdict": verdict, "foreign_origin": foreign, "cookie_samesite": samesite,
                                        "legit_status": legit["status"], "foreign_status": cross["status"],
                                        "anonymous_status": anonymous["status"], **compared},
                                hypothesis_id=hypothesis_id)
        return json.dumps({"url": url, "verdict": verdict, "proof_confirmed": proof,
                           "legit": self._ws_public(legit), "foreign": self._ws_public(cross),
                           "anonymous": self._ws_public(anonymous), "comparison": compared,
                           "cookie_samesite": samesite, "notes": notes,
                           "proof_evidence_id": proof_id, "evidence_ids": evidence})


__all__ = ["WebSocketAssessment", "apply_mutations"]
