"""Cross-site WebSocket hijacking proof and its scripted verifier (parity v3).

``test_websocket_origin`` opens WebSocket handshakes against one observed
socket and records a ``cswsh_probe`` receipt:

* ``same_origin``: the victim's session cookies and the socket's own Origin
  (the control: the socket works and shows the victim's data);
* ``foreign``: the victim's session cookies and a foreign Origin (a fresh
  ``.invalid`` host, never resolvable);
* ``null``: the victim's cookies and ``Origin: null`` (recorded, not required);
* ``anonymous``: no session and the foreign Origin (the data must be
  session-bound).

Only cookies are sent for the victim, never the identity's custom headers: a
cross-site page can make the browser attach cookies to a WebSocket handshake,
not headers. Nothing is sent on the socket beyond one optional subscribe
message the app needs; the client reads frames for a short, bounded window
and closes.

``receipt_check`` recomputes the verdict from the stored exchanges: the
foreign-Origin upgrade answered 101 with the correct ``Sec-WebSocket-Accept``
for its key, and its frames carry the victim's data, identified by the
victim's verified principal id, also seen on the same-origin control and
absent from the anonymous handshake and every request. The scripted verifier
repeats all handshakes with a fresh key and a fresh foreign origin and
confirms only through the hunter + verifier pair. Read-only: no ledger rows
are needed. Severity is capped at high.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from app.services.agent import class_proof_common as common

logger = logging.getLogger(__name__)

TOOL_NAME = "test_websocket_origin"
PROBE_KIND = "cswsh_probe"
PROOF_KIND = "cswsh_handshake"
PROOF_BASIS = "cross_origin_websocket_frames"
VULN_CLASS = "cswsh"
TEST_TYPE = "websocket"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
STEPS = ("same_origin", "foreign", "null", "anonymous")
REQUIRED = ("same_origin", "foreign", "anonymous")
MAX_FRAMES = 16
MAX_BYTES = 65536
READ_WINDOW_S = 1.5


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_CSWSH_PROOF", False))


def accept_for(key: str) -> str:
    digest = hashlib.sha1((common.text(key).strip() + WS_GUID).encode(),  # noqa: S324 - RFC 6455
                          usedforsecurity=False).digest()
    return base64.b64encode(digest).decode()


def http_url(url: str) -> str:
    parts = urlsplit(common.text(url))
    scheme = {"ws": "http", "wss": "https"}.get(parts.scheme.lower(), parts.scheme.lower())
    return urlunsplit((scheme, parts.netloc, parts.path or "/", parts.query, ""))


def foreign_origin() -> str:
    return f"https://prowl-{secrets.token_hex(4)}.invalid"


# -- frames ------------------------------------------------------------------------

def parse_frames(data: bytes) -> Tuple[List[Dict[str, Any]], bool]:
    """Server frames (unmasked) in ``data``: ([{opcode, payload}], closed)."""
    frames: List[Dict[str, Any]] = []
    i = 0
    closed = False
    while i + 2 <= len(data) and len(frames) < MAX_FRAMES:
        b0, b1 = data[i], data[i + 1]
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        j = i + 2
        if length == 126:
            if j + 2 > len(data):
                break
            length = int.from_bytes(data[j:j + 2], "big")
            j += 2
        elif length == 127:
            if j + 8 > len(data):
                break
            length = int.from_bytes(data[j:j + 8], "big")
            j += 8
        mask = b""
        if masked:
            if j + 4 > len(data):
                break
            mask, j = data[j:j + 4], j + 4
        if j + length > len(data):
            break
        payload = data[j:j + length]
        if mask:
            payload = bytes(b ^ mask[k % 4] for k, b in enumerate(payload))
        i = j + length
        if opcode == 0x8:
            closed = True
            frames.append({"direction": "received", "opcode": 8, "size": len(payload),
                           "close_code": int.from_bytes(payload[:2], "big") if len(payload) >= 2 else None})
            break
        if opcode in (0x1, 0x0):
            frames.append({"direction": "received", "opcode": 1, "size": len(payload),
                           "payload": payload.decode("utf-8", "replace")[:4096]})
        elif opcode == 0x2:
            frames.append({"direction": "received", "opcode": 2, "size": len(payload),
                           "payload_b64": base64.b64encode(payload[:4096]).decode()})
    return frames, closed


def client_text_frame(text: str) -> bytes:
    payload = text.encode()
    mask = os.urandom(4)
    head = bytes([0x81])
    if len(payload) < 126:
        head += bytes([0x80 | len(payload)])
    else:
        head += bytes([0x80 | 126]) + len(payload).to_bytes(2, "big")
    return head + mask + bytes(b ^ mask[k % 4] for k, b in enumerate(payload))


# -- one handshake ------------------------------------------------------------------

async def handshake(manager: Any, url: str, *, identity: Optional[str], origin: Optional[str],
                    subscribe: str = "", hypothesis_id: str = "",
                    coverage_cell_id: str = "") -> Dict[str, Any]:
    """One WebSocket handshake through the assessment client; recorded as an exchange."""
    import httpx

    from app.services.agent.assessment_proxy import assessment_httpx_options, pin_assessment_options
    from app.services.agent.assessment_scope import assert_method_allowed, assert_url_in_scope
    from app.services.agent.assessment_sessions import cookie_jar, identity_registry
    from app.services.agent.evidence_store import evidence_store, verification_run

    from app.services.agent.assessment_proxy_bootstrap import ensure_assessment_proxy_ready
    from app.services.agent.pilot_policy import current_pilot

    target = http_url(url)
    assert_url_in_scope(manager, target)
    assert_method_allowed(manager, target, "GET")
    if current_pilot() is not None:
        # Same rule as _http_exchange: the pilot first pass is anonymous only
        # and sends through its own governor; this probe is not part of it.
        raise ValueError("WebSocket handshakes are not part of the pilot first pass")
    await ensure_assessment_proxy_ready(target)
    named = identity not in (None, "", "anonymous")
    session = identity_registry(manager).resolve(identity, target) if named else {}
    key = base64.b64encode(os.urandom(16)).decode()
    headers = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
               "Sec-WebSocket-Key": key}
    if origin is not None:
        headers["Origin"] = origin
    run = verification_run.get()
    if run:
        headers["X-Aegis-Verify"] = run.nonce
    # Cookies only: what a cross-site page makes the browser attach.
    jar = cookie_jar(target, session.get("cookies", []) if named else [], None)
    frames: List[Dict[str, Any]] = []
    sent_frames: List[Dict[str, Any]] = []
    status, response_headers, request_headers, error = 0, {}, dict(headers), ""
    body_text = ""
    started = time.monotonic()
    try:
        async with httpx.AsyncClient(cookies=jar, follow_redirects=False, timeout=10,
                                     **pin_assessment_options(assessment_httpx_options())) as client:
            request = client.build_request("GET", target, headers=headers)
            request.extensions["prowl_write_recorded"] = True
            request_headers = dict(request.headers)
            response = await client.send(request, stream=True)
            try:
                status = response.status_code
                response_headers = dict(response.headers)
                stream = response.extensions.get("network_stream")
                if status == 101 and stream is not None:
                    if subscribe:
                        await stream.write(client_text_frame(subscribe))
                        sent_frames.append({"direction": "sent", "opcode": 1,
                                            "size": len(subscribe), "payload": subscribe[:4096]})
                    data = b""
                    deadline = time.monotonic() + READ_WINDOW_S
                    while time.monotonic() < deadline and len(data) < MAX_BYTES:
                        try:
                            chunk = await asyncio.wait_for(
                                stream.read(4096), timeout=max(0.05, deadline - time.monotonic()))
                        except (asyncio.TimeoutError, Exception):
                            break
                        if not chunk:
                            break
                        data += chunk
                        parsed, closed = parse_frames(data)
                        if closed or len(parsed) >= MAX_FRAMES:
                            break
                    frames, _closed = parse_frames(data)
                    await stream.aclose()
                elif status != 101:
                    body_text = (await response.aread()).decode("utf-8", "replace")[:20000]
            finally:
                await response.aclose()
    except (httpx.HTTPError, OSError) as exc:
        error = f"{type(exc).__name__}: {str(exc)[:200]}"
    label = identity if named else "anonymous"
    exchange = {
        "request": {"method": "GET", "url": target, "identity": label,
                    "identity_verified": bool(session.get("authenticated")) if named else False,
                    "principal_id": (session.get("identity_check") or {}).get("expected") if named else None,
                    "headers": request_headers, "body": "", "body_len": 0},
        "response": {"status": status, "url": target, "headers": response_headers,
                     "body": body_text, "body_preview": body_text[:4000] or f"{len(frames)} frames",
                     "length": len(body_text),
                     "elapsed_s": round(time.monotonic() - started, 3)},
        "source": "websocket",
        "websocket": {"url": url, "frames": [*sent_frames, *frames], "error": error,
                      "tool": TOOL_NAME, "origin": "cswsh_probe"},
    }
    evidence_id = evidence_store(manager).record(
        "http_exchange", exchange, target=target, identity=label, hypothesis_id=hypothesis_id,
        coverage_cell_id=coverage_cell_id, test_type=TEST_TYPE, success=status == 101)
    return {"evidence_id": evidence_id, "status": status, "frames": frames, "error": error}


# -- receipt check ------------------------------------------------------------------

def receipt_ids(payload: Any) -> List[str]:
    steps = (payload or {}).get("steps") if isinstance((payload or {}).get("steps"), dict) else {}
    return [str(v) for v in steps.values() if v]


def _frames_text(item: Dict[str, Any]) -> str:
    ws = ((item or {}).get("payload") or {}).get("websocket") or {}
    return "\n".join(common.norm(f.get("payload")) for f in ws.get("frames") or []
                     if isinstance(f, dict) and f.get("direction") == "received" and f.get("payload"))


def _upgraded(item: Dict[str, Any]) -> bool:
    req, resp = common.exchange(item)
    key = common.header(req.get("headers"), "sec-websocket-key")
    return (common.status(resp) == 101 and bool(key)
            and common.header(resp.get("headers"), "sec-websocket-accept") == accept_for(key))


def principal_quotes(frames_text: str, principal: str) -> List[str]:
    out = []
    for line in frames_text.splitlines():
        data = common.json_value(line)
        for path, value in common.flatten(data) if data is not None else []:
            if common.text(value) == principal and not isinstance(value, bool):
                quote = common.json_member_quote(line, path.split(".")[-1], value)
                if quote and quote not in out:
                    out.append(quote)
    return out[:3]


def receipt_check(store: Any, payload: Any) -> Tuple[bool, str]:
    if not isinstance(payload, dict):
        return False, "Missing receipt"
    steps = payload.get("steps") if isinstance(payload.get("steps"), dict) else {}
    rows = {name: common.row(store, steps.get(name)) for name in STEPS if steps.get(name)}
    missing = [name for name in REQUIRED if rows.get(name) is None]
    if missing:
        return False, "Recorded handshakes are missing: " + ", ".join(missing)
    if len({r["id"] for r in rows.values()}) != len(rows):
        return False, "Each handshake needs its own recorded exchange"
    url = common.text(payload.get("url"))
    own_origin = common.http_origin(url)
    victim = common.text(payload.get("victim"))
    if not victim or victim in ("anonymous", "legacy"):
        return False, "The victim must be a registered identity"
    for name, item in rows.items():
        req, _ = common.exchange(item)
        if (common.text(req.get("method")).upper() != "GET"
                or not common.same_target(common.text(req.get("url")), http_url(url))
                or common.header(req.get("headers"), "upgrade").lower() != "websocket"):
            return False, f"The {name} handshake is not an upgrade of the receipt's socket"
        if common.has_header(req.get("headers"), "authorization"):
            return False, "Handshakes carry the session as cookies only"
    same_req, _ = common.exchange(rows["same_origin"])
    foreign_req, _ = common.exchange(rows["foreign"])
    anon_req, anon_resp = common.exchange(rows["anonymous"])
    for name in ("same_origin", "foreign"):
        item = rows[name]
        req = common.exchange(item)[0]
        if item.get("identity") != victim or not common.has_header(req.get("headers"), "cookie"):
            return False, f"The {name} handshake must carry the victim's session cookies"
    verified, principal = common.verified_identity(foreign_req)
    same_verified, same_principal = common.verified_identity(same_req)
    if not verified or not same_verified or not principal or principal != same_principal:
        return False, "Verify the victim identity (check_test_identity) before the handshakes"
    if common.header(same_req.get("headers"), "origin") != own_origin:
        return False, "The control must send the socket's own Origin"
    foreign = common.header(foreign_req.get("headers"), "origin")
    parts = urlsplit(foreign)
    if parts.scheme not in ("http", "https") or not parts.netloc or common.http_origin(foreign) == own_origin:
        return False, "The foreign handshake must send another site's Origin"
    if rows["anonymous"].get("identity") != "anonymous" or common.credential_headers(anon_req):
        return False, "The anonymous handshake must carry no session"
    if common.header(anon_req.get("headers"), "origin") != foreign:
        return False, "The anonymous handshake must send the same foreign Origin"
    if not _upgraded(rows["same_origin"]):
        return False, "The same-origin control did not upgrade"
    if not _upgraded(rows["foreign"]):
        return False, "The foreign-Origin handshake was not accepted (no valid 101)"
    foreign_frames = _frames_text(rows["foreign"])
    same_frames = _frames_text(rows["same_origin"])
    anon_text = _frames_text(rows["anonymous"]) + "\n" + common.response_text(anon_resp)
    requests_text = "\n".join(common.request_text(common.exchange(r)[0]) for r in rows.values())
    quotes = [common.norm(q) for q in payload.get("quotes") or [] if isinstance(q, str)]
    if not quotes or len(quotes) > 3:
        return False, "Quote the victim's data from the foreign-Origin frames"
    literal = json.dumps(principal)
    for quote in quotes:
        if len(quote) < 8 or quote not in foreign_frames or quote not in same_frames:
            return False, "A quote is not in both the foreign and the same-origin frames"
        if quote in anon_text or quote in requests_text:
            return False, "A quote is in the anonymous handshake or a request"
        if literal not in quote:
            return False, "Each quote must carry the victim's principal id"
    return True, ""


def _finalize(store: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
    good, why = receipt_check(store, payload)
    payload["proof_confirmed"] = good
    payload["reason"] = why
    return payload


def proof_valid(store: Any, candidate: Any, proof: Dict[str, Any],
                evidence_ids: List[str]) -> Tuple[bool, str]:
    from app.services.agent.generic_replay_proof import candidate_class

    if candidate_class(candidate) != VULN_CLASS:
        return False, "cswsh_handshake proves only a cswsh claim"
    good, why, first, second = common.pair(
        store, candidate, proof, evidence_ids, PROBE_KIND, receipt_check, receipt_ids,
        ("url", "victim"))
    if not good:
        return False, why
    if first.get("foreign_origin") == second.get("foreign_origin"):
        return False, "The verifier must use a fresh foreign Origin"
    return True, ""


# -- tool and verifier ------------------------------------------------------------------

async def run_sequence(manager: Any, *, url: str, victim: str, subscribe: str = "",
                       hypothesis_id: str = "", coverage_cell_id: str = "") -> Dict[str, Any]:
    failed = await common.verify_identities(manager, [victim], http_url(url))
    if failed:
        raise ValueError(failed)
    origin = foreign_origin()
    own = common.http_origin(url)
    plan = (("same_origin", victim, own), ("foreign", victim, origin), ("null", victim, "null"),
            ("anonymous", None, origin))
    steps: Dict[str, str] = {}
    statuses: Dict[str, int] = {}
    frames_by_step: Dict[str, List[Dict[str, Any]]] = {}
    for step, identity, sent_origin in plan:
        out = await handshake(manager, url, identity=identity, origin=sent_origin, subscribe=subscribe,
                              hypothesis_id=hypothesis_id, coverage_cell_id=coverage_cell_id)
        steps[step] = out["evidence_id"]
        statuses[step] = out["status"]
        frames_by_step[step] = out["frames"]
    from app.services.agent.evidence_store import evidence_store

    store = evidence_store(manager)
    principal = common.text((common.exchange(common.row(store, steps["foreign"]))[0]).get("principal_id"))
    quotes = principal_quotes(_frames_text(common.row(store, steps["foreign"]) or {}), principal) \
        if principal else []
    return {"url": url, "victim": victim, "foreign_origin": origin, "steps": steps,
            "statuses": statuses, "quotes": quotes,
            "frames": {k: len(v) for k, v in frames_by_step.items()},
            "null_origin_accepted": statuses.get("null") == 101}


async def run_tool(manager: Any, **kwargs: Any) -> Dict[str, Any]:
    from app.services.agent.evidence_store import evidence_store

    if not enabled():
        return {"success": False, "error": "cswsh_disabled",
                "output": "Cross-site WebSocket proof is off for this deployment (AGENT_CSWSH_PROOF)."}
    url = common.text(kwargs.get("url")).strip()
    victim = common.text(kwargs.get("identity") or kwargs.get("victim")).strip()
    subscribe = common.text(kwargs.get("subscribe"))[:512]
    if urlsplit(url).scheme not in ("ws", "wss", "http", "https") or not urlsplit(url).netloc:
        return {"success": False, "error": "invalid_arguments",
                "output": "url must be the observed ws(s):// or http(s):// socket URL"}
    if not victim or victim in ("anonymous", "legacy"):
        return {"success": False, "error": "invalid_arguments",
                "output": "identity must be the registered victim whose session the socket uses"}
    hypothesis_id = common.text(kwargs.get("hypothesis_id"))
    try:
        payload = await run_sequence(manager, url=url, victim=victim, subscribe=subscribe,
                                     hypothesis_id=hypothesis_id,
                                     coverage_cell_id=common.text(kwargs.get("coverage_cell_id")))
    except (ValueError, OSError) as exc:
        return {"success": False, "error": "cswsh_refused", "output": str(exc)[:300]}
    store = evidence_store(manager)
    _finalize(store, payload)
    target = http_url(url)
    artifact_id = store.record(PROBE_KIND, payload, target=target, identity=victim,
                               hypothesis_id=hypothesis_id,
                               coverage_cell_id=common.text(kwargs.get("coverage_cell_id")),
                               test_type=TEST_TYPE, success=bool(payload["proof_confirmed"]))
    manager._cswsh_params = {**(getattr(manager, "_cswsh_params", None) or {}),
                             artifact_id: {"url": url, "victim": victim, "subscribe": subscribe}}
    lines = [f"WebSocket Origin check -> evidence {artifact_id}",
             f"statuses: {json.dumps(payload['statuses'])}",
             f"proof_confirmed: {payload['proof_confirmed']}"
             + (f" ({payload['reason']})" if payload["reason"] else "")]
    if payload["proof_confirmed"]:
        lines.append(f"Submit with submit_finding_candidate(vulnerability_class='cswsh', "
                     f"target='{target}', evidence_ids=['{artifact_id}']). The verifier repeats the "
                     "handshakes with a fresh key and a fresh foreign Origin.")
    return {"success": True, "evidence_id": artifact_id, "proof_confirmed": payload["proof_confirmed"],
            "reason": payload["reason"], "statuses": payload["statuses"], "steps": payload["steps"],
            "exchanges": [{"step": s, "evidence_id": e} for s, e in payload["steps"].items() if e],
            "quotes": payload["quotes"], "output": "\n".join(lines)}


async def verify_candidate(tools_manager: Any, cand: Any, run: Any) -> Optional[Dict[str, Any]]:
    """Fresh handshakes (new key, new foreign Origin) as the victim; None if no receipt."""
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.generic_replay_proof import candidate_class

    if not enabled():
        return None
    store = evidence_store(tools_manager)
    found = common.hunter_receipt(store, cand, PROBE_KIND)
    if found is None:
        return None
    hunter_id, receipt = found
    payload = receipt.get("payload") or {}
    if candidate_class(cand) != VULN_CLASS:
        return common.inconclusive(tools_manager, cand,
                                   "The WebSocket Origin receipt backs only a cswsh claim", calls=0)
    params = (getattr(tools_manager, "_cswsh_params", None) or {}).get(hunter_id) or {
        "url": payload.get("url"), "victim": payload.get("victim"), "subscribe": ""}
    try:
        fresh = await run_sequence(tools_manager, url=common.text(params["url"]),
                                   victim=common.text(params["victim"]),
                                   subscribe=common.text(params.get("subscribe")))
    except Exception as exc:
        return common.inconclusive(tools_manager, cand, f"WebSocket verifier failed: {str(exc)[:200]}")
    _finalize(store, fresh)
    artifact_id = store.record(PROBE_KIND, fresh, target=http_url(common.text(params["url"])),
                               identity=common.text(params["victim"]), test_type=TEST_TYPE,
                               success=bool(fresh["proof_confirmed"]))
    if not fresh["proof_confirmed"]:
        return common.inconclusive(tools_manager, cand,
                                   f"The fresh handshakes did not reproduce: {fresh['reason']}")
    evidence = (f"Fresh cross-site WebSocket handshake ({PROOF_BASIS}): Origin "
                f"{fresh['foreign_origin']} with {params['victim']}'s session cookies was upgraded "
                f"(101) and received {(fresh.get('quotes') or [''])[0]}; the anonymous handshake did "
                f"not ({fresh['statuses'].get('anonymous')}). Origin null: "
                + ("accepted." if fresh.get("null_origin_accepted") else "refused."))
    good, why = common.confirm(tools_manager, cand, run, store, proof_kind=PROOF_KIND, basis=PROOF_BASIS,
                               hunter_id=hunter_id, artifact_id=artifact_id, evidence=evidence)
    if good:
        return common.result(cand, "confirmed", evidence, 4)
    return common.inconclusive(tools_manager, cand, why)
