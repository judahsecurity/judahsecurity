"""Object- and function-level authorization proof by cross-identity replay (parity v3).

``run_authorization_proof`` executes operator-approved setup/attack/verify plans
and stays the route for writes on other people's objects. This module is the
read-only counterpart the scripted verifier can run on its own, plus a bounded
function-level check that needs the run's write rules and a cleanup request:

* ``read`` (IDOR / BOLA, proof kind ``object_authz_replay``): the owner's
  request is sent as the owner (a fresh read-back of the owner's object), as
  the other actor, and anonymously, plus (when given) the actor's own object
  as a control. Proven when the actor gets the owner's private data: a value
  from the owner's response (the owner's verified principal id in an
  ownership field, or a value of 8+ characters) at the same place in the
  actor's response, not in the actor's request, not in the anonymous response
  (which must be a refusal) and not in the actor's own object.
* ``function`` (BFLA, proof kind ``function_authz_replay``): an owner-only
  function (observed as the privileged identity) is attempted anonymously and
  then as the other actor, between read-backs of its effect made as the
  privileged identity, then undone with the cleanup request. Proven when the
  anonymous attempt is refused and leaves the state unchanged, the actor's
  attempt is accepted and the read-back changes. Nothing is sent unless the
  write is allowed by the run's rules and the cleanup can be sent (a DELETE
  needs the operator's approval); every attempt and its undo go to the
  cleanup ledger.

Both identities must be in the run's registry and verified with their
registered checks; their recorded principal ids must differ. ``receipt_check``
recomputes every verdict from the stored exchanges; the verifier repeats the
sequence and confirms only through the hunter + verifier pair.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.services.agent import class_proof_common as common

logger = logging.getLogger(__name__)

TOOL_NAME = "test_authz_replay"
PROBE_KIND = "authz_replay_probe"
TEST_TYPE = "authz"
VULN_CLASS = "authorization"
MODE_READ = "read"
MODE_FUNCTION = "function"
MODES = {MODE_READ: "object_authz_replay", MODE_FUNCTION: "function_authz_replay"}
PROOF_KINDS = {kind: mode for mode, kind in MODES.items()}
PROOF_BASIS = "cross_identity_replay"
LEDGER_EVENT = "authz_function_canary"
LEDGER_CLEANUP_EVENT = "authz_function_cleanup"
FUNCTION_METHODS = frozenset({"POST", "PUT", "PATCH"})
CLEANUP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
REFUSED = frozenset({401, 403, 404})
READ_STEPS = ("owner", "actor", "anonymous")
FUNCTION_STEPS = ("pre", "anonymous", "mid", "actor", "post")
MIN_PRIVATE = 8
_SKIP_HEADERS = frozenset({"host", "content-length", "cookie", "authorization", "connection",
                           "accept-encoding", "transfer-encoding", "proxy-authorization",
                           "x-api-key", "x-auth-token", "x-aegis-verify"})


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_AUTHZ_REPLAY_PROOF", False))


# -- parameters -----------------------------------------------------------------------

def _url(value: Any) -> str:
    url = common.text(value).strip()
    parts = urlsplit(url)
    return url if parts.scheme in ("http", "https") and parts.netloc else ""


def normalize_params(raw: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    mode = common.text(raw.get("mode")).strip().lower() or MODE_READ
    if mode in ("idor", "bola", "object"):
        mode = MODE_READ
    if mode in ("bfla", "function_level"):
        mode = MODE_FUNCTION
    if mode not in MODES:
        return None, "mode must be 'read' (IDOR/BOLA) or 'function' (BFLA)"
    url = _url(raw.get("url"))
    if not url:
        return None, "url must be the absolute http(s) URL of the owner's request"
    owner = common.text(raw.get("owner") or raw.get("owner_identity")).strip()
    actor = common.text(raw.get("actor") or raw.get("actor_identity")).strip()
    if not owner or not actor or owner == actor or {owner, actor} & {"anonymous", "legacy"}:
        return None, "owner and actor must be two distinct registered identities"
    headers = {}
    for key, value in list((raw.get("headers") or {}).items())[:12] if isinstance(
            raw.get("headers"), dict) else []:
        name = common.text(key).strip()
        if name and name.lower() not in _SKIP_HEADERS and len(name) <= 64:
            headers[name] = common.text(value)[:300]
    body = raw.get("body")
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    body = common.text(body)[:16000] if body is not None else ""
    params: Dict[str, Any] = {"mode": mode, "url": url, "owner": owner, "actor": actor,
                              "headers": headers, "body": body}
    if mode == MODE_READ:
        method = common.text(raw.get("method") or "GET").strip().upper()
        if method != "GET" or body:
            return None, "read mode replays a GET without a body (read-only)"
        own = common.text(raw.get("actor_own_url")).strip()
        if own and (not _url(own) or common.http_origin(own) != common.http_origin(url)):
            return None, "actor_own_url must be the actor's own object on the same origin"
        params.update(method="GET", actor_own_url=own)
        return params, ""
    method = common.text(raw.get("method") or "POST").strip().upper()
    if method not in FUNCTION_METHODS:
        return None, "function mode attempts a POST, PUT or PATCH (DELETE is never the attempt)"
    readback = _url(raw.get("readback_url"))
    field = common.text(raw.get("readback_field")).strip()
    if not readback or common.http_origin(readback) != common.http_origin(url) or not field:
        return None, "function mode needs readback_url (same origin) and readback_field"
    cleanup = raw.get("cleanup")
    if not isinstance(cleanup, dict):
        return None, "function mode needs cleanup {method, url, body?, identity?}: the request that undoes it"
    cmethod = common.text(cleanup.get("method") or "DELETE").strip().upper()
    curl = _url(cleanup.get("url"))
    if cmethod not in CLEANUP_METHODS or not curl or common.http_origin(curl) != common.http_origin(url):
        return None, "cleanup needs a POST/PUT/PATCH/DELETE on the same origin"
    cbody = cleanup.get("body")
    if isinstance(cbody, (dict, list)):
        cbody = json.dumps(cbody)
    cidentity = common.text(cleanup.get("identity")).strip() or owner
    if cidentity not in (owner, actor):
        return None, "cleanup runs as the owner or the actor"
    params.update(method=method, readback_url=readback, readback_field=field,
                  cleanup={"method": cmethod, "url": curl, "body": common.text(cbody) if cbody else "",
                           "identity": cidentity})
    return params, ""


# -- receipt check (pure, from the stored exchanges) ------------------------------------

def receipt_ids(payload: Any) -> List[str]:
    steps = (payload or {}).get("steps") if isinstance((payload or {}).get("steps"), dict) else {}
    return [str(v) for v in steps.values() if v]


def _same_request(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    return (common.text(a.get("method")).upper() == common.text(b.get("method")).upper()
            and common.same_target(common.text(a.get("url")), common.text(b.get("url")))
            and common.text(a.get("body")) == common.text(b.get("body")))


def _value_at(data: Any, path: str) -> Any:
    value = data
    for part in path.split("."):
        if isinstance(value, dict) and part in value:
            value = value[part]
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def private_leaks(owner_body: str, actor_body: str, *, owner_principal: str, actor_principal: str,
                  exclude_text: List[str]) -> List[Tuple[str, Any]]:
    """Owner values the actor's response repeats at the same place.

    A value counts when it is the owner's principal id, or a string of 8+
    characters; never a redaction placeholder, the actor's own principal, or
    text that appears in ``exclude_text`` (the actor's request, the anonymous
    response, the actor's own object).
    """
    owner_data = common.json_value(owner_body)
    actor_data = common.json_value(actor_body)
    if owner_data is None or actor_data is None:
        return []
    leaks = []
    for path, value in common.flatten(owner_data):
        if isinstance(value, bool) or _value_at(actor_data, path) != value:
            continue
        literal = common.text(value)
        if literal in ("", common.REDACTED) or literal == actor_principal:
            continue
        if not (literal == owner_principal or (isinstance(value, str) and len(literal) >= MIN_PRIVATE)):
            continue
        quoted = json.dumps(value)
        if any(quoted in text or (len(literal) >= MIN_PRIVATE and literal in text)
               for text in exclude_text):
            continue
        leaks.append((path, value))
    return leaks


def receipt_check(store: Any, payload: Any) -> Tuple[bool, str]:
    if not isinstance(payload, dict) or payload.get("mode") not in MODES:
        return False, "Missing or unknown authorization replay receipt"
    mode = payload["mode"]
    names = READ_STEPS if mode == MODE_READ else FUNCTION_STEPS
    steps = payload.get("steps") if isinstance(payload.get("steps"), dict) else {}
    rows = {name: common.row(store, steps.get(name)) for name in names}
    missing = [name for name, item in rows.items() if item is None]
    if missing:
        return False, "Recorded exchanges are missing: " + ", ".join(missing)
    if len({rows[n]["id"] for n in names}) != len(names) or not common.ordered([rows[n] for n in names]):
        return False, "Each step needs its own recorded exchange, in sequence"
    owner, actor = common.text(payload.get("owner")), common.text(payload.get("actor"))
    if not owner or not actor or owner == actor or {owner, actor} & {"anonymous", "legacy"}:
        return False, "Two distinct registered identities are required"
    ex = {name: common.exchange(rows[name]) for name in names}
    url = common.text(payload.get("url"))
    if not common.same_target(common.text(ex["actor"][0].get("url")), url):
        return False, "The actor's request is not the receipt's URL"
    # The anonymous attempt: the same request, no credentials, refused.
    anon_req, anon_resp = ex["anonymous"]
    if rows["anonymous"].get("identity") != "anonymous" or common.credential_headers(anon_req):
        return False, "The anonymous control must carry no credentials"
    if not _same_request(anon_req, ex["actor"][0]):
        return False, "The anonymous control must repeat the actor's request"
    if common.status(anon_resp) not in REFUSED:
        return False, "The anonymous control was not refused (401/403/404)"
    if rows["actor"].get("identity") != actor:
        return False, "The actor step was not sent as the actor"
    actor_req, actor_resp = ex["actor"]
    actor_ok, actor_principal = common.verified_identity(actor_req)
    if mode == MODE_READ:
        owner_req, owner_resp = ex["owner"]
        if rows["owner"].get("identity") != owner:
            return False, "The owner step was not sent as the owner"
        if common.text(owner_req.get("method")).upper() != "GET" or not _same_request(owner_req, actor_req):
            return False, "The actor must replay the owner's GET exactly"
    else:
        for name in ("pre", "mid", "post"):
            req, resp = ex[name]
            if rows[name].get("identity") != owner or common.text(req.get("method")).upper() != "GET" \
                    or not common.same_target(common.text(req.get("url")),
                                              common.text(payload.get("readback_url"))):
                return False, "Every read-back must be the owner's GET of the receipt's read-back URL"
            if not common.ok(resp):
                return False, "Every read-back must answer 2xx"
        owner_req = ex["pre"][0]
        if common.text(actor_req.get("method")).upper() not in FUNCTION_METHODS:
            return False, "The function attempt must be a POST, PUT or PATCH"
    owner_ok, owner_principal = common.verified_identity(owner_req)
    if not owner_ok or not actor_ok or not owner_principal or not actor_principal:
        return False, "Verify both identities (check_test_identity) before the replay"
    if owner_principal == actor_principal:
        return False, "Owner and actor sessions are the same principal"
    if not common.ok(actor_resp):
        return False, "The actor's request was refused"
    quotes = [common.norm(q) for q in payload.get("quotes") or [] if isinstance(q, str)]
    if not quotes or len(quotes) > 4:
        return False, "Quote the evidence from the responses"
    if mode == MODE_READ:
        if not common.ok(ex["owner"][1]):
            return False, "The owner's fresh read-back was not 2xx"
        exclude = [common.request_text(actor_req), common.response_text(anon_resp)]
        own_id = steps.get("actor_own")
        if own_id:
            own_row = common.row(store, own_id)
            own_req, own_resp = common.exchange(own_row)
            if (not own_row or own_row.get("identity") != actor or not common.ok(own_resp)
                    or common.text(own_req.get("method")).upper() != "GET"
                    or common.same_target(common.text(own_req.get("url")), url)):
                return False, "The actor's own-object control must be the actor's 2xx GET of another URL"
            exclude.append(common.response_text(own_resp))
        leaks = private_leaks(common.body(ex["owner"][1]), common.body(actor_resp),
                              owner_principal=owner_principal, actor_principal=actor_principal,
                              exclude_text=exclude)
        if not leaks:
            return False, "The actor's response carries none of the owner's private data"
        actor_text = common.response_text(actor_resp)
        owner_text = common.response_text(ex["owner"][1])
        literals = {json.dumps(v) for _p, v in leaks}
        for quote in quotes:
            if len(quote) < 8 or quote not in actor_text or quote not in owner_text:
                return False, "A quote is not in both the owner's and the actor's response"
            if any(quote in text for text in exclude):
                return False, "A quote is in the actor's request, the anonymous response or the actor's own object"
        if not any(any(lit in q for lit in literals) for q in quotes):
            return False, "No quote carries a leaked private value"
        return True, ""
    # function mode
    field = common.text(payload.get("readback_field"))
    values = {}
    for name in ("pre", "mid", "post"):
        data = common.json_value(common.body(ex[name][1]))
        value = _value_at(data, field) if data is not None else None
        if value is None or isinstance(value, (dict, list)):
            return False, f"The read-back has no scalar '{field}'"
        values[name] = value
    if values["pre"] != values["mid"]:
        return False, "The anonymous attempt changed the state"
    if values["post"] == values["pre"]:
        return False, "The actor's attempt did not change the read-back state"
    post_text = common.response_text(ex["post"][1])
    before = common.response_text(ex["pre"][1])
    literal = json.dumps(values["post"])
    for quote in quotes:
        if len(quote) < 8 or quote not in post_text or quote in before or quote in common.request_text(
                ex["post"][0]):
            return False, "A quote is not from the changed read-back alone"
    if not any(literal in q for q in quotes):
        return False, "No quote carries the changed read-back value"
    return True, ""


def _finalize(store: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
    good, why = receipt_check(store, payload)
    payload["proof_confirmed"] = good
    payload["reason"] = why
    return payload


def proof_valid(store: Any, candidate: Any, proof: Dict[str, Any],
                evidence_ids: List[str]) -> Tuple[bool, str]:
    from app.services.agent.generic_replay_proof import candidate_class

    mode = PROOF_KINDS.get(common.text(proof.get("kind")))
    if mode is None:
        return False, "Unsupported authorization replay proof kind"
    if candidate_class(candidate) != VULN_CLASS:
        return False, f"{proof.get('kind')} proves only an authorization claim"
    good, why, first, second = common.pair(
        store, candidate, proof, evidence_ids, PROBE_KIND, receipt_check, receipt_ids,
        ("url", "mode", "method", "owner", "actor", "readback_url", "readback_field"))
    if not good:
        return False, why
    if first.get("mode") != mode:
        return False, f"Both receipts must be {mode} runs"
    return True, ""


# -- the sequence --------------------------------------------------------------------------

def write_refusal(manager: Any, params: Dict[str, Any]) -> str:
    from app.services.agent.assessment_scope import assert_method_allowed

    if params["mode"] != MODE_FUNCTION:
        return ""
    try:
        assert_method_allowed(manager, params["url"], params["method"])
    except ValueError:
        return f"needs write permission: {params['method']} {urlsplit(params['url']).path or '/'}"
    return ""


async def cleanup_refusal(manager: Any, spec: Dict[str, Any], *, ask: bool) -> str:
    from app.services.agent.assessment_scope import assert_method_allowed
    from app.services.agent.write_ledger import approved_deletes, ensure_delete_approved

    path = urlsplit(spec["url"]).path or "/"
    if spec["method"] == "DELETE":
        if path in approved_deletes(manager):
            return ""
        if ask and await ensure_delete_approved(
                manager, spec["url"], reason="Undo the function the authorization check performed"):
            return ""
        return f"DELETE {path} needs a person's approval (the undo of the function attempt)"
    try:
        assert_method_allowed(manager, spec["url"], spec["method"])
    except ValueError:
        return f"needs write permission: {spec['method']} {path} (the undo)"
    return ""


async def run_sequence(manager: Any, params: Dict[str, Any], *, ask_delete: bool = True,
                       hypothesis_id: str = "") -> Dict[str, Any]:
    from app.services.agent.assessment_scope import assert_url_in_scope

    urls = [params["url"], params.get("actor_own_url") or "", params.get("readback_url") or "",
            (params.get("cleanup") or {}).get("url") or ""]
    for url in [u for u in urls if u]:
        assert_url_in_scope(manager, url)
    refusal = write_refusal(manager, params)
    if refusal:
        raise PermissionError(refusal)
    if params["mode"] == MODE_FUNCTION:
        blocked = await cleanup_refusal(manager, params["cleanup"], ask=ask_delete)
        if blocked:
            raise PermissionError(blocked)
    failed = await common.verify_identities(manager, [params["owner"], params["actor"]], params["url"])
    if failed:
        raise ValueError(failed)
    steps: Dict[str, str] = {}
    statuses: Dict[str, int] = {}
    bodies: Dict[str, str] = {}

    async def send(step: str, method: str, url: str, identity: Optional[str], body: str = "") -> None:
        headers = dict(params.get("headers") or {})
        if body and not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/json"
        result = await manager._http_exchange(
            method=method, url=url, headers=headers, body=body or None, identity=identity,
            use_auth_session=False, follow_redirects=False, map_traffic=False,
            hypothesis_id=hypothesis_id)
        steps[step] = str(result.get("evidence_id") or "")
        statuses[step] = int((result.get("response") or {}).get("status") or 0)
        bodies[step] = common.text(result.get("_body_text"))[:200000]

    payload: Dict[str, Any] = {
        "mode": params["mode"], "vulnerability_class": VULN_CLASS, "url": params["url"],
        "method": params["method"], "owner": params["owner"], "actor": params["actor"],
        "readback_url": params.get("readback_url", ""), "readback_field": params.get("readback_field", ""),
        "steps": steps, "statuses": statuses,
    }
    quotes: List[str] = []
    if params["mode"] == MODE_READ:
        await send("owner", "GET", params["url"], params["owner"])
        await send("actor", "GET", params["url"], params["actor"])
        await send("anonymous", "GET", params["url"], None)
        if params.get("actor_own_url"):
            await send("actor_own", "GET", params["actor_own_url"], params["actor"])
        owner_principal = _principal(manager, params["owner"], params["url"])
        actor_principal = _principal(manager, params["actor"], params["url"])
        # Quotes come from the stored (redacted) responses: receipt_check
        # reads those, and a private value never lands in the receipt itself.
        stored = {name: _stored_body(manager, eid) for name, eid in steps.items()}
        exclude = [params["url"], stored.get("anonymous", ""), stored.get("actor_own", "")]
        for path, value in private_leaks(stored["owner"], stored["actor"],
                                         owner_principal=owner_principal,
                                         actor_principal=actor_principal, exclude_text=exclude)[:3]:
            quote = common.json_member_quote(stored["actor"], path.split(".")[-1], value)
            if quote:
                quotes.append(quote)
    else:
        cleanup = params["cleanup"]
        original: Any = None
        field = params["readback_field"]
        cleanup_row: Dict[str, Any] = {}
        try:
            await send("pre", "GET", params["readback_url"], params["owner"])
            original = _value_at(common.json_value(bodies["pre"]), field)
            await send("anonymous", params["method"], params["url"], None, params["body"])
            await send("mid", "GET", params["readback_url"], params["owner"])
            await send("actor", params["method"], params["url"], params["actor"], params["body"])
            await send("post", "GET", params["readback_url"], params["owner"])
        finally:
            try:
                await send("cleanup", cleanup["method"], cleanup["url"], cleanup["identity"],
                           cleanup.get("body") or "")
                await send("final", "GET", params["readback_url"], params["owner"])
                cleanup_row = {"sent": True, "status": statuses.get("cleanup")}
            except Exception as exc:  # recorded, never raised past here
                cleanup_row = {"sent": False, "reason": f"{type(exc).__name__}: {str(exc)[:160]}"}
        final = _value_at(common.json_value(bodies.get("final", "")), field) if "final" in steps else None
        restored = "final" in steps and original is not None and final == original
        payload.update(cleanup=cleanup_row, cleanup_confirmed=restored,
                       values={n: _value_at(common.json_value(bodies[n]), field)
                               for n in ("pre", "mid", "post", "final") if n in bodies},
                       residual=[] if restored else [{
                           "url": params["readback_url"], "field": field, "original": original,
                           "now": final, "reason": cleanup_row.get("reason") or "value not restored"}])
        post = payload["values"].get("post")
        if post is not None and post != original:
            quote = common.json_member_quote(_stored_body(manager, steps.get("post")),
                                             field.split(".")[-1], post)
            if quote:
                quotes.append(quote)
    payload["quotes"] = quotes
    return payload


def _stored_body(manager: Any, evidence_id: Any) -> str:
    from app.services.agent.evidence_store import evidence_store

    item = common.row(evidence_store(manager), evidence_id)
    return common.body(common.exchange(item)[1]) if item else ""


def _principal(manager: Any, name: str, url: str) -> str:
    from app.services.agent.assessment_sessions import identity_registry

    try:
        session = identity_registry(manager).resolve(name, url)
    except ValueError:
        return ""
    return common.text((session.get("identity_check") or {}).get("expected"))


def ledger_record(payload: Dict[str, Any], evidence_id: str) -> None:
    if payload.get("mode") != MODE_FUNCTION:
        return
    statuses = payload.get("statuses") or {}
    common.ledger(LEDGER_EVENT, TOOL_NAME, target=common.text(payload.get("url")),
                  detail=(f"{payload.get('method')} as anonymous -> {statuses.get('anonymous')}, "
                          f"as {payload.get('actor')} -> {statuses.get('actor')}"),
                  evidence_id=evidence_id)
    residual = payload.get("residual") or []
    outcome = ("restored and verified" if payload.get("cleanup_confirmed") else "RESIDUAL (" + "; ".join(
        f"{r.get('field')}: now {json.dumps(r.get('now'))[:40]}, was {json.dumps(r.get('original'))[:40]}"
        f" ({r.get('reason')})" for r in residual)[:220] + ")")
    common.ledger(LEDGER_CLEANUP_EVENT, TOOL_NAME, target=common.text(payload.get("readback_url")),
                  detail=f"{payload.get('readback_field')}: {outcome}", evidence_id=evidence_id)


def _remember(manager: Any, artifact_id: str, params: Dict[str, Any]) -> None:
    import copy

    saved = dict(getattr(manager, "_authz_replay_params", None) or {})
    saved[artifact_id] = copy.deepcopy(params)
    manager._authz_replay_params = dict(list(saved.items())[-20:])


async def run_tool(manager: Any, **kwargs: Any) -> Dict[str, Any]:
    import asyncio

    from app.services.agent.evidence_store import evidence_store

    if not enabled():
        return {"success": False, "error": "authz_replay_disabled",
                "output": "Authorization replay proof is off for this deployment (AGENT_AUTHZ_REPLAY_PROOF)."}
    params, why = normalize_params(kwargs)
    if params is None:
        return {"success": False, "error": "invalid_arguments", "output": why}
    hypothesis_id = common.text(kwargs.get("hypothesis_id"))
    try:
        payload = await run_sequence(manager, params, hypothesis_id=hypothesis_id)
    except PermissionError as exc:
        return {"success": False, "error": "needs_write_permission", "reason": str(exc),
                "output": f"{exc}. Do not retry; record the cell inconclusive with this reason."}
    except (ValueError, OSError) as exc:
        return {"success": False, "error": "authz_replay_refused", "output": str(exc)[:300]}
    store = evidence_store(manager)
    _finalize(store, payload)
    artifact_id = store.record(PROBE_KIND, payload, target=params["url"], identity=params["actor"],
                               hypothesis_id=hypothesis_id,
                               coverage_cell_id=common.text(kwargs.get("coverage_cell_id")),
                               test_type=TEST_TYPE, success=bool(payload["proof_confirmed"]))
    _remember(manager, artifact_id, params)
    await asyncio.to_thread(ledger_record, payload, artifact_id)
    lines = [f"Authorization replay ({params['mode']}) -> evidence {artifact_id}",
             f"statuses: {json.dumps(payload['statuses'])[:300]}",
             f"proof_confirmed: {payload['proof_confirmed']}"
             + (f" ({payload['reason']})" if payload["reason"] else "")]
    if payload.get("residual"):
        lines.append("NOT RESTORED (report to the analyst): " + json.dumps(payload["residual"])[:300])
    if payload["proof_confirmed"]:
        lines.append(f"Submit with submit_finding_candidate(vulnerability_class='authorization', "
                     f"target='{params['url']}', evidence_ids=['{artifact_id}']). The verifier "
                     "replays it with fresh requests.")
    return {"success": True, "evidence_id": artifact_id, "proof_confirmed": payload["proof_confirmed"],
            "reason": payload["reason"], "steps": payload["steps"], "statuses": payload["statuses"],
            "exchanges": [{"step": s, "evidence_id": e} for s, e in payload["steps"].items() if e],
            "quotes": payload["quotes"], "cleanup_confirmed": payload.get("cleanup_confirmed"),
            "residual": payload.get("residual") or [], "output": "\n".join(lines)}


async def verify_candidate(tools_manager: Any, cand: Any, run: Any) -> Optional[Dict[str, Any]]:
    """Replay the owner's request as the actor and anonymously, fresh; None if no receipt."""
    import asyncio
    import copy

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
    mode = payload.get("mode")
    if mode not in MODES or candidate_class(cand) != VULN_CLASS:
        return common.inconclusive(tools_manager, cand,
                                   "The authorization replay receipt backs only an authorization claim",
                                   calls=0)
    params = copy.deepcopy((getattr(tools_manager, "_authz_replay_params", None) or {}).get(hunter_id))
    if not params:
        return common.inconclusive(tools_manager, cand,
                                   "The hunter's replay parameters are not available in this session",
                                   calls=0)
    refusal = write_refusal(tools_manager, params)
    if refusal:
        return common.inconclusive(tools_manager, cand, refusal, calls=0,
                                   next_step="Approve writes for this path, then verify again")
    try:
        fresh = await run_sequence(tools_manager, params, ask_delete=True)
    except PermissionError as exc:
        return common.inconclusive(tools_manager, cand, str(exc), calls=0,
                                   next_step="Approve the write and its undo, then verify again")
    except Exception as exc:
        return common.inconclusive(tools_manager, cand,
                                   f"Authorization replay verifier failed: {str(exc)[:200]}")
    _finalize(store, fresh)
    artifact_id = store.record(PROBE_KIND, fresh, target=params["url"], identity=params["actor"],
                               test_type=TEST_TYPE, success=bool(fresh["proof_confirmed"]))
    await asyncio.to_thread(ledger_record, fresh, artifact_id)
    if not fresh["proof_confirmed"]:
        return common.inconclusive(tools_manager, cand,
                                   f"The fresh replay did not reproduce: {fresh['reason']}")
    path = urlsplit(params["url"]).path
    if mode == MODE_READ:
        evidence = (f"Fresh cross-identity replay ({PROOF_BASIS}): GET {path} as {params['actor']} "
                    f"returned {params['owner']}'s data ({'; '.join(fresh['quotes'])[:200]}); anonymous "
                    f"got {fresh['statuses'].get('anonymous')}.")
    else:
        values = fresh.get("values") or {}
        evidence = (f"Fresh function-level replay ({PROOF_BASIS}): {params['method']} {path} as "
                    f"{params['actor']} was accepted ({fresh['statuses'].get('actor')}), anonymous was "
                    f"refused ({fresh['statuses'].get('anonymous')}); {params['readback_field']} moved "
                    f"from {json.dumps(values.get('pre'))[:60]} to {json.dumps(values.get('post'))[:60]}. "
                    "Cleanup " + ("restored and verified." if fresh.get("cleanup_confirmed")
                                  else "left a residual value (see the cleanup ledger)."))
    good, why = common.confirm(tools_manager, cand, run, store, proof_kind=MODES[mode], basis=PROOF_BASIS,
                               hunter_id=hunter_id, artifact_id=artifact_id, evidence=evidence)
    if good:
        return common.result(cand, "confirmed", evidence, 1)
    return common.inconclusive(tools_manager, cand, why)
