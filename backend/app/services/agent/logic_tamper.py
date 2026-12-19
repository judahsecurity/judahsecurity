"""Business-logic tamper and mass-assignment proof (parity v1-logic-verifier).

Before this module, a business-logic or mass-assignment signal could only be
confirmed by the generic quoted replay (j1), which needs the proof text to be
absent from every request. That does not fit these classes: the tampered
value is *sent*, and what matters is the state the server keeps afterwards.

``test_logic_tamper`` runs one bounded sequence against an observed write and
an observed read-back of the object it changes::

    read-back  -> control write -> read-back -> restore
    read-back  -> tamper write  -> read-back -> restore -> final read-back

Two modes:

* ``workflow`` (class ``business_logic``, proof kind ``logic_tamper``):
  price, quantity, coupon or state tamper. The control is the observed write
  (or a near-miss value in the same field); the tamper changes only that
  field. Proven when both runs start from the same read-back state, the
  tampered write is accepted, the tampered state differs from the state
  before it, and the read-back after the tamper differs from the read-back
  after the control.
* ``mass_assignment`` (class ``mass_assignment``, proof kind
  ``mass_assignment_readback``): the tamper adds one field the observed write
  does not send. Proven when the read-back after the tamper shows exactly the
  value sent, the state before (and after the control) shows a different
  value, and the control did not change the field.

Every decision is recomputed from the stored ``http_exchange`` records the
receipt names (``receipt_check``); the receipt's own booleans are never
trusted. Quotes are taken from the tampered read-back *response* and checked
with the j1 helpers: present there, absent from the control read-back and
from the read-back request.

The independent verifier (``verify_candidate``) repeats the sequence with a
fresh canary value and its own control, inside the verification run, then
restores the original value. Writes go through ``assessment_scope``'s write rules
only: where the run keeps writes closed the candidate stays inconclusive with
``needs write permission: <METHOD> <path>``. Every canary write and its
cleanup outcome is written to the run's action ledger (``logic_canary`` /
``logic_canary_cleanup``); a value that could not be restored is reported as
residual. Severity is capped at high (an analyst can raise it); the publish
re-check is unchanged.
"""

from __future__ import annotations

import copy
import json
import logging
import random
import re
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

TOOL_NAME = "test_logic_tamper"
PROBE_KIND = "logic_tamper_probe"
TEST_TYPE = "business_logic"
MODE_WORKFLOW = "workflow"
MODE_MASS = "mass_assignment"
# mode -> (vulnerability class, proof kind)
MODES = {
    MODE_WORKFLOW: ("business_logic", "logic_tamper"),
    MODE_MASS: ("mass_assignment", "mass_assignment_readback"),
}
PROOF_KINDS = {kind: mode for mode, (_cls, kind) in MODES.items()}
CLASSES = {cls: mode for mode, (cls, _kind) in MODES.items()}
SEVERITY_CAP = "high"
PROOF_BASIS = "logic_tamper_readback"
LEDGER_EVENT = "logic_canary"
LEDGER_CLEANUP_EVENT = "logic_canary_cleanup"
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH"})
CLEANUP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
SEQUENCE = ("pre_control", "control", "post_control", "pre_tamper", "tamper", "post_tamper")
READBACKS = ("pre_control", "post_control", "pre_tamper", "post_tamper")
MIN_QUOTE = 8
_PATH = re.compile(r"[A-Za-z0-9_$-]{1,64}(?:\.[A-Za-z0-9_$-]{1,64}){0,7}")
_SKIP_HEADERS = frozenset({"host", "content-length", "cookie", "authorization", "connection",
                           "accept-encoding", "transfer-encoding", "proxy-authorization",
                           "x-api-key", "x-auth-token", "x-aegis-verify"})
_MISSING = object()


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_LOGIC_TAMPER_PROOF", False))


# -- small helpers ---------------------------------------------------------------

def _text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    return "" if value is None else str(value)


def _scalar(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool)) and not (
        isinstance(value, float) and value != value)


def get_path(data: Any, path: str) -> Any:
    """Value at a dotted path (dict keys, list indexes), or ``_MISSING``."""
    if not isinstance(path, str) or not _PATH.fullmatch(path):
        return _MISSING
    value = data
    for segment in path.split("."):
        if isinstance(value, dict) and segment in value:
            value = value[segment]
        elif isinstance(value, list) and segment.isdigit() and int(segment) < len(value):
            value = value[int(segment)]
        else:
            return _MISSING
    return value


def set_path(data: Dict[str, Any], path: str, value: Any) -> Dict[str, Any]:
    """A copy of ``data`` with ``path`` set (intermediate objects created)."""
    out = copy.deepcopy(data)
    node = out
    parts = path.split(".")
    for segment in parts[:-1]:
        child = node.get(segment)
        if not isinstance(child, dict):
            child = {}
            node[segment] = child
        node = child
    node[parts[-1]] = value
    return out


def _same(a: Any, b: Any) -> bool:
    """JSON equality that keeps True apart from 1."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    return a == b


def _json_object(text: Any) -> Optional[Dict[str, Any]]:
    try:
        value = json.loads(_text(text) or "")
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _exchange(row: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    payload = (row or {}).get("payload") if isinstance((row or {}).get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    return request, response


def _status(response: Dict[str, Any]) -> int:
    try:
        return int(response.get("status") or 0)
    except (TypeError, ValueError):
        return 0


def _ok(response: Dict[str, Any]) -> bool:
    return 200 <= _status(response) < 300


def _origin(url: str) -> Tuple[str, str]:
    parts = urlsplit(_text(url))
    return parts.scheme.lower(), parts.netloc.lower()


def _same_target(a: str, b: str) -> bool:
    pa, pb = urlsplit(_text(a)), urlsplit(_text(b))
    return (_origin(a) == _origin(b) and (pa.path or "/") == (pb.path or "/")
            and pa.query == pb.query)


def _row(store: Any, evidence_id: Any) -> Optional[Dict[str, Any]]:
    try:
        row = store.records.get(str(evidence_id or ""))
    except Exception:
        return None
    return row if isinstance(row, dict) and row.get("kind") == "http_exchange" else None


def _response_body(response: Dict[str, Any]) -> str:
    return _text(response.get("body") or response.get("body_preview"))


def _literals(value: Any) -> List[str]:
    out = [json.dumps(value, ensure_ascii=False), json.dumps(value)]
    if isinstance(value, float) and value.is_integer():
        out.append(json.dumps(int(value)))
    return list(dict.fromkeys(out))


def derive_quotes(body: str, path: str, value: Any) -> List[str]:
    """The JSON member that shows ``value`` at ``path``'s last key, as written in ``body``.

    Widened with neighbouring text until it is at least ``MIN_QUOTE`` long.
    """
    from app.services.agent.generic_replay_proof import norm

    text = _text(body)
    leaf = path.split(".")[-1]
    for literal in _literals(value):
        match = re.search(r'"' + re.escape(leaf) + r'"\s*:\s*' + re.escape(literal)
                          + r'(?![0-9A-Za-z.])', text)
        if not match:
            continue
        start, end = match.start(), match.end()
        while end - start < MIN_QUOTE and (start > 0 or end < len(text)):
            if end < len(text):
                end += 1
            if end - start < MIN_QUOTE and start > 0:
                start -= 1
        quote = norm(text[start:end])
        if len(quote) >= MIN_QUOTE:
            return [quote[:300]]
    return []


# -- parameters --------------------------------------------------------------------

def _clean_headers(headers: Any) -> Dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    out = {}
    for key, value in list(headers.items())[:12]:
        name = _text(key).strip()
        if not name or name.lower() in _SKIP_HEADERS or len(name) > 64:
            continue
        out[name] = _text(value)[:300]
    return out


def _body(value: Any) -> Optional[Dict[str, Any]]:
    if isinstance(value, dict):
        return copy.deepcopy(value)
    if isinstance(value, str):
        return _json_object(value)
    return None


def normalize_params(raw: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    """Validated tool parameters, or (None, why)."""
    mode = _text(raw.get("mode")).strip().lower() or MODE_WORKFLOW
    if mode in ("mass", "mass-assignment", "massassignment"):
        mode = MODE_MASS
    if mode not in MODES:
        return None, "mode must be 'workflow' or 'mass_assignment'"
    write_url = _text(raw.get("write_url") or raw.get("url")).strip()
    write_method = _text(raw.get("write_method") or raw.get("method") or "POST").strip().upper()
    readback_url = _text(raw.get("readback_url")).strip()
    if write_method not in WRITE_METHODS:
        return None, "write_method must be POST, PUT or PATCH"
    if not write_url or not readback_url:
        return None, "write_url and readback_url are required"
    for url in (write_url, readback_url):
        if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).netloc:
            return None, "write_url and readback_url must be absolute http(s) URLs"
    if _origin(write_url) != _origin(readback_url):
        return None, "The read-back must be on the write's origin"
    body = _body(raw.get("body") if raw.get("body") is not None else {})
    if body is None:
        return None, "body must be the observed JSON object the write sends"
    field = _text(raw.get("field")).strip()
    if not _PATH.fullmatch(field) or any(part.isdigit() for part in field.split(".")):
        return None, "field must be a dotted JSON path of object keys (e.g. count, line.price, role)"
    if "tamper_value" not in raw or not _scalar(raw.get("tamper_value")):
        return None, "tamper_value must be a string, number or boolean"
    tamper_value = raw["tamper_value"]
    readback_field = _text(raw.get("readback_field")).strip() or (field if mode == MODE_MASS else "")
    if not _PATH.fullmatch(readback_field or "-"):
        return None, "readback_field must be a dotted JSON path in the read-back (e.g. total, role)"
    current = get_path(body, field)
    if mode == MODE_MASS:
        if current is not _MISSING:
            return None, ("Mass assignment adds a field the observed write does not send; "
                          f"'{field}' is already in body")
        if raw.get("control_value") is not None:
            return None, "Mass assignment has no control_value: the control is the observed write"
        control_value: Any = None
    else:
        control_value = raw.get("control_value")
        if control_value is None:
            if current is _MISSING or not _scalar(current):
                return None, ("Give control_value (the untampered or near-miss value), or a body "
                              f"that already carries '{field}'")
            control_value = current
        if not _scalar(control_value):
            return None, "control_value must be a string, number or boolean"
        if _same(control_value, tamper_value):
            return None, "tamper_value must differ from the control value"
    cleanup = raw.get("cleanup")
    clean_spec: Dict[str, Any] = {}
    if cleanup:
        if not isinstance(cleanup, dict):
            return None, "cleanup must be {method, url, body?}"
        method = _text(cleanup.get("method") or "DELETE").strip().upper()
        url = _text(cleanup.get("url")).strip()
        if method not in CLEANUP_METHODS or not url or _origin(url) != _origin(write_url):
            return None, "cleanup needs a POST/PUT/PATCH/DELETE on the write's origin"
        cbody = cleanup.get("body")
        if cbody is not None and _body(cbody) is None:
            return None, "cleanup body must be a JSON object"
        clean_spec = {"method": method, "url": url,
                      **({"body": _body(cbody)} if cbody is not None else {})}
    identity = _text(raw.get("identity")).strip() or "anonymous"
    return {
        "mode": mode, "write_url": write_url, "write_method": write_method, "body": body,
        "field": field, "tamper_value": tamper_value, "control_value": control_value,
        "readback_url": readback_url, "readback_field": readback_field,
        "cleanup": clean_spec, "headers": _clean_headers(raw.get("headers")),
        "identity": identity,
    }, ""


def control_body(params: Dict[str, Any]) -> Dict[str, Any]:
    if params["mode"] == MODE_MASS:
        return copy.deepcopy(params["body"])
    return set_path(params["body"], params["field"], params["control_value"])


def tamper_body(params: Dict[str, Any], value: Any) -> Dict[str, Any]:
    return set_path(params["body"], params["field"], value)


# -- receipt check (pure, from the stored exchanges) --------------------------------

def receipt_check(store: Any, payload: Any) -> Tuple[bool, str]:
    """Re-derive the verdict of one receipt from its recorded exchanges."""
    from app.services.agent.generic_replay_proof import _request_text, _response_text, norm

    if not isinstance(payload, dict):
        return False, "Missing receipt"
    mode = payload.get("mode")
    if mode not in MODES:
        return False, "Unknown tamper mode"
    field = _text(payload.get("field"))
    readback_field = _text(payload.get("readback_field"))
    if not _PATH.fullmatch(field or "-") or not _PATH.fullmatch(readback_field or "-"):
        return False, "The receipt must name the tampered field and the read-back field"
    steps = payload.get("steps") if isinstance(payload.get("steps"), dict) else {}
    rows = {name: _row(store, steps.get(name)) for name in SEQUENCE}
    missing = [name for name, row in rows.items() if row is None]
    if missing:
        return False, "Recorded exchanges are missing: " + ", ".join(missing)
    ids = [rows[name]["id"] for name in SEQUENCE]
    if len(set(ids)) != len(ids):
        return False, "Each step needs its own recorded exchange"
    times = [rows[name].get("created_at") or 0 for name in SEQUENCE]
    if any(not isinstance(t, (int, float)) for t in times) or any(
            times[i] >= times[i + 1] for i in range(len(times) - 1)):
        return False, "The exchanges must be in sequence (read-back, write, read-back)"
    identities = {_text(rows[name].get("identity")) for name in SEQUENCE}
    if len(identities) != 1 or identities & {"", "legacy"}:
        return False, "One explicit identity must run the whole sequence"
    exchanges = {name: _exchange(rows[name]) for name in SEQUENCE}
    write_url = _text(payload.get("write_url"))
    write_method = _text(payload.get("write_method")).upper()
    readback_url = _text(payload.get("readback_url"))
    if write_method not in WRITE_METHODS or _origin(write_url) != _origin(readback_url):
        return False, "The write and read-back must be on one origin"
    for name in ("control", "tamper"):
        request, _ = exchanges[name]
        if (_text(request.get("method")).upper() != write_method
                or not _same_target(_text(request.get("url")), write_url)):
            return False, f"The {name} write is not the receipt's write request"
    for name in READBACKS:
        request, response = exchanges[name]
        if (_text(request.get("method")).upper() != "GET"
                or not _same_target(_text(request.get("url")), readback_url)):
            return False, "Every read-back must be the same GET"
        if not _ok(response):
            return False, "Every read-back must answer 2xx"
    control_req, control_resp = exchanges["control"]
    tamper_req, tamper_resp = exchanges["tamper"]
    control_sent = _json_object(control_req.get("body"))
    tamper_sent = _json_object(tamper_req.get("body"))
    if control_sent is None or tamper_sent is None:
        return False, "Both writes must send a JSON object"
    sent = get_path(tamper_sent, field)
    if sent is _MISSING or not _scalar(sent) or not _same(sent, payload.get("tamper_value")):
        return False, "The tamper write did not send the receipt's tamper value"
    if set_path(control_sent, field, sent) != tamper_sent:
        return False, "The tamper write must change only the tampered field"
    if mode == MODE_MASS:
        if get_path(control_sent, field) is not _MISSING:
            return False, "The control write must not send the mass-assigned field"
    else:
        control_value = get_path(control_sent, field)
        if control_value is _MISSING or _same(control_value, sent):
            return False, "The control must send a different value in the tampered field"
    if not _ok(control_resp):
        return False, "The control write was not accepted (2xx)"
    if not _ok(tamper_resp):
        return False, "The tamper write was not accepted (2xx)"
    values = {}
    for name in READBACKS:
        data = _json_object(_response_body(exchanges[name][1]))
        value = get_path(data, readback_field) if data is not None else _MISSING
        if value is _MISSING or not _scalar(value):
            return False, f"The read-back has no scalar '{readback_field}'"
        values[name] = value
    if not _same(values["pre_control"], values["pre_tamper"]):
        return False, "The control and tamper runs did not start from the same state"
    if _same(values["post_tamper"], values["post_control"]):
        return False, "The tampered state equals the control's state"
    if _same(values["post_tamper"], values["pre_tamper"]):
        return False, "The tamper write did not change the read-back state"
    if mode == MODE_MASS:
        if not _same(values["post_tamper"], sent):
            return False, "The read-back does not show the mass-assigned value"
        if _same(values["pre_tamper"], sent) or _same(values["post_control"], sent):
            return False, "The field already held the sent value"
        if not _same(values["post_control"], values["pre_control"]):
            return False, "The control write changed the field by itself"
    quotes = [norm(q) for q in payload.get("quotes") or [] if isinstance(q, str)]
    if not quotes or len(quotes) > 5:
        return False, "Quote the tampered read-back"
    after = _response_text(exchanges["post_tamper"][1])
    control_after = _response_text(exchanges["post_control"][1])
    readback_request = _request_text(exchanges["post_tamper"][0])
    literals = _literals(values["post_tamper"])
    for quote in quotes:
        if len(quote) < MIN_QUOTE or quote not in after:
            return False, "A quote is not in the tampered read-back response"
        if quote in control_after:
            return False, "A quote is also in the control's read-back"
        if quote in readback_request:
            return False, "A quote appears in the read-back request"
    if not any(any(lit in quote for lit in literals) for quote in quotes):
        return False, "No quote carries the tampered read-back value"
    return True, ""


def receipt_exchange_ids(payload: Any) -> List[str]:
    steps = (payload or {}).get("steps") if isinstance((payload or {}).get("steps"), dict) else {}
    return [str(v) for v in steps.values() if v]


# -- proof (hunter receipt + fresh verifier receipt) --------------------------------

def proof_valid(store: Any, candidate: Any, proof: Dict[str, Any],
                evidence_ids: List[str]) -> Tuple[bool, str]:
    """proof_policy entry point for ``logic_tamper`` / ``mass_assignment_readback``."""
    from app.services.agent.generic_replay_proof import candidate_class

    kind = _text(proof.get("kind"))
    mode = PROOF_KINDS.get(kind)
    if mode is None:
        return False, "Unsupported tamper proof kind"
    if candidate_class(candidate) != MODES[mode][0]:
        return False, f"{kind} proves only a {MODES[mode][0]} claim"
    hunter_id = _text(proof.get("hunter_artifact_id"))
    verifier_id = _text(proof.get("artifact_id"))
    try:
        hunter = store.records.get(hunter_id) if hunter_id in (candidate.evidence_ids or []) else None
        verifier = store.records.get(verifier_id) if verifier_id in (evidence_ids or []) else None
    except Exception:
        hunter = verifier = None
    if (not hunter or not verifier or hunter.get("id") == verifier.get("id")
            or hunter.get("kind") != PROBE_KIND or verifier.get("kind") != PROBE_KIND
            or not hunter.get("created_at", 0) < verifier.get("created_at", 0)):
        return False, "Distinct ordered hunter and verifier tamper receipts are required"
    first, second = hunter.get("payload") or {}, verifier.get("payload") or {}
    if first.get("mode") != mode or second.get("mode") != mode:
        return False, f"Both receipts must be {mode} runs"
    for key in ("write_url", "write_method", "field", "readback_url", "readback_field"):
        if _text(first.get(key)) != _text(second.get(key)):
            return False, f"The verifier changed the receipt's {key}"
    if not _same_target(_text(first.get("write_url")), _text(getattr(candidate, "target", ""))):
        return False, "The candidate target must be the tampered write URL"
    if hunter.get("identity") != verifier.get("identity"):
        return False, "Hunter and verifier must use the same test identity"
    for payload, who in ((first, "hunter"), (second, "verifier")):
        ok, why = receipt_check(store, payload)
        if not ok:
            return False, f"The {who} receipt does not hold: {why}"
    hunter_ids, verifier_ids = set(receipt_exchange_ids(first)), set(receipt_exchange_ids(second))
    if hunter_ids & verifier_ids:
        return False, "The verifier must send its own requests"
    newest = max((store.records[i].get("created_at", 0) for i in hunter_ids
                  if i in store.records), default=0)
    if any(store.records[i].get("created_at", 0) <= newest for i in verifier_ids if i in store.records):
        return False, "The verifier's requests must follow the hunter's"
    a, b = first.get("tamper_value"), second.get("tamper_value")
    if _same(a, b):
        if isinstance(a, bool):
            pass
        elif not (isinstance(a, str) and second.get("canary") == "hunter_value"):
            return False, "The verifier must tamper with a fresh canary value"
    return True, ""


# -- fresh canaries -------------------------------------------------------------------

def fresh_value(mode: str, value: Any) -> Any:
    """A new tamper value of the same kind: same sign for numbers, new string."""
    rng = random.SystemRandom()
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value == 0:
            return 0
        options = [value + d for d in (-3, -2, -1, 1, 2, 3) if (value + d) * value > 0]
        return rng.choice(options)
    if isinstance(value, float):
        if value == 0:
            return 0.0
        for _ in range(20):
            fresh = round(value * rng.uniform(0.6, 1.4), 2)
            if fresh != value and fresh * value > 0:
                return fresh
        step = 0.01 if value > 0 else -0.01
        return round(value + step, 2)
    if mode == MODE_MASS or isinstance(value, str):
        return "prowl-" + secrets.token_hex(5)
    return value


# -- the sequence ----------------------------------------------------------------------

def write_refusal(manager: Any, params: Dict[str, Any]) -> str:
    """'' when the run's write rules allow the write, else the needs-write-permission reason."""
    from app.services.agent.assessment_scope import assert_method_allowed

    try:
        assert_method_allowed(manager, params["write_url"], params["write_method"])
    except ValueError:
        return f"needs write permission: {params['write_method']} {urlsplit(params['write_url']).path or '/'}"
    return ""


async def _cleanup_allowed(manager: Any, spec: Dict[str, Any], *, ask: bool) -> str:
    """'' when the cleanup request may be sent, else why not."""
    from app.services.agent.assessment_scope import assert_method_allowed
    from app.services.agent.write_ledger import approved_deletes, ensure_delete_approved

    path = urlsplit(spec["url"]).path or "/"
    if spec["method"] == "DELETE":
        if path in approved_deletes(manager):
            return ""
        if ask and await ensure_delete_approved(
                manager, spec["url"], reason="Restore the state the logic-tamper canary changed"):
            return ""
        return f"DELETE {path} needs a person's approval"
    try:
        assert_method_allowed(manager, spec["url"], spec["method"])
    except ValueError:
        return f"needs write permission: {spec['method']} {path}"
    return ""


async def run_sequence(manager: Any, params: Dict[str, Any], *, tamper_value: Any,
                       canary: str = "hunter", ask_delete: bool = True,
                       hypothesis_id: str = "") -> Dict[str, Any]:
    """Send the control/tamper sequence and restore. Returns the receipt payload."""
    from app.services.agent.assessment_scope import assert_url_in_scope

    for url in (params["write_url"], params["readback_url"],
                *(([params["cleanup"]["url"]]) if params.get("cleanup") else [])):
        assert_url_in_scope(manager, url)
    refusal = write_refusal(manager, params)
    if refusal:
        raise PermissionError(refusal)
    identity = params.get("identity") or "anonymous"
    named = identity not in ("", "anonymous")
    headers = dict(params.get("headers") or {})
    steps: Dict[str, str] = {}
    statuses: Dict[str, int] = {}
    bodies: Dict[str, str] = {}

    async def send(step: str, method: str, url: str, body: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        hdrs = dict(headers)
        if body is not None and not any(k.lower() == "content-type" for k in hdrs):
            hdrs["Content-Type"] = "application/json"
        result = await manager._http_exchange(
            method=method, url=url, headers=hdrs,
            body=json.dumps(body) if body is not None else None,
            identity=identity if named else None, use_auth_session=False,
            follow_redirects=False, map_traffic=False, hypothesis_id=hypothesis_id)
        steps[step] = str(result.get("evidence_id") or "")
        statuses[step] = int((result.get("response") or {}).get("status") or 0)
        bodies[step] = _text(result.get("_body_text"))[:200000]
        return result

    def value_of(step: str) -> Any:
        data = _json_object(bodies.get(step))
        value = get_path(data, params["readback_field"]) if data is not None else _MISSING
        return None if value is _MISSING else value

    cleanup_spec = params.get("cleanup") or {}
    cleanup_block = await _cleanup_allowed(manager, cleanup_spec, ask=ask_delete) if cleanup_spec else ""
    cleanup_rows: List[Dict[str, Any]] = []
    original: Any = None

    async def restore(step: str) -> None:
        row: Dict[str, Any] = {"step": step}
        try:
            if cleanup_spec:
                if cleanup_block:
                    row.update(sent=False, reason=cleanup_block)
                else:
                    result = await send(step, cleanup_spec["method"], cleanup_spec["url"],
                                        cleanup_spec.get("body"))
                    row.update(sent=True, method=cleanup_spec["method"], url=cleanup_spec["url"],
                               status=statuses[step], evidence_id=result.get("evidence_id"))
            elif params["write_method"] in ("PUT", "PATCH"):
                if params["mode"] == MODE_MASS:
                    if original is None:
                        row.update(sent=False, reason="original value unknown")
                        cleanup_rows.append(row)
                        return
                    body = set_path(params["body"], params["field"], original)
                else:
                    body = copy.deepcopy(params["body"])
                result = await send(step, params["write_method"], params["write_url"], body)
                row.update(sent=True, method=params["write_method"], url=params["write_url"],
                           status=statuses[step], evidence_id=result.get("evidence_id"))
            else:
                row.update(sent=False, reason="no cleanup request given for a POST write")
        except Exception as exc:  # scope or transport: recorded, never raised past here
            row.update(sent=False, reason=f"cleanup failed: {type(exc).__name__}: {str(exc)[:160]}")
        cleanup_rows.append(row)

    error = ""
    try:
        await send("pre_control", "GET", params["readback_url"], None)
        original = value_of("pre_control")
        await send("control", params["write_method"], params["write_url"], control_body(params))
        try:
            await send("post_control", "GET", params["readback_url"], None)
        finally:
            await restore("restore_control")
        await send("pre_tamper", "GET", params["readback_url"], None)
        await send("tamper", params["write_method"], params["write_url"],
                   tamper_body(params, tamper_value))
        try:
            await send("post_tamper", "GET", params["readback_url"], None)
        finally:
            await restore("restore_tamper")
        await send("final", "GET", params["readback_url"], None)
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:200]}"
        done = {r["step"] for r in cleanup_rows}
        for write, undo in (("control", "restore_control"), ("tamper", "restore_tamper")):
            if write in steps and undo not in done:
                await restore(undo)
    final = value_of("final") if "final" in steps else None
    restored = "final" in steps and original is not None and _same(final, original)
    residual = [] if restored else [{
        "url": params["readback_url"], "field": params["readback_field"],
        "original": original, "now": final,
        "reason": next((r.get("reason") for r in cleanup_rows if r.get("reason")), "")
        or ("value not restored" if "final" in steps else error or "sequence stopped"),
    }]
    payload: Dict[str, Any] = {
        "mode": params["mode"], "vulnerability_class": MODES[params["mode"]][0],
        "write_url": params["write_url"], "write_method": params["write_method"],
        "field": params["field"], "readback_url": params["readback_url"],
        "readback_field": params["readback_field"],
        "control_value": params.get("control_value"), "tamper_value": tamper_value,
        "canary": canary, "steps": steps, "statuses": statuses,
        "values": {name: value_of(name) for name in (*READBACKS, "final") if name in steps},
        "cleanup": cleanup_rows, "cleanup_confirmed": restored, "residual": residual,
        "error": error, "at": time.time(),
    }
    if "post_tamper" in steps and value_of("post_tamper") is not None:
        payload["quotes"] = derive_quotes(bodies["post_tamper"], params["readback_field"],
                                          value_of("post_tamper"))
    return payload


def _finalize(store: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
    ok, why = receipt_check(store, payload)
    payload["proof_confirmed"] = ok
    payload["reason"] = why
    return payload


# -- cleanup ledger (n1 style) ------------------------------------------------------

def ledger_record(run_id: Optional[str], payload: Dict[str, Any], evidence_id: str) -> int:
    """One row per canary write plus its cleanup outcome. Never raises."""
    import uuid

    from app.services.agent.action_ledger import active_run_id, append_action
    from app.services.agent.write_ledger import current_write_run

    run = run_id or current_write_run.get() or active_run_id.get()
    if not run:
        return 0
    target = _text(payload.get("write_url"))
    field = _text(payload.get("field"))
    count = 0
    try:
        for step in ("control", "tamper"):
            if step not in (payload.get("steps") or {}):
                continue
            value = (payload.get("control_value") if step == "control"
                     else payload.get("tamper_value"))
            append_action(run, f"lt-{uuid.uuid4().hex[:16]}", LEDGER_EVENT, TOOL_NAME,
                          target=target, phase="exploitation",
                          detail=(f"{step} {payload.get('write_method')} {field}="
                                  f"{json.dumps(value)[:60]} -> {(payload.get('statuses') or {}).get(step)}"),
                          evidence_ids=[evidence_id] if evidence_id else [])
            count += 1
        residual = payload.get("residual") or []
        outcome = ("restored and verified" if payload.get("cleanup_confirmed")
                   else "RESIDUAL (" + "; ".join(
                       f"{r.get('field')}: now {json.dumps(r.get('now'))[:40]}, was "
                       f"{json.dumps(r.get('original'))[:40]} ({r.get('reason') or 'not restored'})"
                       for r in residual)[:220] + ")")
        append_action(run, f"lt-{uuid.uuid4().hex[:16]}", LEDGER_CLEANUP_EVENT, TOOL_NAME,
                      target=_text(payload.get("readback_url")), phase="exploitation",
                      detail=f"{payload.get('readback_field')}: {outcome}",
                      evidence_ids=[evidence_id] if evidence_id else [])
    except Exception:
        logger.debug("logic canary ledger write failed", exc_info=True)
    return count


# -- tool and verifier ------------------------------------------------------------------

def _remember(manager: Any, artifact_id: str, params: Dict[str, Any]) -> None:
    saved = dict(getattr(manager, "_logic_tamper_params", None) or {})
    saved[artifact_id] = copy.deepcopy(params)
    manager._logic_tamper_params = dict(list(saved.items())[-20:])


async def run_tool(manager: Any, **kwargs: Any) -> Dict[str, Any]:
    """The ``test_logic_tamper`` tool body."""
    import asyncio

    from app.services.agent.evidence_store import evidence_store

    if not enabled():
        return {"success": False, "error": "logic_tamper_disabled",
                "output": "Logic-tamper proof is off for this deployment (AGENT_LOGIC_TAMPER_PROOF)."}
    params, why = normalize_params(kwargs)
    if params is None:
        return {"success": False, "error": "invalid_arguments", "output": why}
    try:
        payload = await run_sequence(manager, params, tamper_value=params["tamper_value"],
                                     hypothesis_id=_text(kwargs.get("hypothesis_id")))
    except PermissionError as exc:
        return {"success": False, "error": "needs_write_permission", "reason": str(exc),
                "output": (f"{exc}. The run's write rules keep this write closed. Do not retry; "
                           "record the cell inconclusive with this reason.")}
    except (ValueError, OSError) as exc:
        return {"success": False, "error": "logic_tamper_refused", "output": str(exc)[:300]}
    store = evidence_store(manager)
    _finalize(store, payload)
    artifact_id = store.record(
        PROBE_KIND, payload, target=params["write_url"], identity=params["identity"],
        hypothesis_id=_text(kwargs.get("hypothesis_id")),
        coverage_cell_id=_text(kwargs.get("coverage_cell_id")),
        test_type=TEST_TYPE, success=bool(payload["proof_confirmed"]))
    _remember(manager, artifact_id, params)
    await asyncio.to_thread(ledger_record, None, payload, artifact_id)
    cls, _kind = MODES[params["mode"]]
    lines = [f"Logic tamper ({params['mode']}) -> evidence {artifact_id}",
             f"read-back {params['readback_field']}: {json.dumps(payload['values'])[:400]}",
             f"proof_confirmed: {payload['proof_confirmed']}"
             + (f" ({payload['reason']})" if payload["reason"] else "")]
    if payload["residual"]:
        lines.append("NOT RESTORED (report to the analyst): " + "; ".join(
            f"{r['field']} now {json.dumps(r['now'])[:60]}, was {json.dumps(r['original'])[:60]}"
            f" ({r['reason']})" for r in payload["residual"]))
    if payload["proof_confirmed"]:
        lines.append(
            f"Submit with submit_finding_candidate(vulnerability_class='{cls}', "
            f"target='{params['write_url']}', evidence_ids=['{artifact_id}']). The verifier "
            "repeats the sequence with a fresh canary value and its own control.")
    return {"success": True, "evidence_id": artifact_id,
            "proof_confirmed": payload["proof_confirmed"], "reason": payload["reason"],
            "steps": payload["steps"],
            # Each recorded exchange as {"evidence_id": ...}: the specialist loop
            # credits these to the hypothesis (fireteam_service tool summaries).
            "exchanges": [{"step": step, "evidence_id": eid}
                          for step, eid in payload["steps"].items() if eid],
            "values": payload["values"],
            "quotes": payload.get("quotes") or [], "cleanup_confirmed": payload["cleanup_confirmed"],
            "residual": payload["residual"], "output": "\n".join(lines)}


def _params_from_receipt(manager: Any, hunter_id: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    params = (getattr(manager, "_logic_tamper_params", None) or {}).get(hunter_id)
    return copy.deepcopy(params) if params else None


def _capped(severity: str) -> str:
    from app.services.agent.independent_verify import SEVERITY_ORDER

    value = (severity or "medium").strip().lower()
    if value not in SEVERITY_ORDER:
        value = "medium"
    return SEVERITY_CAP if SEVERITY_ORDER.index(value) > SEVERITY_ORDER.index(SEVERITY_CAP) else value


def _result(cand: Any, status: str, summary: str, calls: int = 1) -> Dict[str, Any]:
    return {"candidate_id": cand.id, "title": cand.title, "status": status,
            "verifier_summary": summary, "key_findings": [], "tool_calls": calls, "error": None}


async def verify_candidate(tools_manager: Any, cand: Any, run: Any) -> Optional[Dict[str, Any]]:
    """Repeat the hunter's tamper with a fresh canary and control; None if no receipt."""
    import asyncio

    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.generic_replay_proof import candidate_class
    from app.services.agent.independent_verify import apply_verdict
    from app.services.agent.proof_policy import validate_proof

    if not enabled():
        return None
    store = evidence_store(tools_manager)
    hunter = next(((eid, store.records[eid]) for eid in (cand.evidence_ids or [])
                   if eid in store.records and store.records[eid].get("kind") == PROBE_KIND
                   and (store.records[eid].get("payload") or {}).get("proof_confirmed") is True),
                  None)
    if hunter is None:
        # No confirmed tamper receipt: other routes (quoted replay, the model
        # verifier) may still apply.
        return None
    hunter_id, receipt = hunter
    payload = receipt.get("payload") or {}
    mode = payload.get("mode")
    cls = candidate_class(cand)
    if mode not in MODES or cls != MODES[mode][0]:
        failure = (f"The tamper receipt is a {mode} run; the claim is {cls or 'unclassified'}. "
                   f"Submit it as vulnerability_class='{MODES.get(mode, ('?',))[0]}'.")
        apply_verdict(tools_manager, candidate_id=cand.id, verdict="inconclusive",
                      evidence=failure, summary=failure)
        return _result(cand, "inconclusive", failure, 0)
    params = _params_from_receipt(tools_manager, hunter_id, payload)
    if not params:
        failure = "The hunter's tamper parameters are not available in this session"
    elif not _same_target(params["write_url"], cand.target):
        failure = "The candidate target must be the tampered write URL"
    else:
        refusal = write_refusal(tools_manager, params)
        if refusal:
            failure = refusal
            apply_verdict(tools_manager, candidate_id=cand.id, verdict="inconclusive",
                          evidence=failure, summary=failure,
                          proof={"next_step": "Approve writes for this path, then verify again"})
            return _result(cand, "inconclusive", failure, 0)
        failure = "The fresh tamper did not reproduce"
        attempts = [(fresh_value(mode, payload.get("tamper_value")), "fresh")]
        if isinstance(payload.get("tamper_value"), str) and mode == MODE_MASS:
            # An enumerated field (role=admin) may refuse a random string.
            attempts.append((payload.get("tamper_value"), "hunter_value"))
        for value, canary in attempts:
            try:
                fresh = await run_sequence(tools_manager, params, tamper_value=value,
                                           canary=canary, ask_delete=True)
            except PermissionError as exc:
                failure = str(exc)
                break
            except Exception as exc:
                logger.info("logic tamper verifier replay failed: %s", type(exc).__name__)
                failure = "Logic tamper verifier replay failed"
                break
            _finalize(store, fresh)
            artifact_id = store.record(
                PROBE_KIND, fresh, target=params["write_url"], identity=params["identity"],
                test_type=TEST_TYPE, success=bool(fresh["proof_confirmed"]))
            await asyncio.to_thread(ledger_record, None, fresh, artifact_id)
            if not fresh["proof_confirmed"]:
                failure = f"The fresh tamper did not reproduce: {fresh['reason']}"
                continue
            proof = {"kind": MODES[mode][1], "basis": PROOF_BASIS,
                     "hunter_artifact_id": hunter_id, "artifact_id": artifact_id}
            valid, why = validate_proof(store, cand, proof, [artifact_id])
            ok, fresh_why = store.validate([artifact_id], candidate_id=cand.id,
                                           revision=cand.revision, run_id=run.id,
                                           target=cand.target)
            if valid and ok:
                values = fresh.get("values") or {}
                evidence = (
                    f"Fresh {mode} tamper ({PROOF_BASIS}): {params['write_method']} "
                    f"{urlsplit(params['write_url']).path} with {params['field']}="
                    f"{json.dumps(value)[:60]} ({canary} canary) moved {params['readback_field']} "
                    f"from {json.dumps(values.get('pre_tamper'))[:60]} to "
                    f"{json.dumps(values.get('post_tamper'))[:60]}; the control ended at "
                    f"{json.dumps(values.get('post_control'))[:60]}. Cleanup "
                    + ("restored and verified." if fresh.get("cleanup_confirmed")
                       else "left a residual value (see the cleanup ledger)."))
                verified = apply_verdict(
                    tools_manager, candidate_id=cand.id, verdict="confirmed", evidence=evidence,
                    evidence_ids=[artifact_id], proof=proof,
                    severity=_capped(getattr(cand, "severity", "")),
                    severity_rationale=(f"Proof basis {PROOF_BASIS}: the read-back shows the "
                                        f"accepted state, not the full business impact; capped "
                                        f"at {SEVERITY_CAP} until an analyst raises it."))
                if verified is not None and verified.status == "confirmed":
                    return _result(cand, "confirmed", evidence)
            failure = why or fresh_why or "Tamper proof policy rejected the replay"
            break
    apply_verdict(tools_manager, candidate_id=cand.id, verdict="inconclusive",
                  evidence=failure, summary=failure)
    return _result(cand, "inconclusive", failure)
