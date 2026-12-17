"""Verify a candidate from its receipt, in code, without a verifier model.

The class-specific code verifiers (independent_verify.py) accept only
candidates that came from Prowl's own probe tools, tied to a mapped input.
Candidates from hunt workers who used the sandbox, curl or a replay tool
never qualified, so every one went to the model verifier; in the Gin & Juice
runs that meant 42 and 53 candidates and none confirmed.

For classes whose proof is mechanical, the receipt (the exact request that
showed the bug, proof_receipt.py) is enough to test it again with a change
the hunter could not have predicted, and to look for the response to change
with it:

* ``xss``            the reflected value is sent with a fresh marker; the
                     value comes back unencoded, tag included, in an HTML
                     response and outside raw-text elements (textarea, title,
                     script, style, comments).
* ``sql_injection``  error: the value with its quotes triggers a database
                     error signature, the same value without quotes does not.
                     Boolean: the receipt and its control are each replayed
                     twice; the marker appears in both receipt replays and in
                     neither control replay.
* ``ssti``           an arithmetic expression is resent with fresh random
                     factors and their product appears in the response.
* ``path_traversal`` a system-file signature appears for the traversal value
                     and not for a harmless file name in the same parameter.

Each check sends at most four requests through the normal request path
(scope, method policy, request ceiling) inside the verification run, so the
evidence is fresh and bound to this candidate. ``differential_valid`` re-runs
the check on the stored exchanges for proof_policy.py; the verdict never
rests on a flag this module sets. Anything else, or any check that fails,
falls through to the next verifier.
"""

from __future__ import annotations

import logging
import re
import secrets
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, quote, unquote_plus, urlencode, urlsplit, urlunsplit

logger = logging.getLogger(__name__)

PROOF_KIND = "receipt_differential"
CLASSES = frozenset({"xss", "sql_injection", "ssti", "path_traversal"})
_METHODS = frozenset({"GET", "POST"})
_SQL_ERRORS = (
    r"You have an error in your SQL syntax", r"SQLSTATE\[", r"ORA-\d{5}", r"PG::\w+Error",
    r"unterminated quoted string", r"syntax error at or near", r"SQLiteException",
    r"SQLITE_ERROR", r"Microsoft OLE DB Provider for SQL Server", r"Unclosed quotation mark",
    r"java\.sql\.SQLException", r"org\.hibernate\.\w+Exception", r"quoted string not properly terminated",
    r"Incorrect syntax near", r"mysql_fetch", r"Warning: pg_",
)
_FILE_SIGNATURES = (r"root:x:0:0:", r"\[boot loader\]", r"; for 16-bit app support")
_RAW_TEXT = ("textarea", "title", "noscript", "xmp", "script", "style")
_PRODUCT = re.compile(r"(\d{1,6})\s*\*\s*(\d{1,6})")


def _text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    return "" if value is None else str(value)


def _exchange(row: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    payload = (row or {}).get("payload") if isinstance((row or {}).get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    return request, response


def _body(response: Dict[str, Any]) -> str:
    return _text(response.get("body") or response.get("body_preview"))


def _content_type(response: Dict[str, Any]) -> str:
    headers = response.get("headers") or {}
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "content-type":
                return _text(value).lower()
    return ""


def _sql_error(text: str) -> str:
    for pattern in _SQL_ERRORS:
        match = re.search(pattern, text)
        if match:
            return match.group(0)
    return ""


def _file_signature(text: str) -> str:
    for pattern in _FILE_SIGNATURES:
        match = re.search(pattern, text)
        if match:
            return match.group(0)
    return ""


# -- request parameters -------------------------------------------------------

def _params(request: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """(location, name, decoded value) for query and form-body parameters."""
    rows = []
    parts = urlsplit(_text(request.get("url")))
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        rows.append(("query", name, value))
    body = _text(request.get("body"))
    if body and "=" in body and not body.lstrip().startswith(("{", "[", "<")):
        for name, value in parse_qsl(body, keep_blank_values=True):
            rows.append(("body", name, value))
    return rows


def _with_value(request: Dict[str, Any], location: str, name: str, value: str) -> Dict[str, Any]:
    """The request with one parameter replaced (every other byte kept)."""
    out = dict(request)
    if location == "query":
        parts = urlsplit(_text(request.get("url")))
        pairs = [(k, value if k == name else v)
                 for k, v in parse_qsl(parts.query, keep_blank_values=True)]
        out["url"] = urlunsplit(parts._replace(query=urlencode(pairs, quote_via=quote)))
    else:
        pairs = [(k, value if k == name else v)
                 for k, v in parse_qsl(_text(request.get("body")), keep_blank_values=True)]
        out["body"] = urlencode(pairs, quote_via=quote)
    return out


def _same_endpoint(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    try:
        x, y = urlsplit(_text(a.get("url"))), urlsplit(_text(b.get("url")))
    except ValueError:
        return False
    return ((x.scheme, x.netloc.lower(), x.path or "/") == (y.scheme, y.netloc.lower(), y.path or "/")
            and _text(a.get("method") or "GET").upper() == _text(b.get("method") or "GET").upper())


def _in_raw_text(body: str, at: int) -> bool:
    before = body[:at].lower()
    if before.rfind("<!--") > before.rfind("-->"):
        return True
    return any(before.rfind(f"<{tag}") > before.rfind(f"</{tag}") for tag in _RAW_TEXT)


def _reflected_tag(body: str, value: str) -> bool:
    """``value`` (which opens a tag) appears verbatim in markup context."""
    start = 0
    while True:
        at = body.find(value, start)
        if at < 0:
            return False
        if not _in_raw_text(body, at):
            return True
        start = at + 1


def _opens_tag(value: str) -> bool:
    return bool(re.search(r"<[A-Za-z]", value))


# -- plans: which requests to send and what must hold -------------------------

def plan(candidate: Any, store: Any) -> Optional[Dict[str, Any]]:
    """The variants to send for this candidate, or None when it does not fit."""
    receipt = getattr(candidate, "receipt", None) or {}
    hunter_id = _text(receipt.get("evidence_id"))
    cls = _text(getattr(candidate, "vulnerability_class", "")).lower()
    if cls not in CLASSES or not hunter_id or hunter_id not in (candidate.evidence_ids or []):
        return None
    try:
        row = store.records.get(hunter_id)
    except Exception:
        row = None
    if not isinstance(row, dict) or row.get("kind") != "http_exchange":
        return None
    request, response = _exchange(row)
    method = _text(request.get("method") or "GET").upper()
    if method not in _METHODS or not request.get("url"):
        return None
    content_type = next((_text(v) for k, v in (request.get("headers") or {}).items()
                         if str(k).lower() == "content-type"), "")
    base = {"method": method, "url": _text(request["url"]),
            "body": _text(request.get("body")) or None, "content_type": content_type}
    body = _body(response)
    marker = _text(receipt.get("marker"))
    out: Dict[str, Any] = {"check": cls, "hunter_artifact_id": hunter_id}

    if cls == "xss":
        for location, name, value in _params(base):
            if marker and len(marker) >= 6 and marker in value and _opens_tag(value) \
                    and _reflected_tag(body, value):
                fresh = "pv" + secrets.token_hex(5)
                new_value = value.replace(marker, fresh)
                out.update(rule="xss_reflected", parameter=f"{location}:{name}",
                           value=new_value,
                           attack=[_with_value(base, location, name, new_value)], control=[])
                return out
        return None

    if cls == "sql_injection":
        control_id = _text(receipt.get("control_evidence_id"))
        if _sql_error(body):
            for location, name, value in _params(base):
                stripped = re.sub(r"['\"`\\]", "", value)
                if stripped != value:
                    out.update(rule="sql_error", parameter=f"{location}:{name}",
                               attack=[base], control=[_with_value(base, location, name, stripped)])
                    return out
            return None
        if control_id and marker and len(marker) >= 4:
            control_row = store.records.get(control_id) if hasattr(store, "records") else None
            control_request, control_response = _exchange(control_row)
            if (isinstance(control_row, dict) and control_row.get("kind") == "http_exchange"
                    and _same_endpoint(base, control_request) and marker in body
                    and marker not in _body(control_response)):
                control = {"method": _text(control_request.get("method") or "GET").upper(),
                           "url": _text(control_request.get("url")),
                           "body": _text(control_request.get("body")) or None,
                           "content_type": next(
                               (_text(v) for k, v in (control_request.get("headers") or {}).items()
                                if str(k).lower() == "content-type"), "")}
                out.update(rule="sql_boolean", marker=marker, control_artifact_id=control_id,
                           attack=[base, base], control=[control, control])
                return out
        return None

    if cls == "ssti":
        for location, name, value in _params(base):
            match = _PRODUCT.search(value)
            if not match:
                continue
            if str(int(match.group(1)) * int(match.group(2))) not in body:
                continue
            a, b = 1000 + secrets.randbelow(8999), 1000 + secrets.randbelow(8999)
            new_value = value[:match.start()] + f"{a}*{b}" + value[match.end():]
            out.update(rule="ssti_product", parameter=f"{location}:{name}", product=str(a * b),
                       attack=[_with_value(base, location, name, new_value)], control=[])
            return out
        return None

    if cls == "path_traversal" and _file_signature(body):
        for location, name, value in _params(base):
            if re.search(r"\.\.[/\\]|%2e%2e|/etc/|\\windows\\|win\.ini", value, re.IGNORECASE):
                harmless = "prowl" + secrets.token_hex(4) + ".txt"
                out.update(rule="file_read", parameter=f"{location}:{name}",
                           attack=[base], control=[_with_value(base, location, name, harmless)])
                return out
    return None


# -- the check, on stored exchanges (used here and by proof_policy) -----------

def _rows(store: Any, ids: List[str]) -> List[Dict[str, Any]]:
    out = []
    for artifact_id in ids:
        row = store.records.get(artifact_id)
        if not isinstance(row, dict) or row.get("kind") != "http_exchange":
            return []
        out.append(row)
    return out


def differential_valid(store: Any, candidate: Any, proof: Dict[str, Any],
                       evidence_ids: List[str]) -> Tuple[bool, str]:
    """Re-derive the verdict from the stored hunter and verifier exchanges."""
    rule = _text(proof.get("rule"))
    hunter_id = _text(proof.get("hunter_artifact_id"))
    attack_ids = [i for i in proof.get("attack_ids") or [] if isinstance(i, str)]
    control_ids = [i for i in proof.get("control_ids") or [] if isinstance(i, str)]
    hunter = store.records.get(hunter_id) if hunter_id in (candidate.evidence_ids or []) else None
    if not hunter or hunter.get("kind") != "http_exchange" or not attack_ids:
        return False, "The hunter's receipt and fresh replays are required"
    if any(i not in evidence_ids or i == hunter_id for i in attack_ids + control_ids):
        return False, "Replays must be fresh evidence from this verification"
    attacks, controls = _rows(store, attack_ids), _rows(store, control_ids)
    if len(attacks) != len(attack_ids) or len(controls) != len(control_ids):
        return False, "Replays must be recorded HTTP exchanges"
    hunter_request, _ = _exchange(hunter)
    for row in attacks + controls:
        if row["created_at"] <= hunter["created_at"]:
            return False, "Replays must follow the hunter's exchange"
        if not _same_endpoint(hunter_request, _exchange(row)[0]):
            return False, "Replays must hit the hunter's endpoint with the same method"
    bodies = [_body(_exchange(row)[1]) for row in attacks]
    control_bodies = [_body(_exchange(row)[1]) for row in controls]

    if rule == "xss_reflected" and _text(proof.get("check")) == "xss":
        value = _text(proof.get("value"))
        request, response = _exchange(attacks[0])
        sent = unquote_plus(_text(request.get("url"))) + "\n" + unquote_plus(_text(request.get("body")))
        if (len(attacks) == 1 and _opens_tag(value) and value in sent
                and "html" in _content_type(response) and _reflected_tag(bodies[0], value)):
            return True, ""
        return False, "The fresh value was not reflected unencoded in HTML markup"
    if rule == "sql_error" and _text(proof.get("check")) == "sql_injection":
        if (len(attacks) == 1 and len(controls) == 1 and _sql_error(bodies[0])
                and not _sql_error(control_bodies[0])):
            return True, ""
        return False, "The database error did not follow the quote"
    if rule == "sql_boolean" and _text(proof.get("check")) == "sql_injection":
        marker = _text(proof.get("marker"))
        if (len(marker) >= 4 and len(attacks) >= 2 and len(controls) >= 2
                and all(marker in b for b in bodies) and not any(marker in b for b in control_bodies)):
            return True, ""
        return False, "The true and false requests did not differ consistently"
    if rule == "ssti_product" and _text(proof.get("check")) == "ssti":
        product = _text(proof.get("product"))
        request, _ = _exchange(attacks[0])
        if len(product) >= 7 and product in bodies[0] and product not in unquote_plus(
                _text(request.get("url")) + _text(request.get("body"))):
            return True, ""
        return False, "The fresh expression was not evaluated"
    if rule == "file_read" and _text(proof.get("check")) == "path_traversal":
        if (len(controls) == 1 and _file_signature(bodies[0])
                and not _file_signature(control_bodies[0])):
            return True, ""
        return False, "The file signature did not follow the traversal value"
    return False, "Unknown receipt check"


# -- the verifier ---------------------------------------------------------------

async def _send(tools_manager: Any, request: Dict[str, Any], identity: str) -> Dict[str, Any]:
    return await tools_manager._http_exchange(
        method=request["method"], url=request["url"], body=request.get("body"),
        headers=({"Content-Type": request.get("content_type")
                  or "application/x-www-form-urlencoded"} if request.get("body") else None),
        identity=None if identity in ("", "legacy", "anonymous") else identity,
        follow_redirects=True, map_traffic=False)


async def verify_from_receipt(tools_manager: Any, cand: Any, run: Any) -> Optional[Dict[str, Any]]:
    """Confirm a candidate from its receipt; None when this check does not apply."""
    from app.services.agent.evidence_store import evidence_store

    store = evidence_store(tools_manager)
    steps = plan(cand, store)
    if steps is None:
        return None
    identity = _text(getattr(cand, "identity", "") or "anonymous")
    attack_ids: List[str] = []
    control_ids: List[str] = []
    try:
        for request in steps["attack"]:
            result = await _send(tools_manager, request, identity)
            if result.get("evidence_id"):
                attack_ids.append(str(result["evidence_id"]))
        for request in steps["control"]:
            result = await _send(tools_manager, request, identity)
            if result.get("evidence_id"):
                control_ids.append(str(result["evidence_id"]))
    except Exception as exc:
        # Scope, method policy or the request ceiling refused: not this path.
        logger.info("receipt verification of %s stopped: %s", cand.id, type(exc).__name__)
        return None
    if len(attack_ids) != len(steps["attack"]) or len(control_ids) != len(steps["control"]):
        return None
    proof = {"kind": PROOF_KIND, "check": steps["check"], "rule": steps["rule"],
             "hunter_artifact_id": steps["hunter_artifact_id"],
             "attack_ids": attack_ids, "control_ids": control_ids,
             **{k: steps[k] for k in ("marker", "value", "product", "parameter") if k in steps}}
    ok, why = differential_valid(store, cand, proof, attack_ids + control_ids)
    if not ok:
        logger.info("receipt verification of %s did not hold: %s", cand.id, why)
        return None
    from app.services.agent.independent_verify import apply_verdict

    evidence = (f"Receipt replay ({steps['rule']}) with a fresh value on "
                f"{steps.get('parameter') or 'the cited request'}: "
                f"{len(attack_ids)} attack and {len(control_ids)} control request(s) agree.")
    verified = apply_verdict(tools_manager, candidate_id=cand.id, verdict="confirmed",
                             evidence=evidence, evidence_ids=attack_ids + control_ids, proof=proof)
    if verified is None or verified.status != "confirmed":
        # The general freshness rules refused it; let the next verifier try.
        return None
    return {"candidate_id": cand.id, "title": cand.title, "status": "confirmed",
            "verifier_summary": evidence, "proof_kind": PROOF_KIND, "tool_calls": 0}
