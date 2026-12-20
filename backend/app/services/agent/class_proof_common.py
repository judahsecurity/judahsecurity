"""Shared pieces of the v3 class verifiers (in-band XXE, GraphQL batching,
cross-identity authorization replay, cross-site WebSocket hijacking).

Each class follows the v1 pattern (logic_tamper.py):

* a hunter tool records a receipt (a probe record naming the exchanges it sent);
* ``receipt_check`` re-derives the verdict from those stored exchanges only;
* the scripted verifier repeats the sequence with fresh values inside the
  verification run and records its own receipt;
* the proof is the pair: two distinct receipts of the same kind, both passing
  ``receipt_check``, the verifier's exchanges its own and newer.

This module holds what the four share: reading stored exchanges, the pair
rule, the verdict plumbing, the severity cap and the cleanup ledger.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

SEVERITY_CAP = "high"
REDACTED = "[redacted]"
CREDENTIAL_HEADERS = frozenset({"cookie", "authorization", "proxy-authorization", "x-api-key",
                                "x-auth-token"})


# -- stored exchanges -----------------------------------------------------------

def text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    return "" if value is None else str(value)


def row(store: Any, evidence_id: Any) -> Optional[Dict[str, Any]]:
    """The stored ``http_exchange`` record, or None."""
    try:
        item = store.records.get(str(evidence_id or ""))
    except Exception:
        return None
    return item if isinstance(item, dict) and item.get("kind") == "http_exchange" else None


def exchange(item: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    payload = (item or {}).get("payload") if isinstance((item or {}).get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    return request, response


def status(response: Dict[str, Any]) -> int:
    try:
        return int(response.get("status") or 0)
    except (TypeError, ValueError):
        return 0


def ok(response: Dict[str, Any]) -> bool:
    return 200 <= status(response) < 300


def body(response_or_request: Dict[str, Any]) -> str:
    return text(response_or_request.get("body") or response_or_request.get("body_preview"))


def json_value(raw: Any) -> Any:
    try:
        return json.loads(text(raw) or "")
    except (TypeError, ValueError):
        return None


def header(headers: Any, name: str) -> str:
    for key, value in (headers or {}).items() if isinstance(headers, dict) else ():
        if str(key).lower() == name.lower():
            return text(value)
    return ""


def has_header(headers: Any, name: str) -> bool:
    return isinstance(headers, dict) and any(str(k).lower() == name.lower() for k in headers)


def credential_headers(request: Dict[str, Any]) -> List[str]:
    headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
    return sorted({str(k).lower() for k in headers} & CREDENTIAL_HEADERS)


def http_origin(url: str) -> str:
    parts = urlsplit(text(url))
    scheme = {"ws": "http", "wss": "https"}.get(parts.scheme.lower(), parts.scheme.lower())
    host = (parts.hostname or "").lower()
    port = parts.port
    default = {"http": 80, "https": 443}.get(scheme)
    return f"{scheme}://{host}" + (f":{port}" if port and port != default else "")


def same_target(a: str, b: str) -> bool:
    pa, pb = urlsplit(text(a)), urlsplit(text(b))
    return (http_origin(a) == http_origin(b) and (pa.path or "/") == (pb.path or "/")
            and pa.query == pb.query)


def ordered(rows: Iterable[Optional[Dict[str, Any]]]) -> bool:
    times = [r.get("created_at") for r in rows if r]
    return all(isinstance(t, (int, float)) for t in times) and all(
        times[i] < times[i + 1] for i in range(len(times) - 1))


def request_text(request: Dict[str, Any]) -> str:
    from app.services.agent.generic_replay_proof import _request_text

    return _request_text(request)


def response_text(response: Dict[str, Any]) -> str:
    from app.services.agent.generic_replay_proof import _response_text

    return _response_text(response)


def norm(value: Any) -> str:
    return " ".join(text(value).split())


def json_member_quote(body_text: str, key: str, value: Any, min_len: int = 8) -> str:
    """``"key": value`` as written in ``body_text`` (widened to ``min_len``), or ''."""
    literals = list(dict.fromkeys([json.dumps(value, ensure_ascii=False), json.dumps(value)]))
    raw = text(body_text)
    for literal in literals:
        match = re.search(r'"' + re.escape(key) + r'"\s*:\s*' + re.escape(literal)
                          + r'(?![0-9A-Za-z.])', raw)
        if not match:
            continue
        start, end = match.start(), match.end()
        while end - start < min_len and (start > 0 or end < len(raw)):
            if end < len(raw):
                end += 1
            if end - start < min_len and start > 0:
                start -= 1
        quote = norm(raw[start:end])
        if len(quote) >= min_len:
            return quote[:300]
    return ""


def flatten(value: Any, prefix: str = "", depth: int = 0) -> List[Tuple[str, Any]]:
    """(dotted path, scalar) leaves of a JSON value (bounded)."""
    out: List[Tuple[str, Any]] = []
    if depth > 8:
        return out
    if isinstance(value, dict):
        for key, item in list(value.items())[:200]:
            out.extend(flatten(item, f"{prefix}.{key}" if prefix else str(key), depth + 1))
    elif isinstance(value, list):
        for index, item in enumerate(value[:50]):
            out.extend(flatten(item, f"{prefix}.{index}" if prefix else str(index), depth + 1))
    elif isinstance(value, (str, int, float, bool)) and value is not None:
        out.append((prefix, value))
    return out[:2000]


# -- receipts and the pair rule ------------------------------------------------

def probe_record(store: Any, evidence_id: Any, kind: str) -> Optional[Dict[str, Any]]:
    try:
        item = store.records.get(str(evidence_id or ""))
    except Exception:
        return None
    return item if isinstance(item, dict) and item.get("kind") == kind else None


def hunter_receipt(store: Any, cand: Any, kind: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    """The candidate's first cited receipt of ``kind`` whose own check held."""
    for eid in getattr(cand, "evidence_ids", None) or []:
        item = probe_record(store, eid, kind)
        if item and (item.get("payload") or {}).get("proof_confirmed") is True:
            return str(eid), item
    return None


def pair(store: Any, candidate: Any, proof: Dict[str, Any], evidence_ids: List[str],
         kind: str, check: Callable[[Any, Dict[str, Any]], Tuple[bool, str]],
         ids_of: Callable[[Dict[str, Any]], List[str]], same_keys: Iterable[str],
         *, same_identity: bool = True) -> Tuple[bool, str, Dict[str, Any], Dict[str, Any]]:
    """Distinct ordered hunter + verifier receipts that each hold.

    Returns ``(ok, why, hunter_payload, verifier_payload)``.
    """
    hunter_id = text(proof.get("hunter_artifact_id"))
    verifier_id = text(proof.get("artifact_id"))
    hunter = (probe_record(store, hunter_id, kind)
              if hunter_id in (getattr(candidate, "evidence_ids", None) or []) else None)
    verifier = probe_record(store, verifier_id, kind) if verifier_id in (evidence_ids or []) else None
    if (not hunter or not verifier or hunter.get("id") == verifier.get("id")
            or not hunter.get("created_at", 0) < verifier.get("created_at", 0)):
        return False, "Distinct ordered hunter and verifier receipts are required", {}, {}
    first, second = hunter.get("payload") or {}, verifier.get("payload") or {}
    for key in same_keys:
        if json.dumps(first.get(key), sort_keys=True) != json.dumps(second.get(key), sort_keys=True):
            return False, f"The verifier changed the receipt's {key}", first, second
    if not same_target(text(first.get("url")), text(getattr(candidate, "target", ""))):
        return False, "The candidate target must be the receipt's URL", first, second
    if same_identity and hunter.get("identity") != verifier.get("identity"):
        return False, "Hunter and verifier must use the same test identity", first, second
    for payload, who in ((first, "hunter"), (second, "verifier")):
        good, why = check(store, payload)
        if not good:
            return False, f"The {who} receipt does not hold: {why}", first, second
    hunter_ids, verifier_ids = set(ids_of(first)), set(ids_of(second))
    if not verifier_ids or hunter_ids & verifier_ids:
        return False, "The verifier must send its own requests", first, second
    newest = max((store.records[i].get("created_at", 0) for i in hunter_ids if i in store.records),
                 default=0)
    if any(store.records[i].get("created_at", 0) <= newest for i in verifier_ids if i in store.records):
        return False, "The verifier's requests must follow the hunter's", first, second
    return True, "", first, second


# -- verdicts ------------------------------------------------------------------------

def capped(severity: str, cap: str = SEVERITY_CAP) -> str:
    from app.services.agent.independent_verify import SEVERITY_ORDER

    value = (severity or "medium").strip().lower()
    if value not in SEVERITY_ORDER:
        value = "medium"
    return cap if SEVERITY_ORDER.index(value) > SEVERITY_ORDER.index(cap) else value


def result(cand: Any, status_: str, summary: str, calls: int = 1) -> Dict[str, Any]:
    return {"candidate_id": cand.id, "title": cand.title, "status": status_,
            "verifier_summary": summary, "key_findings": [], "tool_calls": calls, "error": None}


def inconclusive(tools_manager: Any, cand: Any, why: str, *, calls: int = 1,
                 next_step: str = "") -> Dict[str, Any]:
    from app.services.agent.independent_verify import apply_verdict

    apply_verdict(tools_manager, candidate_id=cand.id, verdict="inconclusive", evidence=why,
                  summary=why, **({"proof": {"next_step": next_step}} if next_step else {}))
    return result(cand, "inconclusive", why, calls)


def confirm(tools_manager: Any, cand: Any, run: Any, store: Any, *, proof_kind: str, basis: str,
            hunter_id: str, artifact_id: str, evidence: str, cap: str = SEVERITY_CAP,
            rationale: str = "") -> Tuple[bool, str]:
    """Validate the pair and record a confirmed verdict; (confirmed, why not)."""
    from app.services.agent.independent_verify import apply_verdict
    from app.services.agent.proof_policy import validate_proof

    proof = {"kind": proof_kind, "basis": basis, "hunter_artifact_id": hunter_id,
             "artifact_id": artifact_id}
    valid, why = validate_proof(store, cand, proof, [artifact_id])
    fresh, fresh_why = store.validate([artifact_id], candidate_id=cand.id, revision=cand.revision,
                                      run_id=run.id, target=cand.target)
    if not (valid and fresh):
        return False, why or fresh_why or f"{proof_kind} proof policy rejected the replay"
    verified = apply_verdict(
        tools_manager, candidate_id=cand.id, verdict="confirmed", evidence=evidence,
        evidence_ids=[artifact_id], proof=proof, severity=capped(getattr(cand, "severity", ""), cap),
        severity_rationale=rationale or (
            f"Proof basis {basis}: the replay shows the mechanism, not the full business impact; "
            f"capped at {cap} until an analyst raises it."))
    if verified is None or verified.status != "confirmed":
        return False, "The verdict was not recorded"
    return True, ""


# -- cleanup ledger (n1 / v1 style) ---------------------------------------------------

def ledger(event: str, tool: str, *, target: str, detail: str, evidence_id: str = "",
           run_id: Optional[str] = None) -> bool:
    """One action-ledger row; never raises."""
    import uuid

    from app.services.agent.action_ledger import active_run_id, append_action
    from app.services.agent.write_ledger import current_write_run

    run = run_id or current_write_run.get() or active_run_id.get()
    if not run:
        return False
    try:
        append_action(run, f"v3-{uuid.uuid4().hex[:16]}", event, tool, target=target,
                      phase="exploitation", detail=detail[:300],
                      evidence_ids=[evidence_id] if evidence_id else [])
        return True
    except Exception:
        logger.debug("v3 verifier ledger write failed", exc_info=True)
        return False


def verified_identity(request: Dict[str, Any]) -> Tuple[bool, str]:
    """(identity verified, principal id) as recorded on a request."""
    return bool(request.get("identity_verified")), text(request.get("principal_id"))


async def verify_identities(manager: Any, names: Iterable[str], url: str) -> str:
    """Re-run each named identity's registered check; '' or why it failed.

    Only identities in the run's registry are accepted (``resolve`` raises for
    any other name).
    """
    from app.services.agent.assessment_sessions import identity_registry

    registry = identity_registry(manager)
    for name in names:
        if name in ("", "anonymous"):
            continue
        if name == "legacy":
            return "The legacy session is not a test identity"
        try:
            session = registry.resolve(name, url)
        except ValueError as exc:
            return str(exc)
        check = session.get("identity_check")
        if not check:
            continue  # stays unverified; receipt_check refuses it
        try:
            out = json.loads(await manager.check_test_identity(name, **check))
        except Exception as exc:
            return f"Identity check for {name} failed: {type(exc).__name__}"
        if not out.get("authenticated"):
            return f"Identity {name} no longer authenticates"
    return ""
