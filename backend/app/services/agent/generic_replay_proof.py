"""Generic quoted-replay proof (parity j1, gap G1).

Prowl confirms a candidate only through a class-specific validator
(proof_policy.PROOFS_BY_CLASS). Real bugs in classes with no validator
(business logic, request smuggling, cache poisoning, Host-header reset
poisoning, OAuth redirect_uri, insecure deserialization, LLM prompt
injection), in-band SSRF and XXE (whose validators accept only callbacks),
account enumeration (no validator at all) and anonymous PII exposure (which
``response_match`` refuses whenever the claim says IDOR) stayed inconclusive
forever, and never fed chaining.

This proof kind, ``quoted_replay``, confirms such a candidate only when all
of the following hold, checked in code from the stored exchanges:

1. **Recorded traffic.** The hunter cited an attack exchange and a control
   exchange (``control_evidence_id``), both ``http_exchange`` records in this
   run's evidence store, same origin and method, with different requests.
2. **Quotes.** The hunter declared 1-5 quotes (``proof_quotes``, 8-300
   characters after whitespace normalization) that appear in the hunter's
   attack response, in no part of the attack request (not a reflection of
   what was sent), and not in the hunter's control response.
3. **Fresh replay.** The verifier resends both requests through
   ``replay_verify.send_recorded`` (scope, method policy, request ceiling and
   DELETE approval apply; DELETE is never replayed here). Every attack replay
   must carry every quote; no control replay may carry any.
4. **Not a constant route.** The attack and control replays must not have
   the same constant-gate response signature, and a route the constant
   response gate has recorded as active is never confirmed this way.
5. **Class rules.** ``pii_exposure``: the attack is anonymous, carries no
   credential header and returns 2xx. ``account_enumeration``, ``ssrf``: two
   attack and two control replays (a repeated difference). ``ssrf``/``xxe``:
   every URL planted in the request passes the SSRF target policy
   (never metadata, never the never-list, loopback included). ``xxe``: the
   attack body declares an external entity.

It applies only where the class has no validator or the validator cannot
take in-band evidence (``ssrf``, ``xxe``); every other class keeps its own
validator untouched. Severity is capped at high (an analyst can raise it).
Flag: ``AGENT_GENERIC_REPLAY_PROOF``. Any missing piece fails closed.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus

logger = logging.getLogger(__name__)

PROOF_KIND = "quoted_replay"
PROOF_BASIS = "generic_quoted_replay"
# Classes with no validator of their own.
GENERIC_CLASSES = frozenset({
    "business_logic", "request_smuggling", "cache_poisoning", "host_header", "oauth",
    "deserialization", "llm_injection", "pii_exposure",
})
# Classes whose validator exists but cannot take in-band evidence.
INBAND_CLASSES = frozenset({"ssrf", "xxe", "account_enumeration"})
CLASSES = GENERIC_CLASSES | INBAND_CLASSES
REPEATED = frozenset({"ssrf", "account_enumeration"})
MIN_QUOTE, MAX_QUOTE, MAX_QUOTES = 8, 300, 5
SEVERITY_CAP = "high"
_CREDENTIAL_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization", "x-api-key",
                                 "x-auth-token"})


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_GENERIC_REPLAY_PROOF", False))


def _text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    return "" if value is None else str(value)


def norm(text: Any) -> str:
    return " ".join(_text(text).split())


def _exchange(row: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    payload = (row or {}).get("payload") if isinstance((row or {}).get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    return request, response


def _response_text(response: Dict[str, Any]) -> str:
    headers = response.get("headers") or {}
    head = "\n".join(f"{k}: {v}" for k, v in headers.items()) if isinstance(headers, dict) else ""
    return norm(_text(response.get("body") or response.get("body_preview")) + "\n" + head)


def _request_text(request: Dict[str, Any]) -> str:
    headers = request.get("headers") or {}
    head = "\n".join(f"{k}: {v}" for k, v in headers.items()) if isinstance(headers, dict) else ""
    raw = _text(request.get("url")) + "\n" + _text(request.get("body")) + "\n" + head
    return norm(raw) + "\n" + norm(unquote_plus(raw))


def candidate_class(candidate: Any) -> str:
    from app.services.agent.proof_policy import inferred_vulnerability_class

    return (_text(getattr(candidate, "vulnerability_class", "")).strip().lower()
            or inferred_vulnerability_class(candidate))


def candidate_quotes(candidate: Any) -> List[str]:
    raw = getattr(candidate, "proof_quotes", None) or []
    if isinstance(raw, str):
        raw = [raw]
    quotes = [norm(q) for q in raw if isinstance(q, str)]
    if not quotes:
        marker = norm(getattr(candidate, "proof_marker", ""))
        quotes = [marker] if marker else []
    return list(dict.fromkeys(q for q in quotes if q))


def quotes_valid(quotes: List[str]) -> bool:
    return (1 <= len(quotes) <= MAX_QUOTES
            and all(MIN_QUOTE <= len(q) <= MAX_QUOTE and re.search(r"[A-Za-z0-9]{3}", q)
                    for q in quotes))


def _origin_method(request: Dict[str, Any]) -> Tuple[str, str]:
    from app.services.agent.evidence_store import origin

    try:
        return origin(_text(request.get("url"))), _text(request.get("method") or "GET").upper()
    except (ValueError, TypeError):
        return "", ""


def _same_request(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    return (_text(a.get("url")) == _text(b.get("url"))
            and _text(a.get("method") or "GET").upper() == _text(b.get("method") or "GET").upper()
            and _text(a.get("body")) == _text(b.get("body")))


def _status_class(response: Dict[str, Any]) -> int:
    try:
        return int(response.get("status")) // 100
    except (TypeError, ValueError):
        return 0


def _row(store: Any, evidence_id: str) -> Optional[Dict[str, Any]]:
    try:
        row = store.records.get(evidence_id)
    except Exception:
        return None
    return row if isinstance(row, dict) and row.get("kind") == "http_exchange" else None


def _class_rules(cls: str, attack_row: Dict[str, Any], control_row: Dict[str, Any],
                 manager: Any = None) -> str:
    """Class-specific refusal reason for a hunter or replay pair, or ''."""
    from app.services.agent.transport_variant import embedded_refusal

    request, response = _exchange(attack_row)
    control_request, _ = _exchange(control_row)
    if cls == "pii_exposure":
        headers = {str(k).lower() for k in (request.get("headers") or {})}
        if (attack_row.get("identity") != "anonymous" or headers & _CREDENTIAL_HEADERS
                or _status_class(response) != 2):
            return "PII exposure must be an anonymous request with no credentials and a 2xx answer"
    if cls in ("ssrf", "xxe"):
        for item in (request, control_request):
            why = embedded_refusal(item, manager)
            if why:
                return f"Planted URL refused: {why}"
    if cls == "xxe" and not re.search(r"<!ENTITY[^>]*\bSYSTEM\b", _text(request.get("body")), re.I):
        return "In-band XXE needs an attack body that declares an external entity"
    return ""


def plan(candidate: Any, store: Any, manager: Any = None) -> Tuple[Optional[Dict[str, Any]], str]:
    """(attack/control plan, '') or (None, why it does not apply)."""
    from app.services.agent.proof_policy import proof_kind_allowed

    if not enabled():
        return None, "disabled"
    cls = candidate_class(candidate)
    if cls not in CLASSES:
        return None, "class has its own validator"
    ok, why = proof_kind_allowed(candidate, PROOF_KIND)
    if not ok:
        return None, why
    quotes = candidate_quotes(candidate)
    if not quotes_valid(quotes):
        return None, "Declare 1-5 proof_quotes of 8-300 characters"
    cited = [str(i) for i in (getattr(candidate, "evidence_ids", None) or [])]
    receipt = getattr(candidate, "receipt", None) or {}
    control_id = _text(getattr(candidate, "control_evidence_id", "")
                       or receipt.get("control_evidence_id"))
    control = _row(store, control_id) if control_id in cited else None
    if control is None:
        return None, "Cite a control exchange (control_evidence_id) recorded in this run"
    attack_id = ""
    for evidence_id in [_text(receipt.get("evidence_id")), *cited]:
        row = _row(store, evidence_id) if evidence_id in cited and evidence_id != control_id else None
        if row is None:
            continue
        request, response = _exchange(row)
        text = _response_text(response)
        if all(q in text for q in quotes):
            attack_id = evidence_id
            break
    if not attack_id:
        return None, "No cited exchange carries every quote"
    attack = _row(store, attack_id)
    ok, why = hunter_pair_valid(cls, quotes, attack, control, manager)
    if not ok:
        return None, why
    if manager is not None:
        from app.services.agent.constant_gate import gate_for_target

        if gate_for_target(getattr(manager, "_engagement_brain", None),
                           _text(_exchange(attack)[0].get("url"))):
            return None, "The route is an active constant-response gate"
    repeats = 2 if cls in REPEATED else 1
    return {"class": cls, "quotes": quotes, "repeats": repeats,
            "hunter_artifact_id": attack_id, "control_artifact_id": control_id,
            "attack": _exchange(attack)[0], "control": _exchange(control)[0],
            "attack_identity": _text(attack.get("identity") or "anonymous"),
            "control_identity": _text(control.get("identity") or "anonymous")}, ""


def hunter_pair_valid(cls: str, quotes: List[str], attack: Optional[Dict[str, Any]],
                      control: Optional[Dict[str, Any]], manager: Any = None) -> Tuple[bool, str]:
    if not attack or not control or attack.get("id") == control.get("id"):
        return False, "Distinct recorded attack and control exchanges are required"
    request, response = _exchange(attack)
    control_request, control_response = _exchange(control)
    method = _text(request.get("method") or "GET").upper()
    if not request.get("url") or method == "DELETE" or not control_request.get("url"):
        return False, "DELETE and URL-less exchanges are never replayed"
    if _origin_method(request) != _origin_method(control_request) or not _origin_method(request)[0]:
        return False, "The control must use the attack's origin and method"
    if _same_request(request, control_request) and attack.get("identity") == control.get("identity"):
        return False, "The control must change something in the request"
    sent = _request_text(request)
    if any(q in sent for q in quotes):
        return False, "A quote appears in the request: that is an echo, not an effect"
    if not all(q in _response_text(response) for q in quotes):
        return False, "The hunter's attack response does not carry every quote"
    if any(q in _response_text(control_response) for q in quotes):
        return False, "The hunter's control response already carries a quote"
    why = _class_rules(cls, attack, control, manager)
    return (False, why) if why else (True, "")


def quoted_replay_valid(store: Any, candidate: Any, proof: Dict[str, Any],
                        evidence_ids: List[str]) -> Tuple[bool, str]:
    """Re-derive the verdict from stored exchanges (called by proof_policy)."""
    from app.services.agent.constant_gate import request_values, response_signature

    if not enabled():
        return False, "Generic quoted-replay proof is disabled"
    cls = candidate_class(candidate)
    if cls not in CLASSES:
        return False, "This class has its own validator"
    quotes = candidate_quotes(candidate)
    declared = [norm(q) for q in proof.get("quotes") or [] if isinstance(q, str)]
    if not quotes_valid(quotes) or declared != quotes:
        return False, "The proof must carry exactly the hunter's declared quotes"
    cited = set(getattr(candidate, "evidence_ids", None) or [])
    hunter_id = _text(proof.get("hunter_artifact_id"))
    control_id = _text(proof.get("control_artifact_id"))
    hunter = _row(store, hunter_id) if hunter_id in cited else None
    control = _row(store, control_id) if control_id in cited else None
    ok, why = hunter_pair_valid(cls, quotes, hunter, control)
    if not ok:
        return False, why
    attack_ids = [i for i in proof.get("attack_ids") or [] if isinstance(i, str)]
    control_ids = [i for i in proof.get("control_ids") or [] if isinstance(i, str)]
    repeats = 2 if cls in REPEATED else 1
    if len(attack_ids) < repeats or len(control_ids) < repeats:
        return False, f"{repeats} fresh attack and {repeats} fresh control replay(s) are required"
    if any(i not in evidence_ids or i in (hunter_id, control_id) for i in attack_ids + control_ids):
        return False, "Replays must be fresh evidence from this verification"
    attacks = [_row(store, i) for i in attack_ids]
    controls = [_row(store, i) for i in control_ids]
    if any(r is None for r in attacks + controls):
        return False, "Replays must be recorded HTTP exchanges"
    hunter_request, hunter_response = _exchange(hunter)
    control_request, _ = _exchange(control)
    newest = max(hunter["created_at"], control["created_at"])
    for row in attacks + controls:
        if row["created_at"] <= newest:
            return False, "Replays must follow the hunter's exchanges"
    for row in attacks:
        request, response = _exchange(row)
        if not _same_request(request, hunter_request):
            return False, "An attack replay changed the hunter's request"
        if row.get("identity") != hunter.get("identity"):
            return False, "An attack replay used a different identity"
        if _status_class(response) != _status_class(hunter_response):
            return False, "The attack replay answered with a different status class"
        if any(q in _request_text(request) for q in quotes):
            return False, "A quote appears in the replayed request"
        if not all(q in _response_text(response) for q in quotes):
            return False, "The fresh attack replay did not reproduce every quote"
        why = _class_rules(cls, row, control)
        if why:
            return False, why
    for row in controls:
        request, response = _exchange(row)
        if not _same_request(request, control_request) or row.get("identity") != control.get("identity"):
            return False, "A control replay changed the hunter's control request"
        if any(q in _response_text(response) for q in quotes):
            return False, "The fresh control replay also carries a quote"
    signatures = set()
    for row in (attacks[0], controls[0]):
        request, response = _exchange(row)
        signatures.add(response_signature(
            response.get("status"), _text(response.get("body") or response.get("body_preview")),
            None, request_values(_text(request.get("url")), request.get("body"))))
    if len(signatures) == 1 and None not in signatures:
        return False, "Attack and control answer with the same normalized response (constant route)"
    return True, ""


def _capped(severity: str) -> str:
    from app.services.agent.independent_verify import SEVERITY_ORDER

    value = (severity or "medium").strip().lower()
    if value not in SEVERITY_ORDER:
        return "medium"
    return SEVERITY_CAP if SEVERITY_ORDER.index(value) > SEVERITY_ORDER.index(SEVERITY_CAP) else value


async def verify_generic(tools_manager: Any, cand: Any, run: Any) -> Optional[Dict[str, Any]]:
    """Confirm a candidate by quoted replay; None when this route does not apply or fails."""
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.replay_verify import send_recorded

    store = evidence_store(tools_manager)
    steps, why = plan(cand, store, tools_manager)
    if steps is None:
        if why not in ("disabled", "class has its own validator"):
            logger.info("quoted replay of %s not planned: %s", getattr(cand, "id", ""), why)
        return None
    attack_ids: List[str] = []
    control_ids: List[str] = []
    try:
        for _ in range(steps["repeats"]):
            for request, identity, bucket in ((steps["attack"], steps["attack_identity"], attack_ids),
                                              (steps["control"], steps["control_identity"], control_ids)):
                result = await send_recorded(tools_manager, request, identity,
                                             follow_redirects=False, anonymous_strict=True)
                if result.get("evidence_id"):
                    bucket.append(str(result["evidence_id"]))
    except Exception as exc:
        logger.info("quoted replay of %s stopped: %s", cand.id, type(exc).__name__)
        return None
    proof = {"kind": PROOF_KIND, "basis": PROOF_BASIS, "class": steps["class"],
             "hunter_artifact_id": steps["hunter_artifact_id"],
             "control_artifact_id": steps["control_artifact_id"],
             "attack_ids": attack_ids, "control_ids": control_ids, "quotes": steps["quotes"]}
    ok, why = quoted_replay_valid(store, cand, proof, attack_ids + control_ids)
    if not ok:
        logger.info("quoted replay of %s did not hold: %s", cand.id, why)
        return None
    from app.services.agent.independent_verify import apply_verdict

    severity = _capped(getattr(cand, "severity", ""))
    evidence = (f"Generic quoted replay ({PROOF_BASIS}, class {steps['class']}): "
                f"{len(attack_ids)} fresh attack replay(s) carry {len(steps['quotes'])} declared "
                f"quote(s); {len(control_ids)} control replay(s) carry none. Quotes: "
                + "; ".join(repr(q[:80]) for q in steps["quotes"]))
    verified = apply_verdict(
        tools_manager, candidate_id=cand.id, verdict="confirmed", evidence=evidence,
        evidence_ids=attack_ids + control_ids, proof=proof, severity=severity,
        severity_rationale=(f"Proof basis {PROOF_BASIS}: the replay shows the response, not the "
                            f"full impact; capped at {SEVERITY_CAP} until an analyst raises it."))
    if verified is None or verified.status != "confirmed":
        return None
    return {"candidate_id": cand.id, "title": cand.title, "status": "confirmed",
            "verifier_summary": evidence, "proof_kind": PROOF_KIND, "proof_basis": PROOF_BASIS,
            "tool_calls": 0}
