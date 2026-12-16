"""Reproduce a candidate by replaying the hunter's own recorded request.

The class-specific verifiers (independent_verify.py) stay the only route to
``confirmed``. Many real detections never get there: the class has no
structured validator, the hunter used a tool whose receipt the validator
does not accept, or the proof needs a step the run could not take. Those used
to end as plain "inconclusive" and vanished from the results.

This is the middle tier. For a candidate that is not confirmed, take the
recorded HTTP exchanges it cites (agent requests or sandbox traffic), find a
proof marker in the hunter's response, and send the same request again
fresh. If the marker comes back, the candidate is ``reproduced``: the
behaviour the hunter saw is real and repeatable. That is weaker than
confirmed (a replay shows the response, not the impact), so ``status`` is
untouched and publication still needs the verifier; the candidate's
``reproduction`` record and ``review_status = "reproduced"`` say what was
shown, and the run export, scorecard and review queue show it.

Never replayed: DELETE (needs a person's approval), requests whose only
proof is an out-of-band callback (a replay cannot see a callback), and
anything out of scope (the normal request path checks scope).
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote_plus

logger = logging.getLogger(__name__)

MAX_REPLAYS_PER_CANDIDATE = 2
REVIEW_STATUS = "reproduced"
_SKIP_HEADERS = frozenset({"host", "content-length", "cookie", "authorization", "connection",
                           "accept-encoding", "transfer-encoding", "proxy-authorization"})
# A token the hunter put in its request: letters and digits, at least 8 long.
_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_]{3,}[0-9][A-Za-z0-9_]{2,}|[0-9]{3,}[A-Za-z][A-Za-z0-9_]{4,}")
# Server-side error signatures that are proof markers on their own.
_ERROR_SIGNATURES = (
    r"You have an error in your SQL syntax", r"SQLSTATE\[", r"ORA-\d{5}", r"PG::\w+Error",
    r"unterminated quoted string", r"syntax error at or near", r"SQLiteException",
    r"Microsoft OLE DB Provider for SQL Server", r"Unclosed quotation mark",
    r"java\.sql\.SQLException", r"org\.hibernate", r"Traceback \(most recent call last\)",
    r"javax\.xml\.\w+", r"org\.xml\.sax\.SAXParseException", r"DOCTYPE is (?:not allowed|disallowed)",
    r"XML(?:Syntax)?Error", r"root:x:0:0:", r"\[boot loader\]",
)


def _record(store: Any, evidence_id: str) -> Optional[Dict[str, Any]]:
    try:
        row = store.records[evidence_id]
    except Exception:
        return None
    return row if isinstance(row, dict) else None


def _exchange(row: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    return request, response


def _text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    return "" if value is None else str(value)


def _headers_text(response: Dict[str, Any]) -> str:
    headers = response.get("headers") or {}
    if isinstance(headers, dict):
        return "\n".join(f"{k}: {v}" for k, v in headers.items())
    return _text(headers)


def proof_markers(candidate: Any, request: Dict[str, Any], response: Dict[str, Any]) -> List[str]:
    """What in the hunter's response shows the behaviour, most specific first."""
    body = _text(response.get("body") or response.get("body_preview"))
    markers: List[str] = []
    explicit = str(getattr(candidate, "proof_marker", "") or "").strip()
    if explicit and explicit in body:
        markers.append(explicit)
    receipt_marker = str((getattr(candidate, "receipt", None) or {}).get("marker") or "").strip()
    headers = _headers_text(response)
    for marker in (explicit, receipt_marker):
        if marker and marker not in markers and (marker in body or marker in headers):
            markers.append(marker)
    sent = unquote_plus(_text(request.get("url"))) + "\n" + unquote_plus(_text(request.get("body")))
    for token in dict.fromkeys(_TOKEN.findall(sent)):
        if len(markers) >= 4:
            break
        if 8 <= len(token) <= 80 and token in body and token not in markers:
            markers.append(token)
    for pattern in _ERROR_SIGNATURES:
        match = re.search(pattern, body)
        if match and match.group(0) not in markers:
            markers.append(match.group(0))
    return markers[:6]


def replayable(candidate: Any, store: Any) -> List[Tuple[str, Dict[str, Any], Dict[str, Any], List[str]]]:
    """(evidence id, request, response, markers) for each cited exchange worth replaying."""
    rows = []
    receipt_id = str((getattr(candidate, "receipt", None) or {}).get("evidence_id") or "")
    cited = list(getattr(candidate, "evidence_ids", None) or [])
    ordered = list(dict.fromkeys([receipt_id, *cited] if receipt_id else cited))
    for evidence_id in ordered[:12]:
        row = _record(store, str(evidence_id))
        if not row or row.get("kind") != "http_exchange":
            continue
        request, response = _exchange(row)
        method = str(request.get("method") or "").upper()
        if not method or method == "DELETE" or not request.get("url"):
            continue
        from app.services.agent.transport_variant import embedded_refusal

        if embedded_refusal(request):
            # A planted metadata / never-list URL is never sent again.
            continue
        markers = proof_markers(candidate, request, response)
        if markers:
            rows.append((str(evidence_id), request, response, markers))
    return rows


async def send_recorded(tools_manager: Any, request: Dict[str, Any], identity: str = "anonymous",
                        *, follow_redirects: bool = True,
                        anonymous_strict: bool = False) -> Dict[str, Any]:
    """Send a recorded request again, fresh, without its stored credentials.

    The normal request path applies (scope, method policy, request ceiling,
    DELETE approval). ``anonymous_strict`` sends an anonymous request with no
    session attached at all (the generic quoted-replay proof needs that).
    """
    headers = {str(k): str(v) for k, v in (request.get("headers") or {}).items()
               if str(k).lower() not in _SKIP_HEADERS}
    anonymous = identity in ("", "legacy", "anonymous")
    kwargs: Dict[str, Any] = {}
    if anonymous_strict and identity in ("", "anonymous"):
        kwargs["use_auth_session"] = False
    return await tools_manager._http_exchange(
        method=str(request.get("method") or "GET").upper(), url=str(request["url"]),
        headers=headers, body=request.get("body") or None,
        identity=None if anonymous else identity,
        follow_redirects=follow_redirects, map_traffic=False, **kwargs)


async def reproduce_candidate(tools_manager: Any, candidate_id: str) -> Optional[Dict[str, Any]]:
    """Replay a non-confirmed candidate's cited request; record what came back.

    Returns the reproduction record, or None when there was nothing to replay.
    Never raises; never changes the candidate's status.
    """
    from app.services.agent.engagement_brain import engagement_brain_from_dict
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.independent_verify import candidate_from_dict

    try:
        brain = engagement_brain_from_dict(getattr(tools_manager, "_engagement_brain", None))
        raw = next((c for c in brain.candidates or []
                    if isinstance(c, dict) and c.get("id") == candidate_id), None)
        candidate = candidate_from_dict(raw)
        if candidate is None or candidate.status in ("confirmed", "refuted"):
            return None
        if (candidate.reproduction or {}).get("status") == REVIEW_STATUS:
            return candidate.reproduction
        rows = replayable(candidate, evidence_store(tools_manager))
        if not rows:
            return None
        record: Dict[str, Any] = {}
        for evidence_id, request, _response, markers in rows[:MAX_REPLAYS_PER_CANDIDATE]:
            # A marker in a header (Location, Set-Cookie) is only visible on
            # the first response: do not follow the redirect.
            in_headers = any(m in _headers_text(_response) and m not in _text(
                _response.get("body") or _response.get("body_preview")) for m in markers)
            result = await send_recorded(tools_manager, request,
                                         str(request.get("identity") or "anonymous"),
                                         follow_redirects=not in_headers)
            replay_body = (_text(result.get("_body_text")) + "\n"
                           + _headers_text((result.get("response") or {})))
            seen = [m for m in markers if m in replay_body]
            record = {
                "status": REVIEW_STATUS if seen else "not_reproduced",
                "markers": seen or markers[:3],
                "hunter_evidence_id": evidence_id,
                "replay_evidence_id": str(result.get("evidence_id") or ""),
                "replay_status": (result.get("response") or {}).get("status"),
                "at": datetime.now(timezone.utc).isoformat(),
            }
            if seen:
                break
        _save(tools_manager, candidate_id, record)
        return record
    except Exception as exc:
        logger.warning("candidate replay failed for %s: %s", candidate_id, type(exc).__name__)
        return None


def _save(tools_manager: Any, candidate_id: str, record: Dict[str, Any]) -> None:
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    brain = engagement_brain_from_dict(getattr(tools_manager, "_engagement_brain", None))
    for raw in brain.candidates or []:
        if isinstance(raw, dict) and raw.get("id") == candidate_id:
            raw["reproduction"] = record
            if record.get("status") == REVIEW_STATUS and raw.get("status") != "confirmed":
                raw["review_status"] = REVIEW_STATUS
                if record.get("replay_evidence_id"):
                    raw["evidence_ids"] = list(dict.fromkeys(
                        [*(raw.get("evidence_ids") or []), record["replay_evidence_id"]]))
    tools_manager._engagement_brain = brain.to_dict()


async def reproduce_open_candidates(tools_manager: Any, candidate_ids: Iterable[str] = ()) -> List[Dict[str, Any]]:
    """Replay every listed (or every open) non-confirmed candidate once."""
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    brain = engagement_brain_from_dict(getattr(tools_manager, "_engagement_brain", None))
    wanted = set(candidate_ids or [])
    results = []
    for raw in list(brain.candidates or []):
        if not isinstance(raw, dict) or raw.get("status") in ("confirmed", "refuted"):
            continue
        if wanted and raw.get("id") not in wanted:
            continue
        if (raw.get("reproduction") or {}).get("status"):
            continue
        record = await reproduce_candidate(tools_manager, str(raw.get("id")))
        if record:
            results.append({"candidate_id": raw.get("id"), **record})
    return results
