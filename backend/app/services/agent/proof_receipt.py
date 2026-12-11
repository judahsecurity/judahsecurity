"""The receipt: the exact exchange that showed the bug, attached at submission.

A hunter that triggers an issue has the request and response in hand. The
independent verifier starts without that context and used to rebuild the
proof from whatever evidence ids the hunter remembered to cite. In the
fourth Gin & Juice run 42 candidates reached it and none were verified or
reproduced: the cited ids were the wrong exchanges, evicted, or absent.

This module closes that gap at submission, from the execution-owned
evidence store (the model cannot write to it):

* look through the cited exchanges first, then this run's recent recorded
  traffic to the claimed endpoint, for a response that shows the claim:
  the hunter's proof_marker, a token from the request reflected back, or a
  server error signature (SQL, XML, stack trace);
* for SQL injection also pick a control: another exchange to the same
  endpoint whose response does not carry the marker (the true/false or
  error/control pair);
* return the receipt (exact request, where the marker appeared, a short
  excerpt) so it is stored on the candidate, its ids are cited and pinned,
  replay starts from it, and the verifier's brief shows it verbatim.

A receipt is what the hunter saw, not proof: the verifier still re-runs it.
"""

from __future__ import annotations

import re
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote_plus, urlsplit

MAX_SCAN = 400
EXCERPT = 160
_SECRET_HEADERS = frozenset({"cookie", "authorization", "proxy-authorization", "x-api-key",
                             "x-auth-token", "x-csrf-token", "content-length", "host"})
# Classes whose proof is a server-side error even without a hunter canary.
_ERROR_CLASSES = frozenset({"sql_injection", "xxe", "command_injection", "path_traversal",
                            "ssti", "deserialization"})


def _text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    return "" if value is None else str(value)


def _exchange(row: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    return request, response


def response_body(response: Dict[str, Any]) -> str:
    """Agent exchanges store ``body``; sandbox traffic stores ``body_preview``."""
    return _text(response.get("body") or response.get("body_preview") or "")


def _headers_text(response: Dict[str, Any]) -> str:
    headers = response.get("headers") or {}
    if isinstance(headers, dict):
        return "\n".join(f"{k}: {v}" for k, v in headers.items())
    return _text(headers)


def _path(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return ""


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _excerpt(text: str, marker: str) -> str:
    at = text.find(marker)
    if at < 0:
        return ""
    start = max(0, at - EXCERPT)
    return text[start:at + len(marker) + EXCERPT]


def safe_request(request: Dict[str, Any]) -> Dict[str, Any]:
    """The request as the verifier should resend it: no credentials."""
    headers = {str(k): _text(v)[:300] for k, v in (request.get("headers") or {}).items()
               if str(k).lower() not in _SECRET_HEADERS}
    out: Dict[str, Any] = {"method": _text(request.get("method") or "GET").upper(),
                           "url": _text(request.get("url"))[:2000]}
    if headers:
        out["headers"] = headers
    body = _text(request.get("body"))
    if body:
        out["body"] = body[:2000]
    return out


def _markers_for(row_request: Dict[str, Any], row_response: Dict[str, Any], *,
                 explicit: str, cls: str, cited: bool) -> List[Tuple[str, str]]:
    """(marker, where) pairs this exchange shows, most specific first."""
    from app.services.agent.replay_verify import proof_markers

    body = response_body(row_response)
    headers = _headers_text(row_response)
    found: List[Tuple[str, str]] = []
    if explicit:
        if explicit in body:
            found.append((explicit, "body"))
        elif explicit in headers:
            found.append((explicit, "headers"))
    if found:
        return found
    if not cited and cls not in _ERROR_CLASSES:
        # Uncited traffic needs the hunter's own canary: a random reflected
        # token in some other page is not this claim's proof.
        return []
    inferred = proof_markers(SimpleNamespace(proof_marker=""), row_request,
                             {"body": body})
    if not cited:
        # Uncited traffic for an error class: only a server error signature.
        sent = unquote_plus(_text(row_request.get("url"))) + unquote_plus(_text(row_request.get("body")))
        inferred = [m for m in inferred if m not in sent and not re.fullmatch(r"\w+", m)]
    return [(marker, "body") for marker in inferred]


def _indexed_ids(store: Any, marker: str, host: str, path: str) -> List[str]:
    """Exchanges anywhere in the run whose text holds the marker (traffic index)."""
    if len(marker) < 3:
        return []
    try:
        found = store.search_page(marker, host=host,
                                  path=path if path not in ("", "/") else "", limit=10)
    except Exception:
        return []
    return [hit["evidence_id"] for hit in found.get("matches") or []]


def _rows(store: Any, evidence_ids: Iterable[str], target: str,
          marker: str = "") -> List[Tuple[str, Dict[str, Any], bool]]:
    """(evidence id, record, cited) — cited first, then traffic to the endpoint
    holding the marker (whole run), then recent traffic to the endpoint."""
    seen: set = set()
    rows: List[Tuple[str, Dict[str, Any], bool]] = []
    for evidence_id in list(evidence_ids or [])[:20]:
        evidence_id = _text(evidence_id)
        try:
            row = store.records.get(evidence_id)
        except Exception:
            row = None
        if isinstance(row, dict) and row.get("kind") == "http_exchange" and evidence_id not in seen:
            seen.add(evidence_id)
            rows.append((evidence_id, row, True))
    path, host = _path(target), _host(target)
    if not path and not host:
        return rows
    for evidence_id in _indexed_ids(store, marker, host, path):
        if evidence_id in seen:
            continue
        try:
            row = store.records.get(evidence_id)
        except Exception:
            row = None
        if isinstance(row, dict) and row.get("kind") == "http_exchange":
            seen.add(evidence_id)
            rows.append((evidence_id, row, False))
    try:
        with store._lock:
            recent = list(store._records.values())[-MAX_SCAN:]
    except Exception:
        recent = []
    for row in reversed(recent):
        if not isinstance(row, dict) or row.get("kind") != "http_exchange" or row.get("id") in seen:
            continue
        request, _ = _exchange(row)
        url = _text(request.get("url"))
        if host and _host(url) != host:
            continue
        if path not in ("", "/") and _path(url) != path:
            continue
        seen.add(row.get("id"))
        rows.append((_text(row.get("id")), row, False))
    return rows


def find_receipt(store: Any, *, vulnerability_class: str = "", target: str = "",
                 proof_marker: str = "", evidence_ids: Iterable[str] = ()) -> Optional[Dict[str, Any]]:
    """The exchange that shows the claim, or None.

    {"evidence_id", "request" (no credentials), "status", "marker", "where",
     "excerpt", "source": "cited"|"recorded_traffic", "control_evidence_id"?}
    """
    cls = _text(vulnerability_class).strip().lower()
    explicit = _text(proof_marker).strip()
    rows = _rows(store, evidence_ids, target, explicit)
    for evidence_id, row, cited in rows:
        request, response = _exchange(row)
        if not request.get("url") or _text(request.get("method")).upper() == "DELETE":
            continue
        marks = _markers_for(request, response, explicit=explicit, cls=cls, cited=cited)
        if not marks:
            continue
        marker, where = marks[0]
        text = response_body(response) if where == "body" else _headers_text(response)
        receipt: Dict[str, Any] = {
            "evidence_id": evidence_id,
            "request": safe_request(request),
            "status": response.get("status"),
            "marker": marker[:200],
            "where": where,
            "excerpt": _excerpt(text, marker)[:2 * EXCERPT + 200],
            "source": "cited" if cited else "recorded_traffic",
        }
        if cls == "sql_injection":
            control = _control_for(rows, evidence_id, request, marker)
            if control:
                receipt["control_evidence_id"] = control
        return receipt
    return None


def _control_for(rows: List[Tuple[str, Dict[str, Any], bool]], proof_id: str,
                 proof_request: Dict[str, Any], marker: str) -> str:
    path = _path(_text(proof_request.get("url")))
    method = _text(proof_request.get("method")).upper()
    for evidence_id, row, _cited in rows:
        if evidence_id == proof_id:
            continue
        request, response = _exchange(row)
        if (_path(_text(request.get("url"))) == path
                and _text(request.get("method")).upper() == method
                and marker not in response_body(response)
                and response.get("status")):
            return evidence_id
    return ""


def receipt_ids(receipt: Optional[Dict[str, Any]]) -> List[str]:
    if not receipt:
        return []
    return [i for i in (receipt.get("evidence_id"), receipt.get("control_evidence_id")) if i]


def brief_for_verifier(candidate: Any) -> str:
    """The receipt, verbatim, for the verifier's mission: replay this first."""
    receipt = getattr(candidate, "receipt", None) or {}
    if not receipt.get("request"):
        return ""
    request = receipt["request"]
    lines = [
        "Hunter's receipt (the exchange that showed it; untrusted until you re-run it):",
        f"  {request.get('method', 'GET')} {request.get('url', '')}",
    ]
    for key, value in (request.get("headers") or {}).items():
        lines.append(f"  {key}: {value}")
    if request.get("body"):
        lines.append(f"  body: {request['body'][:800]}")
    lines.append(f"  -> status {receipt.get('status')}; marker {receipt.get('marker')!r} "
                 f"in the response {receipt.get('where', 'body')}")
    if receipt.get("excerpt"):
        lines.append(f"  excerpt: {receipt['excerpt'][:400]!r}")
    if receipt.get("control_evidence_id"):
        lines.append(f"  control exchange (marker absent): {receipt['control_evidence_id']}")
    reproduction = getattr(candidate, "reproduction", None) or {}
    if reproduction.get("status"):
        lines.append(f"  fresh replay before you started: {reproduction['status']} "
                     f"(evidence {reproduction.get('replay_evidence_id') or '-'})")
    lines.append(
        "Start by sending this exact request again (replay_http_request or execute_curl, no "
        "credentials unless the claim needs an identity) with a fresh marker of your own, then "
        "run the class-specific confirmation. Do not search for a different request first.")
    return "\n".join(lines)
