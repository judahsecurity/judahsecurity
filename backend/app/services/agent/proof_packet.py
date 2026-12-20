"""What a hunter must hand over with a finding.

The independent verifier starts fresh (no hunter transcript) and works from
the candidate. Hunters used to submit a title, free text and any evidence
ids, so most candidates gave the verifier nothing it could use and ended
"inconclusive". This checks, at submission, that the cited evidence holds
what the class needs, using the recorded evidence itself:

* every class: the cited evidence ids exist in this run's evidence store
* sql_injection: a SQLi probe receipt, or two or more recorded requests to
  the same endpoint (the true/false or error/control pair)
* xss: a browser execution receipt, or a recorded response that contains
  the injected proof_marker
* xxe, ssrf: an observed out-of-band callback (or the scoped XML receipt)
* open_redirect, crlf: a response-probe receipt, or a recorded response whose
  Location (or headers) carry the proof_marker
* exposure: an anonymous GET with a 2xx body
* anything else: a recorded response containing the proof_marker, or a
  class receipt

A missing item is returned to the hunter, by name, while it still has the
context to run the test that fills it. A hunter that submits the same claim
again without it is accepted, marked ``proof_packet.complete = False`` and
verified last; a detection is never silently lost.
"""

from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urlsplit

SQLI_RECEIPTS = frozenset({"scoped_numeric_sqli", "scoped_string_sqli", "scoped_body_sqli_error",
                           "scoped_body_sqli_boolean"})
BROWSER_XSS = frozenset({"browser_xss", "scoped_browser_check_xss", "scoped_browser_check_form_xss",
                         "scoped_browser_check_xhr_xss", "scoped_browser_check_stored_xss"})
CALLBACK = frozenset({"oob_poll"})
RESPONSE_PROBE = frozenset({"scoped_response_probe"})
CLASS_RECEIPTS = frozenset({"scoped_browser_check_client", "scoped_injection_probe", "scoped_csrf_probe",
                            "scoped_jwt_probe", "scoped_race_probe", "scoped_owner_only",
                            "scoped_http_get", "scoped_xml_xxe", "upload_exec_probe",
                            "logic_tamper_probe", "xxe_inband_probe", "graphql_batch_probe",
                            "authz_replay_probe", "cswsh_probe",
                            "graphql_transport_probe"}) | SQLI_RECEIPTS | BROWSER_XSS | RESPONSE_PROBE


def _records(store: Any, evidence_ids: List[str]) -> List[Dict[str, Any]]:
    rows = []
    for evidence_id in evidence_ids or []:
        try:
            row = store.records.get(str(evidence_id))
        except Exception:
            row = None
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _response(row: Dict[str, Any]) -> Dict[str, Any]:
    payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    return response


def _request(row: Dict[str, Any]) -> Dict[str, Any]:
    payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    return request


def _marker_in_body(rows: List[Dict[str, Any]], marker: str) -> bool:
    return bool(marker) and any(marker in str(_response(r).get("body") or _response(r).get("body_preview") or "")
                                for r in rows)


def _marker_in_headers(rows: List[Dict[str, Any]], marker: str) -> bool:
    return bool(marker) and any(marker in " ".join(f"{k}: {v}" for k, v in (_response(r).get("headers") or {}).items())
                                for r in rows)


def assess(store: Any, *, vulnerability_class: str, evidence_ids: List[str],
           proof_marker: str = "") -> Dict[str, Any]:
    """{"complete": bool, "missing": [what to add], "kinds": [evidence kinds cited]}."""
    cls = str(vulnerability_class or "").strip().lower()
    marker = str(proof_marker or "").strip()
    rows = _records(store, evidence_ids)
    kinds = sorted({str(r.get("kind") or "") for r in rows})
    exchanges = [r for r in rows if r.get("kind") == "http_exchange"]
    missing: List[str] = []
    if not evidence_ids:
        missing.append("evidence_ids of the requests that showed the issue")
    elif len(rows) < len([e for e in evidence_ids if e]):
        missing.append("evidence_ids that exist in this run (some cited ids were never recorded)")
    if missing:
        return {"complete": False, "missing": missing, "kinds": kinds}

    if cls == "sql_injection":
        paths = [urlsplit(str(_request(r).get("url") or "")).path for r in exchanges]
        pair = any(paths.count(p) >= 2 for p in set(paths))
        if not (set(kinds) & SQLI_RECEIPTS or pair):
            missing.append("a true/false (or error/control) pair: two recorded requests to the same "
                           "endpoint whose responses differ, or a scoped SQLi probe receipt")
    elif cls == "xss":
        if not (set(kinds) & BROWSER_XSS or _marker_in_body(exchanges, marker)):
            missing.append("proof_marker plus a recorded response containing it, or a browser "
                           "execution check (scoped_browser_assessment check_xss)")
    elif cls in ("xxe", "ssrf"):
        callback = any(r.get("kind") in CALLBACK and (r.get("payload") or {}).get("interactions")
                       for r in rows) or any(
            r.get("kind") == "scoped_xml_xxe" and (r.get("payload") or {}).get("callback_observed")
            for r in rows)
        if not callback:
            missing.append("an observed out-of-band callback: run_oob_callback_workflow on the "
                           "request and cite its evidence_ids")
    elif cls in ("open_redirect", "crlf"):
        if not (set(kinds) & RESPONSE_PROBE or _marker_in_headers(exchanges, marker)):
            missing.append("proof_marker plus a recorded response whose headers (Location) carry it, "
                           "or a response-probe receipt")
    elif cls == "exposure":
        anonymous_ok = any(_request(r).get("method") == "GET" and r.get("identity") == "anonymous"
                           and 200 <= int(_response(r).get("status") or 0) < 300 for r in exchanges)
        if not anonymous_ok:
            missing.append("an anonymous GET (no cookies) whose 2xx response shows the exposed content")
    elif cls == "upload_execution":
        if not any(r.get("kind") == "upload_exec_probe"
                   and (r.get("payload") or {}).get("proof_confirmed") is True for r in rows):
            missing.append("a confirmed test_upload_execution receipt (canary computed the result "
                           "and the .txt control came back as source)")
    else:
        if not (set(kinds) & CLASS_RECEIPTS or _marker_in_body(exchanges, marker)
                or _marker_in_headers(exchanges, marker)):
            missing.append("proof_marker plus a cited response that contains it, or the class's "
                           "scoped probe receipt")
    return {"complete": not missing, "missing": missing, "kinds": kinds}


def summary_for_verifier(store: Any, candidate: Any, limit: int = 6) -> str:
    """The cited requests, briefly, for the verifier's mission (no bodies)."""
    rows = []
    for evidence_id in list(getattr(candidate, "evidence_ids", None) or [])[:limit]:
        try:
            row = store.records.get(str(evidence_id))
        except Exception:
            row = None
        if not isinstance(row, dict):
            continue
        request, response = _request(row), _response(row)
        marker = str(getattr(candidate, "proof_marker", "") or "")
        shows = (" (response contains the proof marker)"
                 if marker and marker in str(response.get("body") or response.get("body_preview") or "")
                 else "")
        if request:
            rows.append(f"- {evidence_id}: {row.get('kind')} {request.get('method', 'GET')} "
                        f"{request.get('url', '')} -> {response.get('status', '?')}{shows}")
        else:
            rows.append(f"- {evidence_id}: {row.get('kind')} on {row.get('target', '')}")
    if not rows:
        return ""
    marker = str(getattr(candidate, "proof_marker", "") or "")
    return ("Hunter's proof packet (recorded evidence; re-run it yourself, do not trust it):\n"
            + "\n".join(rows)
            + (f"\nProof marker the hunter saw: {marker!r}" if marker else ""))
