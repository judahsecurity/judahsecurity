"""Offline identity diff over two recorded exchanges (E53).

``diff_identity(evidence_a, evidence_b)`` compares two HTTP exchanges the run
already recorded (typically the same request sent as two identities) and
sends no traffic. It reports:

* both statuses and lengths, and each side's identity label;
* ``request_matches``: method, URL (with query) and request body are equal,
  ignoring credential headers;
* ``credentials``: ``same`` / ``different`` / ``not_observed`` from the
  identity label and the presence of Authorization, Cookie and API-key
  headers (values are redacted in evidence and never compared or returned);
* ``body_equal``: response bodies equal after JSON normalisation (key order,
  whitespace); omitted when either body is a truncated preview;
* ``changed_json_fields``: up to 20 changed top-level JSON keys (names only);
* ``limitations``: anything that makes the comparison weaker.

It never assigns a verdict. Two identical 200 responses are not proof of an
authorization flaw: ownership and expected permissions must be shown
separately.

Idea borrowed from ARTEX (docs/identity-diff.md); independent
implementation.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

MAX_FIELDS = 20
# Cap on one inflated response body (gzip/deflate bombs stop here).
MAX_DECODED_BYTES = 2 * 1024 * 1024
_CRED_HEADERS = ("authorization", "cookie", "x-api-key", "api-key", "x-auth-token")
_SKIP_HEADERS = set(_CRED_HEADERS) | {"content-length", "host", "user-agent", "accept-encoding",
                                      "connection", "x-aegis-verify", "x-request-id"}


def _payload(record: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    return request, response


def _headers(value: Any) -> Dict[str, str]:
    if isinstance(value, dict):
        return {str(k).lower(): str(v) for k, v in value.items()}
    return {}


def _body(response: Dict[str, Any]) -> Tuple[Optional[str], bool, str]:
    """(body text, complete?, decoding note).

    A body stored compressed (``Content-Encoding: gzip`` or ``deflate``, zlib
    or raw, or gzip magic bytes) is inflated by the bounded decoder shared
    with finding evidence, so two equal responses compare equal whatever
    their transfer encoding. Output past the decoder's cap counts as
    incomplete. A body that does not decompress is compared as stored.
    """
    from app.services.agent.finding_evidence import decode_stored_body

    headers = response.get("headers")
    body = response.get("body")
    if isinstance(body, str):
        text, note, complete = decode_stored_body(body, headers, MAX_DECODED_BYTES)
        if text is None:
            return None, False, note
        return text, complete, note
    preview = response.get("body_preview")
    if isinstance(preview, str):
        length = response.get("length")
        complete = isinstance(length, int) and len(preview.encode()) >= length
        if complete:
            text, note, decoded_complete = decode_stored_body(preview, headers, MAX_DECODED_BYTES)
            if text is None:
                return None, False, note
            return text, decoded_complete, note
        return preview, False, ""
    return None, False, ""


def _json(text: Optional[str]) -> Any:
    if text is None:
        return None
    try:
        return json.loads(text, parse_int=str, parse_float=str)
    except (ValueError, TypeError):
        return None


def _creds(record: Dict[str, Any], request: Dict[str, Any]) -> Tuple[str, List[str]]:
    identity = str(request.get("identity") or record.get("identity") or "").strip()
    names = sorted(h for h in _headers(request.get("headers")) if h in _CRED_HEADERS)
    return identity, names


def diff_records(record_a: Dict[str, Any], record_b: Dict[str, Any]) -> Dict[str, Any]:
    req_a, resp_a = _payload(record_a)
    req_b, resp_b = _payload(record_b)
    limitations: List[str] = []
    for label, record, req in (("a", record_a, req_a), ("b", record_b, req_b)):
        if record.get("kind") != "http_exchange":
            limitations.append(f"evidence_{label} is not an http_exchange")
        if record.get("truncated"):
            limitations.append(f"evidence_{label} was truncated when recorded")
    hdr_a = {k: v for k, v in _headers(req_a.get("headers")).items() if k not in _SKIP_HEADERS}
    hdr_b = {k: v for k, v in _headers(req_b.get("headers")).items() if k not in _SKIP_HEADERS}
    same_line = (str(req_a.get("method") or "GET").upper() == str(req_b.get("method") or "GET").upper()
                 and str(req_a.get("url") or "") == str(req_b.get("url") or ""))
    same_body = str(req_a.get("body") or "") == str(req_b.get("body") or "")
    request_matches = bool(same_line and same_body and hdr_a == hdr_b)
    if not same_line:
        limitations.append("different method or URL: this compares two different requests")
    elif not same_body:
        limitations.append("request bodies differ")
    elif hdr_a != hdr_b:
        limitations.append("non-credential request headers differ")
    id_a, cred_a = _creds(record_a, req_a)
    id_b, cred_b = _creds(record_b, req_b)
    if id_a and id_b:
        credentials = "same" if id_a == id_b else "different"
    elif cred_a or cred_b:
        credentials = "different" if cred_a != cred_b else "not_observed"
    else:
        credentials = "not_observed"
    if credentials == "same":
        limitations.append("both exchanges used the same identity")
    body_a, full_a, note_a = _body(resp_a)
    body_b, full_b, note_b = _body(resp_b)
    out: Dict[str, Any] = {
        "a": {"status": resp_a.get("status"), "length": resp_a.get("length"),
              "identity": id_a or "unknown", "credential_headers": cred_a},
        "b": {"status": resp_b.get("status"), "length": resp_b.get("length"),
              "identity": id_b or "unknown", "credential_headers": cred_b},
        "request_matches": request_matches,
        "credentials": credentials,
        "status_equal": resp_a.get("status") == resp_b.get("status"),
    }
    for side, note in (("a", note_a), ("b", note_b)):
        if "binary" in note:
            limitations.append(f"evidence_{side} response body is binary; body equality not reported")
        elif "cut at the size cap" in note:
            limitations.append(f"evidence_{side} response body inflates past "
                               f"{MAX_DECODED_BYTES} bytes; body equality not reported")
    decoded = sorted({n.split(" ")[0] for n in (note_a, note_b) if n.endswith("decoded")
                      and n != "stored decoded"})
    if decoded:
        out["decoded_encodings"] = decoded
    if body_a is None or body_b is None:
        if not any("binary" in n for n in (note_a, note_b)):
            limitations.append("a response body was not recorded")
    elif not (full_a and full_b):
        if not any("cut at the size cap" in n for n in (note_a, note_b)):
            limitations.append("a response body is a truncated preview; body equality not reported")
    else:
        json_a, json_b = _json(body_a), _json(body_b)
        if json_a is not None and json_b is not None:
            out["body_equal"] = json.dumps(json_a, sort_keys=True) == json.dumps(json_b, sort_keys=True)
            if isinstance(json_a, dict) and isinstance(json_b, dict):
                changed = sorted(k for k in set(json_a) | set(json_b) if json_a.get(k) != json_b.get(k))
                out["changed_json_fields"] = [str(k)[:64] for k in changed[:MAX_FIELDS]]
                out["fields_truncated"] = len(changed) > MAX_FIELDS
        else:
            out["body_equal"] = body_a == body_b
    for side, resp in (("a", resp_a), ("b", resp_b)):
        status = resp.get("status")
        if status in (401, 403, 419, 440):
            limitations.append(f"evidence_{side} returned {status}: its session may have expired")
    out["limitations"] = limitations
    out["note"] = ("A comparison, not a verdict. Equal 200 responses do not prove unauthorized "
                   "access; show ownership and expected permissions separately.")
    return out


def diff_identity(store: Any, evidence_a: str, evidence_b: str) -> Dict[str, Any]:
    """Look both ids up in the session evidence store (no traffic) and compare."""
    record_a = store._get_record(str(evidence_a or "").strip())
    record_b = store._get_record(str(evidence_b or "").strip())
    missing = [name for name, rec in (("evidence_a", record_a), ("evidence_b", record_b)) if rec is None]
    if missing:
        return {"ok": False, "error": f"unknown or expired evidence: {', '.join(missing)}"}
    if str(evidence_a).strip() == str(evidence_b).strip():
        return {"ok": False, "error": "evidence_a and evidence_b are the same exchange"}
    return {"ok": True, "evidence_a": evidence_a, "evidence_b": evidence_b,
            **diff_records(record_a, record_b)}


__all__ = ["diff_identity", "diff_records"]
