"""Shared plumbing for the read-only traffic analyzers (g1).

The analyzers (``traffic_surface``, ``ai_surface``, ``object_flow``,
``blind_diff``) read exchanges this session already recorded: backend
requests and sandbox-relay traffic alike, both stored as ``http_exchange``
evidence and indexed in ``traffic_index.py``. None of them sends traffic.

Scoping: the evidence store and its index are namespaced by organization and
session (``evidence_store(manager)``), so an analyzer sees only its own
run's traffic. Bounds: at most ``SCAN_LIMIT`` rows are read per call, bodies
are read up to ``BODY_CAP`` characters, and each analyzer caps its output.
Secrets: records are redacted when stored; analyzers return names, shapes,
ids and short snippets, and every snippet passes ``redact_sensitive`` again.

Actors: a recorded exchange carries an identity label (``identity``) and,
since g1, ``actor_fp``, a keyed fingerprint of the credential header values
(Authorization, Cookie, API key headers) computed before redaction. The
fingerprint key is derived from the server secret and the session namespace,
so it cannot be matched across sessions or reversed into a credential.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

SCAN_LIMIT = 2000
BODY_CAP = 128 * 1024
CRED_HEADERS = ("authorization", "cookie", "x-api-key", "api-key", "x-auth-token",
                "proxy-authorization")
ANON_ACTOR = "anonymous"

_NUM_SEG = re.compile(r"^[0-9]{1,19}$")
_UUID_SEG = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX_SEG = re.compile(r"^[0-9a-f]{16,64}$", re.I)
_MIXED_SEG = re.compile(r"^(?=.*[0-9])(?=.*[A-Za-z])[A-Za-z0-9_-]{16,80}$")


# --------------------------------------------------------------------------
# actor fingerprint (computed at record time, before redaction)
# --------------------------------------------------------------------------

def _fingerprint_key(namespace: str) -> bytes:
    try:
        from app.core.config import settings

        secret = str(getattr(settings, "SECRET_KEY", "") or "")
    except Exception:
        secret = ""
    return hashlib.sha256(f"g1-actor:{secret}:{namespace}".encode()).digest()


def actor_fingerprint(headers: Any, namespace: str = "") -> str:
    """``cred:<10 hex>`` for one distinct set of credential header values, or "".

    Values are never stored: only a keyed hash of all of them together. A
    refreshed token or a changed cookie jar is a new fingerprint, so two
    fingerprints can be the same user."""
    if not isinstance(headers, dict):
        return ""
    parts = []
    for name, value in headers.items():
        key = str(name).strip().lower()
        text = str(value or "").strip()
        if key in CRED_HEADERS and text and text.lower() not in ("[redacted]", "[secret]"):
            parts.append(f"{key}={text}")
    if not parts:
        return ""
    digest = hmac.new(_fingerprint_key(namespace), "\n".join(sorted(parts)).encode(),
                      hashlib.sha256).hexdigest()
    return "cred:" + digest[:10]


def record_actor(record: Dict[str, Any]) -> str:
    """The actor an exchange was sent as.

    A named identity label wins (``id:<label>``); otherwise the credential
    fingerprint; otherwise ``credentialed`` when credential headers were sent
    but no fingerprint was recorded (exchanges recorded before g1); otherwise
    ``anonymous``."""
    request, _response = parts_of(record)
    label = str(request.get("identity") or record.get("identity") or "").strip()
    if label and label.lower() not in ("anonymous", "anon", "none", "[redacted]"):
        return "id:" + label[:60]
    fp = str(record.get("actor_fp") or "").strip()
    if fp:
        return fp
    headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
    if any(str(k).lower() in CRED_HEADERS and str(v or "").strip() for k, v in headers.items()):
        return "credentialed"
    return ANON_ACTOR


# --------------------------------------------------------------------------
# record access
# --------------------------------------------------------------------------

def parts_of(record: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    return request, response


def lower_headers(value: Any) -> Dict[str, str]:
    if isinstance(value, dict):
        return {str(k).lower(): str(v) for k, v in value.items()}
    return {}


def header_names(value: Any) -> Dict[str, str]:
    """Lower-case name -> original name."""
    if isinstance(value, dict):
        return {str(k).lower(): str(k) for k in value}
    return {}


def response_text(response: Dict[str, Any], cap: int = BODY_CAP) -> Tuple[str, bool]:
    """(decoded response text up to ``cap``, complete?)."""
    from app.services.agent.finding_evidence import decode_stored_body

    body = response.get("body")
    complete = True
    if not isinstance(body, str) or not body:
        body = response.get("body_preview")
        length = response.get("length")
        if isinstance(body, str) and isinstance(length, int) and len(body.encode()) < length:
            complete = False
    if not isinstance(body, str) or not body:
        return "", True
    text, _note, decoded_complete = decode_stored_body(body[: cap * 4], response.get("headers"),
                                                       cap)
    if text is None:
        return "", False
    if len(text) > cap:
        return text[:cap], False
    return text, complete and decoded_complete and not response.get("truncated")


def request_text(request: Dict[str, Any], cap: int = BODY_CAP) -> str:
    body = request.get("body")
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", "replace")
    return body[:cap] if isinstance(body, str) else ""


def content_type(headers: Any) -> str:
    value = lower_headers(headers).get("content-type", "")
    return value.split(";", 1)[0].strip().lower()[:80]


def json_object(text: str) -> Optional[Any]:
    stripped = (text or "").strip()
    if len(stripped) < 2 or stripped[0] not in "{[":
        return None
    try:
        return json.loads(stripped)
    except (ValueError, RecursionError):
        return None


def template_path(path: str) -> str:
    """Path with id-like segments collapsed: ``/api/orders/{id}``."""
    out = []
    for segment in (path or "/").split("/"):
        if segment and (_NUM_SEG.match(segment) or _UUID_SEG.match(segment)
                        or _HEX_SEG.match(segment) or _MIXED_SEG.match(segment)):
            out.append("{id}")
        else:
            out.append(segment[:80])
    shaped = "/".join(out) or "/"
    return shaped[:300]


def url_path(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return "/"


def query_names(url: str) -> List[str]:
    try:
        return [k for k, _v in parse_qsl(urlsplit(url).query, keep_blank_values=True)][:64]
    except ValueError:
        return []


def body_names(request: Dict[str, Any], text: str) -> List[str]:
    """Top-level parameter names of a JSON or form request body (names only)."""
    if not text:
        return []
    data = json_object(text)
    if isinstance(data, dict):
        return [str(k)[:128] for k in list(data)[:64]]
    if isinstance(data, list) and data and isinstance(data[0], dict):
        return [str(k)[:128] for k in list(data[0])[:64]]
    ctype = content_type(request.get("headers"))
    if "json" in ctype or "xml" in ctype or "multipart" in ctype:
        return []
    if "=" not in text or len(text) > 64 * 1024:
        return []
    try:
        return [k[:128] for k, _v in parse_qsl(text, keep_blank_values=True)][:64]
    except ValueError:
        return []


def normalize_host(value: str) -> str:
    """A bare lower-case host from a host, host:port or URL; "" when invalid."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "http://" + text
    try:
        host = urlsplit(text).hostname or ""
    except ValueError:
        return ""
    host = host.lower().rstrip(".")
    if not host or len(host) > 253 or not re.fullmatch(r"[a-z0-9.:_\-\[\]]+", host):
        return ""
    return host


def iter_exchanges(store: Any, host: str = "", *, oldest_first: bool = False,
                   limit: int = SCAN_LIMIT) -> Tuple[Iterator[Tuple[Dict[str, Any], Dict[str, Any]]],
                                                     Dict[str, Any]]:
    """(iterator of (index row, record), stats) for a host and its subdomains.

    ``stats`` is filled as the iterator runs: scanned, scan_truncated,
    unreadable (rows whose record expired or could not be read)."""
    limit = max(1, min(int(limit or SCAN_LIMIT), SCAN_LIMIT))
    found = store.index().scan(host, subdomains=True, oldest_first=oldest_first, limit=limit)
    stats: Dict[str, Any] = {"scanned": 0, "scan_truncated": bool(found["truncated"]),
                             "unreadable": 0}

    def _gen():
        for row in found["rows"]:
            record = peek_record(store, row["id"])
            if record is None or record.get("kind") != "http_exchange":
                stats["unreadable"] += 1
                continue
            stats["scanned"] += 1
            yield row, record

    return _gen(), stats


def peek_record(store: Any, artifact_id: str) -> Optional[Dict[str, Any]]:
    peek = getattr(store, "peek_record", None)
    if callable(peek):
        return peek(artifact_id)
    return store._get_record(artifact_id)


def redact(text: str, limit: int = 200) -> str:
    """Short, redacted, single-line text for output."""
    from app.services.agent.content_shield import redact_sensitive

    clean = re.sub(r"[\r\n\t]+", " ", str(text or ""))[: limit * 2]
    clean, _counts = redact_sensitive(clean)
    return clean[:limit]


def sorted_capped(values: Any, cap: int) -> List[Any]:
    try:
        items = sorted(values)
    except TypeError:
        items = list(values)
    return items[:cap]


__all__ = [
    "ANON_ACTOR", "BODY_CAP", "CRED_HEADERS", "SCAN_LIMIT", "actor_fingerprint", "body_names",
    "content_type", "header_names", "iter_exchanges", "json_object", "lower_headers",
    "normalize_host", "parts_of", "peek_record", "query_names", "record_actor", "redact",
    "request_text", "response_text", "sorted_capped", "template_path", "url_path",
]
