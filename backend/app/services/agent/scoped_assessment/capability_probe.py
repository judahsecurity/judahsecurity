"""Client-chosen capability key proof (stored chat transcripts and similar).

Some applications let the browser invent a short identifier (a chat session,
conversation or thread ID) and then treat that identifier as the only thing
that protects stored data: anyone who sends the same ID reads the record. When
the ID comes from a weak generator in the application's own JavaScript
(``Math.random().toString(36).substring(2, 8)`` gives about 31 bits), every
live record can be found by guessing.

This probe proves that shape without touching anyone else's data:

1. read with a fresh key the probe generated in the application's own format
   (control: nothing stored yet),
2. write one record under that key with a random marker (the test owner),
3. read the key back as a separate caller with no cookies and no state from
   the write: only the application-wide public headers the site itself ships,
4. read an unrelated fresh key (control: the endpoint is keyed, not a feed),
5. read the key without the public headers (recorded, not required).

It confirms only when the marker comes back to the separate caller, both
controls stay clean, and the key format comes from a recorded weak generator
in first-party JavaScript. It never guesses or enumerates other keys.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import secrets
import socket
import string
import time
from urllib.error import HTTPError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import Request, build_opener

from app.services.agent.assessment_proxy import (
    assessment_governed_opener,
    assessment_urllib_handlers,
)

from .browser import assert_in_scope
from .http_observe import MAX_BODY, _NoRedirect


RECIPE = "client_key_capability_v1"
OPERATION = "capability_replay"
WEAK_KEY_BITS = 64
MAX_READ_ATTEMPTS = 3
FORMATS = ("json", "form", "form_base64_json")
_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
_HEADER = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
_FORBIDDEN_HEADERS = frozenset({
    "cookie", "authorization", "proxy-authorization", "host", "content-length",
    "content-type", "transfer-encoding", "connection", "origin", "referer",
})
_DIGITS_LOWER = string.digits + string.ascii_lowercase


def key_bits(generator: dict) -> float:
    """Entropy of one key from a recorded generator, capped by Math.random's 52 bits."""
    kind = generator.get("kind")
    if kind == "radix":
        radix, length = int(generator.get("radix") or 0), int(generator.get("length") or 0)
        if not 2 <= radix <= 36 or not 1 <= length <= 64:
            return 0.0
        return round(min(length * math.log2(radix), 52.0), 1)
    if kind == "range":
        upper = int(generator.get("range") or 0)
        return round(min(math.log2(upper), 52.0), 1) if upper > 1 else 0.0
    return 0.0


def generate_key(generator: dict) -> str:
    """A fresh key in the application's own format, from a CSPRNG."""
    kind = generator.get("kind")
    if kind == "radix":
        radix, length = int(generator["radix"]), int(generator["length"])
        if not 2 <= radix <= 36 or not 1 <= length <= 64:
            raise ValueError("Unsupported key generator")
        alphabet = _DIGITS_LOWER[:radix]
        return "".join(secrets.choice(alphabet) for _ in range(length))
    if kind == "range":
        upper = int(generator["range"])
        if upper < 2 or upper > 10 ** 15:
            raise ValueError("Unsupported key generator")
        return str(secrets.randbelow(upper))
    raise ValueError("Only radix or numeric-range generators can mint a test key")


def validate_spec(spec: dict) -> dict:
    """Check the model-described request shape; values for headers come from elsewhere."""
    if not isinstance(spec, dict):
        raise ValueError("A capability replay spec object is required")
    write, read = spec.get("write"), spec.get("read")
    if not isinstance(write, dict) or not isinstance(read, dict):
        raise ValueError("Spec needs write and read objects")
    fmt = write.get("format")
    if fmt not in FORMATS:
        raise ValueError(f"write.format must be one of {', '.join(FORMATS)}")
    for name in ("key_field", "message_field"):
        if not isinstance(write.get(name), str) or not _FIELD.match(write[name]):
            raise ValueError(f"write.{name} must be a plain field name")
    if write["key_field"] == write["message_field"]:
        raise ValueError("Key and message fields must differ")
    wrapper = write.get("wrapper_field") or ""
    if fmt == "form_base64_json" and (not isinstance(wrapper, str) or not _FIELD.match(wrapper)):
        raise ValueError("form_base64_json needs wrapper_field (the form field holding base64 JSON)")
    fields = write.get("fields") or {}
    if not isinstance(fields, dict) or len(fields) > 10:
        raise ValueError("write.fields must be an object of at most 10 static fields")
    clean_fields = {}
    for name, value in fields.items():
        if (not isinstance(name, str) or not _FIELD.match(name)
                or name in (write["key_field"], write["message_field"], wrapper)
                or not isinstance(value, (str, int, float, bool))
                or len(str(value)) > 200 or any(ord(c) < 32 for c in str(value))):
            raise ValueError("Static fields must be short plain values with distinct names")
        clean_fields[name] = value
    for side, key in ((write, "url"), (read, "url")):
        url = side.get(key)
        if not isinstance(url, str) or urlsplit(url).scheme not in ("http", "https"):
            raise ValueError("write.url and read.url must be absolute http(s) URLs")
        if urlsplit(url).fragment or urlsplit(url).username:
            raise ValueError("URLs must not carry fragments or credentials")
    if urlsplit(write["url"]).query:
        raise ValueError("write.url must not carry a query string")
    key_parameter = read.get("key_parameter")
    if not isinstance(key_parameter, str) or not _FIELD.match(key_parameter):
        raise ValueError("read.key_parameter must be a plain query parameter name")
    if any(k == key_parameter for k, _ in parse_qsl(urlsplit(read["url"]).query)):
        raise ValueError("read.url must not already carry the key parameter")
    headers = spec.get("public_headers") or []
    if not isinstance(headers, list) or len(headers) > 4:
        raise ValueError("public_headers must list at most 4 headers")
    clean_headers = []
    for row in headers:
        name = row.get("name") if isinstance(row, dict) else None
        cid = row.get("candidate_id") if isinstance(row, dict) else None
        if (not isinstance(name, str) or not _HEADER.match(name)
                or name.lower() in _FORBIDDEN_HEADERS
                or not isinstance(cid, str) or not re.fullmatch(r"[0-9a-f]{24}", cid)):
            raise ValueError("Each public header needs a safe name and a JS candidate_id")
        clean_headers.append({"name": name, "candidate_id": cid})
    if len({h["name"].lower() for h in clean_headers}) != len(clean_headers):
        raise ValueError("Duplicate public header")
    generator_id = spec.get("generator_id")
    if not isinstance(generator_id, str) or not re.fullmatch(r"[0-9a-f]{24}", generator_id):
        raise ValueError("generator_id from collect_js_intelligence key_generators is required")
    return {
        "write": {"url": write["url"], "format": fmt, "wrapper_field": wrapper,
                  "key_field": write["key_field"], "message_field": write["message_field"],
                  "fields": clean_fields},
        "read": {"url": read["url"], "key_parameter": key_parameter},
        "public_headers": clean_headers,
        "generator_id": generator_id,
    }


def build_write_body(write: dict, key: str, message: str) -> tuple[str, bytes]:
    document = dict(write["fields"])
    document[write["key_field"]] = key
    document[write["message_field"]] = message
    if write["format"] == "json":
        return "application/json", json.dumps(document).encode()
    if write["format"] == "form":
        return ("application/x-www-form-urlencoded",
                urlencode({k: str(v) for k, v in document.items()}).encode())
    wrapped = base64.b64encode(json.dumps(document).encode()).decode()
    return "application/x-www-form-urlencoded", urlencode({write["wrapper_field"]: wrapped}).encode()


def read_url(read: dict, key: str) -> str:
    parts = urlsplit(read["url"])
    query = parse_qsl(parts.query, keep_blank_values=True) + [(read["key_parameter"], key)]
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(query), ""))


def _send(method: str, url: str, headers: dict[str, str], body: bytes | None,
          allowed_origins: list[str], marker: str, minted_parameter: str = "") -> dict:
    # The scope check refuses credential-looking query names (session, token).
    # The one exemption is the key this probe minted itself: it belongs to no
    # one, so the check runs on the URL without it.
    parts = urlsplit(url)
    others = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
              if k != minted_parameter]
    assert_in_scope(urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(others), "")),
                    allowed_origins)
    request = Request(url, data=body, headers=headers, method=method)
    opener = assessment_governed_opener(build_opener(*assessment_urllib_handlers(), _NoRedirect()))
    data, timed_out = b"", False
    try:
        response = opener.open(request, timeout=20)
    except HTTPError as error:
        response = error
    deadline = time.monotonic() + 45
    with response:
        try:
            # Chat answers often stream (SSE). Read until close, cap or deadline.
            while len(data) <= MAX_BODY and time.monotonic() < deadline:
                chunk = response.read(4096)
                if not chunk:
                    break
                data += chunk
        except (socket.timeout, TimeoutError):
            timed_out = True
        truncated = len(data) > MAX_BODY
        data = data[:MAX_BODY]
        return {
            "status": response.status,
            "content_type": response.headers.get("Content-Type", "").split(";", 1)[0].lower()[:100],
            "bytes_captured": len(data), "truncated": truncated, "stream_timeout": timed_out,
            "body_sha256": hashlib.sha256(data).hexdigest(),
            "marker_present": bool(marker) and marker.encode() in data,
            "write_issued_state": bool(response.headers.get("Set-Cookie")),
            "carried_client_state": "Cookie" in headers,
            "header_names": sorted(headers),
        }


def probe_capability_replay(spec: dict, *, generator: dict, public_headers: dict[str, str],
                            allowed_origins: list[str], settle_seconds: float = 5.0,
                            sleep=time.sleep) -> dict:
    """Run the five-step proof for one validated spec. No cookies are ever sent."""
    bits = key_bits(generator)
    key = generate_key(generator)
    unrelated = generate_key(generator)
    while unrelated == key:
        unrelated = generate_key(generator)
    marker = "prowlcap" + secrets.token_hex(6)
    message = f"Please reply with the single word OK. Reference {marker}."
    base = {"Accept": "application/json, text/event-stream;q=0.9, */*;q=0.8"}
    for name, value in public_headers.items():
        if any(c in str(value) for c in "\r\n\x00"):
            raise ValueError("Public header value is not a single line")
    with_public = {**base, **public_headers}
    read_with = read_url(spec["read"], key)
    checks: dict = {}
    minted = spec["read"]["key_parameter"]
    checks["control_before"] = _send("GET", read_with, with_public, None, allowed_origins, marker,
                                     minted)
    mime, body = build_write_body(spec["write"], key, message)
    checks["write"] = _send("POST", spec["write"]["url"], {**with_public, "Content-Type": mime},
                            body, allowed_origins, marker)
    attempts = []
    if 200 <= checks["write"]["status"] < 300:
        sleep(max(0.0, min(float(settle_seconds), 15.0)))
        for attempt in range(MAX_READ_ATTEMPTS):
            row = _send("GET", read_with, dict(with_public), None, allowed_origins, marker, minted)
            attempts.append(row)
            if row["marker_present"]:
                break
            sleep(2.0)
    checks["other_caller_reads"] = attempts
    checks["control_unrelated_key"] = _send("GET", read_url(spec["read"], unrelated), with_public,
                                            None, allowed_origins, marker, minted)
    checks["without_public_headers"] = _send("GET", read_with, dict(base), None,
                                             allowed_origins, marker, minted)
    result = {
        "operation": OPERATION, "proof_recipe": RECIPE,
        "target": read_url(spec["read"], "{key}"),
        "write_url": spec["write"]["url"], "read_url": spec["read"]["url"],
        "key_parameter": spec["read"]["key_parameter"],
        "write_format": spec["write"]["format"],
        "key_field": spec["write"]["key_field"], "message_field": spec["write"]["message_field"],
        "static_fields": spec["write"]["fields"], "wrapper_field": spec["write"]["wrapper_field"],
        "public_headers": spec["public_headers"],
        "generator": {k: generator.get(k) for k in (
            "id", "source", "kind", "radix", "length", "range", "prng", "expression",
            "context_terms", "storage_keys")},
        "generator_id": spec["generator_id"],
        "key_bits": bits, "key_length": len(key),
        "key_sha256": hashlib.sha256(key.encode()).hexdigest(),
        "marker_sha256": hashlib.sha256(marker.encode()).hexdigest(),
        "requests_sent": 4 + len(attempts),
        "caller_separation": "fresh_request_no_cookies_public_headers_only",
        "server_accepted_client_key": 200 <= checks["write"]["status"] < 300,
        "checks": checks,
    }
    result["proof_confirmed"] = capability_proof_valid(result)
    return result


def capability_proof_valid(result: dict) -> bool:
    if (not isinstance(result, dict) or result.get("operation") != OPERATION
            or result.get("proof_recipe") != RECIPE):
        return False
    checks = result.get("checks")
    if not isinstance(checks, dict):
        return False
    generator = result.get("generator") or {}
    if key_bits(generator) != result.get("key_bits") or not 0 < float(result.get("key_bits") or 0) < WEAK_KEY_BITS:
        return False
    if generator.get("prng") != "Math.random":
        return False
    if not re.fullmatch(r"[0-9a-f]{64}", str(result.get("key_sha256", ""))) or not re.fullmatch(
            r"[0-9a-f]{64}", str(result.get("marker_sha256", ""))):
        return False
    before, write = checks.get("control_before"), checks.get("write")
    unrelated, reads = checks.get("control_unrelated_key"), checks.get("other_caller_reads")
    if not all(isinstance(row, dict) for row in (before, write, unrelated)) or not isinstance(reads, list):
        return False
    if before.get("marker_present") is not False or unrelated.get("marker_present") is not False:
        return False
    if not 200 <= int(write.get("status") or 0) < 300:
        return False
    if not reads or len(reads) > MAX_READ_ATTEMPTS:
        return False
    hit = [row for row in reads if isinstance(row, dict) and row.get("marker_present") is True]
    if not hit or any(row.get("carried_client_state") is not False for row in reads if isinstance(row, dict)):
        return False
    return 200 <= int(hit[0].get("status") or 0) < 300


def capability_pair_valid(first: dict, second: dict) -> bool:
    """Hunter and verifier each proved it, independently, with their own key and marker."""
    if not capability_proof_valid(first) or not capability_proof_valid(second):
        return False
    same = ("write_url", "read_url", "key_parameter", "write_format", "key_field",
            "message_field", "generator_id")
    if any(first.get(name) != second.get(name) for name in same):
        return False
    return (first["key_sha256"] != second["key_sha256"]
            and first["marker_sha256"] != second["marker_sha256"])
