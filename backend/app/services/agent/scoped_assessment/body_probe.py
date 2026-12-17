"""Operator-authorized POST replay from browser evidence.

A two-request difference is a lead; a repeated SQL error recipe can produce a
candidate that still requires an independent verifier before publication.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import re
import secrets
from urllib.error import HTTPError
from urllib.parse import unquote_plus, urlsplit
from urllib.request import Request, build_opener

from app.services.agent.assessment_proxy import (
    assessment_governed_opener,
    assessment_urllib_handlers,
)

from .browser import assert_in_scope, origin
from .browser_traffic import MAX_BODY_BYTES, _replay_headers
from .http_observe import MAX_BODY, _NoRedirect, _cookie_header, _sql_error_family


MAX_REPLAY_BODY = min(MAX_BODY_BYTES, 64 * 1024)
VOLATILE_POST_FIELDS = frozenset({
    "csrf", "_csrf", "csrf_token", "_csrf_token", "csrftoken",
    "csrfmiddlewaretoken", "xsrf_token", "_xsrf", "authenticity_token",
    "request_id", "request_nonce", "timestamp",
})
_SAFE_SQL_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,39}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
SQL_ERROR_CHECK_ORDER = (
    "baseline_first", "quote_first", "escaped_quote", "quote_second", "baseline_last",
)
SQL_BOOLEAN_CHECK_ORDER = (
    "baseline_first", "true_first", "false_first", "true_second", "false_second", "baseline_last",
)


def safe_replay_headers(private_exchange: bytes) -> dict[str, str]:
    """Revalidate the private capture's small non-credential header allowlist."""
    try:
        captured = json.loads(private_exchange)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("Invalid captured exchange") from exc
    headers = captured.get("replay_headers") if isinstance(captured, dict) else None
    url = captured.get("url") if isinstance(captured, dict) else None
    return _replay_headers(headers if isinstance(headers, dict) else None,
                           expected_origin=origin(url) if isinstance(url, str) else "")


def _reject_json_constant(_value: str) -> None:
    raise ValueError("Invalid JSON number")


_KEEP = object()


def _mutate_json(data: bytes, pointer: str, payload: str = "'", *, replace: bool = False,
                 value_override: object = _KEEP) -> bytes:
    if not pointer.startswith("/") or len(pointer) > 300:
        raise ValueError("A bounded JSON pointer is required")
    try:
        document = json.loads(data, object_pairs_hook=_unique_json_object,
                              parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError("Captured JSON body is invalid") from exc
    current = document
    tokens = pointer.split("/")[1:]
    for token in tokens[:-1]:
        if re.search(r"~(?![01])", token):
            raise ValueError("Invalid JSON pointer escape")
        key = token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and key in current:
            current = current[key]
        elif isinstance(current, list) and (key == "*" and len(current) == 1 or key.isdecimal() and int(key) < len(current)):
            current = current[0 if key == "*" else int(key)]
        else:
            raise ValueError("JSON pointer does not identify an observed field")
    token = tokens[-1]
    if re.search(r"~(?![01])", token):
        raise ValueError("Invalid JSON pointer escape")
    key = token.replace("~1", "/").replace("~0", "~")
    if isinstance(current, dict) and key in current:
        value = current[key]
        setter = lambda changed: current.__setitem__(key, changed)
    elif isinstance(current, list) and (key == "*" and len(current) == 1 or key.isdecimal() and int(key) < len(current)):
        index = 0 if key == "*" else int(key)
        value = current[index]
        setter = lambda changed: current.__setitem__(index, changed)
    else:
        raise ValueError("JSON pointer does not identify an observed field")
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError("Body probe requires a string or numeric field")
    if value_override is not _KEEP:
        setter(value_override)
    else:
        setter(payload if replace else str(value) + payload)
    changed = json.dumps(document, ensure_ascii=False, separators=(",", ":"),
                         allow_nan=False).encode()
    if len(changed) > MAX_REPLAY_BODY:
        raise ValueError("Mutated body exceeds replay limit")
    return changed


def _mutate_form(data: bytes, parameter: str, payload: str = "'", *, replace: bool = False) -> bytes:
    try:
        raw = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("Captured form body is not ASCII encoded") from exc
    if not 0 < len(parameter) <= 80 or len(raw) > MAX_REPLAY_BODY:
        raise ValueError("A bounded form field is required")
    fields = raw.split("&")
    if len(fields) > 40:
        raise ValueError("Captured form has too many fields")
    matches = [index for index, field in enumerate(fields)
               if field and unquote_plus(field.split("=", 1)[0]) == parameter]
    if len(matches) != 1:
        raise ValueError("Form field must occur exactly once")
    index = matches[0]
    name, separator, value = fields[index].partition("=")
    from urllib.parse import quote

    if replace:
        fields[index] = name + "=" + quote(payload, safe="")
    else:
        fields[index] = name + "=" + value + quote(payload, safe="") if separator else name + "=" + quote(payload, safe="")
    changed = "&".join(fields).encode("ascii")
    if len(changed) > MAX_REPLAY_BODY:
        raise ValueError("Mutated body exceeds replay limit")
    return changed


def _volatile_value(value: object) -> bool:
    return (type(value) in {str, int} and 0 < len(str(value)) <= 128
            and not any(char in str(value) for char in "\r\n\x00"))


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key in browser POST")
        result[key] = value
    return result


def _json_pointer_value(document: object, pointer: str) -> object:
    if not pointer.startswith("/") or len(pointer) > 300:
        raise ValueError("A bounded JSON pointer is required")
    current = document
    for raw in pointer.split("/")[1:]:
        if re.search(r"~(?![01])", raw):
            raise ValueError("Invalid JSON pointer escape")
        key = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and key in current:
            current = current[key]
        elif isinstance(current, list) and (
            key == "*" and len(current) == 1 or key.isdecimal() and int(key) < len(current)
        ):
            current = current[0 if key == "*" else int(key)]
        else:
            raise ValueError("JSON pointer does not identify an observed field")
    return current


def match_browser_post_body(
    baseline: bytes, live: bytes | None, *, mime: str, parameter: str, payload: str,
    require_nonce: bool = True,
) -> tuple[bytes, str, list[str]] | None:
    """Mutate the live POST only when its captured input and stable fields agree.

    A short named token may rotate between capture and replay. Other value or
    field changes are a different request and are not sent by the browser.
    """
    if (not isinstance(live, bytes) or not live or len(live) > MAX_REPLAY_BODY
            or not baseline or len(baseline) > MAX_REPLAY_BODY
            or not isinstance(mime, str)
            or not isinstance(payload, str) or not 0 <= len(payload) <= 300
            or (require_nonce and not payload)
            or b"__PROWL_NONCE__" in live):
        return None
    json_body = mime == "application/json" or mime.endswith("+json")
    if not json_body and mime != "application/x-www-form-urlencoded":
        return None
    if live == baseline:
        try:
            changed = (live if not payload else
                       _mutate_json(live, parameter, payload) if json_body
                       else _mutate_form(live, parameter, payload))
        except (ValueError, TypeError, RecursionError):
            return None
        return (changed, "exact", []) if not require_nonce or changed.count(b"__PROWL_NONCE__") == 1 else None

    changed_fields: list[str] = []
    if json_body:
        try:
            def parse(data: bytes) -> object:
                return json.loads(data, object_pairs_hook=_unique_json_object,
                                  parse_constant=_reject_json_constant)

            original, current = parse(baseline), parse(live)
            selected_before = _json_pointer_value(original, parameter)
            selected_now = _json_pointer_value(current, parameter)
            if (type(selected_before) is not type(selected_now)
                    or selected_before != selected_now):
                return None
            nodes = 0

            def same_shape(before: object, now: object, depth: int = 0) -> bool:
                nonlocal nodes
                nodes += 1
                if depth > 8 or nodes > 200 or type(before) is not type(now):
                    return False
                if isinstance(before, dict):
                    if len(before) > 40 or before.keys() != now.keys():
                        return False
                    for key, value in before.items():
                        live_value = now[key]
                        if value != live_value and key.lower().replace("-", "_") in VOLATILE_POST_FIELDS:
                            if (not _volatile_value(value) or not _volatile_value(live_value)
                                    or type(value) is not type(live_value)
                                    or key in changed_fields
                                    or len(changed_fields) >= 3):
                                return False
                            changed_fields.append(key)
                        elif not same_shape(value, live_value, depth + 1):
                            return False
                    return True
                if isinstance(before, list):
                    return len(before) <= 40 and len(before) == len(now) and all(
                        same_shape(a, b, depth + 1) for a, b in zip(before, now)
                    )
                return before == now

            if not same_shape(original, current) or not changed_fields:
                return None
            changed = live if not payload else _mutate_json(live, parameter, payload)
        except (UnicodeDecodeError, TypeError, ValueError, RecursionError):
            return None
    else:
        try:
            def fields(data: bytes) -> list[tuple[str, str, str]]:
                raw = data.decode("ascii").split("&")
                if len(raw) > 40 or any("=" not in field for field in raw):
                    raise ValueError("Ambiguous form body")
                parts = [(name, unquote_plus(name), value)
                         for name, value in (field.split("=", 1) for field in raw)]
                if len({name for _, name, _ in parts}) != len(parts):
                    raise ValueError("Duplicate form field")
                return parts

            original, current = fields(baseline), fields(live)
            if (len(original) != len(current)
                    or sum(name == parameter for _, name, _ in original) != 1):
                return None
            for (raw_name, name, value), (live_raw_name, live_name, live_value) in zip(original, current):
                if raw_name != live_raw_name or name != live_name:
                    return None
                if value == live_value:
                    continue
                if (name == parameter or name.lower().replace("-", "_") not in VOLATILE_POST_FIELDS
                        or not _volatile_value(unquote_plus(value))
                        or not _volatile_value(unquote_plus(live_value))
                        or len(changed_fields) >= 3):
                    return None
                changed_fields.append(name)
            if not changed_fields:
                return None
            changed = live if not payload else _mutate_form(live, parameter, payload)
        except (UnicodeDecodeError, ValueError):
            return None
    return (changed, "volatile_fields", sorted(changed_fields)) if not require_nonce or changed.count(b"__PROWL_NONCE__") == 1 else None


def captured_volatile_post_fields(body: bytes, mime: str) -> list[str]:
    """Identify token-like fields that make a stale direct replay unreliable."""
    try:
        if mime == "application/x-www-form-urlencoded":
            names = [unquote_plus(field.split("=", 1)[0]) for field in body.decode("ascii").split("&")]
        elif mime == "application/json" or mime.endswith("+json"):
            document = json.loads(body, object_pairs_hook=_unique_json_object,
                                  parse_constant=_reject_json_constant)
            names = []

            def visit(value: object, depth: int = 0) -> None:
                if depth > 8 or len(names) > 200:
                    return
                if isinstance(value, dict):
                    for key, child in value.items():
                        names.append(key)
                        visit(child, depth + 1)
                elif isinstance(value, list):
                    for child in value[:40]:
                        visit(child, depth + 1)

            visit(document)
        else:
            return []
    except (UnicodeDecodeError, ValueError, RecursionError):
        return []
    return sorted({name for name in names
                   if name.lower().replace("-", "_") in VOLATILE_POST_FIELDS})


def plan_observed_body(private_exchange: bytes, *, parameter: str,
                       allowed_origins: list[str], payload: str = "'",
                       replace: bool = False) -> tuple[str, str, bytes, bytes]:
    """Validate a captured POST and change one JSON or form field."""
    try:
        captured = json.loads(private_exchange)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("Invalid captured exchange") from exc
    if not isinstance(captured, dict) or captured.get("method") != "POST" or captured.get("resource_type") not in ("xhr", "fetch"):
        raise ValueError("Body probe requires a browser-observed POST XHR/fetch exchange")
    if captured.get("graphql_operation_type") not in (None, "", "query"):
        raise ValueError("GraphQL mutation or subscription needs a disposable workflow proof")
    url = captured.get("url")
    if not isinstance(url, str) or not isinstance(parameter, str):
        raise ValueError("Observed URL and parameter name are required")
    assert_in_scope(url, allowed_origins)
    parts = urlsplit(url)
    if parts.query or parts.fragment:
        raise ValueError("Body replay does not accept query or fragment values")
    mime = captured.get("request_content_type")
    json_body = mime == "application/json" or (isinstance(mime, str) and mime.endswith("+json"))
    if not json_body and mime != "application/x-www-form-urlencoded":
        raise ValueError("Body replay requires captured JSON or form content type")
    try:
        body = base64.b64decode(captured.get("request_body_base64", ""), validate=True)
    except (binascii.Error, TypeError, ValueError) as exc:
        raise ValueError("Invalid captured request body") from exc
    if not body or len(body) > MAX_REPLAY_BODY:
        raise ValueError("Captured body is empty or exceeds replay limit")
    if not isinstance(payload, str) or not 0 < len(payload) <= 300:
        raise ValueError("A bounded body probe payload is required")
    changed = (_mutate_json(body, parameter, payload, replace=replace)
               if json_body else _mutate_form(body, parameter, payload, replace=replace))
    return url, mime, body, changed


def plan_json_value_body(private_exchange: bytes, *, parameter: str,
                         allowed_origins: list[str], value: object) -> tuple[str, str, bytes]:
    """Set one observed JSON field to a fixed (possibly non-string) value."""
    url, mime, body, _changed = plan_observed_body(
        private_exchange, parameter=parameter, allowed_origins=allowed_origins, payload="x",
    )
    if mime != "application/json" and not mime.endswith("+json"):
        raise ValueError("Typed JSON values require a captured JSON body")
    return url, mime, _mutate_json(body, parameter, value_override=value)


def plan_form_operator_body(private_exchange: bytes, *, parameter: str,
                            allowed_origins: list[str], operator: str,
                            value: str) -> tuple[str, str, bytes]:
    """Rename one observed form field to ``name[$op]`` (qs/PHP bracket syntax)."""
    from urllib.parse import quote

    url, mime, body, _changed = plan_observed_body(
        private_exchange, parameter=parameter, allowed_origins=allowed_origins, payload="x",
    )
    if mime != "application/x-www-form-urlencoded":
        raise ValueError("Operator field names require a captured form body")
    if operator not in {"", "$ne", "$eq"}:
        raise ValueError("Unsupported operator")
    fields = body.decode("ascii").split("&")
    matches = [i for i, f in enumerate(fields) if f and unquote_plus(f.split("=", 1)[0]) == parameter]
    if len(matches) != 1:
        raise ValueError("Form field must occur exactly once")
    name = parameter + (f"[{operator}]" if operator else "")
    fields[matches[0]] = quote(name, safe="") + "=" + quote(value, safe="")
    changed = "&".join(fields).encode("ascii")
    if len(changed) > MAX_REPLAY_BODY:
        raise ValueError("Mutated body exceeds replay limit")
    return url, mime, changed


def plan_sql_error_body(private_exchange: bytes, *, parameter: str,
                        allowed_origins: list[str]) -> tuple[str, str, bytes, bytes, bytes]:
    """Plan a bounded error proof from one ordinary captured form or JSON value."""
    url, mime, body, quote_body = plan_observed_body(
        private_exchange, parameter=parameter, allowed_origins=allowed_origins,
    )
    if mime == "application/x-www-form-urlencoded":
        raw = body.decode("ascii")
        matches = [field.partition("=")[2] for field in raw.split("&")
                   if unquote_plus(field.partition("=")[0]) == parameter]
        value = unquote_plus(matches[0]) if len(matches) == 1 else None
    else:
        if not parameter.startswith("/"):
            raise ValueError("JSON SQL error proof requires an observed JSON pointer")
        value = json.loads(body)
        for token in parameter.split("/")[1:]:
            key = token.replace("~1", "/").replace("~0", "~")
            if isinstance(value, dict) and key in value:
                value = value[key]
            elif isinstance(value, list) and (
                key == "*" and len(value) == 1 or key.isdecimal() and int(key) < len(value)
            ):
                value = value[0 if key == "*" else int(key)]
            else:
                raise ValueError("JSON pointer does not identify an observed field")
    if not isinstance(value, str) or not _SAFE_SQL_VALUE.fullmatch(value):
        raise ValueError("POST SQL error proof requires an ordinary observed string value")
    _, _, _, escaped_body = plan_observed_body(
        private_exchange, parameter=parameter, allowed_origins=allowed_origins,
        payload="''",
    )
    return url, mime, body, quote_body, escaped_body


def plan_sql_error_form(private_exchange: bytes, *, parameter: str,
                        allowed_origins: list[str]) -> tuple[str, str, bytes, bytes, bytes]:
    """Compatibility entry point for form-only callers."""
    planned = plan_sql_error_body(
        private_exchange, parameter=parameter, allowed_origins=allowed_origins,
    )
    if planned[1] != "application/x-www-form-urlencoded":
        raise ValueError("POST form SQL error proof requires a captured form")
    return planned


def plan_sql_boolean_body(private_exchange: bytes, *, parameter: str,
                          allowed_origins: list[str]) -> tuple[str, str, dict[str, bytes], str]:
    """Build equal-length OR controls from one ordinary captured string field."""
    url, mime, body, _, _ = plan_sql_error_body(
        private_exchange, parameter=parameter, allowed_origins=allowed_origins,
    )
    nonce = str(secrets.randbelow(90000) + 10000)
    other = nonce[:-1] + str((int(nonce[-1]) + 1) % 10)
    variants = {"baseline_first": body, "baseline_last": body}
    for key, comparison in (("true_first", nonce), ("false_first", other)):
        suffix = f"' OR '{nonce}'='{comparison}'-- "
        _, _, _, variants[key] = plan_observed_body(
            private_exchange, parameter=parameter, allowed_origins=allowed_origins,
            payload=suffix,
        )
    variants["true_second"] = variants["true_first"]
    variants["false_second"] = variants["false_first"]
    return url, mime, variants, nonce


def _observe_post(url: str, mime: str, body: bytes,
                  allowed_origins: list[str], storage_state: dict | None,
                  reflection_text: str = "", replay_headers: dict[str, str] | None = None,
                  timeout: int = 15, capture_body: bool = False) -> dict:
    assert_in_scope(url, allowed_origins)
    headers = {"Accept": "application/json, text/html;q=0.9, */*;q=0.8", "Content-Type": mime}
    headers.update(_replay_headers(replay_headers, expected_origin=origin(url)))
    cookies = _cookie_header(storage_state, url)
    if cookies:
        headers["Cookie"] = cookies
    request = Request(url, data=body, headers=headers, method="POST")
    opener = assessment_governed_opener(
        build_opener(*assessment_urllib_handlers(), _NoRedirect()))
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as error:
        response = error
    with response:
        data = response.read(MAX_BODY + 1)
        truncated = len(data) > MAX_BODY
        data = data[:MAX_BODY]
        content_type = response.headers.get("Content-Type", "").split(";", 1)[0].lower()[:100]
        json_array_lengths: dict[str, int] = {}
        if content_type == "application/json" and not truncated:
            try:
                parsed = json.loads(data)
                if isinstance(parsed, dict):
                    json_array_lengths = {
                        key: min(len(parsed[key]), 1000)
                        for key in ("results", "items", "records", "data")
                        if isinstance(parsed.get(key), list)
                    }
            except (UnicodeDecodeError, ValueError):
                pass
        result = {
            "status": response.status,
            "content_type": content_type,
            "bytes_captured": len(data), "truncated": truncated,
            "body_sha256": hashlib.sha256(data).hexdigest(),
            "request_sha256": hashlib.sha256(body).hexdigest(),
            "json_array_lengths": json_array_lengths,
            "sql_error_family": _sql_error_family(data),
            "redirected": bool(response.headers.get("Location", "")),
            "location_sha256": hashlib.sha256(
                response.headers.get("Location", "").encode()
            ).hexdigest() if response.headers.get("Location", "") else "",
        }
        if reflection_text:
            page = data.decode("utf-8", errors="replace")
            result["raw_reflection"] = reflection_text in page
            result["html_encoded_reflection"] = html.escape(reflection_text) in page
        if capture_body:
            result["_private_body"] = data
            result["_private_request_body"] = body
            result["_private_location"] = response.headers.get("Location", "")
        return result


def probe_observed_body(url: str, mime: str, body: bytes, changed_body: bytes, *,
                        parameter: str, allowed_origins: list[str], storage_state: dict | None,
                        replay_headers: dict[str, str] | None = None) -> dict:
    baseline = _observe_post(url, mime, body, allowed_origins, storage_state, replay_headers=replay_headers)
    probe = _observe_post(url, mime, changed_body, allowed_origins, storage_state, replay_headers=replay_headers)
    parts = urlsplit(url)
    return {
        "operation": "body_probe", "target": origin(url) + (parts.path or "/"),
        "method": "POST", "parameter": parameter,
        "location": "json" if mime == "application/json" or mime.endswith("+json") else "form",
        "technique": "append_single_quote", "requests_sent": 2,
        "identity_transport": "named_identity_cookies_only",
        "replay_header_names": sorted(_replay_headers(replay_headers, expected_origin=origin(url))),
        "baseline": baseline, "probe": probe,
        "changed": baseline["status"] != probe["status"] or baseline["body_sha256"] != probe["body_sha256"],
        "sql_error_signal": bool(probe.get("sql_error_family") and not baseline.get("sql_error_family")),
        "inconclusive": any(row["truncated"] or row["redirected"] or row["status"] in (401, 403)
                            for row in (baseline, probe)),
        "finding": False,
    }


def post_sql_error_proof_valid(result: dict) -> bool:
    """Require repeated DB-specific errors with stable clean and escape controls."""
    shape = (result.get("operation"), result.get("proof_recipe"), result.get("location"))
    if (shape not in {("sqli_error_form", "post_form_error_v1", "form"),
                      ("sqli_error_json", "post_json_error_v1", "json")}
            or result.get("method") != "POST"
            or not result.get("target") or not result.get("parameter")
            or not _DIGEST.fullmatch(str(result.get("baseline_request_sha256", "")))
            or result.get("requests_sent") != len(SQL_ERROR_CHECK_ORDER)):
        return False
    checks = result.get("checks")
    if not isinstance(checks, dict) or any(not isinstance(checks.get(key), dict)
                                            for key in SQL_ERROR_CHECK_ORDER):
        return False
    rows = {key: checks[key] for key in SQL_ERROR_CHECK_ORDER}
    if any(row.get("truncated") is not False or row.get("redirected") is not False
           or not _DIGEST.fullmatch(str(row.get("body_sha256", "")))
           or not _DIGEST.fullmatch(str(row.get("request_sha256", "")))
           or not isinstance(row.get("bytes_captured"), int)
           for row in rows.values()):
        return False
    fresh = all("variant_sha256" in row for row in rows.values())
    if any("variant_sha256" in row for row in rows.values()) and not fresh:
        return False
    if fresh and any(
        row.get("body_match_mode") not in {"exact", "volatile_fields"}
        or not _DIGEST.fullmatch(str(row.get("variant_sha256", "")))
        for row in rows.values()
    ):
        return False
    request_digest = lambda row: row["variant_sha256"] if fresh else row["request_sha256"]
    baseline_digest = result["baseline_request_sha256"]
    quote_digest = request_digest(rows["quote_first"])
    escape_digest = request_digest(rows["escaped_quote"])
    if (request_digest(rows["baseline_first"]) != baseline_digest
            or request_digest(rows["baseline_last"]) != baseline_digest
            or request_digest(rows["quote_second"]) != quote_digest
            or len({baseline_digest, quote_digest, escape_digest}) != 3):
        return False
    normal = (rows["baseline_first"], rows["escaped_quote"], rows["baseline_last"])
    errors = (rows["quote_first"], rows["quote_second"])
    if any(row.get("status") != 200 or row.get("sql_error_family") for row in normal):
        return False
    family = errors[0].get("sql_error_family")
    if (family not in {"postgresql", "mysql", "sqlite", "oracle", "sqlserver"}
            or family != errors[1].get("sql_error_family")
            or errors[0].get("status") not in {200, 500, 501, 502, 503, 504}
            or errors[0].get("status") != errors[1].get("status")):
        return False
    if (not normal[0].get("content_type")
            or any(row.get("content_type") != normal[0]["content_type"] for row in normal)
            or not errors[0].get("content_type")
            or errors[0]["content_type"] != errors[1].get("content_type")):
        return False
    stable = lambda a, b: abs(a - b) <= max(64, max(a, b) // 100)
    return (stable(normal[0]["bytes_captured"], normal[2]["bytes_captured"])
            and stable(errors[0]["bytes_captured"], errors[1]["bytes_captured"]))


def post_sql_boolean_proof_valid(result: dict) -> bool:
    """Accept only a repeated expansion beyond stable baseline/false controls."""
    if (result.get("operation") != "sqli_boolean_body"
            or result.get("proof_recipe") != "post_or_boolean_v1"
            or result.get("method") != "POST"
            or result.get("location") not in {"form", "json"}
            or not result.get("target") or not result.get("parameter")
            or not re.fullmatch(r"[1-9][0-9]{4}", str(result.get("nonce", "")))
            or not _DIGEST.fullmatch(str(result.get("baseline_request_sha256", "")))
            or result.get("requests_sent") != len(SQL_BOOLEAN_CHECK_ORDER)):
        return False
    checks = result.get("checks")
    if not isinstance(checks, dict) or any(not isinstance(checks.get(key), dict)
                                            for key in SQL_BOOLEAN_CHECK_ORDER):
        return False
    rows = {key: checks[key] for key in SQL_BOOLEAN_CHECK_ORDER}
    if any(row.get("status") != 200 or row.get("truncated") is not False
           or row.get("redirected") is not False or row.get("sql_error_family")
           or not _DIGEST.fullmatch(str(row.get("body_sha256", "")))
           or not _DIGEST.fullmatch(str(row.get("request_sha256", "")))
           or not isinstance(row.get("bytes_captured"), int)
           for row in rows.values()):
        return False
    fresh = all("variant_sha256" in row for row in rows.values())
    if any("variant_sha256" in row for row in rows.values()) and not fresh:
        return False
    if fresh and any(
        row.get("body_match_mode") not in {"exact", "volatile_fields"}
        or not _DIGEST.fullmatch(str(row.get("variant_sha256", "")))
        for row in rows.values()
    ):
        return False
    request_digest = lambda row: row["variant_sha256"] if fresh else row["request_sha256"]
    baseline_digest = result["baseline_request_sha256"]
    true_digest = request_digest(rows["true_first"])
    false_digest = request_digest(rows["false_first"])
    if (request_digest(rows["baseline_first"]) != baseline_digest
            or request_digest(rows["baseline_last"]) != baseline_digest
            or request_digest(rows["true_second"]) != true_digest
            or request_digest(rows["false_second"]) != false_digest
            or len({baseline_digest, true_digest, false_digest}) != 3):
        return False
    content_type = rows["baseline_first"].get("content_type")
    if not content_type or any(row.get("content_type") != content_type for row in rows.values()):
        return False
    size = lambda key: rows[key]["bytes_captured"]
    stable = lambda a, b: abs(a - b) <= max(64, max(a, b) // 100)
    if not (stable(size("baseline_first"), size("baseline_last"))
            and stable(size("false_first"), size("false_second"))
            and stable(size("true_first"), size("true_second"))
            and stable(size("baseline_first"), size("false_first"))):
        return False
    controls = max(size("baseline_first"), size("baseline_last"),
                   size("false_first"), size("false_second"))
    true_size = min(size("true_first"), size("true_second"))
    if (true_size - controls >= max(256, controls // 10)
            and rows["true_first"]["body_sha256"] != rows["false_first"]["body_sha256"]):
        return True
    if content_type != "application/json":
        return False
    hashes = {key: row["body_sha256"] for key, row in rows.items()}
    if (hashes["baseline_first"] != hashes["baseline_last"]
            or hashes["baseline_first"] != hashes["false_first"]
            or hashes["false_first"] != hashes["false_second"]
            or hashes["true_first"] != hashes["true_second"]
            or hashes["true_first"] == hashes["baseline_first"]):
        return False
    for collection in ("results", "items", "records", "data"):
        lengths = [((rows[key].get("json_array_lengths") or {}).get(collection)
                    if isinstance(rows[key].get("json_array_lengths"), dict) else None)
                   for key in SQL_BOOLEAN_CHECK_ORDER]
        if (all(type(length) is int and 0 <= length < 1000 for length in lengths)
                and lengths[0] == lengths[2] == lengths[4] == lengths[5]
                and lengths[1] == lengths[3] and lengths[1] > lengths[0]):
            return True
    return False


def probe_sql_boolean_body(url: str, mime: str, variants: dict[str, bytes], nonce: str, *,
                           parameter: str, allowed_origins: list[str],
                           storage_state: dict | None,
                           replay_headers: dict[str, str] | None = None) -> dict:
    """Run six bounded POST controls without returning response contents."""
    checks = {}
    for key in SQL_BOOLEAN_CHECK_ORDER:
        checks[key] = _observe_post(
            url, mime, variants[key], allowed_origins, storage_state,
            replay_headers=replay_headers, timeout=8,
        )
    return build_sql_boolean_result(url, mime, variants, nonce, parameter=parameter,
                                    checks=checks, replay_headers=replay_headers)


def build_sql_boolean_result(url: str, mime: str, variants: dict[str, bytes], nonce: str, *,
                             parameter: str, checks: dict[str, dict],
                             replay_headers: dict[str, str] | None = None) -> dict:
    """Apply the same proof policy to direct and fresh browser POST receipts."""
    parts = urlsplit(url)
    result = {
        "operation": "sqli_boolean_body", "proof_recipe": "post_or_boolean_v1",
        "target": origin(url) + (parts.path or "/"), "method": "POST",
        "location": "form" if mime == "application/x-www-form-urlencoded" else "json",
        "parameter": parameter, "nonce": nonce,
        "baseline_request_sha256": hashlib.sha256(variants["baseline_first"]).hexdigest(),
        "requests_sent": len(SQL_BOOLEAN_CHECK_ORDER),
        "identity_transport": "named_identity_cookies_only",
        "replay_header_names": sorted(_replay_headers(replay_headers, expected_origin=origin(url))),
        "checks": checks, "finding": False,
    }
    result["proof_confirmed"] = post_sql_boolean_proof_valid(result)
    return result


def probe_sql_error_body(url: str, mime: str, body: bytes, quote_body: bytes,
                         escaped_body: bytes, *, parameter: str,
                         allowed_origins: list[str], storage_state: dict | None,
                         replay_headers: dict[str, str] | None = None,
                         initial: dict | None = None) -> dict:
    """Replay a captured form or JSON body with five bounded requests."""
    checks = {}
    if initial is not None:
        checks["baseline_first"] = initial["baseline"]
        checks["quote_first"] = initial["probe"]
    else:
        checks["baseline_first"] = _observe_post(
            url, mime, body, allowed_origins, storage_state, replay_headers=replay_headers,
            timeout=8,
        )
        checks["quote_first"] = _observe_post(
            url, mime, quote_body, allowed_origins, storage_state, replay_headers=replay_headers,
            timeout=8,
        )
    for key, request_body in (("escaped_quote", escaped_body),
                              ("quote_second", quote_body), ("baseline_last", body)):
        checks[key] = _observe_post(
            url, mime, request_body, allowed_origins, storage_state,
            replay_headers=replay_headers, timeout=8,
        )
    return build_sql_error_result(url, mime, body, parameter=parameter,
                                  checks=checks, replay_headers=replay_headers)


def build_sql_error_result(url: str, mime: str, body: bytes, *, parameter: str,
                           checks: dict[str, dict],
                           replay_headers: dict[str, str] | None = None) -> dict:
    """Apply the same repeated SQL error policy to browser POST receipts."""
    parts = urlsplit(url)
    is_form = mime == "application/x-www-form-urlencoded"
    result = {
        "operation": "sqli_error_form" if is_form else "sqli_error_json",
        "proof_recipe": "post_form_error_v1" if is_form else "post_json_error_v1",
        "target": origin(url) + (parts.path or "/"), "method": "POST",
        "location": "form" if is_form else "json", "parameter": parameter,
        "baseline_request_sha256": hashlib.sha256(body).hexdigest(),
        "requests_sent": len(SQL_ERROR_CHECK_ORDER),
        "identity_transport": "named_identity_cookies_only",
        "replay_header_names": sorted(_replay_headers(replay_headers, expected_origin=origin(url))),
        "checks": checks,
        "finding": False,
    }
    result["proof_confirmed"] = post_sql_error_proof_valid(result)
    return result


def probe_sql_error_form(url: str, mime: str, body: bytes, quote_body: bytes,
                         escaped_body: bytes, *, parameter: str,
                         allowed_origins: list[str], storage_state: dict | None,
                         replay_headers: dict[str, str] | None = None,
                         initial: dict | None = None) -> dict:
    """Compatibility entry point for form-only callers."""
    if mime != "application/x-www-form-urlencoded":
        raise ValueError("POST form SQL error proof requires a captured form")
    return probe_sql_error_body(
        url, mime, body, quote_body, escaped_body, parameter=parameter,
        allowed_origins=allowed_origins, storage_state=storage_state,
        replay_headers=replay_headers, initial=initial,
    )


def probe_observed_body_reflection(
    url: str, mime: str, body: bytes, changed_body: bytes, *,
    parameter: str, payload: str, allowed_origins: list[str],
    storage_state: dict | None, replay_headers: dict[str, str] | None = None,
) -> dict:
    """Check a captured POST for reflection; browser execution is still required."""
    baseline = _observe_post(url, mime, body, allowed_origins, storage_state, replay_headers=replay_headers)
    probe = _observe_post(url, mime, changed_body, allowed_origins, storage_state,
                          reflection_text=payload, replay_headers=replay_headers)
    parts = urlsplit(url)
    inconclusive = any(row["truncated"] or row["redirected"] or row["status"] in (401, 403)
                       for row in (baseline, probe))
    return {
        "operation": "body_xss_reflection", "target": origin(url) + (parts.path or "/"),
        "method": "POST", "parameter": parameter,
        "location": "json" if mime == "application/json" or mime.endswith("+json") else "form",
        "requests_sent": 2, "baseline": baseline, "probe": probe,
        "replay_header_names": sorted(_replay_headers(replay_headers, expected_origin=origin(url))),
        "reflection_detected": bool(probe.get("raw_reflection") or probe.get("html_encoded_reflection")),
        "raw_html_reflection": bool(probe.get("raw_reflection") and probe["content_type"] == "text/html"),
        "inconclusive": inconclusive,
        "proof_confirmed": False, "finding": False,
        "next_test": "Reproduce execution in the target browser context",
    }
