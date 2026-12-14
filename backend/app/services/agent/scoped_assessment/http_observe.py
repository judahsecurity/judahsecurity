"""Read-only, scoped HTTP observations for API discovery and identity comparison."""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPHandler, HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from app.services.agent.assessment_proxy import (
    assessment_governed_opener,
    assessment_urllib_handlers,
)

from .browser import assert_in_scope


MAX_BODY = 64 * 1024
STATIC_RESOURCE_TYPES = {"script", "stylesheet", "image", "font", "media"}
_SQL_ERROR_PATTERNS = (
    ("postgresql", re.compile(rb"(?:PostgreSQL.{0,100}(?:syntax error|unterminated (?:quoted )?string)|PG::SyntaxError|SQLSTATE\[42601\])", re.I)),
    ("mysql", re.compile(rb"(?:You have an error in your SQL syntax|MySQLSyntaxErrorException)", re.I)),
    ("sqlite", re.compile(rb"(?:sqlite3\.OperationalError:\s*near|SQLiteException.{0,100}syntax error|SQLite3::SQLException:\s*near)", re.I)),
    ("oracle", re.compile(rb"\bORA-(?:00923|00933|01756)\b", re.I)),
    ("sqlserver", re.compile(rb"(?:Unclosed quotation mark after the character string|SQLServerException.{0,100}syntax)", re.I)),
)


def _sql_error_family(data: bytes) -> str:
    """Return a fixed diagnostic label; never expose database error text."""
    return next((family for family, pattern in _SQL_ERROR_PATTERNS
                 if pattern.search(data)), "")


def observed_parent_directories(requests: list[dict], expected_origin: str, limit: int = 8) -> list[str]:
    """Suggest shallow, in-origin directories from resources the browser actually loaded."""
    candidates: set[str] = set()
    for row in requests:
        if row.get("method") != "GET" or row.get("resource_type") not in STATIC_RESOURCE_TYPES:
            continue
        path = row.get("path")
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or "\\" in path:
            continue
        segments = path.split("/")[1:]
        if any(part in ("", ".", "..") or "%2f" in part.lower() for part in segments[:-1]):
            continue
        for depth in range(1, min(len(segments) - 1, 4) + 1):
            candidates.add("/" + "/".join(segments[:depth]) + "/")
    return [expected_origin + path for path in sorted(candidates, key=lambda p: (p.count("/"), p))[:limit]]


def _directory_index_detected(data: bytes, content_type: str) -> bool:
    """Recognize common autoindex pages without returning HTML or filenames to the agent."""
    if content_type != "text/html":
        return False
    apache_or_nginx = re.search(rb"<title>\s*Index of /", data, re.IGNORECASE)
    python_index = re.search(rb"<title>\s*Directory listing for /", data, re.IGNORECASE)
    marker = b"?C=N;O=" in data or b"Parent Directory" in data or re.search(
        rb"<h1>\s*(?:Index of|Directory listing for) /", data, re.IGNORECASE,
    )
    return bool((apache_or_nginx or python_index) and marker)


MODEL_EXCERPT_CHARS = 6000
_TEXT_TYPES = (
    "application/json", "application/javascript", "application/x-javascript",
    "application/xml", "application/ld+json", "application/manifest+json",
    "application/rss+xml", "application/atom+xml", "application/x-yaml",
)


def model_body_excerpt(data: bytes, content_type: str) -> dict:
    """Bounded, redacted, injection-fenced text view of a response for the model.

    Recon needs to read generator tags, readme "Stable tag" lines, forms, and
    REST indexes. Secrets and personal data never reach the model in clear;
    the full body stays in the private capture for verifier replay.
    """
    ctype = (content_type or "").lower()
    if not data or not (ctype.startswith("text/") or ctype in _TEXT_TYPES or not ctype):
        return {"body_excerpt": "", "body_excerpt_truncated": False}
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        if ctype:
            text = data.decode("latin-1")
        else:
            return {"body_excerpt": "", "body_excerpt_truncated": False}
    from app.services.agent.content_shield import sanitize_for_model

    excerpt = text[:MODEL_EXCERPT_CHARS]
    safe, report = sanitize_for_model(excerpt)
    out = {"body_excerpt": safe, "body_excerpt_truncated": len(text) > MODEL_EXCERPT_CHARS}
    if report.injection or report.redactions:
        out["content_shield"] = report.to_dict()
    return out


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


class _ConnectTimer:
    """Records when the connection (TCP, proxy tunnel and TLS) is ready."""

    def __init__(self) -> None:
        self.ready_at: float | None = None


def _timed_connection(base: type, timer: _ConnectTimer) -> type:
    class TimedConnection(base):
        def connect(self):
            super().connect()
            timer.ready_at = time.perf_counter()

    return TimedConnection


def _base_connection(base: type, pinner, req) -> type:
    """``base``, or its pinned variant (g2) for a direct (unproxied) request."""
    if pinner is None:
        return base
    from app.services import pinned_transport

    if not pinned_transport.enabled() or getattr(req, "_tunnel_host", None) or req.has_proxy():
        return base
    return pinned_transport.pinned_connection_class(base, pinner)


class _TimedHTTPHandler(HTTPHandler):
    def __init__(self, timer: _ConnectTimer, pinner=None) -> None:
        super().__init__()
        self._timer = timer
        self.pinner = pinner

    def http_open(self, req):
        base = _base_connection(http.client.HTTPConnection, self.pinner, req)
        return self.do_open(_timed_connection(base, self._timer), req)


class _TimedHTTPSHandler(HTTPSHandler):
    def __init__(self, timer: _ConnectTimer, context=None, pinner=None) -> None:
        super().__init__(context=context)
        self._timer = timer
        self.pinner = pinner

    def https_open(self, req):
        base = _base_connection(http.client.HTTPSConnection, self.pinner, req)
        return self.do_open(_timed_connection(base, self._timer), req, context=self._context)


def _timed_handlers(handlers: list, timer: _ConnectTimer) -> list:
    """Swap in HTTP(S) handlers that time the connection, keeping any TLS
    context and the connect-time pin of pinned handlers."""
    pinner = next((getattr(h, "pinner", None) for h in handlers
                   if getattr(h, "pinner", None) is not None), None)
    out: list = [_TimedHTTPHandler(timer, pinner)]
    https = None
    for handler in handlers:
        if isinstance(handler, HTTPSHandler):
            https = _TimedHTTPSHandler(timer, context=handler._context, pinner=pinner)
        elif not isinstance(handler, HTTPHandler):
            out.append(handler)
    out.append(https or _TimedHTTPSHandler(timer, pinner=pinner))
    return out


def _cookie_header(storage_state: dict | None, url: str) -> str:
    """Use only cookies valid for the requested host, path, scheme, and time."""
    if not storage_state:
        return ""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    selected = []
    for cookie in storage_state.get("cookies", []):
        raw_domain = str(cookie.get("domain", "")).lower()
        domain = raw_domain.lstrip(".")
        cookie_path = str(cookie.get("path") or "/")
        name = str(cookie.get("name") or "")
        value = str(cookie.get("value") or "")
        expires = cookie.get("expires", -1)
        domain_matches = host == domain or (raw_domain.startswith(".") and host.endswith("." + domain))
        if not domain or not domain_matches:
            continue
        if not path.startswith(cookie_path.rstrip("/") + "/") and path != cookie_path.rstrip("/"):
            if cookie_path != "/":
                continue
        if cookie.get("secure") and parsed.scheme != "https":
            continue
        if isinstance(expires, (int, float)) and expires > 0 and expires < time.time():
            continue
        if not name or any(char in name + value for char in "\r\n;"):
            continue
        selected.append(f"{name}={value}")
    return "; ".join(selected)


def observe_get(url: str, allowed_origins: list[str], storage_state: dict | None = None,
                *, replay_headers: dict[str, str] | None = None,
                reflection_marker: str = "", capture_body: bool = False,
                cache: bool = False) -> dict:
    """GET one in-scope URL without redirects; return bounded response metadata.

    ``cache=True`` lets the egress governor answer from its short-TTL GET cache
    (only when the active profile enables one). Leave it off for anything a
    proof compares or times: those need a fresh response.
    """
    assert_in_scope(url, allowed_origins)
    # Callers may supply only the sanitized, non-credential headers from an
    # observed browser exchange. Credentials still come from the named identity.
    from .browser_traffic import _replay_headers
    headers = {"Accept": "application/json, text/html;q=0.9, */*;q=0.8"}
    headers.update(_replay_headers(replay_headers, expected_origin=urlsplit(url).scheme
                                   + "://" + urlsplit(url).netloc))
    cookies = _cookie_header(storage_state, url)
    if cookies:
        headers["Cookie"] = cookies
    request = Request(url, headers=headers, method="GET")
    request.egress_cache = bool(cache)
    timer = _ConnectTimer()
    opener = assessment_governed_opener(
        build_opener(*_timed_handlers(assessment_urllib_handlers(), timer), _NoRedirect()))
    # Wall-clock from a ready connection to the full (bounded) body read. It is
    # a coarse timing signal for differential time-based SQLi proofs, so the
    # TCP, proxy-tunnel and TLS setup are excluded: their jitter would otherwise
    # push fast controls over the proof's threshold. The egress governor waits
    # before the connection opens, so its queue time is excluded too.
    # perf_counter is monotonic.
    started = time.perf_counter()
    try:
        response = opener.open(request, timeout=15)
    except HTTPError as error:
        response = error
    with response:
        data = response.read(MAX_BODY + 1)
        if timer.ready_at:
            elapsed_ms = int((time.perf_counter() - timer.ready_at) * 1000)
        else:
            # No connection was timed (e.g. a cached response): fall back to the
            # full span minus any time queued in the egress governor.
            governor_wait = float(getattr(response, "egress_wait_s", 0.0) or 0.0)
            elapsed_ms = max(0, int((time.perf_counter() - started - governor_wait) * 1000))
        truncated = len(data) > MAX_BODY
        data = data[:MAX_BODY]
        content_type = response.headers.get("Content-Type", "").split(";", 1)[0].lower()[:100]
        location = response.headers.get("Location", "")
        shape: dict = {}
        json_array_lengths: dict[str, int] = {}
        if content_type == "application/json" and not truncated:
            try:
                parsed = json.loads(data)
                if isinstance(parsed, dict):
                    shape = {"type": "object", "keys": sorted(str(key)[:100] for key in parsed)[:50]}
                    json_array_lengths = {
                        key: min(len(parsed[key]), 1000)
                        for key in ("results", "items", "records", "data")
                        if isinstance(parsed.get(key), list)
                    }
                elif isinstance(parsed, list):
                    shape = {"type": "array", "items": min(len(parsed), 1000)}
            except (UnicodeDecodeError, ValueError):
                pass
        result = {
            "operation": "http_get",
            "target_template": url,
            "method": "GET",
            "status": response.status,
            "content_type": content_type,
            "bytes_captured": len(data),
            "truncated": truncated,
            "elapsed_ms": elapsed_ms,
            "body_sha256": hashlib.sha256(data).hexdigest(),
            "json_shape": shape,
            "json_array_lengths": json_array_lengths,
            "sql_error_family": _sql_error_family(data),
            "directory_index": _directory_index_detected(data, content_type),
            "redirected": bool(location),
            "location_sha256": hashlib.sha256(location.encode()).hexdigest() if location else "",
            "reflection_detected": bool(reflection_marker and
                                        reflection_marker.encode() in data),
        }
        if getattr(response, "egress_cache_hit", False):
            result["served_from_cache"] = True
        if capture_body:
            result["_private_body"] = data
            result["_private_location"] = location
        return result
