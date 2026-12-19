"""Stubbed write-request harvest for the browser crawler (k2, gap G2).

The deep crawl used to stay read-only by never submitting anything, so the
request bodies of create/edit forms and the API calls a SPA makes once a user
is logged in never reached the operation map. Mass assignment, write-side
object authorization and stored XSS all start from those request shapes.

This module lets the crawler fill and submit forms and click write controls
while guaranteeing the target never receives the result:

* :class:`HarvestRecorder` is a Playwright route handler. It answers every
  in-scope non-safe request (anything but GET/HEAD/OPTIONS, plus GETs whose
  path looks state-changing such as ``/logout`` or ``/items/3/delete``) with
  a local, plausible stub response and records the request: method, URL,
  headers with credential values redacted, body (secret fields redacted,
  truncated) and content type. A non-safe request to another origin is
  aborted. Once the stub cap is reached, further non-safe requests are
  aborted, never sent.
* Optional *logged-in stub* mode answers auth bootstrap calls (``/me``,
  ``/session``, token refresh, permissions, menus) with a synthetic user so
  the SPA renders its authenticated views. Without a real identity in scope,
  every other in-scope API GET is also answered locally and recorded; with a
  real identity those GETs go through the normal scope route.
* Recorded requests become operations with ``source="stubbed_unsent"`` and
  ``harvested_unsent=True`` / ``evidence_eligible=False``. They never carry a
  status, capture id or response, so no proof or finding can cite them as
  target evidence; the specialist must send a real request through the scoped
  tools first.
* :func:`infer_parameters_from_error` reads validation errors from *real*
  responses ("field x is required", JSON-schema and framework error shapes)
  and names parameters the operation accepts.

Idea from ARTEX's api-recon skill (stub the bootstrap, record outbound
requests only, error-driven parameter inference). The implementation is
Prowl's own.

Gated by ``AGENT_STUBBED_HARVEST``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit

logger = logging.getLogger(__name__)

HARVEST_SOURCE = "stubbed_unsent"
STUB_MARKER_HEADER = "x-prowl-harvest-stub"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Bounds. A crawl visits at most 24 pages, so these keep a harvest small.
DEFAULT_MAX_FORMS = 12
DEFAULT_MAX_STUBS = 150
MAX_FORMS_PER_PAGE = 3
MAX_WRITE_CLICKS_PER_PAGE = 3
MAX_RECORDS_PER_PAGE = 25
MAX_RECORDS = 200
MAX_BODY_CHARS = 8192
MAX_NOTES = 20
MAX_INFERRED_PER_RESPONSE = 20
MAX_HARVEST_HYPOTHESES = 150
MAX_STORED_XSS_PARAMS = 5
MAX_FRAME_SHAPES = 40
# s5: server-sent frame shapes kept per channel and channels tracked per
# recorder; binary samples kept per channel.
MAX_SERVER_FRAME_SHAPES = 20
MAX_SERVER_CHANNELS = 10
MAX_BINARY_SAMPLES = 10

REDACTED = "[redacted]"
STUB_TOKEN = "prowl-harvest-stub-token"

# A GET to one of these path segments changes state on many apps; it is
# answered locally like a write.
_STATE_CHANGING_SEGMENT = re.compile(
    r"(?:^|[/_.-])(?:log[-_]?out|sign[-_]?out|logoff|delete|remove|destroy|"
    r"unsubscribe|deactivate|disable|revoke|cancel|confirm|approve|reject|"
    r"activate|reset|wipe|purge|archive|transfer|withdraw|pay|purchase|"
    r"checkout|vote|upvote|downvote|like|unlike|follow|unfollow|subscribe|"
    r"install|uninstall|execute|trigger|toggle|kill|restart|shutdown|"
    r"publish|unpublish|send|invite|accept|decline|close|reopen|lock|unlock|"
    r"ban|unban|block|unblock|promote|demote|impersonate)(?:$|[/_.-])",
    re.IGNORECASE,
)
_STATE_CHANGING_QUERY_KEYS = frozenset({"action", "do", "op", "cmd", "command", "method", "_method"})
_STATE_CHANGING_QUERY_VALUE = re.compile(
    r"^(?:delete|remove|destroy|update|edit|save|create|add|insert|logout|"
    r"signout|reset|approve|reject|cancel|confirm|transfer|pay|post|put|patch)$",
    re.IGNORECASE,
)

_SECRET_HEADER = re.compile(
    r"(authorization|cookie|token|secret|api[-_]?key|session|csrf|xsrf|password|"
    r"signature|x-amz-security|proxy-auth)",
    re.IGNORECASE,
)
_SECRET_FIELD = re.compile(
    r"(pass(?:word|wd|phrase)?|secret|token|api[-_]?key|otp|totp|mfa|pin$|cvv|cvc|"
    r"card[-_]?number|ccnum|ssn|private[-_]?key|credential|csrf|xsrf|authenticity)",
    re.IGNORECASE,
)

# Auth bootstrap paths a SPA reads to decide it is logged in.
_AUTH_BOOTSTRAP = re.compile(
    r"/(?:me|whoami|session|sessions/(?:current|me)|current[-_]?user|"
    r"users?/(?:me|current|self|info|profile)|account(?:/me|/info)?|profile|userinfo|"
    r"auth/(?:me|user|session|status|check|verify|refresh|token|info)|"
    r"token/(?:refresh|verify)|refresh[-_]?token|"
    r"permissions?|my[-_]?permissions|roles?|menus?|user[-_]?menus?|nav(?:igation)?|"
    r"acl|features?|feature[-_]?flags?|bootstrap|init)/?$",
    re.IGNORECASE,
)
_API_PATH = re.compile(r"(?:^|/)(?:api|graphql|rest|v\d+|rpc|ajax|backend|services?)(?:/|$)",
                       re.IGNORECASE)
_ID_NAME = re.compile(r"(?:^|_|-|\.)(?:id|uuid|guid|key)$|[a-z](?:Id|ID|Uuid|UUID)$|^(?:id|uuid|guid)$")
_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F-]{32,36})$")
_STRUCTURAL_FIELD = re.compile(
    r"^(?:page|limit|offset|size|per_page|sort|order|format|lang|locale|"
    r"_method|utf8|commit|submit|action|redirect|next|return_?to|callback)$",
    re.IGNORECASE,
)


def stubbed_harvest_enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_STUBBED_HARVEST", False))
    except Exception:
        return False


def _setting(name: str, default: int) -> int:
    try:
        from app.core.config import settings

        value = int(getattr(settings, name, default) or default)
    except Exception:
        value = default
    return max(0, value)


def _origin(url: str) -> Optional[Tuple[str, str]]:
    try:
        from app.services.agent.evidence_store import origin

        return origin(url)
    except Exception:
        return None


def is_state_changing_get(url: str) -> bool:
    parts = urlsplit(str(url or ""))
    path = parts.path or "/"
    if any(_STATE_CHANGING_SEGMENT.search(seg) for seg in path.split("/") if seg):
        return True
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if key.lower() in _STATE_CHANGING_QUERY_KEYS and _STATE_CHANGING_QUERY_VALUE.match(value.strip()):
            return True
    return False


def is_non_safe(method: str, url: str) -> bool:
    """A request the harvest must never send: a write, or a state-changing GET."""
    method = str(method or "GET").upper()
    if method not in SAFE_METHODS:
        return True
    return method == "GET" and is_state_changing_get(url)


def redact_headers(headers: Dict[str, Any] | None) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for key, value in list((headers or {}).items())[:60]:
        name = str(key).lower()[:100]
        out[name] = REDACTED if _SECRET_HEADER.search(name) else str(value)[:300]
    return out


def _redact_json(value: Any, depth: int = 0) -> Any:
    if depth > 8:
        return "..."
    if isinstance(value, dict):
        return {
            str(k)[:100]: (REDACTED if _SECRET_FIELD.search(str(k)) else _redact_json(v, depth + 1))
            for k, v in list(value.items())[:200]
        }
    if isinstance(value, list):
        return [_redact_json(v, depth + 1) for v in value[:50]]
    return value


def redact_body(body: Any, content_type: str) -> Tuple[str, bool]:
    """Request body with secret-named fields blanked, truncated; (text, truncated)."""
    if body is None:
        return "", False
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    text = str(body)
    ctype = str(content_type or "").lower()
    try:
        if "json" in ctype or text.lstrip().startswith(("{", "[")):
            text = json.dumps(_redact_json(json.loads(text)))
        elif "x-www-form-urlencoded" in ctype:
            pairs = parse_qsl(text, keep_blank_values=True)
            text = urlencode([(k, REDACTED if _SECRET_FIELD.search(k) else v) for k, v in pairs])
    except (ValueError, TypeError):
        pass
    truncated = len(text) > MAX_BODY_CHARS
    return text[:MAX_BODY_CHARS], truncated


def body_field_names(body: str, content_type: str) -> List[str]:
    ctype = str(content_type or "").lower()
    text = str(body or "")
    names: List[str] = []
    try:
        if "json" in ctype or text.lstrip().startswith("{"):
            parsed = json.loads(text) if text else {}
            if isinstance(parsed, dict):
                names = [str(k) for k in parsed]
        elif "x-www-form-urlencoded" in ctype or ("=" in text and "\n" not in text[:200]):
            names = [k for k, _ in parse_qsl(text, keep_blank_values=True)]
        elif "multipart/form-data" in ctype:
            names = re.findall(r'name="([^"\r\n]{1,80})"', text)
    except (ValueError, TypeError):
        names = []
    return list(dict.fromkeys(n[:80] for n in names if n))[:60]


SYNTHETIC_USER: Dict[str, Any] = {
    "id": 1,
    "uuid": "00000000-0000-4000-8000-000000000001",
    "username": "prowl-harvest",
    "name": "Prowl Harvest",
    "email": "prowl-harvest@example.invalid",
    "role": "admin",
    "roles": ["admin", "user"],
    "permissions": ["*"],
    "is_admin": True,
    "isAdmin": True,
    "active": True,
    "verified": True,
}


def auth_bootstrap_body(user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One synthetic body that satisfies most auth/permission/menu shapes."""
    person = dict(SYNTHETIC_USER)
    if isinstance(user, dict):
        person.update({str(k)[:60]: v for k, v in list(user.items())[:40]})
    return {
        "success": True, "ok": True, "code": 0, "status": "ok",
        "authenticated": True, "loggedIn": True, "isLoggedIn": True,
        "user": person, "data": {"user": person, **person}, **person,
        "access_token": STUB_TOKEN, "accessToken": STUB_TOKEN, "token": STUB_TOKEN,
        "refresh_token": STUB_TOKEN, "token_type": "Bearer", "expires_in": 3600,
        "menus": [], "menu": [], "features": {}, "flags": {},
    }


def write_stub_body(method: str, body: str, content_type: str) -> Dict[str, Any]:
    """Echo the submitted object back with an id, as most create/update APIs do."""
    echoed: Dict[str, Any] = {}
    try:
        parsed = json.loads(body) if body and "json" in str(content_type).lower() else None
        if isinstance(parsed, dict):
            echoed = _redact_json(parsed)
    except (ValueError, TypeError):
        echoed = {}
    if method == "DELETE":
        return {"success": True, "ok": True, "code": 0, "deleted": True}
    obj = {"id": 1, **echoed}
    return {"success": True, "ok": True, "code": 0, "id": 1, "data": obj, **obj}


GENERIC_LIST_BODY: Dict[str, Any] = {
    "success": True, "ok": True, "code": 0, "data": [], "items": [], "results": [],
    "records": [], "list": [], "rows": [], "total": 0, "count": 0, "page": 1,
}


@dataclass
class HarvestRecorder:
    """Route handler and ledger for one crawl's stubbed harvest."""

    allowed_origin: str
    stub_login: bool = False
    real_identity: bool = False
    synthetic_user: Optional[Dict[str, Any]] = None
    max_stubs: int = DEFAULT_MAX_STUBS
    max_forms: int = DEFAULT_MAX_FORMS
    page_key: Callable[[], str] = lambda: ""
    action_ref: Callable[[], str] = lambda: ""
    # m2: the browser's existing write rules. A non-safe request they allow
    # goes on unchanged; only the ones they refuse are stubbed. None (the
    # deep crawl) stubs every in-scope non-safe request.
    write_allowed: Optional[Callable[[str, str], bool]] = None
    # m2: caller-supplied user values that win over auth-gate shaping.
    explicit_user: Optional[Dict[str, Any]] = None
    active: bool = False
    records: List[Dict[str, Any]] = field(default_factory=list)
    stubs_served: int = 0
    auth_stubs: int = 0
    aborted_over_cap: int = 0
    aborted_out_of_scope: int = 0
    records_dropped: int = 0
    forms_submitted: int = 0
    write_clicks: int = 0
    frames_recorded: int = 0
    frames_mocked: int = 0
    routes_forced: int = 0
    client_routes_found: int = 0
    auth_gates: Dict[str, List[str]] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    # s5: frames the target sent on real (connected) sockets, as shapes only.
    server_frames: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    server_frames_seen: int = 0
    # s5: ``observe_only`` recorders (the scoped browser's check operations)
    # are never registered as a route: the check's own route decides, and a
    # write it refuses is recorded here (``observe_refused``) as it is aborted.
    observe_only: bool = False
    full_load_routes: int = 0
    router_routes: int = 0
    _per_page: Dict[str, int] = field(default_factory=dict)
    _frame_shapes: set = field(default_factory=set)
    _binary_records: Dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._origin = _origin(self.allowed_origin)

    # -- classification ---------------------------------------------------
    def in_scope(self, url: str) -> bool:
        return self._origin is not None and _origin(url) == self._origin

    def classify(self, method: str, url: str, resource_type: str = "") -> str:
        """Why a request is answered locally ('' when it goes to the network).

        Pure and deterministic, so the crawler's request listener and the
        route handler always agree on which requests were never sent.
        """
        if not self.active:
            return ""
        method = str(method or "GET").upper()
        if is_non_safe(method, url):
            if not self.in_scope(url):
                return "out_of_scope_write"
            if self.write_allowed is not None:
                try:
                    if self.write_allowed(method, url):
                        return ""
                except Exception:
                    pass
            return "write_method" if method not in SAFE_METHODS else "state_changing_get"
        if not self.stub_login or method != "GET" or not self.in_scope(url):
            return ""
        path = urlsplit(url).path or "/"
        if _AUTH_BOOTSTRAP.search(path):
            return "auth_bootstrap"
        if self.real_identity:
            return ""
        if str(resource_type or "") in ("xhr", "fetch"):
            from app.services.agent.static_assets import is_static_asset

            if is_static_asset(path) or (path.endswith(".json") and not _API_PATH.search(path)):
                return ""
            return "logged_in_api"
        return ""

    def intercepts(self, request) -> bool:
        if self.observe_only:
            return False  # another route decides; nothing is answered here
        try:
            return bool(self.classify(request.method, request.url,
                                      getattr(request, "resource_type", "")))
        except Exception:
            return False

    def note(self, text: str) -> None:
        if len(self.notes) < MAX_NOTES and text not in self.notes:
            self.notes.append(text)

    # -- recording --------------------------------------------------------
    def record(self, method: str, url: str, headers: Dict[str, Any] | None, body: Any,
               resource_type: str, reason: str) -> None:
        page = self.page_key() or ""
        if len(self.records) >= MAX_RECORDS:
            self.records_dropped += 1
            self.note(f"harvest record cap ({MAX_RECORDS}) reached; later requests stubbed but not recorded")
            return
        if self._per_page.get(page, 0) >= MAX_RECORDS_PER_PAGE:
            self.records_dropped += 1
            self.note(f"per-page record cap ({MAX_RECORDS_PER_PAGE}) reached on {page[:120]}")
            return
        self._per_page[page] = self._per_page.get(page, 0) + 1
        lowered = {str(k).lower(): v for k, v in (headers or {}).items()}
        content_type = str(lowered.get("content-type") or "")[:200]
        text, truncated = redact_body(body, content_type)
        parts = urlsplit(url)
        self.records.append({
            "method": str(method or "GET").upper(),
            "url": url[:2000],
            "path": (parts.path or "/")[:500],
            "headers": redact_headers(headers),
            "body": text,
            "body_truncated": truncated,
            "content_type": content_type,
            "body_fields": body_field_names(text, content_type),
            "resource_type": str(resource_type or "")[:32],
            "reason": reason,
            "page": page[:500],
            "action_ref": self.action_ref() or "",
            "sent": False,
        })

    def record_frame(self, url: str, payload: Any) -> None:
        """A client-sent WebSocket frame, mocked (never sent) and recorded once per shape.

        Text frames are parsed for an event name and field names. Binary
        frames (s5) are kept as shape only: one operation per channel, with
        up to ``MAX_BINARY_SAMPLES`` (length, opcode, short hash) samples.
        """
        self.frames_mocked += 1
        if not self.active:
            return
        if isinstance(payload, (bytes, bytearray, memoryview)):
            self._record_binary_frame(url, bytes(payload))
            return
        text = str(payload if payload is not None else "")
        shape = websocket_frame_shape(text)
        key = (str(url)[:500], shape["kind"], shape["event"], tuple(shape["fields"]))
        if key in self._frame_shapes:
            return
        if len(self._frame_shapes) >= MAX_FRAME_SHAPES:
            self.note(f"websocket frame shape cap ({MAX_FRAME_SHAPES}) reached; later frames mocked "
                      "but not recorded")
            return
        self._frame_shapes.add(key)
        before = len(self.records)
        self.record("WS", url, {"content-type": "application/json" if shape["kind"] in (
                                    "json", "socketio") else "text/plain"},
                    shape["body"], "websocket", "websocket_frame")
        if len(self.records) > before:
            self.records[-1]["ws_event"] = shape["event"]
            self.records[-1]["ws_kind"] = shape["kind"]
            self.records[-1]["ws_opcode"] = 1
            self.records[-1]["body_fields"] = list(shape["fields"])
            if shape["kind"] in ("text", "binary"):
                self.records[-1]["frame_samples"] = [frame_digest(text)]
            self.frames_recorded += 1

    def _record_binary_frame(self, url: str, data: bytes) -> None:
        channel = str(url)[:500]
        digest = frame_digest(data)
        index = self._binary_records.get(channel)
        if index is not None and index < len(self.records):
            samples = self.records[index].setdefault("frame_samples", [])
            if (len(samples) < MAX_BINARY_SAMPLES
                    and all(s.get("sha256") != digest["sha256"] for s in samples)):
                samples.append(digest)
            return
        key = (channel, "binary", "", ())
        if len(self._frame_shapes) >= MAX_FRAME_SHAPES:
            self.note(f"websocket frame shape cap ({MAX_FRAME_SHAPES}) reached; later frames mocked "
                      "but not recorded")
            return
        self._frame_shapes.add(key)
        before = len(self.records)
        self.record("WS", url, {"content-type": "application/octet-stream"},
                    "[binary frame, %d bytes]" % len(data), "websocket", "websocket_frame")
        if len(self.records) > before:
            row = self.records[-1]
            row.update({"ws_event": "binary", "ws_kind": "binary", "ws_opcode": 2,
                        "body_fields": [], "frame_samples": [digest]})
            self._binary_records[channel] = len(self.records) - 1
            self.frames_recorded += 1

    def record_server_frame(self, url: str, payload: Any) -> None:
        """A frame the target sent on a real socket: its shape, never its content (s5).

        Passive: the frame was already received, nothing is sent. JSON and
        Socket.IO frames give an event name and field names; every frame
        gives its length, opcode and a short hash. Kept as metadata on the
        channel's operation.
        """
        self.server_frames_seen += 1
        channel = str(url or "")[:500]
        if not channel:
            return
        shapes = self.server_frames.get(channel)
        if shapes is None:
            if len(self.server_frames) >= MAX_SERVER_CHANNELS:
                return
            shapes = self.server_frames[channel] = []
        shape = server_frame_shape(payload)
        key = (shape["kind"], shape["event"], tuple(shape["fields"]))
        for existing in shapes:
            if (existing["kind"], existing["event"], tuple(existing["fields"])) == key:
                existing["count"] = int(existing.get("count") or 1) + 1
                return
        if len(shapes) >= MAX_SERVER_FRAME_SHAPES:
            return
        shape["count"] = 1
        shapes.append(shape)

    def observe_refused(self, method: str, url: str, headers: Dict[str, Any] | None, body: Any,
                        resource_type: str) -> bool:
        """Record an in-scope write another route refused and aborted (s5, check operations).

        Returns True when recorded. Nothing is answered or sent here: the
        caller aborts the request as it always did.
        """
        if not self.active or not self.in_scope(url) or not is_non_safe(method, url):
            return False
        if len(self.records) >= self.max_stubs:
            self.aborted_over_cap += 1
            return False
        before = len(self.records)
        self.record(method, url, headers, body, resource_type, "refused_write")
        return len(self.records) > before

    def apply_auth_gates(self, gates: Dict[str, Any]) -> Dict[str, Any]:
        """Shape the synthetic login user from the role/permission names the bundle checks."""
        from app.services.agent.client_routes import merge_auth_gates, shape_user

        merged = merge_auth_gates(self.auth_gates or {}, gates or {})
        self.auth_gates = merged
        base = dict(SYNTHETIC_USER)
        self.synthetic_user = shape_user(base, merged, self.explicit_user)
        if any(merged.values()):
            self.note("stub login user shaped from bundle auth gates: "
                      f"{len(merged['roles'])} roles, {len(merged['permissions'])} permissions, "
                      f"{len(merged['flags'])} flags")
        return self.synthetic_user

    # -- route handler ----------------------------------------------------
    async def __call__(self, route) -> None:
        request = route.request
        try:
            reason = self.classify(request.method, request.url, request.resource_type)
        except Exception:
            # An unreadable request is never let through while harvesting.
            reason = "out_of_scope_write" if self.active else ""
        if not reason:
            await route.fallback()
            return
        if reason == "out_of_scope_write":
            self.aborted_out_of_scope += 1
            await route.abort()
            return
        if self.stubs_served >= self.max_stubs:
            self.aborted_over_cap += 1
            self.note(f"stub cap ({self.max_stubs}) reached; later non-safe requests aborted, not sent")
            await route.abort()
            return
        try:
            headers = dict(request.headers or {})
        except Exception:
            headers = {}
        try:
            body = request.post_data
        except Exception:
            body = None
        method = str(request.method or "GET").upper()
        if reason == "auth_bootstrap":
            self.auth_stubs += 1
        self.record(method, request.url, headers, body, request.resource_type, reason)
        self.stubs_served += 1
        status, resp_headers, payload = self.stub_response(
            method, request.url, str(headers.get("content-type") or ""), body,
            request.resource_type, reason)
        try:
            await route.fulfill(status=status, headers=resp_headers, body=payload)
        except Exception:
            # Never fall back to the network once a request is classified.
            try:
                await route.abort()
            except Exception:
                pass

    def stub_response(self, method: str, url: str, content_type: str, body: Any,
                      resource_type: str, reason: str) -> Tuple[int, Dict[str, str], bytes]:
        headers = {STUB_MARKER_HEADER: reason, "cache-control": "no-store"}
        if resource_type in ("document", "iframe") or (
            method == "POST" and resource_type not in ("xhr", "fetch", "beacon", "ping")
            and reason in ("write_method", "state_changing_get")
        ):
            headers["content-type"] = "text/html; charset=utf-8"
            html = ("<!doctype html><html><head><title>Saved</title></head><body>"
                    "<p>Request recorded by the crawler and not sent.</p></body></html>")
            return 200, headers, html.encode()
        headers["content-type"] = "application/json"
        if reason == "auth_bootstrap":
            payload: Any = auth_bootstrap_body(self.synthetic_user)
            status = 200
        elif reason == "logged_in_api":
            payload, status = GENERIC_LIST_BODY, 200
        else:
            text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body or "")
            payload = write_stub_body(method, text, content_type)
            status = 201 if method == "POST" else 200
        return status, headers, json.dumps(payload).encode()

    # -- output -----------------------------------------------------------
    def operations(self, identity: str = "anonymous") -> List[Dict[str, Any]]:
        from app.services.agent.runtime_mapper import merge_operations

        rows: List[Dict[str, Any]] = []
        for record in self.records:
            rows = merge_operations(rows, harvested_operations(record, identity=identity))
        if self.server_frames:
            rows = merge_operations(rows, server_frame_operations(self.server_frames,
                                                                  identity=identity))
        return rows

    def summary(self) -> Dict[str, Any]:
        return {
            "enabled": True,
            "stub_login": self.stub_login,
            "real_identity": self.real_identity,
            "requests_recorded": len(self.records),
            "stubs_served": self.stubs_served,
            "auth_stubs": self.auth_stubs,
            "forms_submitted": self.forms_submitted,
            "write_clicks": self.write_clicks,
            "aborted_over_cap": self.aborted_over_cap,
            "aborted_out_of_scope": self.aborted_out_of_scope,
            "records_dropped": self.records_dropped,
            "websocket_frames_mocked": self.frames_mocked,
            "websocket_frames_recorded": self.frames_recorded,
            "websocket_server_frames_seen": self.server_frames_seen,
            "websocket_server_channels": len(self.server_frames),
            "observe_only": self.observe_only,
            "routes_full_load": self.full_load_routes,
            "routes_via_router": self.router_routes,
            "client_routes_found": self.client_routes_found,
            "routes_forced": self.routes_forced,
            "auth_gates": {k: list(v)[:20] for k, v in (self.auth_gates or {}).items()},
            "caps": {"max_stubs": self.max_stubs, "max_forms": self.max_forms,
                     "max_records": MAX_RECORDS, "max_records_per_page": MAX_RECORDS_PER_PAGE,
                     "max_forms_per_page": MAX_FORMS_PER_PAGE},
            "notes": list(self.notes),
        }


def recorder_for_crawl(opts: Dict[str, Any], seed: str) -> Optional[HarvestRecorder]:
    """A recorder when the flag is on and the call did not opt out."""
    if not stubbed_harvest_enabled():
        return None
    if opts.get("stub_writes") is False or opts.get("stubbed_harvest") is False:
        return None
    stub_login_opt = opts.get("stub_login")
    synthetic_user = stub_login_opt.get("user") if isinstance(stub_login_opt, dict) else None
    real_identity = real_identity_from_opts(opts)
    recorder = HarvestRecorder(
        allowed_origin=str(opts.get("allowed_origin") or seed),
        stub_login=bool(stub_login_opt),
        real_identity=real_identity,
        synthetic_user=synthetic_user if isinstance(synthetic_user, dict) else None,
        explicit_user=synthetic_user if isinstance(synthetic_user, dict) else None,
        max_stubs=_setting("AGENT_STUBBED_HARVEST_MAX_STUBS", DEFAULT_MAX_STUBS),
        max_forms=_setting("AGENT_STUBBED_HARVEST_MAX_FORMS", DEFAULT_MAX_FORMS),
    )
    gates = stub_login_opt.get("auth_gates") if isinstance(stub_login_opt, dict) else None
    if recorder.stub_login and isinstance(gates, dict):
        recorder.apply_auth_gates(gates)
    return recorder


def write_rule_predicate(allowed_methods: Optional[Iterable[str]],
                         approved_post_paths: Optional[Iterable[str]] = None,
                         approved_delete_paths: Optional[Iterable[str]] = None,
                         ) -> Callable[[str, str], bool]:
    """The browser scope route's write decision, as a predicate.

    Mirrors ``assessment_sessions.configure_browser_origin``: a method in
    ``allowed_methods`` passes, POST/DELETE pass on an approved exact path.
    A state-changing GET counts as a write here: it passes only when the
    rules open writes (POST allowed for every path).
    """
    methods = {str(m).upper() for m in (allowed_methods or ())}
    post_paths = set(approved_post_paths or ())
    delete_paths = set(approved_delete_paths or ())
    writes_open = bool(methods & {"POST", "PUT", "PATCH"})

    def allowed(method: str, url: str) -> bool:
        method = str(method or "GET").upper()
        path = urlsplit(url).path or "/"
        if method in SAFE_METHODS:
            return writes_open and method in methods
        return (method in methods or (method == "POST" and path in post_paths)
                or (method == "DELETE" and path in delete_paths))

    allowed.writes_open = writes_open  # type: ignore[attr-defined]
    return allowed


def recorder_for_browser(spec: Any) -> Optional[HarvestRecorder]:
    """A recorder for an agent ``execute_browser`` call, or None (behaviour unchanged).

    Only calls that carry the run's write rules (``allowed_methods``, set by
    the tool layer for scoped runs) are harvested. A non-safe in-scope request
    those rules allow still goes out as before; one they refuse is answered
    locally and recorded instead of aborted. Unscoped runs keep writes open
    under the existing rules, so they are unchanged.
    """
    if not isinstance(spec, dict) or not stubbed_harvest_enabled():
        return None
    if spec.get("stub_writes") is False or spec.get("stubbed_harvest") is False:
        return None
    if not spec.get("allowed_origin") or not isinstance(spec.get("allowed_methods"), list):
        return None
    rule = write_rule_predicate(spec.get("allowed_methods"), spec.get("approved_post_paths"),
                                spec.get("approved_delete_paths"))
    return HarvestRecorder(
        allowed_origin=str(spec["allowed_origin"]),
        write_allowed=rule,
        max_stubs=_setting("AGENT_STUBBED_HARVEST_MAX_STUBS", DEFAULT_MAX_STUBS),
        max_forms=_setting("AGENT_STUBBED_HARVEST_MAX_FORMS", DEFAULT_MAX_FORMS),
    )


def unscoped_hold_enabled() -> bool:
    """AGENT_STUBBED_HARVEST_UNSCOPED: hold every unscoped execute_browser write."""
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_STUBBED_HARVEST_UNSCOPED", False))
    except Exception:
        return False


def _never_write(method: str, url: str) -> bool:
    return False


_never_write.writes_open = False  # type: ignore[attr-defined]


def recorder_for_unscoped_browser(spec: Any) -> Optional[HarvestRecorder]:
    """n1: a recorder that holds every write of an unscoped ``execute_browser`` call.

    Only for calls the tool layer marked ``"stub_writes": true`` (the operator
    setting or the call's own request) and that carry no ``allowed_origin``.
    The harvest origin is the first navigated URL's origin: its non-safe
    requests are answered by the stub and recorded; non-safe requests to any
    other origin are aborted. Nothing non-safe is sent. Applies whatever
    ``AGENT_STUBBED_HARVEST`` says: asking to hold writes only sends less.
    """
    if not isinstance(spec, dict) or spec.get("stub_writes") is not True:
        return None
    if spec.get("allowed_origin"):
        return None
    origin = ""
    for action in spec.get("actions") or []:
        if isinstance(action, dict) and action.get("url"):
            parts = urlsplit(str(action["url"]))
            if parts.scheme in ("http", "https") and parts.netloc:
                origin = f"{parts.scheme}://{parts.netloc}"
                break
    return HarvestRecorder(
        allowed_origin=origin,
        write_allowed=_never_write,
        max_stubs=_setting("AGENT_STUBBED_HARVEST_MAX_STUBS", DEFAULT_MAX_STUBS),
        max_forms=_setting("AGENT_STUBBED_HARVEST_MAX_FORMS", DEFAULT_MAX_FORMS),
    )


def stubbed_request_lines(records: Iterable[Dict[str, Any]], limit: int = 30) -> List[Dict[str, Any]]:
    """What the model needs to reason about stubbed requests: method, path, field names."""
    out: List[Dict[str, Any]] = []
    for record in records:
        if len(out) >= limit:
            break
        row = {"method": record.get("method"), "path": record.get("path"),
               "fields": list(record.get("body_fields") or [])[:30],
               "reason": record.get("reason"), "sent": False}
        if record.get("ws_event"):
            row["event"] = record["ws_event"]
        if record.get("frame_samples"):
            row["frames"] = [{"length": f.get("length"), "opcode": f.get("opcode"),
                              "sha256": f.get("sha256")} for f in record["frame_samples"][:5]]
        out.append(row)
    return out


def format_stubbed_section(recorder: "HarvestRecorder", *, heading: str) -> str:
    lines = [heading,
             "These requests were answered by a local stub and NEVER reached the target "
             "(the run's write rules do not allow them). They are request shapes for "
             "mass-assignment, write-authorization, stored-XSS and realtime-channel tests, "
             "not evidence: send one for real through scoped tools (with approval where "
             "needed) before any claim."]
    for row in stubbed_request_lines(recorder.records, limit=30):
        fields = ", ".join(row["fields"])[:200]
        event = f" event={row['event']}" if row.get("event") else ""
        lines.append(f"  {row['method']} {row['path']} [{row['reason']}]{event}"
                     + (f" fields: {fields}" if fields else ""))
    if len(recorder.records) > 30:
        lines.append(f"  ... {len(recorder.records) - 30} more")
    if recorder.aborted_out_of_scope or recorder.aborted_over_cap:
        lines.append(f"  aborted (never sent): off-origin {recorder.aborted_out_of_scope}, "
                     f"over cap {recorder.aborted_over_cap}")
    for channel, shapes in list(recorder.server_frames.items())[:5]:
        events = sorted({x["event"] for x in shapes if x.get("event")})[:10]
        kinds = sorted({x["kind"] for x in shapes})
        lines.append(f"  server frames on {channel[:120]}: {len(shapes)} shapes ({', '.join(kinds)})"
                     + (f" events: {', '.join(events)}" if events else ""))
    for note in recorder.notes[:5]:
        lines.append(f"  note: {note}")
    return "\n".join(lines)


def harvest_socket_route(recorder: "HarvestRecorder", allowed_origin: str, *,
                         connect_when_inactive: bool = False,
                         on_url: Optional[Callable[[str], None]] = None):
    """A ``route_web_socket`` handler that mocks in-scope sockets and records client frames.

    In-scope sockets are not connected, so Playwright treats the route as a
    mock and no frame reaches the target. Off-origin sockets are closed. With
    ``connect_when_inactive`` (the deep crawl before its login finishes) an
    in-scope socket connects normally while the recorder is inactive.
    """
    expected = _origin(allowed_origin)

    def route_socket(socket):
        url = str(getattr(socket, "url", "") or "")
        if on_url is not None:
            try:
                on_url(url)
            except Exception:
                pass
        http_url = url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
        in_scope = expected is not None and _origin(http_url) == expected
        if not in_scope:
            socket.close()
            return
        if not recorder.active and connect_when_inactive:
            socket.connect_to_server()
            return

        def on_message(message):
            try:
                recorder.record_frame(url, message)
            except Exception:
                recorder.frames_mocked += 1

        try:
            socket.on_message(on_message)
        except Exception:
            pass
    return route_socket


_SOCKETIO_FRAME = re.compile(r"^(\d{1,3})(?:/[\w/.-]{0,80},)?(\d+)?(\[.*\]|\{.*\})?$", re.DOTALL)
_EVENT_KEYS = ("type", "event", "action", "op", "cmd", "command", "method", "kind", "topic",
               "channel", "subject")
_EVENT_NAME = re.compile(r"^[A-Za-z][\w:.\-/]{0,48}$")


def websocket_frame_shape(text: str) -> Dict[str, Any]:
    """Kind, event name, field names and a redacted body for one client frame."""
    text = str(text or "")[:MAX_BODY_CHARS * 2]
    parsed: Any = None
    kind = "text"
    event = ""
    raw = text.strip()
    match = _SOCKETIO_FRAME.match(raw) if raw[:1].isdigit() else None
    if match and match.group(3):
        try:
            parsed = json.loads(match.group(3))
            kind = "socketio"
        except (ValueError, TypeError):
            parsed = None
    elif raw.startswith(("{", "[")):
        try:
            parsed = json.loads(raw)
            kind = "json"
        except (ValueError, TypeError):
            parsed = None
    payload: Any = parsed
    if kind == "socketio" and isinstance(parsed, list) and parsed:
        if isinstance(parsed[0], str) and _EVENT_NAME.match(parsed[0]):
            event = parsed[0]
        payload = next((p for p in parsed[1:] if isinstance(p, dict)), {})
    fields: List[str] = []
    if isinstance(payload, dict):
        fields = [str(k)[:80] for k in list(payload)[:60]]
        if not event:
            for key in _EVENT_KEYS:
                value = payload.get(key)
                if isinstance(value, str) and _EVENT_NAME.match(value):
                    event = value
                    break
    if parsed is not None:
        body = json.dumps(_redact_json(parsed))
    else:
        body = "[non-JSON frame, %d chars]" % len(text)
        kind = "binary" if any(ord(c) < 9 for c in text[:200]) else "text"
    return {"kind": kind, "event": event, "fields": fields, "body": body[:MAX_BODY_CHARS]}


def frame_digest(payload: Any) -> Dict[str, Any]:
    """Length, opcode and a short hash of one frame; never its content (s5)."""
    if isinstance(payload, (bytes, bytearray, memoryview)):
        data, opcode = bytes(payload), 2
    else:
        data, opcode = str(payload if payload is not None else "").encode("utf-8", "replace"), 1
    return {"opcode": opcode, "length": len(data),
            "sha256": hashlib.sha256(data).hexdigest()[:12]}


def server_frame_shape(payload: Any) -> Dict[str, Any]:
    """Shape of a server-sent frame: kind, event, field names, length, opcode, hash (s5)."""
    digest = frame_digest(payload)
    if isinstance(payload, (bytes, bytearray, memoryview)):
        return {"kind": "binary", "event": "", "fields": [], **digest}
    shape = websocket_frame_shape(str(payload if payload is not None else ""))
    return {"kind": shape["kind"], "event": shape["event"],
            "fields": list(shape["fields"])[:40], **digest}


def server_frame_operations(server_frames: Dict[str, List[Dict[str, Any]]], *,
                            identity: str = "anonymous") -> List[Dict[str, Any]]:
    """The channel ``connect`` operation of each observed socket, with ``server_messages``.

    The socket really connected (server frames were received), so these
    rows are ordinary observations, not harvested ones.
    """
    from app.services.agent.runtime_mapper import normalize_request

    out: List[Dict[str, Any]] = []
    for url, shapes in list(server_frames.items())[:MAX_SERVER_CHANNELS]:
        try:
            rows = normalize_request({"url": url, "method": "GET"}, identity=identity,
                                     source="browser")
        except Exception:
            continue
        for row in rows:
            row["server_messages"] = [dict(s) for s in shapes[:MAX_SERVER_FRAME_SHAPES]]
            events = sorted({s["event"] for s in shapes if s.get("event")})
            if events:
                row["server_events"] = events[:40]
            out.append(row)
    return out


def merge_frame_metadata(row: Dict[str, Any], item: Dict[str, Any]) -> None:
    """Union ``server_messages`` / ``frame_samples`` when two operation rows merge (s5)."""
    for key, limit, ident in (("server_messages", MAX_SERVER_FRAME_SHAPES,
                               lambda s: (s.get("kind"), s.get("event"), tuple(s.get("fields") or []))),
                              ("frame_samples", MAX_BINARY_SAMPLES, lambda s: s.get("sha256"))):
        incoming = item.get(key)
        if not incoming:
            continue
        current = list(row.get(key) or [])
        seen = {ident(s) for s in current if isinstance(s, dict)}
        for sample in incoming:
            if isinstance(sample, dict) and ident(sample) not in seen and len(current) < limit:
                current.append(dict(sample))
                seen.add(ident(sample))
        row[key] = current
    if item.get("server_events"):
        row["server_events"] = sorted(set(row.get("server_events") or [])
                                      | set(item["server_events"]))[:40]


def attach_frame_observer(page_events: Any, recorder: "HarvestRecorder") -> None:
    """Record the shape of frames the target sends on real sockets (s5, passive)."""

    def on_socket(ws):
        url = str(getattr(ws, "url", "") or "")
        http_url = url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
        if not recorder.in_scope(http_url):
            return

        def on_received(payload):
            try:
                recorder.record_server_frame(url, payload)
            except Exception:
                logger.debug("server frame shape failed", exc_info=True)

        try:
            ws.on("framereceived", on_received)
        except Exception:
            pass

    try:
        page_events.on("websocket", on_socket)
    except Exception:
        pass


_SOCKET_HOLDERS: "Dict[int, Dict[str, Any]]" = {}


async def route_sockets(context: Any, handler: Optional[Callable[[Any], Any]]) -> None:
    """Install ``handler`` as the context's WebSocket route, replacing the previous one (s5).

    Playwright cannot remove a WebSocket route (``unroute_all`` only clears
    HTTP routes), so a long-lived context such as the shared browser would
    keep every earlier call's harvest socket route, recorder and origin. One
    dispatcher is registered per context; it calls the current handler, or
    connects the socket unchanged when there is none (as with no route).
    """
    key = id(context)
    holder = _SOCKET_HOLDERS.get(key)
    if holder is None or holder.get("context") is not context:
        holder = {"context": context, "handler": None}

        async def dispatch(socket):
            current = holder.get("handler")
            if current is None:
                socket.connect_to_server()
                return
            outcome = current(socket)
            if hasattr(outcome, "__await__"):
                await outcome

        await context.route_web_socket("**/*", dispatch)
        _SOCKET_HOLDERS[key] = holder
        if len(_SOCKET_HOLDERS) > 64:
            for stale in list(_SOCKET_HOLDERS)[:-64]:
                _SOCKET_HOLDERS.pop(stale, None)
    holder["handler"] = handler


def clear_socket_route(context: Any) -> None:
    """Drop the context's current socket handler (sockets connect as with no route)."""
    holder = _SOCKET_HOLDERS.get(id(context))
    if holder is not None and holder.get("context") is context:
        holder["handler"] = None


def forget_socket_route(context: Any) -> None:
    holder = _SOCKET_HOLDERS.get(id(context))
    if holder is not None and holder.get("context") is context:
        _SOCKET_HOLDERS.pop(id(context), None)


def real_identity_from_opts(opts: Dict[str, Any]) -> bool:
    """Whether a crawl or browser call carries a real identity for the target."""
    headers: set = set()
    for key in ("headers", "extra_headers"):
        value = opts.get(key)
        if isinstance(value, dict):
            headers |= {str(k).lower() for k in value}
    return bool(
        opts.get("cookies") or opts.get("storage_state") or opts.get("login")
        or opts.get("basic_auth") or headers & {"authorization", "cookie", "x-api-key"}
        or (str(opts.get("identity") or "anonymous") not in ("", "anonymous"))
    )


def apply_stub_login(recorder: "HarvestRecorder", opts: Dict[str, Any]) -> bool:
    """Turn on logged-in stub mode on ``recorder`` from a call's ``stub_login`` (s5).

    The same shaping as the deep crawl: an explicit ``user`` wins, then any
    ``auth_gates`` shape the synthetic user. Returns whether it applied.
    """
    value = opts.get("stub_login")
    if not value:
        return False
    user = value.get("user") if isinstance(value, dict) else None
    recorder.stub_login = True
    recorder.real_identity = real_identity_from_opts(opts)
    if isinstance(user, dict):
        recorder.synthetic_user = dict(user)
        recorder.explicit_user = dict(user)
    gates = value.get("auth_gates") if isinstance(value, dict) else None
    if isinstance(gates, dict):
        recorder.apply_auth_gates(gates)
    return True


def stub_login_init_script(opts: Dict[str, Any], user_override: Optional[Dict[str, Any]] = None,
                           origin: str = "") -> str:
    """An init script that seeds the stub-login keys into localStorage (unset keys only).

    With ``origin`` the keys are only written on that origin's pages.
    """
    data = json.dumps(stub_login_local_storage(opts, user_override=user_override))
    guard = (" if (location.origin !== " + json.dumps(origin) + ") return;") if origin else ""
    return ("(() => { try {" + guard + " const d = " + data + ";"
            " for (const k in d) { if (localStorage.getItem(k) === null)"
            " localStorage.setItem(k, d[k]); } } catch(e){} })()")


def stub_login_local_storage(opts: Dict[str, Any],
                             user_override: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    """Client-side keys that make a SPA believe a user is signed in.

    Only used without a real identity; every API call is then answered
    locally, so the placeholder token never reaches the target.
    ``user_override`` is the auth-gate-shaped user (m2).
    """
    value = opts.get("stub_login")
    extra = value.get("local_storage") if isinstance(value, dict) else None
    user = dict(SYNTHETIC_USER)
    if isinstance(user_override, dict):
        user.update(user_override)
    if isinstance(value, dict) and isinstance(value.get("user"), dict):
        user.update(value["user"])
    keys = {
        "token": STUB_TOKEN, "access_token": STUB_TOKEN, "accessToken": STUB_TOKEN,
        "authToken": STUB_TOKEN, "jwt": STUB_TOKEN, "id_token": STUB_TOKEN,
        "isLoggedIn": "true", "loggedIn": "true",
        "user": json.dumps(user), "currentUser": json.dumps(user), "userInfo": json.dumps(user),
    }
    if isinstance(extra, dict):
        for k, v in list(extra.items())[:30]:
            keys[str(k)[:100]] = v if isinstance(v, str) else json.dumps(v)
    return keys


# -- operations ----------------------------------------------------------

def harvested_operations(record: Dict[str, Any], *, identity: str = "anonymous") -> List[Dict[str, Any]]:
    """Operation rows for one recorded request, marked as never sent."""
    from app.services.agent.runtime_mapper import normalize_request

    request = {
        "method": record.get("method"), "url": record.get("url"),
        "headers": {"content-type": record.get("content_type") or ""},
        "body": record.get("body") or "",
    }
    if record.get("method") == "WS":
        return _websocket_message_rows(record, identity=identity)
    rows = normalize_request(request, identity=identity, source=HARVEST_SOURCE)
    for row in rows:
        row["fidelity"] = "stubbed_unsent:" + str(row.get("fidelity") or "")
        mark_harvested(row, record)
    return rows


def _websocket_message_rows(record: Dict[str, Any], *, identity: str) -> List[Dict[str, Any]]:
    """One operation per client frame shape on a realtime channel (m2)."""
    from app.services.agent.runtime_mapper import normalize_request, stable_id

    rows = normalize_request({"url": record.get("url"), "method": "WS"},
                             identity=identity, source=HARVEST_SOURCE)
    out = []
    for row in rows:
        event = str(record.get("ws_event") or record.get("ws_kind") or "message")[:60]
        fields = [str(f) for f in (record.get("body_fields") or [])][:40]
        row["operation"] = f"message:{event}"
        row["id"] = stable_id(row["url"], "WS", "websocket", row["operation"])
        row["parameters"] = sorted({"message:" + f for f in fields})
        row["request_content_type"] = str(record.get("content_type") or "")[:100]
        row["fidelity"] = "stubbed_unsent:websocket_frame"
        row["ws_event"] = event
        if record.get("ws_kind"):
            row["ws_kind"] = str(record["ws_kind"])[:20]
            row["ws_opcode"] = 2 if record["ws_kind"] == "binary" else 1
        if record.get("frame_samples"):
            row["frame_samples"] = [dict(x) for x in record["frame_samples"][:MAX_BINARY_SAMPLES]]
        mark_harvested(row, record)
        out.append(row)
    return out


def mark_harvested(row: Dict[str, Any], record: Optional[Dict[str, Any]] = None) -> None:
    row["harvested_unsent"] = True
    row["evidence_eligible"] = False
    row.pop("status", None)
    row.pop("capture_ids", None)
    if record is not None:
        row["harvest_request"] = {
            "method": record.get("method"), "url": record.get("url"),
            "headers": record.get("headers") or {}, "body": record.get("body") or "",
            "body_truncated": bool(record.get("body_truncated")),
            "content_type": record.get("content_type") or "",
            "reason": record.get("reason") or "", "page": record.get("page") or "",
            "action_ref": record.get("action_ref") or "", "sent": False,
        }


def is_harvested_unsent(op: Any) -> bool:
    """An operation known only from a request the crawler answered locally."""
    if not isinstance(op, dict):
        return False
    if op.get("status") is not None or op.get("capture_ids"):
        return False
    return bool(op.get("harvested_unsent"))


def _param_name(param: str) -> str:
    return param.split(":", 1)[1] if ":" in param else param


def harvest_test_plan(op: Dict[str, Any]) -> List[Dict[str, str]]:
    """Mass-assignment, write-authorization and stored-XSS work for one harvested write."""
    from app.services.agent.vulnerability_catalog import MASS_ASSIGNMENT_CHECK

    method = str(op.get("method") or "GET").upper()
    if method in SAFE_METHODS:
        return []
    params = [str(p) for p in (op.get("parameters") or [])]
    body_params = [p for p in params if p.startswith(("body:", "variable:", "message:"))]
    path = str(op.get("path") or "/")
    plan: List[Dict[str, str]] = []
    if str(op.get("protocol") or "") == "websocket":
        plan.append({"test_type": "websocket", "parameter": "endpoint", "kind": "ws",
                     "reason": "Realtime channel: harvested client frame (not sent). Check the "
                               "upgrade needs auth and a foreign Origin is refused, then send "
                               "this message shape for real as another identity (cross-user "
                               "subscription, message injection)."})
    if method in ("POST", "PUT", "PATCH"):
        plan.append({"test_type": "business_logic", "parameter": "endpoint", "kind": "mass",
                     "check": MASS_ASSIGNMENT_CHECK,
                     "reason": "Mass assignment: harvested write (not sent). Replay it for real "
                               "through scoped tools with extra privileged fields (role, is_admin, "
                               "owner/tenant id, price, status) and check what persists."})
    id_params = [p for p in params if _ID_NAME.search(_param_name(p))]
    id_in_path = any(_ID_SEGMENT.match(seg) for seg in path.split("/") if seg)
    if id_params or id_in_path or method in ("PUT", "PATCH", "DELETE"):
        plan.append({"test_type": "authz",
                     "parameter": id_params[0] if id_params else "endpoint", "kind": "authz",
                     "reason": "Write-side object authorization: harvested write (not sent) "
                               "names an object. As a second identity, target another "
                               "principal's object id and confirm the write is refused."})
    candidates = [p for p in body_params
                  if not _ID_NAME.search(_param_name(p))
                  and not _SECRET_FIELD.search(_param_name(p))
                  and not _STRUCTURAL_FIELD.match(_param_name(p))]
    for param in candidates[:MAX_STORED_XSS_PARAMS]:
        plan.append({"test_type": "stored_xss", "parameter": param, "kind": "sxss",
                     "reason": "Stored XSS: harvested write field (not sent). Store a unique "
                               "inert marker for real, then find where it renders."})
    return plan


_HYPOTHESIS_TEXT = {
    # s9: mass assignment (BOPLA) is the API authorization lane's work, as for
    # the write_echoes_object passive lead and the class-lab manifest.
    "mass": ("Mass assignment on {m} {p}", "api_authz",
             "The handler binds more request fields than the form sends",
             "Send the harvested body for real with privileged fields added; read the object back",
             "A privileged field the client never sends persists on the object",
             "Extra fields are ignored or rejected"),
    "authz": ("Write-side object authorization on {m} {p}", "api_authz",
              "The write checks object ownership",
              "As identity B, send the harvested write against identity A's object",
              "B changes or deletes A's object",
              "The server refuses B's write or scopes it to B's objects"),
    # v2: the channel's first checks are the handshake's (auth on upgrade,
    # foreign Origin): auth_logic, like websocket cells and cswsh.
    "ws": ("Realtime channel authorization on {p}", "auth_logic",
           "The channel checks the caller's identity and Origin for every message",
           "Open the channel without credentials and with a foreign Origin; send the harvested "
           "message shape as identity B against identity A's channel or object",
           "Unauthenticated or cross-user messages are accepted or delivered",
           "The upgrade or the message is refused for the wrong identity or Origin"),
    "sxss": ("Stored XSS through {m} {p}", "xss",
             "A field written here renders unencoded somewhere later",
             "Store a unique inert marker through the harvested write; locate every render",
             "The marker renders as markup or script in a page",
             "Every render encodes the marker"),
}


def seed_harvest_hypotheses(brain: Any) -> int:
    """Hypotheses for harvested writes so coverage cells get the right specialist."""
    from app.services.agent.engagement_brain import Hypothesis

    known = {h.id for h in brain.hypotheses}
    added = 0
    harvested = sum(1 for h in brain.hypotheses if str(h.id).startswith("harvest-"))
    for op in getattr(brain, "application_operations", None) or []:
        if not is_harvested_unsent(op):
            continue
        for item in harvest_test_plan(op):
            hid = f"harvest-{item['kind']}-{op['id']}"
            if hid in known:
                continue
            if harvested >= MAX_HARVEST_HYPOTHESES:
                return added
            title, specialist, assumption, test, passed, killed = _HYPOTHESIS_TEXT[item["kind"]]
            brain.hypotheses.append(Hypothesis(
                id=hid,
                title=title.format(m=op.get("method"), p=op.get("path")),
                assumption=assumption,
                test=test + " (the harvested request was never sent; it is a shape, not evidence)",
                pass_criteria=passed,
                kill_criteria=killed,
                specialist=specialist,
                priority="high" if item["kind"] != "sxss" else "medium",
                target=str(op.get("url") or ""),
                source="runtime",
                operation_id=str(op.get("id") or ""),
                parameter="" if item["parameter"] == "endpoint" else item["parameter"],
            ))
            known.add(hid)
            added += 1
            harvested += 1
    return added


# -- error-driven parameter inference ------------------------------------

_NAME_OK = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,63}$")
_STOPWORDS = frozenset({
    "the", "this", "that", "value", "field", "fields", "request", "body", "it", "param",
    "parameter", "property", "input", "data", "query", "path", "header", "a", "an", "one",
    "which", "each", "item", "object", "string", "number", "integer", "array", "null",
    "required", "missing", "invalid", "error", "errors", "message", "detail", "is", "must",
    "should", "not", "be", "and", "or", "of", "in", "at", "for", "to", "type", "format",
    "loc", "msg", "json", "schema", "root", "instance", "token", "user", "server",
})
_TEXT_PATTERNS = (
    re.compile(r"[\"'`]([A-Za-z_][\w.\-\[\]]{0,63})[\"'`]\s+(?:field\s+|parameter\s+|param\s+|property\s+)?"
               r"(?:is\s+)?(?:required|missing|must\s+(?:be|not|have)|is\s+invalid|cannot\s+be\s+(?:blank|empty|null))",
               re.IGNORECASE),
    re.compile(r"\b(?:field|parameter|param|property|attribute|key|argument)\s+[\"'`]?([A-Za-z_][\w.\-\[\]]{0,63})[\"'`]?\s+"
               r"(?:is\s+)?(?:required|missing|must|is\s+invalid|cannot|should|not\s+allowed|expected)",
               re.IGNORECASE),
    re.compile(r"\b(?:missing|required)\s+(?:required\s+)?(?:field|parameter|param|property|argument|key)s?\s*[:=]?\s*"
               r"[\"'`]?([A-Za-z_][\w.\-\[\]]{0,63})[\"'`]?", re.IGNORECASE),
    re.compile(r"must\s+have\s+required\s+property\s+[\"'`]([A-Za-z_][\w.\-\[\]]{0,63})[\"'`]", re.IGNORECASE),
    re.compile(r"\b([A-Za-z_][\w.\-\[\]]{0,63})\s+(?:is\s+required|is\s+missing|can't\s+be\s+blank|cannot\s+be\s+blank|"
               r"must\s+not\s+be\s+(?:blank|empty|null))", re.IGNORECASE),
    re.compile(r"\bunknown\s+(?:field|parameter|property)\s+[\"'`]?([A-Za-z_][\w.\-\[\]]{0,63})", re.IGNORECASE),
)
_FIELD_ERROR_WORDS = re.compile(
    r"(required|blank|missing|invalid|must|empty|null|not\b|valid|number|format|too\s|"
    r"exist|taken|allowed|expected)",
    re.IGNORECASE,
)
_LOCATIONS = {"body": "body", "query": "query", "path": "path", "header": "header",
              "cookie": "cookie", "form": "body", "json": "body", "params": "query"}


def _ok_name(name: Any) -> Optional[str]:
    text = str(name or "").strip().strip("/").replace("/", ".")
    if not text or not _NAME_OK.match(text) or text.lower() in _STOPWORDS:
        return None
    return text


def _walk_json_errors(value: Any, found: List[Tuple[str, str]], depth: int = 0) -> None:
    if depth > 6 or len(found) >= MAX_INFERRED_PER_RESPONSE:
        return
    if isinstance(value, list):
        for item in value[:50]:
            _walk_json_errors(item, found, depth + 1)
        return
    if not isinstance(value, dict):
        if isinstance(value, str):
            _scan_text(value, found)
        return
    # FastAPI / pydantic: {"loc": ["body", "name"], "msg": ...}
    loc = value.get("loc")
    if isinstance(loc, list) and loc:
        parts = [str(p) for p in loc if not isinstance(p, int)]
        where = _LOCATIONS.get(parts[0].lower(), "") if parts else ""
        name = _ok_name(parts[-1]) if parts else None
        if name and (where or len(parts) == 1):
            found.append((where, name))
    # express-validator ({"param"|"path": "name"}), generic {"field": "name"}
    for key in ("field", "param", "parameter", "property", "attribute", "key", "name"):
        raw = value.get(key)
        if not isinstance(raw, str):
            continue
        if key == "name" and not ("msg" in value or "message" in value):
            continue
        name = _ok_name(raw)
        if name:
            where = _LOCATIONS.get(str(value.get("location") or value.get("in") or "").lower(), "")
            found.append((where, name))
    if isinstance(value.get("path"), (list, str)) and ("message" in value or "msg" in value):
        raw_path = value["path"]
        last = raw_path[-1] if isinstance(raw_path, list) and raw_path else raw_path
        name = _ok_name(last) if not isinstance(last, int) else None
        if name:
            found.append(("", name))
    # ajv / JSON schema: params.missingProperty, instancePath
    params = value.get("params")
    if isinstance(params, dict):
        for key in ("missingProperty", "additionalProperty", "propertyName"):
            name = _ok_name(params.get(key))
            if name:
                found.append(("", name))
    instance_path = value.get("instancePath") or value.get("dataPath")
    if isinstance(instance_path, str) and instance_path.strip("/."):
        name = _ok_name(instance_path.strip("/.").split("/")[-1].split(".")[-1])
        if name:
            found.append(("", name))
    # Rails / Laravel / DRF: {"errors": {"name": ["can't be blank"]}} or {"name": ["This field is required."]}
    for key, item in list(value.items())[:80]:
        if isinstance(item, list) and item and all(isinstance(x, str) for x in item[:5]):
            if any(_FIELD_ERROR_WORDS.search(x) for x in item[:5]):
                name = _ok_name(key)
                if name and key not in ("errors", "messages", "detail", "non_field_errors"):
                    found.append(("", name))
        elif isinstance(item, (dict, list)):
            _walk_json_errors(item, found, depth + 1)
        elif isinstance(item, str) and key in ("message", "msg", "error", "detail", "description", "title"):
            _scan_text(item, found)


def _scan_text(text: str, found: List[Tuple[str, str]]) -> None:
    for pattern in _TEXT_PATTERNS:
        for match in pattern.finditer(text[:20000]):
            name = _ok_name(match.group(1))
            if name:
                found.append(("", name))
            if len(found) >= MAX_INFERRED_PER_RESPONSE:
                return


def infer_parameters_from_error(body: Any, content_type: str = "", *, method: str = "GET",
                                status: int | None = None) -> List[str]:
    """Parameters a validation error names, as ``location:name`` strings.

    Only client-error responses (4xx) are read. A name without an explicit
    location is a query parameter for GET/HEAD and a body field otherwise.
    """
    if status is not None and not (400 <= int(status) < 500):
        return []
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    text = str(body or "")[:200_000]
    if not text.strip():
        return []
    found: List[Tuple[str, str]] = []
    parsed: Any = None
    if "json" in str(content_type).lower() or text.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            parsed = None
    if parsed is not None:
        _walk_json_errors(parsed, found)
    else:
        _scan_text(re.sub(r"<[^>]{0,500}>", " ", text), found)
    default = "query" if str(method or "GET").upper() in ("GET", "HEAD") else "body"
    out: List[str] = []
    for where, name in found:
        if where in ("header", "cookie"):
            continue
        param = f"{where or default}:{name}"
        if param not in out:
            out.append(param)
        if len(out) >= MAX_INFERRED_PER_RESPONSE:
            break
    return out


def inferred_operation_rows(method: str, url: str, params: Iterable[str], *,
                            identity: str = "anonymous", source: str = "error_inference",
                            content_type: str = "") -> List[Dict[str, Any]]:
    """Operation rows that add inferred parameters to an existing operation id."""
    from app.services.agent.runtime_mapper import normalize_request

    params = sorted(set(params))
    if not params:
        return []
    rows = normalize_request({"method": method, "url": url,
                              "headers": {"content-type": content_type} if content_type else {}},
                             identity=identity, source=source)
    for row in rows:
        if row.get("protocol") != "rest":
            continue
        row["parameters"] = sorted(set(row.get("parameters") or []) | set(params))
        row["inferred_parameters"] = params
    return [r for r in rows if r.get("inferred_parameters")]


def apply_error_inference(brain: Any, method: str, url: str, status: int | None, body: Any,
                          content_type: str = "", *, identity: str = "anonymous") -> List[str]:
    """Add parameters named by a real error response to the brain's operation map."""
    from app.services.agent.runtime_mapper import merge_operations

    params = infer_parameters_from_error(body, content_type, method=method, status=status)
    rows = inferred_operation_rows(method, url, params, identity=identity)
    if rows:
        brain.application_operations = merge_operations(
            getattr(brain, "application_operations", None) or [], rows)
    return params


__all__ = [
    "HARVEST_SOURCE", "STUB_MARKER_HEADER", "HarvestRecorder", "apply_error_inference",
    "auth_bootstrap_body", "harvest_test_plan", "harvested_operations",
    "infer_parameters_from_error", "inferred_operation_rows", "is_harvested_unsent",
    "is_non_safe", "is_state_changing_get", "mark_harvested", "recorder_for_crawl",
    "redact_body", "redact_headers", "seed_harvest_hypotheses", "stub_login_local_storage",
    "stubbed_harvest_enabled", "recorder_for_browser", "write_rule_predicate",
    "stubbed_request_lines", "format_stubbed_section", "harvest_socket_route",
    "websocket_frame_shape",
]
