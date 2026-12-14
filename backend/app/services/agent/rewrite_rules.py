"""Declarative rewrite rules for assessment traffic (parity T9).

An operator writes a rule to change what the agent sends or what it sees,
for example strip ``Content-Security-Policy`` from responses for analysis, add
a header a test environment needs, or pin a query parameter. Rules run in the
assessment transport (``traffic_shaping.py``) after the scope, RoE and pilot
checks, and only for in-scope destinations.

Rule shape (validated by ``validate_rule``)::

    {"name": "...", "phase": "request" | "response", "priority": 0,
     "enabled": false,
     "match": {"host": "*.example.com", "path_regex": "^/api/",
               "methods": ["GET", "POST"], "status": ["4xx", 200]},
     "actions": [{"type": "set_header", "name": "X-Env", "value": "qa"}, ...]}

Matchers are ANDed; an absent matcher holds. ``host`` is a glob over the host
name (no port); ``path_regex`` is searched in the path; ``status`` applies to
the response phase only.

Actions:

* both phases: ``set_header`` (name, value), ``remove_header`` (name),
  ``replace_body`` (pattern, value: a regex substitution, ``\\1`` groups);
* request only: ``set_query_param`` (name, value),
  ``remove_query_param`` (name).

Order: rules run by ascending priority then id, each one seeing the previous
one's output, so the highest priority has the last word. A rule is atomic: if
any of its actions cannot apply (binary or oversized body, bad substitution)
none does. A rule never changes the method, scheme, host or port, and these
headers are never touched: Host, Content-Length, Transfer-Encoding,
Connection, Keep-Alive, TE, Trailer, Upgrade, Proxy-*. Rules fail open: a
rule that errors leaves the message as it was.

d4 depth:

* matchers ``headers`` (list of ``{"name", "regex"}`` over header values) and
  ``body_regex`` (searched in the decoded body; a rule with it needs the body);
* actions ``set_method`` (request; a rule may turn a request into GET, HEAD
  or OPTIONS but never into a different write method), ``rewrite_path``
  (request; regex substitution on the path, only for GET/HEAD/OPTIONS, and
  the result must stay in scope: ``url_guard``) and ``set_status`` (response);
* ``"sensitive": true`` on a value-carrying action: the value is stored
  encrypted and the API shows only an HMAC fingerprint;
* a per-exchange trace: for each change, the rule id, phase, the part touched
  and the SHA-256 (HMAC for sensitive values) of that part before and after;
* per-rule hit counts and the last error (``rule_stats``), flushed to the
  rule's row by ``traffic_shaping_store``.

Idea from ARTEX's capture-proxy rewrite rules (docs/traffic-rewrite-rules.md,
traffic/rewrite/trace.go); independent implementation.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
import time
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.services.agent import safe_regex

PHASES = ("request", "response")
REQUEST_ACTIONS = ("set_header", "remove_header", "replace_body", "set_query_param",
                   "remove_query_param", "set_method", "rewrite_path")
RESPONSE_ACTIONS = ("set_header", "remove_header", "replace_body", "set_status")
SENSITIVE_CAPABLE = ("set_header", "set_query_param", "replace_body")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
MAX_HEADER_MATCHERS = 5
SENSITIVE_MASK = "\u2022" * 8
MAX_ACTIONS = 20
MAX_BODY_BYTES = 1024 * 1024
MAX_VALUE = 4096
METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
PROTECTED_HEADERS = frozenset({
    "host", "content-length", "transfer-encoding", "connection", "keep-alive", "te",
    "trailer", "upgrade", "expect",
})
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
_PARAM_NAME = re.compile(r"^[^\s&=#]{1,128}$")
_STATUS = re.compile(r"^[1-5](xx|\d\d)$")


def header_protected(name: str) -> bool:
    lowered = name.strip().lower()
    return lowered in PROTECTED_HEADERS or lowered.startswith("proxy-")


def _clean_value(value: Any, what: str) -> str:
    text = "" if value is None else str(value)
    if len(text) > MAX_VALUE:
        raise ValueError(f"{what} is longer than {MAX_VALUE} characters")
    if any(ch in text for ch in "\r\n\0"):
        raise ValueError(f"{what} cannot contain a line break or NUL")
    return text


def _compile(pattern: Any, what: str):
    return safe_regex.compile_pattern(pattern, what)


def validate_match(match: Any, phase: str) -> dict:
    if match in (None, ""):
        return {}
    if not isinstance(match, dict):
        raise ValueError("match must be an object")
    unknown = set(match) - {"host", "path_regex", "methods", "status", "headers", "body_regex"}
    if unknown:
        raise ValueError(f"unknown matcher(s): {', '.join(sorted(unknown))}")
    out: dict = {}
    host = str(match.get("host") or "").strip().lower()
    if host:
        if len(host) > 255 or not re.fullmatch(r"[a-z0-9*?.\-\[\]:]+", host):
            raise ValueError("host must be a host name glob such as *.example.com")
        out["host"] = host
    if match.get("path_regex"):
        _compile(match["path_regex"], "path_regex")
        out["path_regex"] = match["path_regex"]
    methods = match.get("methods") or []
    if methods:
        if not isinstance(methods, list):
            raise ValueError("methods must be a list")
        clean = sorted({str(m).strip().upper() for m in methods})
        if any(m not in METHODS for m in clean):
            raise ValueError(f"methods must be among {', '.join(METHODS)}")
        out["methods"] = clean
    status = match.get("status") or []
    if status:
        if phase != "response":
            raise ValueError("a status matcher applies to response rules only")
        if not isinstance(status, list) or not all(_STATUS.match(str(s).lower()) for s in status):
            raise ValueError("status must be codes (404) or classes (4xx)")
        out["status"] = [str(s).lower() for s in status]
    headers = match.get("headers") or []
    if headers:
        if not isinstance(headers, list) or len(headers) > MAX_HEADER_MATCHERS:
            raise ValueError(f"headers must be a list of at most {MAX_HEADER_MATCHERS} matchers")
        clean_headers = []
        for item in headers:
            if not isinstance(item, dict):
                raise ValueError("each header matcher is {name, regex}")
            name = str(item.get("name") or "").strip()
            if not _HEADER_NAME.match(name):
                raise ValueError("header matcher name is not valid")
            regex = item.get("regex") or ""
            if regex:
                _compile(regex, "header regex")
            clean_headers.append({"name": name, "regex": regex})
        out["headers"] = clean_headers
    if match.get("body_regex"):
        _compile(match["body_regex"], "body_regex")
        out["body_regex"] = match["body_regex"]
    return out


def validate_actions(actions: Any, phase: str) -> list[dict]:
    allowed = REQUEST_ACTIONS if phase == "request" else RESPONSE_ACTIONS
    if not isinstance(actions, list) or not 1 <= len(actions) <= MAX_ACTIONS:
        raise ValueError(f"actions must be a list of 1 to {MAX_ACTIONS}")
    out = []
    for raw in actions:
        if not isinstance(raw, dict):
            raise ValueError("each action must be an object")
        kind = str(raw.get("type") or "").strip()
        if kind not in allowed:
            raise ValueError(f"{phase} actions are {', '.join(allowed)}")
        action: dict = {"type": kind}
        if raw.get("sensitive"):
            if kind not in SENSITIVE_CAPABLE:
                raise ValueError(f"{kind} has no value to keep sensitive")
            action["sensitive"] = True
        if kind == "set_method":
            method = str(raw.get("method") or "").strip().upper()
            if method not in METHODS:
                raise ValueError(f"method must be among {', '.join(METHODS)}")
            action["method"] = method
            out.append(action)
            continue
        if kind == "set_status":
            try:
                code = int(raw.get("status"))
            except (TypeError, ValueError) as exc:
                raise ValueError("status must be an HTTP status code") from exc
            if not 100 <= code <= 599:
                raise ValueError("status must be between 100 and 599")
            action["status"] = code
            out.append(action)
            continue
        if kind == "rewrite_path":
            _compile(raw.get("pattern"), "path pattern")
            action["pattern"] = raw["pattern"]
            action["value"] = _clean_value(raw.get("value"), "path replacement")
            out.append(action)
            continue
        if kind in ("set_header", "remove_header"):
            name = str(raw.get("name") or "").strip()
            if not _HEADER_NAME.match(name):
                raise ValueError("header name is not valid")
            if header_protected(name):
                raise ValueError(f"header {name} cannot be rewritten")
            action["name"] = name
            if kind == "set_header":
                action["value"] = _clean_value(raw.get("value"), "header value")
        elif kind == "replace_body":
            _compile(raw.get("pattern"), "body pattern")
            action["pattern"] = raw["pattern"]
            value = "" if raw.get("value") is None else str(raw.get("value"))
            if len(value) > MAX_VALUE:
                raise ValueError(f"replacement is longer than {MAX_VALUE} characters")
            action["value"] = value
        else:
            name = str(raw.get("name") or "")
            if not _PARAM_NAME.match(name):
                raise ValueError("query parameter name is not valid")
            action["name"] = name
            if kind == "set_query_param":
                action["value"] = _clean_value(raw.get("value"), "query value")
        out.append(action)
    return out


def validate_rule(data: Any) -> dict:
    """A clean rule dict from untrusted input, or ``ValueError``."""
    if not isinstance(data, dict):
        raise ValueError("rule must be an object")
    name = str(data.get("name") or "").strip()
    if not name or len(name) > 120:
        raise ValueError("name is required (at most 120 characters)")
    phase = str(data.get("phase") or "request").strip().lower()
    if phase not in PHASES:
        raise ValueError("phase must be request or response")
    try:
        priority = max(-1000, min(1000, int(data.get("priority") or 0)))
    except (TypeError, ValueError) as exc:
        raise ValueError("priority must be an integer") from exc
    return {
        "name": name, "phase": phase, "priority": priority,
        "enabled": bool(data.get("enabled", False)),
        "match": validate_match(data.get("match"), phase),
        "actions": validate_actions(data.get("actions"), phase),
        "note": str(data.get("note") or "")[:1000],
    }


# ---------------------------------------------------------------------------
# Matching and application
# ---------------------------------------------------------------------------


@dataclass
class Message:
    """A request or response as the rules see it.

    ``body`` is None when it is not available (streamed or not read); body
    actions then make their rule skip. ``url`` is the request URL in both
    phases; ``status`` is set in the response phase.
    """

    method: str
    url: str
    headers: list = field(default_factory=list)  # [(name, value)]
    body: Optional[bytes] = None
    status: Optional[int] = None

    def header(self, name: str) -> str:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return ""


@dataclass
class CompiledRule:
    id: Any
    phase: str
    priority: int
    match: dict
    actions: list
    name: str = ""
    _path: Any = None
    _headers: list = field(default_factory=list)
    _body: Any = None

    @classmethod
    def from_dict(cls, rule_id: Any, data: dict) -> "CompiledRule":
        match = data.get("match") or {}
        return cls(id=rule_id, phase=data.get("phase", "request"),
                   priority=int(data.get("priority") or 0), match=match,
                   actions=list(data.get("actions") or []), name=str(data.get("name") or ""),
                   _path=_compile(match["path_regex"], "path_regex") if match.get("path_regex") else None,
                   _headers=[(h["name"].lower(), _compile(h["regex"], "header regex") if h.get("regex")
                              else None) for h in match.get("headers") or []],
                   _body=_compile(match["body_regex"], "body_regex") if match.get("body_regex") else None)

    @property
    def needs_body(self) -> bool:
        return self._body is not None or any(a["type"] == "replace_body" for a in self.actions)

    def matches(self, message: Message, *, body_pending: bool = False) -> bool:
        """``body_pending``: the body is not read yet; a body matcher holds
        provisionally (the caller reads the body and matches again)."""
        parts = urlsplit(message.url)
        host = (parts.hostname or "").lower()
        if self.match.get("host") and not fnmatchcase(host, self.match["host"]):
            return False
        if self._path is not None:
            try:
                if not safe_regex.search(self._path, parts.path or "/", max_subject=8192):
                    return False
            except safe_regex.RegexTimeout:
                return False
        methods = self.match.get("methods")
        if methods and message.method.upper() not in methods:
            return False
        statuses = self.match.get("status")
        if statuses:
            if message.status is None:
                return False
            code = str(message.status)
            if not any(s == code or (s.endswith("xx") and s[0] == code[0]) for s in statuses):
                return False
        for name, regex in self._headers:
            values = [v for k, v in message.headers if k.lower() == name]
            if not values:
                return False
            if regex is not None:
                try:
                    if not any(safe_regex.search(regex, str(v), max_subject=8192) for v in values):
                        return False
                except safe_regex.RegexTimeout:
                    return False
        if self._body is not None:
            if message.body is None:
                return body_pending
            try:
                text = _body_text(message)
                if not safe_regex.search(self._body, text, max_subject=MAX_BODY_BYTES):
                    return False
            except (RuleSkipped, safe_regex.RegexTimeout):
                return False
        return True


class RuleSkipped(Exception):
    """A rule did not apply. ``error`` marks a real failure (shown as the
    rule's last error), as opposed to "nothing to do here" (binary body)."""

    def __init__(self, message: str = "", *, error: bool = False):
        super().__init__(message)
        self.error = error


# ---------------------------------------------------------------------------
# Fingerprints, trace and per-rule stats (d4)
# ---------------------------------------------------------------------------


def _fingerprint_key() -> bytes:
    try:
        from app.core.key_ring import current_secret

        secret = current_secret().encode()
    except Exception:
        secret = b"prowl-rewrite-fingerprint"
    return hashlib.sha256(b"prowl-rewrite-fingerprint-v1\0" + secret).digest()


def fingerprint(value: Any) -> str:
    """Keyed fingerprint of a sensitive value (HMAC-SHA256, 16 hex chars):
    equal values compare equal, nothing about the value is revealed."""
    data = value if isinstance(value, bytes) else str(value or "").encode()
    return hmac.new(_fingerprint_key(), data, hashlib.sha256).hexdigest()[:16]


def _digest(value: Any, sensitive: bool) -> Optional[str]:
    if value is None:
        return None
    if sensitive:
        return "hmac:" + fingerprint(value)
    data = value if isinstance(value, bytes) else str(value).encode()
    return hashlib.sha256(data).hexdigest()


_stats: dict = {}       # rule id -> {"hits", "last_hit_at", "last_error", "last_error_at"}
_stats_lock = threading.Lock()


def _stat(rule_id: Any) -> Optional[dict]:
    if not isinstance(rule_id, int):
        return None  # drafts (the test endpoint) are not counted
    return _stats.setdefault(rule_id, {"hits": 0, "last_hit_at": None,
                                       "last_error": None, "last_error_at": None})


def record_hit(rule_id: Any) -> None:
    with _stats_lock:
        entry = _stat(rule_id)
        if entry is not None:
            entry["hits"] += 1
            entry["last_hit_at"] = time.time()


def record_error(rule_id: Any, error: str) -> None:
    with _stats_lock:
        entry = _stat(rule_id)
        if entry is not None:
            entry["last_error"] = str(error)[:300]
            entry["last_error_at"] = time.time()


def take_stats() -> dict:
    """Pending stats since the last call (the store flushes them to the rows)."""
    with _stats_lock:
        out = {k: dict(v) for k, v in _stats.items()}
        _stats.clear()
    return out


def peek_stats(rule_id: Any) -> Optional[dict]:
    with _stats_lock:
        entry = _stats.get(rule_id)
        return dict(entry) if entry else None


def _body_text(message: Message) -> str:
    if message.body is None:
        raise RuleSkipped("body not available")
    if len(message.body) > MAX_BODY_BYTES:
        raise RuleSkipped("body larger than 1 MiB")
    encoding = message.header("content-encoding").strip().lower()
    if encoding and encoding != "identity":
        raise RuleSkipped("compressed body")
    try:
        return message.body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuleSkipped("binary body") from exc


def _header_values(headers: list, name: str) -> Optional[str]:
    values = [v for k, v in headers if k.lower() == name.lower()]
    return "\n".join(values) if values else None


def _query_value(url: str, name: str) -> Optional[str]:
    values = [v for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True) if k == name]
    return "\n".join(values) if values else None


def _apply_one(rule: CompiledRule, message: Message, trace: Optional[list] = None,
               url_guard=None) -> Message:
    headers = list(message.headers)
    url = message.url
    body = message.body
    method = message.method
    status = message.status
    steps = []

    def note(part: str, before: Any, after: Any, sensitive: bool = False) -> None:
        if before != after:
            steps.append({"rule": rule.id, "phase": rule.phase, "part": part,
                          "before_sha256": _digest(before, sensitive),
                          "after_sha256": _digest(after, sensitive),
                          **({"sensitive": True} if sensitive else {})})

    for action in rule.actions:
        kind = action["type"]
        sensitive = bool(action.get("sensitive"))
        if kind == "set_header":
            lowered = action["name"].lower()
            before = _header_values(headers, lowered)
            headers = [(k, v) for k, v in headers if k.lower() != lowered]
            headers.append((action["name"], action["value"]))
            note(f"header:{lowered}", before, action["value"], sensitive)
        elif kind == "remove_header":
            lowered = action["name"].lower()
            before = _header_values(headers, lowered)
            headers = [(k, v) for k, v in headers if k.lower() != lowered]
            note(f"header:{lowered}", before, None)
        elif kind == "replace_body":
            text = _body_text(Message(method, url, headers, body, status))
            try:
                text = safe_regex.sub(_compile(action["pattern"], "body pattern"),
                                      action["value"], text)
            except (re.error, IndexError, ValueError, safe_regex.RegexTimeout) as exc:
                raise RuleSkipped(f"substitution failed: {exc}", error=True) from exc
            new_body = text.encode("utf-8")
            note("body", body, new_body, sensitive)
            body = new_body
        elif kind in ("set_query_param", "remove_query_param"):
            before = _query_value(url, action["name"])
            parts = urlsplit(url)
            pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
                     if k != action["name"]]
            if kind == "set_query_param":
                pairs.append((action["name"], action["value"]))
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs),
                              parts.fragment))
            note(f"query:{action['name']}", before,
                 action.get("value") if kind == "set_query_param" else None, sensitive)
        elif kind == "set_method":
            new_method = action["method"]
            if (new_method not in SAFE_METHODS and new_method != message.method.upper()):
                raise RuleSkipped(f"a rule cannot turn {message.method} into {new_method}",
                                  error=True)
            note("method", method, new_method)
            method = new_method
        elif kind == "rewrite_path":
            parts = urlsplit(url)
            try:
                new_path = safe_regex.sub(_compile(action["pattern"], "path pattern"),
                                          action["value"], (parts.path or "/")[:8192])
            except (re.error, IndexError, ValueError, safe_regex.RegexTimeout) as exc:
                raise RuleSkipped(f"path substitution failed: {exc}", error=True) from exc
            if not new_path.startswith("/") or any(ch in new_path for ch in "?#\r\n\0 "):
                raise RuleSkipped("rewritten path is not a valid absolute path", error=True)
            note("path", parts.path or "/", new_path)
            url = urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))
        elif kind == "set_status":
            note("status", status, action["status"])
            status = action["status"]
    before, after = urlsplit(message.url), urlsplit(url)
    if (before.scheme, before.netloc) != (after.scheme, after.netloc):
        raise RuleSkipped("a rule cannot change the destination", error=True)
    if before.path != after.path:
        if method.upper() not in SAFE_METHODS or message.method.upper() not in SAFE_METHODS:
            raise RuleSkipped("a path rewrite applies to GET, HEAD and OPTIONS only", error=True)
        if url_guard is not None and not url_guard(url):
            raise RuleSkipped("the rewritten URL is outside the session's scope", error=True)
    if trace is not None:
        trace.extend(steps)
    return Message(method, url, headers, body, status)


def apply_rules(rules: list[CompiledRule], message: Message, phase: str, *,
                trace: Optional[list] = None, url_guard=None) -> tuple[Message, list]:
    """Apply the matching rules of ``phase`` in order; returns the new message
    and the ids of the rules that changed it. ``trace`` (a list) receives one
    entry per changed part; ``url_guard(url) -> bool`` vets a rewritten path."""
    applied = []
    for rule in sorted((r for r in rules if r.phase == phase),
                       key=lambda r: (r.priority, str(r.id))):
        steps: list = []
        try:
            if not rule.matches(message):
                continue
            changed = _apply_one(rule, message, steps, url_guard)
        except RuleSkipped as exc:
            if exc.error:
                record_error(rule.id, str(exc))
            continue
        except Exception as exc:  # fail open
            record_error(rule.id, f"{type(exc).__name__}: {exc}")
            continue
        if ((changed.url, changed.headers, changed.body, changed.method, changed.status)
                != (message.url, message.headers, message.body, message.method, message.status)):
            applied.append(rule.id)
            record_hit(rule.id)
            if trace is not None:
                trace.extend(steps)
        message = changed
    return message, applied
