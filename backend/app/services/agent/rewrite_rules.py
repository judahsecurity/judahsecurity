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

Idea from ARTEX's capture-proxy rewrite rules (docs/traffic-rewrite-rules.md);
independent implementation with a smaller action set.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.services.agent import safe_regex

PHASES = ("request", "response")
REQUEST_ACTIONS = ("set_header", "remove_header", "replace_body", "set_query_param",
                   "remove_query_param")
RESPONSE_ACTIONS = ("set_header", "remove_header", "replace_body")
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
    unknown = set(match) - {"host", "path_regex", "methods", "status"}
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

    @classmethod
    def from_dict(cls, rule_id: Any, data: dict) -> "CompiledRule":
        match = data.get("match") or {}
        return cls(id=rule_id, phase=data.get("phase", "request"),
                   priority=int(data.get("priority") or 0), match=match,
                   actions=list(data.get("actions") or []), name=str(data.get("name") or ""),
                   _path=_compile(match["path_regex"], "path_regex") if match.get("path_regex") else None)

    def matches(self, message: Message) -> bool:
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
        return True


class RuleSkipped(Exception):
    pass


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


def _apply_one(rule: CompiledRule, message: Message) -> Message:
    headers = list(message.headers)
    url = message.url
    body = message.body
    for action in rule.actions:
        kind = action["type"]
        if kind == "set_header":
            lowered = action["name"].lower()
            headers = [(k, v) for k, v in headers if k.lower() != lowered]
            headers.append((action["name"], action["value"]))
        elif kind == "remove_header":
            lowered = action["name"].lower()
            headers = [(k, v) for k, v in headers if k.lower() != lowered]
        elif kind == "replace_body":
            text = _body_text(Message(message.method, url, headers, body, message.status))
            try:
                text = safe_regex.sub(_compile(action["pattern"], "body pattern"),
                                      action["value"], text)
            except (re.error, IndexError, ValueError, safe_regex.RegexTimeout) as exc:
                raise RuleSkipped(f"substitution failed: {exc}") from exc
            body = text.encode("utf-8")
        elif kind in ("set_query_param", "remove_query_param"):
            parts = urlsplit(url)
            pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
                     if k != action["name"]]
            if kind == "set_query_param":
                pairs.append((action["name"], action["value"]))
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs),
                              parts.fragment))
    before, after = urlsplit(message.url), urlsplit(url)
    if (before.scheme, before.netloc, before.path) != (after.scheme, after.netloc, after.path):
        raise RuleSkipped("a rule cannot change the destination")
    return Message(message.method, url, headers, body, message.status)


def apply_rules(rules: list[CompiledRule], message: Message, phase: str) -> tuple[Message, list]:
    """Apply the matching rules of ``phase`` in order; returns the new message
    and the ids of the rules that changed it."""
    applied = []
    for rule in sorted((r for r in rules if r.phase == phase),
                       key=lambda r: (r.priority, str(r.id))):
        try:
            if not rule.matches(message):
                continue
            changed = _apply_one(rule, message)
        except RuleSkipped:
            continue
        except Exception:  # fail open
            continue
        if (changed.url, changed.headers, changed.body) != (message.url, message.headers, message.body):
            applied.append(rule.id)
        message = changed
    return message, applied
