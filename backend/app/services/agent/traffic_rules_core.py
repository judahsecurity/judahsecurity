"""Rewrite rules and signing hooks: the pure evaluator (parity T9, T10; f8).

One implementation for both places that shape assessment traffic:

* the platform's assessment transport (``app/services/agent/traffic_rules_core.py``,
  wrapped by ``rewrite_rules.py`` and ``signing_hooks.py``, which add the
  per-rule stats and the key-ring fingerprint), and
* the probe sandbox's egress relay (``probe_sandbox/traffic_rules_core.py``,
  loaded by path: the relay runs ``python -I`` without backend code).

The two files are byte copies; ``backend/tests/test_f8_sandbox_rules.py``
fails when they differ. Standard library only, plus ``safe_regex`` (itself a
byte copy in both places; the optional ``regex`` module bounds each search
and substitution in time) and, lazily, ``cryptography`` for the job's sealed
secrets.

Sections: rule validation, matching and application (the rule shape is
documented in ``rewrite_rules.py``); signing steps (the DSL is documented in
``signing_hooks.py``); and the versioned wire format that carries an
organization's active rules and hooks to the relay for one job.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets as _secrets
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, Callable, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

try:  # the platform
    from app.services.agent import safe_regex
except ImportError:  # the relay: egress.py loads the identical copy first
    safe_regex = sys.modules["prowl_safe_regex"]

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

    def matches(self, message: Message, *, body_pending: bool = False,
                errors: Optional[list] = None) -> bool:
        """``body_pending``: the body is not read yet; a body matcher holds
        provisionally (the caller reads the body and matches again).
        A matcher whose regex runs out of time does not match; ``errors``
        (a list) is told which one."""
        parts = urlsplit(message.url)
        host = (parts.hostname or "").lower()
        if self.match.get("host") and not fnmatchcase(host, self.match["host"]):
            return False
        if self._path is not None:
            try:
                if not safe_regex.search(self._path, parts.path or "/", max_subject=8192):
                    return False
            except safe_regex.RegexTimeout:
                _timed_out(errors, "path_regex")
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
                    _timed_out(errors, f"header regex ({name})")
                    return False
        if self._body is not None:
            if message.body is None:
                return body_pending
            try:
                text = _body_text(message)
                if not safe_regex.search(self._body, text, max_subject=MAX_BODY_BYTES):
                    return False
            except RuleSkipped:
                return False
            except safe_regex.RegexTimeout:
                _timed_out(errors, "body_regex")
                return False
        return True


def _timed_out(errors: Optional[list], where: str) -> None:
    if errors is not None:
        errors.append(f"{where} timed out; the rule did not match")


class RuleSkipped(Exception):
    """A rule did not apply. ``error`` marks a real failure (shown as the
    rule's last error), as opposed to "nothing to do here" (binary body)."""

    def __init__(self, message: str = "", *, error: bool = False):
        super().__init__(message)
        self.error = error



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


def plain_digest(value: Any, sensitive: bool = False) -> Optional[str]:
    """SHA-256 of a part for the trace. Callers with a fingerprint key pass
    their own ``digest`` so a sensitive value is never hashed unkeyed."""
    if value is None:
        return None
    if sensitive:
        return "hmac:" + hmac.new(b"prowl-unkeyed", value if isinstance(value, bytes)
                                  else str(value).encode(), hashlib.sha256).hexdigest()[:16]
    data = value if isinstance(value, bytes) else str(value).encode()
    return hashlib.sha256(data).hexdigest()


def keyed_digest(key: bytes) -> Callable[[Any, bool], Optional[str]]:
    """A trace digest whose sensitive values are fingerprinted with ``key``
    (HMAC-SHA256, 16 hex characters), as ``rewrite_rules.fingerprint`` does."""
    def digest(value: Any, sensitive: bool = False) -> Optional[str]:
        if value is None:
            return None
        if sensitive:
            data = value if isinstance(value, bytes) else str(value or "").encode()
            return "hmac:" + hmac.new(key, data, hashlib.sha256).hexdigest()[:16]
        return plain_digest(value)
    return digest


def _apply_one(rule: CompiledRule, message: Message, trace: Optional[list] = None,
               url_guard=None, digest: Callable = plain_digest,
               request_guard=None) -> Message:
    headers = list(message.headers)
    url = message.url
    body = message.body
    method = message.method
    status = message.status
    steps = []

    def note(part: str, before: Any, after: Any, sensitive: bool = False) -> None:
        if before != after:
            steps.append({"rule": rule.id, "phase": rule.phase, "part": part,
                          "before_sha256": digest(before, sensitive),
                          "after_sha256": digest(after, sensitive),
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
    if request_guard is not None and (method, url) != (message.method, message.url):
        reason = request_guard(method, url)
        if reason:
            raise RuleSkipped(f"the rewritten request is refused: {reason}", error=True)
    if trace is not None:
        trace.extend(steps)
    return Message(method, url, headers, body, status)


def _ignore(*_args: Any) -> None:
    return None


def apply_rules(rules: list[CompiledRule], message: Message, phase: str, *,
                trace: Optional[list] = None, url_guard=None, request_guard=None,
                digest: Callable = plain_digest, on_hit: Callable = _ignore,
                on_error: Callable = _ignore) -> tuple[Message, list]:
    """Apply the matching rules of ``phase`` in order; returns the new message
    and the ids of the rules that changed it.

    ``trace`` (a list) receives one entry per changed part; ``url_guard(url)
    -> bool`` vets a rewritten path; ``request_guard(method, url) -> str``
    (a refusal reason, empty to allow) vets any change of method, path or
    query (the relay re-checks scope, the never-list and the method policy
    there). ``on_hit(rule_id)`` and ``on_error(rule_id, text)`` report each
    rule's outcome; a rule that errors or times out leaves the message as it
    was (fail open)."""
    applied = []
    for rule in sorted((r for r in rules if r.phase == phase),
                       key=lambda r: (r.priority, str(r.id))):
        steps: list = []
        errors: list = []
        try:
            if not rule.matches(message, errors=errors):
                for error in errors:
                    on_error(rule.id, error)
                continue
            changed = _apply_one(rule, message, steps, url_guard, digest, request_guard)
        except RuleSkipped as exc:
            if exc.error:
                on_error(rule.id, str(exc))
            continue
        except Exception as exc:  # fail open
            on_error(rule.id, f"{type(exc).__name__}: {exc}")
            continue
        if ((changed.url, changed.headers, changed.body, changed.method, changed.status)
                != (message.url, message.headers, message.body, message.method, message.status)):
            applied.append(rule.id)
            on_hit(rule.id)
            if trace is not None:
                trace.extend(steps)
        message = changed
    return message, applied


# ---------------------------------------------------------------------------
# Signing steps
# ---------------------------------------------------------------------------

STEP_TYPES = ("timestamp", "nonce", "hmac", "jwt", "set_header")
HMAC_ALGORITHMS = {"sha256": hashlib.sha256, "sha1": hashlib.sha1, "sha512": hashlib.sha512}
JWT_ALGORITHMS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
MAX_STEPS = 12
MAX_TEMPLATE = 2000
MAX_SECRET = 4096
FAIL_MODES = ("open", "closed")
_VAR = re.compile(r"^[a-z_][a-z0-9_]{0,31}$")
_PLACEHOLDER = re.compile(r"\{\{|\}\}|\{([a-z_][a-z0-9_]*)(?::([A-Za-z0-9-]{1,64}))?\}")
_BUILTINS = frozenset({"method", "host", "path", "query", "sorted_query", "path_query", "body",
                       "body_sha256", "body_md5", "header"})
_NOW = re.compile(r"^\$now(?:([+-])(\d{1,9}))?$")


class SigningError(Exception):
    pass


class SigningRefused(RuntimeError):
    """A fail-closed hook could not sign: the request must not be sent."""


def _template_vars(template: str) -> set[str]:
    names = set()
    for match in _PLACEHOLDER.finditer(template):
        if match.group(1):
            names.add(match.group(1))
    leftover = _PLACEHOLDER.sub("", template)
    if "{" in leftover or "}" in leftover:
        raise ValueError("template has an unmatched brace (use {{ and }} for literal braces)")
    return names


def _check_template(template: Any, known: set[str], what: str) -> str:
    if not isinstance(template, str) or len(template) > MAX_TEMPLATE:
        raise ValueError(f"{what} must be text of at most {MAX_TEMPLATE} characters")
    for name in _template_vars(template):
        if name not in _BUILTINS and name not in known:
            raise ValueError(f"{what} uses unknown variable {{{name}}}")
    return template


def _check_header(name: Any, *, required: bool) -> str:
    text = str(name or "").strip()
    if not text:
        if required:
            raise ValueError("header is required")
        return ""
    if not _HEADER_NAME.match(text) or header_protected(text):
        raise ValueError(f"header {text} cannot be set by a hook")
    return text


def validate_spec(spec: Any, secret_names: set[str]) -> dict:
    """A clean spec from untrusted input, or ``ValueError``."""
    if not isinstance(spec, dict):
        raise ValueError("spec must be an object")
    steps = spec.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise ValueError(f"steps must be a list of 1 to {MAX_STEPS}")
    known: set[str] = set()
    out = []
    for raw in steps:
        if not isinstance(raw, dict):
            raise ValueError("each step must be an object")
        kind = str(raw.get("type") or "")
        if kind not in STEP_TYPES:
            raise ValueError(f"step type must be one of {', '.join(STEP_TYPES)}")
        step: dict = {"type": kind}
        var = str(raw.get("var") or "").strip()
        if var:
            if not _VAR.match(var) or var in _BUILTINS:
                raise ValueError(f"invalid variable name {var!r}")
            step["var"] = var
        header = _check_header(raw.get("header"), required=kind == "set_header")
        if header:
            step["header"] = header
        if kind == "timestamp":
            fmt = str(raw.get("format") or "unix")
            if fmt not in ("unix", "unix_ms", "iso8601"):
                raise ValueError("timestamp format must be unix, unix_ms or iso8601")
            step["format"] = fmt
        elif kind == "nonce":
            encoding = str(raw.get("encoding") or "hex")
            if encoding not in ("hex", "uuid", "base64url"):
                raise ValueError("nonce encoding must be hex, uuid or base64url")
            step["encoding"] = encoding
            step["bytes"] = max(8, min(64, int(raw.get("bytes") or 16)))
        elif kind == "hmac":
            algorithm = str(raw.get("algorithm") or "sha256").lower()
            if algorithm not in HMAC_ALGORITHMS:
                raise ValueError(f"hmac algorithm must be one of {', '.join(HMAC_ALGORITHMS)}")
            encoding = str(raw.get("encoding") or "hex")
            if encoding not in ("hex", "base64", "base64url"):
                raise ValueError("hmac encoding must be hex, base64 or base64url")
            secret = str(raw.get("secret") or "")
            if secret not in secret_names:
                raise ValueError(f"hmac secret {secret!r} is not defined")
            step.update(algorithm=algorithm, encoding=encoding, secret=secret,
                        template=_check_template(raw.get("template"), known, "hmac template"),
                        prefix=str(raw.get("prefix") or "")[:64])
        elif kind == "jwt":
            algorithm = str(raw.get("algorithm") or "HS256").upper()
            if algorithm not in JWT_ALGORITHMS:
                raise ValueError(f"jwt algorithm must be one of {', '.join(JWT_ALGORITHMS)}")
            secret = str(raw.get("secret") or "")
            if secret not in secret_names:
                raise ValueError(f"jwt secret {secret!r} is not defined")
            claims = raw.get("claims") or {}
            if not isinstance(claims, dict) or len(claims) > 30:
                raise ValueError("claims must be an object of at most 30 entries")
            for key, value in claims.items():
                if isinstance(value, str) and not _NOW.match(value):
                    _check_template(value, known, f"claim {key}")
                elif not isinstance(value, (str, int, float, bool, type(None), list, dict)):
                    raise ValueError(f"claim {key} has an unsupported value")
            step.update(algorithm=algorithm, secret=secret, claims=claims,
                        source_header=_check_header(raw.get("source_header"), required=False),
                        prefix=str(raw.get("prefix") or "")[:64])
        else:  # set_header
            step["value"] = _check_template(raw.get("value"), known, "header value")
        if kind in ("hmac", "jwt", "timestamp", "nonce") and not (var or header):
            raise ValueError(f"a {kind} step needs a var, a header, or both")
        if var:
            known.add(var)
        out.append(step)
    return {"steps": out}


def validate_secrets(raw: Any) -> dict:
    if raw in (None, ""):
        return {}
    if not isinstance(raw, dict) or len(raw) > 10:
        raise ValueError("secrets must be an object of at most 10 entries")
    out = {}
    for name, value in raw.items():
        if not _VAR.match(str(name)):
            raise ValueError(f"invalid secret name {name!r}")
        text = str(value or "")
        if len(text) > MAX_SECRET:
            raise ValueError(f"secret {name} is too long")
        out[str(name)] = text
    return out


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _render(template: str, message: Message, variables: dict) -> str:
    parts = urlsplit(message.url)
    body = message.body or b""

    def builtin(name: str, arg: Optional[str]) -> str:
        if name == "method":
            return message.method.upper()
        if name == "host":
            return (parts.hostname or "").lower()
        if name == "path":
            return parts.path or "/"
        if name == "query":
            return parts.query
        if name == "sorted_query":
            return urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
        if name == "path_query":
            return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        if name == "body":
            return body.decode("utf-8", "replace")
        if name == "body_sha256":
            return hashlib.sha256(body).hexdigest()
        if name == "body_md5":
            return hashlib.md5(body, usedforsecurity=False).hexdigest()  # noqa: S324 - a signing input, not security
        if name == "header":
            if not arg:
                raise SigningError("{header:Name} needs a header name")
            return message.header(arg)
        raise SigningError(f"unknown variable {name}")

    def replace(match: re.Match) -> str:
        token = match.group(0)
        if token == "{{":
            return "{"
        if token == "}}":
            return "}"
        name, arg = match.group(1), match.group(2)
        if name in variables:
            return str(variables[name])
        return builtin(name, arg)

    return _PLACEHOLDER.sub(replace, template)


def _set_header(headers: list, name: str, value: str) -> list:
    if any(ch in value for ch in "\r\n\0"):
        raise SigningError(f"value for {name} contains a line break")
    lowered = name.lower()
    return [(k, v) for k, v in headers if k.lower() != lowered] + [(name, value)]


def _claim_value(value: Any, now: float, message: Message, variables: dict) -> Any:
    if isinstance(value, str):
        match = _NOW.match(value)
        if match:
            delta = int(match.group(2) or 0) * (-1 if match.group(1) == "-" else 1)
            return int(now) + delta
        return _render(value, message, variables)
    return value


def jwt_sign(header: dict, claims: dict, secret: str, algorithm: str = "HS256") -> str:
    digest = JWT_ALGORITHMS[algorithm]
    head = _b64url(json.dumps(header, separators=(",", ":")).encode())
    body = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}".encode()
    signature = hmac.new(secret.encode(), signing_input, digest).digest()
    return f"{head}.{body}.{_b64url(signature)}"


def run_steps(spec: dict, secrets: dict, message: Message, *,
              now: Optional[float] = None,
              nonce_source: Optional[Callable[[int], bytes]] = None) -> tuple[Message, dict]:
    """Sign ``message``. Returns the signed message and a trace for previews
    (variables, canonical strings and the headers set; never secret values)."""
    now = time.time() if now is None else float(now)
    nonce_source = nonce_source or _secrets.token_bytes
    variables: dict = {}
    trace: dict = {"steps": [], "headers_set": []}
    headers = list(message.headers)
    for step in spec.get("steps") or []:
        kind = step["type"]
        current = Message(message.method, message.url, headers, message.body, message.status)
        value: str
        info: dict = {"type": kind}
        if kind == "timestamp":
            fmt = step.get("format", "unix")
            value = (str(int(now)) if fmt == "unix" else str(int(now * 1000)) if fmt == "unix_ms"
                     else datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        elif kind == "nonce":
            raw = nonce_source(int(step.get("bytes") or 16))
            encoding = step.get("encoding", "hex")
            value = (raw.hex() if encoding == "hex" else _b64url(raw) if encoding == "base64url"
                     else str(uuid.UUID(bytes=(raw + b"\0" * 16)[:16], version=4)))
        elif kind == "hmac":
            if step["secret"] not in secrets or not secrets[step["secret"]]:
                raise SigningError(f"secret {step['secret']} has no value")
            canonical = _render(step["template"], current, variables)
            mac = hmac.new(secrets[step["secret"]].encode(), canonical.encode(),
                           HMAC_ALGORITHMS[step["algorithm"]]).digest()
            encoding = step.get("encoding", "hex")
            value = (mac.hex() if encoding == "hex" else base64.b64encode(mac).decode()
                     if encoding == "base64" else _b64url(mac))
            info["canonical"] = canonical[:4000]
        elif kind == "jwt":
            if step["secret"] not in secrets or not secrets[step["secret"]]:
                raise SigningError(f"secret {step['secret']} has no value")
            claims: dict = {}
            source = step.get("source_header")
            if source:
                existing = current.header(source)
                prefix = step.get("prefix", "")
                if prefix and existing.startswith(prefix):
                    existing = existing[len(prefix):]
                existing = existing.strip()
                if not existing:
                    raise SigningError(f"no token in {source} to re-sign")
                try:
                    claims = json.loads(_b64url_decode(existing.split(".")[1]))
                except (IndexError, ValueError) as exc:
                    raise SigningError(f"the token in {source} is not a JWT") from exc
                if not isinstance(claims, dict):
                    raise SigningError("the token's payload is not an object")
            for key, raw in (step.get("claims") or {}).items():
                claims[key] = _claim_value(raw, now, current, variables)
            value = jwt_sign({"alg": step["algorithm"], "typ": "JWT"}, claims,
                             secrets[step["secret"]], step["algorithm"])
            info["claims"] = sorted(claims)
        else:  # set_header
            value = _render(step["value"], current, variables)
        if step.get("var"):
            variables[step["var"]] = value
        if step.get("header"):
            header_value = step.get("prefix", "") + value if kind in ("hmac", "jwt") else value
            headers = _set_header(headers, step["header"], header_value)
            trace["headers_set"].append(step["header"])
        info["output"] = value if kind != "jwt" else value[:2000]
        trace["steps"].append(info)
    trace["variables"] = dict(variables)
    return Message(message.method, message.url, headers, message.body, message.status), trace


# ---------------------------------------------------------------------------
# Running the signing hooks of a request
# ---------------------------------------------------------------------------


@dataclass
class CompiledHook:
    """A signing hook as the relay runs it (the platform's ``HookRuntime``
    has the same attributes)."""

    id: Any
    version: int
    name: str
    fail_mode: str
    priority: int
    match: dict
    spec: dict
    secrets: dict
    _rule: Any = None

    def matches(self, message: Message) -> bool:
        if self._rule is None:
            self._rule = CompiledRule.from_dict(self.id, {"phase": "request", "match": self.match,
                                                          "actions": []})
        return self._rule.matches(message)


def run_hooks(hooks: list, message: Message, **run_kwargs: Any) -> tuple[Message, list, list]:
    """Run the matching hooks by priority, last, so a signature covers the
    final request. Returns (message, signed_by, signing_errors). Raises
    ``SigningRefused`` when a fail-closed hook cannot sign."""
    signed_by: list = []
    errors: list = []
    for hook in sorted(hooks, key=lambda h: (h.priority, h.id if isinstance(h.id, int) else 0,
                                             str(h.id))):
        try:
            if not hook.matches(message):
                continue
            message, _trace = run_steps(hook.spec, hook.secrets, message, **run_kwargs)
            signed_by.append({"hook": hook.id, "version": hook.version})
        except Exception as exc:
            if hook.fail_mode == "closed":
                raise SigningRefused(
                    f"signing hook {hook.name!r} (v{hook.version}) failed and is fail-closed: "
                    f"{exc}; the request was not sent") from exc
            errors.append({"hook": hook.id, "version": hook.version, "error": str(exc)[:200]})
    return message, signed_by, errors


def hook_headers(hooks: list) -> set:
    """Lower-case names of every header a hook can set (signatures, tokens)."""
    names = set()
    for hook in hooks:
        for step in (hook.spec or {}).get("steps") or []:
            if step.get("header"):
                names.add(str(step["header"]).lower())
    return names


# ---------------------------------------------------------------------------
# Wire format: an organization's active rules and hooks for one sandbox job
# ---------------------------------------------------------------------------
#
# {"version": 2, "rules": [{"id", "name", "phase", "priority", "match",
#   "actions"}], "hooks": [{"id", "version", "name", "fail_mode", "priority",
#   "match", "spec", "secret_names"}], "sealed": "<AES-GCM>"}
#
# Secret values (hook secrets, the values of "sensitive" rule actions and the
# trace fingerprint key) never travel in clear: they are sealed with a key
# derived from the relay's bearer token, bound to the job id, and only the
# relay that holds the token opens them. The relay re-validates everything
# with the same validators the platform used when the rules were saved.

WIRE_VERSION = 2
MAX_WIRE_BYTES = 96 * 1024
MAX_WIRE_RULES = 200
MAX_WIRE_HOOKS = 50
_SEAL_INFO = b"prowl-sandbox-shaping-v1"


class WireTooLarge(ValueError):
    pass


def _seal_key(token: str) -> bytes:
    return hmac.new(str(token or "").encode(), _SEAL_INFO, hashlib.sha256).digest()


def seal(value: dict, token: str, job_id: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = _secrets.token_bytes(12)
    data = AESGCM(_seal_key(token)).encrypt(nonce, json.dumps(value).encode(),
                                            str(job_id).encode())
    return "v1." + base64.b64encode(nonce + data).decode("ascii")


def unseal(blob: Any, token: str, job_id: str) -> dict:
    """The sealed secrets, or ``ValueError`` (wrong token or job, tampered)."""
    if not isinstance(blob, str) or not blob.startswith("v1.") or not token:
        raise ValueError("no sealed secrets")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        raw = base64.b64decode(blob[3:], validate=True)
        data = AESGCM(_seal_key(token)).decrypt(raw[:12], raw[12:], str(job_id).encode())
        value = json.loads(data)
    except Exception as exc:  # InvalidTag, ImportError, bad base64 or JSON
        raise ValueError(f"sealed secrets could not be opened ({type(exc).__name__})") from None
    if not isinstance(value, dict):
        raise ValueError("sealed secrets are not an object")
    return value


def build_wire(rules: list, hooks: list, *, token: str, job_id: str,
               fingerprint_key: bytes = b"") -> dict:
    """The wire spec for ``rules`` (compiled, sensitive values resolved) and
    ``hooks`` (``HookRuntime``/``CompiledHook``). Raises ``WireTooLarge``."""
    sealed: dict = {"rules": {}, "hooks": {}}
    wire_rules = []
    for rule in rules[:MAX_WIRE_RULES]:
        actions = []
        for index, action in enumerate(rule.actions):
            action = dict(action)
            if action.get("sensitive"):
                sealed["rules"].setdefault(str(rule.id), {})[str(index)] = str(
                    action.get("value") or "")
                action["value"] = ""
            actions.append(action)
        wire_rules.append({"id": rule.id, "name": rule.name, "phase": rule.phase,
                           "priority": rule.priority, "match": rule.match, "actions": actions})
    wire_hooks = []
    for hook in hooks[:MAX_WIRE_HOOKS]:
        sealed["hooks"][str(hook.id)] = dict(hook.secrets or {})
        wire_hooks.append({"id": hook.id, "version": hook.version, "name": hook.name,
                           "fail_mode": hook.fail_mode, "priority": hook.priority,
                           "match": hook.match or {}, "spec": hook.spec or {},
                           "secret_names": sorted(hook.secrets or {})})
    if fingerprint_key:
        sealed["fingerprint_key"] = fingerprint_key.hex()
    wire = {"version": WIRE_VERSION, "rules": wire_rules, "hooks": wire_hooks}
    if sealed["rules"] or sealed["hooks"] or fingerprint_key:
        wire["sealed"] = seal(sealed, token, job_id)
    if len(json.dumps(wire, default=str)) > MAX_WIRE_BYTES:
        raise WireTooLarge(f"the rule set is larger than {MAX_WIRE_BYTES // 1024} KiB")
    return wire


@dataclass
class WireSet:
    rules: list = field(default_factory=list)      # [CompiledRule]
    hooks: list = field(default_factory=list)      # [CompiledHook]
    fingerprint_key: bytes = b""
    secret_values: list = field(default_factory=list)  # every secret, for scrubbing
    errors: list = field(default_factory=list)     # "rule 4: ..." (never a value)


def parse_wire(raw: Any, *, token: str, job_id: str) -> WireSet:
    """Validate a wire spec from the platform. Anything malformed is dropped
    (and named in ``errors``); nothing here raises."""
    out = WireSet()
    if not isinstance(raw, dict) or raw.get("version") != WIRE_VERSION:
        out.errors.append("unsupported rule set version")
        return out
    try:
        size = len(json.dumps(raw, default=str))
    except (TypeError, ValueError):
        size = MAX_WIRE_BYTES + 1
    if size > MAX_WIRE_BYTES:
        out.errors.append("rule set too large")
        return out
    sealed: dict = {}
    if raw.get("sealed"):
        try:
            sealed = unseal(raw["sealed"], token, job_id)
        except ValueError as exc:
            out.errors.append(str(exc))
    rule_values = sealed.get("rules") if isinstance(sealed.get("rules"), dict) else {}
    hook_secrets = sealed.get("hooks") if isinstance(sealed.get("hooks"), dict) else {}
    try:
        out.fingerprint_key = bytes.fromhex(str(sealed.get("fingerprint_key") or ""))
    except ValueError:
        out.fingerprint_key = b""
    for item in (raw.get("rules") or [])[:MAX_WIRE_RULES]:
        rule_id = item.get("id") if isinstance(item, dict) else None
        try:
            if not isinstance(rule_id, (int, str)) or isinstance(rule_id, bool):
                raise ValueError("rule id must be an integer or a string")
            clean = validate_rule({**item, "enabled": True})
            values = rule_values.get(str(rule_id)) or {}
            for index, action in enumerate(clean["actions"]):
                if action.get("sensitive"):
                    action["value"] = str(values.get(str(index), ""))
                    if action["type"] in ("set_header", "set_query_param"):
                        action["value"] = _clean_value(action["value"], "sensitive value")
                    if len(action["value"]) >= 4:
                        out.secret_values.append(action["value"])
            out.rules.append(CompiledRule.from_dict(rule_id, clean))
        except (ValueError, TypeError, KeyError) as exc:
            out.errors.append(f"rule {str(rule_id)[:20]}: {str(exc)[:200]}")
    for item in (raw.get("hooks") or [])[:MAX_WIRE_HOOKS]:
        hook_id = item.get("id") if isinstance(item, dict) else None
        try:
            if not isinstance(hook_id, (int, str)) or isinstance(hook_id, bool):
                raise ValueError("hook id must be an integer or a string")
            fail_mode = str(item.get("fail_mode") or "closed")
            if fail_mode not in FAIL_MODES:
                raise ValueError("fail_mode must be open or closed")
            names = {str(n) for n in item.get("secret_names") or []}
            spec = validate_spec(item.get("spec"), names)
            secrets = validate_secrets(hook_secrets.get(str(hook_id)) or {})
            out.secret_values.extend(v for v in secrets.values() if len(v) >= 4)
            out.hooks.append(CompiledHook(
                id=hook_id, version=int(item.get("version") or 1),
                name=str(item.get("name") or "")[:120], fail_mode=fail_mode,
                priority=max(-1000, min(1000, int(item.get("priority") or 0))),
                match=validate_match(item.get("match"), "request"), spec=spec,
                secrets={n: secrets.get(n, "") for n in names}))
        except (ValueError, TypeError, KeyError) as exc:
            out.errors.append(f"hook {str(hook_id)[:20]}: {str(exc)[:200]}")
    return out


def scrub(value: Any, secrets: list, mark: str = "[secret]") -> Any:
    """``value`` with every secret value replaced by ``mark`` (records, logs)."""
    if not secrets:
        return value
    if isinstance(value, str):
        for secret in secrets:
            if secret and secret in value:
                value = value.replace(secret, mark)
        return value
    if isinstance(value, list):
        return [scrub(v, secrets, mark) for v in value]
    if isinstance(value, tuple):
        return tuple(scrub(v, secrets, mark) for v in value)
    if isinstance(value, dict):
        return {k: scrub(v, secrets, mark) for k, v in value.items()}
    return value
