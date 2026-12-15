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

f8: the validation, matching and application live in ``traffic_rules_core.py``
(shared byte for byte with the probe sandbox's egress relay, which applies
the same rules to sandboxed tools' traffic); this module adds the per-rule
stats and the key-ring fingerprint.

Idea from ARTEX's capture-proxy rewrite rules (docs/traffic-rewrite-rules.md,
traffic/rewrite/trace.go); independent implementation.
"""

from __future__ import annotations

import hashlib
import hmac
import threading
import time
from typing import Any, Optional

from app.services.agent import traffic_rules_core as _core
from app.services.agent.traffic_rules_core import (  # noqa: F401 - the public API
    MAX_ACTIONS, MAX_BODY_BYTES, MAX_HEADER_MATCHERS, MAX_VALUE, METHODS, PHASES,
    PROTECTED_HEADERS, REQUEST_ACTIONS, RESPONSE_ACTIONS, SAFE_METHODS, SENSITIVE_CAPABLE,
    SENSITIVE_MASK, CompiledRule, Message, RuleSkipped, _body_text, _header_values,
    _query_value, header_protected, validate_actions, validate_match, validate_rule,
)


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


def _apply_one(rule: CompiledRule, message: Message, trace: Optional[list] = None,
               url_guard=None) -> Message:
    return _core._apply_one(rule, message, trace, url_guard, _digest)


def apply_rules(rules: list[CompiledRule], message: Message, phase: str, *,
                trace: Optional[list] = None, url_guard=None) -> tuple[Message, list]:
    """Apply the matching rules of ``phase`` in order; returns the new message
    and the ids of the rules that changed it. ``trace`` (a list) receives one
    entry per changed part; ``url_guard(url) -> bool`` vets a rewritten path."""
    return _core.apply_rules(rules, message, phase, trace=trace, url_guard=url_guard,
                             digest=_digest, on_hit=record_hit, on_error=record_error)


def fingerprint_key() -> bytes:
    """The key ``fingerprint`` uses (sealed into a sandbox job's rule set so
    the relay's trace fingerprints compare with the platform's)."""
    return _fingerprint_key()
