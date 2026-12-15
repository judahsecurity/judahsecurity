"""Constant-response gate: stop probing a route that answers every input alike.

A WAF block page, a login wall or a catch-all handler returns the same
response whatever a worker sends. Specialists used to keep varying payloads
against such a route and spend their whole budget learning nothing. This
module watches recorded HTTP exchanges (``EvidenceStore.record`` with kind
``http_exchange``, which every scoped helper, replay, sandbox and specialist
probe goes through) and keys them per route: host, method and path.

For each route it keeps the response signature of the latest exchange:

* status,
* a length bucket of the normalized body,
* a hash of the normalized body, where the request's own values (reflected
  payload) and volatile tokens (UUIDs, long hex/base64 strings, long digit
  runs such as timestamps or nonces) are removed first.

When ``AGENT_CONSTANT_RESPONSE_GATE_N`` distinct inputs (query + body) in a
row produce the same signature, the route is a constant gate. Then:

* a durable ``gate_constants`` entry is written to the engagement brain,
* open coverage cells and open hypotheses for that route are marked blocked
  with the reason (and restored if the gate clears),
* further probing tool calls on that route are refused with a short message
  telling the agent to change approach.

Any different response on the route resets its counter and clears an active
gate. The key is the exact route, so 404s for distinct paths never add up,
and a call with a named identity or its own auth/cookie header is not refused
(changing identity is a change of approach).

Modes (f3): ``AGENT_CONSTANT_GATE_MODE`` is ``off``, ``shadow`` (default) or
``enforce``; ``AGENT_CONSTANT_RESPONSE_GATE=true`` (the older switch) means
``enforce``. In shadow mode detection runs and the gate is recorded in the
brain and shown to the planner as a warning, but nothing is refused and no
coverage cell or hypothesis is blocked; calls that enforce mode would have
refused are counted on the gate (``would_refuse``). Idea from ARTEX's
gate_constant; independent implementation.
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import json
import logging
import re
import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, quote, quote_plus, urlsplit

logger = logging.getLogger(__name__)

DEFAULT_THRESHOLD = 6
_MAX_ROUTES = 2000
_MAX_REFLECTED_VALUES = 40

_VOLATILE = [
    re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I),
    re.compile(r"\b[0-9a-f]{16,}\b", re.I),
    re.compile(r"[A-Za-z0-9+/_\-]{24,}={0,2}"),
    re.compile(r"\d{4,}"),
]
_WS = re.compile(r"\s+")
_URL_IN_TEXT = re.compile(r'https?://[^\s"\'<>},\\]+')
_CURL_METHOD = re.compile(r"(?:-X|--request)\s*['\"]?([A-Za-z]+)")

# Tools that send target traffic and name the route in their arguments.
PROBING_TOOLS = frozenset({
    "run_custom_probe", "run_poc_python", "execute_curl", "replay_http_request",
    "mutate_captured_request", "compare_requests", "probe_observed_input_batch",
    "sandbox_shell", "shell_send", "sandbox_browser", "execute_browser", "run_intruder_batch",
    "scoped_input_probe_assigned", "scoped_input_sweep_assigned",
    "test_authorization_boundary", "test_credential_spray",
})
_PROBING_PREFIXES = ("scoped_assessment_", "execute_")


MODES = ("off", "shadow", "enforce")


def gate_mode() -> str:
    """off | shadow | enforce (see module docstring)."""
    from app.core.config import settings

    if bool(getattr(settings, "AGENT_CONSTANT_RESPONSE_GATE", False)):
        return "enforce"
    mode = str(getattr(settings, "AGENT_CONSTANT_GATE_MODE", "shadow") or "off").strip().lower()
    return mode if mode in MODES else "off"


def gate_enabled() -> bool:
    """True when the gate enforces (refuses calls, blocks cells)."""
    return gate_mode() == "enforce"


def gate_observing() -> bool:
    """True when routes are watched and gates recorded (shadow or enforce)."""
    return gate_mode() != "off"


def gate_threshold() -> int:
    from app.core.config import settings

    try:
        value = int(getattr(settings, "AGENT_CONSTANT_RESPONSE_GATE_N", DEFAULT_THRESHOLD))
    except (TypeError, ValueError):
        value = DEFAULT_THRESHOLD
    return max(2, min(value, 100))


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------


def _host_of(parts) -> str:
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        port = None
    default = {"http": 80, "https": 443}.get((parts.scheme or "").lower())
    return f"{host}:{port}" if port and port != default else host


def normalize_path(path: str) -> str:
    path = re.sub(r"/{2,}", "/", path or "/")
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return path


def route_key(method: str, url: str) -> Optional[tuple[str, str, str]]:
    """(host, METHOD, path) for an absolute URL, or None."""
    try:
        parts = urlsplit(str(url or ""))
    except ValueError:
        return None
    if not parts.hostname:
        return None
    return (_host_of(parts), (method or "GET").upper(), normalize_path(parts.path))


def _leaf_values(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        for item in value.values():
            yield from _leaf_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from _leaf_values(item)
    elif value is not None and not isinstance(value, bool):
        yield str(value)


def request_values(url: str, body: Any) -> list[str]:
    """Values the request carried, longest first (removed when reflected)."""
    values: list[str] = []
    try:
        values.extend(v for _, v in parse_qsl(urlsplit(str(url)).query, keep_blank_values=True))
    except ValueError:
        pass
    if isinstance(body, (dict, list)):
        values.extend(_leaf_values(body))
    elif body:
        text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
        try:
            values.extend(_leaf_values(json.loads(text)))
        except (ValueError, TypeError):
            pairs = parse_qsl(text, keep_blank_values=True)
            if pairs and "=" in text:
                values.extend(v for _, v in pairs)
        values.append(text)
    seen = {v for v in values if len(v) >= 3}
    return sorted(seen, key=len, reverse=True)[:_MAX_REFLECTED_VALUES]


def input_signature(url: str, body: Any) -> str:
    try:
        query = sorted(parse_qsl(urlsplit(str(url)).query, keep_blank_values=True))
    except ValueError:
        query = []
    if isinstance(body, (dict, list)):
        body_text = json.dumps(body, sort_keys=True, default=str)
    elif isinstance(body, bytes):
        body_text = body.decode("utf-8", "replace")
    else:
        body_text = str(body or "")
    blob = json.dumps([query, _WS.sub(" ", body_text).strip()], default=str)
    return hashlib.sha256(blob.encode()).hexdigest()[:20]


def normalize_body(body: str, reflected: Iterable[str]) -> str:
    text = body or ""
    for value in reflected:
        for variant in {value, html.escape(value), quote(value, safe=""), quote_plus(value)}:
            if variant and len(variant) >= 3:
                text = text.replace(variant, "")
    for pattern in _VOLATILE:
        text = pattern.sub("~", text)
    return _WS.sub(" ", text).strip()


def length_bucket(length: int) -> int:
    """Coarse size class: exact under 64 bytes, then ~6% wide buckets."""
    length = max(0, int(length or 0))
    if length < 64:
        return length
    bucket, size = 64, 64
    while size < length:
        size = int(size * 1.0625) + 1
        bucket += 1
    return bucket


def is_transient_status(status: Any) -> bool:
    """429, any 5xx, and status 0 / no status (connection error or timeout)."""
    try:
        code = int(status)
    except (TypeError, ValueError):
        return True
    return code <= 0 or code == 429 or code >= 500


def response_signature(status: Any, body: Optional[str], length: Any,
                       reflected: Iterable[str]) -> Optional[tuple]:
    try:
        status = int(status)
    except (TypeError, ValueError):
        return None
    if is_transient_status(status):
        # Rate limits, server errors and dead connections say nothing about
        # how the route treats input: they neither count nor reset (d2).
        return None
    if body is None:
        try:
            return (status, length_bucket(int(length)), "")
        except (TypeError, ValueError):
            return None
    normalized = normalize_body(str(body), reflected)
    digest = hashlib.sha256(normalized.encode("utf-8", "replace")).hexdigest()[:16]
    return (status, length_bucket(len(normalized)), digest)


# ---------------------------------------------------------------------------
# Tracker
# ---------------------------------------------------------------------------


def _int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


@dataclass
class _Route:
    signature: Optional[tuple] = None
    inputs: dict = field(default_factory=dict)   # input signature -> evidence id
    tripped: bool = False
    raw_length: int = 0
    last_seen: float = 0.0


@dataclass
class GateEvent:
    kind: str                     # "tripped" | "reset"
    host: str
    method: str
    path: str
    status: int = 0
    length: int = 0
    body_hash: str = ""
    sample_count: int = 0
    evidence_ids: list = field(default_factory=list)


class ConstantResponseGate:
    """Per-route response tracker; thread-safe (records arrive from threads)."""

    def __init__(self, threshold: int = DEFAULT_THRESHOLD):
        self.threshold = max(2, int(threshold))
        self._routes: dict[tuple, _Route] = {}
        self._lock = threading.Lock()

    def observe(self, *, method: str, url: str, request_body: Any = None,
                status: Any = None, body: Optional[str] = None, length: Any = None,
                evidence_id: str = "") -> Optional[GateEvent]:
        key = route_key(method, url)
        if key is None:
            return None
        signature = response_signature(status, body, length, request_values(url, request_body))
        if signature is None:
            return None
        sample = input_signature(url, request_body)
        with self._lock:
            route = self._routes.get(key)
            if route is None:
                if len(self._routes) >= _MAX_ROUTES:
                    oldest = min(self._routes, key=lambda k: self._routes[k].last_seen)
                    self._routes.pop(oldest, None)
                route = self._routes[key] = _Route()
            route.last_seen = time.monotonic()
            if route.signature != signature:
                was_tripped = route.tripped
                route.signature = signature
                route.inputs = {sample: evidence_id}
                route.tripped = False
                route.raw_length = _int(length)
                if was_tripped:
                    return GateEvent("reset", *key)
                return None
            route.inputs.setdefault(sample, evidence_id)
            if route.tripped or len(route.inputs) < self.threshold:
                return None
            route.tripped = True
            return GateEvent(
                "tripped", *key, status=signature[0], length=route.raw_length,
                body_hash=signature[2], sample_count=len(route.inputs),
                evidence_ids=[e for e in route.inputs.values() if e][-12:],
            )

    def is_tripped(self, key: tuple) -> bool:
        with self._lock:
            route = self._routes.get(key)
            return bool(route and route.tripped)


# ---------------------------------------------------------------------------
# Engagement brain
# ---------------------------------------------------------------------------


def _gate_id(host: str, method: str, path: str) -> str:
    return "gate-" + hashlib.sha256(f"{host}|{method}|{path}".encode()).hexdigest()[:16]


def _target_parts(target: str) -> tuple[str, str]:
    raw = str(target or "").strip()
    if not raw:
        return "", ""
    if raw.startswith("/"):
        return "", normalize_path(urlsplit(raw).path)
    parts = urlsplit(raw if "://" in raw else f"https://{raw}")
    return _host_of(parts), normalize_path(parts.path) if parts.path else ""


def _same_host(a: str, b: str) -> bool:
    if not a or not b:
        return True
    if a == b:
        return True
    return a.split(":")[0] == b.split(":")[0]


def _blocked_reason(entry: dict) -> str:
    return (
        f"constant_response_gate: {entry['method']} {entry['host']}{entry['path']} answered "
        f"{entry['sample_count']} different inputs identically (HTTP {entry['http_status']}); "
        "likely WAF, login wall or catch-all"
    )


def apply_event_to_brain(brain: Any, event: GateEvent, *, enforce: bool = True) -> Optional[dict]:
    """Record or clear a gate on an ``EngagementBrain``. Returns the entry.

    With ``enforce`` False (shadow mode) the gate is recorded but no coverage
    cell or hypothesis is blocked."""
    from app.services.agent.coverage_cells import CELL_OPEN

    gates = list(getattr(brain, "gate_constants", None) or [])
    gid = _gate_id(event.host, event.method, event.path)
    entry = next((g for g in gates if g.get("id") == gid), None)
    now = time.time()
    if event.kind == "reset":
        if entry is None or entry.get("status") != "active":
            return None
        entry["status"] = "cleared"
        entry["cleared_at"] = now
        reason = str(entry.get("reason") or "")
        restore_cells = dict(entry.get("blocked_cells") or {})
        for cell in brain.coverage_cells:
            if cell.get("id") in restore_cells and cell.get("status") == "blocked" \
                    and cell.get("reason") == reason[:500]:
                cell["status"] = restore_cells[cell["id"]] or "untested"
                cell["reason"] = "constant_response_gate cleared: route answered differently"
        restore_hyps = set(entry.get("blocked_hypotheses") or [])
        for hyp in brain.hypotheses:
            if hyp.id in restore_hyps and hyp.status == "blocked":
                hyp.status = "open"
        brain.gate_constants = gates
        return entry

    if entry is None:
        entry = {"id": gid, "host": event.host, "method": event.method, "path": event.path}
        gates.append(entry)
    entry.update({
        "kind": "gate_constant",
        "status": "active",
        "http_status": event.status,
        "length": event.length,
        "body_hash": event.body_hash,
        "sample_count": event.sample_count,
        "evidence_ids": list(event.evidence_ids),
        "recorded_at": now,
        "mode": "enforce" if enforce else "shadow",
    })
    reason = _blocked_reason(entry)
    entry["reason"] = reason
    if not enforce:
        entry.setdefault("blocked_cells", {})
        entry.setdefault("blocked_hypotheses", [])
        brain.gate_constants = gates[-200:]
        return entry
    blocked_cells: dict = dict(entry.get("blocked_cells") or {})
    for cell in brain.coverage_cells:
        if (str(cell.get("method") or "GET").upper() == event.method
                and normalize_path(str(cell.get("path") or "/")) == event.path
                and _same_host(str(cell.get("host") or "").lower(), event.host)
                and cell.get("status") in CELL_OPEN):
            blocked_cells[cell["id"]] = cell.get("status")
            cell["status"] = "blocked"
            cell["reason"] = reason[:500]
            if event.evidence_ids:
                cell["evidence_ids"] = list(dict.fromkeys(
                    [*(cell.get("evidence_ids") or []), event.evidence_ids[-1]]))
    blocked_hyps = list(entry.get("blocked_hypotheses") or [])
    for hyp in brain.hypotheses:
        if hyp.status not in ("open", "in_progress"):
            continue
        host, path = _target_parts(hyp.target)
        if path and path == event.path and _same_host(host, event.host):
            hyp.status = "blocked"
            hyp.evidence = reason[:2000]
            blocked_hyps.append(hyp.id)
    entry["blocked_cells"] = blocked_cells
    entry["blocked_hypotheses"] = list(dict.fromkeys(blocked_hyps))
    brain.gate_constants = gates[-200:]
    return entry


def active_gates(brain_dict: Any) -> list[dict]:
    if not isinstance(brain_dict, dict):
        return []
    return [g for g in (brain_dict.get("gate_constants") or [])
            if isinstance(g, dict) and g.get("status") == "active"]


# ---------------------------------------------------------------------------
# Manager integration
# ---------------------------------------------------------------------------


def _store_gate(store: Any) -> ConstantResponseGate:
    gate = getattr(store, "_constant_gate", None)
    if gate is None:
        gate = ConstantResponseGate(gate_threshold())
        store._constant_gate = gate
    return gate


def _apply_to_manager(manager: Any, event: GateEvent) -> None:
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    brain = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
    entry = apply_event_to_brain(brain, event, enforce=gate_enabled())
    if entry is None:
        return
    manager._engagement_brain = brain.to_dict()
    logger.info("constant gate %s: %s %s%s", event.kind, event.method, event.host, event.path)
    try:
        from app.services.agent.action_ledger import active_run_id, append_action

        append_action(
            active_run_id.get(), entry["id"] + f"-{int(time.time())}", "completed",
            "gate_constant", target=f"{event.host}{event.path}",
            detail=(f"{event.kind} {event.method} status={event.status} "
                    f"samples={event.sample_count}")[:300],
            evidence_ids=list(event.evidence_ids[-4:]),
        )
    except Exception:
        logger.debug("gate ledger entry skipped", exc_info=True)


def _on_loop() -> bool:
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        return False


def observe_exchange(store: Any, payload: Any, *, evidence_id: str = "") -> Optional[GateEvent]:
    """Called by ``EvidenceStore.record`` for every ``http_exchange``."""
    if not gate_observing() or not isinstance(payload, dict):
        return None
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    url = request.get("url") or ""
    body = response.get("body")
    if body is None:
        body = response.get("body_preview")
    event = _store_gate(store).observe(
        method=str(request.get("method") or "GET"), url=str(url),
        request_body=request.get("body"), status=response.get("status"),
        body=body if isinstance(body, str) else None, length=response.get("length"),
        evidence_id=evidence_id,
    )
    if event is None:
        return None
    ref = getattr(store, "_manager_ref", None)
    manager = ref() if callable(ref) else None
    if manager is None:
        return event
    if _on_loop():
        try:
            _apply_to_manager(manager, event)
        except Exception:
            logger.debug("constant gate brain update failed", exc_info=True)
    else:
        # A worker thread must not rewrite the brain the event loop also
        # writes; the next tool call on the loop applies it.
        pending = store.__dict__.setdefault("_constant_gate_pending", [])
        pending.append(event)
    return event


def flush_pending(manager: Any) -> None:
    store = getattr(manager, "_evidence_store", None)
    pending = getattr(store, "_constant_gate_pending", None) if store is not None else None
    if not pending:
        return
    events = list(pending)
    pending.clear()
    for event in events:
        try:
            _apply_to_manager(manager, event)
        except Exception:
            logger.debug("constant gate brain update failed", exc_info=True)


def _is_probing_tool(tool_name: str) -> bool:
    return tool_name in PROBING_TOOLS or tool_name.startswith(_PROBING_PREFIXES)


def _changes_identity(args: dict) -> bool:
    identity = str(args.get("identity") or args.get("identity_a") or "").strip().lower()
    if identity and identity != "anonymous":
        return True
    blob = json.dumps(args, default=str).lower()
    return any(marker in blob for marker in ('"authorization"', '"cookie"', "authorization:",
                                             "cookie:", "-b ", "--cookie"))


def _requested_method(args: dict) -> str:
    method = str(args.get("method") or "").strip().upper()
    if method:
        return method
    body = args.get("body")
    if isinstance(body, dict) and body.get("method"):
        return str(body["method"]).upper()
    match = _CURL_METHOD.search(json.dumps(args, default=str))
    return match.group(1).upper() if match else "GET"


def refusal_for(manager: Any, tool_name: str, args: Any) -> Optional[dict]:
    """A refusal result when ``tool_name`` would probe a gated route.

    In shadow mode it never refuses: a call enforce mode would have refused
    is counted on the gate entry (``would_refuse``) and logged."""
    mode = gate_mode()
    if mode == "off" or not _is_probing_tool(tool_name or ""):
        return None
    refusal = _refusal(manager, tool_name, args)
    if refusal is None or mode == "enforce":
        return refusal
    gate_id = (refusal.get("gate") or {}).get("id")
    brain = getattr(manager, "_engagement_brain", None)
    for gate in (brain or {}).get("gate_constants") or [] if isinstance(brain, dict) else []:
        if isinstance(gate, dict) and gate.get("id") == gate_id:
            gate["would_refuse"] = int(gate.get("would_refuse") or 0) + 1
    logger.info("constant gate (shadow) would refuse %s on %s", tool_name, gate_id)
    return None


def _refusal(manager: Any, tool_name: str, args: Any) -> Optional[dict]:
    try:
        from app.services.agent.evidence_store import verification_run

        if verification_run.get():
            return None
    except Exception:
        pass
    flush_pending(manager)
    gates = active_gates(getattr(manager, "_engagement_brain", None))
    if not gates or not isinstance(args, dict) or _changes_identity(args):
        return None
    method = _requested_method(args)
    urls = _URL_IN_TEXT.findall(json.dumps(args, default=str))
    for raw in urls:
        key = route_key(method, raw.rstrip(".)"))
        if key is None:
            continue
        for gate in gates:
            if (gate.get("host"), gate.get("method"), gate.get("path")) == key:
                status = gate.get("http_status")
                return {
                    "success": False,
                    "error": "constant_response_gate",
                    "output": (
                        f"Not sent: {key[1]} {key[0]}{key[2]} answered {gate.get('sample_count')} "
                        f"different inputs with the same response (HTTP {status}, same body "
                        "after removing your payload). It is behaving like a WAF, login wall "
                        "or catch-all, so more payload variations will not tell you anything. "
                        "Change approach: use a test identity, a different method, content "
                        "type or route, or record this route as blocked and move on."
                    ),
                    "gate": {k: gate.get(k) for k in ("id", "host", "method", "path",
                                                       "http_status", "sample_count",
                                                       "evidence_ids")},
                }
    return None


def format_gates_for_prompt(brain_dict: Any, limit: int = 8) -> str:
    rows = active_gates(brain_dict)[-limit:]
    if not rows:
        return ""
    enforced = [g for g in rows if g.get("mode", "enforce") == "enforce"]
    shadow = [g for g in rows if g.get("mode") == "shadow"]
    lines = []
    if enforced:
        lines.append("Constant-response routes (probing refused; change approach):")
        for g in enforced:
            lines.append(f"- {g.get('method')} {g.get('host')}{g.get('path')}: HTTP "
                         f"{g.get('http_status')} for {g.get('sample_count')} inputs")
    if shadow:
        lines.append("Constant-response routes (warning: every input got the same answer; "
                     "more payload variations are unlikely to help, change approach):")
        for g in shadow:
            lines.append(f"- {g.get('method')} {g.get('host')}{g.get('path')}: HTTP "
                         f"{g.get('http_status')} for {g.get('sample_count')} inputs")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# d2: sweep abort and strict intents (docs/parity/d2-engine-depth.md)
# ---------------------------------------------------------------------------

SWEEP_ABORT_HINT = "constant_gate_sweep"
STRICT_HINT = "constant_gate_strict"
# Why the commander re-opens work on a gated route (fireteam_dispatch
# reopen_reason); read by the strict check before each specialist starts.
reopen_reason_var: ContextVar[str] = ContextVar("constant_gate_reopen_reason", default="")


def sweep_abort_threshold() -> int:
    """Gate refusals a specialist may collect before it is stopped (0 = never)."""
    from app.core.config import settings

    if not gate_enabled():
        return 0
    try:
        return max(0, int(getattr(settings, "AGENT_CONSTANT_GATE_SWEEP_ABORT", 0) or 0))
    except (TypeError, ValueError):
        return 0


def strict_enabled() -> bool:
    from app.core.config import settings

    return gate_enabled() and bool(getattr(settings, "AGENT_CONSTANT_GATE_STRICT", False))


def gate_for_target(brain_dict: Any, target: str) -> Optional[dict]:
    """The active gate whose host and path match a directive target (any method)."""
    host, path = _target_parts(target)
    if not path:
        return None
    for gate in active_gates(brain_dict):
        if gate.get("path") == path and _same_host(host, str(gate.get("host") or "")):
            return gate
    return None


def strict_refusal(manager: Any, directive: Any) -> Optional[str]:
    """Why a new intent on a gated route is refused in strict mode, or None.

    A directive may target a gated route only when it cites hypothesis ids
    (``hypothesis_ids``) or the dispatch gave a ``reopen_reason``.
    """
    if not strict_enabled() or directive is None:
        return None
    if list(getattr(directive, "hypothesis_ids", None) or []):
        return None
    if str(getattr(directive, "reopen_reason", "") or reopen_reason_var.get() or "").strip():
        return None
    flush_pending(manager)
    gate = gate_for_target(getattr(manager, "_engagement_brain", None),
                           str(getattr(directive, "target", "") or ""))
    if gate is None:
        return None
    return (f"{gate.get('method')} {gate.get('host')}{gate.get('path')} is a constant-response "
            f"route (HTTP {gate.get('http_status')} for {gate.get('sample_count')} inputs). "
            "Strict mode: a new intent there must cite hypothesis_ids or give a "
            "reopen_reason that says what changed")
