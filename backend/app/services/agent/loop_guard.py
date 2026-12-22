"""Stop the agent from retrying a call that keeps failing the same way.

A tool called with the same arguments that returns the same error three times
in a row is a deterministic failure: a fourth try cannot change the outcome,
it only burns turns and budget. Likewise a call that keeps returning the
identical result is not progress.

The guard is a pure function of the run's own history (the orchestrator's
``execution_trace`` or a specialist's tool calls), so it needs no extra state
and survives checkpoint/resume unchanged. A later success on the same call
clears its count: the failure was intermittent, not deterministic.

The sweep guard covers the case those two miss: the agent keeps changing the
*value* it sends (an id, a password, a payload) to one route, and the route
answers identically every time. Each call is new, so the exact-repeat checks
never fire, but the route is a constant gate: more values cannot change the
answer. After ``AGENT_SWEEP_GUARD_THRESHOLD`` such calls the tool is refused
on that route and told to change something structural or escalate.

Ideas borrowed from ARTEX's fail-loop, poll-loop and constant-gate guards
(github.com/BaaRai/ARTEX, agent/failloop.go, agent/antipoll.go,
agent/gate_constant.go); this is an independent implementation.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import parse_qsl, urlsplit

from app.core.config import settings

# Three identical deterministic failures mean retrying cannot help.
DEFAULT_REPEAT_THRESHOLD = 3

# Calls that legitimately repeat with an unchanged answer (polling a background
# job, reading the run's own state). Never counted as a no-progress loop.
POLL_EXEMPT_TOOLS = frozenset({
    "get_tool_execution",
    "list_tool_executions",
    "read_evidence",
    "search_evidence",
    "get_engagement_brain",
    "sync_engagement_brain",
    "search_peer_traces",
    "describe_tools",
    "search_tools",
    "ask_user",
})


def loop_guard_enabled() -> bool:
    return bool(getattr(settings, "AGENT_LOOP_GUARD", True))


def repeat_threshold() -> int:
    try:
        value = int(getattr(settings, "AGENT_LOOP_GUARD_THRESHOLD", DEFAULT_REPEAT_THRESHOLD))
    except (TypeError, ValueError):
        value = DEFAULT_REPEAT_THRESHOLD
    return max(2, value)


def _digest(value: Any) -> str:
    try:
        raw = json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError):
        raw = str(value)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def call_signature(tool: str, args: Optional[Mapping[str, Any]]) -> str:
    """Stable identity for a tool call: tool name plus canonical arguments."""
    return f"{tool}:{_digest(dict(args or {}))}"


def _norm_result(text: Any, limit: int = 400) -> str:
    return " ".join(str(text or "").split())[:limit]


@dataclass(frozen=True)
class Attempt:
    """One past call, in the shape both loops can produce."""
    tool: str
    args: Mapping[str, Any]
    success: bool
    error: str = ""
    output: str = ""


@dataclass(frozen=True)
class LoopVerdict:
    kind: str  # "fail_loop" | "no_progress" | "sweep_loop"
    tool: str
    count: int
    error: str = ""
    route: str = ""
    # The last answer, quoted in the refusal so a caller that never saw it
    # (another specialist in the same engagement) still gets the result.
    last_output: str = ""

    def message(self) -> str:
        text = self._message()
        if self.last_output:
            text += f" Last answer: {self.last_output[:1500]}"
        return text

    def _message(self) -> str:
        if self.kind == "sweep_loop":
            return (
                f"SWEEP GUARD: {self.tool} sent {self.count} different inputs to {self.route} "
                "and every response was identical once the inputs themselves are ignored. "
                "The route answers the same whatever value it gets, so sweeping more values "
                "cannot change the outcome; this call was not sent. Treat it as a constant "
                "gate: use the response you already have, change something structural "
                "(HTTP method, content type, parameter location, identity or session state, "
                "a different route), record the gate as a negative with evidence, or ask "
                "the operator."
            )
        if self.kind == "fail_loop":
            return (
                f"LOOP GUARD: {self.tool} has failed {self.count} times in a row with the "
                f"same arguments and the same error ({self.error[:200] or 'no detail'}). "
                "Retrying cannot change the outcome, so this call was not sent again. "
                "Do not retry it with cosmetic changes. Either take a materially different "
                "approach, record the blocker as a negative with evidence, or if the cause "
                "is environmental (network filtered, missing binary, key, TLS/proxy) ask the "
                "operator for the one exact step that unblocks it."
            )
        return (
            f"LOOP GUARD: {self.tool} returned the identical result {self.count} times in a "
            "row with the same arguments. Repeating it is not progress, so this call was not "
            "sent again. Use the result you already have and move on to a different check."
        )


def _attempt_from_trace_step(step: Mapping[str, Any]) -> Optional[Attempt]:
    tool = str(step.get("tool_name") or "")
    if not tool:
        return None
    return Attempt(
        tool=tool,
        args=step.get("tool_args") or {},
        success=bool(step.get("success")),
        error=str(step.get("error_message") or ""),
        output=str(step.get("tool_output") or ""),
    )


def attempts_from_trace(trace: Iterable[Any]) -> list[Attempt]:
    out: list[Attempt] = []
    for step in trace or []:
        # A refusal is not an attempt: counting it would reset the run it
        # belongs to and let the looping call through on the next try.
        if isinstance(step, Mapping) and not str(step.get("error_message") or "").startswith("loop_guard:"):
            attempt = _attempt_from_trace_step(step)
            if attempt is not None:
                out.append(attempt)
    return out


def check_before_call(
    tool: str,
    args: Optional[Mapping[str, Any]],
    history: Iterable[Attempt],
    *,
    threshold: Optional[int] = None,
    no_progress: bool = True,
) -> Optional[LoopVerdict]:
    """Return a verdict when ``tool(args)`` should not be sent again.

    Looks only at earlier attempts of the exact same call. Interleaved calls to
    other tools do not hide a loop, and the run of identical outcomes must be
    unbroken: one success (for failures) or one different answer resets it.
    Then the sweep guard (``check_sweep``): the same tool and route with
    varying values and one unchanging answer.

    ``no_progress=False`` skips the identical-success check; it is for
    engagement-wide history, where the caller may not have seen the answer.
    """
    if not tool:
        return None
    history = list(history or [])
    verdict = (_check_repeat(tool, args, history, threshold=threshold, no_progress=no_progress)
               if loop_guard_enabled() else None)
    if verdict is None:
        verdict = check_sweep(tool, args, history)
    return verdict


def _check_repeat(
    tool: str,
    args: Optional[Mapping[str, Any]],
    history: Iterable[Attempt],
    *,
    threshold: Optional[int] = None,
    no_progress: bool = True,
) -> Optional[LoopVerdict]:
    limit = threshold or repeat_threshold()
    signature = call_signature(tool, args)
    same = [a for a in history if call_signature(a.tool, a.args) == signature]
    if len(same) < limit:
        return None
    tail = same[-limit:]

    # Deterministic failure: every recent attempt failed with the same error.
    if all(not a.success for a in tail):
        errors = {_norm_result(a.error or a.output) for a in tail}
        if len(errors) == 1:
            return LoopVerdict("fail_loop", tool, _run_length(same, failed=True), tail[-1].error or tail[-1].output)
        return None

    # No progress: identical successful answers to a non-polling call.
    # Evidence ids, nonces and timings differ on every call, so they are
    # stripped first; otherwise two identical answers never compare equal.
    if not no_progress or tool in POLL_EXEMPT_TOOLS:
        return None
    if all(a.success for a in tail):
        outputs = {_stable_output(a.output) for a in tail}
        if len(outputs) == 1 and tail[-1].output:
            return LoopVerdict("no_progress", tool, _run_length(same, failed=False))
    return None


def _stable_output(text: Any) -> str:
    """Digest of an answer with per-call noise (ids, nonces, timings) removed."""
    text = str(text or "")[:8000]
    for pattern in _NOISE:
        text = pattern.sub("<n>", text)
    return _digest(_norm_result(text, 4000))


def _run_length(same: list[Attempt], *, failed: bool) -> int:
    count = 0
    last_key = None
    for attempt in reversed(same):
        if attempt.success == failed:
            break
        key = _norm_result(attempt.error or attempt.output) if failed else _stable_output(attempt.output)
        if last_key is not None and key != last_key:
            break
        last_key = key
        count += 1
    return count


# ---------------------------------------------------------------------------
# Sweep guard: different values, same route, same answer.
# ---------------------------------------------------------------------------

DEFAULT_SWEEP_THRESHOLD = 5

# Argument names that carry the request's destination, in priority order.
_ROUTE_KEYS = (
    "url", "target_url", "request_url", "endpoint", "uri", "base_url", "target", "path",
)
_METHOD_KEYS = ("method", "http_method", "verb")
_HOST_KEYS = ("host", "hostname", "domain")

# Response noise that changes between identical answers: frame nonces,
# evidence/record ids, UUIDs, timestamps and timing fields.
_NOISE = (
    re.compile(r"nonce=[^\]\s]+"),
    re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I),
    re.compile(r"\b[0-9a-f]{12,}\b", re.I),
    re.compile(r"\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:z|[+-]\d{2}:?\d{2})?", re.I),
    re.compile(r'"?\b(?:elapsed|duration|took|latency|time|egress_wait)\w*"?\s*[:=]\s*"?[\d.]+(?:\s*m?s)?"?', re.I),
)


def sweep_guard_enabled() -> bool:
    return bool(getattr(settings, "AGENT_SWEEP_GUARD", True))


def sweep_threshold() -> int:
    try:
        value = int(getattr(settings, "AGENT_SWEEP_GUARD_THRESHOLD", DEFAULT_SWEEP_THRESHOLD))
    except (TypeError, ValueError):
        value = DEFAULT_SWEEP_THRESHOLD
    return max(3, value)


def _route_source(args: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
    """The destination string and the mapping it came from (args or a nested request)."""
    for container in (args, args.get("request") if isinstance(args.get("request"), Mapping) else None):
        if not container:
            continue
        for key in _ROUTE_KEYS:
            value = container.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip(), container
    return "", args


# Shell and script tools carry the destination inside a command string
# (``sandbox_shell`` running curl, a probe script). The route is read from it
# only when the command names exactly one route, so a loop over several URLs
# in one call is never mistaken for a sweep.
_COMMAND_KEYS = ("command", "cmd", "script", "code")
_COMMAND_URL = re.compile(r"""\bhttps?://[^\s'"<>`|;)]+""", re.I)
_COMMAND_METHOD = re.compile(r"(?:^|\s)(?:-X|--request)\s*['\"]?([A-Za-z]+)")
_COMMAND_BODY = re.compile(r"(?:^|\s)(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form|--json)\b")


def _command_route(args: Mapping[str, Any]) -> tuple[str, str]:
    """(url, method) named by a shell/script argument, or ("", "")."""
    for key in _COMMAND_KEYS:
        text = args.get(key)
        if not isinstance(text, str) or "://" not in text:
            continue
        urls = _COMMAND_URL.findall(text)
        routes = set()
        for url in urls:
            parts = urlsplit(url)
            routes.add((parts.scheme.lower(), (parts.netloc or "").lower(), parts.path.rstrip("/") or "/"))
        if len(routes) != 1:
            return "", ""
        match = _COMMAND_METHOD.search(text)
        method = match.group(1).upper() if match else ("POST" if _COMMAND_BODY.search(text) else "")
        return urls[0], method
    return "", ""


def call_route(tool: str, args: Optional[Mapping[str, Any]]) -> str:
    """``METHOD scheme://host/path`` for a call, or "" when it names no route.

    Query string and body are left out on purpose: they are the values a
    sweep varies.
    """
    args = dict(args or {})
    raw, container = _route_source(args)
    method = ""
    if not raw:
        raw, method = _command_route(args)
        if not raw:
            return ""
    for source in (() if method else (container, args)):
        for key in _METHOD_KEYS:
            value = source.get(key)
            if isinstance(value, str) and value.strip():
                method = value.strip().upper()
                break
        if method:
            break
    if "://" in raw:
        parts = urlsplit(raw)
        scheme, host, path = parts.scheme.lower(), (parts.hostname or "").lower(), parts.path
        if parts.port:
            host = f"{host}:{parts.port}"
    elif raw.startswith("/"):
        scheme, path = "", urlsplit(raw).path
        host = next((str(args.get(k)).lower() for k in _HOST_KEYS if args.get(k)), "")
    else:
        parts = urlsplit("//" + raw)
        scheme, host, path = "", (parts.hostname or "").lower(), parts.path
    if not host and not path:
        return ""
    path = re.sub(r"/{2,}", "/", path or "/")
    if len(path) > 1:
        path = path.rstrip("/")
    origin = f"{scheme}://{host}" if scheme else host
    return f"{method or 'ANY'} {origin}{path}"


def _input_values(args: Any, out: set[str]) -> None:
    """Every scalar the call sent, including query-string values in URLs."""
    if isinstance(args, Mapping):
        for value in args.values():
            _input_values(value, out)
    elif isinstance(args, (list, tuple)):
        for value in args:
            _input_values(value, out)
    elif isinstance(args, bool) or args is None:
        return
    elif isinstance(args, (int, float)):
        out.add(str(args))
    else:
        text = str(args)
        if not text.strip():
            return
        out.add(text)
        if "?" in text or "=" in text:
            query = urlsplit(text).query if "://" in text or text.startswith("/") else text
            for _key, value in parse_qsl(query, keep_blank_values=False):
                if value:
                    out.add(value)


def _sweep_key(attempt: Attempt) -> str:
    """The response with the call's own inputs and per-call noise removed."""
    text = str(attempt.output if attempt.success else (attempt.error or attempt.output) or "")[:8000]
    values: set[str] = set()
    _input_values(attempt.args, values)
    for value in sorted(values, key=len, reverse=True):
        if len(value) > 500:
            continue
        if value.isalnum() or len(value) < 2:
            text = re.sub(rf"(?<![\w]){re.escape(value)}(?![\w])", "<v>", text)
        else:
            text = text.replace(value, "<v>")
    for pattern in _NOISE:
        text = pattern.sub("<n>", text)
    return f"{int(attempt.success)}:{_digest(_norm_result(text, 4000))}"


def check_sweep(
    tool: str,
    args: Optional[Mapping[str, Any]],
    history: Iterable[Attempt],
    *,
    threshold: Optional[int] = None,
) -> Optional[LoopVerdict]:
    """Refuse a value-sweep of a route whose answers never change.

    The last ``threshold`` calls of this tool to this route must carry at
    least two different argument sets (exact repeats are the repeat guard's
    job) and produce one normalized response.
    """
    if not tool or not sweep_guard_enabled() or tool in POLL_EXEMPT_TOOLS:
        return None
    route = call_route(tool, args)
    if not route:
        return None
    limit = threshold or sweep_threshold()
    same = [a for a in history if a.tool == tool and call_route(a.tool, a.args) == route]
    if len(same) < limit:
        return None
    tail = same[-limit:]
    if len({call_signature(a.tool, a.args) for a in tail}) < 2:
        return None
    keys = [_sweep_key(a) for a in tail]
    if len(set(keys)) != 1:
        return None
    count = 0
    for attempt in reversed(same):
        if _sweep_key(attempt) != keys[0]:
            break
        count += 1
    return LoopVerdict("sweep_loop", tool, count, route=route,
                       last_output=_norm_result(tail[-1].output or tail[-1].error, 1500))


# ---------------------------------------------------------------------------
# Engagement-wide history: every specialist of one assessment shares it.
# ---------------------------------------------------------------------------

ENGAGEMENT_HISTORY_LIMIT = 2000


def engagement_history(holder: Any) -> list[Attempt]:
    """Calls already made in this engagement, kept on the shared tools manager."""
    history = getattr(holder, "_loop_guard_history", None) if holder is not None else None
    return list(history) if isinstance(history, list) else []


def record_engagement_attempts(holder: Any, attempts: Iterable[Attempt]) -> None:
    if holder is None:
        return
    history = getattr(holder, "_loop_guard_history", None)
    if not isinstance(history, list):
        history = []
        try:
            setattr(holder, "_loop_guard_history", history)
        except Exception:
            return
    history.extend(a for a in attempts if a.tool and not a.error.startswith("loop_guard:"))
    if len(history) > ENGAGEMENT_HISTORY_LIMIT:
        del history[: len(history) - ENGAGEMENT_HISTORY_LIMIT]


__all__ = [
    "Attempt",
    "LoopVerdict",
    "POLL_EXEMPT_TOOLS",
    "attempts_from_trace",
    "call_route",
    "call_signature",
    "check_before_call",
    "check_sweep",
    "engagement_history",
    "record_engagement_attempts",
    "loop_guard_enabled",
    "repeat_threshold",
    "sweep_guard_enabled",
    "sweep_threshold",
]
