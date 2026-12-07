"""Hard loop breakers for agent tool calls (per run).

Two detectors, both enforced in code rather than as prompt advice:

Fail loop
    The same tool call (tool + canonical arguments) failing with the same
    normalised error AGENT_FAIL_LOOP_LIMIT times is blocked: further identical
    calls are refused without executing, and the refusal tells the model to
    change approach. The orchestrator escalates to the operator if the model
    keeps sending blocked calls.

Gate constant
    AGENT_GATE_CONSTANT_INPUTS distinct inputs to one route (method + origin +
    path + identity) that all produce an identical response (status + length +
    normalised body hash) mean the route is a wall, not a signal. The route is
    recorded as a gate fact and further *new* inputs to it are refused before
    any request is sent. Replays of an input already seen are still allowed, as
    are verifier runs.

State is process-local and keyed by the run (action-ledger run id, else the
agent session id). It is bounded and cheap; nothing here persists.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.core.config import settings

_MAX_RUNS = 256
_MAX_ROUTES = 2048
_MAX_CALLS = 4096

FAIL_LOOP_ERROR = "fail_loop_blocked"
GATE_CONSTANT_ERROR = "gate_constant_blocked"

_VOLATILE = re.compile(
    r"(?i)\b[0-9a-f]{16,}\b"            # hashes, request ids, tokens
    r"|\b\d{4}-\d{2}-\d{2}[t ][\d:.]+z?\b"  # timestamps
    r"|\b\d+(?:\.\d+)?\s*(?:ms|s|sec|seconds)\b"  # durations
    r"|\d+"                               # remaining digits
)


def _normalise(text: str, limit: int = 600) -> str:
    text = _VOLATILE.sub("#", str(text or "")[:limit * 4])
    return " ".join(text.split())[:limit]


def _digest(value: Any) -> str:
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:24]


def _limit(name: str, default: int) -> int:
    try:
        return int(getattr(settings, name, default))
    except (TypeError, ValueError):
        return default


@dataclass
class _RunGuard:
    lock: threading.Lock = field(default_factory=threading.Lock)
    # (call fingerprint, error hash) -> consecutive identical failures
    failures: "OrderedDict[Tuple[str, str], int]" = field(default_factory=OrderedDict)
    # call fingerprint -> blocked summary
    blocked: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    # route -> response signature -> set(input hashes)
    route_responses: "OrderedDict[str, Dict[str, set]]" = field(default_factory=OrderedDict)
    # route -> input hashes seen
    route_inputs: Dict[str, set] = field(default_factory=dict)
    # route -> gate fact
    gates: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    refusals: int = 0


_RUNS: "OrderedDict[str, _RunGuard]" = OrderedDict()
_RUNS_LOCK = threading.Lock()


def current_run_key() -> str:
    """The action-ledger run id, else the agent session id, else ''."""
    try:
        from app.services.agent.action_ledger import active_run_id

        run_id = active_run_id.get()
        if run_id:
            return f"run:{run_id}"
    except Exception:
        pass
    try:
        from app.services.agent.tools import current_session_id

        session_id = current_session_id.get()
        if session_id:
            return f"session:{session_id}"
    except Exception:
        pass
    return ""


def _guard(run_key: str, create: bool = True) -> Optional[_RunGuard]:
    if not run_key:
        return None
    with _RUNS_LOCK:
        guard = _RUNS.get(run_key)
        if guard is None and create:
            guard = _RunGuard()
            _RUNS[run_key] = guard
            while len(_RUNS) > _MAX_RUNS:
                _RUNS.popitem(last=False)
        elif guard is not None:
            _RUNS.move_to_end(run_key)
        return guard


def reset(run_key: str = "") -> None:
    """Forget a run's state (tests, run end). Empty key clears everything."""
    with _RUNS_LOCK:
        if run_key:
            _RUNS.pop(run_key, None)
        else:
            _RUNS.clear()


# --------------------------------------------------------------------------
# Fail loop
# --------------------------------------------------------------------------

def call_fingerprint(tool_name: str, tool_args: Any) -> str:
    from app.services.agent.action_fingerprint import _canonical

    args = tool_args if isinstance(tool_args, dict) else {"_": tool_args}
    return _digest({"tool": tool_name, "args": _canonical(args)})


def _failure_text(result: Dict[str, Any]) -> Optional[str]:
    """Normalised error text if the result is a failure, else None."""
    if not isinstance(result, dict):
        return None
    output = result.get("output")
    text_output = output if isinstance(output, str) else ""
    failed = result.get("success") is False or text_output.lstrip().startswith(
        ("Error", "error:")
    )
    if not failed:
        return None
    error = result.get("error") or ""
    if isinstance(output, dict):
        text_output = str(output.get("error") or output.get("output") or "")
    return _normalise(f"{error} | {text_output}")


def check_call(run_key: str, tool_name: str, tool_args: Any) -> Optional[Dict[str, Any]]:
    """Refusal result if this exact call is in a fail loop, else None."""
    if _limit("AGENT_FAIL_LOOP_LIMIT", 3) <= 0:
        return None
    guard = _guard(run_key, create=False)
    if guard is None:
        return None
    fingerprint = call_fingerprint(tool_name, tool_args)
    with guard.lock:
        blocked = guard.blocked.get(fingerprint)
        if not blocked:
            return None
        guard.refusals += 1
        blocked["refusals"] = blocked.get("refusals", 0) + 1
    return {
        "success": False,
        "error": FAIL_LOOP_ERROR,
        "output": (
            f"Blocked: this exact {tool_name} call already failed "
            f"{blocked['count']} times with the same error "
            f"({blocked['error'][:160]}). It was not executed again. "
            "Change approach: different arguments, a different tool, or a different "
            "hypothesis. If the failure is environmental (tool missing, scope, "
            "credentials), ask the operator."
        ),
        "loop_guard": {"kind": "fail_loop", **{k: blocked[k] for k in ("count", "error")}},
    }


def observe_result(run_key: str, tool_name: str, tool_args: Any, result: Dict[str, Any]) -> None:
    """Count identical failures; block the call once the limit is reached."""
    limit = _limit("AGENT_FAIL_LOOP_LIMIT", 3)
    if limit <= 0 or not run_key:
        return
    fingerprint = call_fingerprint(tool_name, tool_args)
    error = _failure_text(result)
    guard = _guard(run_key, create=error is not None)
    if guard is None:
        return
    with guard.lock:
        if error is None:
            # A success breaks the streak for this call.
            for key in [k for k in guard.failures if k[0] == fingerprint]:
                guard.failures.pop(key, None)
            return
        key = (fingerprint, _digest(error))
        # A different error for the same call restarts the streak.
        for other in [k for k in guard.failures if k[0] == fingerprint and k != key]:
            guard.failures.pop(other, None)
        count = guard.failures.get(key, 0) + 1
        guard.failures[key] = count
        guard.failures.move_to_end(key)
        while len(guard.failures) > _MAX_CALLS:
            guard.failures.popitem(last=False)
        if count >= limit:
            guard.blocked[fingerprint] = {
                "tool": tool_name, "count": count, "error": error, "refusals": 0,
            }


def blocked_refusals(run_key: str) -> int:
    guard = _guard(run_key, create=False)
    return guard.refusals if guard else 0


# --------------------------------------------------------------------------
# Gate constant
# --------------------------------------------------------------------------

def _route(method: str, url: str, identity: str) -> str:
    parts = urlsplit(str(url or ""))
    origin = f"{parts.scheme}://{(parts.netloc or '').lower()}"
    path = parts.path or "/"
    return f"{(method or 'GET').upper()} {origin}{path} as {identity or 'anonymous'}"


def body_text_of(body: Any) -> str:
    if body is None:
        return ""
    if isinstance(body, bytes):
        return body.decode("utf-8", "replace")
    if isinstance(body, str):
        return body
    return json.dumps(body, sort_keys=True, default=str)


def _input_hash(url: str, body: Any, headers: Optional[Dict[str, Any]]) -> str:
    parts = urlsplit(str(url or ""))
    material_headers = {
        str(k).lower(): str(v) for k, v in (headers or {}).items()
        if str(k).lower() not in {"cookie", "authorization", "x-aegis-verify",
                                  "content-length", "user-agent", "accept-encoding"}
    }
    return _digest({"query": parts.query, "body": body_text_of(body),
                    "headers": material_headers})


def response_signature(status: int, body_text: str) -> str:
    text = str(body_text or "")
    return f"{int(status)}:{len(text) // 16}:{_digest(_normalise(text, limit=20000))}"


def gate_check(
    run_key: str, *, method: str, url: str, identity: str = "",
    body: Any = None, headers: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Refusal message if ``url`` is a gated route and this input is new."""
    if _limit("AGENT_GATE_CONSTANT_INPUTS", 5) <= 0:
        return None
    guard = _guard(run_key, create=False)
    if guard is None:
        return None
    route = _route(method, url, identity)
    with guard.lock:
        gate = guard.gates.get(route)
        if not gate:
            return None
        if _input_hash(url, body, headers) in guard.route_inputs.get(route, set()):
            return None
        guard.refusals += 1
        gate["refusals"] = gate.get("refusals", 0) + 1
    return (
        f"{GATE_CONSTANT_ERROR}: {route} returned the identical response "
        f"(status {gate['status']}) to {gate['inputs']} distinct inputs. "
        "It is a constant gate, not an oracle; no request was sent. Do not sweep more "
        "values on this route: switch hypothesis class, identity, method or route."
    )


def gate_observe(
    run_key: str, *, method: str, url: str, identity: str = "",
    body: Any = None, headers: Optional[Dict[str, Any]] = None,
    status: int, body_text: str,
) -> Optional[Dict[str, Any]]:
    """Record one exchange; return the gate fact when the route just gated."""
    threshold = _limit("AGENT_GATE_CONSTANT_INPUTS", 5)
    if threshold <= 0 or not run_key:
        return None
    guard = _guard(run_key)
    if guard is None:
        return None
    route = _route(method, url, identity)
    request_input = _input_hash(url, body, headers)
    signature = response_signature(status, body_text)
    with guard.lock:
        guard.route_inputs.setdefault(route, set()).add(request_input)
        by_signature = guard.route_responses.setdefault(route, {})
        guard.route_responses.move_to_end(route)
        while len(guard.route_responses) > _MAX_ROUTES:
            old, _ = guard.route_responses.popitem(last=False)
            guard.route_inputs.pop(old, None)
        inputs = by_signature.setdefault(signature, set())
        inputs.add(request_input)
        if route in guard.gates:
            return None
        # Only a route whose every observed input got the same answer is a gate.
        if len(by_signature) == 1 and len(inputs) >= threshold:
            gate = {"route": route, "status": int(status), "inputs": len(inputs),
                    "signature": signature, "refusals": 0}
            guard.gates[route] = gate
            return dict(gate)
    return None


def gate_facts(run_key: str = "") -> List[Dict[str, Any]]:
    guard = _guard(run_key or current_run_key(), create=False)
    if guard is None:
        return []
    with guard.lock:
        return [dict(g) for g in guard.gates.values()]


def format_gate_facts(run_key: str = "", limit: int = 8) -> str:
    """Prompt block listing gated routes (empty when none)."""
    gates = gate_facts(run_key)
    if not gates:
        return ""
    lines = ["## Gated routes (constant response — do not sweep further)"]
    for gate in gates[:limit]:
        lines.append(
            f"- {gate['route']}: status {gate['status']} for {gate['inputs']} distinct inputs"
        )
    return "\n".join(lines)
