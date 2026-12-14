"""Per-host mutation leases shared by every specialist in one agent run.

Parallel specialists that change state on the same host interfere with each
other: one deletes the record another is about to prove an IDOR on, two
intruder batches trip the same lockout, a password change lands between
another worker's login and its follow-up. Reads are safe to overlap; writes
are not. This module serializes state-changing tool calls per host:

* a tool call is a mutation when it carries a non-GET/HEAD/OPTIONS method
  (structured ``method``, a nested request ``method`` or ``curl -X``), or is
  an inherently state-changing tool (intruder, credential spray, captured
  request mutation, unless an explicit safe method is given);
* before such a call runs, the caller takes the lease for each target host
  (scheme + host + port, as ``egress_governor.host_key``) in the run's
  registry, keyed by (organization, session, run) like the egress governor,
  so leases never cross tenants or runs;
* a caller waits up to ``AGENT_MUTATION_LEASE_WAIT_SECONDS`` and otherwise
  gets a refusal naming the holder; the lease is released when the call ends
  (including cancellation);
* nested tool calls inside a lease, in the same task, are re-entrant (no
  self-deadlock); a child task waits like any other caller.

``lease_status()`` lists the holders for the run (the ``lease_status`` tool),
and ``format_lease_brief()`` is the "who holds what" block shown to
specialists.

Behind ``AGENT_MUTATION_LEASES`` (default off). Idea from ARTEX task leases;
independent implementation.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
import time
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, AsyncIterator, Optional

logger = logging.getLogger(__name__)

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
STATE_CHANGING_TOOLS = frozenset({
    "run_intruder_batch", "test_credential_spray", "execute_hydra", "execute_brutus",
    "mutate_captured_request",
})
# Tools that can send any method; a mutation only when the method says so.
_METHOD_TOOLS_PREFIXES = ("scoped_assessment_", "scoped_input_")
_METHOD_TOOLS = frozenset({
    "replay_http_request", "execute_curl", "sandbox_shell", "run_custom_probe",
    "run_poc_python", "compare_requests", "execute_browser", "sandbox_browser",
    "run_assessment_workflow", "test_authorization_boundary",
})
_URL = re.compile(r'https?://[^\s"\'<>},\\]+')
_CURL_METHOD = re.compile(r"(?:-X|--request)\s*['\"]?([A-Za-z]+)")
_JSON_METHOD = re.compile(r'"method"\s*:\s*"([A-Za-z]+)"')
_PY_METHOD = re.compile(r"requests\.(post|put|patch|delete)\(|method\s*=\s*['\"](POST|PUT|PATCH|DELETE)",
                        re.I)
_BROWSER_WRITE = ('"click"', '"fill"', '"submit"')

current_specialist: ContextVar[str] = ContextVar("current_specialist", default="")
# (owning task id, hosts): re-entry only counts inside the task that holds the
# lease, not in child tasks that copied the context.
_held: ContextVar[tuple] = ContextVar("mutation_leases_held", default=(0, frozenset()))


def leases_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_MUTATION_LEASES", False))


def _wait_seconds() -> float:
    from app.core.config import settings

    try:
        return max(0.0, float(getattr(settings, "AGENT_MUTATION_LEASE_WAIT_SECONDS", 90.0)))
    except (TypeError, ValueError):
        return 90.0


def _methods(tool_name: str, args: dict) -> set[str]:
    found: set[str] = set()
    method = str(args.get("method") or "").strip().upper()
    if method:
        found.add(method)
    blob = json.dumps(args, default=str)
    found.update(m.upper() for m in _JSON_METHOD.findall(blob))
    found.update(m.upper() for m in _CURL_METHOD.findall(blob))
    for a, b in _PY_METHOD.findall(blob):
        found.add((a or b).upper())
    if tool_name in {"execute_browser", "sandbox_browser"} and any(
            token in blob.lower() for token in _BROWSER_WRITE):
        found.add("POST")
    return found


def is_mutation(tool_name: str, args: Any) -> bool:
    args = args if isinstance(args, dict) else {}
    methods = _methods(tool_name, args)
    if tool_name in STATE_CHANGING_TOOLS:
        # An explicit, all-safe method list (a GET captured request) is a read.
        return not (methods and methods <= SAFE_METHODS)
    if tool_name in _METHOD_TOOLS or tool_name.startswith(_METHOD_TOOLS_PREFIXES):
        return bool(methods - SAFE_METHODS)
    return False


def mutation_hosts(args: Any) -> list[str]:
    from app.services.agent.egress_governor import host_key

    args = args if isinstance(args, dict) else {}
    hosts = []
    for raw in _URL.findall(json.dumps(args, default=str)):
        key = host_key(raw.rstrip(".)"))
        if key.split("://", 1)[-1].split(":")[0]:
            hosts.append(key)
    if not hosts:
        try:
            from app.services.agent.tools import current_seed_target

            seed = current_seed_target.get() or ""
        except Exception:
            seed = ""
        if seed:
            hosts.append(host_key(seed if "://" in seed else f"https://{seed}"))
    return sorted(set(hosts))


@dataclass
class _Holder:
    holder: str
    tool: str
    acquired_at: float


class _RunLeases:
    def __init__(self) -> None:
        self.locks: dict[str, asyncio.Lock] = {}
        self.holders: dict[str, _Holder] = {}
        self.waiting: dict[str, list[str]] = {}
        self.last_used = time.monotonic()

    def lock_for(self, host: str) -> asyncio.Lock:
        lock = self.locks.get(host)
        if lock is None:
            lock = self.locks[host] = asyncio.Lock()
        return lock


_registry: dict[tuple, _RunLeases] = {}
_registry_lock = threading.Lock()
_IDLE_EVICT_SECONDS = 3600.0


def _run_leases() -> _RunLeases:
    from app.services.agent.egress_governor import current_scope

    key = current_scope()
    now = time.monotonic()
    with _registry_lock:
        leases = _registry.get(key)
        if leases is None:
            for stale in [k for k, v in _registry.items()
                          if now - v.last_used > _IDLE_EVICT_SECONDS and not v.holders]:
                _registry.pop(stale, None)
            leases = _registry[key] = _RunLeases()
        leases.last_used = now
        return leases


def reset() -> None:
    with _registry_lock:
        _registry.clear()


class LeaseBusy(Exception):
    def __init__(self, host: str, holder: Optional[_Holder]):
        self.host = host
        self.holder = holder
        super().__init__(host)

    def refusal(self, tool_name: str) -> dict:
        who = self.holder
        held = (f"{who.holder} ({who.tool}, {int(time.monotonic() - who.acquired_at)}s)"
                if who else "another specialist")
        return {
            "success": False,
            "error": "mutation_lease_busy",
            "output": (
                f"Not sent: {tool_name} changes state on {self.host}, and {held} holds that "
                "host's mutation lease. State-changing calls on one host run one at a time "
                "so parallel workers do not overwrite each other's records. Do read-only "
                "work now, call lease_status, or retry the change later."
            ),
        }


def _holder_name() -> str:
    return current_specialist.get() or "joshua"


@asynccontextmanager
async def mutation_lease(tool_name: str, args: Any, *,
                         wait_seconds: Optional[float] = None) -> AsyncIterator[list[str]]:
    """Hold every target host's lease for a state-changing call.

    Yields the hosts acquired (empty when not a mutation, leases are off, or
    the caller already holds them). Raises :class:`LeaseBusy` on timeout.
    """
    if not leases_enabled() or not is_mutation(tool_name, args):
        yield []
        return
    task_id = id(asyncio.current_task())
    owner, held = _held.get()
    if owner != task_id:
        held = frozenset()
    hosts = [h for h in mutation_hosts(args) if h not in held]
    if not hosts:
        yield []
        return
    leases = _run_leases()
    wait = _wait_seconds() if wait_seconds is None else wait_seconds
    holder = _holder_name()
    acquired: list[str] = []
    try:
        for host in hosts:  # sorted: a fixed order cannot deadlock
            lock = leases.lock_for(host)
            leases.waiting.setdefault(host, []).append(holder)
            try:
                await asyncio.wait_for(lock.acquire(), timeout=max(0.001, wait))
            except asyncio.TimeoutError:
                raise LeaseBusy(host, leases.holders.get(host)) from None
            finally:
                queue = leases.waiting.get(host) or []
                if holder in queue:
                    queue.remove(holder)
            leases.holders[host] = _Holder(holder, tool_name, time.monotonic())
            acquired.append(host)
        token = _held.set((task_id, held | frozenset(acquired)))
        try:
            yield acquired
        finally:
            _held.reset(token)
    finally:
        for host in acquired:
            leases.holders.pop(host, None)
            lock = leases.locks.get(host)
            if lock is not None and lock.locked():
                lock.release()


def lease_status() -> list[dict]:
    """Current holders and waiters for this run."""
    if not leases_enabled():
        return []
    leases = _run_leases()
    now = time.monotonic()
    rows = []
    for host in sorted(set(leases.holders) | {h for h, q in leases.waiting.items() if q}):
        holder = leases.holders.get(host)
        rows.append({
            "host": host,
            "holder": holder.holder if holder else "",
            "tool": holder.tool if holder else "",
            "held_seconds": round(now - holder.acquired_at, 1) if holder else 0,
            "waiting": list(leases.waiting.get(host) or []),
        })
    return rows


def format_lease_brief(exclude_holder: str = "") -> str:
    """'Who holds what' block for a specialist's context; "" when idle."""
    rows = [r for r in lease_status() if r["holder"] and r["holder"] != exclude_holder]
    if not rows:
        return ""
    lines = ["Mutation leases held by teammates (state changes on these hosts wait):"]
    for row in rows[:8]:
        waiting = f"; waiting: {', '.join(row['waiting'])}" if row["waiting"] else ""
        lines.append(f"- {row['host']}: {row['holder']} via {row['tool']} "
                     f"({row['held_seconds']}s){waiting}")
    return "\n".join(lines)


def purge_session(organization_id, session_id: str) -> int:
    """Drop idle lease tables of one (org, session), whatever the run id (sec3)."""
    dropped = 0
    with _registry_lock:
        for key in [k for k, v in _registry.items()
                    if len(k) >= 2 and k[1] == session_id
                    and (organization_id is None or k[0] in (organization_id, str(organization_id)))
                    and not v.holders]:
            _registry.pop(key, None)
            dropped += 1
    return dropped


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("mutation_leases", lambda ctx: purge_session(ctx.organization_id, ctx.session_id))
