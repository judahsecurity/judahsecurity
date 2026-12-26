"""One state-changing test per host at a time, across all specialists.

Parallel specialists can each send writes (POST/PUT/PATCH/DELETE, race
bursts) to the same host. Interleaved, they corrupt each other's state: a
coupon one worker is racing gets redeemed by another, a record one is
probing is changed underneath it. The hunt engine already serialized its own
mutating intents; this lease covers every tool call in the engagement.

A mutating call takes a lease on each target host before it runs and releases
it afterwards. Another worker's mutating call to a leased host waits up to
``WAIT_SECONDS``, then is refused with a "do read-only work or retry" result
(nothing was sent). Read-only calls never wait. The same worker may nest
calls. A lease expires after ``TTL_SECONDS`` so a crashed call cannot hold a
host forever.

Idea from ARTEX's stateful target guard (github.com/BaaRai/ARTEX,
intercept/stateful_guard.go, per-host mutation lease); independent
implementation.
"""

from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

WAIT_SECONDS = 20.0
TTL_SECONDS = 180.0
POLL_SECONDS = 0.25
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# Tools that change state whatever their arguments say.
MUTATING_TOOLS = frozenset({
    "test_race_condition", "scoped_race_assigned", "run_intruder_batch",
})


def _enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_HOST_MUTATION_LEASE", True))
    except Exception:
        return True


def _holder() -> str:
    try:
        from app.services.agent.governance.hooks import current_worker

        worker = current_worker.get()
    except Exception:
        worker = ""
    if worker:
        return worker
    task = asyncio.current_task()
    return f"task:{id(task)}" if task else "main"


def mutating_hosts(tool_name: str, tool_args: Any) -> List[str]:
    """Hosts a call would change state on; [] for a read-only call."""
    from app.services.agent.governance.risk_scorer import hosts_in, methods_in

    args = tool_args if isinstance(tool_args, dict) else {}
    methods = {m.upper() for m in methods_in(args)}
    if tool_name == "test_race_condition":
        methods.add(str(args.get("method") or "POST").upper())
    if not (methods & WRITE_METHODS or tool_name in MUTATING_TOOLS):
        return []
    hosts = sorted({h.lower() for h in hosts_in(args) if h})
    if not hosts:
        try:
            from app.services.agent.tools import current_seed_target

            seed = current_seed_target.get() or ""
        except Exception:
            seed = ""
        host = (urlsplit(seed if "://" in seed else f"https://{seed}").hostname or "") if seed else ""
        hosts = [host.lower()] if host else []
    return hosts


def _table(manager: Any) -> Dict[str, Tuple[str, float]]:
    table = getattr(manager, "_host_mutation_leases", None)
    if not isinstance(table, dict):
        table = {}
        try:
            setattr(manager, "_host_mutation_leases", table)
        except Exception:
            pass
    return table


def _try_take(table: Dict[str, Tuple[str, float]], hosts: List[str], holder: str) -> Optional[str]:
    """Take every host's lease, or none; returns a busy host when refused."""
    now = time.monotonic()
    for host in hosts:
        current = table.get(host)
        if current and current[0] != holder and current[1] > now:
            return host
    for host in hosts:
        table[host] = (holder, now + TTL_SECONDS)
    return None


@asynccontextmanager
async def mutation_lease(manager: Any, tool_name: str,
                         tool_args: Any) -> AsyncIterator[Optional[Dict[str, Any]]]:
    """Yields None when the call may run, or a refusal result to return."""
    hosts = mutating_hosts(tool_name, tool_args) if _enabled() and manager is not None else []
    if not hosts:
        yield None
        return
    table = _table(manager)
    holder = _holder()
    nested = all(table.get(h, ("", 0.0))[0] == holder and table[h][1] > time.monotonic()
                 for h in hosts)
    deadline = time.monotonic() + WAIT_SECONDS
    busy = _try_take(table, hosts, holder)
    while busy and time.monotonic() < deadline:
        await asyncio.sleep(POLL_SECONDS)
        busy = _try_take(table, hosts, holder)
    if busy:
        try:
            from app.services.agent.engagement_brain import count_gate_event

            count_gate_event(getattr(manager, "_engagement_brain", None), "host_lease_refused", 1)
        except Exception:
            pass
        yield {"success": False, "error": "host_mutation_lease_busy", "blocked": True,
               "output": (f"{tool_name} was not sent: another specialist is running a "
                          f"state-changing test on {busy}. Do read-only work on it, or test "
                          "another host, and retry this later.")}
        return
    try:
        yield None
    finally:
        if not nested:
            for host in hosts:
                if table.get(host, ("", 0.0))[0] == holder:
                    table.pop(host, None)


__all__ = ["mutation_lease", "mutating_hosts"]
