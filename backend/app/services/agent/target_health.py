"""Notice when the target stops answering, and stop hammering it.

A host that went down, or a WAF that started dropping the agent's
connections, makes every call fail the same way while the agent keeps
spending turns and requests on it. This tracks consecutive transport
failures (connection refused or reset, timeouts, DNS failures, 502/503/504
gateway errors) per host across all tools of the engagement:

* after ``WARN_AFTER`` in a row, the tool result says the host looks
  unreachable and suggests pausing or slowing down;
* after ``PAUSE_AFTER``, calls to that host are refused for
  ``PAUSE_SECONDS``; then one call is let through as a probe, and a success
  clears the streak.

Any successful call to the host clears its streak. Target answers such as
403 or 404 are results, not health failures.

Idea from ARTEX's target health tracker (github.com/BaaRai/ARTEX,
traffic/target_health.go, server/stagnation.go); independent implementation.
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

WARN_AFTER = 6
PAUSE_AFTER = 12
PAUSE_SECONDS = 60.0
_FAILURE = re.compile(
    r"connecterror|connecttimeout|readtimeout|timed out|timeout error|connection refused|"
    r"connection reset|server disconnected|remoteprotocolerror|name or service not known|"
    r"nodename nor servname|getaddrinfo failed|temporary failure in name resolution|"
    r"no route to host|network is unreachable|\b50[234] (?:bad gateway|service unavailable|"
    r"gateway time-?out)", re.I)


def _hosts(tool_args: Any) -> List[str]:
    from app.services.agent.governance.risk_scorer import hosts_in

    hosts = sorted({h.lower() for h in hosts_in(tool_args if isinstance(tool_args, dict) else {}) if h})
    if hosts:
        return hosts
    try:
        from app.services.agent.tools import current_seed_target

        seed = current_seed_target.get() or ""
    except Exception:
        seed = ""
    host = (urlsplit(seed if "://" in seed else f"https://{seed}").hostname or "") if seed else ""
    return [host.lower()] if host else []


def _table(manager: Any) -> Dict[str, Dict[str, float]]:
    table = getattr(manager, "_target_health", None)
    if not isinstance(table, dict):
        table = {}
        try:
            setattr(manager, "_target_health", table)
        except Exception:
            pass
    return table


def is_transport_failure(result: Any) -> bool:
    if not isinstance(result, dict) or result.get("success", True):
        return False
    if result.get("blocked") or result.get("error") in ("host_mutation_lease_busy",
                                                         "target_paused"):
        return False
    text = f"{result.get('error') or ''} {str(result.get('output') or '')[:2000]}"
    return bool(_FAILURE.search(text))


def before_call(manager: Any, tool_name: str, tool_args: Any) -> Optional[Dict[str, Any]]:
    """A refusal while a host is paused, else None (the call may run)."""
    if manager is None:
        return None
    now = time.monotonic()
    table = _table(manager)
    for host in _hosts(tool_args):
        row = table.get(host)
        if not row or row.get("paused_until", 0) <= 0:
            continue
        if now < row["paused_until"]:
            wait = int(row["paused_until"] - now)
            return {"success": False, "error": "target_paused", "blocked": True,
                    "output": (f"{tool_name} was not sent: {host} failed {int(row['streak'])} "
                               f"requests in a row and is paused for {wait}s more. Work on "
                               "another host or on analysis; one probe goes through after the pause.")}
        row["paused_until"] = 0.0  # pause over: this call is the probe
    return None


def after_call(manager: Any, tool_name: str, tool_args: Any, result: Any) -> Any:
    """Update streaks and annotate the result. Returns the result."""
    if manager is None or not isinstance(result, dict):
        return result
    hosts = _hosts(tool_args)
    if not hosts:
        return result
    table = _table(manager)
    failed = is_transport_failure(result)
    for host in hosts:
        row = table.setdefault(host, {"streak": 0, "paused_until": 0.0})
        if not failed:
            if result.get("error") != "target_paused":
                row["streak"], row["paused_until"] = 0, 0.0
            continue
        row["streak"] += 1
        streak = int(row["streak"])
        if streak >= PAUSE_AFTER:
            row["paused_until"] = time.monotonic() + PAUSE_SECONDS
            _note(manager, host, streak, paused=True)
        elif streak == WARN_AFTER:
            _note(manager, host, streak, paused=False)
        if streak >= WARN_AFTER:
            hint = (f"\n\nTARGET HEALTH: {host} has failed {streak} requests in a row "
                    "(connection/timeout/gateway). It may be down or blocking this run: slow down, "
                    "check it with one light request, or work elsewhere"
                    + (f"; calls to it are paused for {int(PAUSE_SECONDS)}s." if streak >= PAUSE_AFTER
                       else "."))
            if isinstance(result.get("output"), str):
                result["output"] += hint
            result["target_health"] = {"host": host, "consecutive_failures": streak}
    return result


def _note(manager: Any, host: str, streak: int, *, paused: bool) -> None:
    brain = getattr(manager, "_engagement_brain", None)
    if not isinstance(brain, dict):
        return
    from app.services.agent.engagement_brain import count_gate_event

    count_gate_event(brain, "target_paused" if paused else "target_degraded", 1)
    notes = list(brain.get("notes") or [])
    notes.append(f"Target health: {host} failed {streak} requests in a row"
                 + (" (paused)" if paused else ""))
    brain["notes"] = notes[-200:]


__all__ = ["before_call", "after_call", "is_transport_failure"]
