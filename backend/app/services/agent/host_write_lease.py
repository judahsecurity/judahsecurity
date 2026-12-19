"""Per-host write leases between concurrent specialists (ARTEX phase 7d).

After ARTEX's per-host mutation leases (idea only). With the worker pool,
several specialists hunt one target at once. Read-only work can interleave
freely; state-changing work cannot: one specialist's password change, deleted
record or toggled setting silently changes what another one is measuring.

A specialist run (keyed by ``governance.hooks.current_worker``) takes the
lease on a host the first time it sends a state-changing request there
(method other than GET/HEAD/OPTIONS), declared in the tool arguments or seen
in the exchanges the call recorded. While it holds the lease, another
specialist's call that *declares* a state-changing method for that host is
refused with a message to do read-only work, pick another host, or report
blocked. Nothing waits, so nothing can deadlock. Leases are released when the
specialist run ends, and expire after ``_TTL_SECONDS`` as a backstop.

Scope: one lease table per agent run (``active_run_id``). The commander and
anything outside a specialist run are not affected.
``AGENT_HOST_WRITE_LEASE`` (default on) turns it off.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_TTL_SECONDS = 1800.0
_URL_KEYS = ("url", "target", "endpoint", "base_url", "uri")

_lock = threading.Lock()
# (run_id, host) -> {"holder": worker key, "since": monotonic, "method": first write}
_leases: Dict[Tuple[str, str], Dict[str, Any]] = {}


def enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_HOST_WRITE_LEASE", True))
    except Exception:
        return True


def _host(url: str) -> str:
    try:
        parts = urlsplit(str(url or ""))
    except ValueError:
        return ""
    return (parts.netloc or "").lower()


def declared_writes(args: Mapping[str, Any]) -> List[Tuple[str, str]]:
    """(host, method) pairs a call's arguments say it will send."""
    if not isinstance(args, Mapping):
        return []
    method = str(args.get("method") or "").strip().upper()
    if not method or method in SAFE_METHODS:
        return []
    hosts = {_host(args.get(k)) for k in _URL_KEYS if args.get(k)} - {""}
    return [(h, method) for h in sorted(hosts)]


def recorded_writes(records: Iterable[Mapping[str, Any]]) -> List[Tuple[str, str]]:
    """(host, method) pairs of state-changing exchanges in evidence records."""
    out = []
    for rec in records:
        payload = rec.get("payload") if isinstance(rec.get("payload"), Mapping) else {}
        request = payload.get("request") if isinstance(payload.get("request"), Mapping) else {}
        method = str(request.get("method") or "GET").upper()
        host = _host(request.get("url") or rec.get("target") or "")
        if host and method not in SAFE_METHODS:
            out.append((host, method))
    return out


def _live(entry: Optional[Dict[str, Any]], now: float) -> bool:
    return bool(entry) and now - entry["since"] < _TTL_SECONDS


def acquire(run_id: str, host: str, holder: str, method: str = "", *,
            now: Optional[float] = None) -> Optional[str]:
    """Take or keep the lease; returns the current holder when someone else has it."""
    if not (run_id and host and holder):
        return None
    current = time.monotonic() if now is None else now
    with _lock:
        entry = _leases.get((run_id, host))
        if _live(entry, current) and entry["holder"] != holder:
            return entry["holder"]
        if not _live(entry, current) or entry["holder"] != holder:
            _leases[(run_id, host)] = {"holder": holder, "since": current, "method": method}
    return None


def release_holder(holder: str) -> int:
    if not holder:
        return 0
    with _lock:
        keys = [k for k, v in _leases.items() if v["holder"] == holder]
        for k in keys:
            del _leases[k]
    return len(keys)


def holder_of(run_id: str, host: str) -> str:
    with _lock:
        entry = _leases.get((run_id, host))
        return entry["holder"] if _live(entry, time.monotonic()) else ""


def refusal(host: str, holder: str) -> str:
    who = holder.split(":", 1)[0] if holder else "another specialist"
    return (f"host_write_lease: {who} is running state-changing tests on {host}. Do read-only "
            "work on this host, test another host, or finish and report this test as blocked "
            "with this reason. Do not retry the write in this run.")


def check_call(args: Mapping[str, Any]) -> Optional[str]:
    """Refusal for a specialist call whose declared write would cross another's lease."""
    if not enabled():
        return None
    from app.services.agent.action_ledger import active_run_id
    from app.services.agent.governance.hooks import current_worker

    holder, run_id = current_worker.get() or "", active_run_id.get() or ""
    if not holder or not run_id:
        return None
    for host, method in declared_writes(args):
        other = acquire(run_id, host, holder, method)
        if other:
            return refusal(host, other)
    return None


def note_records(records: Iterable[Mapping[str, Any]]) -> None:
    """After a call: take free leases for hosts it actually wrote to."""
    if not enabled():
        return
    from app.services.agent.action_ledger import active_run_id
    from app.services.agent.governance.hooks import current_worker

    holder, run_id = current_worker.get() or "", active_run_id.get() or ""
    if not holder or not run_id:
        return
    for host, method in recorded_writes(records):
        acquire(run_id, host, holder, method)


def reset() -> None:
    with _lock:
        _leases.clear()
