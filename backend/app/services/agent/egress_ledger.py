"""Per-session egress decisions: effective allowlist, recent denials, counts.

Fed from two places:

* sandbox job results (probe-egress ``egress`` log, SOCKS ``tcp`` summary and
  UDP datagram log), via ``ingest_sandbox_result``;
* in-process scope refusals (``assessment_scope.assert_url_in_scope``), via
  ``record_denial``.

Everything is in memory and bounded (``MAX_DENIALS`` per session,
``MAX_SESSIONS`` sessions, least recently used dropped). The UI reads
``snapshot``; the agent gets ``agent_note``: a compact line naming hosts that
were refused earlier but are covered by the allowlist now (so it retries them),
and new refusals since the last note.

With a shared coordination backend (G1) each process publishes the snapshot of
the sessions it changed as the ``egress`` read model, so the egress card works
from any API replica while the run (and its sandbox jobs) live elsewhere.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from typing import Any, Dict, Iterable, List, Optional

MAX_DENIALS = 200
MAX_SESSIONS = 512
MAX_HOSTS = 500
MAX_NOTE_HOSTS = 6

_lock = threading.RLock()
_sessions: "OrderedDict[str, _Ledger]" = OrderedDict()


class _Ledger:
    __slots__ = ("denials", "hosts", "allowlist", "allowlist_at", "retry_notified",
                 "noted_seq", "seq", "organization_id", "adb")

    def __init__(self) -> None:
        self.denials: deque = deque(maxlen=MAX_DENIALS)
        self.hosts: Dict[str, Dict[str, Any]] = {}
        self.allowlist: frozenset = frozenset()
        self.allowlist_at: Optional[float] = None
        self.retry_notified: set = set()
        self.noted_seq = 0
        self.seq = 0
        self.organization_id: Optional[int] = None
        # n7 (T57): ADB broker decisions (allow_adb / deny_adb), newest last.
        self.adb: deque = deque(maxlen=MAX_DENIALS)


def _norm(host: Any) -> str:
    return str(host or "").strip().lower().rstrip(".").strip("[]")


def _ledger(session_id: str, create: bool = True) -> Optional[_Ledger]:
    with _lock:
        ledger = _sessions.get(session_id)
        if ledger is None and create:
            ledger = _Ledger()
            _sessions[session_id] = ledger
            while len(_sessions) > MAX_SESSIONS:
                _sessions.popitem(last=False)
        elif ledger is not None:
            _sessions.move_to_end(session_id)
        return ledger


def _current_session() -> str:
    try:
        from app.services.agent.tools import current_session_id

        return str(current_session_id.get() or "")
    except Exception:
        return ""


def _current_org() -> Optional[int]:
    try:
        from app.services.agent.tools import current_organization_id

        value = current_organization_id.get()
        return int(value) if value else None
    except Exception:
        return None


def covered(host: str, allowlist: Iterable[str]) -> bool:
    """Is ``host`` covered by the allowlist (exact, subdomain, or ``*.`` entry)."""
    host = _norm(host)
    if not host:
        return False
    for raw in allowlist:
        item = _norm(raw)
        if item.startswith("*."):
            if host.endswith(item[1:]) and host != item[2:]:
                return True
            continue
        item = item.lstrip(".")
        if item and (host == item or host.endswith("." + item)):
            return True
    return False


def _host_row(ledger: _Ledger, host: str) -> Optional[Dict[str, Any]]:
    row = ledger.hosts.get(host)
    if row is None:
        if len(ledger.hosts) >= MAX_HOSTS:
            return None
        row = {"host": host, "allowed": 0, "denied": 0, "last_reason": "", "last_at": None,
               "sources": []}
        ledger.hosts[host] = row
    return row


def record_denial(session_id: Optional[str], host: str, *, reason: str, source: str,
                  port: Optional[int] = None, at: Optional[float] = None,
                  organization_id: Optional[int] = None) -> None:
    session_id = session_id or _current_session()
    host = _norm(host)
    if not session_id or not host:
        return
    ledger = _ledger(session_id)
    with _lock:
        ledger.seq += 1
        when = float(at or time.time())
        ledger.denials.append({"seq": ledger.seq, "at": round(when, 3), "host": host,
                               "port": port, "reason": str(reason or "")[:200],
                               "source": source})
        if organization_id or ledger.organization_id is None:
            ledger.organization_id = organization_id or _current_org()
        row = _host_row(ledger, host)
        if row is not None:
            row["denied"] += 1
            row["last_reason"] = str(reason or "")[:200]
            row["last_at"] = round(when, 3)
            if source not in row["sources"]:
                row["sources"].append(source)
        # A host refused again after a retry note may be noted again.
        ledger.retry_notified.discard(host)
    _dirty(session_id)
    try:
        from app.services.agent import refusal_ledger

        refusal_ledger.record("scope", host=host, reason=str(reason or ""), code=source,
                              organization_id=organization_id or ledger.organization_id,
                              session_id=session_id)
    except Exception:
        pass


def record_allowed(session_id: Optional[str], host: str, count: int = 1,
                   source: str = "sandbox") -> None:
    session_id = session_id or _current_session()
    host = _norm(host)
    if not session_id or not host or count <= 0:
        return
    ledger = _ledger(session_id)
    with _lock:
        row = _host_row(ledger, host)
        if row is not None:
            row["allowed"] += int(count)
            if source not in row["sources"]:
                row["sources"].append(source)
    _dirty(session_id)


def record_adb(session_id: Optional[str], *, endpoint: str, decision: str, kind: str = "",
               request: str = "", reason: str = "", serial: str = "", source: str = "adb_broker",
               organization_id: Optional[int] = None, at: Optional[float] = None) -> None:
    """One ADB decision (n7, T57). A deny also counts as an egress denial of
    the endpoint, so it shows on the egress card and in the agent note."""
    session_id = session_id or _current_session()
    if not session_id or decision not in ("allow_adb", "deny_adb"):
        return
    ledger = _ledger(session_id)
    with _lock:
        ledger.adb.append({"at": round(float(at or time.time()), 3), "decision": decision,
                           "endpoint": str(endpoint)[:200], "kind": str(kind)[:40],
                           "request": str(request)[:240], "reason": str(reason)[:200],
                           "serial": str(serial)[:128], "source": source})
        if organization_id and ledger.organization_id is None:
            ledger.organization_id = organization_id
    host = "adb:" + str(endpoint).split(" ", 1)[0]
    if decision == "deny_adb":
        record_denial(session_id, host, reason=f"deny_adb: {reason}"[:200], source=source,
                      organization_id=organization_id)
    else:
        record_allowed(session_id, host, source=source)
    _dirty(session_id)


def adb_decisions(session_id: str) -> List[Dict[str, Any]]:
    ledger = _ledger(session_id, create=False)
    if ledger is None:
        return []
    with _lock:
        return [dict(item) for item in reversed(ledger.adb)]


def note_allowlist(session_id: Optional[str], hosts: Iterable[str]) -> None:
    """Remember the session's effective allowlist (scope hosts) as last used."""
    session_id = session_id or _current_session()
    if not session_id:
        return
    value = frozenset(h for h in (_norm(x) for x in hosts or ()) if h)
    ledger = _ledger(session_id)
    with _lock:
        if value != ledger.allowlist:
            ledger.allowlist = value
            ledger.allowlist_at = time.time()
            changed = True
        else:
            changed = False
    if changed:
        _dirty(session_id)


def ingest_sandbox_result(session_id: Optional[str], result: Dict[str, Any],
                          allowed_hosts: Iterable[str] = ()) -> None:
    """Fold one probe-egress job result into the session ledger."""
    session_id = session_id or _current_session()
    if not session_id or not isinstance(result, dict):
        return
    if allowed_hosts:
        note_allowlist(session_id, allowed_hosts)
    for entry in result.get("egress") or []:
        if not isinstance(entry, dict):
            continue
        host = entry.get("host")
        if entry.get("allowed") is False:
            record_denial(session_id, host, reason=str(entry.get("reason") or "denied"),
                          source="sandbox_http", port=entry.get("port"), at=entry.get("at"))
        elif entry.get("allowed"):
            record_allowed(session_id, host, source="sandbox_http")
    tcp = result.get("tcp") if isinstance(result.get("tcp"), dict) else {}
    for row in tcp.get("destinations") or []:
        if not isinstance(row, dict):
            continue
        count = int(row.get("count") or 1)
        if row.get("allowed") is False:
            record_denial(session_id, row.get("host"), reason=str(row.get("reason") or "denied"),
                          source="sandbox_tcp", port=row.get("port"))
        else:
            record_allowed(session_id, row.get("host"), count, source="sandbox_tcp")
    udp = result.get("udp") if isinstance(result.get("udp"), dict) else {}
    for row in udp.get("destinations") or []:
        if not isinstance(row, dict):
            continue
        if row.get("allowed") is False:
            record_denial(session_id, row.get("host"), reason=str(row.get("reason") or "denied"),
                          source="sandbox_udp", port=row.get("port"))
        else:
            record_allowed(session_id, row.get("host"), int(row.get("count") or 1),
                           source="sandbox_udp")


def snapshot(session_id: str, allowlist: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    ledger = _ledger(session_id, create=False)
    if ledger is None:
        return {"session_id": session_id, "allowlist": sorted(allowlist or []),
                "allowlist_at": None, "denials": [], "hosts": [],
                "totals": {"denied": 0, "allowed": 0, "hosts": 0}}
    with _lock:
        current = frozenset(_norm(h) for h in allowlist) if allowlist is not None else ledger.allowlist
        hosts = []
        for row in ledger.hosts.values():
            item = dict(row, sources=list(row["sources"]))
            item["approved_now"] = covered(row["host"], current)
            hosts.append(item)
        hosts.sort(key=lambda r: (-r["denied"], -r["allowed"], r["host"]))
        denials = [dict(d, approved_now=covered(d["host"], current))
                   for d in reversed(ledger.denials)]
        return {
            "session_id": session_id,
            "allowlist": sorted(current),
            "allowlist_at": ledger.allowlist_at,
            "denials": denials,
            "adb": [dict(item) for item in reversed(ledger.adb)],
            "hosts": hosts,
            "totals": {"denied": sum(r["denied"] for r in hosts),
                       "allowed": sum(r["allowed"] for r in hosts),
                       "hosts": len(hosts)},
        }


def agent_note(session_id: Optional[str], allowlist: Optional[Iterable[str]] = None,
               *, mark: bool = True) -> str:
    """One compact line for the model, or "" when there is nothing new.

    Names hosts refused earlier that the allowlist covers now (each once until
    refused again) and refusals recorded since the previous note.
    """
    session_id = session_id or _current_session()
    ledger = _ledger(session_id, create=False) if session_id else None
    if ledger is None:
        return ""
    with _lock:
        current = frozenset(_norm(h) for h in allowlist) if allowlist is not None else ledger.allowlist
        retry = sorted(row["host"] for row in ledger.hosts.values()
                       if row["denied"] and row["host"] not in ledger.retry_notified
                       and covered(row["host"], current))
        fresh: Dict[str, str] = {}
        for item in ledger.denials:
            if item["seq"] > ledger.noted_seq and not covered(item["host"], current):
                fresh[item["host"]] = item["reason"]
        if not retry and not fresh:
            return ""
        parts = []
        if retry:
            shown = retry[:MAX_NOTE_HOSTS]
            more = f" (+{len(retry) - len(shown)} more)" if len(retry) > len(shown) else ""
            parts.append("now approved, retry what was refused: " + ", ".join(shown) + more)
        if fresh:
            shown = list(fresh.items())[-MAX_NOTE_HOSTS:]
            parts.append("refused (out of scope, do not retry unless approved): "
                         + "; ".join(f"{h} ({r})" for h, r in shown))
        if mark:
            ledger.retry_notified.update(retry)
            ledger.noted_seq = ledger.seq
        return "Egress: " + " | ".join(parts)


def organization_of(session_id: str) -> Optional[int]:
    ledger = _ledger(session_id, create=False)
    return ledger.organization_id if ledger else None


def forget(session_id: str) -> None:
    with _lock:
        _sessions.pop(session_id, None)


def reset() -> None:
    """Tests only."""
    with _lock:
        _sessions.clear()


def hosts_with_denials(session_id: str) -> List[str]:
    ledger = _ledger(session_id, create=False)
    if ledger is None:
        return []
    with _lock:
        return [h for h, row in ledger.hosts.items() if row["denied"]]


# ---------------------------------------------------------------- shared read model (G1)


def _dirty(session_id: Optional[str]) -> None:
    if not session_id:
        return
    try:
        from app.services import coordination

        coordination.get().mark_dirty("egress", session_id)
    except Exception:
        pass


def published_view(session_id: str) -> Optional[Dict[str, Any]]:
    """What the egress card shows for a session of this process (None when
    this process knows nothing about it)."""
    from app.services.agent import sandbox_jobs

    inflight = sandbox_jobs.jobs(session_id=session_id)
    if _ledger(session_id, create=False) is None and not inflight:
        return None
    snap = snapshot(session_id)
    snap["organization_id"] = organization_of(session_id)
    snap["inflight_sandbox_jobs"] = [{"job_id": j["job_id"], "started_at": j["started_at"]}
                                     for j in inflight]
    snap["agent_note_preview"] = agent_note(session_id, mark=False)
    return snap


def shared_view(session_id: str) -> Optional[Dict[str, Any]]:
    """The newest snapshot another process published for this session."""
    try:
        from app.services import coordination

        rows = coordination.get().read_model("egress", session_id)
    except Exception:
        return None
    for row in rows:
        if isinstance(row.get("data"), dict):
            return dict(row["data"], source_process=row["process_id"])
    return None


def _register_read_model() -> None:
    from app.services.coordination import read_model

    read_model("egress", ttl=3600.0)(published_view)


_register_read_model()
