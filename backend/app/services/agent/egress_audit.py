"""Tamper-evident log of every egress decision a run makes (ARTEX's egress audit).

ARTEX writes each connection decision of a task's egress proxy (allowed or
denied, and why) to an audit log the operator can check, and shows the counts
on the task. Prowl's forward proxy and probe-egress only wrote denials to the
application log and kept counts in memory.

Each decision becomes a row in the run's action ledger (``AgentActionReceipt``,
event ``egress_allow`` / ``egress_deny``, phase ``egress``), so no new table is
needed and the rows live and die with the run. The rows form a hash chain per
run: ``fingerprint = sha256(previous fingerprint + canonical record)``, and the
record (with its sequence number and the previous hash) is kept in ``detail``.
Editing, deleting or reordering a row breaks the chain, which ``verify`` finds.

Sources: ``forward_proxy`` (scanners and the browser, egress_forward_proxy.py),
``probe_egress`` (model-written probes, from the relay's job log) and
``in_process`` (Prowl's own governed httpx client).

Writes go through one background thread in submission order, so a decision
never waits on the database and the chain order is the order of decisions.
Past ``AGENT_EGRESS_AUDIT_MAX`` rows in a run, allowed decisions are only
counted; denials are always written.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)

EVENT_ALLOW = "egress_allow"
EVENT_DENY = "egress_deny"
PHASE = "egress"
GENESIS = "0" * 64
DEFAULT_MAX_ROWS = 20000

_lock = threading.Lock()
_chains: Dict[str, Dict[str, Any]] = {}
_writer = ThreadPoolExecutor(max_workers=1, thread_name_prefix="egress-audit")


def _enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_EGRESS_AUDIT", True))
    except Exception:
        return True


def _max_rows() -> int:
    try:
        from app.core.config import settings

        return max(0, int(getattr(settings, "AGENT_EGRESS_AUDIT_MAX", DEFAULT_MAX_ROWS)))
    except Exception:
        return DEFAULT_MAX_ROWS


def _current_run() -> str:
    try:
        from app.services.agent.action_ledger import active_run_id

        return str(active_run_id.get() or "")
    except Exception:
        return ""


def canonical(record: Dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)


def chain_hash(prev: str, record: Dict[str, Any]) -> str:
    return hashlib.sha256((prev + canonical(record)).encode()).hexdigest()


def _state(run_id: str) -> Dict[str, Any]:
    state = _chains.get(run_id)
    if state is None:
        state = {"seq": 0, "prev": GENESIS, "allowed": 0, "denied": 0, "unwritten": 0,
                 "denied_hosts": {}, "sources": {}, "loaded": False}
        _chains[run_id] = state
    return state


def _resume(run_id: str, state: Dict[str, Any]) -> None:
    """Continue a chain this process did not start (restart, another worker)."""
    state["loaded"] = True
    try:
        from app.db.database import SessionLocal
        from app.models.agent_run_ledger import AgentActionReceipt

        with SessionLocal() as db:
            row = (db.query(AgentActionReceipt)
                   .filter(AgentActionReceipt.run_id == run_id,
                           AgentActionReceipt.phase == PHASE,
                           AgentActionReceipt.event.in_((EVENT_ALLOW, EVENT_DENY)))
                   .order_by(AgentActionReceipt.id.desc()).first())
        if row is not None and row.fingerprint:
            state["prev"] = row.fingerprint
            state["seq"] = int(json.loads(row.detail or "{}").get("seq") or 0)
    except Exception:
        logger.debug("egress audit chain resume failed", exc_info=True)


def record(*, source: str, host: str, port: Any = "", method: str = "", allowed: bool,
           reason: str = "", run_id: Optional[str] = None, at: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Append one decision to the run's chain. Returns the chained record."""
    if not _enabled():
        return None
    run_id = str(run_id or _current_run() or "")
    if not run_id:
        return None
    host = str(host or "").lower().rstrip(".")[:255]
    with _lock:
        state = _state(run_id)
        if not state["loaded"]:
            _resume(run_id, state)
        state["allowed" if allowed else "denied"] += 1
        state["sources"][source] = state["sources"].get(source, 0) + 1
        if not allowed:
            state["denied_hosts"][host] = state["denied_hosts"].get(host, 0) + 1
        if allowed and state["seq"] >= _max_rows():
            state["unwritten"] += 1
            return None
        state["seq"] += 1
        rec = {"seq": state["seq"], "at": round(float(at or time.time()), 3), "source": source,
               "method": str(method or "")[:16], "host": host, "port": str(port or ""),
               "allowed": bool(allowed), "reason": str(reason or "")[:160]}
        prev = state["prev"]
        digest = chain_hash(prev, rec)
        state["prev"] = digest
        # Submitted under the lock, so the writer sees rows in chain order.
        _writer.submit(_write, run_id, rec, prev, digest)
    return {**rec, "prev": prev, "hash": digest}


def _write(run_id: str, rec: Dict[str, Any], prev: str, digest: str) -> None:
    # Written directly, not through append_action: its redaction and 300-char
    # cut would change the hashed text. Nothing secret is in the record.
    try:
        from app.db.database import SessionLocal
        from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger

        with SessionLocal() as db:
            if db.get(AgentRunLedger, run_id) is None:
                return
            db.add(AgentActionReceipt(
                run_id=run_id, action_id=f"egress-{rec['seq']}",
                event=EVENT_ALLOW if rec["allowed"] else EVENT_DENY,
                tool_name=str(rec["source"])[:128],
                target=f"{rec['host']}:{rec['port']}".rstrip(":")[:512], phase=PHASE,
                detail=canonical({**rec, "prev": prev}), evidence_ids=[], fingerprint=digest))
            db.commit()
    except Exception:
        logger.debug("egress audit write failed", exc_info=True)


def record_relay_log(entries: Iterable[Dict[str, Any]], *, run_id: Optional[str] = None) -> int:
    """Chain probe-egress's per-job log ({method, host, port, at, allowed, reason})."""
    n = 0
    for entry in entries or []:
        if not isinstance(entry, dict) or not entry.get("host"):
            continue
        record(source="probe_egress", host=entry.get("host"), port=entry.get("port"),
               method=entry.get("method"), allowed=entry.get("allowed", True) is not False,
               reason=entry.get("reason") or "", run_id=run_id, at=entry.get("at"))
        n += 1
    return n


def flush(timeout: float = 10.0) -> None:
    """Wait for queued writes (tests, run end)."""
    _writer.submit(lambda: None).result(timeout=timeout)


def summary(run_id: Optional[str] = None) -> Dict[str, Any]:
    """Counts for this process's view of the run (snapshot, task card)."""
    run_id = str(run_id or _current_run() or "")
    with _lock:
        state = _chains.get(run_id)
        if not state:
            return {"allowed": 0, "denied": 0, "unwritten": 0, "sources": {}, "denied_hosts": []}
        top = sorted(state["denied_hosts"].items(), key=lambda kv: -kv[1])[:10]
        return {"allowed": state["allowed"], "denied": state["denied"],
                "unwritten": state["unwritten"], "sources": dict(state["sources"]),
                "denied_hosts": [{"host": h, "count": c} for h, c in top],
                "head": state["prev"]}


def verify(rows: Iterable[Dict[str, Any]]) -> List[str]:
    """Check a run's chain. ``rows``: {detail, fingerprint} in insertion order.

    Returns problems (empty when the chain is intact).
    """
    problems: List[str] = []
    prev = None
    expected_seq = None
    for i, row in enumerate(rows):
        try:
            rec = json.loads(row.get("detail") or "")
        except ValueError:
            problems.append(f"row {i}: detail is not JSON")
            break
        claimed_prev = rec.pop("prev", None)
        seq = rec.get("seq")
        if prev is None:
            prev = claimed_prev  # a chain may start mid-run when rows were capped
            expected_seq = seq
        if claimed_prev != prev:
            problems.append(f"seq {seq}: previous hash does not match the row before it")
        if seq != expected_seq:
            problems.append(f"seq {seq}: expected {expected_seq} (row missing or reordered)")
        digest = chain_hash(claimed_prev or "", rec)
        if digest != row.get("fingerprint"):
            problems.append(f"seq {seq}: record was changed after it was written")
        prev = row.get("fingerprint")
        expected_seq = (seq or 0) + 1
    return problems


def verify_run(run_id: str) -> Dict[str, Any]:
    """Load a run's egress rows from the ledger and check the chain."""
    from app.db.database import SessionLocal
    from app.models.agent_run_ledger import AgentActionReceipt

    with SessionLocal() as db:
        rows = (db.query(AgentActionReceipt)
                .filter(AgentActionReceipt.run_id == run_id, AgentActionReceipt.phase == PHASE,
                        AgentActionReceipt.event.in_((EVENT_ALLOW, EVENT_DENY)))
                .order_by(AgentActionReceipt.id.asc()).all())
        data = [{"detail": r.detail, "fingerprint": r.fingerprint, "event": r.event} for r in rows]
    problems = verify(data)
    return {"rows": len(data), "allowed": sum(1 for r in data if r["event"] == EVENT_ALLOW),
            "denied": sum(1 for r in data if r["event"] == EVENT_DENY),
            "intact": not problems, "problems": problems[:20]}


def forget(run_id: str) -> None:
    with _lock:
        _chains.pop(run_id, None)
