"""Startup check of encrypted settings and secrets (q4, P66).

At startup the read-only rekey dry run (``rekey_service.run(dry_run=True)``)
opens every sealed value in the database (``*_encrypted`` columns, pentest
auth config, sealed session credentials, sealed finding replays) with the
configured key ring. A value no key opens means ``SECRET_KEY`` is wrong or a
rotation was cut short; without this check the first sign is a connector,
LLM profile or credential failing in the middle of an assessment.

* ``STARTUP_SECRET_CHECK`` (default on): run the scan in a worker thread and
  log the result. Startup does not wait for it.
* ``STARTUP_SECRET_CHECK_STRICT`` (default off): startup waits for the scan
  and fails when any value is unreadable or the scan itself fails.

Only counts are reported, by table: no value, key material or row content.
The last result is kept in memory and shown by ``GET /admin/key-rotation``.
Evidence files and archives are not scanned here (``scripts/rekey.py
--dry-run`` covers them).
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

DB_TARGETS = ("fernet_columns", "pentest_auth", "session_credentials", "finding_replay")
_TARGET_TABLES = {"pentest_auth": "pentest_sessions",
                  "session_credentials": "agent_session_credentials",
                  "finding_replay": "vulnerabilities"}

_lock = threading.Lock()
_last: Optional[Dict[str, Any]] = None


class StartupSecretCheckFailed(RuntimeError):
    """Strict mode: stored secrets cannot be read with the configured keys."""


def summarize(report: Dict[str, Any]) -> Dict[str, Any]:
    """Counts by table from a rekey report. Holds no values or row ids."""
    by_table: Dict[str, int] = {}
    scanned = 0
    for target, parts in (report.get("targets") or {}).items():
        for part, counts in (parts or {}).items():
            scanned += int(counts.get("scanned") or 0)
            unreadable = int(counts.get("unreadable") or 0)
            if not unreadable:
                continue
            table = part.split(".", 1)[0] if target == "fernet_columns" else \
                _TARGET_TABLES.get(target, target)
            by_table[table] = by_table.get(table, 0) + unreadable
    return {
        "checked_at": datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
        "scanned": scanned,
        "unreadable": sum(by_table.values()),
        "unreadable_by_table": dict(sorted(by_table.items())),
        "on_previous_keys": int((report.get("totals") or {}).get("rekeyed") or 0),
        "errors": len(report.get("errors") or []),
        "ok": not by_table and not report.get("errors"),
    }


def run_check(db: Any = None) -> Dict[str, Any]:
    """Run the read-only scan and remember its summary. Sync: call it off the loop."""
    from app.services import rekey_service

    global _last
    own = db is None
    if own:
        from app.db.database import SessionLocal

        db = SessionLocal()
    try:
        report = rekey_service.run(db, targets=DB_TARGETS, dry_run=True)
        try:
            db.rollback()  # the dry run writes nothing; end its read transaction
        except Exception:
            pass
    finally:
        if own:
            db.close()
    summary = summarize(report)
    with _lock:
        _last = summary
    return summary


def last_result() -> Optional[Dict[str, Any]]:
    with _lock:
        return dict(_last) if _last is not None else None


def log_summary(summary: Dict[str, Any]) -> None:
    if summary["unreadable"]:
        logger.error(
            "Startup secret check: %s stored secret value(s) cannot be read with the configured "
            "SECRET_KEY / SECRET_KEY_PREVIOUS (by table: %s). Features using them will fail; "
            "check the key or finish the rotation (scripts/rekey.py --dry-run).",
            summary["unreadable"], ", ".join(f"{t} {n}" for t, n in summary["unreadable_by_table"].items()))
    elif summary["errors"]:
        logger.warning("Startup secret check: %s target(s) could not be scanned", summary["errors"])
    else:
        logger.info("Startup secret check: %s sealed value(s) read; %s still on a previous key",
                    summary["scanned"], summary["on_previous_keys"])


async def run_on_startup(*, strict: bool) -> Optional[Dict[str, Any]]:
    """Run the scan in a worker thread; in strict mode raise on any problem."""
    import asyncio

    try:
        summary = await asyncio.to_thread(run_check)
    except Exception as exc:
        logger.exception("Startup secret check could not run")
        if strict:
            raise StartupSecretCheckFailed(
                f"startup secret check could not run ({type(exc).__name__})") from exc
        return None
    log_summary(summary)
    if strict and not summary["ok"]:
        raise StartupSecretCheckFailed(
            f"{summary['unreadable']} stored secret value(s) cannot be read "
            f"(by table: {summary['unreadable_by_table']}; scan errors: {summary['errors']}); "
            "STARTUP_SECRET_CHECK_STRICT is on")
    return summary


__all__ = ["DB_TARGETS", "StartupSecretCheckFailed", "last_result", "log_summary", "run_check",
           "run_on_startup", "summarize"]
