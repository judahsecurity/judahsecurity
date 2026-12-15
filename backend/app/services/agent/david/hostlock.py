"""Per-host mutation lease and read-only baseline (ARTEX's idea, our design).

Two rules for state-changing traffic, per (run, host):

1. **Baseline first.** A mutating call is refused until a read-only call to
   that host has completed, so every change is made against a known state.
2. **One mutator at a time.** Only the intent holding the host's mutation
   lease may send state-changing requests to it. Each mutating call takes
   or renews the lease; it goes stale after ``LEASE_TTL_SECONDS`` and is
   released when the intent ends. Read-only calls are never blocked.

``MutationGuard`` wraps the run's tool chokepoint once, so the rules hold for
David's generic worker and for Prowl specialists alike. The intent making a
call is read from a context variable that the engine sets per worker task
(``current_intent``); calls outside any intent (mapping, verification) are
read-only by construction or exempt.
"""

from __future__ import annotations

import contextvars
import logging
import uuid
from datetime import timedelta
from typing import Any, Awaitable, Callable, Dict, Optional

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.david_exploration import DavidHostState
from app.services.agent.david import activity
from app.services.agent.david.graph_store import utcnow

logger = logging.getLogger(__name__)

LEASE_TTL_SECONDS = 900

# (intent id, lease token) of the worker task making the current call.
current_intent: contextvars.ContextVar[tuple[str, str]] = contextvars.ContextVar(
    "david_current_intent", default=("", "")
)


def _row(db: Session, run_id: str, host: str) -> DavidHostState:
    row = db.get(DavidHostState, (run_id, host))
    if row is not None:
        return row
    try:
        row = DavidHostState(run_id=run_id, host=host)
        db.add(row)
        db.commit()
    except IntegrityError:  # another worker created it first
        db.rollback()
        found = db.get(DavidHostState, (run_id, host))
        assert found is not None
        return found
    return row


def mark_baseline(db: Session, run_id: str, host: str) -> None:
    row = _row(db, run_id, host)
    if row.baseline_at is None:
        row.baseline_at = utcnow()
        db.commit()


def has_baseline(db: Session, run_id: str, host: str) -> bool:
    row = db.get(DavidHostState, (run_id, host))
    return row is not None and row.baseline_at is not None


def acquire(db: Session, run_id: str, host: str, intent_id: str, ttl: int = LEASE_TTL_SECONDS) -> Optional[str]:
    """Take or renew ``host``'s mutation lease for ``intent_id``.

    Returns the holder's token, or None when another live intent holds it.
    A compare-and-swap on the previous holder, so two workers never both win.
    """
    _row(db, run_id, host)
    now = utcnow()
    row = db.get(DavidHostState, (run_id, host))
    assert row is not None
    db.refresh(row)
    held = bool(row.lease_intent_id) and row.lease_expires_at is not None and row.lease_expires_at > now
    if held and row.lease_intent_id != intent_id:
        return None
    token = row.lease_token if held else uuid.uuid4().hex
    prev_holder, prev_token = row.lease_intent_id, row.lease_token
    n = (
        db.query(DavidHostState)
        .filter(
            DavidHostState.run_id == run_id,
            DavidHostState.host == host,
            DavidHostState.lease_intent_id == prev_holder,
            DavidHostState.lease_token == prev_token,
        )
        .update(
            {
                DavidHostState.lease_intent_id: intent_id,
                DavidHostState.lease_token: token,
                DavidHostState.lease_expires_at: now + timedelta(seconds=ttl),
            },
            synchronize_session=False,
        )
    )
    db.commit()
    db.expire_all()
    return token if n == 1 else None


def holder(db: Session, run_id: str, host: str) -> str:
    row = db.get(DavidHostState, (run_id, host))
    if row is None or not row.lease_intent_id or row.lease_expires_at is None:
        return ""
    return row.lease_intent_id if row.lease_expires_at > utcnow() else ""


def release_for_intent(db: Session, run_id: str, intent_id: str) -> int:
    n = (
        db.query(DavidHostState)
        .filter(DavidHostState.run_id == run_id, DavidHostState.lease_intent_id == intent_id)
        .update(
            {DavidHostState.lease_intent_id: "", DavidHostState.lease_token: "",
             DavidHostState.lease_expires_at: None},
            synchronize_session=False,
        )
    )
    db.commit()
    return n


def status(db: Session, run_id: str) -> Dict[str, Dict[str, Any]]:
    """Every host's baseline and current lease holder, for briefs and tools."""
    now = utcnow()
    out: Dict[str, Dict[str, Any]] = {}
    for row in db.query(DavidHostState).filter(DavidHostState.run_id == run_id).all():
        live = bool(row.lease_intent_id) and row.lease_expires_at is not None and row.lease_expires_at > now
        out[row.host] = {
            "baseline": row.baseline_at is not None,
            "lease_holder": row.lease_intent_id if live else "",
        }
    return out


Execute = Callable[[str, Dict[str, Any]], Awaitable[Any]]


class MutationGuard:
    """Wraps ``tools_manager.execute`` with the two per-host rules."""

    def __init__(self, db_factory: Callable[[], Session], run_id: str, execute: Execute) -> None:
        self._db_factory = db_factory
        self._run_id = run_id
        self._execute = execute
        self._tools_manager: Any = None

    @classmethod
    def install(cls, tools_manager: Any, db_factory: Callable[[], Session], run_id: str) -> Optional["MutationGuard"]:
        """Wrap the manager's chokepoint once; a later run only retargets it."""
        if not callable(getattr(tools_manager, "execute", None)):
            return None
        existing = getattr(tools_manager, "_david_mutation_guard", None)
        if isinstance(existing, cls):
            existing._db_factory = db_factory
            existing._run_id = run_id
            return existing
        guard = cls(db_factory, run_id, tools_manager.execute)
        guard._tools_manager = tools_manager
        tools_manager.execute = guard.execute
        tools_manager._david_mutation_guard = guard
        return guard

    def refusal(self, tool: str, args: Dict[str, Any]) -> str:
        """Why this call may not run now, or '' when it may."""
        if not activity.is_mutating(tool, args):
            return ""
        intent_id, _ = current_intent.get()
        url = activity.target_url(args)
        if not url and args.get("coverage_cell_id"):
            # Cell probes carry no URL: the cell names the host.
            from app.services.agent.david import cells

            cell = cells.find_cell(getattr(self, "_tools_manager", None), str(args["coverage_cell_id"]))
            url = cells.cell_url(getattr(self, "_tools_manager", None), cell) if cell else ""
            if not url:
                return "Refused: the coverage cell is unknown, so its host cannot be checked."
        host = activity.host_of(url)
        if not host:
            return ""
        db = self._db_factory()
        try:
            if not has_baseline(db, self._run_id, host):
                return (
                    f"Refused: no read-only baseline for {host} yet. Make a read-only "
                    f"GET or HEAD request to it first, then retry this state-changing call."
                )
            if not intent_id:
                return ""
            if acquire(db, self._run_id, host, intent_id) is None:
                return (
                    f"Refused: another worker holds the mutation lease for {host} "
                    f"(intent {holder(db, self._run_id, host)}). Do read-only work or "
                    f"finish; the planner can queue this with wait_for_lease."
                )
            return ""
        finally:
            db.close()

    async def execute(self, name: str, args: Dict[str, Any]) -> Any:
        why = self.refusal(name, args or {})
        if why:
            return {"success": False, "output": why, "error": "mutation_guard"}
        result = await self._execute(name, args)
        ok = bool(result.get("success")) if isinstance(result, dict) else bool(result)  # type: ignore[union-attr]
        if ok and not activity.is_mutating(name, args or {}):
            host = activity.host_of(activity.target_url(args or {}))
            if host:
                db = self._db_factory()
                try:
                    mark_baseline(db, self._run_id, host)
                except Exception:
                    db.rollback()
                    logger.debug("david: baseline mark failed", exc_info=True)
                finally:
                    db.close()
        return result
