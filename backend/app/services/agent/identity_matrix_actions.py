"""Analyst actions on identity-matrix cells (s5; the n3 grid was read-only).

Three actions on one matrix coverage cell of a run's engagement brain:

* ``skip``: close the cell as skipped with the analyst's reason;
* ``reopen``: put a skipped or tested-clean cell back to untested;
* ``requeue``: forget the m1 auto-replay result so the cell is replayed again
  (the cell goes back to untested with no ``matrix_replay``).

A cell holding a candidate or a finding is never changed here (those close
through the finding workflow), and a cell leased by a running specialist is
refused, so an analyst action cannot race the specialist's own write.

The functions are pure over a brain dict. A live run applies them at its next
think turn through the run-work command queue (``run_work.apply_commands``,
the run's single writer point); a finished run's snapshot is changed directly
by the route.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from app.services.agent.identity_matrix import SOURCE

ACTIONS = ("skip", "reopen", "requeue")
MAX_REASON = 400
MAX_HISTORY = 10
_OPEN = ("untested", "in_focus", "inconclusive")


def _text(value: Any, limit: int = 300) -> str:
    return " ".join(str(value if value is not None else "").split())[:limit]


def find_cell(brain: Optional[Dict[str, Any]], cell_id: str) -> Optional[Dict[str, Any]]:
    for cell in (brain or {}).get("coverage_cells") or []:
        if isinstance(cell, dict) and cell.get("id") == cell_id and cell.get("source") == SOURCE:
            return cell
    return None


def allowed_actions(cell: Dict[str, Any]) -> List[str]:
    """Which actions this cell accepts right now (the UI shows only these)."""
    if cell.get("candidate_id") or cell.get("finding_id") or cell.get("status") == "finding":
        return []
    if cell.get("lease_id"):
        return []
    status = str(cell.get("status") or "")
    out: List[str] = []
    if status in _OPEN:
        out.append("skip")
    if status in ("skipped", "tested_clean"):
        out.append("reopen")
    if status in _OPEN + ("skipped", "tested_clean") and (
            cell.get("matrix_replay") or status != "untested"):
        out.append("requeue")
    return out


def check_action(cell: Optional[Dict[str, Any]], action: str, reason: str = "") -> None:
    """Raise LookupError / ValueError when ``action`` cannot apply to ``cell`` now."""
    if action not in ACTIONS:
        raise ValueError(f"unknown action; use one of {', '.join(ACTIONS)}")
    if cell is None:
        raise LookupError("identity matrix cell not found")
    if cell.get("candidate_id") or cell.get("finding_id") or cell.get("status") == "finding":
        raise ValueError("this cell holds a candidate or finding; change it through the finding")
    if cell.get("lease_id"):
        raise ValueError("a running specialist holds this cell; try again after it reports")
    if action == "skip" and not _text(reason):
        raise ValueError("a reason is required to skip a cell")
    if action not in allowed_actions(cell):
        raise ValueError(f"cannot {action} a cell that is {cell.get('status') or 'open'}")


def apply_action(brain: Dict[str, Any], cell_id: str, action: str, *, reason: str = "",
                 by: str = "", at: Optional[float] = None) -> Dict[str, Any]:
    """Apply one action to the named matrix cell of ``brain`` in place; returns the cell."""
    cell = find_cell(brain, cell_id)
    check_action(cell, action, reason)
    assert cell is not None
    reason = _text(reason, MAX_REASON)
    who = _text(by, 120)
    previous = str(cell.get("status") or "")
    if action == "skip":
        cell["status"] = "skipped"
        cell["reason"] = (f"Analyst skip{(' by ' + who) if who else ''}: {reason}")[:500]
        # Not a blocked-identity or role skip: the matrix sync must not reopen it.
        cell["matrix_blocked"] = False
        cell["matrix_role_mismatch"] = ""
        cell["matrix_analyst_skip"] = True
    elif action == "reopen":
        cell["status"] = "untested"
        cell["matrix_blocked"] = False
        cell["matrix_role_mismatch"] = ""
        cell["matrix_analyst_skip"] = False
        cell["reason"] = (f"Reopened by analyst{(' ' + who) if who else ''}"
                          + (f": {reason}" if reason else ""))[:500]
    else:
        cell.pop("matrix_replay", None)
        cell["status"] = "untested"
        cell["matrix_blocked"] = False
        cell["matrix_role_mismatch"] = ""
        cell["matrix_analyst_skip"] = False
        cell["reason"] = (f"Re-queued for replay by analyst{(' ' + who) if who else ''}"
                          + (f": {reason}" if reason else ""))[:500]
    history = list(cell.get("matrix_analyst_actions") or [])[-(MAX_HISTORY - 1):]
    history.append({"action": action, "by": who, "reason": reason, "from": previous,
                    "at": round(float(at if at is not None else time.time()), 3)})
    cell["matrix_analyst_actions"] = history
    return cell


def result_message(cell: Dict[str, Any], action: str) -> str:
    where = f"{_text(cell.get('method'), 10)} {_text(cell.get('path'), 160)}".strip()
    actor = _text(cell.get("matrix_actor") or cell.get("identity"), 80)
    verb = {"skip": "skipped", "reopen": "reopened", "requeue": "re-queued for replay"}[action]
    return f"matrix cell {where} as {actor} {verb}"


__all__ = ["ACTIONS", "allowed_actions", "apply_action", "check_action", "find_cell",
           "result_message"]
