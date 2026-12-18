"""Read-only operations x actors view of a run's identity matrix (n3 UI).

Built from the engagement brain (live, else the run snapshot). It reads the
k1/m1 state and changes nothing. Names, roles, statuses, reasons and
evidence ids only: the roster never holds secrets and no request or response
content is returned.

Cell states:

* ``open``: untested, in focus or inconclusive, nothing else known;
* ``needs_model``: auto-replay was refused, failed, or recorded a result the model
  must interpret;
* ``candidate``: a candidate (pending finding) is attached;
* ``finding``: closed with a finding;
* ``tested_clean``: closed clean with the actor's evidence;
* ``no_identity_with_role``: skipped, no registered identity holds the role;
* ``identity_blocked``: skipped, the actor cannot authenticate;
* ``skipped``: skipped with another reason.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.services.agent.identity_matrix import BLOCKED_PREFIX, ROLE_PREFIX, SOURCE

MAX_OPERATIONS = 300
_STATES = ("open", "needs_model", "candidate", "finding", "tested_clean",
           "no_identity_with_role", "identity_blocked", "skipped")


def _text(value: Any, limit: int = 300) -> str:
    return str(value if value is not None else "").strip()[:limit]


def cell_state(cell: Dict[str, Any]) -> str:
    status = _text(cell.get("status"))
    reason = _text(cell.get("reason"), 500)
    replay = cell.get("matrix_replay") if isinstance(cell.get("matrix_replay"), dict) else {}
    if status == "skipped":
        if reason.startswith(ROLE_PREFIX):
            return "no_identity_with_role"
        if cell.get("matrix_blocked") or reason.startswith(BLOCKED_PREFIX):
            return "identity_blocked"
        return "skipped"
    if status == "tested_clean":
        return "tested_clean"
    if status == "finding" or cell.get("finding_id"):
        return "finding"
    if cell.get("candidate_id"):
        return "candidate"
    if replay.get("status") in ("needs_model", "error") or (
            replay.get("status") == "replayed" and replay.get("outcome") != "denied"):
        return "needs_model"
    return "open"


def _evidence(cell: Dict[str, Any]) -> List[str]:
    replay = cell.get("matrix_replay") if isinstance(cell.get("matrix_replay"), dict) else {}
    ids: List[str] = []
    for value in [replay.get("baseline_evidence_id"), replay.get("actor_evidence_id"),
                  *(cell.get("evidence_ids") or [])]:
        value = _text(value, 80)
        if value and value not in ids:
            ids.append(value)
    return ids[:8]


def _replay(cell: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    replay = cell.get("matrix_replay")
    if not isinstance(replay, dict) or not replay.get("status"):
        return None
    out = {key: replay.get(key) for key in ("status", "outcome", "baseline_status", "actor_status",
                                            "baseline_evidence_id", "actor_evidence_id",
                                            "role_needed", "at") if replay.get(key) not in (None, "")}
    if replay.get("reason"):
        out["reason"] = _text(replay["reason"])
    if replay.get("leaked_fields"):
        out["leaked_fields"] = [_text(f, 80) for f in replay["leaked_fields"][:10]]
    return out


def build_view(brain: Any) -> Dict[str, Any]:
    """The grid for one brain dict (``{}`` / None gives an empty view)."""
    from app.services.agent import identity_matrix
    from app.services.agent.identity_matrix_actions import allowed_actions

    brain = brain if isinstance(brain, dict) else {}
    state = brain.get("identity_matrix") if isinstance(brain.get("identity_matrix"), dict) else {}
    roster = [{"name": _text(row.get("name"), 80), "host": _text(row.get("host"), 255),
               "role": _text(row.get("role"), 80), "tenant": _text(row.get("tenant"), 80),
               "status": _text(row.get("status"), 20) or "active", "reason": _text(row.get("reason"), 240)}
              for row in (state.get("identities") or []) if isinstance(row, dict) and row.get("name")]
    actors = ["anonymous"] + [row["name"] for row in roster if row["name"] != "anonymous"]
    operations = {str(op.get("id")): op for op in brain.get("application_operations") or []
                  if isinstance(op, dict) and op.get("id")}
    rows: Dict[str, Dict[str, Any]] = {}
    counts = {key: 0 for key in _STATES}
    for cell in brain.get("coverage_cells") or []:
        if not isinstance(cell, dict) or cell.get("source") != SOURCE:
            continue
        op_id = _text(cell.get("operation_id"), 120) or _text(cell.get("hypothesis_id"), 120)
        row = rows.get(op_id)
        if row is None:
            op = operations.get(op_id, {})
            row = rows[op_id] = {
                "operation_id": op_id,
                "method": _text(cell.get("method") or op.get("method") or "GET", 16).upper(),
                "host": _text(cell.get("host") or op.get("host"), 255),
                "path": _text(cell.get("path") or op.get("path"), 500),
                "reasons": [_text(r, 40) for r in (cell.get("matrix_reasons") or [])][:6],
                "rank": int(cell.get("priority_rank", 2) or 0),
                "cells": {},
            }
        actor = _text(cell.get("matrix_actor") or cell.get("identity"), 80) or "anonymous"
        if actor not in actors:
            actors.append(actor)
        state_name = cell_state(cell)
        counts[state_name] += 1
        row["cells"][actor] = {
            "cell_id": _text(cell.get("id"), 120),
            "state": state_name,
            "status": _text(cell.get("status"), 30),
            "baseline": _text(cell.get("matrix_baseline_identity"), 80),
            "reason": _text(cell.get("reason"), 500),
            "evidence_ids": _evidence(cell),
            "candidate_id": _text(cell.get("candidate_id"), 120),
            "finding_id": _text(cell.get("finding_id"), 120),
            "replay": _replay(cell),
            # s5: what an analyst may do with this cell now, and what was done.
            "actions": allowed_actions(cell),
            "analyst_actions": [
                {k: (_text(a.get(k), 400) if k != "at" else a.get(k))
                 for k in ("action", "by", "reason", "from", "at")}
                for a in (cell.get("matrix_analyst_actions") or [])[-5:] if isinstance(a, dict)],
        }
    ordered = sorted(rows.values(), key=lambda r: (r["rank"], r["host"], r["path"], r["method"]))
    truncation = state.get("truncation") if isinstance(state.get("truncation"), dict) else {}
    return {
        "enabled": identity_matrix.enabled(),
        "actors": actors,
        "roster": roster,
        "operations": ordered[:MAX_OPERATIONS],
        "operation_count": len(ordered),
        "operations_truncated": len(ordered) > MAX_OPERATIONS,
        "cell_count": sum(counts.values()),
        "counts": counts,
        "truncation": {key: truncation.get(key) for key in ("dropped", "dropped_write_or_object",
                                                            "cap", "note") if key in truncation},
        "role_notes": [_text(v, 400) for v in (state.get("role_notes") or {}).values()][:20],
    }


__all__ = ["MAX_OPERATIONS", "build_view", "cell_state"]
