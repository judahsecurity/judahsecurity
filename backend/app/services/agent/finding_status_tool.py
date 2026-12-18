"""``set_finding_status``: the agent proposes a status change for its own findings (q4, E91).

The agent can say that a finding it filed in this run is fixed, mitigated,
an accepted risk, a false positive, a duplicate of another finding, or open
again. It never applies the change itself:

* The request is checked first (``gate_view``): every id must be a finding of
  this organization that this run filed, at most ``MAX_IDS`` of them, with a
  reason. A request that fails the check is refused before anyone is asked.
* The confirmation gate then always sends it to a person
  (``confirmation_service``: never auto, no allow rule, turbo, autonomous
  auto-approve, model judge or AI reviewer; an explicit policy "deny" still
  refuses it). The approver sees each finding with its current and proposed
  status.
* Only after that approval does ``apply`` run. It checks everything again
  under row locks and writes all findings in one transaction: one id that is
  no longer allowed rolls the whole change back. Each finding records the
  change in ``metadata.status_history``; the change is audited
  (``finding.status_by_agent``) and status-change notifications are sent.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

TOOL_NAME = "set_finding_status"
MAX_IDS = 50
MIN_REASON = 10
MAX_REASON = 2000
MAX_EVIDENCE = 20

# Proposed status -> stored VulnerabilityStatus value.
STATUSES: Dict[str, str] = {
    "fixed": "resolved",
    "mitigated": "mitigated",
    "accepted_risk": "accepted",
    "false_positive": "false_positive",
    "duplicate": "false_positive",
    "open": "open",
}


def normalize(args: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    """``(clean args, "")`` or ``(None, error)``."""
    args = args if isinstance(args, dict) else {}
    raw_ids = args.get("finding_ids")
    if raw_ids is None and args.get("finding_id") is not None:
        raw_ids = [args.get("finding_id")]
    if isinstance(raw_ids, (int, str)):
        raw_ids = [raw_ids]
    if not isinstance(raw_ids, list) or not raw_ids:
        return None, "finding_ids (a list of finding ids) is required"
    ids: List[int] = []
    for value in raw_ids:
        try:
            number = int(value)
        except (TypeError, ValueError):
            return None, f"finding id {str(value)[:40]!r} is not a number"
        if number <= 0:
            return None, f"finding id {number} is not valid"
        if number not in ids:
            ids.append(number)
    if len(ids) > MAX_IDS:
        return None, f"at most {MAX_IDS} findings per request"
    status = str(args.get("status") or "").strip().lower().replace(" ", "_").replace("-", "_")
    if status not in STATUSES:
        return None, f"status must be one of {', '.join(STATUSES)}"
    reason = " ".join(str(args.get("reason") or "").split())
    if len(reason) < MIN_REASON:
        return None, "reason is required: say why, citing what you observed"
    evidence = args.get("evidence") or []
    if isinstance(evidence, str):
        evidence = [evidence]
    if not isinstance(evidence, list):
        return None, "evidence must be a list of evidence ids or short references"
    evidence = [str(e).strip()[:300] for e in evidence if str(e).strip()][:MAX_EVIDENCE]
    duplicate_of = None
    if status == "duplicate":
        try:
            duplicate_of = int(args.get("duplicate_of"))
        except (TypeError, ValueError):
            return None, "duplicate_of (the id of the original finding) is required for duplicate"
        if duplicate_of in ids:
            return None, "a finding cannot be a duplicate of itself"
    elif args.get("duplicate_of") not in (None, ""):
        return None, "duplicate_of is only used with status duplicate"
    return {"finding_ids": ids, "status": status, "reason": reason[:MAX_REASON],
            "evidence": evidence, "duplicate_of": duplicate_of}, ""


def _status_value(row: Any) -> str:
    return str(getattr(row.status, "value", row.status) or "open")


def _load(db: Any, organization_id: int, ids: List[int], *, lock: bool = False) -> List[Any]:
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability

    query = (db.query(Vulnerability).join(Asset, Asset.id == Vulnerability.asset_id)
             .filter(Asset.organization_id == int(organization_id), Vulnerability.id.in_(ids)))
    if lock:
        query = query.with_for_update(of=Vulnerability)
    return query.all()


def check(db: Any, organization_id: Optional[int], session_id: Optional[str],
          clean: Dict[str, Any], *, lock: bool = False) -> Tuple[List[Any], str]:
    """``(rows in request order, "")`` or ``([], error)``. Read-only."""
    if not organization_id or not session_id:
        return [], "set_finding_status needs a run with an organization"
    ids = clean["finding_ids"]
    rows = {r.id: r for r in _load(db, organization_id, ids, lock=lock)}
    not_ours = [i for i in ids if i not in rows
                or str((rows[i].metadata_ or {}).get("session_id") or "") != str(session_id)]
    if not_ours:
        # Same answer for another organization's id and an unknown id.
        return [], ("not findings filed by this run: " + ", ".join(f"#{i}" for i in not_ours[:20])
                    + ". Only findings this run created can be proposed; nothing was changed.")
    if clean["duplicate_of"] is not None and not _load(db, organization_id, [clean["duplicate_of"]]):
        return [], f"duplicate_of #{clean['duplicate_of']} is not a finding of this organization"
    target = STATUSES[clean["status"]]
    unchanged = [i for i in ids if _status_value(rows[i]) == target
                 and (clean["status"] != "duplicate"
                      or (rows[i].metadata_ or {}).get("duplicate_of") == clean["duplicate_of"])]
    if len(unchanged) == len(ids):
        return [], f"every finding already has status {target}; nothing to change"
    return [rows[i] for i in ids], ""


def proposal(rows: List[Any], clean: Dict[str, Any]) -> List[Dict[str, Any]]:
    target = STATUSES[clean["status"]]
    return [{"id": r.id, "title": str(r.title or "")[:200], "from": _status_value(r), "to": target}
            for r in rows]


def gate_view(organization_id: Optional[int], session_id: Optional[str],
              args: Dict[str, Any]) -> Dict[str, Any]:
    """``{"refused": tool result}`` or ``{"args": what the approver sees}``. Sync (DB)."""
    clean, error = normalize(args)
    if clean is None:
        return {"refused": _refusal(error)}
    from app.db.database import SessionLocal

    with SessionLocal() as db:
        rows, error = check(db, organization_id, session_id, clean)
        if error:
            return {"refused": _refusal(error)}
        return {"args": {**clean, "proposal": proposal(rows, clean)}}


def _refusal(error: str) -> Dict[str, Any]:
    return {"success": False, "error": "finding_status_refused",
            "output": f"set_finding_status refused: {error}"}


def apply(organization_id: Optional[int], session_id: Optional[str],
          args: Dict[str, Any]) -> Dict[str, Any]:
    """Write an approved change in one transaction. Sync (DB); never raises."""
    from app.db.database import SessionLocal
    from app.models.vulnerability import VulnerabilityStatus

    clean, error = normalize(args)
    if clean is None:
        return _refusal(error)
    target = STATUSES[clean["status"]]
    now = datetime.utcnow()
    changes: List[Tuple[Any, str]] = []
    with SessionLocal() as db:
        try:
            rows, error = check(db, organization_id, session_id, clean, lock=True)
            if error:
                db.rollback()
                return _refusal(error)
            for row in rows:
                previous = _status_value(row)
                meta = dict(row.metadata_ or {})
                history = list(meta.get("status_history") or [])
                history.append({"from": previous, "to": target, "proposed": clean["status"],
                                "reason": clean["reason"], "evidence": clean["evidence"],
                                "by": f"agent:{session_id}", "approved_by": "person",
                                "at": now.isoformat() + "Z"})
                meta["status_history"] = history[-50:]
                if clean["status"] == "duplicate":
                    meta["duplicate_of"] = clean["duplicate_of"]
                elif target == "open":
                    meta.pop("duplicate_of", None)
                row.metadata_ = meta
                if previous != target:
                    changes.append((row, previous))
                    row.status = VulnerabilityStatus(target)
                    if target == "resolved":
                        row.resolved_at = now
                    elif previous == "resolved":
                        row.resolved_at = None
            db.commit()
        except Exception as exc:
            db.rollback()
            logger.warning("set_finding_status failed; nothing was changed", exc_info=True)
            return {"success": False, "error": "finding_status_failed",
                    "output": f"set_finding_status failed ({type(exc).__name__}); nothing was changed."}
        ids = [row.id for row in rows]
        _after_commit(db, organization_id, session_id, clean, target, changes, ids)
    return {"success": True, "status": target, "finding_ids": ids,
            "changed": [row.id for row, _ in changes],
            "output": (f"Approved by a person: {len(changes)} finding(s) set to {target}"
                       + (f" as duplicates of #{clean['duplicate_of']}" if clean["duplicate_of"] else "")
                       + ".")}


def _after_commit(db: Any, organization_id: Any, session_id: Any, clean: Dict[str, Any],
                  target: str, changes: List[Tuple[Any, str]], ids: List[int]) -> None:
    try:
        from app.services.platform_audit import record

        record("finding.status_by_agent", organization_id=organization_id,
               actor=f"agent:{session_id}", target=f"{len(ids)} findings",
               detail={"session_id": session_id, "status": target, "proposed": clean["status"],
                       "finding_ids": ids, "changed": [r.id for r, _ in changes],
                       "duplicate_of": clean["duplicate_of"], "reason": clean["reason"][:500],
                       "evidence": clean["evidence"][:10], "approved": True})
    except Exception:
        logger.debug("finding status audit skipped", exc_info=True)
    try:
        from app.services.notification_service import emit_finding_status_changed

        for row, previous in changes:
            emit_finding_status_changed(
                organization_id, finding_id=row.id, title=row.title or "", severity=row.severity,
                old_status=previous, new_status=row.status, changed_by=f"agent:{session_id}")
    except Exception:
        logger.debug("finding status notification skipped", exc_info=True)


__all__ = ["MAX_IDS", "STATUSES", "TOOL_NAME", "apply", "check", "gate_view", "normalize",
           "proposal"]
