"""Run relations (P37): parent/child links between sessions.

Kinds:

* ``retest_of``            child retests a finding first published by the parent run;
* ``follow_up_of``         child was started with the parent loaded as context;
* ``spawned_from_finding`` child was started for one finding (trigger or operator);
* ``retargeted_from``      child is a retarget clone of the parent (T49);
* ``triggered_by``         child was started by an event trigger fired by the parent.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

KINDS = ("retest_of", "follow_up_of", "spawned_from_finding", "retargeted_from", "triggered_by")


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def _model():
    from app.models.agent_run_objects import AgentRunRelation

    return AgentRunRelation


def record(organization_id: int, child_session_id: str, kind: str, *,
           parent_session_id: Optional[str] = None, finding_id: Optional[int] = None,
           detail: Optional[Dict[str, Any]] = None, created_by: str = "",
           db: Any = None) -> Optional[Dict[str, Any]]:
    """Add one relation (deduplicated). Never raises."""
    if kind not in KINDS or not child_session_id:
        return None
    if parent_session_id and parent_session_id == child_session_id:
        return None
    model = _model()
    own = db is None
    session = _session() if own else db
    try:
        query = session.query(model).filter(
            model.organization_id == int(organization_id),
            model.child_session_id == str(child_session_id),
            model.kind == kind,
        )
        query = query.filter(model.parent_session_id == parent_session_id if parent_session_id
                             else model.parent_session_id.is_(None))
        query = query.filter(model.finding_id == int(finding_id) if finding_id is not None
                             else model.finding_id.is_(None))
        existing = query.first()
        if existing is not None:
            return view(existing)
        row = model(organization_id=int(organization_id), child_session_id=str(child_session_id),
                    parent_session_id=parent_session_id or None, kind=kind, finding_id=finding_id,
                    detail=detail or {}, created_by=str(created_by or "")[:64])
        session.add(row)
        session.commit()
        return view(row)
    except Exception:
        logger.warning("run relation not recorded", exc_info=True)
        try:
            session.rollback()
        except Exception:
            pass
        return None
    finally:
        if own:
            session.close()


def view(row: Any) -> Dict[str, Any]:
    return {
        "id": row.id, "kind": row.kind, "parent_session_id": row.parent_session_id,
        "child_session_id": row.child_session_id, "finding_id": row.finding_id,
        "detail": dict(row.detail or {}), "created_by": row.created_by,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def for_session(db: Any, organization_id: int, session_id: str) -> Dict[str, List[Dict[str, Any]]]:
    """Relations where the session is the child (parents) or the parent (children)."""
    from app.models.agent_conversation import AgentConversation

    model = _model()
    rows = db.query(model).filter(
        model.organization_id == int(organization_id),
        (model.child_session_id == session_id) | (model.parent_session_id == session_id),
    ).order_by(model.id).all()
    others = {r.parent_session_id for r in rows if r.child_session_id == session_id} | {
        r.child_session_id for r in rows if r.parent_session_id == session_id}
    titles = {}
    others.discard(None)
    if others:
        titles = {sid: title for sid, title in db.query(
            AgentConversation.session_id, AgentConversation.title).filter(
            AgentConversation.organization_id == int(organization_id),
            AgentConversation.session_id.in_(list(others))).all()}
    parents, children = [], []
    for row in rows:
        item = view(row)
        if row.child_session_id == session_id:
            item["other_session_id"] = row.parent_session_id
            item["other_title"] = titles.get(row.parent_session_id)
            parents.append(item)
        else:
            item["other_session_id"] = row.child_session_id
            item["other_title"] = titles.get(row.child_session_id)
            children.append(item)
    return {"parents": parents, "children": children}


def finding_session(db: Any, organization_id: int, finding_id: int) -> Optional[str]:
    """The session that first published a finding of this org, if any."""
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability

    row = (db.query(Vulnerability.metadata_)
           .join(Asset, Asset.id == Vulnerability.asset_id)
           .filter(Asset.organization_id == int(organization_id),
                   Vulnerability.id == int(finding_id)).first())
    if not row:
        return None
    meta = row[0] if isinstance(row[0], dict) else {}
    return str(meta.get("session_id") or "") or None


def record_launch(organization_id: int, session_id: str, *, question: str,
                  load_session_id: Optional[str] = None, parent_session_id: Optional[str] = None,
                  relation_kind: Optional[str] = None, finding_id: Optional[int] = None,
                  created_by: str = "") -> List[Dict[str, Any]]:
    """Relations implied by how a run was launched. Never raises."""
    out: List[Dict[str, Any]] = []
    try:
        with _session() as db:
            if load_session_id:
                rel = record(organization_id, session_id, "follow_up_of",
                             parent_session_id=load_session_id, created_by=created_by, db=db)
                if rel:
                    out.append(rel)
            if parent_session_id and relation_kind in KINDS:
                rel = record(organization_id, session_id, relation_kind,
                             parent_session_id=parent_session_id, finding_id=finding_id,
                             created_by=created_by, db=db)
                if rel:
                    out.append(rel)
            from app.services.agent.retest_mode import _RETEST_RE, retest_finding_ids

            if _RETEST_RE.search(question or ""):
                for match in retest_finding_ids(question or "")[:10]:
                    parent = finding_session(db, organization_id, int(match))
                    if parent:
                        rel = record(organization_id, session_id, "retest_of",
                                     parent_session_id=parent, finding_id=int(match),
                                     created_by=created_by, db=db)
                        if rel:
                            out.append(rel)
    except Exception:
        logger.warning("launch relations skipped for %s", session_id, exc_info=True)
    return out
