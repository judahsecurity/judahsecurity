"""Read-only run insight routes for the agent run page (n3).

* ``GET /agent/sessions/{id}/identity-matrix``: operations x actors grid of
  the run's identity matrix (k1/m1), from the live brain or the run snapshot.
* ``GET /agent/sessions/{id}/analyzers/{name}``: the g1 traffic analyzers
  (``traffic_surface``, ``ai_surface``, ``object_flow``, ``blind_diff``) over
  the traffic the run already recorded. They send no traffic.

Viewer role; every route is tenant-checked like the traffic workbench (the
session must have a conversation in the caller's organization; another
org's run is 404).
"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import require_viewer
from app.db.database import get_db
from app.models.user import User

router = APIRouter(prefix="/agent", tags=["Agent run insights"])

ANALYZERS = ("traffic_surface", "ai_surface", "object_flow", "blind_diff")
_EVIDENCE_ID = re.compile(r"[0-9a-f]{32}\Z")
_MAX_IDS = 10


def _session_org(db: Session, user: User, session_id: str) -> int:
    from app.api.routes.agent_traffic import _session_org as traffic_session_org

    return traffic_session_org(db, user, session_id)


def _brain(org_id: int, session_id: str) -> tuple:
    """``(brain dict, source)``: the live run's brain here, else its snapshot."""
    from app.services.agent import traffic_workbench as tw

    bucket = tw.live_bucket(org_id, session_id)
    live = bucket.get("_engagement_brain") if bucket else None
    if isinstance(live, dict) and live:
        return live, "live"
    from app.services.agent.run_snapshot import load_run_snapshot

    snap = load_run_snapshot(org_id, session_id)
    brain = (snap or {}).get("engagement_brain") if isinstance(snap, dict) else None
    return (brain, "snapshot") if isinstance(brain, dict) and brain else ({}, "none")


@router.get("/sessions/{session_id}/identity-matrix")
async def get_identity_matrix(session_id: str, current_user: User = Depends(require_viewer),
                              db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Operations x actors (anonymous + each registered identity) with each cell's state."""
    from app.services.agent.identity_matrix_view import build_view

    org_id = _session_org(db, current_user, session_id)

    def run() -> Dict[str, Any]:
        brain, source = _brain(org_id, session_id)
        return {"session_id": session_id, "source": source, **build_view(brain)}

    return await asyncio.to_thread(run)


def _ids(values: Optional[List[str]], name: str) -> List[str]:
    out: List[str] = []
    for raw in values or []:
        for part in str(raw).split(","):
            part = part.strip().lower()
            if not part:
                continue
            if not _EVIDENCE_ID.match(part):
                raise HTTPException(status_code=422, detail=f"{name}: not an evidence id")
            if part not in out:
                out.append(part)
    if len(out) > _MAX_IDS:
        raise HTTPException(status_code=422, detail=f"{name}: at most {_MAX_IDS} ids")
    return out


@router.get("/sessions/{session_id}/analyzers/{analyzer}")
async def run_analyzer(
    session_id: str,
    analyzer: str,
    host: str = Query("", max_length=300),
    limit: Optional[int] = Query(None, ge=1, le=200),
    baseline_ids: Optional[List[str]] = Query(None),
    probe_ids: Optional[List[str]] = Query(None),
    false_ids: Optional[List[str]] = Query(None),
    canary: str = Query("", max_length=64),
    current_user: User = Depends(require_viewer),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Run one read-only traffic analyzer over this run's recorded traffic."""
    if analyzer not in ANALYZERS:
        raise HTTPException(status_code=404, detail="Unknown analyzer")
    org_id = _session_org(db, current_user, session_id)
    if analyzer == "blind_diff":
        groups = {"baseline_ids": _ids(baseline_ids, "baseline_ids"),
                  "probe_ids": _ids(probe_ids, "probe_ids"),
                  "false_ids": _ids(false_ids, "false_ids")}
    elif not host.strip():
        raise HTTPException(status_code=422, detail="host is required")

    def run() -> Dict[str, Any]:
        from app.services.agent import traffic_workbench as tw

        store = tw.session_store(org_id, session_id)
        if store is None:
            return {"ok": False, "error": "this run has no recorded traffic"}
        if analyzer == "traffic_surface":
            from app.services.agent.traffic_surface import traffic_surface

            return traffic_surface(store, host, **({"limit": limit} if limit else {}))
        if analyzer == "ai_surface":
            from app.services.agent.ai_surface import ai_surface

            return ai_surface(store, host, **({"limit": min(limit, 100)} if limit else {}))
        if analyzer == "object_flow":
            from app.services.agent.object_flow import object_flow

            return object_flow(store, host, **({"limit": min(limit, 100)} if limit else {}))
        from app.services.agent.blind_diff import blind_diff

        return blind_diff(store, groups["baseline_ids"], groups["probe_ids"],
                          groups["false_ids"], canary)

    result = await asyncio.to_thread(run)
    return {"session_id": session_id, "analyzer": analyzer, "result": result}


__all__ = ["ANALYZERS", "router"]
