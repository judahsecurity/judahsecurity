"""Engine memory of an agent run (parity phase P13a).

Session routes are under ``/agent/sessions/{session_id}`` and tenant-checked
with ``_require_session_org``. Reads need a viewer; waivers and the Dreamer
switch need an analyst and are audited.

* ``GET /graph``, ``GET /graph/nodes/{node}``: the exploration graph.
* ``GET /facts``, ``GET /capabilities``, ``GET /planning-waits``.
* ``GET /specialist-traces``, ``GET /specialist-traces/search``,
  ``GET /specialist-traces/{trace_id}``: persisted worker traces.
* ``GET /frontier``; ``GET/POST /coverage-waivers``,
  ``DELETE /coverage-waivers/{id}``: untested in-scope assets and waivers.
* ``GET/POST /run-assets``, ``DELETE /run-assets/{id}``: the per-run asset
  set (f7, E17); attach and detach need an analyst and are audited.
* ``GET/PUT /dreamer``: the per-session Dreamer switch.
* ``GET /agent/lessons/usage``: lesson usage, shadow vs inject (org-wide).
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_analyst, require_viewer
from app.models.user import User
from app.services.agent import (
    asset_frontier, capability_ledger, dreamer, exploration_graph, fact_store, run_assets,
    specialist_traces,
)

router = APIRouter(prefix="/agent", tags=["agent-engine-memory"])


def _session_org(db: Session, current_user: User, session_id: str) -> int:
    from app.api.routes.agent import _require_session_org

    if not session_id or len(session_id) > 64:
        raise HTTPException(status_code=400, detail="invalid session_id")
    return _require_session_org(db, current_user, session_id)


def _user_org(db: Session, current_user: User) -> int:
    from app.api.routes.agent import _resolve_agent_organization_id

    org_id = _resolve_agent_organization_id(current_user, db)
    if not org_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization.")
    return int(org_id)


def _actor(user: User) -> str:
    return getattr(user, "email", None) or getattr(user, "username", None) or f"user:{user.id}"


def _audit(user: User, action: str, organization_id: Optional[int], target: str,
           detail: Dict[str, Any]) -> None:
    from app.services.platform_audit import record as audit

    audit(action, user=user, organization_id=organization_id, target=target, detail=detail)


# --------------------------------------------------------------------------
# exploration graph
# --------------------------------------------------------------------------


@router.get("/sessions/{session_id}/graph")
def session_graph(session_id: str, kind: str = Query("", max_length=16),
                  asset_id: int = Query(0, ge=0), status: str = Query("", max_length=32),
                  limit: int = Query(500, ge=1, le=2000),
                  current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    graph = exploration_graph.list_graph(org_id, session_id, kind=kind, asset_id=asset_id,
                                         status=status, limit=limit, db=db)
    overview = exploration_graph.overview(org_id, session_id, limit=1, db=db)
    return {"session_id": session_id, **graph, "counts": overview["counts"],
            "enabled": exploration_graph.enabled()}


@router.get("/sessions/{session_id}/graph/nodes/{node}")
def session_graph_node(session_id: str, node: str, current_user: User = Depends(require_viewer),
                       db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    found = exploration_graph.get_node(org_id, session_id, node, db=db)
    if found is None:
        raise HTTPException(status_code=404, detail="node not found")
    return found


# --------------------------------------------------------------------------
# facts, capabilities, planning waits
# --------------------------------------------------------------------------


@router.get("/sessions/{session_id}/facts")
def session_facts(session_id: str, outcome: str = Query("", max_length=16),
                  origin: str = Query("", max_length=16), q: str = Query("", max_length=200),
                  limit: int = Query(200, ge=1, le=500),
                  current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return {"facts": fact_store.list_facts(org_id, session_id, outcome=outcome, origin=origin,
                                           q=q, limit=limit, db=db)}


@router.get("/sessions/{session_id}/capabilities")
def session_capabilities(session_id: str, status: str = Query("", max_length=16),
                         current_user: User = Depends(require_viewer),
                         db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return {"capabilities": capability_ledger.list_capabilities(org_id, session_id, status=status,
                                                                db=db),
            "strict": capability_ledger.strict_enabled()}


@router.get("/sessions/{session_id}/planning-waits")
def session_planning_waits(session_id: str, q: str = Query("", max_length=200),
                           current_user: User = Depends(require_viewer),
                           db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return {"waits": exploration_graph.open_planning_waits(org_id, session_id, q=q, limit=100,
                                                           db=db)}


# --------------------------------------------------------------------------
# specialist traces
# --------------------------------------------------------------------------


@router.get("/sessions/{session_id}/specialist-traces")
def session_specialist_runs(session_id: str, specialist: str = Query("", max_length=64),
                            limit: int = Query(50, ge=1, le=200),
                            current_user: User = Depends(require_viewer),
                            db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return {"runs": specialist_traces.list_runs(org_id, session_id, specialist=specialist,
                                                limit=limit, db=db)}


@router.get("/sessions/{session_id}/specialist-traces/search")
def session_specialist_search(session_id: str, q: str = Query("", max_length=200),
                              specialist: str = Query("", max_length=64),
                              limit: int = Query(20, ge=1, le=50),
                              current_user: User = Depends(require_viewer),
                              db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return {"hits": specialist_traces.search(org_id, session_id, q, specialist=specialist,
                                             limit=limit, db=db)}


@router.get("/sessions/{session_id}/specialist-traces/{trace_id}")
def session_specialist_trace(session_id: str, trace_id: int, offset: int = Query(0, ge=0),
                             current_user: User = Depends(require_viewer),
                             db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    row = specialist_traces.get_output(org_id, session_id, trace_id, offset=offset, limit=20000,
                                       db=db)
    if row is None:
        raise HTTPException(status_code=404, detail="trace not found")
    return row


# --------------------------------------------------------------------------
# coverage frontier and waivers
# --------------------------------------------------------------------------


def _graph_scope(org_id: int, session_id: str, db: Session) -> tuple:
    """Scope hosts and tested hosts derived from the session's graph and facts."""
    from app.models.agent_engine_memory import AgentGraphNode

    scope, tested = set(), set()
    rows = (db.query(AgentGraphNode.kind, AgentGraphNode.status, AgentGraphNode.payload)
            .filter(AgentGraphNode.organization_id == org_id,
                    AgentGraphNode.session_id == session_id).limit(5000).all())
    for kind, status, payload in rows:
        target = asset_frontier.host_of((payload or {}).get("target"))
        if not target:
            continue
        scope.add(target)
        if kind in ("finding", "fact") or (kind == "intent" and (status or "open") != "open"):
            tested.add(target)
    for fact in fact_store.list_facts(org_id, session_id, limit=500, db=db):
        if fact.get("host"):
            tested.add(fact["host"])
    return scope, tested


@router.get("/sessions/{session_id}/frontier")
def session_frontier(session_id: str, scope: str = Query("", max_length=2000),
                     current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    graph_scope, tested = _graph_scope(org_id, session_id, db)
    hosts = {h for h in (asset_frontier.host_of(x) for x in scope.split(",")) if h} or graph_scope
    run_rows = []
    if run_assets.enabled():
        try:
            run_rows = run_assets.list_assets(org_id, session_id, db=db)
        except Exception:
            db.rollback()
    result = asset_frontier.frontier(org_id, session_id, scope_hosts=hosts, tested_hosts=tested,
                                     run_assets=run_rows, db=db)
    result["scope_hosts"] = sorted(hosts)
    return result


# --------------------------------------------------------------------------
# per-run asset set (f7, E17)
# --------------------------------------------------------------------------


@router.get("/sessions/{session_id}/run-assets")
def list_run_assets(session_id: str, include_detached: bool = Query(True),
                    current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    """The run's asset set. Refreshes scope and traffic hosts first (flag on)."""
    org_id = _session_org(db, current_user, session_id)
    if run_assets.enabled():
        from app.services.agent.traffic_workbench import session_store

        graph_scope, _ = _graph_scope(org_id, session_id, db)
        try:
            store = session_store(org_id, session_id)
        except Exception:
            store = None
        run_assets.sync(org_id, session_id, scope_hosts=graph_scope,
                        touched=run_assets.touched_hosts(store), db=db)
    rows = run_assets.list_assets(org_id, session_id, include_detached=include_detached, db=db)
    return {"enabled": run_assets.enabled(), "assets": rows,
            "active": sum(1 for r in rows if not r["detached"])}


class RunAssetIn(BaseModel):
    value: str = Field("", max_length=500)
    asset_id: Optional[int] = Field(None, ge=1)
    summary: str = Field("", max_length=500)


@router.post("/sessions/{session_id}/run-assets", status_code=201)
def attach_run_asset(session_id: str, body: RunAssetIn,
                     current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    if not body.asset_id and not body.value.strip():
        raise HTTPException(status_code=422, detail="give value or asset_id")
    try:
        row = run_assets.attach(org_id, session_id, value=body.value.strip(),
                                asset_id=body.asset_id, summary=body.summary,
                                attached_by=_actor(current_user), db=db)
    except LookupError:
        raise HTTPException(status_code=404, detail="asset not found")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    _audit(current_user, "agent.run_asset_attached", org_id, f"host:{row['host']}",
           {"session_id": session_id, "run_asset_id": row["id"], "asset_id": row["asset_id"]})
    return row


@router.delete("/sessions/{session_id}/run-assets/{run_asset_id}")
def detach_run_asset(session_id: str, run_asset_id: int,
                     current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    row = run_assets.detach(org_id, session_id, run_asset_id, detached_by=_actor(current_user),
                            db=db)
    if row is None:
        raise HTTPException(status_code=404, detail="run asset not found")
    _audit(current_user, "agent.run_asset_detached", org_id, f"host:{row['host']}",
           {"session_id": session_id, "run_asset_id": run_asset_id})
    return row


class WaiverIn(BaseModel):
    asset_id: int = Field(..., ge=1)
    reason: str = Field(..., min_length=8, max_length=1000)
    organization_wide: bool = False


@router.get("/sessions/{session_id}/coverage-waivers")
def list_waivers(session_id: str, current_user: User = Depends(require_viewer),
                 db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return {"waivers": asset_frontier.active_waivers(org_id, session_id, db=db)}


@router.post("/sessions/{session_id}/coverage-waivers", status_code=201)
def add_waiver(session_id: str, body: WaiverIn, current_user: User = Depends(require_analyst),
               db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    try:
        row = asset_frontier.add_waiver(org_id, asset_id=body.asset_id, reason=body.reason,
                                        session_id="" if body.organization_wide else session_id,
                                        created_by=_actor(current_user), db=db)
    except LookupError:
        raise HTTPException(status_code=404, detail="asset not found")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    _audit(current_user, "agent.coverage_waiver_added", org_id, f"asset:{body.asset_id}",
           {"session_id": session_id, "reason": body.reason, "scope": row["scope"],
            "waiver_id": row["id"]})
    return row


@router.delete("/sessions/{session_id}/coverage-waivers/{waiver_id}")
def revoke_waiver(session_id: str, waiver_id: int, current_user: User = Depends(require_analyst),
                  db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    row = asset_frontier.revoke_waiver(org_id, waiver_id, revoked_by=_actor(current_user), db=db)
    if row is None:
        raise HTTPException(status_code=404, detail="waiver not found")
    _audit(current_user, "agent.coverage_waiver_revoked", org_id, f"asset:{row['asset_id']}",
           {"session_id": session_id, "waiver_id": waiver_id})
    return row


# --------------------------------------------------------------------------
# Dreamer switch
# --------------------------------------------------------------------------


class DreamerIn(BaseModel):
    enabled: bool


@router.get("/sessions/{session_id}/dreamer")
def get_dreamer(session_id: str, current_user: User = Depends(require_viewer),
                db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return dreamer.get_state(org_id, session_id, db=db)


@router.put("/sessions/{session_id}/dreamer")
def put_dreamer(session_id: str, body: DreamerIn, current_user: User = Depends(require_analyst),
                db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    state = dreamer.set_enabled(org_id, session_id, body.enabled, updated_by=_actor(current_user),
                                db=db)
    _audit(current_user, "agent.dreamer_toggled", org_id, f"session:{session_id}",
           {"enabled": body.enabled})
    return state


# --------------------------------------------------------------------------
# lessons
# --------------------------------------------------------------------------


@router.get("/lessons/usage")
def lessons_usage(session_id: str = Query("", max_length=64),
                  current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    from app.services.agent.finding_lessons import usage_summary

    org_id = _user_org(db, current_user)
    return usage_summary(org_id, session_id=session_id, db=db)
