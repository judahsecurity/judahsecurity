"""Read-only run insight routes for the agent run page (n3).

* ``GET /agent/sessions/{id}/identity-matrix``: operations x actors grid of
  the run's identity matrix (k1/m1), from the live brain or the run snapshot.
* ``POST /agent/sessions/{id}/identity-matrix/cells/{cell_id}/action``:
  analyst skip / reopen / re-queue of one matrix cell (s5, audited).
* ``GET /agent/sessions/{id}/findings``: the run's findings with severity,
  status, verification level and report-draft state (s5, viewer).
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
import threading
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_analyst, require_viewer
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
        from app.services.agent.run_control import has_running_task

        brain, source = _brain(org_id, session_id)
        return {"session_id": session_id, "source": source,
                "running": has_running_task(session_id), **build_view(brain)}

    return await asyncio.to_thread(run)


class MatrixCellAction(BaseModel):
    action: str = Field(pattern=r"^(skip|reopen|requeue)$")
    reason: str = Field(default="", max_length=400)


_snapshot_locks: Dict[str, threading.Lock] = {}
_snapshot_locks_guard = threading.Lock()


def _snapshot_lock(org_id: int, session_id: str) -> threading.Lock:
    key = f"{org_id}:{session_id}"
    with _snapshot_locks_guard:
        lock = _snapshot_locks.get(key)
        if lock is None:
            if len(_snapshot_locks) > 512:
                _snapshot_locks.clear()
            lock = _snapshot_locks[key] = threading.Lock()
        return lock


@router.post("/sessions/{session_id}/identity-matrix/cells/{cell_id}/action")
async def identity_matrix_cell_action(session_id: str, cell_id: str, body: MatrixCellAction,
                                      request: Request,
                                      current_user: User = Depends(require_analyst),
                                      db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Skip (with a reason), reopen or re-queue one identity-matrix cell (s5, analyst, audited).

    A live run (here or in its owner process) gets the action through the
    run-work command queue and applies it at its next think turn. A finished
    run's snapshot is changed directly. A paused run whose process has ended
    is refused: its resume restores the checkpoint and would drop the change.
    """
    from app.api.routes.agent import _require_session_org
    from app.api.routes.agent_run_work import _audit, _by, _conversation, _http
    from app.services.agent import identity_matrix_actions as matrix_actions
    from app.services.agent import run_work
    from app.services.agent.run_control import has_running_task

    org_id = _require_session_org(db, current_user, session_id)
    action = body.action
    detail = {"cell_id": cell_id[:120], "cell_action": action, "reason": body.reason[:400]}

    def refuse(status: int, reason: str):
        _audit("agent.identity_matrix.cell_refused", current_user, org_id, session_id, request,
               outcome="denied", **detail, refusal=reason)
        return HTTPException(status_code=status, detail=reason)

    conv = _conversation(db, org_id, session_id)
    if conv is not None and getattr(conv, "archived_at", None) is not None:
        raise refuse(409, "the run is archived")
    if action == "skip" and not body.reason.strip():
        raise refuse(422, "a reason is required to skip a cell")
    by = _by(current_user)
    if has_running_task(session_id):
        try:
            out = await asyncio.to_thread(run_work.queue_command, session_id, {
                "kind": "matrix_cell", "item_id": cell_id, "organization_id": org_id,
                "by": by, "action": action, "reason": body.reason})
        except (LookupError, ValueError, PermissionError) as exc:
            error = _http(exc)
            raise refuse(error.status_code, str(error.detail)) from None
        result = {"applied": "next_turn", "queued": bool(out.get("queued", True))}
    else:
        from app.services.agent.run_pause import pause_state

        if await asyncio.to_thread(pause_state, org_id, session_id):
            raise refuse(409, "the run is paused and its process has ended; resume it first, "
                              "then change the cell while it runs")

        def on_snapshot() -> Dict[str, Any]:
            from app.services.agent.identity_matrix_view import build_view
            from app.services.agent.run_snapshot import load_run_snapshot, save_run_snapshot

            with _snapshot_lock(org_id, session_id):
                snap = load_run_snapshot(org_id, session_id)
                brain = snap.get("engagement_brain") if isinstance(snap, dict) else None
                if not isinstance(brain, dict):
                    raise LookupError("this run has no saved identity matrix")
                cell = matrix_actions.apply_action(brain, cell_id, action, reason=body.reason,
                                                   by=by)
                if has_running_task(session_id):
                    # A run started meanwhile and owns the brain now.
                    raise ValueError("the run started while this change was prepared; try again")
                snap["engagement_brain"] = brain
                save_run_snapshot(org_id, session_id, snap)
            view = build_view(brain)
            row = next((r["cells"] for r in view["operations"]
                        if any(c.get("cell_id") == cell_id for c in r["cells"].values())), {})
            return {"applied": "snapshot",
                    "message": matrix_actions.result_message(cell, action),
                    "cell": next((c for c in row.values() if c.get("cell_id") == cell_id), None)}

        try:
            result = await asyncio.to_thread(on_snapshot)
        except (LookupError, ValueError, PermissionError) as exc:
            error = _http(exc)
            raise refuse(error.status_code, str(error.detail)) from None
    _audit("agent.identity_matrix.cell", current_user, org_id, session_id, request, **detail,
           applied=result.get("applied"))
    return {"ok": True, "session_id": session_id, "cell_id": cell_id, "action": action, **result}


MAX_RUN_FINDINGS = 500


def _draft_state(vuln: Any) -> Dict[str, Any]:
    """Report-draft state of a finding: none / draft / accepted / discarded, and out-of-date."""
    from app.services.report_drafts import draft_view

    view = draft_view(vuln)
    if not view:
        return {"state": "none", "stale": None}
    status = str(view.get("status") or "draft")
    return {"state": status if status in ("draft", "accepted", "discarded") else "draft",
            "stale": view.get("stale"),
            "reviewed_by": str(view.get("reviewed_by") or "")[:120] or None,
            "reviewed_at": view.get("reviewed_at")}


@router.get("/sessions/{session_id}/findings")
def list_run_findings(session_id: str, current_user: User = Depends(require_viewer),
                      db: Session = Depends(get_db)) -> Dict[str, Any]:
    """The findings this run filed or retested (s5 run page table, read-only)."""
    from app.api.routes.agent import _require_session_org

    org_id = _require_session_org(db, current_user, session_id)

    def run() -> Dict[str, Any]:
        from app.services.agent.run_outcome import is_confirmed, is_invalid, session_findings

        rows = session_findings(db, org_id, session_id)
        rows.sort(key=lambda r: (_SEVERITY_RANK.get(_enum(r.severity).lower(), 9), -(r.id or 0)))
        out = []
        for row in rows[:MAX_RUN_FINDINGS]:
            meta = row.metadata_ if isinstance(row.metadata_, dict) else {}
            poe = meta.get("poe") if isinstance(meta.get("poe"), dict) else {}
            status = _enum(row.status)
            level = str(row.verification_level or meta.get("verification_level") or "")
            asset = getattr(row, "asset", None)
            out.append({
                "id": row.id,
                "title": str(row.title or "")[:300],
                "severity": _enum(row.severity).lower(),
                "status": status,
                "verification_level": level or None,
                "poe_level": poe.get("level"),
                "confirmed": is_confirmed(status, level, poe.get("level")),
                "invalid": is_invalid(status, meta),
                "created_here": str(meta.get("session_id") or "") == session_id,
                "retested_here": any(isinstance(r, dict) and str(r.get("session_id") or "") == session_id
                                     for r in meta.get("retests") or []),
                "asset": (getattr(asset, "value", None) if asset is not None else None),
                "created_at": row.created_at.isoformat() if getattr(row, "created_at", None) else None,
                "report_draft": _draft_state(row),
            })
        return {"session_id": session_id, "total": len(rows), "findings": out,
                "truncated": len(rows) > MAX_RUN_FINDINGS}

    return run()


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _enum(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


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


def _analyzer_inputs(analyzer: str, host: str, baseline_ids, probe_ids, false_ids) -> Dict[str, Any]:
    if analyzer not in ANALYZERS:
        raise HTTPException(status_code=404, detail="Unknown analyzer")
    if analyzer == "blind_diff":
        return {"baseline_ids": _ids(baseline_ids, "baseline_ids"),
                "probe_ids": _ids(probe_ids, "probe_ids"),
                "false_ids": _ids(false_ids, "false_ids")}
    if not str(host or "").strip():
        raise HTTPException(status_code=422, detail="host is required")
    return {}


def _run_analyzer_sync(org_id: int, session_id: str, analyzer: str, host: str,
                       limit: Optional[int], groups: Dict[str, Any], canary: str) -> Dict[str, Any]:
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
    groups = _analyzer_inputs(analyzer, host, baseline_ids, probe_ids, false_ids)
    result = await asyncio.to_thread(_run_analyzer_sync, org_id, session_id, analyzer, host,
                                     limit, groups, canary)
    return {"session_id": session_id, "analyzer": analyzer, "result": result}


# ---------------------------------------------------------------- saved analyzer results (s5)

MAX_SAVED_RESULT_BYTES = 512 * 1024
MAX_SAVED_PER_RUN = 100
MAX_EVIDENCE_NOTES = 50


class SaveAnalyzerResult(BaseModel):
    analyzer: str = Field(pattern=r"^(traffic_surface|ai_surface|object_flow|blind_diff)$")
    title: str = Field(default="", max_length=200)
    host: str = Field(default="", max_length=300)
    limit: Optional[int] = Field(default=None, ge=1, le=200)
    baseline_ids: List[str] = Field(default_factory=list, max_length=_MAX_IDS)
    probe_ids: List[str] = Field(default_factory=list, max_length=_MAX_IDS)
    false_ids: List[str] = Field(default_factory=list, max_length=_MAX_IDS)
    canary: str = Field(default="", max_length=64)


class AttachAnalyzerResult(BaseModel):
    finding_id: int = Field(gt=0)
    note: str = Field(default="", max_length=1000)


def _result_summary(analyzer: str, params: Dict[str, Any], result: Dict[str, Any]) -> str:
    parts = []
    for key, value in list((result or {}).items())[:40]:
        if isinstance(value, list):
            parts.append(f"{key}: {len(value)}")
    target = params.get("host") or ", ".join(
        f"{k}={len(params.get(k) or [])}" for k in ("baseline_ids", "probe_ids", "false_ids"))
    text = f"{analyzer} {target}".strip()
    if result.get("ok") is False:
        text += f" - {str(result.get('error') or 'no result')[:200]}"
    elif parts:
        text += " - " + ", ".join(parts[:8])
    return " ".join(text.split())[:500]


def _row_view(row: Any, *, full: bool = False) -> Dict[str, Any]:
    out = {"id": row.id, "session_id": row.session_id, "analyzer": row.analyzer,
           "title": row.title or "", "params": row.params or {}, "summary": row.summary or "",
           "created_by": row.created_by or "",
           "created_at": row.created_at.isoformat() if row.created_at else None}
    if full:
        out["result"] = row.result or {}
    return out


def _saved_row(db: Session, org_id: int, session_id: str, result_id: int):
    from app.models.agent_analyzer_result import AgentAnalyzerResult

    row = db.query(AgentAnalyzerResult).filter(
        AgentAnalyzerResult.id == int(result_id),
        AgentAnalyzerResult.organization_id == int(org_id),
        AgentAnalyzerResult.session_id == str(session_id)).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Saved analyzer result not found")
    return row


@router.post("/sessions/{session_id}/analyzer-results")
def save_analyzer_result(session_id: str, body: SaveAnalyzerResult, request: Request,
                         current_user: User = Depends(require_analyst),
                         db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Re-run one analyzer server-side and save its output to the run (analyst, audited).

    The stored result is the server's own output over the run's recorded
    traffic, never a client-supplied body.
    """
    import json as _json

    from app.api.routes.agent import _require_session_org
    from app.api.routes.agent_run_work import _audit, _by
    from app.models.agent_analyzer_result import AgentAnalyzerResult

    org_id = _require_session_org(db, current_user, session_id)
    groups = _analyzer_inputs(body.analyzer, body.host, body.baseline_ids, body.probe_ids,
                              body.false_ids)
    count = db.query(AgentAnalyzerResult).filter(
        AgentAnalyzerResult.organization_id == org_id,
        AgentAnalyzerResult.session_id == session_id).count()
    if count >= MAX_SAVED_PER_RUN:
        raise HTTPException(status_code=409, detail=f"this run already has {MAX_SAVED_PER_RUN} "
                                                    "saved analyzer results; delete some first")
    result = _run_analyzer_sync(org_id, session_id, body.analyzer, body.host, body.limit,
                                groups, body.canary)
    if result.get("ok") is False and result.get("error") == "this run has no recorded traffic":
        raise HTTPException(status_code=409, detail="this run has no recorded traffic")
    encoded = _json.dumps(result, default=str)
    if len(encoded) > MAX_SAVED_RESULT_BYTES:
        raise HTTPException(status_code=413, detail="the analyzer result is too large to save; "
                                                    "narrow it with a host or a lower limit")
    params = {"host": body.host.strip(), "limit": body.limit, **groups,
              "canary": body.canary} if body.analyzer == "blind_diff" else {
        "host": body.host.strip(), "limit": body.limit}
    params = {k: v for k, v in params.items() if v not in (None, "", [])}
    row = AgentAnalyzerResult(
        organization_id=org_id, session_id=session_id, analyzer=body.analyzer,
        title=" ".join(body.title.split())[:200], params=params, result=_json.loads(encoded),
        summary=_result_summary(body.analyzer, params, result), created_by=_by(current_user))
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit("agent.analyzer_result.save", current_user, org_id, session_id, request,
           result_id=row.id, analyzer=body.analyzer)
    return _row_view(row, full=True)


@router.get("/sessions/{session_id}/analyzer-results")
def list_analyzer_results(session_id: str, current_user: User = Depends(require_viewer),
                          db: Session = Depends(get_db)) -> Dict[str, Any]:
    from app.api.routes.agent import _require_session_org
    from app.models.agent_analyzer_result import AgentAnalyzerResult

    org_id = _require_session_org(db, current_user, session_id)
    rows = db.query(AgentAnalyzerResult).filter(
        AgentAnalyzerResult.organization_id == org_id,
        AgentAnalyzerResult.session_id == session_id,
    ).order_by(AgentAnalyzerResult.id.desc()).limit(MAX_SAVED_PER_RUN).all()
    return {"session_id": session_id, "results": [_row_view(r) for r in rows]}


@router.get("/sessions/{session_id}/analyzer-results/{result_id}")
def get_analyzer_result(session_id: str, result_id: int,
                        current_user: User = Depends(require_viewer),
                        db: Session = Depends(get_db)) -> Dict[str, Any]:
    from app.api.routes.agent import _require_session_org

    org_id = _require_session_org(db, current_user, session_id)
    return _row_view(_saved_row(db, org_id, session_id, result_id), full=True)


@router.delete("/sessions/{session_id}/analyzer-results/{result_id}")
def delete_analyzer_result(session_id: str, result_id: int, request: Request,
                           current_user: User = Depends(require_analyst),
                           db: Session = Depends(get_db)) -> Dict[str, Any]:
    from app.api.routes.agent import _require_session_org
    from app.api.routes.agent_run_work import _audit

    org_id = _require_session_org(db, current_user, session_id)
    row = _saved_row(db, org_id, session_id, result_id)
    analyzer = row.analyzer
    db.delete(row)
    db.commit()
    _audit("agent.analyzer_result.delete", current_user, org_id, session_id, request,
           result_id=int(result_id), analyzer=analyzer)
    return {"ok": True, "deleted": int(result_id)}


@router.post("/sessions/{session_id}/analyzer-results/{result_id}/attach")
def attach_analyzer_result(session_id: str, result_id: int, body: AttachAnalyzerResult,
                           request: Request, current_user: User = Depends(require_analyst),
                           db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Attach a saved result to one of this run's findings as an evidence note (audited).

    The finding must belong to the caller's organization and this run (it
    was filed or retested by it). The note carries the analyzer, its
    parameters and summary and a reference to the saved result; it is a
    note for the analyst and the report, not proof.
    """
    from datetime import datetime as _dt

    from app.api.routes.agent import _require_session_org
    from app.api.routes.agent_run_work import _audit, _by
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability
    from app.services.agent.run_outcome import mentions_session

    org_id = _require_session_org(db, current_user, session_id)
    row = _saved_row(db, org_id, session_id, result_id)
    vuln = (db.query(Vulnerability).join(Asset, Asset.id == Vulnerability.asset_id)
            .filter(Vulnerability.id == body.finding_id,
                    Asset.organization_id == org_id).first())
    if vuln is None or not mentions_session(vuln.metadata_, session_id):
        _audit("agent.analyzer_result.attach_refused", current_user, org_id, session_id, request,
               outcome="denied", result_id=row.id, finding_id=body.finding_id,
               reason="finding is not part of this run")
        raise HTTPException(status_code=404, detail="Finding not found in this run")
    meta = dict(vuln.metadata_) if isinstance(vuln.metadata_, dict) else {}
    notes = [n for n in (meta.get("evidence_notes") or []) if isinstance(n, dict)]
    if any(n.get("source") == "traffic_analyzer" and n.get("result_id") == row.id
           and n.get("session_id") == session_id for n in notes):
        raise HTTPException(status_code=409, detail="this result is already attached to the finding")
    if len(notes) >= MAX_EVIDENCE_NOTES:
        raise HTTPException(status_code=409, detail="the finding has too many evidence notes")
    note = {"source": "traffic_analyzer", "session_id": session_id, "result_id": row.id,
            "analyzer": row.analyzer, "title": row.title or "", "params": row.params or {},
            "summary": row.summary or "", "note": " ".join(body.note.split())[:1000],
            "attached_by": _by(current_user), "attached_at": _dt.utcnow().isoformat()}
    notes.append(note)
    meta["evidence_notes"] = notes
    vuln.metadata_ = meta
    db.commit()
    _audit("agent.analyzer_result.attach", current_user, org_id, session_id, request,
           result_id=row.id, finding_id=vuln.id, analyzer=row.analyzer)
    return {"ok": True, "finding_id": vuln.id, "evidence_note": note,
            "evidence_notes": len(notes)}


__all__ = ["ANALYZERS", "router"]
