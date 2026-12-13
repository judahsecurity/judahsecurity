"""Analyst evidence work on findings: bind, unbind, edit, reorder, batch ZIP, report state.

Reads (the evidence panel and single bundle) live in ``vulnerabilities.py``
(GET ``/{id}/evidence`` and ``/{id}/evidence-bundle``). Everything here
changes evidence metadata only: bound snapshots are immutable, so an analyst
can bind, unbind (kept in the audit trail), relabel and reorder them but never
edit what a snapshot contains.
"""

from __future__ import annotations

import hashlib
import time
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_analyst, require_viewer
from app.core.config import settings
from app.db.database import get_db
from app.models.agent_conversation import AgentConversation
from app.models.asset import Asset
from app.models.user import User
from app.models.vulnerability import Vulnerability

router = APIRouter(prefix="/vulnerabilities", tags=["Finding evidence"])


class EvidenceRef(BaseModel):
    evidence_id: str = Field(..., min_length=1, max_length=64)
    role: str = "proof"
    note: str = Field("", max_length=500)
    indicator: str = Field("", max_length=300)


class BindRequest(BaseModel):
    session_id: str = Field(..., min_length=1, max_length=64)
    refs: List[EvidenceRef] = Field(..., min_length=1, max_length=24)
    force_reason: str = Field("", max_length=500)


class EditRequest(BaseModel):
    role: Optional[str] = None
    note: Optional[str] = Field(None, max_length=500)
    indicator: Optional[str] = Field(None, max_length=300)
    force_reason: str = Field("", max_length=500)


class UnbindRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=500)


class OrderRequest(BaseModel):
    order: List[str] = Field(..., min_length=1, max_length=24)


class ReportStateRequest(BaseModel):
    report_state: str
    note: str = Field("", max_length=1000)


class BatchRequest(BaseModel):
    ids: List[int] = Field(..., min_length=1)


def _actor(user: User) -> str:
    return f"analyst:{getattr(user, 'email', None) or getattr(user, 'username', None) or getattr(user, 'id', '?')}"


def _finding(db: Session, user: User, vuln_id: int, *, lock: bool = False) -> Vulnerability:
    from app.api.routes.vulnerabilities import _review_finding

    return _review_finding(db, user, vuln_id, lock=lock)


def _finding_org(db: Session, vuln: Vulnerability) -> Optional[int]:
    asset = db.query(Asset).filter(Asset.id == vuln.asset_id).first()
    return asset.organization_id if asset else None


def _session_org(db: Session, vuln: Vulnerability, session_id: str) -> int:
    """The session must be an agent conversation of the finding's organization."""
    org_id = _finding_org(db, vuln)
    conv = db.query(AgentConversation).filter(AgentConversation.session_id == session_id).first()
    if conv is None or org_id is None or conv.organization_id != org_id:
        raise HTTPException(status_code=404, detail="Agent session not found for this finding's organization")
    return org_id


def _save(db: Session, vuln: Vulnerability, meta: dict, user: User, request: Optional[Request],
          action: str, detail: dict) -> dict:
    from app.services.finding_evidence_view import evidence_view
    from app.services.finding_proof import refresh_poe
    from app.services.platform_audit import record as audit

    vuln.metadata_ = refresh_poe(meta, vuln)
    db.commit()
    db.refresh(vuln)
    audit(action, user=user, organization_id=_finding_org(db, vuln), target=f"finding:{vuln.id}",
          request=request, detail=detail)
    return evidence_view(vuln)


@router.get("/{vuln_id}/evidence/session-records")
def list_session_evidence(vuln_id: int, session_id: str = Query(..., min_length=1, max_length=64),
                          limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db),
                          current_user: User = Depends(require_viewer)):
    """HTTP exchanges persisted by an agent session of this finding's organization."""
    from app.services.agent.evidence_store import list_persisted_records

    vuln = _finding(db, current_user, vuln_id)
    org_id = _session_org(db, vuln, session_id)
    return {"session_id": session_id, "records": list_persisted_records(org_id, session_id, limit=limit)}


@router.post("/{vuln_id}/evidence/bindings")
def bind_finding_evidence(vuln_id: int, payload: BindRequest, request: Request,
                          db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    """Bind evidence records from an agent session as immutable snapshots.

    All-or-nothing, like the agent tool: one unknown id or one proof whose
    indicator is not in its response (without ``force_reason``) binds nothing.
    """
    from app.services.agent.evidence_store import read_persisted_record
    from app.services.agent.finding_evidence import bind_evidence, normalize_refs

    vuln = _finding(db, current_user, vuln_id, lock=True)
    org_id = _session_org(db, vuln, payload.session_id)
    refs, errors = normalize_refs([ref.model_dump() for ref in payload.refs])
    if errors:
        db.rollback()
        raise HTTPException(status_code=422, detail={"error": "invalid evidence refs", "details": errors})
    records = {}
    for ref in refs:
        record = read_persisted_record(org_id, payload.session_id, ref["evidence_id"])
        if record is not None:
            records[ref["evidence_id"]] = record
    meta, added, errors = bind_evidence(
        vuln.metadata_ or {}, records, refs, bound_by=_actor(current_user),
        strict_indicator=True, force_reason=payload.force_reason, audit=True,
    )
    if errors:
        db.rollback()
        raise HTTPException(status_code=409, detail={"error": "nothing was bound", "details": errors[:10]})
    return {"added": added, **_save(db, vuln, meta, current_user, request, "finding_evidence.bind", {
        "session_id": payload.session_id, "evidence_ids": [r["evidence_id"] for r in refs],
        "added": added, "forced": bool(payload.force_reason)})}


@router.patch("/{vuln_id}/evidence/bindings/{snapshot_sha256}")
def edit_finding_evidence(vuln_id: int, snapshot_sha256: str, payload: EditRequest, request: Request,
                          db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    """Change a binding's role, note or indicator (outside the snapshot hash)."""
    from app.services.agent.finding_evidence import edit_binding

    vuln = _finding(db, current_user, vuln_id, lock=True)
    meta, errors = edit_binding(vuln.metadata_ or {}, snapshot_sha256, by=_actor(current_user),
                                role=payload.role, note=payload.note, indicator=payload.indicator,
                                force_reason=payload.force_reason)
    if errors:
        db.rollback()
        raise HTTPException(status_code=409, detail={"error": "binding not changed", "details": errors})
    return _save(db, vuln, meta, current_user, request, "finding_evidence.edit",
                 {"snapshot_sha256": snapshot_sha256, **payload.model_dump(exclude_none=True)})


@router.post("/{vuln_id}/evidence/bindings/{snapshot_sha256}/unbind")
def unbind_finding_evidence(vuln_id: int, snapshot_sha256: str, payload: UnbindRequest, request: Request,
                            db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    """Remove a binding. It stays in the audit trail, with any retest or
    verification that cited it."""
    from app.services.agent.finding_evidence import unbind_evidence

    vuln = _finding(db, current_user, vuln_id, lock=True)
    meta, errors = unbind_evidence(vuln.metadata_ or {}, snapshot_sha256, by=_actor(current_user),
                                   reason=payload.reason)
    if errors:
        db.rollback()
        raise HTTPException(status_code=409, detail={"error": "nothing was unbound", "details": errors})
    return _save(db, vuln, meta, current_user, request, "finding_evidence.unbind",
                 {"snapshot_sha256": snapshot_sha256, "reason": payload.reason})


@router.put("/{vuln_id}/evidence/order")
def reorder_finding_evidence(vuln_id: int, payload: OrderRequest, request: Request,
                             db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    from app.services.agent.finding_evidence import reorder_bindings

    vuln = _finding(db, current_user, vuln_id, lock=True)
    meta, errors = reorder_bindings(vuln.metadata_ or {}, payload.order, by=_actor(current_user))
    if errors:
        db.rollback()
        raise HTTPException(status_code=409, detail={"error": "order not changed", "details": errors})
    return _save(db, vuln, meta, current_user, request, "finding_evidence.reorder", {"order": payload.order})


@router.put("/{vuln_id}/report-state")
def set_report_state(vuln_id: int, payload: ReportStateRequest, request: Request,
                     db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    """Disclosure / bounty state, separate from triage and remediation status."""
    from app.services.finding_proof import REPORT_STATES
    from app.services.platform_audit import record as audit

    state = payload.report_state.strip().lower()
    if state not in REPORT_STATES:
        raise HTTPException(status_code=422, detail=f"report_state must be one of {', '.join(REPORT_STATES)}")
    vuln = _finding(db, current_user, vuln_id, lock=True)
    previous = vuln.report_state or "none"
    if previous != state:
        meta = dict(vuln.metadata_ or {})
        history = list(meta.get("report_state_history") or [])
        history.append({"from": previous, "to": state, "note": payload.note.strip(),
                        "by": _actor(current_user), "at": time.time()})
        meta["report_state_history"] = history[-50:]
        vuln.metadata_ = meta
        vuln.report_state = None if state == "none" else state
        db.commit()
        audit("finding.report_state", user=current_user, organization_id=_finding_org(db, vuln),
              target=f"finding:{vuln.id}", request=request,
              detail={"from": previous, "to": state})
    else:
        db.rollback()
    return {"finding_id": vuln_id, "report_state": state}


@router.post("/evidence-bundle")
def download_evidence_bundles(payload: BatchRequest, request: Request, db: Session = Depends(get_db),
                              current_user: User = Depends(require_viewer)):
    """One ZIP for many findings: each finding's bundle plus a top-level manifest.

    Every id must be a finding the caller can see; otherwise nothing is
    returned (and nothing says which id failed). Findings whose evidence
    fails its hash check, or past the size cap, are listed as skipped.
    """
    from app.services.finding_evidence_view import batch_bundle
    from app.services.platform_audit import record as audit

    ids = sorted(set(payload.ids))
    limit = int(getattr(settings, "EVIDENCE_BATCH_MAX_FINDINGS", 200))
    if len(ids) > limit:
        raise HTTPException(status_code=422, detail=f"at most {limit} findings per batch")
    query = db.query(Vulnerability, Asset).join(Asset, Asset.id == Vulnerability.asset_id).filter(
        Vulnerability.id.in_(ids))
    if not current_user.is_superuser:
        query = query.filter(Asset.organization_id == current_user.organization_id)
    rows = query.all()
    if len(rows) != len(ids):
        raise HTTPException(status_code=404, detail="One or more findings were not found")
    rows.sort(key=lambda row: row[0].id)
    data, manifest = batch_bundle(((vuln, asset.value) for vuln, asset in rows),
                                  max_bytes=int(getattr(settings, "EVIDENCE_BATCH_MAX_BYTES", 200 * 1024 * 1024)))
    digest = hashlib.sha256(data).hexdigest()
    audit("finding_evidence.batch_export", user=current_user, target=f"{len(ids)} findings", request=request,
          detail={"finding_ids": ids[:200], "sha256": digest, "skipped": len(manifest["skipped"])})
    return Response(content=data, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="findings-evidence-{len(manifest["findings"])}.zip"',
        "X-Bundle-SHA256": digest,
        "X-Evidence-Skipped": str(len(manifest["skipped"])),
        "Access-Control-Expose-Headers": "X-Bundle-SHA256, X-Evidence-Skipped",
    })


__all__ = ["router"]
