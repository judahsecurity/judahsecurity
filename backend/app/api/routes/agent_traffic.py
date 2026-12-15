"""Analyst traffic workbench for agent sessions (list, detail, tail, HAR, replay).

Every route is tenant-checked: the session must have a conversation row in
the caller's organization. See app/services/agent/traffic_workbench.py.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import String, cast
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst, require_viewer
from app.db.database import get_db
from app.models.agent_conversation import AgentConversation
from app.models.user import User
from app.services import platform_audit
from app.services.agent import traffic_workbench as tw

router = APIRouter(prefix="/agent", tags=["Agent traffic"])

_EVIDENCE_ID = re.compile(r"[0-9a-f]{32}\Z")
STREAM_POLL_SECONDS = 1.5
STREAM_KEEPALIVE_SECONDS = 15.0
STREAM_MAX_SECONDS = 30 * 60


def _session_org(db: Session, user: User, session_id: str) -> int:
    """Caller's org for a session that exists in it; 404 otherwise."""
    from app.api.routes.agent import _require_session_org

    org_id = _require_session_org(db, user, session_id)
    exists = db.query(AgentConversation.id).filter(
        AgentConversation.session_id == session_id,
        AgentConversation.organization_id == org_id,
    ).first()
    if exists is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return org_id


def _http(exc: tw.TrafficError) -> HTTPException:
    return HTTPException(status_code=exc.status, detail=exc.detail)


def _filters(query: Optional[str], host: Optional[str], method: Optional[str],
             status: Optional[str], path: Optional[str], identity: Optional[str],
             source: Optional[str], since: Optional[float], until: Optional[float],
             rewritten: Optional[bool] = None) -> Dict[str, Any]:
    return {"query": query, "host": host, "method": method, "status": status,
            "path_contains": path, "identity": identity, "source": source,
            "since": since, "until": until, "rewritten": rewritten}


def _filter_params(
    q: Optional[str] = Query(None, max_length=500, description="Full-text terms (3+ chars each)"),
    host: Optional[str] = Query(None, max_length=255),
    method: Optional[str] = Query(None, max_length=10),
    status: Optional[str] = Query(None, max_length=3, description="Code (404) or class (4xx)"),
    path: Optional[str] = Query(None, max_length=500, description="Path substring"),
    identity: Optional[str] = Query(None, max_length=80),
    source: Optional[str] = Query(None, max_length=60),
    since: Optional[float] = Query(None, description="Unix time, inclusive"),
    until: Optional[float] = Query(None, description="Unix time, inclusive"),
    rewritten: Optional[bool] = Query(None, description="Only exchanges a rewrite rule or "
                                                         "signing hook changed (true) or not"),
) -> Dict[str, Any]:
    return _filters(q, host, method, status, path, identity, source, since, until, rewritten)


@router.get("/sessions/{session_id}/traffic")
async def list_traffic(
    session_id: str,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=100000),
    filters: Dict[str, Any] = Depends(_filter_params),
    current_user: User = Depends(require_viewer),
    db: Session = Depends(get_db),
):
    """Recorded exchanges of this session, newest first."""
    org_id = _session_org(db, current_user, session_id)

    def run():
        store = tw.session_store(org_id, session_id)
        return tw.list_exchanges(store, limit=limit, offset=offset, **filters)

    try:
        page = await asyncio.to_thread(run)
    except tw.TrafficError as exc:
        raise _http(exc)
    return {"session_id": session_id, "limit": limit, "offset": offset, **page}


@router.get("/sessions/{session_id}/traffic/hosts")
async def traffic_hosts(
    session_id: str,
    current_user: User = Depends(require_viewer),
    db: Session = Depends(get_db),
):
    """Distinct hosts with exchange counts, and the identities seen."""
    org_id = _session_org(db, current_user, session_id)
    result = await asyncio.to_thread(
        lambda: tw.hosts(tw.session_store(org_id, session_id)))
    return {"session_id": session_id, **result}


def _bound_findings(db: Session, org_id: int, evidence_id: str) -> list:
    """Findings in this org whose evidence snapshots cite this exchange."""
    try:
        from app.models.asset import Asset
        from app.models.vulnerability import Vulnerability

        rows = (db.query(Vulnerability.id, Vulnerability.title)
                .join(Asset, Vulnerability.asset_id == Asset.id)
                .filter(Asset.organization_id == org_id,
                        cast(Vulnerability.metadata_, String).like(f"%{evidence_id}%"))
                .limit(10).all())
    except Exception:
        db.rollback()
        return []
    return [{"id": r[0], "title": r[1]} for r in rows]


@router.get("/sessions/{session_id}/traffic/stream")
async def stream_traffic(
    session_id: str,
    request: Request,
    cursor: Optional[int] = Query(None, ge=0, description="Start after this cursor; default: now"),
    filters: Dict[str, Any] = Depends(_filter_params),
    current_user: User = Depends(require_viewer),
    db: Session = Depends(get_db),
):
    """Server-sent events: one ``exchanges`` event per batch of new rows.

    Polls the session's traffic index on the server with a cursor (cheap: one
    indexed query per poll) and stops when the client disconnects.
    """
    org_id = _session_org(db, current_user, session_id)
    try:
        tw._clean_filters(filters)
    except tw.TrafficError as exc:
        raise _http(exc)
    last_event = request.headers.get("last-event-id", "")
    if cursor is None and last_event.isdigit():
        cursor = int(last_event)
    if cursor is None:
        cursor = await asyncio.to_thread(
            lambda: (lambda s: s.index().latest_cursor() if s is not None else 0)(
                tw.session_store(org_id, session_id)))
    start_cursor = int(cursor)

    async def events():
        position = start_cursor
        started = beat = time.monotonic()
        yield f"retry: 3000\nevent: ready\ndata: {json.dumps({'cursor': position})}\n\n"
        while time.monotonic() - started < STREAM_MAX_SECONDS:
            if await request.is_disconnected():
                break
            try:
                page = await asyncio.to_thread(
                    lambda: tw.tail(tw.session_store(org_id, session_id), position, **filters))
            except tw.TrafficError:
                break
            if page["items"]:
                position = page["cursor"]
                beat = time.monotonic()
                yield (f"id: {position}\nevent: exchanges\n"
                       f"data: {json.dumps({'cursor': position, 'items': page['items']})}\n\n")
                continue  # drain a backlog before sleeping
            if time.monotonic() - beat >= STREAM_KEEPALIVE_SECONDS:
                beat = time.monotonic()
                yield ": keepalive\n\n"
            await asyncio.sleep(STREAM_POLL_SECONDS)

    return StreamingResponse(events(), media_type="text/event-stream", headers={
        "Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/sessions/{session_id}/traffic/har")
async def export_har(
    session_id: str,
    request: Request,
    limit: int = Query(tw.MAX_HAR_ENTRIES, ge=1, le=tw.MAX_HAR_ENTRIES),
    filters: Dict[str, Any] = Depends(_filter_params),
    current_user: User = Depends(require_viewer),
    db: Session = Depends(get_db),
):
    """HAR 1.2 of the (filtered) traffic, oldest first, redacted."""
    org_id = _session_org(db, current_user, session_id)
    try:
        har = await asyncio.to_thread(
            lambda: tw.har_document(tw.session_store(org_id, session_id), limit=limit, **filters))
    except tw.TrafficError as exc:
        raise _http(exc)
    platform_audit.record("agent.traffic.har_export", user=current_user, organization_id=org_id,
                          target=session_id, request=request,
                          detail={"entries": len(har["log"]["entries"]),
                                  "filters": {k: v for k, v in filters.items() if v not in (None, "")}})
    safe = re.sub(r"[^A-Za-z0-9_-]", "", session_id)[:40] or "session"
    return JSONResponse(har, headers={
        "Content-Disposition": f'attachment; filename="prowl-{safe}.har"'})


@router.get("/sessions/{session_id}/traffic/{evidence_id}")
async def traffic_detail(
    session_id: str,
    evidence_id: str,
    max_body: int = Query(tw.DEFAULT_BODY_CHARS, ge=1024, le=tw.MAX_BODY_CHARS),
    current_user: User = Depends(require_viewer),
    db: Session = Depends(get_db),
):
    """One exchange: redacted request and response, timing, identity, bindings."""
    org_id = _session_org(db, current_user, session_id)
    if not _EVIDENCE_ID.fullmatch(evidence_id):
        raise HTTPException(status_code=404, detail="Exchange not found or expired")
    try:
        detail = await asyncio.to_thread(
            lambda: tw.exchange_detail(tw.session_store(org_id, session_id), evidence_id,
                                       max_body=max_body))
    except tw.TrafficError as exc:
        raise _http(exc)
    detail["bound_findings"] = _bound_findings(db, org_id, evidence_id)
    detail["bound_to_finding"] = bool(detail["bound_findings"] or detail.get("finding_id"))
    return detail


@router.get("/sessions/{session_id}/traffic/{evidence_id}/body")
async def traffic_full_body(
    session_id: str,
    evidence_id: str,
    current_user: User = Depends(require_viewer),
    db: Session = Depends(get_db),
):
    """d4: the stored full response body (beyond the 2 MB preview), streamed.

    Tenant-checked like every route here; 404 when no full body was stored
    (smaller bodies are complete in the detail view)."""
    org_id = _session_org(db, current_user, session_id)
    if not _EVIDENCE_ID.fullmatch(evidence_id):
        raise HTTPException(status_code=404, detail="Exchange not found or expired")
    try:
        info, chunks = await asyncio.to_thread(
            lambda: tw.full_body(tw.session_store(org_id, session_id), evidence_id))
    except tw.TrafficError as exc:
        raise _http(exc)

    async def stream():
        iterator = iter(chunks)
        while True:
            try:
                chunk = await asyncio.to_thread(next, iterator, None)
            except (ValueError, OSError):
                return  # cut short rather than send bytes that fail their check
            if chunk is None:
                return
            yield chunk

    content_type = str(info.get("content_type") or "")
    # Served as an attachment and never sniffed or rendered inline: the body
    # is target content.
    return StreamingResponse(stream(), media_type="application/octet-stream", headers={
        "Content-Length": str(int(info.get("size") or 0)),
        "Content-Disposition": f'attachment; filename="{evidence_id}.body"',
        "X-Content-Type-Options": "nosniff",
        "X-Prowl-Content-Type": re.sub(r"[^\x20-\x7e]", "", content_type)[:200],
        "X-Prowl-Body-Sha256": str(info.get("sha256") or ""),
        "Cache-Control": "no-store",
    })


@router.get("/sessions/{session_id}/traffic/{evidence_id}/tcp-capture")
async def traffic_tcp_capture(
    session_id: str,
    evidence_id: str,
    direction: str = Query(..., pattern="^(up|down)$"),
    download: bool = Query(False, description="The raw bytes as an attachment instead of a preview"),
    current_user: User = Depends(require_viewer),
    db: Session = Depends(get_db),
):
    """f7 (T11): captured raw TCP bytes of one direction of a SOCKS stream.

    A JSON preview (text or hex, 64 KB) by default; ``download=true`` gives
    the raw bytes as an attachment, never rendered inline."""
    org_id = _session_org(db, current_user, session_id)
    if not _EVIDENCE_ID.fullmatch(evidence_id):
        raise HTTPException(status_code=404, detail="Exchange not found or expired")
    try:
        data = await asyncio.to_thread(
            lambda: tw.tcp_capture(tw.session_store(org_id, session_id), evidence_id, direction))
    except tw.TrafficError as exc:
        raise _http(exc)
    if not download:
        return {"evidence_id": evidence_id, "direction": direction, **tw.capture_preview(data)}
    return Response(content=data, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{evidence_id}.{direction}.bin"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    })


@router.delete("/sessions/{session_id}/traffic")
async def delete_session_traffic(
    session_id: str,
    request: Request,
    host: Optional[str] = Query(None, max_length=255, description="Only this host; omit for all"),
    force: bool = Query(False, description="Superuser only: also delete evidence bound to findings"),
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """d4 (T2): delete a session's recorded traffic, all of it or one host's.

    Evidence bound to a finding is kept (and listed) unless a superuser
    forces it."""
    org_id = _session_org(db, current_user, session_id)
    if force and not getattr(current_user, "is_superuser", False):
        raise HTTPException(status_code=403, detail="Only a superuser can delete evidence bound to findings")
    result = await asyncio.to_thread(
        tw.delete_session_traffic, org_id, session_id, host=host or "", force=force)
    platform_audit.record("agent.traffic.delete", user=current_user, organization_id=org_id,
                          target=session_id, request=request,
                          detail={"host": host or None, "force": force, "deleted": result["deleted"],
                                  "kept": result.get("kept_count", 0)})
    return {"session_id": session_id, "host": host or None, **result}


@router.get("/traffic")
async def list_org_traffic(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=tw.ORG_LIST_MAX_WINDOW),
    session_id: Optional[str] = Query(None, max_length=128, description="Only this session"),
    filters: Dict[str, Any] = Depends(_filter_params),
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """f7: recorded traffic across every session of the caller's organization.

    Filters as for one session (host, method, status or class, path, source
    or tool, identity, time range, full text) plus ``session_id``. Strictly
    org-scoped: the sessions come from the caller's organization only."""
    from app.api.routes.agent import _resolve_agent_organization_id

    org_id = _resolve_agent_organization_id(current_user, db)
    if not org_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    query = (db.query(AgentConversation.session_id, AgentConversation.title)
             .filter(AgentConversation.organization_id == org_id))
    if session_id:
        query = query.filter(AgentConversation.session_id == session_id)
    rows = (query.order_by(AgentConversation.updated_at.desc(), AgentConversation.id.desc())
            .limit(tw.ORG_LIST_MAX_SESSIONS + 1).all())
    sessions = [{"session_id": r[0], "title": r[1]} for r in rows]
    try:
        page = await asyncio.to_thread(
            lambda: tw.org_list(org_id, sessions, limit=limit, offset=offset, **filters))
    except tw.TrafficError as exc:
        raise _http(exc)
    return {"organization_id": org_id, "limit": limit, "offset": offset, **page}


@router.delete("/traffic")
async def purge_org_traffic_host(
    request: Request,
    host: str = Query(..., min_length=1, max_length=255),
    force: bool = Query(False, description="Superuser only: also delete evidence bound to findings"),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """d4 (T2): purge one host's recorded traffic from every session of the org."""
    from app.api.routes.agent import _resolve_agent_organization_id

    org_id = _resolve_agent_organization_id(current_user, db)
    if not org_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    if force and not getattr(current_user, "is_superuser", False):
        raise HTTPException(status_code=403, detail="Only a superuser can delete evidence bound to findings")
    session_ids = [row[0] for row in db.query(AgentConversation.session_id)
                   .filter(AgentConversation.organization_id == org_id).all()]
    try:
        result = await asyncio.to_thread(tw.purge_org_host, org_id, host, session_ids, force=force)
    except tw.TrafficError as exc:
        raise _http(exc)
    platform_audit.record("agent.traffic.purge_host", user=current_user, organization_id=org_id,
                          target=host, request=request, detail={"force": force, **result})
    return {"host": host.strip().lower(), "force": force, **result}


@router.post("/traffic/retention/run")
async def run_traffic_retention(
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """d4 (T15): apply the retention now (expired, unbound evidence on disk).

    An org admin prunes the org's namespaces; a superuser without an org
    prunes every namespace (each by its own org's retention)."""
    from app.services.agent.evidence_store import evidence_retention_seconds, prune_expired_evidence

    org_id = getattr(current_user, "organization_id", None)
    if not org_id and not getattr(current_user, "is_superuser", False):
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    started = time.monotonic()
    removed = await asyncio.to_thread(prune_expired_evidence, org_id or None)
    result = {"removed": removed, "organization_id": org_id or None,
              "retention_seconds": evidence_retention_seconds(org_id) if org_id else None,
              "duration_s": round(time.monotonic() - started, 3)}
    platform_audit.record("agent.traffic.retention_run", user=current_user,
                          organization_id=org_id or None, target=str(org_id or "all"),
                          request=request, detail=result)
    return result


class ReplayRequest(BaseModel):
    method: str = Field("GET", max_length=10)
    url: str = Field(..., min_length=1, max_length=8000)
    headers: Dict[str, str] = Field(default_factory=dict)
    body: Optional[str] = Field(None, max_length=tw.MAX_REPLAY_BODY_CHARS)
    identity: str = Field("", max_length=40,
                          description="Registered test identity whose credentials to use")
    allow_state_change: bool = False
    # Repeater tab name kept with the history entry (optional).
    label: str = Field("", max_length=120)


@router.post("/sessions/{session_id}/traffic/{evidence_id}/replay", status_code=201)
async def replay_traffic(
    session_id: str,
    evidence_id: str,
    payload: ReplayRequest,
    request: Request,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Resend an edited copy of a recorded exchange (Repeater).

    Same network scope, Rules of Engagement and assessment transport as the
    agent. GET/HEAD/OPTIONS only unless ``allow_state_change`` is set.
    Credentials come from a registered identity, never from the record.
    """
    org_id = _session_org(db, current_user, session_id)
    if not _EVIDENCE_ID.fullmatch(evidence_id):
        raise HTTPException(status_code=404, detail="Exchange not found or expired")
    from app.services import roe_service

    def roe_check(url: str):
        return roe_service.check_target(db, org_id, url)

    audit = {"session_id": session_id, "replay_of": evidence_id,
             "method": payload.method.upper(), "identity": payload.identity or "anonymous",
             "allow_state_change": payload.allow_state_change}
    try:
        result = await tw.replay_exchange(
            organization_id=org_id, session_id=session_id, original_id=evidence_id,
            method=payload.method, url=payload.url, headers=payload.headers, body=payload.body,
            identity=payload.identity, allow_state_change=payload.allow_state_change,
            roe_check=roe_check, actor=str(getattr(current_user, "email", "") or current_user.id),
        )
    except tw.TrafficError as exc:
        platform_audit.record("agent.traffic.replay", user=current_user, organization_id=org_id,
                              target=payload.url[:500], outcome="denied" if exc.status in (403, 409)
                              else "failure", request=request,
                              detail={**audit, "status": exc.status, "reason": exc.detail[:300]})
        raise _http(exc)
    platform_audit.record("agent.traffic.replay", user=current_user, organization_id=org_id,
                          target=payload.url[:500], request=request,
                          detail={**audit, "evidence_id": result["evidence_id"],
                                  "response_status": result["response"]["status"]})
    from app.services.agent import replay_history

    try:
        result["history_entry"] = await asyncio.to_thread(
            replay_history.record, db, org_id, session_id, original_id=evidence_id, result=result,
            headers=payload.headers, body=payload.body, identity=payload.identity,
            allow_state_change=payload.allow_state_change, label=payload.label,
            by=str(getattr(current_user, "email", "") or current_user.id))
    except Exception:
        db.rollback()
        result["history_entry"] = None
    return result


@router.get("/sessions/{session_id}/traffic-replays")
async def list_replays(session_id: str, limit: int = Query(50, ge=1, le=500),
                       current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    """Repeater history for the session, newest first (last N kept)."""
    from app.services.agent import replay_history

    org_id = _session_org(db, current_user, session_id)
    items = await asyncio.to_thread(replay_history.list_history, db, org_id, session_id, limit)
    return {"items": items, "keep": replay_history.keep_max()}


@router.delete("/sessions/{session_id}/traffic-replays/{entry_id}", status_code=204)
async def delete_replay(session_id: str, entry_id: int, request: Request,
                        current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.services.agent import replay_history

    org_id = _session_org(db, current_user, session_id)
    if not await asyncio.to_thread(replay_history.delete, db, org_id, session_id, entry_id):
        raise HTTPException(status_code=404, detail="History entry not found")
    platform_audit.record("agent.traffic.replay_history_delete", user=current_user, organization_id=org_id,
                          target=session_id, request=request, detail={"entry_id": entry_id})


@router.get("/sessions/{session_id}/traffic-diff")
async def diff_traffic(session_id: str, a: str = Query(..., max_length=32), b: str = Query(..., max_length=32),
                       current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    """Side-by-side diff of two recorded exchanges of this session (no traffic)."""
    from app.services.agent import replay_history

    org_id = _session_org(db, current_user, session_id)
    if not (_EVIDENCE_ID.fullmatch(a) and _EVIDENCE_ID.fullmatch(b)):
        raise HTTPException(status_code=404, detail="Exchange not found or expired")
    try:
        return await asyncio.to_thread(
            lambda: replay_history.diff_exchanges(tw.session_store(org_id, session_id), a, b))
    except tw.TrafficError as exc:
        raise _http(exc)


@router.get("/traffic/retention")
async def traffic_retention(current_user: User = Depends(require_admin)):
    """Effective evidence retention for recorded agent traffic (read-only)."""
    import os

    from app.services.agent.evidence_store import EvidenceStore, evidence_retention_seconds

    defaults = EvidenceStore.__init__.__defaults__ or ()
    return {
        "retention_seconds": evidence_retention_seconds(),
        "persisted": bool((os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()),
        "max_records_in_memory": defaults[0] if defaults else 2000,
        "source": "AEGIS_EVIDENCE_RETENTION_SECONDS (minimum 3600)",
    }
