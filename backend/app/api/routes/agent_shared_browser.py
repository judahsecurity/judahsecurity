"""Shared browser live view and take-over (parity phase P10, T42/P50).

All routes are under ``/agent/sessions/{session_id}/browser`` and are
tenant-checked with ``_require_session_org`` plus the shared browser's own
organization. Reading the state needs a viewer; the live stream and every
operator action need an analyst. Take-over and hand-back are audited and
written to the run timeline by ``services/agent/shared_browser``.

* ``GET  /browser``: lock, challenge, viewers, allowed origins.
* ``POST /browser/takeover`` / ``POST /browser/handback``: the operator lock.
* ``POST /browser/navigate``: lock holder only, scope-checked.
* ``POST /browser/input``: lock holder only, rate-limited CDP input relay.
* ``WS /agent/ws/browser/{session_id}``: JPEG screencast frames and state; the lock holder
  may also send ``{"type": "input", "event": {...}}`` on it. The first message
  must be ``{"type": "init", "token": "<access token>"}`` so the token never
  appears in a URL.

When another process owns the session's browser (G1: another API replica or
the autonomy worker), every route and the stream proxy to it through the
coordination layer (``shared_browser.remote_*``); responses are the same.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_analyst, require_viewer
from app.models.user import User, UserRole
from app.services.agent import shared_browser
from app.services.agent.shared_browser import SharedBrowserError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/agent/sessions", tags=["agent-shared-browser"])
# The live stream sits under /agent/ws/ so the production nginx location that
# upgrades agent WebSockets covers it.
ws_router = APIRouter(prefix="/agent/ws", tags=["agent-shared-browser"])


def _session_org(db: Session, current_user: User, session_id: str) -> int:
    from app.api.routes.agent import _require_session_org

    if not session_id or len(session_id) > 64:
        raise HTTPException(status_code=400, detail="invalid session_id")
    return _require_session_org(db, current_user, session_id)


def _http(exc: SharedBrowserError) -> HTTPException:
    return HTTPException(status_code=exc.status, detail=str(exc))


def _require_flag() -> None:
    if not shared_browser.enabled():
        raise HTTPException(status_code=404, detail="the shared browser is disabled (AGENT_SHARED_BROWSER)")


def _is_admin(user: User) -> bool:
    return bool(getattr(user, "is_superuser", False) or getattr(user, "role", None) == UserRole.ADMIN)


class HandBackIn(BaseModel):
    note: str = Field(default="", max_length=1000)
    force: bool = False


class NavigateIn(BaseModel):
    url: str = Field(min_length=1, max_length=4000)


class InputIn(BaseModel):
    event: Dict[str, Any]


@router.get("/{session_id}/browser")
def browser_state(session_id: str, current_user: User = Depends(require_viewer),
                  db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    s = shared_browser.get(session_id)
    if s is not None and s.organization_id != org_id:
        raise HTTPException(status_code=404, detail="session not found")
    owner = shared_browser.remote_owner(session_id) if s is None else None
    if owner:
        import anyio.from_thread

        try:
            view = anyio.from_thread.run(shared_browser.remote_state, owner, session_id, org_id)
        except SharedBrowserError as exc:
            raise _http(exc) from None
        view["enabled"] = shared_browser.enabled()
        return view
    view = shared_browser.state(session_id)
    view["enabled"] = shared_browser.enabled()
    return view


@router.post("/{session_id}/browser/takeover")
async def take_over(session_id: str, current_user: User = Depends(require_analyst),
                    db: Session = Depends(get_db)):
    _require_flag()
    org_id = _session_org(db, current_user, session_id)
    try:
        owner = shared_browser.remote_owner(session_id)
        if owner:
            return await shared_browser.remote_action(owner, "takeover", session_id, org_id, current_user)
        return await shared_browser.take_over(session_id, org_id, current_user)
    except SharedBrowserError as exc:
        raise _http(exc) from None


@router.post("/{session_id}/browser/handback")
async def hand_back(session_id: str, payload: Optional[HandBackIn] = None,
                    current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    _require_flag()
    org_id = _session_org(db, current_user, session_id)
    payload = payload or HandBackIn()
    if payload.force and not _is_admin(current_user):
        raise HTTPException(status_code=403, detail="only an admin can release another operator's lock")
    try:
        owner = shared_browser.remote_owner(session_id)
        if owner:
            return await shared_browser.remote_action(owner, "handback", session_id, org_id, current_user, note=payload.note, force=payload.force)
        return await shared_browser.hand_back(session_id, org_id, current_user,
                                              note=payload.note, force=payload.force)
    except SharedBrowserError as exc:
        raise _http(exc) from None


@router.post("/{session_id}/browser/navigate")
async def navigate(session_id: str, payload: NavigateIn, current_user: User = Depends(require_analyst),
                   db: Session = Depends(get_db)):
    _require_flag()
    org_id = _session_org(db, current_user, session_id)
    try:
        owner = shared_browser.remote_owner(session_id)
        if owner:
            return await shared_browser.remote_action(owner, "navigate", session_id, org_id, current_user, url=payload.url)
        return await shared_browser.navigate(session_id, org_id, current_user, payload.url)
    except SharedBrowserError as exc:
        raise _http(exc) from None


@router.post("/{session_id}/browser/input")
async def send_input(session_id: str, payload: InputIn, current_user: User = Depends(require_analyst),
                     db: Session = Depends(get_db)):
    _require_flag()
    org_id = _session_org(db, current_user, session_id)
    try:
        owner = shared_browser.remote_owner(session_id)
        if owner:
            return await shared_browser.remote_action(owner, "input", session_id, org_id, current_user, event=payload.event)
        return await shared_browser.send_input(session_id, org_id, current_user, payload.event)
    except SharedBrowserError as exc:
        raise _http(exc) from None


# ---------------------------------------------------------------- live stream


def _authenticate(token: str):
    from app.api.routes.agent import _authenticate_ws_token

    return _authenticate_ws_token(token)


def authorize_stream(user: Any, org_id: Optional[int], session_id: str, db_factory=None) -> int:
    """Raise PermissionError unless ``user`` may watch this session's browser.

    Analyst or admin (or superuser), active, no pending password change, a
    resolved organization, and the session's conversation (when it exists)
    in that organization."""
    if user is None or not org_id:
        raise PermissionError("authentication failed")
    if getattr(user, "is_active", True) is False or getattr(user, "must_change_password", False):
        raise PermissionError("authentication failed")
    if not (getattr(user, "is_superuser", False)
            or getattr(user, "role", None) in (UserRole.ADMIN, UserRole.ANALYST)):
        raise PermissionError("the live browser view needs the analyst role")
    if not session_id or len(session_id) > 64:
        raise PermissionError("invalid session")
    if db_factory is None:
        from app.db.database import SessionLocal as db_factory  # noqa: N813
    from app.models.agent_conversation import AgentConversation

    with db_factory() as db:
        conv = db.query(AgentConversation).filter(AgentConversation.session_id == session_id).first()
        if conv is not None and conv.organization_id != org_id:
            raise PermissionError("session not found")
    return int(org_id)


@ws_router.websocket("/browser/{session_id}")
async def browser_stream(websocket: WebSocket, session_id: str):
    await websocket.accept()
    if not shared_browser.enabled():
        await websocket.send_json({"type": "error", "message": "the shared browser is disabled"})
        await websocket.close(code=4004)
        return
    try:
        first = await asyncio.wait_for(websocket.receive_json(), timeout=15.0)
    except (asyncio.TimeoutError, WebSocketDisconnect, ValueError):
        with contextlib.suppress(Exception):
            await websocket.close(code=4001)
        return
    if not isinstance(first, dict) or first.get("type") != "init":
        await websocket.send_json({"type": "error", "message": "first message must be {type: 'init', token}"})
        await websocket.close(code=4002)
        return
    try:
        user, org_id = await asyncio.to_thread(_authenticate, str(first.get("token") or ""))
        org_id = await asyncio.to_thread(authorize_stream, user, org_id, session_id)
    except PermissionError as exc:
        await websocket.send_json({"type": "error", "message": str(exc)})
        await websocket.close(code=4003)
        return
    owner = shared_browser.remote_owner(session_id)
    remote: Optional[shared_browser.RemoteViewer] = None
    try:
        if owner:
            remote = shared_browser.RemoteViewer(owner, session_id)
            initial_state = await remote.open(org_id, user)
            viewer = remote
        else:
            viewer = await shared_browser.add_viewer(session_id, org_id, user)
            initial_state = shared_browser.state(session_id)
    except SharedBrowserError as exc:
        await websocket.send_json({"type": "error", "message": str(exc)})
        await websocket.close(code=4004 if exc.status == 404 else 4029)
        return

    async def current_state() -> Dict[str, Any]:
        if remote is not None:
            return await shared_browser.remote_state(owner, session_id, org_id)
        return shared_browser.state(session_id)

    async def relay_input(event: Dict[str, Any]) -> None:
        if remote is not None:
            await shared_browser.remote_action(owner, "input", session_id, org_id, user, event=event)
        else:
            await shared_browser.send_input(session_id, org_id, user, event)

    await websocket.send_json({"type": "ready", "state": initial_state})

    async def pump() -> None:
        while True:
            item = await viewer.queue.get()
            await websocket.send_json(item)
            if item.get("type") == "closed":
                return

    sender = asyncio.create_task(pump())
    try:
        while True:
            receive = asyncio.create_task(websocket.receive_json())
            done, _ = await asyncio.wait({receive, sender}, return_when=asyncio.FIRST_COMPLETED)
            if sender in done:
                receive.cancel()
                break
            message = receive.result()
            if not isinstance(message, dict):
                continue
            kind = message.get("type")
            if kind == "ping":
                await websocket.send_json({"type": "pong"})
            elif kind == "input":
                try:
                    await relay_input(message.get("event") or {})
                except SharedBrowserError as exc:
                    await websocket.send_json({"type": "error", "message": str(exc), "status": exc.status})
            elif kind == "state":
                try:
                    await websocket.send_json({"type": "state", "state": await current_state()})
                except SharedBrowserError as exc:
                    await websocket.send_json({"type": "error", "message": str(exc), "status": exc.status})
    except (WebSocketDisconnect, RuntimeError, ValueError):
        pass
    finally:
        sender.cancel()
        with contextlib.suppress(BaseException):
            await sender
        if remote is not None:
            with contextlib.suppress(Exception):
                await remote.close()
        else:
            await shared_browser.remove_viewer(session_id, viewer.id)
        with contextlib.suppress(Exception):
            await websocket.close()
