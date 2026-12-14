"""In-flight sandbox jobs per session, and their cancellation (kill switch).

Every job sent to probe-egress carries a random ``job_id`` and a
``session_key`` (a hash of the session id, so the sandbox never sees the
session id itself). The backend keeps the awaiting task of each in-flight job
here. Cancelling a session's jobs:

1. tells probe-egress ``POST /cancel`` with the job ids and session key: it
   drops the jobs' proxy credentials at once (any further request from the
   script is refused) and asks probe-runner to SIGKILL the jobs' process
   groups; with ``end_session`` the runner also reaps the session's worker
   container (``SANDBOX_BACKEND=docker``);
2. cancels the awaiting tasks, so the tool call returns immediately.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

_inflight: Dict[str, Dict[str, Any]] = {}


def session_key(session_id: Optional[str]) -> str:
    if not session_id:
        return ""
    return "s-" + hashlib.sha256(f"prowl-sandbox:{session_id}".encode()).hexdigest()[:24]


def register(job_id: str, *, session_id: str, organization_id: Optional[int],
             task: Optional[asyncio.Task]) -> None:
    _inflight[job_id] = {"job_id": job_id, "session_id": session_id or "",
                         "organization_id": organization_id, "task": task,
                         "session_key": session_key(session_id), "started_at": time.time()}
    _dirty(session_id)


def unregister(job_id: str) -> None:
    item = _inflight.pop(job_id, None)
    if item is not None:
        _dirty(item.get("session_id"))


def _dirty(session_id: Optional[str]) -> None:
    """The egress card lists in-flight jobs (G1 read model)."""
    if not session_id:
        return
    try:
        from app.services import coordination

        coordination.get().mark_dirty("egress", session_id)
    except Exception:
        pass


def jobs(session_id: Optional[str] = None, organization_id: Optional[int] = None) -> List[Dict[str, Any]]:
    out = []
    for item in list(_inflight.values()):
        if session_id is not None and item["session_id"] != session_id:
            continue
        if organization_id is not None and item["organization_id"] != organization_id:
            continue
        out.append(item)
    return out


def sessions_with_jobs(organization_id: int) -> List[str]:
    return sorted({j["session_id"] for j in jobs(organization_id=organization_id) if j["session_id"]})


async def _relay_post(path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """POST to probe-egress; never raises."""
    import httpx

    from app.core.config import settings

    url = str(getattr(settings, "AGENT_PROBE_RUNNER_URL", "") or "").rstrip("/")
    token = str(getattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "") or "")
    if not url or not token:
        return {"ok": False, "error": "probe runner is not configured"}
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=10) as client:
            response = await client.post(f"{url}{path}", json=payload,
                                         headers={"Authorization": f"Bearer {token}"})
        data = response.json() if response.status_code == 200 else {}
        return data if isinstance(data, dict) else {"ok": False}
    except Exception as exc:  # network, JSON
        return {"ok": False, "error": type(exc).__name__}


async def cancel(*, session_id: Optional[str] = None, organization_id: Optional[int] = None,
                 end_session: bool = False) -> Dict[str, Any]:
    """Cancel in-flight jobs of a session (or of an organization)."""
    matched = jobs(session_id=session_id, organization_id=organization_id)
    keys = sorted({j["session_key"] for j in matched if j["session_key"]}
                  | ({session_key(session_id)} if session_id else set()))
    relay: Dict[str, Any] = {}
    if matched or (end_session and keys):
        relay = await _relay_post("/cancel", {"job_ids": [j["job_id"] for j in matched],
                                              "session_keys": keys if end_session or matched else [],
                                              "end_session": bool(end_session)})
    tasks = [j["task"] for j in matched
             if j["task"] is not None and not j["task"].done() and j["task"] is not asyncio.current_task()]
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.wait(tasks, timeout=5)
    for item in matched:
        unregister(item["job_id"])
    if matched:
        logger.warning("Cancelled %d in-flight sandbox job(s) (session=%s org=%s)",
                       len(matched), session_id or "-", organization_id or "-")
    return {"jobs": len(matched), "relay": relay}
