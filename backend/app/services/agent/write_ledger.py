"""Record every record Prowl creates or changes on a target; gate every delete.

Operator rule: all request types may be sent to an in-scope target, but
whatever the agent creates must be on record, and nothing is deleted without
the operator's approval.

* Created records. Each successful (2xx/3xx) POST, PUT or PATCH the agent
  sends is written to the run ledger as an ``AgentActionReceipt`` with event
  ``created_record``: method, value-free path, status, any id the response
  returned (Location header, or an id-like field of a JSON body) and the
  evidence id. That ledger is the durable, tenant-scoped work record, so the
  list survives restarts and shows in the run summary and the export.
  Sources: the agent's HTTP exchanges, probe-sandbox exchanges (sandbox_shell,
  sandbox_browser, run_custom_probe), the browsers' write responses, and any
  other counted httpx client (without a body).
* Deletes. A DELETE is refused by every transport unless its exact path was
  approved by a person through ``request_delete_approval`` (see
  confirmation_service, which never lets that request auto-approve).
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from contextvars import ContextVar
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import parse_qsl, urlsplit

logger = logging.getLogger(__name__)

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH"})
EVENT = "created_record"
MAX_IDS = 5
_ID_KEY = re.compile(r"^(id|_id|uuid|guid)$|(Id|_id|ID)$")

# Set per session by the orchestrator: (run_id, identity default). Browser
# event callbacks run outside our task context, so they get the run id passed
# in explicitly instead.
current_write_run: ContextVar[Optional[str]] = ContextVar("current_write_run", default=None)


def value_free_url(url: str) -> str:
    """origin + path + query names (no values): what was written, not with what."""
    parts = urlsplit(str(url or ""))
    if not parts.netloc:
        return str(url or "")[:300]
    names = sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)})[:12]
    query = ("?" + "&".join(f"{n}=…" for n in names)) if names else ""
    return f"{parts.scheme}://{parts.netloc}{parts.path or '/'}{query}"[:300]


def created_ids(body: Any, headers: Optional[Dict[str, Any]] = None) -> List[str]:
    """Ids a write response hands back: Location, or id-like JSON fields."""
    ids: List[str] = []
    location = ""
    for key, value in (headers or {}).items():
        if str(key).lower() == "location":
            location = str(value)
    if location:
        ids.append("location:" + (urlsplit(location).path or location)[:120])
    data = body
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", "replace")
    if isinstance(body, str):
        text = body.strip()
        if text[:1] in "{[" and len(text) <= 512 * 1024:
            try:
                data = json.loads(text)
            except ValueError:
                data = None
        else:
            data = None
    candidates: Iterable[Any] = ()
    if isinstance(data, dict):
        inner = data.get("data")
        candidates = [data, *(inner if isinstance(inner, list) else [inner])]
    elif isinstance(data, list):
        candidates = data[:3]
    for item in candidates:
        if not isinstance(item, dict):
            continue
        for key, value in item.items():
            if (_ID_KEY.search(str(key)) and isinstance(value, (str, int))
                    and not isinstance(value, bool) and len(str(value)) <= 80):
                ids.append(f"{key}={value}")
            if len(ids) >= MAX_IDS:
                return ids
    return ids[:MAX_IDS]


def record_write(method: str, url: str, status: int, *, headers: Optional[Dict[str, Any]] = None,
                 body: Any = None, source: str = "", evidence_id: str = "",
                 run_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Write one created/changed record to the run ledger. Never raises."""
    method = str(method or "").upper()
    try:
        status = int(status or 0)
    except (TypeError, ValueError):
        status = 0
    if method not in WRITE_METHODS or not (200 <= status < 400):
        return None
    run = run_id if run_id is not None else current_write_run.get()
    if run is None:
        from app.services.agent.action_ledger import active_run_id

        run = active_run_id.get()
    shape = value_free_url(url)
    ids = created_ids(body, headers)
    row = {"method": method, "url": shape, "status": status, "ids": ids,
           "source": source or "http", "evidence_id": evidence_id}
    detail = f"{method} {urlsplit(shape).path or '/'} -> {status}" + (
        f"; ids: {', '.join(ids)}" if ids else "")
    try:
        from app.services.agent.action_ledger import append_action

        append_action(run, f"write-{uuid.uuid4().hex[:16]}", EVENT, (source or "http")[:128],
                      target=shape, phase="exploitation", detail=detail,
                      evidence_ids=[evidence_id] if evidence_id else [])
    except Exception:
        logger.debug("created-record ledger write failed", exc_info=True)
    return row


def record_exchanges(exchanges: Iterable[Dict[str, Any]], *, source: str) -> int:
    """Record the writes in probe-egress exchanges (request/response dicts)."""
    count = 0
    for exchange in exchanges or []:
        if not isinstance(exchange, dict):
            continue
        request = exchange.get("request") or {}
        response = exchange.get("response") or {}
        if record_write(request.get("method", ""), request.get("url", ""), response.get("status"),
                        headers=response.get("headers"), body=response.get("body"),
                        source=source, evidence_id=str(exchange.get("evidence_id") or "")):
            count += 1
    return count


def list_created_records(session_id: str, organization_id: int) -> List[Dict[str, Any]]:
    """Every created record across the session's runs, oldest first."""
    from app.db.database import SessionLocal
    from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger

    with SessionLocal() as db:
        run_ids = [r.id for r in db.query(AgentRunLedger).filter(
            AgentRunLedger.session_id == session_id,
            AgentRunLedger.organization_id == int(organization_id)).all()]
        if not run_ids:
            return []
        rows = db.query(AgentActionReceipt).filter(
            AgentActionReceipt.run_id.in_(run_ids),
            AgentActionReceipt.event == EVENT,
        ).order_by(AgentActionReceipt.created_at, AgentActionReceipt.id).all()
        return [{"at": row.created_at.isoformat() + "Z", "source": row.tool_name,
                 "target": row.target, "detail": row.detail,
                 "evidence_ids": list(row.evidence_ids or [])} for row in rows]


async def ensure_delete_approved(manager: Any, url: str, *, reason: str = "") -> bool:
    """Ask a person, inline, to approve one DELETE the agent's HTTP path is about to send.

    Used where a request can wait for the answer (the agent's HTTP exchanges,
    which carry the authorization-proof workflows, replays and mutations).
    The same operator confirmation prompt as tool approvals, but never
    auto-approved: no policy, autonomous mode or AI reviewer can grant it.
    Approved paths are remembered for the session. Returns False on a
    decline, an expiry, or when no confirmation channel is available.
    """
    path = urlsplit(str(url or "")).path or "/"
    if path in approved_deletes(manager):
        return True
    try:
        from app.services.agent.confirmation_service import (
            DELETE_APPROVAL_TOOL, get_store, wait_for_decision,
        )
        from app.services.agent.tools import current_organization_id, current_session_id

        store = get_store()
        pending = store.create(
            tool_name=DELETE_APPROVAL_TOOL,
            tool_args={"url": value_free_url(url), "method": "DELETE",
                       "reason": (reason or "The agent's next request deletes this resource")[:300]},
            organization_id=current_organization_id.get(),
            session_id=current_session_id.get(),
            timeout_seconds=300,
        )
        try:
            from app.services.agent.orchestrator import _status_callback_var

            callback = _status_callback_var.get(None)
            if callback:
                await callback({
                    "type": "pending_confirmation", "token": pending.token,
                    "tool_name": DELETE_APPROVAL_TOOL,
                    "tool_args": {"url": value_free_url(url), "method": "DELETE"},
                    "expires_at": pending.created_at + pending.timeout_seconds,
                    "message": f"The agent wants to DELETE {path}. Approve to allow this path.",
                })
        except Exception:
            logger.debug("could not announce delete approval", exc_info=True)
        approved = await wait_for_decision(pending.token)
    except Exception:
        logger.warning("delete approval could not be requested; refusing DELETE %s", path)
        return False
    if approved:
        manager._approved_delete_paths = set(getattr(manager, "_approved_delete_paths", None)
                                             or set()) | {path}
    return bool(approved)


def approved_deletes(manager: Any) -> set:
    """Exact paths a person approved for DELETE this session (plus operator cleanup paths)."""
    return set(getattr(manager, "_approved_delete_paths", None) or set()) | (
        set(getattr(manager, "_scoped_stored_xss_cleanup_paths", None) or set())
        | set(getattr(manager, "_scoped_race_cleanup_paths", None) or set())
        | set(getattr(manager, "_scoped_csrf_cleanup_paths", None) or set()))


def scoped_writes_open(manager: Any) -> bool:
    """A scope policy is applied and it opens writes (not merely an unscoped run)."""
    return (bool(getattr(manager, "_scoped_policy_applied", False))
            and bool(getattr(manager, "_scoped_allow_writes", False)))


def replay_approved(manager: Any, path: str) -> bool:
    """May an observed POST body on ``path`` be replayed with test values?

    With a scoped policy that opens writes (allow_writes) every in-scope path
    may be; otherwise only the operator's body_replay_paths. Writes are
    recorded either way.
    """
    return scoped_writes_open(manager) or str(path or "") in set(
        getattr(manager, "_scoped_body_replay_paths", None) or ())


def allow_writes(manager: Any) -> bool:
    """Writes other than DELETE are open: unscoped runs, or a policy with allow_writes."""
    return (not getattr(manager, "_scoped_policy_applied", False)
            or bool(getattr(manager, "_scoped_allow_writes", False)))
