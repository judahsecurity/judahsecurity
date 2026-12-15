"""Sandbox hardening API (docs/parity/p12-sandbox.md).

* ``GET  /agent/sessions/{id}/egress``: effective allowlist, recent egress
  denials, counts by host, in-flight sandbox jobs (viewer).
* ``GET  /agent/emergency-stop``: the organization's emergency-stop state (viewer;
  the UI shows a banner while engaged).
* ``POST /agent/emergency-stop``: engage: stop every running session and
  in-flight sandbox job of the organization, refuse new ones (admin, audited).
* ``POST /agent/emergency-stop/clear``: clear it (admin, audited).
* ``GET  /admin/sandbox/health``: probe mode, runner backend, isolation
  self-test result (platform superuser: deployment-wide state).
* ``POST /admin/sandbox/selftest``: rerun the isolation self-test (superuser).
* ``GET  /admin/sandbox/egress-guard``: approved scope as a firewall allowlist
  (json | nft | ipset) for a host-level egress guard; nothing is applied (admin).
* ``/admin/sandbox/mcp-profiles``: task-scoped stdio MCP container profiles (admin).
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_current_superuser, get_db, require_admin, require_viewer
from app.models.sandbox_control import McpContainerProfile
from app.models.user import User
from app.services.agent import egress_ledger, kill_switch, sandbox_jobs, sandbox_selftest

router = APIRouter(tags=["sandbox-control"])


class EmergencyStopPayload(BaseModel):
    reason: str = Field(default="", max_length=2000)


class McpProfilePayload(BaseModel):
    name: str
    image: str
    command: List[str] = Field(default_factory=list)
    memory_mb: int = 256
    enabled: bool = True
    allowed_specialists: List[str] = Field(default_factory=list)


def _actor(user: User) -> str:
    return user.email or user.username or f"user:{user.id}"


def _org(user: User, organization_id: Optional[int] = None) -> int:
    if organization_id is not None and getattr(user, "is_superuser", False):
        return int(organization_id)
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _session_org(db: Session, user: User, session_id: str) -> int:
    from app.api.routes.agent import _require_session_org

    return _require_session_org(db, user, session_id)


def _audit(action: str, user: User, org: int, target: str, detail: Optional[dict] = None,
           request: Any = None) -> None:
    from app.services.platform_audit import record

    record(action, user=user, organization_id=org, target=target, detail=detail or {},
           request=request)


# --- egress card -------------------------------------------------------------

@router.get("/agent/sessions/{session_id}/egress")
def session_egress(session_id: str, current_user: User = Depends(require_viewer),
                   db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _session_org(db, current_user, session_id)
    ledger_org = egress_ledger.organization_of(session_id)
    if ledger_org is None and not sandbox_jobs.jobs(session_id=session_id):
        # G1: the run (and its ledger) may live in another process.
        shared = egress_ledger.shared_view(session_id)
        if shared is not None:
            shared_org = shared.get("organization_id")
            if shared_org is not None and shared_org != org and not getattr(current_user, "is_superuser", False):
                raise HTTPException(status_code=404, detail="Conversation not found")
            return shared
    if ledger_org is not None and ledger_org != org and not getattr(current_user, "is_superuser", False):
        raise HTTPException(status_code=404, detail="Conversation not found")
    snap = egress_ledger.snapshot(session_id)
    snap["inflight_sandbox_jobs"] = [
        {"job_id": j["job_id"], "started_at": j["started_at"]}
        for j in sandbox_jobs.jobs(session_id=session_id)]
    snap["agent_note_preview"] = egress_ledger.agent_note(session_id, mark=False)
    return snap


# --- emergency stop ----------------------------------------------------------

@router.get("/agent/emergency-stop")
async def emergency_stop_status(organization_id: Optional[int] = Query(None),
                                current_user: User = Depends(require_viewer)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    return await asyncio.to_thread(kill_switch.status, org)


@router.post("/agent/emergency-stop")
async def engage_emergency_stop(payload: EmergencyStopPayload, request: Request,
                                organization_id: Optional[int] = Query(None),
                                current_user: User = Depends(require_admin)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    return await kill_switch.engage(org, actor=_actor(current_user), reason=payload.reason.strip(),
                                    user=current_user, request=request)


@router.post("/agent/emergency-stop/clear")
async def clear_emergency_stop(request: Request, organization_id: Optional[int] = Query(None),
                               current_user: User = Depends(require_admin)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    return await kill_switch.clear(org, actor=_actor(current_user), user=current_user, request=request)


# --- isolation self-test / health -------------------------------------------

async def _runner_status() -> Dict[str, Any]:
    import httpx

    from app.core.config import settings

    url = str(getattr(settings, "AGENT_PROBE_RUNNER_URL", "") or "").rstrip("/")
    token = str(getattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "") or "")
    if not url or not token:
        return {"reachable": False, "error": "not configured"}
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=8) as client:
            response = await client.get(f"{url}/status", headers={"Authorization": f"Bearer {token}"})
        if response.status_code == 404:
            return {"reachable": True, "detail": "probe-egress image predates /status"}
        data = response.json() if response.status_code == 200 else {}
        return {"reachable": response.status_code == 200, **(data if isinstance(data, dict) else {})}
    except Exception as exc:
        return {"reachable": False, "error": type(exc).__name__}


@router.get("/admin/sandbox/health")
async def sandbox_health(current_user: User = Depends(get_current_superuser)) -> Dict[str, Any]:
    """Deployment-wide runner and isolation state: platform superusers only."""
    from app.core.config import settings
    from app.services.agent.custom_probe import custom_probe_mode

    mode = custom_probe_mode()
    selftest = sandbox_selftest.last_result()
    return {
        "probe_mode": mode,
        "sandbox_shell": bool(getattr(settings, "AGENT_SANDBOX_SHELL", False)),
        "sandbox_browser": bool(getattr(settings, "AGENT_SANDBOX_BROWSER", False)),
        "require_selftest": bool(getattr(settings, "AGENT_SANDBOX_REQUIRE_SELFTEST", False)),
        "selftest": selftest,
        "sandbox_tools_refused": bool(sandbox_selftest.sandbox_refusal()),
        "runner": await _runner_status() if mode == "isolated" else {"reachable": False,
                                                                      "error": f"probe mode {mode}"},
        "inflight_sandbox_jobs": len(sandbox_jobs.jobs()),
        "mcp_containers": bool(getattr(settings, "AGENT_MCP_CONTAINERS", False)),
    }


@router.post("/admin/sandbox/selftest")
async def rerun_selftest(request: Request,
                         current_user: User = Depends(get_current_superuser)) -> Dict[str, Any]:
    result = await sandbox_selftest.run_selftest(trigger=f"admin:{_actor(current_user)}")
    _audit("sandbox.selftest", current_user, current_user.organization_id, "sandbox",
           {"status": result["status"], "failures": result.get("failures", [])[:10]}, request)
    return result


# --- egress-guard export -----------------------------------------------------

@router.get("/admin/sandbox/egress-guard")
async def egress_guard_export(
    session_id: Optional[str] = Query(None),
    format: str = Query("json", pattern="^(json|nft|nft-sets|ipset)$"),
    source_cidr: str = Query("172.30.250.0/24"),
    mode: str = Query("enforce", pattern="^(enforce|log)$"),
    extra_hosts: str = Query("", max_length=4000),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    from app.core.config import settings
    from app.services.agent import egress_guard_export as guard

    org = _session_org(db, current_user, session_id) if session_id else _org(current_user)
    hosts = guard.collect_scope(org, session_id, [h for h in extra_hosts.split(",") if h.strip()])
    try:
        guard._cidr(source_cidr)
    except ValueError:
        raise HTTPException(status_code=422, detail="source_cidr is not a network") from None
    allow_private = bool(getattr(settings, "AGENT_EGRESS_GUARD_ALLOW_PRIVATE", False))
    allowlist = await asyncio.to_thread(guard.resolve, hosts, allow_private=allow_private)
    _audit("sandbox.egress_guard.export", current_user, org, session_id or f"organization:{org}",
           {"format": format, "hosts": len(allowlist["hosts"])})
    return _guard_response(guard, allowlist, hosts, format, source_cidr, mode,
                           {"session_id": session_id, "organization_id": org})


def _guard_response(guard: Any, allowlist: Dict[str, Any], hosts: List[str], format: str,
                    source_cidr: str, mode: str, extra: Dict[str, Any]):
    key = guard.scope_key(hosts)
    headers = {"X-Prowl-Scope-Key": key, "X-Prowl-Scope-Hash": allowlist.get("scope_hash", "")}
    if format == "nft":
        return PlainTextResponse(guard.nft_script(allowlist, source_cidr=source_cidr, mode=mode), headers=headers)
    if format == "nft-sets":
        return PlainTextResponse(guard.nft_sets_script(allowlist, key=key), headers=headers)
    if format == "ipset":
        return PlainTextResponse(guard.ipset_script(allowlist, source_cidr=source_cidr, mode=mode), headers=headers)
    return {**allowlist, "scope": hosts, "scope_key": key, **extra}


_feed_last_hash: Dict[str, str] = {}


@router.get("/admin/sandbox/egress-guard/feed")
async def egress_guard_feed(
    request: Request,
    format: str = Query("nft-sets", pattern="^(json|nft|nft-sets)$"),
    source_cidr: str = Query("172.30.250.0/24"),
    mode: str = Query("enforce", pattern="^(enforce|log)$"),
    extra_hosts: str = Query("", max_length=4000),
    wait_scope: str = Query("", max_length=64),
    timeout: float = Query(0, ge=0, le=55),
):
    """f1: the egress-guard sidecar's refresh feed (no user session).

    ``Authorization: Bearer <AGENT_EGRESS_GUARD_FEED_TOKEN>``. Scope = every
    live session of every organization plus ``extra_hosts``. With
    ``wait_scope=<scope key>`` and ``timeout``, the answer waits (long poll)
    until the host list differs from that key or the timeout passes; the
    sidecar then swaps its sets, so a scope change reaches the host firewall
    within about a second and DNS changes within one timeout.
    """
    import hmac

    from app.core.config import settings
    from app.services.agent import egress_guard_export as guard

    secret = str(getattr(settings, "AGENT_EGRESS_GUARD_FEED_TOKEN", "") or "")
    if len(secret) < 24:
        raise HTTPException(status_code=404, detail="egress-guard feed is not enabled")
    supplied = request.headers.get("authorization", "")
    if not hmac.compare_digest(supplied.encode(), f"Bearer {secret}".encode()):
        raise HTTPException(status_code=401, detail="bad feed token")
    try:
        guard._cidr(source_cidr)
    except ValueError:
        raise HTTPException(status_code=422, detail="source_cidr is not a network") from None
    extras = [h for h in extra_hosts.split(",") if h.strip()]
    hosts = guard.collect_scope_all(extras)
    if wait_scope and timeout:
        deadline = asyncio.get_running_loop().time() + timeout
        while guard.scope_key(hosts) == wait_scope and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(1.0)
            hosts = guard.collect_scope_all(extras)
    allow_private = bool(getattr(settings, "AGENT_EGRESS_GUARD_ALLOW_PRIVATE", False))
    allowlist = await asyncio.to_thread(guard.resolve, hosts, allow_private=allow_private)
    # Audit when what the guard enforces changes, not on every poll.
    if _feed_last_hash.get(source_cidr) != allowlist["scope_hash"]:
        _feed_last_hash[source_cidr] = allowlist["scope_hash"]
        from app.services.platform_audit import record

        await asyncio.to_thread(
            record, "sandbox.egress_guard.feed", user=None, organization_id=None, target=source_cidr,
            detail={"hosts": len(allowlist["hosts"]), "scope_hash": allowlist["scope_hash"]},
            actor="egress-guard-feed", request=request)
    return _guard_response(guard, allowlist, hosts, format, source_cidr, mode, {"organization_id": None})


# --- MCP container profiles --------------------------------------------------

def _profile_out(row: McpContainerProfile) -> Dict[str, Any]:
    return {"id": row.id, "name": row.name, "server_name": "ctr-" + row.name, "image": row.image,
            "command": list(row.command or []), "memory_mb": row.memory_mb,
            "enabled": bool(row.enabled), "allowed_specialists": list(row.allowed_specialists or []),
            "created_by": row.created_by or ""}


def _apply_profile(db: Session, org: int, row: McpContainerProfile, body: McpProfilePayload) -> None:
    from app.services.agent.mcp_containers import ProfileError, validate

    try:
        clean = validate(body.name, body.image, body.command, body.memory_mb, body.allowed_specialists)
    except ProfileError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    clash = db.query(McpContainerProfile.id).filter(
        McpContainerProfile.organization_id == org, McpContainerProfile.name == clean["name"],
        McpContainerProfile.id != (row.id or 0)).first()
    if clash:
        raise HTTPException(status_code=409, detail=f"A profile named '{clean['name']}' already exists")
    for key, value in clean.items():
        setattr(row, key, value)
    row.enabled = bool(body.enabled)
    row.updated_at = datetime.utcnow()


@router.get("/admin/sandbox/mcp-profile-templates")
def list_mcp_profile_templates(current_user: User = Depends(require_admin)):
    """n7 (P52): profiles an admin can create from (image built by the operator)."""
    from app.services.agent.mcp_containers import TEMPLATES

    return {"templates": [dict(v) for v in TEMPLATES.values()]}


@router.get("/admin/sandbox/mcp-profiles")
def list_mcp_profiles(current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    org = _org(current_user)
    rows = (db.query(McpContainerProfile).filter(McpContainerProfile.organization_id == org)
            .order_by(McpContainerProfile.name).all())
    return {"profiles": [_profile_out(r) for r in rows]}


@router.post("/admin/sandbox/mcp-profiles", status_code=201)
def create_mcp_profile(body: McpProfilePayload, current_user: User = Depends(require_admin),
                       db: Session = Depends(get_db)):
    org = _org(current_user)
    row = McpContainerProfile(organization_id=org, created_by=_actor(current_user),
                              created_at=datetime.utcnow())
    _apply_profile(db, org, row, body)
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit("sandbox.mcp_profile.create", current_user, org, f"mcp_profile:{row.id}",
           {"name": row.name, "image": row.image})
    return _profile_out(row)


def _get_profile(db: Session, org: int, profile_id: int) -> McpContainerProfile:
    row = db.query(McpContainerProfile).filter(McpContainerProfile.id == profile_id,
                                               McpContainerProfile.organization_id == org).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Profile not found")
    return row


@router.put("/admin/sandbox/mcp-profiles/{profile_id}")
def update_mcp_profile(profile_id: int, body: McpProfilePayload,
                       current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    org = _org(current_user)
    row = _get_profile(db, org, profile_id)
    _apply_profile(db, org, row, body)
    db.commit()
    db.refresh(row)
    _audit("sandbox.mcp_profile.update", current_user, org, f"mcp_profile:{row.id}",
           {"name": row.name, "image": row.image, "enabled": row.enabled})
    return _profile_out(row)


@router.delete("/admin/sandbox/mcp-profiles/{profile_id}", status_code=204)
def delete_mcp_profile(profile_id: int, current_user: User = Depends(require_admin),
                       db: Session = Depends(get_db)):
    org = _org(current_user)
    row = _get_profile(db, org, profile_id)
    db.delete(row)
    db.commit()
    _audit("sandbox.mcp_profile.delete", current_user, org, f"mcp_profile:{profile_id}", {})
