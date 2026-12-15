"""Traffic shaping and network controls (parity P11).

All routes are under ``/api/v1/agent`` and scoped to the caller's organization.

* Rewrite rules (T9): ``GET/POST /traffic-rules``, ``PUT/DELETE /traffic-rules/{id}``,
  ``POST /traffic-rules/test`` (analyst; writes audited).
* Signing hooks (T10): ``GET/POST /signing-hooks``, ``GET/PUT/DELETE
  /signing-hooks/{id}``, ``POST /signing-hooks/{id}/rollback``,
  ``POST /signing-hooks/preview`` (dry run; analyst).
  f8: the rule test and the hook preview say (``sandbox``) whether the
  sandbox egress relay applies the rule or hook to sandboxed tools' traffic.
* Settings (T15, T46, P43, P49): ``GET/PUT /traffic-settings`` (admin to change).
* Proxy pool (P49): ``GET/POST /proxies``, ``PUT/DELETE /proxies/{id}``,
  ``POST /proxies/{id}/check`` (admin).
* Web search (P43): ``POST /web-search/test`` (admin).
* Scope requests (T34): ``GET /scope-requests``, ``POST /scope-requests/{id}/decide``
  (analyst).
* Noise status (T48): ``GET /sessions/{sid}/noise`` (viewer).
* CA download (T1): ``GET /network/ca-sources``, ``GET /network/ca.pem`` (admin).
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_analyst, require_viewer
from app.models.agent_traffic_shaping import (
    AgentRewriteRule, AgentScopeRequest, AgentSigningHook, AgentSigningHookVersion,
    AgentUpstreamProxy,
)
from app.models.user import User
from app.services import platform_audit
from app.services.agent import scope_requests
from app.services.agent import traffic_shaping_store as store
from app.services.agent.rewrite_rules import CompiledRule, Message, apply_rules, validate_rule
from app.services.agent.signing_hooks import SigningError, run_steps, validate_spec

router = APIRouter(prefix="/agent", tags=["Agent traffic shaping"])

_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")


def _org(user: User) -> int:
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _actor(user: User) -> str:
    return user.email or getattr(user, "username", "") or ""


def _audit(user: User, action: str, target: str = "", detail: Optional[dict] = None,
           outcome: str = "success") -> None:
    platform_audit.record(action, user=user, organization_id=user.organization_id,
                          target=target, outcome=outcome, detail=detail or {})


def _check_session(db: Session, user: User, session_id: Optional[str]) -> Optional[str]:
    if not session_id:
        return None
    from app.api.routes.agent import _require_session_org

    _require_session_org(db, user, session_id)
    return session_id


class SampleRequest(BaseModel):
    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    status: Optional[int] = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body: str = ""


def _sample(sample: SampleRequest, *, response: bool = False) -> Message:
    if response:
        return Message(sample.method.upper(), sample.url, list(sample.response_headers.items()),
                       sample.response_body.encode(), sample.status or 200)
    return Message(sample.method.upper(), sample.url, list(sample.headers.items()),
                   sample.body.encode())


def _message_out(message: Message) -> dict:
    return {"method": message.method, "url": message.url,
            "headers": [[k, v] for k, v in message.headers],
            "body": (message.body or b"").decode("utf-8", "replace")[:65536],
            "status": message.status}


# ---------------------------------------------------------------------------
# Rewrite rules
# ---------------------------------------------------------------------------


@router.get("/traffic-rules")
def list_rules(session_id: Optional[str] = Query(None, max_length=64),
               current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    org = _org(current_user)
    query = db.query(AgentRewriteRule).filter(AgentRewriteRule.organization_id == org)
    if session_id:
        query = query.filter(AgentRewriteRule.session_id == session_id)
    rows = query.order_by(AgentRewriteRule.priority, AgentRewriteRule.id).all()
    return {"rules": [store.rule_dict(r) for r in rows]}


def _rule_row(db: Session, org: int, rule_id: int) -> AgentRewriteRule:
    row = db.get(AgentRewriteRule, rule_id)
    if row is None or row.organization_id != org:
        raise HTTPException(status_code=404, detail="Rule not found")
    return row


@router.post("/traffic-rules", status_code=201)
def create_rule(payload: dict[str, Any], current_user: User = Depends(require_analyst),
                db: Session = Depends(get_db)):
    org = _org(current_user)
    _check_session(db, current_user, payload.get("session_id"))
    try:
        row = store.save_rule(db, org, payload, by=_actor(current_user))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    _audit(current_user, "agent.traffic_rule.create", str(row.id), store.rule_dict(row))
    return store.rule_dict(row)


@router.put("/traffic-rules/{rule_id}")
def update_rule(rule_id: int, payload: dict[str, Any],
                current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org = _org(current_user)
    row = _rule_row(db, org, rule_id)
    try:
        row = store.save_rule(db, org, payload, by=_actor(current_user), row=row)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    _audit(current_user, "agent.traffic_rule.update", str(row.id), store.rule_dict(row))
    return store.rule_dict(row)


@router.delete("/traffic-rules/{rule_id}", status_code=204)
def delete_rule(rule_id: int, current_user: User = Depends(require_analyst),
                db: Session = Depends(get_db)):
    org = _org(current_user)
    row = _rule_row(db, org, rule_id)
    detail = store.rule_dict(row)
    db.delete(row)
    db.commit()
    store.invalidate(org)
    _audit(current_user, "agent.traffic_rule.delete", str(rule_id), detail)
    return Response(status_code=204)


class RuleTest(BaseModel):
    rule: dict[str, Any]
    sample: SampleRequest


@router.post("/traffic-rules/test")
def test_rule(payload: RuleTest, current_user: User = Depends(require_analyst)):
    """Apply one (unsaved) rule to a sample request or response.

    Analyst, like saving a rule: the draft's regexes run on the server
    (bounded by ``safe_regex``), so viewers do not get to submit them."""
    try:
        clean = validate_rule({**payload.rule, "enabled": True})
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    rule = CompiledRule.from_dict("draft", clean)
    message = _sample(payload.sample, response=clean["phase"] == "response")
    trace: list = []
    shaped, applied = apply_rules([rule], message, clean["phase"], trace=trace)
    from app.services.agent.traffic_shaping import sandbox_rule_reach

    # f8: whether the sandbox egress relay would apply this rule as well.
    return {"matched": rule.matches(message), "applied": bool(applied),
            "before": _message_out(message), "after": _message_out(shaped), "trace": trace,
            "sandbox": sandbox_rule_reach(clean)}


# ---------------------------------------------------------------------------
# Signing hooks
# ---------------------------------------------------------------------------


def _hook_row(db: Session, org: int, hook_id: int) -> AgentSigningHook:
    row = db.get(AgentSigningHook, hook_id)
    if row is None or row.organization_id != org:
        raise HTTPException(status_code=404, detail="Signing hook not found")
    return row


def _hook_audit_detail(hook: dict) -> dict:
    return {k: hook.get(k) for k in ("name", "enabled", "fail_mode", "current_version", "match",
                                     "session_id")} | {"secret_names": sorted(hook.get("secrets") or {})}


@router.get("/signing-hooks")
def list_hooks(current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    org = _org(current_user)
    rows = (db.query(AgentSigningHook).filter(AgentSigningHook.organization_id == org)
            .order_by(AgentSigningHook.priority, AgentSigningHook.id).all())
    return {"hooks": [store.hook_dict(db, r) for r in rows]}


@router.get("/signing-hooks/{hook_id}")
def get_hook(hook_id: int, current_user: User = Depends(require_viewer),
             db: Session = Depends(get_db)):
    return store.hook_dict(db, _hook_row(db, _org(current_user), hook_id), with_versions=True)


@router.post("/signing-hooks", status_code=201)
def create_hook(payload: dict[str, Any], current_user: User = Depends(require_analyst),
                db: Session = Depends(get_db)):
    org = _org(current_user)
    _check_session(db, current_user, payload.get("session_id"))
    try:
        row = store.save_hook(db, org, payload, by=_actor(current_user))
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc))
    out = store.hook_dict(db, row, with_versions=True)
    _audit(current_user, "agent.signing_hook.create", str(row.id), _hook_audit_detail(out))
    return out


@router.put("/signing-hooks/{hook_id}")
def update_hook(hook_id: int, payload: dict[str, Any],
                current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org = _org(current_user)
    row = _hook_row(db, org, hook_id)
    try:
        row = store.save_hook(db, org, payload, by=_actor(current_user), row=row)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc))
    out = store.hook_dict(db, row, with_versions=True)
    _audit(current_user, "agent.signing_hook.update", str(row.id), _hook_audit_detail(out))
    return out


class RollbackPayload(BaseModel):
    version: int = Field(ge=1)


@router.post("/signing-hooks/{hook_id}/rollback")
def rollback_hook(hook_id: int, payload: RollbackPayload,
                  current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    row = _hook_row(db, _org(current_user), hook_id)
    try:
        row = store.rollback_hook(db, row, payload.version, by=_actor(current_user))
    except LookupError:
        raise HTTPException(status_code=404, detail="Version not found")
    out = store.hook_dict(db, row, with_versions=True)
    _audit(current_user, "agent.signing_hook.rollback", str(row.id),
           {"to_version": payload.version, "new_version": row.current_version})
    return out


@router.delete("/signing-hooks/{hook_id}", status_code=204)
def delete_hook(hook_id: int, current_user: User = Depends(require_analyst),
                db: Session = Depends(get_db)):
    org = _org(current_user)
    row = _hook_row(db, org, hook_id)
    db.query(AgentSigningHookVersion).filter(AgentSigningHookVersion.hook_id == row.id).delete()
    db.delete(row)
    db.commit()
    store.invalidate(org)
    _audit(current_user, "agent.signing_hook.delete", str(hook_id), {})
    return Response(status_code=204)


class HookPreview(BaseModel):
    spec: Optional[dict[str, Any]] = None
    secrets: dict[str, str] = Field(default_factory=dict)
    hook_id: Optional[int] = None
    version: Optional[int] = None
    sample: SampleRequest
    now: Optional[float] = None
    nonce_hex: Optional[str] = Field(None, max_length=128)


@router.post("/signing-hooks/preview")
def preview_hook(payload: HookPreview, current_user: User = Depends(require_analyst),
                 db: Session = Depends(get_db)):
    """Dry run: sign a sample request without sending it. With ``hook_id`` the
    stored secrets are used for any secret sent masked or empty. Secret
    values never appear in the result."""
    from app.services.secret_box import decrypt_json

    org = _org(current_user)
    stored: dict = {}
    spec = payload.spec
    if payload.hook_id is not None:
        row = _hook_row(db, org, payload.hook_id)
        number = payload.version or row.current_version
        version = (db.query(AgentSigningHookVersion)
                   .filter(AgentSigningHookVersion.hook_id == row.id,
                           AgentSigningHookVersion.version == number).first())
        if version is None:
            raise HTTPException(status_code=404, detail="Version not found")
        stored = decrypt_json(version.secrets_encrypted or "")
        spec = spec or version.spec
    try:
        secrets = store.resolve_secrets(payload.secrets or {k: "" for k in stored}, stored)
        clean = validate_spec(spec, set(secrets))
        kwargs: dict = {}
        if payload.now is not None:
            kwargs["now"] = payload.now
        if payload.nonce_hex:
            fixed = bytes.fromhex(payload.nonce_hex)
            kwargs["nonce_source"] = lambda n: (fixed * (n // max(1, len(fixed)) + 1))[:n]
        signed, trace = run_steps(clean, secrets, _sample(payload.sample), **kwargs)
    except (ValueError, SigningError) as exc:
        return {"ok": False, "error": str(exc)}
    for value in secrets.values():  # belt and braces: never echo a secret
        if value and len(value) >= 4:
            trace = _scrub(trace, value)
    from app.services.agent.traffic_shaping import sandbox_hook_reach

    return {"ok": True, "request": _message_out(signed), "trace": trace,
            "sandbox": sandbox_hook_reach()}


def _scrub(value: Any, secret: str) -> Any:
    if isinstance(value, str):
        return value.replace(secret, "[secret]")
    if isinstance(value, list):
        return [_scrub(v, secret) for v in value]
    if isinstance(value, dict):
        return {k: _scrub(v, secret) for k, v in value.items()}
    return value


# ---------------------------------------------------------------------------
# Organization traffic settings, proxy pool, web search
# ---------------------------------------------------------------------------


@router.get("/traffic-settings")
def get_settings(current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    return store.settings_dict(db, _org(current_user))


@router.put("/traffic-settings")
def put_settings(payload: dict[str, Any], current_user: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    org = _org(current_user)
    before = store.settings_dict(db, org).get("egress_profile") if "egress_profile" in payload else None
    try:
        out = store.save_settings(db, org, payload, by=_actor(current_user))
    except (ValueError, TypeError) as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc))
    if "egress_profile" in payload and before != out.get("egress_profile"):
        _audit(current_user, "agent.egress_profile.change", str(org),
               {"from": before or None, "to": out.get("egress_profile") or None,
                "effective": out.get("effective_egress_profile")})
    detail = {k: v for k, v in payload.items() if k != "search_keys"}
    if isinstance(payload.get("search_keys"), dict):
        detail["search_keys_changed"] = sorted(payload["search_keys"])
    _audit(current_user, "agent.traffic_settings.update", str(org), detail)
    return out


@router.get("/proxies")
def list_proxies(current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    org = _org(current_user)
    rows = db.query(AgentUpstreamProxy).filter(AgentUpstreamProxy.organization_id == org) \
        .order_by(AgentUpstreamProxy.id).all()
    return {"proxies": [store.proxy_dict(r) for r in rows]}


def _proxy_row(db: Session, org: int, proxy_id: int) -> AgentUpstreamProxy:
    row = db.get(AgentUpstreamProxy, proxy_id)
    if row is None or row.organization_id != org:
        raise HTTPException(status_code=404, detail="Proxy not found")
    return row


@router.post("/proxies", status_code=201)
def create_proxy(payload: dict[str, Any], current_user: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    org = _org(current_user)
    if db.query(AgentUpstreamProxy).filter(AgentUpstreamProxy.organization_id == org).count() >= 50:
        raise HTTPException(status_code=422, detail="at most 50 proxies")
    try:
        row = store.save_proxy(db, org, payload)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc))
    _audit(current_user, "agent.proxy.create", str(row.id), store.proxy_dict(row))
    return store.proxy_dict(row)


@router.put("/proxies/{proxy_id}")
def update_proxy(proxy_id: int, payload: dict[str, Any],
                 current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    org = _org(current_user)
    try:
        row = store.save_proxy(db, org, payload, row=_proxy_row(db, org, proxy_id))
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc))
    _audit(current_user, "agent.proxy.update", str(row.id), store.proxy_dict(row))
    return store.proxy_dict(row)


@router.delete("/proxies/{proxy_id}", status_code=204)
def delete_proxy(proxy_id: int, current_user: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    from app.models.agent_traffic_shaping import AgentTrafficSettings

    org = _org(current_user)
    row = _proxy_row(db, org, proxy_id)
    settings_row = db.get(AgentTrafficSettings, org)
    if settings_row is not None:
        if settings_row.assessment_proxy_id == row.id:
            settings_row.assessment_proxy_id = None
        if settings_row.llm_proxy_id == row.id:
            settings_row.llm_proxy_id = None
        if settings_row.llm_egress_proxy_id == row.id:
            settings_row.llm_egress_proxy_id = None
    db.delete(row)
    db.commit()
    store.invalidate(org)
    _audit(current_user, "agent.proxy.delete", str(proxy_id), {})
    return Response(status_code=204)


async def check_proxy(url: str, pinner: Any = None) -> dict:
    """Fetch the health URL through the proxy; never raises.

    With ``pinner`` (:func:`proxy_pinner`) the connection to the proxy goes to
    the address the host check judged (g2 connect-time pinning)."""
    import inspect

    import httpx

    from app.core.config import settings

    target = str(getattr(settings, "AGENT_PROXY_HEALTH_URL", "") or "https://www.google.com/generate_204")
    argument = "proxy" if "proxy" in inspect.signature(httpx.AsyncClient).parameters else "proxies"
    started = time.monotonic()
    try:
        if pinner is not None:
            from app.services.pinned_transport import pinned_client

            client = pinned_client(pinner, asynchronous=True, proxy=url, pin_proxy=True,
                                   trust_env=False, timeout=10.0)
        else:
            client = httpx.AsyncClient(timeout=10.0, trust_env=False, **{argument: url})
        async with client:
            response = await client.get(target)
        ok = response.status_code < 500
        return {"ok": ok, "status": response.status_code,
                "latency_ms": int((time.monotonic() - started) * 1000), "error": "",
                "checked_at": datetime.utcnow().isoformat() + "Z"}
    except Exception as exc:
        # Only the exception class: the message can echo what an internal
        # host answered, which would turn the check into a probe.
        return {"ok": False, "status": None,
                "latency_ms": int((time.monotonic() - started) * 1000),
                "error": type(exc).__name__,
                "checked_at": datetime.utcnow().isoformat() + "Z"}


def guard_proxy_host(host: str, port: int) -> Optional[str]:
    """Why the backend must not connect to this proxy host, or None.

    Cloud metadata and link-local are always refused; loopback and private
    addresses only when AGENT_PROXY_CHECK_ALLOW_PRIVATE is on (a proxy on
    the deployment's own network)."""
    return proxy_pinner(host, port)[0]


def proxy_pinner(host: str, port: int) -> tuple:
    """(refusal reason or None, Pinner seeded with the judged proxy addresses)."""
    from app.core.config import settings
    from app.services.net_guard import UnsafeURL, pinner_for

    literal = f"[{host}]" if ":" in str(host) else str(host)
    try:
        pinner = pinner_for(f"http://{literal}:{int(port)}",
                            allow_private=bool(getattr(settings, "AGENT_PROXY_CHECK_ALLOW_PRIVATE", False)))
    except UnsafeURL as exc:
        return str(exc), None
    return None, pinner


@router.post("/proxies/{proxy_id}/check")
async def health_check_proxy(proxy_id: int, current_user: User = Depends(require_admin),
                             db: Session = Depends(get_db)):
    org = _org(current_user)
    row = await asyncio.to_thread(_proxy_row, db, org, proxy_id)
    refused, pinner = await asyncio.to_thread(proxy_pinner, row.host, row.port)
    if refused:
        result = {"ok": False, "status": None, "latency_ms": 0,
                  "error": f"proxy host refused: {refused}",
                  "checked_at": datetime.utcnow().isoformat() + "Z"}
    else:
        url = await asyncio.to_thread(store.proxy_url, row)
        result = await check_proxy(url, pinner=pinner)

    def save():
        row.last_health = result
        db.commit()
        return store.proxy_dict(row)

    return await asyncio.to_thread(save)


class SearchTest(BaseModel):
    backend: Optional[str] = None
    query: str = Field("CVE-2021-44228", max_length=200)


@router.post("/web-search/test")
async def test_search(payload: SearchTest, current_user: User = Depends(require_admin)):
    from app.services.agent import web_search

    org = _org(current_user)
    store.invalidate(org)
    config = await web_search.org_config(org)
    if payload.backend:
        config = {**config, "backend": payload.backend}
    backend, key, proxy = web_search.resolve(config)
    if backend is None or (payload.backend and backend.name != payload.backend):
        return {"ok": False, "error": "no API key is configured for this backend"}
    started = time.monotonic()
    try:
        hits = await web_search.run_search(backend, key, payload.query, 3, proxy=proxy)
    except Exception as exc:
        return {"ok": False, "backend": backend.name, "error": f"{type(exc).__name__}: {exc}"[:300]}
    return {"ok": True, "backend": backend.name, "results": len(hits),
            "latency_ms": int((time.monotonic() - started) * 1000),
            "sample": [{"title": h.title, "url": h.url} for h in hits[:3]]}


# ---------------------------------------------------------------------------
# Scope requests (target gate approval flow)
# ---------------------------------------------------------------------------


@router.get("/scope-requests")
def list_scope_requests(status: Optional[str] = Query(None, pattern="^(pending|approved|denied)$"),
                        session_id: Optional[str] = Query(None, max_length=64),
                        limit: int = Query(100, ge=1, le=500),
                        current_user: User = Depends(require_viewer),
                        db: Session = Depends(get_db)):
    org = _org(current_user)
    query = db.query(AgentScopeRequest).filter(AgentScopeRequest.organization_id == org)
    if status:
        query = query.filter(AgentScopeRequest.status == status)
    if session_id:
        query = query.filter(AgentScopeRequest.session_id == session_id)
    rows = query.order_by(AgentScopeRequest.id.desc()).limit(limit).all()
    return {"requests": [scope_requests.to_dict(r) for r in rows]}


class Decision(BaseModel):
    approve: bool
    note: str = Field("", max_length=1000)


@router.post("/scope-requests/{request_id}/decide")
def decide_scope_request(request_id: int, payload: Decision,
                         current_user: User = Depends(require_analyst),
                         db: Session = Depends(get_db)):
    org = _org(current_user)
    row = db.get(AgentScopeRequest, request_id)
    if row is None or row.organization_id != org:
        raise HTTPException(status_code=404, detail="Request not found")
    try:
        out = scope_requests.decide(db, row, approve=payload.approve, by=_actor(current_user),
                                    note=payload.note)
    except scope_requests.ClosedUnresolvable as exc:
        # The name does not exist: the request is closed (denied by the
        # system), nothing is pinned, and the waiting agent call ends.
        _audit(current_user, "agent.scope.resolve_failed", row.host,
               {"request_id": request_id, "session_id": row.session_id, "reason": str(exc)},
               outcome="denied")
        raise HTTPException(status_code=409, detail=str(exc))
    except scope_requests.ScopeRequestRefused as exc:
        db.rollback()
        _audit(current_user, "agent.scope.approve_refused", row.host,
               {"request_id": request_id, "session_id": row.session_id, "reason": str(exc)},
               outcome="denied")
        raise HTTPException(status_code=403, detail=str(exc))
    _audit(current_user, "agent.scope.approved" if payload.approve else "agent.scope.denied",
           row.host, {"request_id": request_id, "session_id": row.session_id,
                      "pinned_addresses": out["pinned_addresses"], "note": payload.note})
    return out


# ---------------------------------------------------------------------------
# Noise status
# ---------------------------------------------------------------------------


@router.get("/sessions/{session_id}/noise")
def noise_status(session_id: str, current_user: User = Depends(require_viewer),
                 db: Session = Depends(get_db)):
    from app.api.routes.agent import _require_session_org
    from app.services.agent.egress_governor import snapshot
    from app.services.agent.traffic_shaping import enabled as shaping_enabled
    from app.services.agent.traffic_shaping import sandbox_rules_enabled

    org = _require_session_org(db, current_user, session_id)
    data = snapshot(org, session_id)
    if not data["runs"]:
        # G1: counters of a run held by another process (shared read model).
        from app.services.agent.egress_governor import shared_runs

        data["runs"] = shared_runs(org, session_id)
    policy = store.peek_policy(org, session_id)
    data["shaping"] = {
        "enabled": shaping_enabled(),
        "rewrite_rules": len(policy.rules) if policy else None,
        "signing_hooks": len(policy.hooks) if policy else None,
        "identification_user_agent": policy.user_agent if policy else None,
        "upstream_proxy": policy.upstream_proxy_label if policy else None,
        "sandbox_rules": sandbox_rules_enabled(),
    }
    data["session_id"] = session_id
    return data


# ---------------------------------------------------------------------------
# CA certificate download (public part only)
# ---------------------------------------------------------------------------


def _assessment_ca() -> str:
    bundle = (os.environ.get("AEGIS_ASSESSMENT_CA_BUNDLE") or "").strip()
    if not bundle:
        return ""
    path = Path(bundle)
    try:
        if not path.is_file() or path.stat().st_size > 1024 * 1024:
            return ""
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    # Certificates only: a bundle that also holds a private key never leaks it.
    return "\n".join(m.group(0).strip() for m in _PEM_CERT.finditer(text)) + "\n" \
        if _PEM_CERT.search(text) else ""


async def _sandbox_ca() -> str:
    import httpx

    from app.core.config import settings

    url = str(getattr(settings, "AGENT_PROBE_RUNNER_URL", "") or "").rstrip("/")
    token = str(getattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "") or "")
    if not url or not token:
        return ""
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=10.0) as client:
            response = await client.get(f"{url}/ca.pem", headers={"Authorization": f"Bearer {token}"})
    except httpx.HTTPError:
        return ""
    if response.status_code != 200:
        return ""
    text = response.text
    return "\n".join(m.group(0).strip() for m in _PEM_CERT.finditer(text)) + "\n" \
        if _PEM_CERT.search(text) else ""


@router.get("/network/ca-sources")
async def ca_sources(current_user: User = Depends(require_admin)):
    from app.core.config import settings

    return {"sources": [
        {"id": "assessment", "label": "Assessment proxy CA (AEGIS_ASSESSMENT_CA_BUNDLE)",
         "available": bool(await asyncio.to_thread(_assessment_ca))},
        {"id": "sandbox", "label": "Probe sandbox egress CA (ephemeral, regenerated on restart)",
         "available": bool(getattr(settings, "AGENT_PROBE_RUNNER_URL", "")
                           and getattr(settings, "AGENT_PROBE_RUNNER_TOKEN", ""))},
    ]}


@router.get("/network/ca.pem")
async def download_ca(source: str = Query("assessment", pattern="^(assessment|sandbox)$"),
                      current_user: User = Depends(require_admin)):
    pem = await asyncio.to_thread(_assessment_ca) if source == "assessment" else await _sandbox_ca()
    if not pem:
        raise HTTPException(status_code=404, detail="No CA certificate is available from this source")
    _audit(current_user, "agent.network.ca_download", source, {})
    return Response(content=pem, media_type="application/x-pem-file",
                    headers={"Content-Disposition": f'attachment; filename="prowl-{source}-ca.pem"'})
