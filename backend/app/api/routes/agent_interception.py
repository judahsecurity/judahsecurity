"""Interception rules and the per-session turbo switch.

* ``GET/PUT /agent/interception/rules``: organization rules (PUT: admin).
* ``GET/PUT /agent/sessions/{id}/interception-rules``: rules for one session.
* ``GET/PUT /agent/sessions/{id}/turbo``: accept this session's approval
  requests automatically (each one recorded as ``decided_by_kind: turbo``).
* ``POST /agent/interception/test``: which rule a call would hit, its risk,
  and whether it runs target-supplied code (rules read fail-closed, custom
  tool calls rendered, as in the gate).
* ``GET/PUT /agent/interception/trusted-sources``: the org's trusted git
  remotes, package registries and container images for target-supplied code
  (PUT: admin, audited). Default: none.

See ``services/agent/interception_rules.py`` for rule semantics.
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_analyst
from app.models.user import User
from app.services.agent import interception_store
from app.services.agent.interception_rules import evaluate, risk_score, validate_rule

router = APIRouter(prefix="/agent", tags=["agent-interception"])


class RulesPayload(BaseModel):
    rules: list[dict[str, Any]] = Field(default_factory=list, max_length=interception_store.MAX_RULES)


class TurboPayload(BaseModel):
    enabled: bool


class TestPayload(BaseModel):
    tool_name: str
    tool_args: dict[str, Any] = Field(default_factory=dict)
    session_id: Optional[str] = None
    # Custom tool calls render against this target ({{target}} otherwise).
    target: Optional[str] = None


def _actor(user: User) -> str:
    return user.email or user.username or ""


def _client(request: Request) -> str:
    return request.client.host if request.client else ""


def _org(current_user: User) -> int:
    if not current_user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return current_user.organization_id


def _session_org(db: Session, current_user: User, session_id: str) -> int:
    from app.api.routes.agent import _require_session_org

    return _require_session_org(db, current_user, session_id)


def _audit(current_user: User, action: str, organization_id: Optional[int], target: str, detail: dict) -> None:
    from app.services.platform_audit import record as audit

    audit(action, user=current_user, organization_id=organization_id, target=target, detail=detail)


@router.get("/interception/rules")
def get_org_rules(current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    return {"rules": interception_store.list_org_rules(db, _org(current_user))}


@router.put("/interception/rules")
def put_org_rules(payload: RulesPayload, current_user: User = Depends(require_admin),
                  db: Session = Depends(get_db)):
    org_id = _org(current_user)
    rules = [{**r, "created_by": r.get("created_by") or _actor(current_user)} for r in payload.rules]
    try:
        saved = interception_store.save_org_rules(db, org_id, rules)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    interception_store.invalidate()
    _audit(current_user, "agent.interception_rules_set", org_id, "organization",
           {"count": len(saved)})
    return {"rules": saved}


@router.get("/sessions/{session_id}/interception-rules")
def get_session_rules(session_id: str, current_user: User = Depends(require_analyst),
                      db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return {"rules": interception_store.list_session_rules(db, session_id, org_id)}


@router.put("/sessions/{session_id}/interception-rules")
def put_session_rules(session_id: str, payload: RulesPayload, request: Request,
                      current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    rules = [{**r, "created_by": r.get("created_by") or _actor(current_user)} for r in payload.rules]
    try:
        saved = interception_store.save_session_rules(db, session_id, org_id, rules,
                                                      by=_actor(current_user), client=_client(request))
    except interception_store.ControlOwnedElsewhere:
        db.rollback()
        raise HTTPException(status_code=404, detail="Session not found") from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit(current_user, "agent.interception_rules_set", org_id, session_id, {"count": len(saved)})
    return {"rules": saved}


def _turbo_view(row, session_id: str) -> dict:
    return {
        "session_id": session_id,
        "enabled": bool(row and row.turbo),
        "history": [h for h in (row.history if row else []) or [] if h.get("field") == "turbo"][-50:],
        "never_auto": (
            "Rules of Engagement, pilot, login-crawl and DELETE approvals, deny rules, and "
            "MCP, credential, custom-code and intruder tools always wait for a person."
        ),
    }


@router.get("/sessions/{session_id}/turbo")
def get_turbo(session_id: str, current_user: User = Depends(require_analyst),
              db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return _turbo_view(interception_store.get_control(db, session_id, org_id), session_id)


@router.put("/sessions/{session_id}/turbo")
def put_turbo(session_id: str, payload: TurboPayload, request: Request,
              current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    try:
        row = interception_store.set_turbo(db, session_id, org_id, payload.enabled,
                                           by=_actor(current_user), client=_client(request))
    except interception_store.ControlOwnedElsewhere:
        db.rollback()
        raise HTTPException(status_code=404, detail="Session not found") from None
    _audit(current_user, "agent.turbo_" + ("on" if payload.enabled else "off"), org_id, session_id,
           {"client": _client(request)})
    return _turbo_view(row, session_id)


@router.post("/interception/test")
def test_rules(payload: TestPayload, current_user: User = Depends(require_analyst),
               db: Session = Depends(get_db)):
    """Dry run: which rule decides this call, its risk score, and whether it
    runs target-supplied code.

    The rules are read as the gate reads them (n3, closing a d1 gap): an
    invalid stored deny or confirm rule is held fail-closed, and a custom
    tool call is judged by its rendered request or script (secrets masked),
    which the result returns."""
    from app.services.agent import custom_tools, untrusted_code

    org_id = _org(current_user)
    session_id = None
    if payload.session_id:
        session_org = _session_org(db, current_user, payload.session_id)
        if session_org == org_id or current_user.is_superuser:
            session_id = payload.session_id
            org_id = session_org
    rules = interception_store.gate_rules(db, org_id, session_id)
    eval_args: dict[str, Any] = dict(payload.tool_args or {})
    aliases: tuple = ()
    rendered = None
    policy_name, custom_call = custom_tools.split_policy_name(payload.tool_name, eval_args)
    if custom_call:
        aliases = (policy_name,)
        rendered = custom_tools.preview_for_call(org_id, eval_args, payload.target or "")
        if rendered is not None:
            eval_args = {**eval_args, "rendered_request": rendered}
    matched = evaluate(rules, payload.tool_name, eval_args, aliases=aliases)
    from app.models.project_settings import MODULE_AGENT, ProjectSettings

    cfg = ProjectSettings.get_config(db, org_id, MODULE_AGENT) or {}
    ledger = untrusted_code.Ledger(
        interception_store.untrusted_artifacts_sync(session_id, org_id) if session_id else [])
    findings = untrusted_code.classify(
        payload.tool_name, eval_args, ledger=ledger,
        trusted=untrusted_code.TrustedSources.from_config(cfg.get(untrusted_code.ALLOWLIST_KEY)))
    action = matched.action if matched else None
    if findings and action != "deny":
        action = "confirm"
    return {
        "rule": matched.to_dict() if matched else None,
        "action": action,
        "risk": risk_score(payload.tool_name, eval_args),
        "rendered_request": rendered,
        "untrusted": untrusted_code.summary(findings),
    }


# ---------------------------------------------------------------------------
# Trusted sources for target-supplied code (n3, T59)
# ---------------------------------------------------------------------------


class TrustedSourcesPayload(BaseModel):
    remotes: list[str] = Field(default_factory=list, max_length=100)
    registries: list[str] = Field(default_factory=list, max_length=100)
    images: list[str] = Field(default_factory=list, max_length=100)


def _trusted_view(cfg: dict) -> dict:
    from app.services.agent import untrusted_code

    try:
        clean = untrusted_code.validate_allowlist(cfg.get(untrusted_code.ALLOWLIST_KEY))
        invalid = False
    except ValueError:
        clean, invalid = {"remotes": [], "registries": [], "images": []}, True
    return {**clean, "invalid_stored_list": invalid,
            "note": ("Git remotes, package registries and container images listed here may be "
                     "fetched without asking. Piping into a shell, running a downloaded file, "
                     "deserialization and archive extraction always ask a person.")}


@router.get("/interception/trusted-sources")
def get_trusted_sources(current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.models.project_settings import MODULE_AGENT, ProjectSettings

    return _trusted_view(ProjectSettings.get_config(db, _org(current_user), MODULE_AGENT) or {})


@router.put("/interception/trusted-sources")
def put_trusted_sources(payload: TrustedSourcesPayload, current_user: User = Depends(require_admin),
                        db: Session = Depends(get_db)):
    from app.models.project_settings import MODULE_AGENT, ProjectSettings
    from app.services.agent import untrusted_code

    org_id = _org(current_user)
    try:
        clean = untrusted_code.validate_allowlist(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    ProjectSettings.config_version(db, org_id, MODULE_AGENT, lock=True)
    before = (ProjectSettings.get_config(db, org_id, MODULE_AGENT) or {}).get(
        untrusted_code.ALLOWLIST_KEY)
    ProjectSettings.set_config(db, org_id, MODULE_AGENT, {untrusted_code.ALLOWLIST_KEY: clean})
    db.commit()
    interception_store.invalidate()
    _audit(current_user, "agent.trusted_sources_set", org_id, "organization",
           {"before": before, "after": clean})
    return _trusted_view({untrusted_code.ALLOWLIST_KEY: clean})


@router.post("/interception/validate")
def validate(payload: dict, current_user: User = Depends(require_analyst)):
    try:
        return {"rule": validate_rule(payload).to_dict()}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
