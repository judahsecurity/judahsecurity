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
* ``GET /agent/interception/builtin-rules`` and
  ``PUT /agent/interception/builtin-rules/{rule_id}``: the built-in deny
  rules and this org's overrides (PUT: admin, reason required to disable,
  audited). f2.
* ``GET/PUT /agent/interception/judge`` (admin, audited) and
  ``GET /agent/interception/judge/usage``: the model judge (f2, T31).
* ``GET/PUT /agent/interception/baseline-exemptions``: paths a first
  state-changing request may hit without a baseline read (PUT: admin,
  audited). f2.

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
    from app.services.agent import builtin_rules

    builtin = builtin_rules.check(payload.tool_name, eval_args, builtin_rules.disabled_ids(cfg))
    if builtin is not None:
        action = "deny" if builtin.status == builtin_rules.MATCH else (
            "deny" if action == "deny" else "confirm")
    return {
        "builtin": builtin.to_dict() if builtin is not None else None,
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


# ---------------------------------------------------------------------------
# Built-in deny rules (f2)
# ---------------------------------------------------------------------------


class BuiltinOverridePayload(BaseModel):
    enabled: bool
    reason: str = Field(default="", max_length=500)


def _agent_cfg(db: Session, org_id: int) -> dict:
    from app.models.project_settings import MODULE_AGENT, ProjectSettings

    return ProjectSettings.get_config(db, org_id, MODULE_AGENT) or {}


@router.get("/interception/builtin-rules")
def get_builtin_rules(current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.services.agent import builtin_rules

    return {"rules": builtin_rules.catalog(_agent_cfg(db, _org(current_user))),
            "note": ("Built-in rules deny irreversible actions whatever the policy, rules, turbo, "
                     "autonomous mode, AI reviewer or model judge say. An admin may disable one "
                     "for this organization, with a reason; the change is audited.")}


@router.put("/interception/builtin-rules/{rule_id}")
def put_builtin_rule(rule_id: str, payload: BuiltinOverridePayload,
                     current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    from datetime import datetime

    from app.models.project_settings import MODULE_AGENT, ProjectSettings
    from app.services.agent import builtin_rules

    org_id = _org(current_user)
    ProjectSettings.config_version(db, org_id, MODULE_AGENT, lock=True)
    current = _agent_cfg(db, org_id).get(builtin_rules.OVERRIDES_KEY)
    was_enabled = builtin_rules.BY_ID.get(rule_id) is not None and rule_id not in \
        builtin_rules.disabled_ids({builtin_rules.OVERRIDES_KEY: current})
    try:
        updated = builtin_rules.set_override(current, rule_id, payload.enabled, payload.reason,
                                             _actor(current_user),
                                             datetime.utcnow().isoformat() + "Z")
    except KeyError:
        raise HTTPException(status_code=404, detail="Unknown built-in rule") from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    ProjectSettings.set_config(db, org_id, MODULE_AGENT, {builtin_rules.OVERRIDES_KEY: updated})
    db.commit()
    interception_store.invalidate()
    _audit(current_user, "agent.builtin_rule_" + ("enabled" if payload.enabled else "disabled"),
           org_id, rule_id, {"was_enabled": was_enabled, "enabled": payload.enabled,
                             "reason": payload.reason.strip()[:500]})
    rule = next(r for r in builtin_rules.catalog({builtin_rules.OVERRIDES_KEY: updated})
                if r["id"] == rule_id)
    return {"rule": rule}


# ---------------------------------------------------------------------------
# Model judge (f2, T31)
# ---------------------------------------------------------------------------


class JudgePayload(BaseModel):
    mode: str
    policy_text: str = Field(default="", max_length=8000)
    timeout_s: int = 20


def _judge_view(cfg: dict) -> dict:
    from app.services.agent import intercept_judge

    view = intercept_judge.normalize_config(cfg.get(intercept_judge.CONFIG_KEY))
    return {**view, "flag_enabled": intercept_judge.flag_enabled(),
            "active": intercept_judge.active(view),
            "policy_max_chars": intercept_judge.POLICY_MAX_CHARS,
            "arg_cap_bytes": intercept_judge.ARG_CAP,
            "questions": [{"id": q, "text": t, "on_yes": a}
                          for q, t, a in intercept_judge.QUESTIONS + (intercept_judge.POLICY_QUESTION,)]}


@router.get("/interception/judge")
def get_judge(current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    return _judge_view(_agent_cfg(db, _org(current_user)))


@router.put("/interception/judge")
def put_judge(payload: JudgePayload, current_user: User = Depends(require_admin),
              db: Session = Depends(get_db)):
    from app.models.project_settings import MODULE_AGENT, ProjectSettings
    from app.services.agent import intercept_judge

    org_id = _org(current_user)
    try:
        clean = intercept_judge.validate_config(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    ProjectSettings.config_version(db, org_id, MODULE_AGENT, lock=True)
    before = intercept_judge.normalize_config(_agent_cfg(db, org_id).get(intercept_judge.CONFIG_KEY))
    ProjectSettings.set_config(db, org_id, MODULE_AGENT, {intercept_judge.CONFIG_KEY: clean})
    db.commit()
    interception_store.invalidate()
    _audit(current_user, "agent.intercept_judge_set", org_id, "organization",
           {"before": intercept_judge.config_digest(before),
            "after": intercept_judge.config_digest(clean)})
    return _judge_view({intercept_judge.CONFIG_KEY: clean})


@router.get("/interception/judge/usage")
def get_judge_usage(days: int = 30, current_user: User = Depends(require_analyst),
                    db: Session = Depends(get_db)):
    from app.services.agent import intercept_judge

    return intercept_judge.usage(db, _org(current_user), days)


# ---------------------------------------------------------------------------
# Baseline exemptions for the mutation baseline gate (f2, T52/E29)
# ---------------------------------------------------------------------------


class BaselineExemptionsPayload(BaseModel):
    exemptions: list[str] = Field(default_factory=list, max_length=100)


@router.get("/interception/baseline-exemptions")
def get_baseline_exemptions(current_user: User = Depends(require_analyst),
                            db: Session = Depends(get_db)):
    from app.core.config import settings
    from app.services.agent import mutation_leases

    raw = _agent_cfg(db, _org(current_user)).get(mutation_leases.BASELINE_EXEMPTIONS_KEY)
    try:
        exemptions, invalid = mutation_leases.validate_baseline_exemptions(raw), False
    except ValueError:
        exemptions, invalid = [], True
    return {"exemptions": exemptions, "invalid_stored_list": invalid,
            "gate_enabled": bool(settings.AGENT_MUTATION_LEASES
                                 and settings.AGENT_MUTATION_BASELINE_GATE)}


@router.put("/interception/baseline-exemptions")
def put_baseline_exemptions(payload: BaselineExemptionsPayload,
                            current_user: User = Depends(require_admin),
                            db: Session = Depends(get_db)):
    from app.models.project_settings import MODULE_AGENT, ProjectSettings
    from app.services.agent import mutation_leases

    org_id = _org(current_user)
    try:
        clean = mutation_leases.validate_baseline_exemptions(payload.exemptions)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    ProjectSettings.config_version(db, org_id, MODULE_AGENT, lock=True)
    before = _agent_cfg(db, org_id).get(mutation_leases.BASELINE_EXEMPTIONS_KEY)
    ProjectSettings.set_config(db, org_id, MODULE_AGENT,
                               {mutation_leases.BASELINE_EXEMPTIONS_KEY: clean})
    db.commit()
    interception_store.invalidate()
    _audit(current_user, "agent.baseline_exemptions_set", org_id, "organization",
           {"before": before, "after": clean})
    return {"exemptions": clean}
