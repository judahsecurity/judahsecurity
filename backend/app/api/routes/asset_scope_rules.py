"""Asset block / allow rules API (f6).

* ``GET    /asset-rules``: every rule of the org, run rules included (viewer);
  with ``session_id``, the org-wide rules plus that run's (session org checked).
* ``POST   /asset-rules``: create (admin, audited). ``session_id`` makes it a
  run rule.
* ``PUT    /asset-rules/{id}``: update (admin, audited).
* ``DELETE /asset-rules/{id}``: delete (admin, audited).
* ``POST   /asset-rules/test``: how a host would be decided (viewer).

Superusers may pass ``organization_id``; everyone else acts on their own org.
"""

from __future__ import annotations

from typing import Any, Dict, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_viewer
from app.models.asset_scope_rule import AssetScopeRule
from app.models.user import User
from app.services import asset_scope_rules as rules_svc

router = APIRouter(prefix="/asset-rules", tags=["Asset rules"])


class RulePayload(BaseModel):
    action: Literal["block", "allow"] = "block"
    kind: Literal["domain_suffix", "exact_host", "cidr", "regex"]
    pattern: str = Field(..., min_length=1, max_length=500)
    note: str = Field(default="", max_length=2000)
    enabled: bool = True
    session_id: Optional[str] = Field(default=None, max_length=64)


class RuleUpdate(BaseModel):
    action: Optional[Literal["block", "allow"]] = None
    kind: Optional[Literal["domain_suffix", "exact_host", "cidr", "regex"]] = None
    pattern: Optional[str] = Field(default=None, min_length=1, max_length=500)
    note: Optional[str] = Field(default=None, max_length=2000)
    enabled: Optional[bool] = None


class TestPayload(BaseModel):
    host: str = Field(..., min_length=1, max_length=2048)
    session_id: Optional[str] = Field(default=None, max_length=64)


def _org(user: User, organization_id: Optional[int] = None) -> int:
    if organization_id is not None and getattr(user, "is_superuser", False):
        return int(organization_id)
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _session_org(db: Session, user: User, session_id: Optional[str], org: int) -> Optional[str]:
    if not session_id:
        return None
    from app.services.agent.tenant_guard import session_owned_elsewhere

    if session_owned_elsewhere(org, session_id, db=db):
        raise HTTPException(status_code=404, detail="Conversation not found")
    return session_id


def _actor(user: User) -> str:
    return getattr(user, "email", None) or getattr(user, "username", None) or f"user:{user.id}"


def _audit(action: str, user: User, org: int, target: str, detail: Dict[str, Any],
           request: Any = None) -> None:
    from app.services.platform_audit import record

    record(action, user=user, organization_id=org, target=target, detail=detail, request=request)


def _get(db: Session, org: int, rule_id: int) -> AssetScopeRule:
    row = db.query(AssetScopeRule).filter(AssetScopeRule.id == rule_id,
                                          AssetScopeRule.organization_id == org).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Asset rule not found")
    return row


@router.get("")
def list_rules(session_id: Optional[str] = None, organization_id: Optional[int] = None,
               current_user: User = Depends(require_viewer),
               db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    sid = _session_org(db, current_user, session_id, org)
    query = db.query(AssetScopeRule).filter(AssetScopeRule.organization_id == org)
    if sid:
        query = query.filter((AssetScopeRule.session_id.is_(None))
                             | (AssetScopeRule.session_id == sid))
    rows = query.order_by(AssetScopeRule.session_id.isnot(None), AssetScopeRule.id).all()
    return {"organization_id": org, "rules": [r.to_public() for r in rows],
            "kinds": list(rules_svc.KINDS), "actions": list(rules_svc.ACTIONS)}


@router.post("", status_code=201)
def create_rule(payload: RulePayload, request: Request, organization_id: Optional[int] = None,
                current_user: User = Depends(require_admin),
                db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    sid = _session_org(db, current_user, payload.session_id, org)
    try:
        pattern = rules_svc.validate_rule(payload.action, payload.kind, payload.pattern)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    count = db.query(AssetScopeRule).filter(AssetScopeRule.organization_id == org).count()
    if count >= rules_svc.MAX_RULES_PER_ORG:
        raise HTTPException(status_code=422,
                            detail=f"at most {rules_svc.MAX_RULES_PER_ORG} asset rules per organization")
    row = AssetScopeRule(organization_id=org, session_id=sid, action=payload.action,
                         kind=payload.kind, pattern=pattern, note=payload.note.strip(),
                         enabled=payload.enabled, created_by=_actor(current_user))
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit("asset.rule.create", current_user, org, f"asset_rule:{row.id}",
           {"action": row.action, "kind": row.kind, "pattern": row.pattern,
            "session_id": row.session_id, "enabled": row.enabled}, request)
    return row.to_public()


@router.put("/{rule_id}")
def update_rule(rule_id: int, payload: RuleUpdate, request: Request,
                organization_id: Optional[int] = None,
                current_user: User = Depends(require_admin),
                db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    row = _get(db, org, rule_id)
    data = payload.model_dump(exclude_unset=True)
    action = data.get("action") or row.action
    kind = data.get("kind") or row.kind
    pattern = data.get("pattern") if data.get("pattern") is not None else row.pattern
    try:
        pattern = rules_svc.validate_rule(action, kind, pattern)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    before = row.to_public()
    row.action, row.kind, row.pattern = action, kind, pattern
    if data.get("note") is not None:
        row.note = data["note"].strip()
    if data.get("enabled") is not None:
        row.enabled = bool(data["enabled"])
    db.commit()
    db.refresh(row)
    _audit("asset.rule.update", current_user, org, f"asset_rule:{row.id}",
           {"before": {k: before[k] for k in ("action", "kind", "pattern", "enabled")},
            "after": {k: getattr(row, k) for k in ("action", "kind", "pattern", "enabled")}},
           request)
    return row.to_public()


@router.delete("/{rule_id}", status_code=204)
def delete_rule(rule_id: int, request: Request, organization_id: Optional[int] = None,
                current_user: User = Depends(require_admin),
                db: Session = Depends(get_db)) -> None:
    org = _org(current_user, organization_id)
    row = _get(db, org, rule_id)
    detail = {k: getattr(row, k) for k in ("action", "kind", "pattern", "session_id", "enabled")}
    db.delete(row)
    db.commit()
    _audit("asset.rule.delete", current_user, org, f"asset_rule:{rule_id}", detail, request)


@router.post("/test")
def test_rules(payload: TestPayload, organization_id: Optional[int] = None,
               current_user: User = Depends(require_viewer),
               db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    sid = _session_org(db, current_user, payload.session_id, org)
    try:
        rules = rules_svc.load_rules(db, org, sid)
    except rules_svc.AssetRulesUnavailable as exc:
        return {"host": payload.host, "allowed": False, "reason": str(exc), "rule_id": None}
    from app.services.import_scope import ImportScope, normalize_host

    allowed, reason, rule_id = rules.evaluate(payload.host)
    out = {"host": normalize_host(payload.host), "allowed": allowed,
           "reason": reason or "no asset rule applies", "rule_id": rule_id}
    if allowed:
        try:
            in_scope, why = ImportScope.load(db, org, sid).check(payload.host)
            out["org_scope"] = {"in_scope": in_scope, "reason": why}
        except Exception:
            out["org_scope"] = None
    return out
