"""Custom agent tools (parity P23) and the agent tool catalog (P24).

* ``GET  /agent/custom-tools``: registered tools, secrets masked (analyst).
* ``POST /agent/custom-tools``, ``PUT/DELETE /agent/custom-tools/{id}``: admin.
* ``POST /agent/custom-tools/{id}/test``: run once against an in-scope org
  asset (admin; audited). The agent's own calls go through the confirmation
  gate (``custom:<name>``, default confirm).
* ``GET  /agent/tool-catalog``: every agent tool with its description and how
  the org's policy treats it (read-only, safe recon, auto, confirm, deny).
* ``PUT  /agent/tool-catalog/policy``: set or clear one entry of the org's
  ``tool_confirmation_policy`` (admin; audited).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_analyst
from app.models.agent_custom_tool import AgentCustomTool
from app.models.user import User
from app.services.agent import custom_tools
from app.services.secret_box import encrypt_json, mask_config, merge_secrets

router = APIRouter(prefix="/agent", tags=["agent-custom-tools"])

DECISIONS = ("auto", "confirm", "deny", "risk")


class ToolPayload(BaseModel):
    name: str
    description: str
    kind: str
    parameters_schema: Dict[str, Any] = Field(default_factory=dict)
    config: Dict[str, Any] = Field(default_factory=dict)
    secrets: Dict[str, str] = Field(default_factory=dict)
    enabled: bool = True
    allowed_specialists: List[str] = Field(default_factory=list)


class TestPayload(BaseModel):
    target: str
    params: Dict[str, Any] = Field(default_factory=dict)


class PolicyPayload(BaseModel):
    tool: str = Field(min_length=1, max_length=120)
    decision: Optional[str] = None  # None removes the entry


def _org(user: User, organization_id: Optional[int]) -> int:
    if organization_id is not None and getattr(user, "is_superuser", False):
        return int(organization_id)
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _audit(action: str, user: User, org: int, target: str, detail: Optional[dict] = None,
           outcome: str = "success") -> None:
    from app.services.platform_audit import record

    record(action, user=user, organization_id=org, target=target, detail=detail or {},
           outcome=outcome)


def _policy_map(db: Session, org: int) -> Dict[str, str]:
    from app.models.project_settings import ProjectSettings

    return dict(ProjectSettings.get_config(db, org, "agent").get("tool_confirmation_policy") or {})


def _out(row: AgentCustomTool, policy: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    from app.services.agent.confirmation_service import _explicit_decision

    secrets = custom_tools.secrets_of(row)
    key = custom_tools.policy_key(row.name)
    return {
        "id": row.id, "name": row.name, "description": row.description or "", "kind": row.kind,
        "parameters_schema": row.parameters_schema or {}, "config": row.config or {},
        "secrets": mask_config({"s": secrets}, ["s"])["s"] if secrets else {},
        "enabled": bool(row.enabled), "allowed_specialists": list(row.allowed_specialists or []),
        "policy_key": key,
        "policy": (_explicit_decision(policy or {}, key) or "confirm"),
        "last_test_at": row.last_test_at.isoformat() + "Z" if row.last_test_at else None,
        "last_test_status": row.last_test_status or "", "created_by": row.created_by or "",
    }


def _get(db: Session, org: int, tool_id: int) -> AgentCustomTool:
    row = db.query(AgentCustomTool).filter(AgentCustomTool.id == tool_id,
                                           AgentCustomTool.organization_id == org).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Custom tool not found")
    return row


def _apply(db: Session, org: int, row: AgentCustomTool, body: ToolPayload) -> None:
    secrets = merge_secrets({"s": body.secrets}, {"s": custom_tools.secrets_of(row)}, ["s"])["s"] \
        if row.id else body.secrets
    try:
        clean = custom_tools.validate_definition(
            body.name, body.description, body.kind, body.parameters_schema, body.config,
            secrets, body.allowed_specialists)
    except custom_tools.CustomToolError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    clash = db.query(AgentCustomTool.id).filter(
        AgentCustomTool.organization_id == org, AgentCustomTool.name == clean["name"],
        AgentCustomTool.id != (row.id or 0)).first()
    if clash:
        raise HTTPException(status_code=409, detail=f"A tool named '{clean['name']}' already exists")
    row.name, row.description, row.kind = clean["name"], clean["description"], clean["kind"]
    row.parameters_schema, row.config = clean["parameters_schema"], clean["config"]
    row.secrets_encrypted = encrypt_json(clean["secrets"]) if clean["secrets"] else ""
    row.enabled, row.allowed_specialists = body.enabled, clean["allowed_specialists"]


@router.get("/custom-tools")
def list_tools(organization_id: Optional[int] = None, db: Session = Depends(get_db),
               current_user: User = Depends(require_analyst)):
    org = _org(current_user, organization_id)
    policy = _policy_map(db, org)
    rows = db.query(AgentCustomTool).filter(AgentCustomTool.organization_id == org) \
        .order_by(AgentCustomTool.name).all()
    return [_out(r, policy) for r in rows]


@router.post("/custom-tools", status_code=201)
def create_tool(body: ToolPayload, organization_id: Optional[int] = None,
                db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    if db.query(AgentCustomTool).filter(AgentCustomTool.organization_id == org).count() >= custom_tools.TOOLS_PER_ORG:
        raise HTTPException(status_code=409, detail="Custom tool limit reached")
    row = AgentCustomTool(organization_id=org, created_by=getattr(current_user, "email", "") or "",
                          parameters_schema={}, config={}, allowed_specialists=[])
    _apply(db, org, row, body)
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit("agent.custom_tool.create", current_user, org, row.name,
           {"kind": row.kind, "allowed_specialists": row.allowed_specialists})
    return _out(row, _policy_map(db, org))


@router.put("/custom-tools/{tool_id}")
def update_tool(tool_id: int, body: ToolPayload, organization_id: Optional[int] = None,
                db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _get(db, org, tool_id)
    _apply(db, org, row, body)
    db.commit()
    db.refresh(row)
    _audit("agent.custom_tool.update", current_user, org, row.name,
           {"kind": row.kind, "enabled": row.enabled, "allowed_specialists": row.allowed_specialists})
    return _out(row, _policy_map(db, org))


@router.delete("/custom-tools/{tool_id}", status_code=204)
def delete_tool(tool_id: int, organization_id: Optional[int] = None,
                db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _get(db, org, tool_id)
    name = row.name
    db.delete(row)
    db.commit()
    _audit("agent.custom_tool.delete", current_user, org, name)
    return Response(status_code=204)


def _in_scope_target(db: Session, org: int, target: str) -> str:
    """The target's host if it is an in-scope asset of the org (or a subdomain of one)."""
    from app.models.asset import Asset

    raw = str(target or "").strip()
    host = (urlsplit(raw if "://" in raw else f"https://{raw}").hostname or "").lower().rstrip(".")
    if not host:
        raise HTTPException(status_code=422, detail="target must be a host or URL")
    rows = db.query(Asset.value).filter(Asset.organization_id == org, Asset.in_scope.is_(True)).all()
    for (value,) in rows:
        value = str(value or "").strip().lower()
        value = (urlsplit(value).hostname or "") if "://" in value else value.split("/")[0]
        value = value.rstrip(".")
        if value and (host == value or host.endswith("." + value)):
            return host
    raise HTTPException(status_code=403, detail="target is not an in-scope asset of this organization")


class _TestScope:
    """Assessment scope for an admin test: exactly the chosen in-scope host."""

    def __init__(self, host: str, target: str):
        self._assessment_scope = {host}
        self._fallback_target = target
        self._scoped_policy_applied = False
        self._oob_callbacks_allowed = False


def _intercept_test(db: Session, org: int, row: AgentCustomTool, params: Dict[str, Any],
                    target: str) -> Dict[str, Any]:
    """Which org interception rule decides this test call, and its risk."""
    from app.models.project_settings import ProjectSettings
    from app.services.agent.interception_rules import evaluate, risk_score
    from app.services.agent.interception_store import ORG_RULES_KEY, parse_rules

    rendered = custom_tools.render_preview(row, params, target)
    args = {"tool": row.name, "params": params, "rendered_request": rendered}
    config = ProjectSettings.get_config(db, org, "agent") or {}
    rules = parse_rules(config.get(ORG_RULES_KEY), fail_closed=True)
    matched = evaluate(rules, custom_tools.CUSTOM_DISPATCH, args,
                       aliases=(custom_tools.policy_key(row.name),)) if rules else None
    return {"action": matched.action if matched else None,
            "rule": matched.to_dict() if matched else None,
            "risk": risk_score(custom_tools.CUSTOM_DISPATCH, args),
            "rendered_request": rendered}


@router.post("/custom-tools/{tool_id}/test")
async def test_tool(tool_id: int, body: TestPayload, organization_id: Optional[int] = None,
                    db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _get(db, org, tool_id)
    host = _in_scope_target(db, org, body.target)
    target = body.target if "://" in body.target else f"https://{host}"
    # d1 (P23): the org's interception rules and the risk score see the
    # rendered request or script (secrets masked), as in an agent call. The
    # admin running the test is the person a confirm rule asks for; a deny
    # rule refuses the test.
    try:
        interception = _intercept_test(db, org, row, body.params, target)
    except custom_tools.CustomToolError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if interception["action"] == "deny":
        _audit("agent.custom_tool.test", current_user, org, row.name,
               {"target": host, "rule_id": interception["rule"]["id"]}, outcome="denied")
        raise HTTPException(status_code=403, detail={
            "message": "This call is denied by an interception rule.", **interception})
    try:
        result = await custom_tools.execute(row, body.params, _TestScope(host, target),
                                            target=target, test=True)
    except custom_tools.CustomToolError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    result["interception"] = interception
    status = (f"HTTP {result.get('status')}" if result.get("status") is not None
              else ("ok" if result.get("success") else str(result.get("error") or "failed")))
    row.last_test_at = datetime.utcnow()
    row.last_test_status = status[:500]
    db.commit()
    _audit("agent.custom_tool.test", current_user, org, row.name, {"target": host, "status": status},
           outcome="success" if result.get("success") else "failed")
    return result


# ---------------------------------------------------------------------------
# Tool catalog
# ---------------------------------------------------------------------------


def _catalog_entries() -> List[Dict[str, Any]]:
    import re

    from app.services.agent.prompts import TOOL_PHASE_MAP, all_tool_docs

    docs = all_tool_docs()
    names = sorted(set(docs) | set(TOOL_PHASE_MAP))
    out = []
    for name in names:
        doc = docs.get(name, "")
        text = re.sub(r"^- (?:\*\*[a-z0-9_]+\*\*(?:\s*\([^)]*\))?(?:\s*/\s*|,\s*)?)+:\s*", "",
                      doc.split("\n", 1)[0]) if doc else ""
        out.append({"name": name, "description": text[:600],
                    "phases": list(TOOL_PHASE_MAP.get(name, []))})
    return out


@router.get("/tool-catalog")
def tool_catalog(organization_id: Optional[int] = None, db: Session = Depends(get_db),
                 current_user: User = Depends(require_analyst)):
    from app.models.project_settings import ProjectSettings
    from app.services.agent.confirmation_service import (
        READONLY_TOOLS, SAFE_RECON_TOOLS, _explicit_decision, _resolve_decision,
    )

    org = _org(current_user, organization_id)
    config = ProjectSettings.get_config(db, org, "agent")
    policy = dict(config.get("tool_confirmation_policy") or {})
    readonly_auto = bool(config.get("tool_confirmation_readonly_auto_allow", True))
    tools = []
    for entry in _catalog_entries():
        name = entry["name"]
        decision = _resolve_decision(policy, name)
        if name in READONLY_TOOLS:
            classification = "read_only"
            effective = "auto" if readonly_auto else decision
        elif name in SAFE_RECON_TOOLS:
            classification = "safe_recon"
            effective = "deny" if decision == "deny" else "auto"
        else:
            classification = decision
            effective = decision
        tools.append({**entry, "classification": classification, "effective": effective,
                      "policy": policy.get(name), "source": "builtin"})
    for row in db.query(AgentCustomTool).filter(AgentCustomTool.organization_id == org) \
            .order_by(AgentCustomTool.name).all():
        key = custom_tools.policy_key(row.name)
        decision = _explicit_decision(policy, key) or "confirm"
        tools.append({"name": key, "description": row.description or "", "phases": [],
                      "classification": decision, "effective": decision,
                      "policy": policy.get(key), "source": "custom", "enabled": bool(row.enabled),
                      "kind": row.kind})
    return {
        "tools": tools,
        "patterns": {k: v for k, v in policy.items() if "*" in k},
        "confirmation_enabled": bool(config.get("tool_confirmation_enabled", True)),
        "readonly_auto_allow": readonly_auto,
    }


@router.put("/tool-catalog/policy")
def set_tool_policy(body: PolicyPayload, organization_id: Optional[int] = None,
                    db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    import re

    from app.models.project_settings import ProjectSettings

    org = _org(current_user, organization_id)
    tool = body.tool.strip()
    if not re.match(r"^(custom:)?[a-z0-9_*]{1,100}$", tool):
        raise HTTPException(status_code=422, detail="tool must be a tool name, custom:<name> or a * pattern")
    if body.decision is not None and body.decision not in DECISIONS:
        raise HTTPException(status_code=422, detail="decision must be auto, confirm, deny or risk")
    if "*" not in tool:
        known = {e["name"] for e in _catalog_entries()}
        if tool.startswith("custom:"):
            exists = db.query(AgentCustomTool.id).filter(
                AgentCustomTool.organization_id == org,
                AgentCustomTool.name == tool[len("custom:"):]).first()
            if not exists:
                raise HTTPException(status_code=404, detail="Custom tool not found")
        elif tool not in known:
            raise HTTPException(status_code=404, detail="Unknown tool")
    config = ProjectSettings.get_config(db, org, "agent")
    policy = dict(config.get("tool_confirmation_policy") or {})
    previous = policy.get(tool)
    if body.decision is None:
        policy.pop(tool, None)
    else:
        policy[tool] = body.decision
    ProjectSettings.set_config(db, org, "agent", {"tool_confirmation_policy": policy})
    db.commit()
    _audit("agent.tool_policy.update", current_user, org, tool,
           {"previous": previous, "decision": body.decision})
    return {"tool": tool, "decision": body.decision, "previous": previous}
