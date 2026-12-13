"""Run templates (P35): saved launch presets.

A template holds an objective template (``{target}`` is replaced by the run's
target), default targets, mode, assessment depth, playbook, model chain (P6
profile ids), the run's assessment policy (its rules-of-engagement profile:
approved write paths, OOB/credential grants, request ceiling), interception
rules (P1, applied as session rules at launch) and flags (``targetless``,
``price_limit_usd``). Templates never bypass a gate: a launch from a template
goes through ``POST /agent/query`` like any other run.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

MODES = ("assist", "agent")
ASSESSMENT_MODES = (None, "standard", "deep")
MAX_TARGETS = 50
MAX_RULES = 50
FLAG_KEYS = {"targetless", "price_limit_usd"}


def _model():
    from app.models.agent_run_objects import AgentRunTemplate

    return AgentRunTemplate


def view(row: Any) -> Dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "description": row.description or "",
        "objective_template": row.objective_template or "",
        "targets": list(row.targets or []),
        "mode": row.mode or "agent",
        "assessment_mode": row.assessment_mode,
        "playbook_id": row.playbook_id,
        "llm_profile_ids": list(row.llm_profile_ids or []),
        "llm_rotate": bool(row.llm_rotate),
        "assessment_policy": row.assessment_policy,
        "interception_rules": list(row.interception_rules or []),
        "flags": dict(row.flags or {}),
        "category_id": row.category_id,
        "created_by": row.created_by,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def validate(db: Any, organization_id: int, data: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a template payload; raises ValueError with a readable message."""
    from app.api.routes.agent import AgentAssessmentPolicy, _validated_llm_chain
    from app.services.agent.interception_rules import validate_rule

    clean: Dict[str, Any] = {}
    if "name" in data:
        name = str(data.get("name") or "").strip()
        if not name or len(name) > 120:
            raise ValueError("name must be 1 to 120 characters")
        clean["name"] = name
    if "description" in data:
        clean["description"] = str(data.get("description") or "")[:2000]
    if "objective_template" in data:
        text = str(data.get("objective_template") or "")
        if len(text) > 8000:
            raise ValueError("objective_template must be at most 8,000 characters")
        clean["objective_template"] = text
    if "targets" in data:
        targets = data.get("targets") or []
        if not isinstance(targets, list) or len(targets) > MAX_TARGETS:
            raise ValueError(f"targets must be a list of at most {MAX_TARGETS} hosts or URLs")
        clean["targets"] = [str(t).strip()[:512] for t in targets if str(t or "").strip()]
    if "mode" in data:
        if data.get("mode") not in MODES:
            raise ValueError("mode must be 'assist' or 'agent' (a bounded pilot is never templated)")
        clean["mode"] = data["mode"]
    if "assessment_mode" in data:
        if data.get("assessment_mode") not in ASSESSMENT_MODES:
            raise ValueError("assessment_mode must be 'standard' or 'deep'")
        clean["assessment_mode"] = data.get("assessment_mode")
    if "playbook_id" in data:
        clean["playbook_id"] = (str(data.get("playbook_id") or "").strip()[:120] or None)
    if "llm_profile_ids" in data or "llm_rotate" in data:
        ids = data.get("llm_profile_ids") or []
        chain = _validated_llm_chain(db, organization_id, ids, data.get("llm_rotate"))
        clean["llm_profile_ids"] = list((chain or {}).get("profile_ids") or [])
        clean["llm_rotate"] = bool((chain or {}).get("rotate"))
    if "assessment_policy" in data:
        policy = data.get("assessment_policy")
        clean["assessment_policy"] = (AgentAssessmentPolicy.model_validate(policy).model_dump()
                                      if policy else None)
    if "interception_rules" in data:
        rules = data.get("interception_rules") or []
        if not isinstance(rules, list) or len(rules) > MAX_RULES:
            raise ValueError(f"interception_rules must be a list of at most {MAX_RULES} rules")
        clean["interception_rules"] = [validate_rule(dict(r)).to_dict() for r in rules]
    if "flags" in data:
        flags = data.get("flags") or {}
        if not isinstance(flags, dict) or set(flags) - FLAG_KEYS:
            raise ValueError("flags may only contain: " + ", ".join(sorted(FLAG_KEYS)))
        out: Dict[str, Any] = {}
        if "targetless" in flags:
            out["targetless"] = bool(flags["targetless"])
        if flags.get("price_limit_usd") not in (None, ""):
            out["price_limit_usd"] = max(0.0, float(flags["price_limit_usd"]))
        clean["flags"] = out
    if "category_id" in data:
        clean["category_id"] = data.get("category_id")
        if clean["category_id"] is not None:
            from app.models.agent_run_objects import AgentRunCategory

            found = db.query(AgentRunCategory.id).filter(
                AgentRunCategory.id == int(clean["category_id"]),
                AgentRunCategory.organization_id == int(organization_id)).first()
            if not found:
                raise ValueError("unknown category")
    return clean


def get(db: Any, organization_id: int, template_id: int) -> Optional[Any]:
    model = _model()
    return db.query(model).filter(model.id == int(template_id),
                                  model.organization_id == int(organization_id)).first()


def list_templates(db: Any, organization_id: int) -> List[Dict[str, Any]]:
    model = _model()
    rows = db.query(model).filter(model.organization_id == int(organization_id)).order_by(model.name).all()
    return [view(r) for r in rows]


def render_objective(template: Any, target: Optional[str]) -> str:
    text = str(template.objective_template or "").strip()
    target = str(target or "").strip()
    if "{target}" in text:
        return text.replace("{target}", target or "the target")
    return text


def request_fields(template: Any, *, target: Optional[str] = None) -> Dict[str, Any]:
    """Keyword fields for AgentQueryRequest built from a template."""
    targets = list(template.targets or [])
    chosen = (target or (targets[0] if targets else "") or "").strip() or None
    flags = dict(template.flags or {})
    fields: Dict[str, Any] = {
        "question": render_objective(template, chosen),
        "target": chosen,
        "mode": template.mode or "agent",
        "assessment_mode": template.assessment_mode,
        "playbook_id": template.playbook_id,
        "llm_profile_ids": list(template.llm_profile_ids or []) or None,
        "llm_rotate": bool(template.llm_rotate),
        "assessment_policy": template.assessment_policy,
        "targetless": bool(flags.get("targetless")),
        "price_limit_usd": flags.get("price_limit_usd"),
        "template_id": template.id,
        "category_id": template.category_id,
    }
    return fields


def merge_into_request(template: Any, request: Any) -> Any:
    """Fill the request's unset launch fields from the template."""
    fields = request_fields(template, target=request.target)
    sent = set(getattr(request, "model_fields_set", set()) or set())
    update: Dict[str, Any] = {}
    for key, value in fields.items():
        if key in ("question", "template_id"):
            continue
        if key not in sent and value not in (None, [], ""):
            update[key] = value
    if update.get("assessment_policy") is not None:
        from app.api.routes.agent import AgentAssessmentPolicy

        update["assessment_policy"] = AgentAssessmentPolicy.model_validate(update["assessment_policy"])
    return request.model_copy(update=update)


def apply_after_launch(organization_id: int, session_id: str, template: Any, *, by: str) -> None:
    """Session-level effects of a template: interception rules and category."""
    from app.db.database import SessionLocal

    rules = list(template.interception_rules or [])
    try:
        with SessionLocal() as db:
            if rules:
                from app.services.agent.interception_store import save_session_rules

                save_session_rules(db, session_id, organization_id, rules, by=by, client="template")
            if template.category_id:
                from app.models.agent_conversation import AgentConversation

                conv = db.query(AgentConversation).filter(
                    AgentConversation.session_id == session_id,
                    AgentConversation.organization_id == int(organization_id)).first()
                if conv is not None and conv.category_id is None:
                    conv.category_id = template.category_id
                    db.commit()
    except Exception:
        logger.warning("template %s side effects failed for session %s", template.id, session_id,
                       exc_info=True)
