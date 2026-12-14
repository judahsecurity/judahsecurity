"""Retarget (T49): clone a run's knowledge into a new session for a new host.

The operator gives an explicit mapping ``old host -> new host``. Every new host
must be an in-scope asset of the organization (or a subdomain of one) and pass
the organization's Rules of Engagement; otherwise nothing is created.

What is cloned, with every mapped host rewritten:

* the engagement brain (hypotheses reset to ``open`` with a reopen note; proof
  receipts, confirmed findings, candidates and coverage cells dropped because
  their evidence belongs to the old target),
* the capability map,
* active operator constraints,
* run goals (reset to ``open``).

Evidence, traffic and findings are never copied. The new session gets a
``retargeted_from`` relation to the source.

Saved test identities (``agent_session_credentials``) are never carried over on
their own. The operator gives an explicit ``identity_map`` keyed by the source
identity's name; each entry picks one action:

* ``drop`` (also what happens to every identity the map does not name),
* ``reenter``: new secret material typed by the operator for the new host,
* ``existing``: an identity the organization already saved for the new host in
  another session (the secret is re-sealed for the new session; it never moves
  to a host it was not saved for),
* ``copy``: the same secret for the rewritten target. Only with
  ``acknowledge_secret_copy: true``, because it sends a secret to a new host.

Every resulting identity target passes the same scope and RoE check as the
host map; a failure refuses the whole retarget.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

DROPPED_BRAIN_KEYS = ("proof_receipts", "confirmed_findings", "candidates", "coverage",
                      "coverage_cells", "input_first_pass", "proof_escalations", "credentials")
MAX_MAPPINGS = 10
IDENTITY_ACTIONS = ("drop", "reenter", "existing", "copy")


class RetargetError(ValueError):
    """The request is invalid or out of scope."""


def normalize_host(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or not re.fullmatch(r"[a-z0-9.\-:\[\]]+", host):
        return ""
    return host


def _pattern(old: str) -> "re.Pattern[str]":
    return re.compile(r"(?<![A-Za-z0-9.\-])" + re.escape(old) + r"(?![A-Za-z0-9\-]|\.[A-Za-z0-9])",
                      re.I)


def rewrite(value: Any, mapping: Dict[str, str]) -> Any:
    """Replace every mapped host token in strings, recursively."""
    patterns = [(_pattern(old), new) for old, new in mapping.items()]

    def walk(item: Any) -> Any:
        if isinstance(item, str):
            for pattern, new in patterns:
                item = pattern.sub(new, item)
            return item
        if isinstance(item, list):
            return [walk(v) for v in item]
        if isinstance(item, dict):
            return {walk(k) if isinstance(k, str) else k: walk(v) for k, v in item.items()}
        return item

    return walk(value)


def check_scope(db: Any, organization_id: int, host: str) -> Optional[str]:
    """None when ``host`` may be tested, else the reason it may not."""
    from app.services import roe_service
    from app.services.mcp_platform_server import in_scope_host

    if not in_scope_host(db, organization_id, host):
        return f"{host} is not an in-scope asset of this organization (or a subdomain of one)"
    allowed, reason = roe_service.check_target(db, organization_id, host)
    if not allowed:
        return reason or f"{host} is outside the Rules of Engagement"
    return None


def validate_mapping(db: Any, organization_id: int, raw: Dict[str, str],
                     source_text: str) -> Dict[str, str]:
    if not isinstance(raw, dict) or not raw:
        raise RetargetError("host_map needs at least one 'old host': 'new host' entry")
    if len(raw) > MAX_MAPPINGS:
        raise RetargetError(f"at most {MAX_MAPPINGS} host mappings")
    mapping: Dict[str, str] = {}
    problems: List[str] = []
    for old_raw, new_raw in raw.items():
        old, new = normalize_host(old_raw), normalize_host(new_raw)
        if not old or not new:
            raise RetargetError(f"invalid host in mapping {old_raw!r} -> {new_raw!r}")
        if old == new:
            raise RetargetError(f"{old} maps to itself")
        if not _pattern(old).search(source_text):
            raise RetargetError(f"{old} does not appear in the source run")
        reason = check_scope(db, organization_id, new)
        if reason:
            problems.append(reason)
        mapping[old] = new
    if problems:
        raise RetargetError("; ".join(problems))
    return mapping


def _reset_brain(brain: Dict[str, Any], source_session_id: str) -> Dict[str, Any]:
    brain = dict(brain or {})
    for key in DROPPED_BRAIN_KEYS:
        if key in brain:
            brain[key] = []
    now = datetime.utcnow().isoformat() + "Z"
    hypotheses = []
    for hyp in brain.get("hypotheses") or []:
        if not isinstance(hyp, dict):
            continue
        hyp = dict(hyp)
        if hyp.get("status") != "open":
            hyp["reopen_reason"] = f"retargeted from session {source_session_id}"
            hyp["reopen_count"] = int(hyp.get("reopen_count") or 0) + 1
        hyp["status"] = "open"
        hyp["evidence"] = ""
        hyp["close_reason"] = ""
        hyp["closed_at"] = ""
        hyp["updated_at"] = now
        hypotheses.append(hyp)
    brain["hypotheses"] = hypotheses
    notes = list(brain.get("notes") or [])
    notes.append(f"Retargeted from session {source_session_id}; prior evidence is not carried over.")
    brain["notes"] = notes[-200:]
    return brain


def _source_identities(db: Any, organization_id: int, session_id: str) -> List[Any]:
    from app.models.agent_operator_control import AgentSessionCredential as Cred

    return (db.query(Cred).filter(Cred.organization_id == int(organization_id),
                                  Cred.session_id == str(session_id),
                                  Cred.status.in_(("active", "pending_approval")))
            .order_by(Cred.created_at, Cred.id).all())


def _rewrite_target(target: str, mapping: Dict[str, str]) -> str:
    return rewrite(target or "", mapping)


def _target_host(target: str) -> str:
    return normalize_host(target)


def identity_options(db: Any, organization_id: int, session_id: str,
                     host_map: Dict[str, str]) -> Dict[str, Any]:
    """What the operator can map each source identity to. Masked views only."""
    from app.models.agent_operator_control import AgentSessionCredential as Cred
    from app.services.agent.session_credentials import _view

    mapping = {normalize_host(k): normalize_host(v) for k, v in (host_map or {}).items()
               if normalize_host(k) and normalize_host(v)}
    new_hosts = set(mapping.values())
    candidates = []
    if new_hosts:
        rows = (db.query(Cred).filter(Cred.organization_id == int(organization_id),
                                      Cred.session_id != str(session_id),
                                      Cred.status == "active")
                .order_by(Cred.updated_at.desc()).limit(500).all())
        candidates = [r for r in rows if _target_host(r.target) in new_hosts]
    out = []
    for row in _source_identities(db, organization_id, session_id):
        new_target = _rewrite_target(row.target, mapping)
        host = _target_host(new_target)
        out.append({
            "identity": _view(row),
            "new_target": new_target,
            "host_changes": new_target != row.target,
            "existing": [_view(c) for c in candidates if _target_host(c.target) == host][:20],
        })
    return {"identities": out, "actions": list(IDENTITY_ACTIONS)}


def plan_identities(db: Any, organization_id: int, source_session_id: str,
                    mapping: Dict[str, str], identity_map: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Validate the operator's identity map. Returns the identities to create (with
    secrets, in memory only) plus the dropped ones. Raises RetargetError."""
    from app.models.agent_operator_control import AgentSessionCredential as Cred
    from app.services.agent import session_credentials as creds

    identity_map = identity_map or {}
    if not isinstance(identity_map, dict):
        raise RetargetError("identity_map must map identity names to an action")
    sources = {row.name: row for row in _source_identities(db, organization_id, source_session_id)}
    unknown = sorted(set(identity_map) - set(sources))
    if unknown:
        raise RetargetError(f"identity_map names identities the source run does not have: {', '.join(unknown)}")
    plan: List[Dict[str, Any]] = []
    names_used: set = set()
    problems: List[str] = []
    new_hosts = set(mapping.values())
    for name, row in sources.items():
        entry = identity_map.get(name) or {"action": "drop"}
        if not isinstance(entry, dict):
            raise RetargetError(f"identity_map[{name!r}] must be an object")
        action = str(entry.get("action") or "drop")
        if action not in IDENTITY_ACTIONS:
            raise RetargetError(f"identity_map[{name!r}].action must be one of {', '.join(IDENTITY_ACTIONS)}")
        if action == "drop":
            plan.append({"source": name, "action": "drop"})
            continue
        new_name = str(entry.get("name") or name)
        if new_name in names_used:
            raise RetargetError(f"two mapped identities would both be named {new_name!r}")
        names_used.add(new_name)
        role, tenant = row.role or "", row.tenant or ""
        if action == "existing":
            other = (db.query(Cred).filter(Cred.id == str(entry.get("credential_id") or ""),
                                           Cred.organization_id == int(organization_id),
                                           Cred.session_id != str(source_session_id),
                                           Cred.status == "active").first())
            if other is None:
                raise RetargetError(f"identity_map[{name!r}]: credential_id is not an active identity "
                                    "of this organization")
            target = other.target
            try:
                secret = creds.unseal(organization_id, other.session_id, other.id, other.secret_blob)
            except ValueError as exc:
                raise RetargetError(f"identity_map[{name!r}]: {exc}") from exc
            role, tenant = other.role or role, other.tenant or tenant
            if _target_host(target) not in new_hosts:
                raise RetargetError(f"identity_map[{name!r}]: that identity is saved for "
                                    f"{_target_host(target)}, not for a retarget host")
        elif action == "reenter":
            target = str(entry.get("target") or _rewrite_target(row.target, mapping))
            secret = entry.get("secret") if isinstance(entry.get("secret"), dict) else {}
            role = str(entry.get("role") if entry.get("role") is not None else role)
            tenant = str(entry.get("tenant") if entry.get("tenant") is not None else tenant)
        else:  # copy
            if entry.get("acknowledge_secret_copy") is not True:
                raise RetargetError(f"identity_map[{name!r}]: copying a secret to a new host needs "
                                    "acknowledge_secret_copy: true")
            target = _rewrite_target(row.target, mapping)
            try:
                secret = creds.unseal(organization_id, row.session_id, row.id, row.secret_blob)
            except ValueError as exc:
                raise RetargetError(f"identity_map[{name!r}]: {exc}") from exc
        try:
            clean = creds.validate(new_name, target, secret)
        except ValueError as exc:
            raise RetargetError(f"identity_map[{name!r}]: {exc}") from exc
        host = _target_host(target)
        reason = check_scope(db, organization_id, host)
        if reason:
            problems.append(f"identity {name!r}: {reason}")
            continue
        plan.append({"source": name, "action": action, "name": new_name, "target": creds._origin(target),
                     "role": role[:100], "tenant": tenant[:100], "secret": clean,
                     "from_session_id": other.session_id if action == "existing" else source_session_id})
    if problems:
        raise RetargetError("; ".join(problems))
    return plan


def _apply_identities(db: Any, organization_id: int, new_sid: str, plan: List[Dict[str, Any]],
                      user_id: int) -> None:
    from app.models.agent_operator_control import AgentSessionCredential as Cred
    from app.services.agent import session_credentials as creds

    now = datetime.utcnow()
    for item in plan:
        if item["action"] == "drop":
            continue
        row_id = uuid.uuid4().hex
        db.add(Cred(id=row_id, organization_id=int(organization_id), session_id=new_sid,
                    name=item["name"], target=item["target"], role=item["role"], tenant=item["tenant"],
                    status="active", origin="human", version=1,
                    secret_blob=creds.seal(organization_id, new_sid, row_id, item["secret"]),
                    masked=creds.mask(item["secret"]), created_by=f"retarget:user:{user_id}"[:200],
                    approved_by=f"user:{user_id}", created_at=now, updated_at=now))


def identity_summary(plan: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Secret-free view of the identity plan (for the response and the audit row)."""
    return [{k: v for k, v in item.items() if k != "secret"} for item in plan]


def retarget(db: Any, organization_id: int, source_session_id: str, host_map: Dict[str, str], *,
             user_id: int, objective: Optional[str] = None,
             new_session_id: Optional[str] = None,
             identity_map: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Create the new session. Raises RetargetError (422) or LookupError (404)."""
    import json

    from app.models.agent_conversation import AgentConversation
    from app.models.agent_operator_control import AgentOperatorConstraint
    from app.models.agent_run_objects import AgentRunGoal
    from app.services.agent.run_relations import record
    from app.services.agent.run_snapshot import load_run_snapshot, save_run_snapshot

    source = db.query(AgentConversation).filter(
        AgentConversation.session_id == source_session_id,
        AgentConversation.organization_id == int(organization_id)).first()
    if source is None:
        raise LookupError("Conversation not found")
    snapshot = load_run_snapshot(organization_id, source_session_id) or {}
    first_user = next((m.get("content") for m in source.messages or []
                       if isinstance(m, dict) and m.get("role") == "user"), "") or ""
    base_objective = snapshot.get("original_objective") or first_user or source.title or ""
    source_text = json.dumps({"objective": base_objective, "brain": snapshot.get("engagement_brain"),
                              "map": snapshot.get("capability_map"), "title": source.title},
                             default=str)
    mapping = validate_mapping(db, organization_id, host_map, source_text)
    identity_plan = plan_identities(db, organization_id, source_session_id, mapping, identity_map)

    new_sid = (new_session_id or "").strip() or str(uuid.uuid4())
    if len(new_sid) > 64 or db.query(AgentConversation.id).filter(
            AgentConversation.session_id == new_sid).first():
        raise RetargetError("new_session_id is invalid or already used")
    new_objective = (objective or "").strip() or rewrite(base_objective, mapping)
    brain = _reset_brain(rewrite(snapshot.get("engagement_brain") or {}, mapping), source_session_id)
    cmap = rewrite(snapshot.get("capability_map") or {}, mapping)
    todos = rewrite(snapshot.get("todo_list") or [], mapping)

    conv = AgentConversation(
        session_id=new_sid, user_id=int(user_id), organization_id=int(organization_id),
        title=f"Retarget: {rewrite(source.title or '', mapping)}"[:255], mode=source.mode or "agent",
        messages=[{"role": "system", "content": (
            "Retargeted from session " + source_session_id + ": "
            + ", ".join(f"{o} -> {n}" for o, n in mapping.items())
            + ". The engagement brain, map, constraints and goals were cloned; evidence was not."
            + " Test identities were mapped explicitly by the operator (unmapped ones dropped).")}],
        todo_list=todos, is_active=False, category_id=source.category_id)
    db.add(conv)
    constraints = db.query(AgentOperatorConstraint).filter(
        AgentOperatorConstraint.organization_id == int(organization_id),
        AgentOperatorConstraint.session_id == source_session_id,
        AgentOperatorConstraint.active.is_(True)).all()
    for row in constraints:
        db.add(AgentOperatorConstraint(organization_id=int(organization_id), session_id=new_sid,
                                       kind=row.kind, text=rewrite(row.text, mapping),
                                       origin=row.origin, created_by=f"retarget:user:{user_id}",
                                       active=True))
    goals = db.query(AgentRunGoal).filter(AgentRunGoal.organization_id == int(organization_id),
                                          AgentRunGoal.session_id == source_session_id).all()
    for goal in goals:
        db.add(AgentRunGoal(organization_id=int(organization_id), session_id=new_sid,
                            goal_key=goal.goal_key, title=rewrite(goal.title, mapping)[:500],
                            verify=rewrite(goal.verify or "", mapping), status="open",
                            source="retarget", evidence_ids=[], finding_ids=[], note=""))
    _apply_identities(db, organization_id, new_sid, identity_plan, user_id)
    db.commit()
    if brain or cmap:
        save_run_snapshot(organization_id, new_sid, {
            "engagement_brain": brain or None, "capability_map": cmap or None, "todo_list": todos,
            "current_phase": snapshot.get("current_phase"), "original_objective": new_objective})
    relation = record(organization_id, new_sid, "retargeted_from", parent_session_id=source_session_id,
                      detail={"host_map": mapping}, created_by=f"user:{user_id}", db=db)
    first_target = next(iter(mapping.values()))
    return {
        "session_id": new_sid,
        "source_session_id": source_session_id,
        "host_map": mapping,
        "objective": new_objective,
        "target": first_target,
        "cloned": {"hypotheses": len(brain.get("hypotheses") or []), "constraints": len(constraints),
                   "goals": len(goals), "capability_map": bool(cmap),
                   "identities": sum(1 for i in identity_plan if i["action"] != "drop")},
        "identities": identity_summary(identity_plan),
        "relation": relation,
    }
