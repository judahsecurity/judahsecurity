"""Capability ledger (E15).

A capability is "who can do what to which object, given which precondition":
``holder`` (identity or role, e.g. ``anonymous``, ``user_a``), ``verb``
(``read``, ``write``, ``delete``, ``execute``, ``impersonate`` …), ``object``
(a route, resource or record class) and an optional ``precondition``. Its
``status`` is:

* ``held``: demonstrated in this run, with proving ids (evidence or finding
  ids);
* ``required``: needed for a planned line of attack and not yet held;
* ``closed``: tested and refused, with a ``close_reason``.

The commander records capabilities with ``record_capability``; specialists'
directives are checked against closed ones before they run. In shadow mode
(default) a directive that assumes a closed capability is only logged; with
``AGENT_CAPABILITY_STRICT`` on it is refused with a blocked report
(``rewrite_hint=capability_closed``) so the planner re-plans instead of
spending a specialist on a door already found shut.

A ``held`` capability without proving ids is refused: holding must be shown.
Every status change is kept in ``history``.

Idea borrowed from ARTEX (agent/capability.go); independent implementation.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, Iterable, List, Optional

from app.services.agent import engine_store
from app.services.agent.engine_store import clip, iso, now

logger = logging.getLogger(__name__)

STATUSES = ("held", "required", "closed")
MAX_PER_SESSION = 500


class CapabilityError(ValueError):
    pass


def strict_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_CAPABILITY_STRICT", False))


def _model():
    from app.models.agent_engine_memory import AgentCapability

    return AgentCapability


def _norm(value: Any) -> str:
    return " ".join(str(value or "").strip().lower().split())


def capability_key(holder: str, verb: str, obj: str, precondition: str = "") -> str:
    return engine_store.digest(_norm(holder), _norm(verb), _norm(obj), _norm(precondition))


def to_dict(row: Any) -> Dict[str, Any]:
    return {
        "id": row.id,
        "status": row.status,
        "holder": row.holder,
        "verb": row.verb,
        "object": row.object,
        "precondition": row.precondition or "",
        "evidence": row.evidence or "",
        "close_reason": row.close_reason or "",
        "proving_ids": list(row.proving_ids or []),
        "verified": bool(row.verified),
        "origin": row.origin,
        "history": list(row.history or [])[-10:],
        "created_at": iso(row.created_at),
        "updated_at": iso(row.updated_at),
    }


def record_capability(organization_id: int, session_id: str, *, status: str, holder: str,
                      verb: str, object: str, precondition: str = "", evidence: str = "",
                      close_reason: str = "", proving_ids: Any = None, origin: str = "agent",
                      db: Any = None) -> Dict[str, Any]:
    status = _norm(status)
    if status not in STATUSES:
        raise CapabilityError(f"status must be one of {', '.join(STATUSES)}")
    holder, verb, obj = clip(holder, 128), clip(verb, 64), clip(object, 300)
    if not holder or not verb or not obj:
        raise CapabilityError("holder, verb and object are required")
    proving = engine_store.str_list(proving_ids, limit=12, width=64)
    if status == "held" and not proving:
        raise CapabilityError("a held capability needs proving_ids (evidence or finding ids)")
    if status == "closed" and not (close_reason or evidence).strip():
        raise CapabilityError("a closed capability needs close_reason")
    key = capability_key(holder, verb, obj, precondition)
    model = _model()
    stamp = now()
    with engine_store.session(db) as s:
        row = (s.query(model).filter(model.organization_id == int(organization_id),
                                     model.session_id == str(session_id),
                                     model.key == key).first())
        if row is None:
            count = (s.query(model).filter(model.organization_id == int(organization_id),
                                           model.session_id == str(session_id)).count())
            if count >= MAX_PER_SESSION:
                raise CapabilityError("capability ledger is full for this session")
            row = model(organization_id=int(organization_id), session_id=str(session_id),
                        key=key, status=status, holder=holder, verb=verb, object=obj,
                        precondition=clip(precondition, 500) or None, origin=origin,
                        history=[], created_at=stamp)
            s.add(row)
            previous = ""
        else:
            previous = row.status
        row.status = status
        row.evidence = (str(evidence or "")[:4000] or row.evidence)
        row.close_reason = clip(close_reason, 500) or (row.close_reason if status == "closed" else None)
        if proving:
            merged = list(row.proving_ids or [])
            merged.extend(p for p in proving if p not in merged)
            row.proving_ids = merged[:24]
        row.verified = bool(status == "held" and row.proving_ids)
        history = list(row.history or [])
        if previous != status:
            history.append({"from": previous, "to": status, "at": stamp.isoformat(),
                            "origin": origin})
        row.history = history[-30:]
        row.updated_at = stamp
        s.commit()
        s.refresh(row)
        cap = to_dict(row)
        try:
            _mirror(organization_id, session_id, cap, s)
        except Exception:
            logger.debug("capability graph mirror failed", exc_info=True)
        return cap


def _mirror(organization_id: int, session_id: str, cap: Dict[str, Any], db: Any) -> None:
    from app.services.agent import exploration_graph

    if not exploration_graph.enabled():
        return
    ref = f"capability:{cap['id']}"
    title = f"{cap['holder']} can {cap['verb']} {cap['object']}"
    if cap["precondition"]:
        title += f" (if {cap['precondition']})"
    exploration_graph.upsert_node(
        organization_id, session_id, ref=ref, kind="capability", title=title,
        status=cap["status"], origin="agent",
        payload={"proving_ids": cap["proving_ids"], "close_reason": cap["close_reason"]}, db=db)
    for pid in cap["proving_ids"]:
        if str(pid).isdigit():
            exploration_graph.link_refs(organization_id, session_id, f"finding:{pid}", ref,
                                        "proves", db=db)


def list_capabilities(organization_id: int, session_id: str, *, status: str = "",
                      db: Any = None) -> List[Dict[str, Any]]:
    model = _model()
    with engine_store.session(db) as s:
        query = s.query(model).filter(model.organization_id == int(organization_id),
                                      model.session_id == str(session_id))
        if status:
            query = query.filter(model.status == status)
        return [to_dict(r) for r in query.order_by(model.id).limit(MAX_PER_SESSION).all()]


def format_block(capabilities: Iterable[Dict[str, Any]], limit: int = 16) -> str:
    rows = list(capabilities or [])
    if not rows:
        return ""
    order = {"held": 0, "required": 1, "closed": 2}
    rows.sort(key=lambda c: (order.get(c["status"], 3), -int(c["id"])))
    lines = []
    for cap in rows[:limit]:
        line = f"- [{cap['status']}] {cap['holder']} {cap['verb']} {cap['object']}"
        if cap["precondition"]:
            line += f" (if {clip(cap['precondition'], 80)})"
        if cap["status"] == "closed" and cap["close_reason"]:
            line += f": closed because {clip(cap['close_reason'], 120)}"
        if cap["status"] == "held" and cap["proving_ids"]:
            line += f" (proof: {', '.join(cap['proving_ids'][:3])})"
        lines.append(line)
    return ("## Capability ledger\nDo not plan work that assumes a closed capability unless you "
            "have new evidence; build on held ones.\n" + "\n".join(lines))


_WORD = re.compile(r"[a-z0-9_./{}:-]+")


def _tokens(text: str) -> set:
    return set(_WORD.findall(_norm(text)))


def directive_conflicts(directive: Any, closed: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Closed capabilities a directive assumes.

    A directive assumes ``holder verb object`` when the object text appears in
    its goal/assumption/test/target, the verb appears in that text, and the
    holder is one of its allowed identities or appears in the text.
    """
    if directive is None:
        return []
    text = " ".join(str(getattr(directive, name, "") or "") for name in
                    ("goal", "assumption", "test", "target"))
    norm = _norm(text)
    tokens = _tokens(text)
    identities = {_norm(i) for i in (getattr(directive, "allowed_identities", None) or [])}
    hits = []
    for cap in closed or []:
        if cap.get("status") != "closed":
            continue
        obj = _norm(cap.get("object"))
        verb = _norm(cap.get("verb"))
        holder = _norm(cap.get("holder"))
        if not obj or obj not in norm:
            continue
        if verb not in tokens and verb not in norm:
            continue
        if holder not in identities and holder not in tokens:
            continue
        hits.append(cap)
    return hits


def check_directive(organization_id: Optional[int], session_id: str,
                    directive: Any) -> Optional[Dict[str, Any]]:
    """Return a refusal dict in strict mode when the directive assumes a closed capability.

    In shadow mode a conflict is logged and None is returned.
    """
    if not organization_id or not session_id or directive is None:
        return None
    try:
        closed = list_capabilities(int(organization_id), session_id, status="closed")
    except Exception:
        logger.debug("capability check skipped", exc_info=True)
        return None
    conflicts = directive_conflicts(directive, closed)
    if not conflicts:
        return None
    described = [f"{c['holder']} {c['verb']} {c['object']}" for c in conflicts[:3]]
    if not strict_enabled():
        logger.info("capability ledger (shadow): directive for %s assumes closed %s",
                    getattr(directive, "specialist", "?"), described)
        return None
    return {"conflicts": conflicts[:3],
            "reason": "assumes closed capability: " + "; ".join(described)}


__all__ = ["CapabilityError", "STATUSES", "check_directive", "directive_conflicts",
           "format_block", "list_capabilities", "record_capability", "strict_enabled"]
