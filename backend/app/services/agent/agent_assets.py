"""Scope checks for assets the agent inserts (f6, audit item: add_asset).

Before f6, ``add_asset`` wrote any host the model named into the inventory,
monitored. Now every value is classified first:

``blocked``
    an asset block/allow rule (``asset_scope_rules``, org or this run)
    refuses it. Recorded as a fact, never an asset.
``out_of_scope``
    the organization's scope refuses it: an RoE ``scope_out`` exclusion, an
    enforced RoE ``scope_in`` that does not cover it, or it is under no
    in-scope domain / netblock of the org and not under a host of this run.
    Recorded as a fact (or an agent note when the fact store refuses).
``org_scope``
    in the organization's scope but outside the run's declared scope (the
    run's scope hosts, seed target, identities and target-gate exemptions,
    and names below them). The tool gate asks a person first (policy name
    ``add_asset_out_of_run_scope``, ``confirm`` unless an admin set it); once
    approved the asset is inserted **unmonitored**.
``run_scope``
    in the run's declared scope and the org's scope: inserted, monitored.
``rules_unavailable``
    the asset rules could not be read: nothing is inserted (fail closed).

All functions here are blocking (database); call them off the event loop.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Any, Dict, Iterable, Optional

logger = logging.getLogger(__name__)

OUT_OF_RUN_SCOPE_POLICY = "add_asset_out_of_run_scope"
INSERT_DECISIONS = ("run_scope", "org_scope")


def _norm(value: str) -> str:
    from app.services.import_scope import normalize_host

    return normalize_host(value)


def in_run_scope(host: str, run_hosts: Iterable[str]) -> bool:
    """Exact, ``*.`` wildcard, or (for names) a subdomain of a run host."""
    host = _norm(host)
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    for raw in run_hosts or ():
        item = str(raw or "").strip().lower().rstrip(".")
        if not item:
            continue
        if item.startswith("*."):
            base = item[2:]
            if not is_ip and host.endswith("." + base):
                return True
            continue
        item = _norm(item)
        if host == item:
            return True
        if not is_ip and item and host.endswith("." + item):
            return True
    return False


def classify(db: Any, organization_id: int, value: str, *, session_id: Optional[str] = None,
             run_hosts: Iterable[str] = ()) -> Dict[str, Any]:
    """``{"host", "decision", "reason"}`` for one agent-supplied asset value."""
    from app.services.asset_scope_rules import AssetRulesUnavailable
    from app.services.import_scope import ImportScope

    host = _norm(value)
    if not host:
        return {"host": "", "decision": "out_of_scope", "reason": "no host in the value"}
    run_hosts = [h for h in (run_hosts or ()) if h]
    try:
        scope = ImportScope.load(db, int(organization_id), session_id or None)
    except AssetRulesUnavailable as exc:
        return {"host": host, "decision": "rules_unavailable", "reason": str(exc)}
    if scope.rules is not None:
        allowed, why, rule_id = scope.rules.evaluate(host)
        if not allowed:
            return {"host": host, "decision": "blocked", "reason": why, "rule_id": rule_id}
    # The run's own hosts count as in-scope roots (as for Android ingest), but
    # RoE exclusions and an enforced RoE scope_in still win in scope.check.
    for raw in run_hosts:
        item = _norm(str(raw).lstrip("*."))
        if not item:
            continue
        try:
            ipaddress.ip_address(item)
            scope.ips.add(item)
        except ValueError:
            scope.roots.add(item)
    ok, reason = scope.check(host)
    if not ok:
        return {"host": host, "decision": "out_of_scope", "reason": reason}
    if in_run_scope(host, run_hosts):
        return {"host": host, "decision": "run_scope", "reason": "in the run's declared scope"}
    return {"host": host, "decision": "org_scope",
            "reason": f"in the organization's scope ({reason}) but outside this run's declared scope"}


def classify_standalone(organization_id: int, value: str, *, session_id: Optional[str] = None,
                        run_hosts: Iterable[str] = ()) -> Dict[str, Any]:
    from app.db.database import SessionLocal

    db = SessionLocal()
    try:
        return classify(db, organization_id, value, session_id=session_id, run_hosts=run_hosts)
    except Exception as exc:  # unreadable scope: fail closed
        logger.warning("add_asset scope check failed (%s)", type(exc).__name__)
        return {"host": _norm(value), "decision": "rules_unavailable",
                "reason": f"scope could not be checked ({type(exc).__name__})"}
    finally:
        db.close()


def record_refused(organization_id: int, session_id: Optional[str], host: str, reason: str,
                   *, description: str = "", db: Any = None) -> str:
    """Record a host the agent named but may not add. Returns ``fact``, ``note`` or ``''``."""
    summary = f"Agent named host {host} as an asset; not added ({reason})"[:480]
    detail = (description or "")[:2000]
    if session_id:
        try:
            from app.services.agent import fact_store

            result = fact_store.record_fact(
                int(organization_id), str(session_id), summary=summary, source="inference",
                outcome="neutral", detail=detail, observation_scope={"host": host},
                origin="agent", origin_detail="add_asset:refused")
            return "fact" if not result.get("duplicate") else ""
        except Exception:
            logger.debug("add_asset: fact refused; using a note", exc_info=True)
    from app.db.database import SessionLocal
    from app.models.agent_note import AgentNote

    own = db is None
    db = db or SessionLocal()
    try:
        exists = (db.query(AgentNote.id)
                  .filter(AgentNote.organization_id == int(organization_id),
                          AgentNote.session_id == (str(session_id) if session_id else None),
                          AgentNote.category == "asset_refused",
                          AgentNote.target == host[:512]).first())
        if exists:
            return ""
        db.add(AgentNote(organization_id=int(organization_id),
                         session_id=str(session_id) if session_id else None,
                         category="asset_refused", content=(summary + (". " + detail if detail else ""))[:4000],
                         target=host[:512]))
        db.commit()
        return "note"
    except Exception:
        db.rollback()
        logger.debug("add_asset: note refused", exc_info=True)
        return ""
    finally:
        if own:
            db.close()


__all__ = ["INSERT_DECISIONS", "OUT_OF_RUN_SCOPE_POLICY", "classify", "classify_standalone",
           "in_run_scope", "record_refused"]
