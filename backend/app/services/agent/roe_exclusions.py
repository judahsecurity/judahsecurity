"""The Rules of Engagement exclusion list (``scope_out``), enforced on agent calls.

The organization's RoE has ``scope_out`` rules (hostnames, ``*.`` wildcards,
CIDRs) that ``roe_service.check_target`` enforces when a scan is created. The
agent's tools did not check them, so a call could reach a host the operator
excluded. This refuses any agent tool call whose arguments name an excluded
host or address, before it runs, whatever the session scope says.

ARTEX checks asset block rules before scope (intercept/target_gate.go);
independent implementation. Resolved addresses are not checked here: the
forward proxy and probe-egress pin and check addresses for traffic they carry.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

CACHE_SECONDS = 60.0


def _rules(manager: Any, organization_id: Optional[int]) -> List[str]:
    if not organization_id:
        return []
    cache = getattr(manager, "_roe_scope_out_cache", None)
    now = time.monotonic()
    if isinstance(cache, tuple) and cache[0] == organization_id and now - cache[1] < CACHE_SECONDS:
        return cache[2]
    rules: List[str] = []
    try:
        from app.db.database import SessionLocal
        from app.services.roe_service import is_enabled, load_roe

        db = SessionLocal()
        try:
            roe = load_roe(db, int(organization_id)) or {}
        finally:
            db.close()
        if is_enabled(roe):
            rules = [str(r).strip() for r in roe.get("scope_out") or [] if str(r).strip()]
    except Exception:
        rules = []
    try:
        setattr(manager, "_roe_scope_out_cache", (organization_id, now, rules))
    except Exception:
        pass
    return rules


def excluded(manager: Any, organization_id: Optional[int], tool_args: Any,
             rules: Optional[List[str]] = None) -> Optional[Tuple[str, str]]:
    """(host, rule) when the call names an excluded host, else None."""
    from app.services.agent.governance.risk_scorer import hosts_in
    from app.services.roe_service import _host_matches

    rules = rules if rules is not None else _rules(manager, organization_id)
    if not rules:
        return None
    for host in hosts_in(tool_args if isinstance(tool_args, dict) else {}):
        for rule in rules:
            if _host_matches(host, rule):
                return host, rule
    return None


def refusal(tool_name: str, hit: Tuple[str, str]) -> Dict[str, Any]:
    host, rule = hit
    return {"success": False, "blocked": True, "error": "roe_excluded",
            "output": (f"{tool_name} was not sent: {host} matches the Rules of Engagement "
                       f"exclusion '{rule}'. Excluded targets are never tested.")}


__all__ = ["excluded", "refusal"]
