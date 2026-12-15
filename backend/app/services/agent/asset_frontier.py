"""Coverage frontier across assets (E17).

For a run whose scope spans several hosts, ``coverage_cells`` tracks what was
tested on each surface but nothing lists the in-scope organization assets the
run has not touched at all. This module answers that:

* **In scope.** Active organization assets (domains, subdomains, URLs, IPs)
  whose host equals a scope host or is a subdomain of one.
* **Tested.** An asset counts as tested when the run recorded HTTP traffic to
  its host, a graph node (fact, finding, dispatch, hypothesis) is anchored to
  it, or a hypothesis on its host left the ``open`` state.
* **Waived.** An operator can exclude an asset from the frontier with a
  reason (``AgentCoverageWaiver``), for this session or org-wide. Waivers are
  created and revoked only through the API (analyst role) and audited; the
  agent cannot waive coverage.

``list_untested_assets`` is a read-only agent tool; the planner block lists
the frontier only with ``AGENT_PLANNER_MEMORY_BLOCK`` on.

Idea borrowed from ARTEX (agent/coverage_frontier.go); independent
implementation.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional, Set
from urllib.parse import urlsplit

from app.services.agent import engine_store
from app.services.agent.engine_store import clip, iso, now

logger = logging.getLogger(__name__)

MAX_ASSETS = 2000
_HOST_TYPES = ("DOMAIN", "SUBDOMAIN", "URL", "IP_ADDRESS")
_INACTIVE = ("inactive", "archived")


def _waiver_model():
    from app.models.agent_engine_memory import AgentCoverageWaiver

    return AgentCoverageWaiver


def host_of(value: Any) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if "://" not in text:
        text = "http://" + text
    try:
        return (urlsplit(text).hostname or "").strip(".")
    except ValueError:
        return ""


def _in_scope(host: str, scope_hosts: Set[str]) -> bool:
    return any(host == s or host.endswith("." + s) for s in scope_hosts if s)


def _enum_value(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


def in_scope_assets(organization_id: int, scope_hosts: Iterable[str], db: Any = None) -> List[Dict[str, Any]]:
    from app.models.asset import Asset

    scope = {host_of(h) for h in scope_hosts or [] if host_of(h)}
    if not scope:
        return []
    out = []
    with engine_store.session(db) as s:
        rows = (s.query(Asset).filter(Asset.organization_id == int(organization_id))
                .order_by(Asset.id).limit(MAX_ASSETS * 5).all())
        for asset in rows:
            if _enum_value(asset.asset_type) not in _HOST_TYPES:
                continue
            if _enum_value(asset.status) in _INACTIVE:
                continue
            host = host_of(asset.value)
            if host and _in_scope(host, scope):
                out.append({"asset_id": asset.id, "value": asset.value, "host": host,
                            "type": _enum_value(asset.asset_type)})
            if len(out) >= MAX_ASSETS:
                break
    return out


def active_waivers(organization_id: int, session_id: str = "", db: Any = None) -> List[Dict[str, Any]]:
    model = _waiver_model()
    with engine_store.session(db) as s:
        query = s.query(model).filter(model.organization_id == int(organization_id),
                                      model.revoked_at.is_(None))
        rows = query.order_by(model.id).all()
    return [waiver_to_dict(r) for r in rows if r.session_id in (None, "", session_id)]


def waiver_to_dict(row: Any) -> Dict[str, Any]:
    return {"id": row.id, "session_id": row.session_id, "asset_id": row.asset_id,
            "asset_value": row.asset_value or "", "reason": row.reason,
            "created_by": row.created_by or "", "created_at": iso(row.created_at),
            "revoked_at": iso(row.revoked_at), "revoked_by": row.revoked_by or "",
            "scope": "organization" if not row.session_id else "session"}


def add_waiver(organization_id: int, *, asset_id: int, reason: str, session_id: str = "",
               created_by: str = "", db: Any = None) -> Dict[str, Any]:
    from app.models.asset import Asset

    reason = clip(reason, 1000)
    if len(reason) < 8:
        raise ValueError("reason must say why the asset is waived (at least 8 characters)")
    with engine_store.session(db) as s:
        asset = (s.query(Asset).filter(Asset.id == int(asset_id),
                                       Asset.organization_id == int(organization_id)).first())
        if asset is None:
            raise LookupError("asset not found")
        model = _waiver_model()
        row = model(organization_id=int(organization_id), session_id=(session_id or None),
                    asset_id=asset.id, asset_value=str(asset.value)[:500], reason=reason,
                    created_by=clip(created_by, 200) or None, created_at=now())
        s.add(row)
        s.commit()
        s.refresh(row)
        _device_gate_changed(organization_id)
        return waiver_to_dict(row)


def revoke_waiver(organization_id: int, waiver_id: int, *, revoked_by: str = "",
                  db: Any = None) -> Optional[Dict[str, Any]]:
    model = _waiver_model()
    with engine_store.session(db) as s:
        row = (s.query(model).filter(model.id == int(waiver_id),
                                     model.organization_id == int(organization_id)).first())
        if row is None:
            return None
        if row.revoked_at is None:
            row.revoked_at = now()
            row.revoked_by = clip(revoked_by, 200) or None
            s.commit()
            s.refresh(row)
            _device_gate_changed(organization_id)
        return waiver_to_dict(row)


def _device_gate_changed(organization_id: Any) -> None:
    """A waiver can release an app's device cells (g1 device_gate)."""
    try:
        from app.services.agent import device_gate

        device_gate.invalidate(organization_id)
    except Exception:
        pass


def tested_from_graph(organization_id: int, session_id: str, db: Any = None) -> Set[int]:
    from app.models.agent_engine_memory import AgentGraphNode

    out: Set[int] = set()
    with engine_store.session(db) as s:
        rows = (s.query(AgentGraphNode.asset_ids, AgentGraphNode.kind, AgentGraphNode.status)
                .filter(AgentGraphNode.organization_id == int(organization_id),
                        AgentGraphNode.session_id == str(session_id)).all())
    for asset_ids, kind, status in rows:
        if kind in ("goal", "wait", "hint"):
            continue
        if kind == "intent" and (status or "open") == "open":
            continue
        out.update(int(a) for a in (asset_ids or []) if str(a).isdigit())
    return out


def _with_run_assets(assets: List[Dict[str, Any]],
                     run_assets: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = list(run_assets or [])
    if not rows:
        return assets
    detached = {r.get("host") for r in rows if r.get("detached")}
    by_host = {r.get("host"): r for r in rows if not r.get("detached") and r.get("host")}
    out = []
    seen_ids, seen_hosts = set(), set()
    for asset in assets:
        if asset["host"] in detached:
            continue
        run = by_host.get(asset["host"])
        out.append({**asset, "run_source": run["source"]} if run else asset)
        seen_ids.add(asset["asset_id"])
        seen_hosts.add(asset["host"])
    for host, run in by_host.items():
        if host in seen_hosts or (run.get("asset_id") and run["asset_id"] in seen_ids):
            continue
        if len(out) >= MAX_ASSETS:
            break
        out.append({"asset_id": run.get("asset_id"), "value": run.get("value") or host,
                    "host": host, "type": "RUN", "run_source": run.get("source") or ""})
        seen_hosts.add(host)
    return out


def frontier(organization_id: int, session_id: str, *, scope_hosts: Iterable[str],
             tested_hosts: Iterable[str] = (), tested_asset_ids: Iterable[int] = (),
             run_assets: Iterable[Dict[str, Any]] = (), db: Any = None) -> Dict[str, Any]:
    """In-scope assets split into tested, waived and untested.

    ``run_assets`` (f7, the per-run asset set) widens the universe: hosts in the
    run set that the inventory does not cover are listed too (``asset_id`` may
    be None), and hosts an operator detached from the run are left out.
    """
    assets = _with_run_assets(in_scope_assets(organization_id, scope_hosts, db=db), run_assets)
    hosts = {host_of(h) for h in tested_hosts or [] if host_of(h)}
    tested_ids = set(int(a) for a in tested_asset_ids or [])
    try:
        tested_ids |= tested_from_graph(organization_id, session_id, db=db)
    except Exception:
        logger.debug("graph anchors unavailable", exc_info=True)
    waivers = {w["asset_id"]: w for w in active_waivers(organization_id, session_id, db=db)}
    untested, waived, tested = [], [], []
    for asset in assets:
        if asset["asset_id"] in waivers:
            waived.append({**asset, "waiver_id": waivers[asset["asset_id"]]["id"],
                           "reason": waivers[asset["asset_id"]]["reason"]})
        elif asset["asset_id"] in tested_ids or asset["host"] in hosts:
            tested.append(asset)
        else:
            untested.append(asset)
    return {"total": len(assets), "tested": len(tested), "waived": waived,
            "untested": untested, "tested_assets": tested}


def frontier_for_manager(manager: Any, organization_id: int, session_id: str,
                         extra_scope: Iterable[str] = ()) -> Dict[str, Any]:
    """Frontier using the tools manager's scope, recorded traffic and brain."""
    scope: Set[str] = set()
    for item in list(getattr(manager, "_assessment_scope", set()) or []) + list(extra_scope or []):
        if host_of(item):
            scope.add(host_of(item))
    brain = getattr(manager, "_engagement_brain", None) or {}
    if isinstance(brain, dict) and brain.get("target"):
        scope.add(host_of(brain.get("target")))
    fallback = getattr(manager, "_fallback_target", "")
    if fallback:
        scope.add(host_of(fallback))
    scope.discard("")
    tested_hosts: Set[str] = set()
    try:
        from app.services.agent.evidence_store import evidence_store

        for row in evidence_store(manager).index().hosts(limit=2000):
            tested_hosts.add(host_of(row.get("host")))
    except Exception:
        logger.debug("traffic hosts unavailable", exc_info=True)
    if isinstance(brain, dict):
        for hyp in brain.get("hypotheses") or []:
            if isinstance(hyp, dict) and hyp.get("status") not in (None, "", "open"):
                tested_hosts.add(host_of(hyp.get("target")))
    tested_hosts.discard("")
    run_rows: List[Dict[str, Any]] = []
    try:
        from app.services.agent import run_assets

        if run_assets.enabled():
            run_rows = run_assets.sync_for_manager(manager, organization_id, session_id, scope)
    except Exception:
        logger.debug("run asset set unavailable", exc_info=True)
    return frontier(organization_id, session_id, scope_hosts=scope, tested_hosts=tested_hosts,
                    run_assets=run_rows)


def frontier_block(result: Dict[str, Any], limit: int = 10) -> str:
    untested = result.get("untested") or []
    if result.get("total", 0) < 2 or not untested:
        return ""
    lines = [f"- #{a['asset_id']} {a['value']}" if a.get("asset_id") else f"- (run) {a['value']}"
             for a in untested[:limit]]
    more = len(untested) - limit
    if more > 0:
        lines.append(f"- … and {more} more (list_untested_assets)")
    return (f"## Untested in-scope assets ({len(untested)} of {result['total']})\n"
            "No traffic, finding or settled card touches these yet. Cover them or say why not.\n"
            + "\n".join(lines))


__all__ = ["active_waivers", "add_waiver", "frontier", "frontier_block", "frontier_for_manager",
           "in_scope_assets", "revoke_waiver"]
