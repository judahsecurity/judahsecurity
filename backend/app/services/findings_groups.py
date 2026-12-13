"""Findings groups (T24): findings grouped by agent run or by asset tree.

* ``by_run``: findings whose metadata carries an agent ``session_id``, grouped
  per run with the run title, severity counts and the newest items.
* ``by_asset``: severity counts per asset, nested under the asset's root
  domain (``Asset.root_domain``; IPs and other assets without one go under
  their own value).
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional

from sqlalchemy import String, cast, func

SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {s: i for i, s in enumerate(SEVERITIES)}
MAX_ROWS = 5000
ITEMS_PER_GROUP = 25


def _enum(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


def _base(db: Any, organization_id: Optional[int], include_out_of_scope: bool, status: Optional[str]):
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability, VulnerabilityStatus

    query = db.query(Vulnerability).join(Asset, Asset.id == Vulnerability.asset_id)
    if organization_id is not None:
        query = query.filter(Asset.organization_id == int(organization_id))
    if not include_out_of_scope:
        query = query.filter(Asset.in_scope.is_(True))
    if status:
        query = query.filter(Vulnerability.status == VulnerabilityStatus(status))
    return query


def _empty_counts() -> Dict[str, int]:
    return {s: 0 for s in SEVERITIES}


def by_run(db: Any, organization_id: Optional[int], *, include_out_of_scope: bool = False,
           status: Optional[str] = None) -> Dict[str, Any]:
    from app.models.agent_conversation import AgentConversation
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability

    query = (_base(db, organization_id, include_out_of_scope, status)
             .with_entities(Vulnerability.id, Vulnerability.title, Vulnerability.severity,
                            Vulnerability.status, Vulnerability.metadata_, Vulnerability.created_at,
                            Asset.value)
             .filter(cast(Vulnerability.metadata_, String).contains('"session_id"'))
             .order_by(Vulnerability.created_at.desc()).limit(MAX_ROWS))
    groups: Dict[str, Dict[str, Any]] = {}
    for vid, title, severity, vstatus, meta, created_at, asset in query.all():
        meta = meta if isinstance(meta, dict) else {}
        sid = str(meta.get("session_id") or "")
        if not sid:
            continue
        group = groups.setdefault(sid, {"session_id": sid, "title": None, "total": 0,
                                        "by_severity": _empty_counts(), "latest_at": None,
                                        "items": []})
        sev = _enum(severity).lower()
        group["total"] += 1
        group["by_severity"][sev if sev in RANK else "info"] += 1
        stamp = created_at.isoformat() if created_at else None
        if stamp and (group["latest_at"] is None or stamp > group["latest_at"]):
            group["latest_at"] = stamp
        if len(group["items"]) < ITEMS_PER_GROUP:
            group["items"].append({"id": vid, "title": title, "severity": sev,
                                   "status": _enum(vstatus), "asset": asset})
    if groups:
        conv_query = db.query(AgentConversation.session_id, AgentConversation.title).filter(
            AgentConversation.session_id.in_(list(groups)))
        if organization_id is not None:
            conv_query = conv_query.filter(AgentConversation.organization_id == int(organization_id))
        for sid, title in conv_query.all():
            groups[sid]["title"] = title
    ordered = sorted(groups.values(), key=lambda g: g["latest_at"] or "", reverse=True)
    for group in ordered:
        group["exists"] = group["title"] is not None
    return {"by": "run", "groups": ordered, "total_runs": len(ordered)}


def by_asset(db: Any, organization_id: Optional[int], *, include_out_of_scope: bool = False,
             status: Optional[str] = None) -> Dict[str, Any]:
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability

    rows = (_base(db, organization_id, include_out_of_scope, status)
            .with_entities(Asset.id, Asset.value, Asset.root_domain, Asset.asset_type,
                           Vulnerability.severity, func.count(Vulnerability.id))
            .group_by(Asset.id, Asset.value, Asset.root_domain, Asset.asset_type, Vulnerability.severity)
            .all())
    assets: Dict[int, Dict[str, Any]] = {}
    for aid, value, root, atype, severity, count in rows:
        node = assets.setdefault(aid, {"asset_id": aid, "value": value,
                                       "asset_type": _enum(atype), "root": (root or value or "").lower(),
                                       "total": 0, "by_severity": _empty_counts()})
        sev = _enum(severity).lower()
        node["by_severity"][sev if sev in RANK else "info"] += int(count)
        node["total"] += int(count)
    roots: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"total": 0, "by_severity": _empty_counts(),
                                                            "assets": []})
    for node in assets.values():
        root = roots[node["root"]]
        root["total"] += node["total"]
        for sev, n in node["by_severity"].items():
            root["by_severity"][sev] += n
        root["assets"].append(node)

    def weight(item: Dict[str, Any]) -> tuple:
        counts = item["by_severity"]
        return tuple(-counts[s] for s in SEVERITIES) + (-item["total"],)

    tree: List[Dict[str, Any]] = []
    for name, root in roots.items():
        root["assets"].sort(key=weight)
        tree.append({"root": name, **root})
    tree.sort(key=weight)
    return {"by": "asset", "groups": tree, "total_assets": len(assets)}
