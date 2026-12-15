"""Per-run asset set (E17, f7).

The coverage frontier (``asset_frontier``) works from the organization's
inventory: in-scope assets the run has not touched. A run also has its own
set of hosts it targets or reached, which may not be in the inventory yet.
This module keeps that set in ``agent_run_assets``:

* **scope**: hosts of the run's declared scope (session scope, seed target,
  engagement brain target), synced when the frontier is computed in the run.
* **agent_added**: hosts the agent added with ``add_asset`` in this run.
* **touched**: hosts the run recorded traffic to (evidence index), with the
  exchange count.
* **operator**: hosts an analyst attached through the API.

An analyst can detach a host; it then stays out of the set (and out of the
run's frontier) until attached again. Everything is per (organization,
session); rows are only read or written with the caller's organization id.

``AGENT_RUN_ASSET_SET`` (default on) turns the sync and the frontier
widening on. The read API works either way.

Idea borrowed from ARTEX (task asset links); independent implementation.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional, Set

from app.services.agent import engine_store
from app.services.agent.engine_store import clip, iso, now

logger = logging.getLogger(__name__)

SOURCES = ("touched", "scope", "agent_added", "operator")
_RANK = {name: i for i, name in enumerate(SOURCES)}
MAX_RUN_ASSETS = 1000


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_RUN_ASSET_SET", True))


def _model():
    from app.models.agent_run_asset import AgentRunAsset

    return AgentRunAsset


def _host(value: Any) -> str:
    from app.services.agent.asset_frontier import host_of

    return host_of(value)[:255]


def to_dict(row: Any) -> Dict[str, Any]:
    return {"id": row.id, "host": row.host, "value": row.value, "asset_id": row.asset_id,
            "source": row.source, "summary": row.summary or "",
            "touch_count": int(row.touch_count or 0), "first_seen": iso(row.first_seen),
            "last_seen": iso(row.last_seen), "attached_by": row.attached_by or "",
            "detached": row.detached_at is not None, "detached_at": iso(row.detached_at),
            "detached_by": row.detached_by or ""}


def _inventory_ids(s: Any, organization_id: int, hosts: Iterable[str]) -> Dict[str, int]:
    """Inventory asset ids of this organization whose host is one of ``hosts``."""
    from app.models.asset import Asset

    wanted = {h for h in hosts if h}
    if not wanted:
        return {}
    out: Dict[str, int] = {}
    rows = (s.query(Asset.id, Asset.value).filter(Asset.organization_id == int(organization_id))
            .order_by(Asset.id).limit(20000).all())
    for asset_id, value in rows:
        host = _host(value)
        if host in wanted and host not in out:
            out[host] = int(asset_id)
    return out


def _apply(row: Any, source: str, *, touches: int, summary: str, when: Any) -> bool:
    changed = False
    if _RANK.get(source, 0) > _RANK.get(row.source or "", -1):
        row.source = source
        changed = True
    if touches and touches > int(row.touch_count or 0):
        row.touch_count = int(touches)
        changed = True
    if summary and not row.summary:
        row.summary = summary
        changed = True
    if changed:
        row.last_seen = when
    return changed


def note(organization_id: int, session_id: str, entries: Iterable[Dict[str, Any]],
         db: Any = None) -> int:
    """Upsert entries ``{value, source, touches?, summary?}``; returns rows written.

    Detached hosts are left alone: only an operator attach brings them back.
    """
    model = _model()
    org, sid = int(organization_id), str(session_id or "")[:64]
    if not org or not sid:
        return 0
    wanted: Dict[str, Dict[str, Any]] = {}
    for entry in entries or []:
        source = entry.get("source") if entry.get("source") in _RANK else "touched"
        host = _host(entry.get("value"))
        if not host:
            continue
        prev = wanted.get(host)
        if prev is None or _RANK[source] > _RANK[prev["source"]]:
            wanted[host] = {"value": str(entry.get("value") or host)[:500], "source": source,
                            "touches": int(entry.get("touches") or 0),
                            "summary": clip(entry.get("summary") or "", 500)}
        elif entry.get("touches"):
            prev["touches"] = max(prev["touches"], int(entry["touches"]))
    if not wanted:
        return 0
    written = 0
    with engine_store.session(db) as s:
        existing = {r.host: r for r in s.query(model).filter(
            model.organization_id == org, model.session_id == sid).all()}
        fresh = [h for h in wanted if h not in existing]
        room = max(0, MAX_RUN_ASSETS - len(existing))
        ids = _inventory_ids(s, org, fresh[:room]) if fresh and room else {}
        when = now()
        for host, item in wanted.items():
            row = existing.get(host)
            if row is not None:
                if row.detached_at is None and _apply(row, item["source"], touches=item["touches"],
                                                      summary=item["summary"], when=when):
                    written += 1
                continue
            if room <= 0:
                continue
            room -= 1
            s.add(model(organization_id=org, session_id=sid, host=host, value=item["value"],
                        asset_id=ids.get(host), source=item["source"],
                        summary=item["summary"] or None, touch_count=item["touches"],
                        first_seen=when, last_seen=when))
            written += 1
        if written:
            s.commit()
    return written


def list_assets(organization_id: int, session_id: str, *, include_detached: bool = True,
                db: Any = None) -> List[Dict[str, Any]]:
    model = _model()
    with engine_store.session(db) as s:
        query = s.query(model).filter(model.organization_id == int(organization_id),
                                      model.session_id == str(session_id))
        if not include_detached:
            query = query.filter(model.detached_at.is_(None))
        rows = query.order_by(model.id).limit(MAX_RUN_ASSETS).all()
        return [to_dict(r) for r in rows]


def attach(organization_id: int, session_id: str, *, value: str = "",
           asset_id: Optional[int] = None, summary: str = "", attached_by: str = "",
           db: Any = None) -> Dict[str, Any]:
    """Operator attach (revives a detached host). LookupError / ValueError on bad input."""
    from app.models.asset import Asset

    model = _model()
    org, sid = int(organization_id), str(session_id)
    with engine_store.session(db) as s:
        if asset_id:
            asset = (s.query(Asset).filter(Asset.id == int(asset_id),
                                           Asset.organization_id == org).first())
            if asset is None:
                raise LookupError("asset not found")
            value = str(asset.value)
        host = _host(value)
        if not host:
            raise ValueError("value must be a hostname, URL or IP")
        row = (s.query(model).filter(model.organization_id == org, model.session_id == sid,
                                     model.host == host).first())
        when = now()
        if row is None:
            count = s.query(model).filter(model.organization_id == org,
                                          model.session_id == sid).count()
            if count >= MAX_RUN_ASSETS:
                raise ValueError(f"the run asset set is full ({MAX_RUN_ASSETS} hosts)")
            matched = int(asset_id) if asset_id else _inventory_ids(s, org, [host]).get(host)
            row = model(organization_id=org, session_id=sid, host=host, value=str(value)[:500],
                        asset_id=matched, source="operator", touch_count=0, first_seen=when)
            s.add(row)
        row.source = "operator"
        row.summary = clip(summary, 500) or row.summary
        row.attached_by = clip(attached_by, 200) or None
        row.detached_at = None
        row.detached_by = None
        row.last_seen = when
        s.commit()
        s.refresh(row)
        return to_dict(row)


def detach(organization_id: int, session_id: str, row_id: int, *, detached_by: str = "",
           db: Any = None) -> Optional[Dict[str, Any]]:
    model = _model()
    with engine_store.session(db) as s:
        row = (s.query(model).filter(model.id == int(row_id),
                                     model.organization_id == int(organization_id),
                                     model.session_id == str(session_id)).first())
        if row is None:
            return None
        if row.detached_at is None:
            row.detached_at = now()
            row.detached_by = clip(detached_by, 200) or None
            s.commit()
            s.refresh(row)
        return to_dict(row)


def touched_hosts(store: Any, limit: int = 2000) -> Dict[str, int]:
    """Host -> exchange count from a session evidence store's index."""
    out: Dict[str, int] = {}
    if store is None:
        return out
    try:
        for row in store.index().hosts(limit=limit):
            host = _host(row.get("host"))
            if host:
                out[host] = out.get(host, 0) + int(row.get("count") or 0)
    except Exception:
        logger.debug("run assets: traffic hosts unavailable", exc_info=True)
    return out


def sync(organization_id: int, session_id: str, *, scope_hosts: Iterable[str] = (),
         touched: Optional[Dict[str, int]] = None, db: Any = None) -> int:
    entries: List[Dict[str, Any]] = [{"value": h, "source": "scope"} for h in scope_hosts or []]
    entries += [{"value": h, "source": "touched", "touches": n} for h, n in (touched or {}).items()]
    try:
        return note(organization_id, session_id, entries, db=db)
    except Exception:
        logger.warning("run asset sync failed", exc_info=True)
        return 0


def sync_for_manager(manager: Any, organization_id: int, session_id: str,
                     scope_hosts: Set[str]) -> List[Dict[str, Any]]:
    """Sync scope + touched hosts from a live run; returns the set (detached included)."""
    from app.services.agent.evidence_store import evidence_store

    try:
        store = evidence_store(manager)
    except Exception:
        store = None
    sync(organization_id, session_id, scope_hosts=scope_hosts, touched=touched_hosts(store))
    try:
        return list_assets(organization_id, session_id)
    except Exception:
        logger.debug("run assets unavailable", exc_info=True)
        return []


def note_agent_added(organization_id: int, session_id: str, value: str, *,
                     summary: str = "", db: Any = None) -> None:
    """``add_asset`` hook: the agent added (or re-found) this host in this run."""
    if not enabled() or not session_id:
        return
    try:
        note(organization_id, session_id,
             [{"value": value, "source": "agent_added", "summary": summary}], db=db)
    except Exception:
        logger.debug("run asset note failed", exc_info=True)


__all__ = ["attach", "detach", "enabled", "list_assets", "note", "note_agent_added", "sync",
           "sync_for_manager", "touched_hosts"]
