"""One-time re-check of assets discovery sources made in-scope by themselves (s4).

Before m3, Discovery ``/full`` added every host tldfinder reported as an
**in-scope** asset, even under TLDs the organization never approved. Before
q3, the Android ingest (``android_surface``) did the same for hosts only the
bulk-import scope admitted (never-list names, hosts the inventory marks out
of scope, run-scope-only hosts, RoE enabled without a document). Such an
asset is in scope only because it exists: ``OrgTargetScope`` counts every
in-scope asset as coverage. Later schedules and agent runs then targeted it.

This pass, run once per API start off the event loop, re-checks those assets
against the organization's scope **without their own contribution**: the
host must be covered by some other in-scope asset, netblock, RoE rule or
exemption. An asset that is not is marked ``in_scope=False`` with a reason in
``metadata_.scope_note``, and an audit row is written. Nothing is deleted.

Assets an auto-discovery hung under a demoted asset (``parent_id`` chain,
any non-empty ``discovery_source``) are judged the same way, since their own
coverage came from that parent.

Idempotent: every asset judged (kept or demoted) gets
``metadata_.legacy_scope_recheck``, and assets carrying it are skipped, so a
person who sets one back in scope is not overruled at the next start. An
organization whose scope cannot be read, or whose only refusal is the
transient "RoE enabled without a document" state, is left for the next start.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Set

logger = logging.getLogger(__name__)

# Sources m3 / q3 found creating in-scope assets for hosts outside the scope.
SOURCES = ("tldfinder", "android_surface")
MARKER = "legacy_scope_recheck"
MAX_AUDIT_ROWS = 200


def _hosts_types():
    from app.models.asset import AssetType

    return [AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP_ADDRESS, AssetType.URL,
            AssetType.API_ENDPOINT]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _unmarked(rows: Iterable) -> List:
    return [a for a in rows if not (a.metadata_ or {}).get(MARKER)]


def recheck_organization(db, organization_id: int, *, sources: Iterable[str] = SOURCES) -> Dict[str, int]:
    """Re-check one organization's candidate assets. Commits on success."""
    from app.models.asset import Asset
    from app.services.import_scope import normalize_host
    from app.services.target_scope import OrgTargetScope

    org = int(organization_id)
    stats = {"checked": 0, "demoted": 0, "kept": 0, "deferred": 0}
    types = _hosts_types()
    candidates = _unmarked(db.query(Asset).filter(
        Asset.organization_id == org, Asset.in_scope.is_(True),
        Asset.discovery_source.in_(list(sources)), Asset.asset_type.in_(types)).all())
    if not candidates:
        return stats
    # Descendants an auto-discovery hung under a candidate (parent_id chain).
    by_parent: Dict[int, List] = {}
    for row in db.query(Asset).filter(
            Asset.organization_id == org, Asset.in_scope.is_(True),
            Asset.parent_id.isnot(None), Asset.discovery_source.isnot(None),
            Asset.discovery_source != "", Asset.asset_type.in_(types)).all():
        by_parent.setdefault(row.parent_id, []).append(row)
    judged = {a.id: a for a in candidates}
    frontier = list(candidates)
    while frontier:
        nxt = []
        for parent in frontier:
            for child in by_parent.get(parent.id, []):
                if child.id not in judged and not (child.metadata_ or {}).get(MARKER):
                    judged[child.id] = child
                    nxt.append(child)
        frontier = nxt
    rows = list(judged.values())

    try:
        scope = OrgTargetScope.load(db, org)
    except Exception as exc:
        logger.warning("legacy scope re-check: org %s scope unreadable (%s); deferred",
                       org, type(exc).__name__)
        stats["deferred"] = len(rows)
        return stats
    # Remove the coverage the judged assets give themselves; keep what other
    # in-scope assets give the same host.
    judged_ids = set(judged)
    other: Set[str] = set()
    for (asset_id, value) in db.query(Asset.id, Asset.value).filter(
            Asset.organization_id == org, Asset.in_scope.is_(True),
            Asset.asset_type.in_(types)).all():
        if asset_id not in judged_ids:
            host = normalize_host(str(value or ""))
            if host:
                other.add(host)
    for row in rows:
        host = normalize_host(str(row.value or ""))
        if host and host not in other:
            scope.base.roots.discard(host)
            scope.base.ips.discard(host)

    demoted = []
    for row in rows:
        host = normalize_host(str(row.value or ""))
        stats["checked"] += 1
        if scope.roe_problem:
            stats["deferred"] += 1  # transient: judged at a later start
            continue
        ok, why = scope.check(host) if host else (False, "no host in the asset value")
        meta = dict(row.metadata_ or {})
        meta[MARKER] = {"at": _now(), "result": "kept" if ok else "out_of_scope",
                        "reason": str(why)[:300]}
        if ok:
            stats["kept"] += 1
        else:
            row.in_scope = False
            meta["scope_note"] = (f"marked out of scope by the s4 re-check of assets created "
                                  f"in scope by {row.discovery_source}: {why}")[:500]
            stats["demoted"] += 1
            demoted.append((row, why))
        row.metadata_ = meta
    db.commit()
    _audit(org, demoted)
    if demoted:
        from app.services import target_scope

        target_scope.invalidate(org)
    return stats


def _audit(org: int, demoted: List) -> None:
    from app.services.platform_audit import record

    for row, why in demoted[:MAX_AUDIT_ROWS]:
        record("asset.legacy_scope_recheck.marked_out_of_scope", organization_id=org,
               target=str(row.value or "")[:500], outcome="success", actor="startup_check",
               detail={"asset_id": row.id, "discovery_source": row.discovery_source,
                       "reason": str(why)[:500]})
    if len(demoted) > MAX_AUDIT_ROWS:
        record("asset.legacy_scope_recheck.marked_out_of_scope", organization_id=org,
               target=f"{len(demoted) - MAX_AUDIT_ROWS} more assets", outcome="success",
               actor="startup_check", detail={"more": len(demoted) - MAX_AUDIT_ROWS})


def recheck_all(db, *, sources: Iterable[str] = SOURCES) -> Dict[str, int]:
    from app.models.asset import Asset

    totals = {"organizations": 0, "checked": 0, "demoted": 0, "kept": 0, "deferred": 0}
    orgs = [r[0] for r in db.query(Asset.organization_id).filter(
        Asset.in_scope.is_(True), Asset.discovery_source.in_(list(sources))).distinct().all()
        if r[0] is not None]
    db.rollback()  # end the read transaction before per-org work
    for org in sorted(orgs):
        try:
            stats = recheck_organization(db, org, sources=sources)
        except Exception:
            logger.exception("legacy scope re-check failed for org %s", org)
            db.rollback()
            continue
        totals["organizations"] += 1
        for key in ("checked", "demoted", "kept", "deferred"):
            totals[key] += stats[key]
    return totals


def run_startup_check(session_factory: Optional[object] = None) -> Dict[str, int]:
    """Blocking: own session; logs and swallows errors (startup must go on)."""
    if session_factory is None:
        from app.db.database import SessionLocal as session_factory
    db = session_factory()
    try:
        totals = recheck_all(db)
        if totals["demoted"]:
            logger.warning("Assets created in scope by %s for hosts outside their organization's "
                           "scope: %s (marked out of scope, not deleted)", "/".join(SOURCES), totals)
        return totals
    except Exception:
        logger.exception("legacy discovery scope re-check failed")
        db.rollback()
        return {"organizations": 0, "checked": 0, "demoted": 0, "kept": 0, "deferred": 0}
    finally:
        db.close()


__all__ = ["MARKER", "SOURCES", "recheck_all", "recheck_organization", "run_startup_check"]
