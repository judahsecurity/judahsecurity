"""Is there a release that fixes this finding?

Two sources, most specific first:

* Wiz reports a fixed version per finding (``metadata_["fixed_version"]``).
  A value is decisive; an empty one proves nothing (Wiz leaves it empty when
  it does not know).
* OSV, recorded by Oracle on ``oracle.cves.affected_packages``: for each
  ecosystem package, the fixed versions and whether some affected range is
  still open (``unfixed``: introduced, then neither fixed nor last_affected).

States:
    available  a fixed release exists for every affected line
    partial    some release lines are fixed, at least one is not
    none       the advisory lists affected versions and no fix at all
    unknown    no data, or several packages that disagree and the finding
               does not say which one it is about

"none" is only claimed from an explicit open range. Missing data is never
read as "no fix".
"""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

MAX_VERSIONS = 4


def _norm(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value or "").lower())


def _tokens(*texts: Any) -> set[str]:
    out: set[str] = set()
    for text in texts:
        words = re.split(r"[^A-Za-z0-9._-]+", str(text or ""))
        out.update(_norm(w) for w in words if w)
    return out - {""}


def load_affected(db: Any, cve_id: str | None) -> list[dict[str, Any]] | None:
    """OSV package data Oracle stored for this CVE; None if never fetched or unavailable."""
    if not cve_id:
        return None
    try:
        if db.get_bind().dialect.name != "postgresql":
            return None  # the oracle schema only exists on Postgres
        from sqlalchemy import text

        # A savepoint, so a missing column on an older database cannot abort
        # the caller's transaction.
        with db.begin_nested():
            row = db.execute(text("SELECT affected_packages FROM oracle.cves WHERE cve_id = :id"),
                             {"id": cve_id.upper()}).first()
    except Exception as exc:  # noqa: BLE001
        logger.debug("OSV affected packages unavailable for %s: %s", cve_id, exc)
        return None
    if row is None or row[0] is None:
        return None
    value = row[0]
    if isinstance(value, str):
        import json

        value = json.loads(value)
    return [p for p in value if isinstance(p, dict)] if isinstance(value, list) else None


def _state(pkg: dict[str, Any]) -> str:
    fixed = bool(pkg.get("fixed") or pkg.get("last_affected"))
    if pkg.get("unfixed"):
        return "partial" if fixed else "none"
    return "available" if fixed else "unknown"


def fix_status(vuln: Any, affected: list[dict[str, Any]] | None) -> dict[str, Any]:
    meta = getattr(vuln, "metadata_", None) or {}
    meta = meta if isinstance(meta, dict) else {}
    oracle = meta.get("oracle") if isinstance(meta.get("oracle"), dict) else {}

    wiz_fixed = str(meta.get("fixed_version") or "").strip()
    if meta.get("source") == "wiz" and wiz_fixed:
        return {"state": "available", "package": getattr(vuln, "title", None), "versions": [wiz_fixed],
                "installed_version": meta.get("version"), "sources": ["wiz"]}

    if affected is None:
        return {"state": "unknown", "reason": "No advisory package data for this CVE yet"}
    packages = [p for p in affected if p.get("name")]
    if not packages:
        return {"state": "unknown", "reason": "The advisory lists no package versions"}

    hints = _tokens(getattr(vuln, "title", None), oracle.get("affected_component"),
                    getattr(vuln, "affected_component", None))
    matched = [p for p in packages if _norm(p["name"]) in hints]
    relevant = matched or packages
    states = {_state(p) for p in relevant}
    if len(states) > 1 and not matched and len({_norm(p["name"]) for p in relevant}) > 1:
        return {"state": "unknown", "reason": "The advisory covers several packages with different fix status, "
                "and the finding does not say which one it is about",
                "packages": sorted({p["name"] for p in relevant})}

    order = ("none", "partial", "unknown", "available")  # the least fixed line decides
    state = min(states, key=order.index)
    versions: list[str] = []
    for p in relevant:
        for v in (p.get("fixed") or []):
            if v not in versions:
                versions.append(v)
        for v in (p.get("last_affected") or []):
            label = f"after {v}"
            if label not in versions:
                versions.append(label)
    sources = sorted({s for p in relevant for s in str(p.get("source") or "").split(",") if s})
    names = sorted({p["name"] for p in relevant})
    return {"state": state, "package": names[0] if len(names) == 1 else ", ".join(names),
            "versions": versions[:MAX_VERSIONS], "sources": sources[:6], "matched_by_name": bool(matched)}
