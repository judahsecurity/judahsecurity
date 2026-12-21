"""
Final priority: exploitability × business impact (Decision 3 in
docs/EXPLOITABILITY_PRIORITIZATION.md, signed off 2026-12-18).

    exploitability  OPES category P0–P4 (Oracle). When Oracle did not analyze
                    the finding (the gate kept it Delphi-only), Delphi's tier
                    stands in.
    impact          the ServiceNow business application's criticality (1–4),
                    the finding's own link first, then its asset's. With no
                    application, impact is assumed tier 3 and the finding is a
                    CMDB gap (Decision 4).

The grid and the fix deadlines are module constants here; per-organization
overrides are not wired yet.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

# v2: adds impact_app (the business application name) to the stored detail.
VERSION = "fp/v2"

# Exploitability row → impact tier column (1 = most critical) → final level.
GRID: dict[str, dict[int, str]] = {
    "P0": {1: "critical", 2: "critical", 3: "critical", 4: "high"},
    "P1": {1: "critical", 2: "high", 3: "high", 4: "medium"},
    "P2": {1: "high", 2: "medium", 3: "medium", 4: "low"},
    "P3": {1: "medium", 2: "medium", 3: "low", 4: "low"},
    "P4": {1: "low", 2: "info", 3: "info", 4: "info"},
}

# Days to fix; None = backlog, no deadline. Info creates no ticket.
SLA_DAYS: dict[str, int | None] = {"critical": 7, "high": 30, "medium": 90, "low": None, "info": None}

LEVEL_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
ASSUMED_TIER = 3

_OPES_BAND = {"critical": "P0", "high": "P1", "medium": "P2", "low": "P3", "informational": "P4", "info": "P4"}
_DELPHI_BAND = {"critical": "P0", "high": "P1", "elevated": "P2", "moderate": "P3", "low": "P4", "none": "P4"}


def exploitability(vuln: Any) -> tuple[str | None, str | None, str]:
    """(band, source, reason). Oracle when it scored the finding, else Delphi."""
    meta = getattr(vuln, "metadata_", None) or {}
    oracle = meta.get("oracle") if isinstance(meta, dict) else None
    category = str((oracle or {}).get("opes_category") or getattr(vuln, "oracle_opes_category", None) or "").lower()
    if category in _OPES_BAND:
        band = _OPES_BAND[category]
        score = (oracle or {}).get("opes_score")
        detail = f" {score:.1f}" if isinstance(score, (int, float)) else ""
        if (oracle or {}).get("opes_override") == "kev_floor":
            return "P0", "oracle", f"OPES{detail} — actively exploited (KEV floor)"
        return band, "oracle", f"OPES{detail} ({category})"
    delphi = meta.get("delphi") if isinstance(meta, dict) else None
    tier = str((delphi or {}).get("priority") or "").lower()
    if tier in _DELPHI_BAND:
        return _DELPHI_BAND[tier], "delphi", f"Delphi tier {tier} (not deep-analyzed by Oracle)"
    return None, None, "Not scored yet by Delphi or Oracle"


def impact(vuln: Any, db: Any = None) -> tuple[int, bool, str, str | None]:
    """(tier, assumed, reason, application name)."""
    from app.services.oracle_gate import business_tier

    level = business_tier(vuln, db)
    if level in (1, 2, 3, 4):
        name = ""
        app_id = getattr(vuln, "business_app_id", None) or getattr(getattr(vuln, "asset", None), "business_app_id", None)
        if db is not None and app_id is not None:
            from app.models.business_application import BusinessApplication

            row = db.query(BusinessApplication.name).filter(BusinessApplication.id == app_id).first()
            name = row[0] if row else ""
        label = f" ({name})" if name else ""
        return int(level), False, f"Business application{label} tier {level} (ServiceNow)", name or None
    return ASSUMED_TIER, True, "No business application linked: assumed tier 3 (CMDB gap)", None


def compute(vuln: Any, db: Any = None) -> dict[str, Any]:
    band, source, x_reason = exploitability(vuln)
    tier, assumed, i_reason, app_name = impact(vuln, db)
    level = GRID[band][tier] if band else None
    sla = SLA_DAYS.get(level) if level else None
    start = getattr(vuln, "first_detected", None) or getattr(vuln, "created_at", None)
    due = start + timedelta(days=sla) if (sla is not None and isinstance(start, datetime)) else None
    return {
        "level": level,
        "exploitability": band,
        "exploitability_source": source,
        "exploitability_reason": x_reason,
        "impact_tier": tier,
        "impact_assumed": assumed,
        "impact_reason": i_reason,
        "impact_app": app_name,
        "sla_days": sla,
        "due_at": due.isoformat() if due else None,
        "version": VERSION,
    }


def apply(vuln: Any, db: Any = None) -> dict[str, Any]:
    """Compute and write the final priority onto the finding. The caller
    commits. Not a severity input, so it never re-triggers evaluation."""
    result = compute(vuln, db)
    vuln.final_priority = result["level"]
    vuln.final_priority_due_at = datetime.fromisoformat(result["due_at"]) if result["due_at"] else None
    vuln.cmdb_gap = result["impact_assumed"]
    vuln.final_priority_version = VERSION
    meta = dict(getattr(vuln, "metadata_", None) or {})
    meta["final_priority"] = result
    vuln.metadata_ = meta
    return result
