"""
Delphi → Oracle hand-off: which findings get deep analysis, and what Delphi
already knows.

Delphi runs on every finding (fast, no AI). Oracle's CVE analysis uses an LLM,
so it runs only where it can change a decision — Decision 1 in
docs/EXPLOITABILITY_PRIORITIZATION.md. A CVE finding goes to Oracle when ANY
of these holds:

  • Delphi tier is elevated, high or critical
  • Delphi has a confirmed-exploitation fact (KEV, Shadowserver, KEVIntel,
    breach intel)
  • the finding's business application is ServiceNow tier 1 or 2
  • Delphi has no result yet (it can't vouch for skipping)
  • an analyst asks (forced runs never reach the gate)

Findings without a CVE always go to Oracle: their analysis is deterministic
classifiers, not an LLM, and Delphi never scores them.

Delphi's confirmed-exploitation facts are also sent to Oracle as
``exploitation_hints``. Oracle only adds them to its own evidence (it never
drops a fact it found), and marks each one it added as hinted by Delphi.

Business impact is deliberately NOT sent to Oracle: it is applied once, in the
exploitability × impact matrix (Decision 3).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

GATE_TIERS = {"critical", "high", "elevated"}
GATE_BUSINESS_TIERS = {1, 2}

# Delphi priority_signals → Oracle ExploitationHints fields.
_KEV_SIGNALS = {"cisa_kev": "cisa_kev", "vulncheck_kev": "vulncheck_kev"}
_OBSERVATION_SIGNALS = {"shadowserver_exploited": "shadowserver", "kevintel": "kevintel"}
_CONFIRMED_SIGNALS = (
    set(_KEV_SIGNALS) | set(_OBSERVATION_SIGNALS)
    | {"ransomware_campaign", "fire_insurance_loss", "mandiant_mtrends", "crowdstrike_gtr"}
)


def delphi_payload(vuln: Any) -> dict[str, Any] | None:
    meta = getattr(vuln, "metadata_", None)
    payload = meta.get("delphi") if isinstance(meta, dict) else None
    return payload if isinstance(payload, dict) else None


def _signals(delphi: dict[str, Any] | None) -> set[str]:
    return {str(s) for s in (delphi or {}).get("priority_signals") or []}


def confirmed_facts(delphi: dict[str, Any] | None) -> list[str]:
    """Delphi's confirmed-exploitation signals, in a stable order."""
    return sorted(_signals(delphi) & _CONFIRMED_SIGNALS)


def exploitation_hints(vuln: Any) -> dict[str, Any] | None:
    """Delphi's confirmed-exploitation facts as Oracle ``ExploitationHints``."""
    delphi = delphi_payload(vuln)
    signals = _signals(delphi)
    if not delphi or not (signals & _CONFIRMED_SIGNALS):
        return None
    return {
        "source": "delphi",
        "in_kev_sources": sorted(v for k, v in _KEV_SIGNALS.items() if k in signals),
        "observation_sources": sorted(v for k, v in _OBSERVATION_SIGNALS.items() if k in signals),
        "ransomware_associated": "ransomware_campaign" in signals,
        "fire_linked": "fire_insurance_loss" in signals,
        "mandiant_mtrends": "mandiant_mtrends" in signals,
        "crowdstrike_gtr": "crowdstrike_gtr" in signals,
    }


def business_tier(vuln: Any, db: Any = None) -> int | None:
    """ServiceNow criticality (1–4) of the finding's business application:
    the finding's own link, else its asset's. None when unlinked."""
    app = getattr(vuln, "business_app", None)
    app_id = getattr(vuln, "business_app_id", None)
    asset = getattr(vuln, "asset", None)
    if app_id is None and asset is not None:
        app_id = getattr(asset, "business_app_id", None)
    if app is None and app_id is not None and db is not None:
        from app.models.business_application import BusinessApplication

        app = db.query(BusinessApplication).filter(BusinessApplication.id == app_id).first()
    level = getattr(app, "criticality_level", None)
    return int(level) if level else None


@dataclass
class GateDecision:
    run: bool
    reasons: list[str] = field(default_factory=list)
    delphi_tier: str | None = None
    business_tier: int | None = None

    def record(self) -> dict[str, Any]:
        return {
            "ran": self.run,
            "reasons": self.reasons,
            "delphi_tier": self.delphi_tier,
            "business_tier": self.business_tier,
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
        }


def decide(vuln: Any, db: Any = None) -> GateDecision:
    """Apply Decision 1 to one finding."""
    tier_level = business_tier(vuln, db)
    if not getattr(vuln, "cve_id", None):
        return GateDecision(True, ["No CVE: deterministic finding analysis"], None, tier_level)

    delphi = delphi_payload(vuln)
    delphi_tier = (delphi or {}).get("priority")
    if delphi is None:
        return GateDecision(True, ["Delphi has not scored this finding"], None, tier_level)

    reasons: list[str] = []
    if delphi_tier in GATE_TIERS:
        reasons.append(f"Delphi tier {delphi_tier}")
    facts = confirmed_facts(delphi)
    if facts:
        reasons.append("Confirmed exploitation: " + ", ".join(facts))
    if tier_level in GATE_BUSINESS_TIERS:
        reasons.append(f"Business application tier {tier_level}")
    if reasons:
        return GateDecision(True, reasons, delphi_tier, tier_level)

    business = f"business tier {tier_level}" if tier_level else "no business application (assumed tier 3)"
    return GateDecision(
        False,
        [f"Delphi tier {delphi_tier or 'none'}, no confirmed exploitation, {business}"],
        delphi_tier,
        tier_level,
    )


def record_decision(vuln: Any, decision: GateDecision) -> None:
    meta = dict(getattr(vuln, "metadata_", None) or {})
    meta["oracle_gate"] = decision.record()
    vuln.metadata_ = meta
