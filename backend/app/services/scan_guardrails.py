"""Fail-closed safety checks shared by every scan launch path."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

from app.services import roe_service

logger = logging.getLogger(__name__)


@dataclass
class RulesOfEngagementViolation(Exception):
    reason: str
    rejected_targets: list[str]

    def __str__(self) -> str:
        return self.reason


def validate_rules_of_engagement(
    db, organization_id: int, targets: Iterable[str], scan_type: Optional[str]
) -> None:
    allowed, reason, rejected = roe_service.check_targets(
        db, organization_id, targets, scan_type=scan_type
    )
    if not allowed:
        raise RulesOfEngagementViolation(
            reason or "One or more targets are outside the accepted scope", rejected
        )


def scope_checker(db, organization_id: Optional[int]) -> Callable[..., bool]:
    """Return ``in_scope(*names)`` for one organization, loading its RoE once.

    ``names`` identify a single host: one must be in scope, none excluded.
    Raises when enforcement is on but no RoE document has been accepted.
    """
    if organization_id is None:
        return lambda *names: True
    roe = roe_service.load_roe(db, organization_id)
    if not roe_service.is_enabled(roe):
        return lambda *names: True
    validate_rules_of_engagement(db, organization_id, [], None)
    return lambda *names: roe_service._scope_rejection(roe, names) is None


def filter_in_scope(db, organization_id: Optional[int], targets: Iterable[str]) -> list[str]:
    """Drop out-of-scope hosts from a list the platform built itself.

    For inventory sweeps and hosts found mid-scan. Targets a person or agent
    asked for go through ``validate_rules_of_engagement``, which refuses.
    """
    in_scope = scope_checker(db, organization_id)
    targets = list(targets)
    kept = [t for t in targets if in_scope(t)]
    if len(kept) != len(targets):
        logger.warning(
            "Rules of Engagement: skipped %s of %s hosts for organization %s",
            len(targets) - len(kept), len(targets), organization_id,
        )
    return kept


def config_targets(config: Optional[dict]) -> list[str]:
    """Targets some scan types read from ``Scan.config`` instead of ``targets``."""
    config = config or {}
    found: list[Any] = [config.get("target_url"), config.get("domain")]
    if isinstance(config.get("targets"), list):
        found += config["targets"]
    for endpoint in config.get("endpoints") or []:
        if isinstance(endpoint, dict):
            found.append(endpoint.get("url"))
    return [t for t in found if isinstance(t, str) and t.strip()]


def validate_saved_scan(db, scan) -> None:
    """Check an existing Scan row against the RoE as it stands now."""
    config = scan.config or {}
    validate_rules_of_engagement(
        db, scan.organization_id, [*(scan.targets or []), *config_targets(config)], None
    )
    # The RoE may name the profile a scan came from ("masscan") or the type it
    # runs as ("port_scan"): either can restrict it, either can allow it.
    names = {scan.scan_type.value, config.get("schedule_scan_type"), config.get("adhoc_scan_type")}
    roe = roe_service.load_roe(db, scan.organization_id)
    if not roe_service.is_enabled(roe):
        return
    checks = [roe_service._check_scan_type_against_roe(roe, name) for name in names if name]
    restricted = {s.lower() for s in roe.get("restricted_scan_types") or []}
    if any(name and name.lower() in restricted for name in names) or not any(ok for ok, _ in checks):
        reason = next(reason for ok, reason in checks if not ok)
        raise RulesOfEngagementViolation(reason, list(scan.targets or []))
