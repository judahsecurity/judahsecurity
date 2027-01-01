"""HTTP form of the Rules of Engagement check, shared by scan-launching routes."""

import logging
from contextlib import contextmanager
from typing import Iterable, Optional

from fastapi import HTTPException, status

from app.services.scan_guardrails import (
    RulesOfEngagementViolation,
    filter_in_scope,
    validate_rules_of_engagement,
    validate_saved_scan,
)

logger = logging.getLogger(__name__)


@contextmanager
def _roe_errors_as_http():
    try:
        yield
    except RulesOfEngagementViolation as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": "Rules of Engagement violation", "reason": exc.reason, "rejected_targets": exc.rejected_targets},
        ) from exc
    except Exception as exc:
        logger.exception("Rules of Engagement validation failed")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to validate Rules of Engagement; nothing was started or changed",
        ) from exc


def enforce_rules_of_engagement(
    db, organization_id: Optional[int], targets: Iterable[str], scan_type: Optional[str]
) -> None:
    """Refuse the request when any requested target or the scan type is not allowed."""
    if organization_id is None:  # platform superuser acting outside any organization
        return
    with _roe_errors_as_http():
        validate_rules_of_engagement(db, organization_id, targets, scan_type)


def enforce_saved_scan(db, scan) -> None:
    """Refuse to run an existing scan again when the RoE no longer allows it."""
    with _roe_errors_as_http():
        validate_saved_scan(db, scan)


def in_scope_inventory(db, organization_id: int, targets: Iterable[str]) -> list[str]:
    """Drop inventory targets outside the RoE; 403 when that leaves none.

    An empty target list must not reach the worker, which reads it as
    "every asset in the organization".
    """
    targets = list(targets)
    with _roe_errors_as_http():
        kept = filter_in_scope(db, organization_id, targets)
        if targets and not kept:
            raise RulesOfEngagementViolation(
                "None of the selected assets are inside the authorized scope.", targets[:50]
            )
    return kept


def in_scope_assets(db, organization_id: int, assets: Iterable, scan_type: str) -> list:
    """Check the scan type, then drop inventory assets the RoE does not cover."""
    enforce_rules_of_engagement(db, organization_id, [], scan_type)
    assets = list(assets)
    with _roe_errors_as_http():
        kept = set(filter_in_scope(db, organization_id, [a.value for a in assets]))
    return [a for a in assets if a.value in kept]
