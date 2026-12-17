"""Findings already published for a target, so a new session does not re-prove them.

On ginandjuice.shop a fresh session spent part of its 300 testing requests
re-confirming the catalog?category SQL injection and published it again
(#462478, a duplicate of #433764). The confirmed-input guards only knew the
current session's candidates.

At the start of a session this loads the organization's open agent findings
for the target origin (path, parameter and class from the verified target and
the finding's trace), records them in the brain so they survive restarts, and
marks matching coverage cells done so the first pass skips them. The hunt
engine's confirmed-input guard reads them too, and publication updates the
existing finding instead of creating a duplicate.

Findings that were resolved or mitigated are not loaded: testing them again
is a regression check worth its requests.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlsplit

logger = logging.getLogger(__name__)

KNOWN_STATUSES = ("open", "in_progress", "accepted")
SPECIALIST_CLASS = {"sqli": "sql_injection", "xss": "xss"}


def _origin(url: str) -> str:
    parts = urlsplit(str(url or ""))
    return f"{parts.scheme}://{parts.netloc}".lower() if parts.scheme and parts.netloc else ""


def _param_name(value: str) -> str:
    name = str(value or "").strip().lower()
    for prefix in ("query:", "body:", "path:", "header:"):
        if name.startswith(prefix):
            return name[len(prefix):]
    return name


def finding_inputs(finding_id: int, title: str, metadata: Any) -> List[Dict[str, Any]]:
    """(path, parameter, class) rows one published agent finding proves."""
    from types import SimpleNamespace

    from app.services.agent.proof_policy import inferred_vulnerability_class

    meta = metadata if isinstance(metadata, dict) else {}
    verification = meta.get("verification") if isinstance(meta.get("verification"), dict) else {}
    trace = meta.get("trace") if isinstance(meta.get("trace"), dict) else {}
    target = str(verification.get("target") or "")
    origin = _origin(target)
    if not origin:
        return []
    cls = str(trace.get("vulnerability_class") or "") or inferred_vulnerability_class(
        SimpleNamespace(title=title or "", description=""))
    if not cls:
        return []
    path = urlsplit(target).path or "/"
    names = ([_param_name(trace.get("parameter"))] if trace.get("parameter")
             else [_param_name(n) for n, _ in parse_qsl(urlsplit(target).query,
                                                         keep_blank_values=True)])
    return [{"finding_id": int(finding_id), "origin": origin, "path": path,
             "parameter": name, "class": cls, "title": str(title or "")[:160]}
            for name in (names or [""])]


def load_prior_findings(organization_id: Optional[int], origin: str,
                        limit: int = 500) -> List[Dict[str, Any]]:
    """Open agent findings for ``origin`` in this organization (newest first)."""
    if not organization_id or not origin:
        return []
    from app.db.database import SessionLocal
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability, VulnerabilityStatus

    statuses = [VulnerabilityStatus(s) for s in KNOWN_STATUSES]
    rows: List[Dict[str, Any]] = []
    with SessionLocal() as db:
        found = (db.query(Vulnerability.id, Vulnerability.title, Vulnerability.metadata_)
                 .join(Asset, Asset.id == Vulnerability.asset_id)
                 .filter(Asset.organization_id == int(organization_id),
                         Vulnerability.detected_by == "agent",
                         Vulnerability.status.in_(statuses))
                 .order_by(Vulnerability.id.desc()).limit(limit).all())
    for finding_id, title, metadata in found:
        rows += [row for row in finding_inputs(finding_id, title, metadata)
                 if row["origin"] == origin.lower()]
    return rows


def prior_rows(brain: Any) -> List[Dict[str, Any]]:
    brain = brain if isinstance(brain, dict) else {}
    rows: List[Dict[str, Any]] = []
    for item in brain.get("recon_observations") or []:
        if isinstance(item, dict) and item.get("kind") == "prior_findings":
            rows += [r for r in item.get("findings") or [] if isinstance(r, dict)]
    return rows


def match(rows: List[Dict[str, Any]], *, path: str, parameter: str, cls: str) -> Optional[dict]:
    name = _param_name(parameter)
    for row in rows:
        if row.get("path") == path and row.get("parameter") == name and row.get("class") == cls:
            return row
    return None


def mark_known_cells(brain: Dict[str, Any], rows: List[Dict[str, Any]], origin: str) -> int:
    """Close first-pass cells whose input already has a published finding."""
    host = urlsplit(origin).netloc.lower()
    marked = 0
    for cell in brain.get("coverage_cells") or []:
        if not isinstance(cell, dict) or cell.get("finding_id"):
            continue
        if str(cell.get("host") or "").lower() != host:
            continue
        cls = SPECIALIST_CLASS.get(str(cell.get("specialist") or ""), str(cell.get("test_type") or ""))
        row = match(rows, path=str(cell.get("path") or ""),
                    parameter=str(cell.get("parameter") or ""), cls=cls)
        if row:
            from app.services.agent.coverage_cells import CELL_OPEN

            cell["finding_id"] = row["finding_id"]
            cell["prior_finding"] = True
            # "finding" is terminal: the first pass and the coverage scheduler
            # stop offering it. A leased cell keeps running to its result.
            if cell.get("status", "untested") in CELL_OPEN:
                cell["status"] = "finding"
            cell["first_pass_reason"] = (f"Already published as finding #{row['finding_id']}; "
                                         "not re-tested in this session")
            marked += 1
    return marked


def ensure_prior_findings(manager: Any, target: str) -> List[Dict[str, Any]]:
    """Load once per session and origin; then keep marking newly seeded cells."""
    brain = getattr(manager, "_engagement_brain", None)
    origin = _origin(target)
    if not isinstance(brain, dict) or not origin:
        return []
    loaded = [item for item in brain.get("recon_observations") or []
              if isinstance(item, dict) and item.get("kind") == "prior_findings"
              and item.get("target") == origin]
    if not loaded:
        from app.services.agent.tools import current_organization_id

        try:
            rows = load_prior_findings(current_organization_id.get(), origin)
        except Exception:
            logger.debug("prior findings lookup failed", exc_info=True)
            return []
        observations = list(brain.get("recon_observations") or [])
        observations.append({
            "id": f"prior-findings-{origin}", "kind": "prior_findings", "target": origin,
            "source": "prior_findings", "findings": rows[:100],
            "value": f"{len({r['finding_id'] for r in rows})} published findings already known",
            "observed_at": datetime.utcnow().isoformat() + "Z",
        })
        brain["recon_observations"] = observations[-200:]
    rows = prior_rows(brain)
    mark_known_cells(brain, rows, origin)
    return rows
