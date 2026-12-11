"""Workflow step: open Jira tickets for findings via the org's Jira integration.

Reads the ``findings`` JSON a scan step produced (each item carries the
vulnerability ``id``), keeps findings at or above ``min_severity`` that have no
live ticket yet, and opens one ticket each, up to ``max_tickets``. With
``dry_run`` (the default) it opens nothing and writes the tickets it would
open, with the exact summary and labels Jira would get.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.jira_integration import JiraIntegration, JiraTicket, severity_meets_threshold
from app.models.vulnerability import Vulnerability
from app.services.workflow.artifacts import register_artifact, value_from_artifact_ref, write_json

HARD_MAX_TICKETS = 100

CreateFn = Callable[..., Awaitable[Dict[str, Any]]]


def _flag(value: Any, default: bool) -> bool:
    """Params from the builder arrive as strings."""
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in ("false", "0", "no", "off")


def _int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _finding_ids(raw: Any) -> List[int]:
    value = value_from_artifact_ref(raw)
    if isinstance(value, str) and Path(value).is_file():
        value = json.loads(Path(value).read_text(encoding="utf-8") or "[]")
    elif isinstance(value, str):
        value = json.loads(value or "[]")
    if isinstance(value, dict):
        value = value.get("findings") or [value]
    ids: List[int] = []
    for item in value or []:
        vid = item.get("id") if isinstance(item, dict) else item
        try:
            vid = int(vid)
        except (TypeError, ValueError):
            continue
        if vid not in ids:
            ids.append(vid)
    return ids


async def run_jira_tickets(
    db: Session,
    *,
    run_id: int,
    organization_id: int,
    node_id: str,
    ndir: Path,
    params: Dict[str, Any],
    resolved_inputs: Dict[str, Any],
    create_ticket: Optional[CreateFn] = None,
) -> Tuple[Dict[str, Any], str]:
    dry_run = _flag(params.get("dry_run"), True)
    min_severity = str(params.get("min_severity") or "high").lower()
    max_tickets = max(0, min(_int(params.get("max_tickets"), 20), HARD_MAX_TICKETS))
    logs: List[str] = [f"dry_run={dry_run} min_severity={min_severity} max_tickets={max_tickets}"]

    integration = (
        db.query(JiraIntegration)
        .filter(JiraIntegration.organization_id == organization_id, JiraIntegration.is_active.is_(True))
        .first()
    )
    if not integration:
        raise RuntimeError("No active Jira integration for this organization. Set one up under Integrations.")
    project_key = str(params.get("project_key") or integration.default_project_key or "").strip()
    issue_type = str(params.get("issue_type") or integration.default_issue_type or "Bug").strip()
    if not project_key:
        raise RuntimeError("No Jira project: set project_key on this step or a default project on the integration.")

    ids = _finding_ids(resolved_inputs.get("findings"))
    # Only this organization's findings, whatever the input file says.
    vulns = (
        db.query(Vulnerability)
        .join(Asset, Asset.id == Vulnerability.asset_id)
        .filter(Vulnerability.id.in_(ids or [-1]), Asset.organization_id == organization_id)
        .all()
    )
    by_id = {v.id: v for v in vulns}
    ticketed = {
        vid
        for (vid,) in db.query(JiraTicket.vulnerability_id).filter(
            JiraTicket.vulnerability_id.in_(list(by_id) or [-1]),
            JiraTicket.disconnected_at.is_(None),
        )
    }

    if create_ticket is None:
        from app.services.jira_service import create_jira_ticket as create_ticket
    from app.services.jira_service import ticket_summary_and_labels

    tickets: List[Dict[str, Any]] = []
    skipped = {"not_found": 0, "below_severity": 0, "already_ticketed": 0, "over_limit": 0}
    opened = 0
    for vid in ids:
        vuln = by_id.get(vid)
        if vuln is None:
            skipped["not_found"] += 1
            continue
        severity = vuln.severity.value if vuln.severity else "info"
        if not severity_meets_threshold(severity, min_severity):
            skipped["below_severity"] += 1
            continue
        if vid in ticketed:
            skipped["already_ticketed"] += 1
            continue
        if opened >= max_tickets:
            skipped["over_limit"] += 1
            continue
        extra = [f"asm-asset-{vuln.asset_id}", f"judah-workflow-run-{run_id}"]
        summary, labels = ticket_summary_and_labels(vuln, extra)
        entry: Dict[str, Any] = {
            "vulnerability_id": vid,
            "asset_id": vuln.asset_id,
            "severity": severity,
            "project_key": project_key,
            "issue_type": issue_type,
            "summary": summary,
            "labels": labels,
        }
        if dry_run:
            entry["status"] = "would_create"
        else:
            try:
                result = await create_ticket(
                    integration=integration,
                    vuln=vuln,
                    project_key=project_key,
                    issue_type=issue_type,
                    extra_labels=extra,
                )
            except Exception as e:  # one bad ticket must not hide the others
                entry.update(status="failed", error=str(e)[:300])
                tickets.append(entry)
                logs.append(f"vuln {vid}: failed: {str(e)[:200]}")
                continue
            db.add(
                JiraTicket(
                    integration_id=integration.id,
                    vulnerability_id=vid,
                    jira_issue_key=result["key"],
                    jira_issue_url=result["url"],
                    jira_project_key=project_key,
                    jira_issue_type=issue_type,
                )
            )
            db.commit()
            entry.update(status="created", key=result["key"], url=result["url"])
            logs.append(f"vuln {vid}: opened {result['key']}")
        opened += 1
        tickets.append(entry)

    verb = "would open" if dry_run else "opened"
    logs.append(f"{verb} {opened} ticket(s); skipped {skipped}")
    if not dry_run and tickets and all(t["status"] == "failed" for t in tickets):
        raise RuntimeError(f"Every Jira ticket failed: {tickets[0].get('error')}")

    payload = {"dry_run": dry_run, "tickets": tickets, "skipped": skipped}
    path = write_json(ndir / "out" / "tickets.json", payload)
    art = register_artifact(
        db, run_id=run_id, organization_id=organization_id, node_id=node_id,
        port="tickets", path=path, content_type="application/json",
    )
    db.commit()
    return {"tickets": {"path": str(path), "artifact_id": art.id, "count": len(tickets)}}, "\n".join(logs)
