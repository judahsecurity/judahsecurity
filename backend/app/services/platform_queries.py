"""Tenant-scoped read helpers shared by the chat bridge and the MCP server.

Every function takes the organization id and only returns that
organization's runs and findings. Results are summaries: titles, statuses,
counts, and an evidence *summary* (how many evidence records, which proof
kinds, retest history) — never raw requests, responses or credentials.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.replace(microsecond=0).isoformat() + "Z" if value else None


def _enum(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


def run_dict(row: Any) -> Dict[str, Any]:
    status = row.status
    pause_state = None
    if status == "running":
        # f4b: an operator pause shows as the run's status.
        try:
            from app.services.agent.run_pause import pause_state as _pause_state

            pause_state = _pause_state(getattr(row, "organization_id", None), row.session_id)
        except Exception:
            pause_state = None
        if pause_state:
            status = "paused"
    return {
        "run_id": row.id,
        "session_id": row.session_id,
        "short_id": (row.session_id or "")[:8],
        "objective": (row.objective or "")[:300],
        "mode": row.mode,
        "status": status,
        "operator_pause": pause_state,
        "reason": (row.reason or "")[:300],
        "started_at": _iso(row.started_at),
        "ended_at": _iso(row.ended_at),
    }


def list_runs(db: Any, organization_id: int, *, limit: int = 10,
              status: Optional[str] = None) -> List[Dict[str, Any]]:
    from app.models.agent_run_ledger import AgentRunLedger

    query = db.query(AgentRunLedger).filter(AgentRunLedger.organization_id == organization_id)
    if status:
        query = query.filter(AgentRunLedger.status == status)
    rows = query.order_by(AgentRunLedger.started_at.desc()).limit(max(1, min(int(limit), 100))).all()
    return [run_dict(row) for row in rows]


def resolve_run(db: Any, organization_id: int, ref: str) -> Optional[Any]:
    """A run by run id, session id or a unique session-id prefix (4+ chars)."""
    from app.models.agent_run_ledger import AgentRunLedger

    ref = str(ref or "").strip()
    if not ref:
        return None
    base = db.query(AgentRunLedger).filter(AgentRunLedger.organization_id == organization_id)
    exact = base.filter((AgentRunLedger.id == ref) | (AgentRunLedger.session_id == ref)) \
        .order_by(AgentRunLedger.started_at.desc()).first()
    if exact is not None or len(ref) < 4:
        return exact
    matches = base.filter(AgentRunLedger.session_id.like(f"{ref}%")) \
        .order_by(AgentRunLedger.started_at.desc()).limit(20).all()
    sessions = {row.session_id for row in matches}
    return matches[0] if len(sessions) == 1 else None


def get_run(db: Any, organization_id: int, ref: str) -> Optional[Dict[str, Any]]:
    from app.models.agent_run_ledger import AgentActionReceipt

    row = resolve_run(db, organization_id, ref)
    if row is None:
        return None
    data = run_dict(row)
    receipts = db.query(AgentActionReceipt.event).filter(AgentActionReceipt.run_id == row.id).all()
    counts: Dict[str, int] = {}
    for (event,) in receipts:
        counts[event] = counts.get(event, 0) + 1
    data["actions"] = counts
    data["findings"] = finding_counts(db, organization_id, session_id=row.session_id)
    try:
        from app.services.agent.run_control import has_running_task

        data["in_progress_here"] = has_running_task(row.session_id)
    except Exception:
        data["in_progress_here"] = False
    return data


def _finding_query(db: Any, organization_id: int):
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability

    return db.query(Vulnerability, Asset.value).join(Asset, Vulnerability.asset_id == Asset.id) \
        .filter(Asset.organization_id == organization_id)


def _session_findings(db: Any, organization_id: int, session_id: str, *, limit: int = 500):
    """Agent findings of one session (metadata.session_id), newest first."""
    from app.models.vulnerability import Vulnerability

    from sqlalchemy import String, cast

    # s5: narrow by the session id in SQL before the limit. Filtering the
    # newest ``limit`` agent findings of the whole organization afterwards
    # dropped every finding of a run once the org had more newer findings.
    rows = _finding_query(db, organization_id).filter(
        Vulnerability.detected_by == "agent",
        cast(Vulnerability.metadata_, String).contains(str(session_id)),
    ).order_by(Vulnerability.id.desc()).limit(limit).all()
    return [(v, a) for v, a in rows if str((v.metadata_ or {}).get("session_id") or "") == session_id]


def finding_dict(vuln: Any, asset_value: str) -> Dict[str, Any]:
    return {
        "id": vuln.id,
        "title": (vuln.title or "")[:300],
        "severity": _enum(vuln.severity),
        "status": _enum(vuln.status),
        "asset": (asset_value or "")[:200],
        "verification_level": vuln.verification_level or "",
        "detected_by": vuln.detected_by or "",
        "cve_id": vuln.cve_id or "",
        "created_at": _iso(vuln.created_at),
    }


def list_findings(db: Any, organization_id: int, *, severity: Optional[str] = None,
                  status: Optional[str] = None, session_id: Optional[str] = None,
                  limit: int = 20) -> List[Dict[str, Any]]:
    from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus

    limit = max(1, min(int(limit or 20), 200))
    if session_id:
        pairs = _session_findings(db, organization_id, session_id)
        if severity:
            pairs = [(v, a) for v, a in pairs if _enum(v.severity) == severity]
        if status:
            pairs = [(v, a) for v, a in pairs if _enum(v.status) == status]
    else:
        query = _finding_query(db, organization_id)
        if severity:
            query = query.filter(Vulnerability.severity == Severity(severity))
        if status:
            query = query.filter(Vulnerability.status == VulnerabilityStatus(status))
        pairs = query.order_by(Vulnerability.id.desc()).limit(500).all()
    rank = {name: i for i, name in enumerate(SEVERITY_ORDER)}
    pairs = sorted(pairs, key=lambda p: (rank.get(_enum(p[0].severity), 9), -int(p[0].id)))
    return [finding_dict(v, a) for v, a in pairs[:limit]]


def finding_counts(db: Any, organization_id: int, *, session_id: Optional[str] = None) -> Dict[str, int]:
    from sqlalchemy import func

    from app.models.vulnerability import Vulnerability

    counts = {name: 0 for name in SEVERITY_ORDER}
    if session_id:
        for vuln, _ in _session_findings(db, organization_id, session_id):
            counts[_enum(vuln.severity)] = counts.get(_enum(vuln.severity), 0) + 1
        return counts
    rows = _finding_query(db, organization_id).with_entities(
        Vulnerability.severity, func.count(Vulnerability.id)).group_by(Vulnerability.severity).all()
    for sev, count in rows:
        counts[_enum(sev)] = int(count)
    return counts


def get_finding(db: Any, organization_id: int, finding_id: int) -> Optional[Dict[str, Any]]:
    from app.models.vulnerability import Vulnerability

    row = _finding_query(db, organization_id).filter(Vulnerability.id == int(finding_id)).first()
    if row is None:
        return None
    vuln, asset_value = row
    data = finding_dict(vuln, asset_value)
    meta = vuln.metadata_ or {}
    data.update({
        "description": (vuln.description or "")[:2000],
        "impact": (vuln.impact or "")[:1000],
        "remediation": (vuln.remediation or "")[:2000],
        "cvss_score": vuln.cvss_score,
        "cwe_id": vuln.cwe_id or "",
        "session_id": str(meta.get("session_id") or ""),
        "evidence_summary": evidence_summary(vuln),
    })
    return data


def evidence_summary(vuln: Any) -> Dict[str, Any]:
    """What backs the finding, without the evidence itself."""
    meta = vuln.metadata_ or {}
    state = meta.get("evidence") or {}
    refs = state.get("bindings") if isinstance(state, dict) else []
    roles: Dict[str, int] = {}
    if isinstance(refs, list):
        for ref in refs:
            if isinstance(ref, dict):
                role = str(ref.get("role") or "evidence")[:40]
                roles[role] = roles.get(role, 0) + 1
    retests = [
        {"verdict": r.get("verdict"), "at": r.get("at") or r.get("recorded_at"), "basis": r.get("basis")}
        for r in (meta.get("retests") or []) if isinstance(r, dict)
    ][-5:]
    trace = meta.get("trace") or {}
    return {
        "verification_level": vuln.verification_level or meta.get("verification_level") or "",
        "independently_verified": bool(meta.get("verification")),
        "evidence_records": sum(roles.values()),
        "evidence_roles": roles,
        "has_proof_of_concept": bool(vuln.proof_of_concept),
        "has_steps_to_reproduce": bool(vuln.steps_to_reproduce),
        "vulnerability_class": (trace.get("vulnerability_class") if isinstance(trace, dict) else "") or "",
        "retests": retests,
        "last_validation_verdict": vuln.last_validation_verdict or "",
    }


def report_summary(db: Any, organization_id: int, *, session_id: Optional[str] = None) -> Dict[str, Any]:
    from sqlalchemy import func

    from app.models.vulnerability import Vulnerability

    summary: Dict[str, Any] = {"organization_id": organization_id,
                               "by_severity": finding_counts(db, organization_id, session_id=session_id)}
    if session_id:
        pairs = _session_findings(db, organization_id, session_id)
        statuses: Dict[str, int] = {}
        for vuln, _ in pairs:
            statuses[_enum(vuln.status)] = statuses.get(_enum(vuln.status), 0) + 1
        summary["session_id"] = session_id
    else:
        statuses = {
            _enum(status): int(count) for status, count in _finding_query(db, organization_id)
            .with_entities(Vulnerability.status, func.count(Vulnerability.id))
            .group_by(Vulnerability.status).all()
        }
    summary["by_status"] = statuses
    summary["total"] = sum(summary["by_severity"].values())
    summary["top_findings"] = list_findings(db, organization_id, session_id=session_id, limit=10)
    return summary
