"""Server-side findings export (g2): CSV or JSON of every finding matching the list filters.

The route resolves the matching ids (org-filtered, capped) inside the request,
then streams rows in batches from its own database session; each batch query
filters by the organization again. Cells that a spreadsheet would read as a
formula are prefixed with a quote (CSV injection).
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional

MAX_EXPORT_ROWS = 50_000
BATCH = 500

COLUMNS = (
    "id", "title", "severity", "opes_category", "status", "host", "asset_id", "template_id",
    "cve_id", "cwe_id", "cvss_score", "detected_by", "matched_at", "first_detected",
    "last_detected", "verification_level", "poe_level", "poe_basis", "last_replay_verdict",
    "last_replay_at", "evidence_count", "evidence_digest", "evidence_stale", "report_state",
    "risk_level", "triage_status", "kev", "description", "confidence_rationale", "counterevidence",
    "report_draft_status", "report_draft_stale", "accepted_report",
)
# q4: an accepted reporter draft is exported, cut to this many characters
# with any code fence left open closed (report_drafts.truncate_markdown).
MAX_REPORT_CHARS = 20_000

_FORMULA_PREFIX = ("=", "+", "-", "@", "\t", "\r")


def _enum(value: Any) -> Any:
    return getattr(value, "value", value)


def _iso(value: Any) -> Optional[str]:
    return value.isoformat() if isinstance(value, datetime) else value


def finding_row(vuln: Any) -> Dict[str, Any]:
    from app.services.finding_proof import proof_fields
    from app.services.report_drafts import accepted_draft, draft_view

    meta = vuln.metadata_ if isinstance(vuln.metadata_, dict) else {}
    proof = proof_fields(vuln, meta, verify_hashes=False)
    delphi = meta.get("delphi") if isinstance(meta.get("delphi"), dict) else {}
    asset = getattr(vuln, "asset", None)
    draft = draft_view(vuln)
    accepted = accepted_draft(vuln, limit=MAX_REPORT_CHARS)
    return {
        "id": vuln.id,
        "title": vuln.title,
        "severity": _enum(vuln.severity),
        "opes_category": vuln.oracle_opes_category,
        "status": _enum(vuln.status) or "open",
        "host": getattr(asset, "value", None),
        "asset_id": vuln.asset_id,
        "template_id": vuln.template_id,
        "cve_id": vuln.cve_id,
        "cwe_id": vuln.cwe_id,
        "cvss_score": vuln.cvss_score,
        "detected_by": vuln.detected_by,
        "matched_at": meta.get("nuclei_matched_at") or ((vuln.evidence or "")[:200] or None),
        "first_detected": _iso(vuln.first_detected or vuln.created_at),
        "last_detected": _iso(vuln.last_detected),
        "verification_level": proof.get("verification_level"),
        "poe_level": proof.get("poe_level"),
        "poe_basis": proof.get("poe_basis"),
        "last_replay_verdict": proof.get("last_replay_verdict"),
        "last_replay_at": proof.get("last_replay_at"),
        "evidence_count": proof.get("evidence_count"),
        "evidence_digest": proof.get("evidence_digest"),
        "evidence_stale": list(proof.get("evidence_stale") or []),
        "report_state": proof.get("report_state"),
        "risk_level": vuln.sev_level,
        "triage_status": vuln.sev_status,
        "kev": bool(delphi.get("kev")),
        "description": vuln.description,
        "confidence_rationale": proof.get("confidence_rationale"),
        "counterevidence": proof.get("counterevidence"),
        "report_draft_status": (draft or {}).get("status"),
        "report_draft_stale": (draft or {}).get("stale"),
        "accepted_report": (accepted or {}).get("markdown"),
    }


def csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        value = " ".join(str(v) for v in value)
    text = str(value)
    if text.startswith(_FORMULA_PREFIX):
        text = "'" + text
    return text


def _rows(load_batch, ids: List[int]) -> Iterator[Dict[str, Any]]:
    for start in range(0, len(ids), BATCH):
        chunk = ids[start:start + BATCH]
        by_id = {v.id: v for v in load_batch(chunk)}
        for vid in chunk:  # keep the list order
            vuln = by_id.get(vid)
            if vuln is not None:
                yield finding_row(vuln)


def stream_csv(load_batch, ids: List[int]) -> Iterator[str]:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(COLUMNS)
    for row in _rows(load_batch, ids):
        writer.writerow([csv_cell(row[c]) for c in COLUMNS])
        if buf.tell() > 64_000:
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate()
    yield buf.getvalue()


def stream_json(load_batch, ids: List[int], meta: Dict[str, Any]) -> Iterator[str]:
    head = json.dumps(meta, default=str)[:-1]
    yield head + ', "items": ['
    first = True
    for row in _rows(load_batch, ids):
        yield ("" if first else ",") + json.dumps(row, default=str)
        first = False
    yield "]}"


__all__ = ["COLUMNS", "MAX_EXPORT_ROWS", "csv_cell", "finding_row", "stream_csv", "stream_json"]
