"""Read a finished run's findings from whatever the operator exported.

Scoring never re-runs anything: it reads one of these files, offline.

* ``prowl-run-export/1`` JSON (``backend/scripts/export_agent_run.py``):
  candidates with the verifier's status.
* Run report JSON: the ``/agent/sessions/{id}/report`` builder output
  (``{"markdown", "data": {"outcome", "findings", ...}}``) or its ``data``.
* Run report Markdown: the same report downloaded as ``run-report-<id>.md``.
* A findings JSONL sink (the harness scanner's ``findings.jsonl``).
* A generic findings list, ``{"findings": [...]}`` (Burp/ZAP/AntiFox
  conversions, the platform's unified ``/scans/export/all``).

Every loader returns ``{"source", "label", "findings", "export", "meta"}``;
each finding row has ``id, title, class, target, severity, status,
description``. ``status`` is one of ``confirmed, reproduced, refuted,
inconclusive, pending, reported``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

# Recon/inventory rows in a unified export are not vulnerability claims.
NON_FINDING_TYPES = {"port", "subdomain", "domain", "ip_address", "url", "technology",
                     "dns_record", "certificate", "mail_infrastructure", "third_party_vendor",
                     "tls_analysis", "security_header", "screenshot"}
STATUSES = ("confirmed", "reproduced", "refuted", "inconclusive", "pending", "reported")


def _prowl_status(row: Dict[str, Any]) -> str:
    status = str(row.get("status") or "pending").lower()
    if status not in ("confirmed", "refuted") and (
            str(row.get("review_status") or "") == "reproduced"
            or str((row.get("reproduction") or {}).get("status") or "") == "reproduced"):
        return "reproduced"
    return status if status in ("confirmed", "refuted", "inconclusive", "pending") else "pending"


def _generic_status(row: Dict[str, Any]) -> str:
    status = str(row.get("status") or row.get("verdict") or "").lower()
    raw_data = row.get("raw_data") if isinstance(row.get("raw_data"), dict) else {}
    poc_confirmed = (raw_data.get("poc") or {}).get("confirmed") is True
    if (row.get("verified") is True or row.get("confirmed") is True or poc_confirmed
            or status in ("confirmed", "verified")):
        return "confirmed"
    if status in ("refuted", "false_positive", "rejected", "invalid"):
        return "refuted"
    if status in ("reproduced",):
        return "reproduced"
    if status in ("inconclusive",):
        return "inconclusive"
    return "reported"


def _text(*values: Any) -> str:
    return " ".join(str(v) for v in values if v not in (None, "", [], {}))


def _row(index: int, row: Dict[str, Any], status: str) -> Dict[str, Any]:
    poc = ((row.get("raw_data") or {}).get("poc") or {}) if isinstance(row.get("raw_data"), dict) else {}
    return {
        "id": str(row.get("id") or f"f{index + 1}"),
        "title": str(row.get("title") or row.get("name") or row.get("type") or ""),
        "class": str(row.get("vulnerability_class") or row.get("class") or "").strip().lower(),
        "target": str(row.get("target") or row.get("url") or row.get("endpoint")
                      or poc.get("endpoint") or row.get("affected_component")
                      or row.get("asset") or ""),
        "severity": str(row.get("severity") or "").lower(),
        "status": status,
        "description": _text(row.get("description"), row.get("evidence"), row.get("parameter"),
                             row.get("impact"), row.get("proof_of_concept"),
                             row.get("steps_to_reproduce"), row.get("verifier_summary"),
                             poc.get("payload"), poc.get("execution_evidence"),
                             poc.get("response_snippet"))[:4000],
    }


def _from_report_data(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for index, f in enumerate(data.get("findings") or []):
        if not isinstance(f, dict):
            continue
        status = "confirmed" if f.get("confirmed") else (
            "refuted" if str(f.get("status") or "").lower() in ("false_positive", "rejected")
            else "reported")
        rows.append(_row(index, {
            "id": f.get("id"), "title": f.get("title"), "severity": f.get("severity"),
            "target": f.get("affected_component") or f.get("asset"),
            "steps_to_reproduce": f.get("steps_to_reproduce"),
            "proof_of_concept": f.get("proof_of_concept"), "impact": f.get("impact"),
        }, status))
    return rows


_HEADING = re.compile(r"^### #(\S+) (.+)$")
_UNESCAPE = re.compile(r"\\(.)")


def _unescape(text: str) -> str:
    return _UNESCAPE.sub(r"\1", text.strip())


def parse_report_markdown(markdown: str) -> Dict[str, Any]:
    """Findings from a run report Markdown (``run_report.render``)."""
    lines = markdown.splitlines()
    meta: Dict[str, Any] = {}
    m = re.search(r"^- Session: `([^`]*)`", markdown, flags=re.M)
    if m:
        meta["session_id"] = _unescape(m.group(1))
    title = re.search(r"^# Run report: (.+)$", markdown, flags=re.M)
    if title:
        meta["title"] = _unescape(title.group(1))
    findings: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    body: List[str] = []
    in_findings = False

    def close():
        if current is not None:
            current["description"] = " ".join(body)[:4000]
            findings.append(current)

    for line in lines:
        if line.startswith("## "):
            close()
            current, body = None, []
            in_findings = line.strip() == "## Findings"
            continue
        if not in_findings:
            continue
        head = _HEADING.match(line)
        if head:
            close()
            current, body = {"id": head.group(1), "title": _unescape(head.group(2)),
                             "class": "", "target": "", "severity": "", "status": "reported"}, []
            continue
        if current is None:
            continue
        if line.startswith("- Severity:"):
            sev = re.match(r"- Severity: ([^;]*);", line)
            current["severity"] = _unescape(sev.group(1)).lower() if sev else ""
            if "not confirmed" in line:
                current["status"] = "reported"
            elif re.search(r"\bconfirmed\b", line):
                current["status"] = "confirmed"
            if re.search(r"status: (false\\?_positive|rejected)", line):
                current["status"] = "refuted"
        elif line.startswith("- Asset:"):
            comp = re.search(r"; component: (.+)$", line)
            asset = re.match(r"- Asset: ([^;]*)", line)
            current["target"] = _unescape(comp.group(1) if comp else (asset.group(1) if asset else ""))
        elif not line.startswith("```") and not line.startswith("**"):
            body.append(line.strip())
    close()
    return {"meta": meta, "findings": findings}


def load_any(path: Path) -> Dict[str, Any]:
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    label = path.stem
    if path.suffix.lower() in (".md", ".markdown"):
        parsed = parse_report_markdown(text)
        return {"source": "run_report_md", "label": label, "findings": parsed["findings"],
                "export": {}, "meta": parsed["meta"]}
    if path.suffix.lower() == ".jsonl":
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
        return _generic(rows, label, "findings_jsonl")
    data = json.loads(text)
    if isinstance(data, dict) and str(data.get("schema") or "").startswith("prowl-run-export/"):
        rows = [_row(i, r, _prowl_status(r)) for i, r in enumerate(data.get("candidates") or [])
                if isinstance(r, dict)]
        meta = {k: data.get(k) for k in ("session_id", "commit", "model") if data.get(k)}
        return {"source": "prowl", "label": label, "findings": rows, "export": data, "meta": meta}
    if isinstance(data, dict) and isinstance(data.get("data"), dict) and "findings" in data["data"]:
        data = data["data"]
    if isinstance(data, dict) and "outcome" in data and isinstance(data.get("findings"), list):
        outcome = data.get("outcome") or {}
        meta = {"session_id": outcome.get("session_id"), "title": outcome.get("title")}
        return {"source": "run_report_json", "label": label, "findings": _from_report_data(data),
                "export": {}, "meta": {k: v for k, v in meta.items() if v}}
    rows = data.get("findings") if isinstance(data, dict) else data
    return _generic(rows or [], label, "generic")


def _generic(rows: List[Any], label: str, source: str) -> Dict[str, Any]:
    out = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        if str(row.get("type") or "").lower() in NON_FINDING_TYPES:
            continue
        out.append(_row(index, row, _generic_status(row)))
    return {"source": source, "label": label, "findings": out, "export": {}, "meta": {}}


__all__ = ["load_any", "parse_report_markdown", "STATUSES"]
