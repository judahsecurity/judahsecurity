"""SARIF 2.1.0 for pipeline scan results.

Built from ``pipeline_scans.finding_record`` dicts, so it carries no more than
the JSON results do. Each result gets ``partialFingerprints`` so GitHub code
scanning tracks the same finding across runs instead of opening a new alert
every build. Verified findings are ``error``/``warning`` by severity;
unverified ones are always ``note`` because they must not look like proven
issues.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "Aegis Prowl"
INFORMATION_URI = "https://github.com/judahsecurity/judahsecurity"

_VERIFIED_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                   "low": "note", "info": "note"}
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5",
                      "low": "3.0", "info": "0.0"}


def _rule_id(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (title or "finding").lower()).strip("-")
    return (slug or "finding")[:80]


def _result(record: dict[str, Any], platform_url: str) -> tuple[str, dict[str, Any]]:
    severity = str(record.get("severity") or "info").lower()
    verified = bool(record.get("verified"))
    rule_id = _rule_id(str(record.get("title") or ""))
    text = str(record.get("title") or "Finding")
    if not verified:
        text = f"[unverified] {text}"
    if record.get("baseline"):
        text += " (already known before this scan)"
    link = f"{platform_url.rstrip('/')}{record.get('platform_path') or ''}" if platform_url else ""
    if link:
        text += f" Details: {link}"
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "level": _VERIFIED_LEVEL.get(severity, "warning") if verified else "note",
        "message": {"text": text},
        "partialFingerprints": {"aegisFinding/v1": str(record.get("fingerprint") or "")},
        "properties": {
            "severity": severity,
            "verified": verified,
            "verification_level": record.get("verification_level"),
            "baseline": bool(record.get("baseline")),
            "aegis_finding_id": record.get("id"),
        },
    }
    url = str(record.get("url") or "")
    code = record.get("code_location") or {}
    if code.get("file"):
        # The handler that serves the vulnerable URL: lets code scanning
        # annotate the file in the pull request.
        result["locations"] = [{"physicalLocation": {
            "artifactLocation": {"uri": str(code["file"]), "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": max(1, int(code.get("line") or 1))},
        }}]
        if url:
            result["relatedLocations"] = [{
                "id": 1, "physicalLocation": {"artifactLocation": {"uri": url}},
                "message": {"text": f"{'Reproduced against' if verified else 'Reported at'} {url}"},
            }]
    elif url:
        result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": url}}}]
    return rule_id, result


def results_to_sarif(
    records: Iterable[dict[str, Any]],
    *,
    platform_url: str = "",
    tool_version: str = "",
) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for record in records or []:
        if not isinstance(record, dict):
            continue
        rule_id, result = _result(record, platform_url)
        severity = str(record.get("severity") or "info").lower()
        rule = rules.setdefault(rule_id, {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": str(record.get("title") or rule_id)[:120]},
            "properties": {"tags": ["security", "dast"], "security-severity": "0.0"},
        })
        if record.get("cwe_id"):
            rule["properties"]["tags"] = sorted({*rule["properties"]["tags"], str(record["cwe_id"])})
        if float(_SECURITY_SEVERITY.get(severity, "0.0")) > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = _SECURITY_SEVERITY.get(severity, "0.0")
        results.append(result)
    return {
        "version": SARIF_VERSION,
        "$schema": SARIF_SCHEMA,
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME,
                "version": tool_version or "0.0.0",
                "informationUri": INFORMATION_URI,
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


__all__ = ["results_to_sarif"]
