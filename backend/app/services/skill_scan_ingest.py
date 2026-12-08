"""Turn agent-skill scan SARIF (tools/skill-scan, or any SARIF 2.1.0 skill
scanner such as SkillSpector) into platform vulnerabilities.

A CI job posts one report per scan to ``POST /ingest/skill-scan``. Each
repository becomes an asset (type OTHER, ``metadata.kind = code_repository``)
and each result becomes a Vulnerability with ``detected_by = "skill-scan"``,
so it lands in the normal findings list, remediation workflow, exceptions and
Jira / ServiceNow automation.

Lifecycle
  * Dedup key: ``template_id = "skill-scan:<fingerprint>"``. The fingerprint is
    the result's ``partialFingerprints["judahSkillScan/v1"]`` when present
    (stable across line moves), else a hash of tool + rule + file + message.
  * Seen again while RESOLVED / MITIGATED -> reopened (the fix didn't hold).
    ACCEPTED and FALSE_POSITIVE are analyst decisions and are left alone.
  * Result suppressed in the repo (``.skill-scan-ignore``) -> stored or moved to
    ACCEPTED with the in-repo justification, so exceptions stay auditable.
  * ``full_scan`` (a complete scan of the default branch) -> OPEN / IN_PROGRESS
    findings from the same tool that no longer appear are RESOLVED with
    ``metadata.auto_resolved``: the fix is verified by the rescan.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.asset import Asset, AssetType
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus

logger = logging.getLogger(__name__)

SOURCE = "skill-scan"
FINGERPRINT_KEY = "judahSkillScan/v1"
MAX_RESULTS = 5000
OWASP_AST10_URL = "https://owasp.github.io/www-project-agentic-skills-top-10/"

# Statuses a redetection reopens. ACCEPTED / FALSE_POSITIVE are human calls.
_REOPEN = {VulnerabilityStatus.RESOLVED, VulnerabilityStatus.MITIGATED}
_ACTIVE = {VulnerabilityStatus.OPEN, VulnerabilityStatus.IN_PROGRESS}

_LEVEL_SEVERITY = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW,
                   "none": Severity.INFO}


@dataclass
class SkillScanResult:
    created: int = 0
    updated: int = 0
    reopened: int = 0
    accepted: int = 0
    auto_resolved: int = 0
    skipped: int = 0
    asset_id: Optional[int] = None
    new_vulnerability_ids: List[int] = field(default_factory=list)
    reopened_vulnerability_ids: List[int] = field(default_factory=list)
    # (vulnerability id, old status, new status) for ticket sync
    transitions: List[Tuple[int, str, str]] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {k: getattr(self, k) for k in self.__dataclass_fields__ if k != "transitions"}


# --------------------------------------------------------------------------
# SARIF helpers
# --------------------------------------------------------------------------

def _severity(result: dict, rule: dict) -> Severity:
    props = {**(rule.get("properties") or {}), **(result.get("properties") or {})}
    raw = props.get("security-severity")
    try:
        score = float(raw)
    except (TypeError, ValueError):
        score = None
    if score is not None:
        if score >= 9.0:
            return Severity.CRITICAL
        if score >= 7.0:
            return Severity.HIGH
        if score >= 4.0:
            return Severity.MEDIUM
        if score > 0.0:
            return Severity.LOW
        return Severity.INFO
    level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
    return _LEVEL_SEVERITY.get(level, Severity.MEDIUM)


def _text(obj: Any) -> str:
    if isinstance(obj, dict):
        return str(obj.get("text") or obj.get("markdown") or "")
    return str(obj or "")


def _location(result: dict, artifacts: list) -> Tuple[str, int, str]:
    """(uri, start line, sha-256 of the scanned bytes if the report has it)."""
    locs = result.get("locations") or [{}]
    phys = (locs[0] or {}).get("physicalLocation") or {}
    art = phys.get("artifactLocation") or {}
    uri = str(art.get("uri") or "")
    digest = ""
    idx = art.get("index")
    if isinstance(idx, int) and 0 <= idx < len(artifacts):
        entry = artifacts[idx] or {}
        uri = uri or str(((entry.get("location") or {}).get("uri")) or "")
        digest = str((entry.get("hashes") or {}).get("sha-256") or "")
    line = (phys.get("region") or {}).get("startLine") or 0
    try:
        line = int(line)
    except (TypeError, ValueError):
        line = 0
    return uri, line, digest


def _fingerprint(tool: str, rule_id: str, uri: str, result: dict) -> str:
    fp = (result.get("partialFingerprints") or {}).get(FINGERPRINT_KEY)
    if isinstance(fp, str) and fp:
        return fp[:64]
    msg = " ".join(_text(result.get("message")).split())
    return hashlib.sha256(f"{tool}|{rule_id}|{uri}|{msg}".encode()).hexdigest()


def _permalink(repository: str, commit_sha: Optional[str], uri: str, line: int) -> Optional[str]:
    host = repository.split("/", 1)[0].lower()
    if not commit_sha or not uri or host not in ("github.com", "gitlab.com"):
        return None
    sep = "/-/blob/" if host == "gitlab.com" else "/blob/"
    anchor = f"#L{line}" if line else ""
    return f"https://{repository}{sep}{commit_sha}/{uri}{anchor}"


# --------------------------------------------------------------------------
# Persistence
# --------------------------------------------------------------------------

def _repo_asset(db: Session, org_id: int, repository: str) -> Asset:
    asset = (
        db.query(Asset)
        .filter(Asset.organization_id == org_id, Asset.value == repository)
        .first()
    )
    if asset:
        return asset
    asset = Asset(
        name=repository[:255], value=repository, asset_type=AssetType.OTHER,
        organization_id=org_id, discovery_source=SOURCE,
        description="Code repository containing agent skills",
        tags=["code-repository", "agent-skills"],
        metadata_={"kind": "code_repository"},
    )
    db.add(asset)
    db.flush()
    return asset


def ingest_skill_scan(
    db: Session,
    org_id: int,
    *,
    repository: str,
    sarif: dict,
    ref: Optional[str] = None,
    commit_sha: Optional[str] = None,
    run_url: Optional[str] = None,
    full_scan: bool = False,
) -> SkillScanResult:
    """Upsert every result of ``sarif`` as a vulnerability on the repo asset.

    Commits. Callers queue ticket automation for ``new_vulnerability_ids`` and
    ``reopened_vulnerability_ids`` afterwards.
    """
    out = SkillScanResult()
    asset = _repo_asset(db, org_id, repository)
    out.asset_id = asset.id
    now = datetime.utcnow()

    existing: Dict[str, Vulnerability] = {
        v.template_id: v
        for v in db.query(Vulnerability).filter(
            Vulnerability.asset_id == asset.id, Vulnerability.detected_by == SOURCE
        )
    }
    seen: set = set()
    tools: set = set()
    budget = MAX_RESULTS

    for run in sarif.get("runs") or []:
        driver = ((run.get("tool") or {}).get("driver")) or {}
        tool = str(driver.get("name") or "unknown")
        tool_version = str(driver.get("version") or "")
        tools.add(tool)
        rules = {r.get("id"): r for r in driver.get("rules") or [] if isinstance(r, dict)}
        artifacts = run.get("artifacts") or []

        for result in run.get("results") or []:
            if budget <= 0:
                out.skipped += 1
                continue
            budget -= 1
            rule_id = str(result.get("ruleId") or "unknown")
            rule = rules.get(rule_id) or {}
            uri, line, digest = _location(result, artifacts)
            if not uri:
                out.skipped += 1
                continue
            template_id = f"{SOURCE}:{_fingerprint(tool, rule_id, uri, result)}"
            if template_id in seen:
                continue
            seen.add(template_id)

            props = {**(rule.get("properties") or {}), **(result.get("properties") or {})}
            ast = props.get("owasp-ast10") or ""
            suppressions = result.get("suppressions") or []
            justification = "; ".join(
                _text(s.get("justification")) for s in suppressions if isinstance(s, dict)
            ) or ("suppressed in repository" if suppressions else "")
            message = _text(result.get("message"))
            snippet = str(props.get("snippet") or "")[:500]
            rule_name = _text(rule.get("shortDescription")) or rule.get("name") or rule_id
            permalink = _permalink(repository, commit_sha, uri, line)

            evidence = {
                "repository": repository, "file": uri, "line": line, "snippet": snippet,
                "file_sha256": digest or None, "commit_sha": commit_sha, "ref": ref,
                "permalink": permalink, "run_url": run_url, "message": message,
            }
            meta = {
                "skill_scan": {
                    "tool": tool, "tool_version": tool_version, "rule_id": rule_id,
                    "owasp_ast10": ast or None, "layer": props.get("layer"),
                    "file": uri, "line": line, "file_sha256": digest or None,
                    "commit_sha": commit_sha, "ref": ref, "run_url": run_url,
                    "suppressed": bool(suppressions), "justification": justification or None,
                },
            }

            vuln = existing.get(template_id)
            if vuln is None:
                vuln = Vulnerability(
                    title=f"{rule_name} in {uri}"[:500],
                    description=(
                        f"{_text(rule.get('fullDescription')) or rule_name}\n\n"
                        f"Detected by {tool} rule {rule_id}"
                        + (f" (OWASP Agentic Skills Top 10 {ast})" if ast else "")
                        + f" in `{uri}`" + (f" line {line}" if line else "") + f" of {repository}."
                    ),
                    severity=_severity(result, rule),
                    asset_id=asset.id,
                    detected_by=SOURCE,
                    template_id=template_id,
                    matcher_name=rule_id[:255],
                    verification_level="source_verified",
                    affected_component=f"{repository}/{uri}"[:500],
                    evidence=json.dumps(evidence, sort_keys=True),
                    remediation=_text(rule.get("help")) or None,
                    references=[OWASP_AST10_URL] + ([permalink] if permalink else []),
                    tags=["agent-skill"] + ([ast] if ast else []),
                    metadata_=meta,
                    first_detected=now,
                    last_detected=now,
                    status=VulnerabilityStatus.ACCEPTED if suppressions else VulnerabilityStatus.OPEN,
                )
                db.add(vuln)
                db.flush()
                existing[template_id] = vuln
                if suppressions:
                    out.accepted += 1
                else:
                    out.created += 1
                    out.new_vulnerability_ids.append(vuln.id)
                continue

            vuln.last_detected = now
            vuln.evidence = json.dumps(evidence, sort_keys=True)
            vuln.metadata_ = {**(vuln.metadata_ or {}), **meta}
            old = vuln.status.value if vuln.status else "open"
            if suppressions:
                if vuln.status in _ACTIVE or vuln.status in _REOPEN:
                    vuln.status = VulnerabilityStatus.ACCEPTED
                    out.transitions.append((vuln.id, old, vuln.status.value))
                    out.accepted += 1
                else:
                    out.updated += 1
            elif vuln.status in _REOPEN:
                vuln.status = VulnerabilityStatus.OPEN
                vuln.resolved_at = None
                vuln.metadata_ = {**vuln.metadata_, "reopened_at": now.isoformat(),
                                  "reopened_reason": "Detected again by skill scan"}
                out.reopened += 1
                out.reopened_vulnerability_ids.append(vuln.id)
                out.transitions.append((vuln.id, old, vuln.status.value))
            else:
                out.updated += 1

    if full_scan:
        for template_id, vuln in existing.items():
            if template_id in seen or vuln.status not in _ACTIVE:
                continue
            tool = ((vuln.metadata_ or {}).get("skill_scan") or {}).get("tool")
            if tool not in tools:
                continue  # a different scanner's finding; this report says nothing about it
            out.transitions.append((vuln.id, vuln.status.value, VulnerabilityStatus.RESOLVED.value))
            vuln.status = VulnerabilityStatus.RESOLVED
            vuln.resolved_at = now
            vuln.metadata_ = {
                **(vuln.metadata_ or {}),
                "auto_resolved": True,
                "auto_resolved_reason": "Not detected in full skill scan"
                + (f" of {commit_sha}" if commit_sha else ""),
                "auto_resolved_at": now.isoformat(),
                "auto_resolved_run_url": run_url,
            }
            out.auto_resolved += 1

    db.commit()
    logger.info("skill-scan ingest org=%s repo=%s %s", org_id, repository, out.as_dict())
    return out
