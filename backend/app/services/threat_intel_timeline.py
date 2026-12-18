"""Deterministic CVE exploitation and detection timeline composition."""

from __future__ import annotations

import hashlib
import json
from datetime import date, datetime, timezone
from typing import Any, Iterable

from fastapi import HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.custom_nuclei_template import CustomNucleiTemplate
from app.models.vulnerability import Vulnerability


_KIND_ORDER = {
    "cve_published": 10,
    "cve_modified": 20,
    "public_exploit_released": 30,
    "known_exploited_added": 40,
    "ransomware_activity_reported": 50,
    "detection_authored": 60,
    "detection_available": 70,
    "detection_enabled": 80,
    "first_asset_detected": 90,
    "remediation_due": 100,
}


def resolve_organization_id(current_user: Any, requested_id: int | None) -> int | None:
    """Resolve a request tenant without allowing cross-organization selection."""
    if getattr(current_user, "is_superuser", False):
        return requested_id
    user_org = getattr(current_user, "organization_id", None)
    if user_org is None:
        raise HTTPException(status_code=403, detail="Your account is not assigned to an organization")
    if requested_id is not None and requested_id != user_org:
        raise HTTPException(status_code=403, detail="Access denied to this organization")
    return user_org


def normalize_timestamp(value: Any) -> str | None:
    """Return an RFC3339 UTC timestamp, or None when the source has no date."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime(value.year, value.month, value.day)
    else:
        raw = str(value).strip()
        if not raw:
            return None
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            for fmt in ("%Y/%m/%d", "%Y-%m-%d"):
                try:
                    parsed = datetime.strptime(raw, fmt)
                    break
                except ValueError:
                    continue
            else:
                return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _event(
    *,
    cve_id: str,
    kind: str,
    category: str,
    timestamp: Any,
    title: str,
    source_id: str,
    source_label: str,
    description: str | None = None,
    source_url: str | None = None,
    deadline: bool = False,
    scope: str = "global",
    metadata: dict[str, Any] | None = None,
    identity: str = "",
) -> dict[str, Any] | None:
    normalized = normalize_timestamp(timestamp)
    if not normalized:
        return None
    safe_metadata = {k: v for k, v in (metadata or {}).items() if v not in (None, "", [])}
    stable = json.dumps(
        [cve_id.upper(), kind, source_id, normalized, identity, scope],
        separators=(",", ":"),
        ensure_ascii=True,
    )
    source = {"id": source_id, "label": source_label}
    if source_url:
        source["url"] = source_url
    return {
        "id": f"intel_{hashlib.sha256(stable.encode()).hexdigest()[:20]}",
        "kind": kind,
        "category": category,
        "timestamp": normalized,
        "title": title,
        "description": description,
        "source": source,
        "deadline": deadline,
        "scope": scope,
        "metadata": safe_metadata,
    }


def _append(events: list[dict[str, Any]], event: dict[str, Any] | None) -> None:
    if event:
        events.append(event)


def external_intel_events(
    cve_id: str,
    catalog: dict[str, Any] | None,
    exploitation: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Map trustworthy upstream dates to typed events; undated claims are omitted."""
    cve = cve_id.upper()
    catalog = catalog or {}
    exploitation = exploitation or {}
    events: list[dict[str, Any]] = []

    nvd = catalog.get("nvd") or {}
    nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve}"
    _append(events, _event(cve_id=cve, kind="cve_published", category="publication",
        timestamp=nvd.get("published"), title="CVE published", source_id="nvd",
        source_label="NVD", source_url=nvd_url))
    _append(events, _event(cve_id=cve, kind="cve_modified", category="modification",
        timestamp=nvd.get("last_modified"), title="CVE record modified", source_id="nvd",
        source_label="NVD", source_url=nvd_url))

    cisa = exploitation.get("cisa") or {}
    cisa_added = cisa.get("dateAdded") or cisa.get("date_added")
    ransomware = str(cisa.get("knownRansomwareCampaignUse") or cisa.get("known_ransomware_use") or "")
    cisa_description = "Added to the CISA Known Exploited Vulnerabilities catalog."
    if ransomware.lower() in {"known", "yes"}:
        cisa_description += " CISA associates this CVE with known ransomware campaigns."
    _append(events, _event(cve_id=cve, kind="known_exploited_added", category="exploitation",
        timestamp=cisa_added, title="CISA confirmed known exploitation", description=cisa_description,
        source_id="cisa_kev", source_label="CISA KEV",
        source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        metadata={"known_ransomware_use": ransomware or None}))
    _append(events, _event(cve_id=cve, kind="remediation_due", category="deadline",
        timestamp=cisa.get("dueDate") or cisa.get("due_date"), title="CISA remediation deadline",
        description=cisa.get("requiredAction") or cisa.get("required_action"),
        source_id="cisa_kev", source_label="CISA KEV",
        source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog", deadline=True))

    vulncheck = exploitation.get("vulncheck") or {}
    _append(events, _event(cve_id=cve, kind="known_exploited_added", category="exploitation",
        timestamp=vulncheck.get("date_added") or vulncheck.get("_timestamp"),
        title="VulnCheck reported exploitation", source_id="vulncheck_kev",
        source_label="VulnCheck KEV", source_url="https://vulncheck.com/advisories"))

    exploit_intelligence = catalog.get("exploit_intelligence") or {}
    dated_artifacts = [
        artifact for artifact in (exploit_intelligence.get("artifacts") or [])
        if isinstance(artifact, dict) and normalize_timestamp(artifact.get("published_at"))
    ]
    if dated_artifacts:
        first_public = min(dated_artifacts, key=lambda row: normalize_timestamp(row.get("published_at")) or "")
        reference = first_public.get("canonical_url")
        _append(events, _event(
            cve_id=cve, kind="public_exploit_first_seen", category="exploitation",
            timestamp=first_public.get("published_at"), title="First public exploit artifact observed",
            source_id=str(first_public.get("source") or "public_exploit"),
            source_label=str(first_public.get("source") or "Public exploit source"),
            source_url=reference, identity=str(first_public.get("artifact_id") or reference or ""),
            metadata={"reference": reference, "maturity": first_public.get("maturity"),
                      "artifact_count": exploit_intelligence.get("artifact_count")},
        ))
        weaponized = [row for row in dated_artifacts if row.get("maturity") == "weaponized_turnkey"]
        if weaponized:
            first_weaponized = min(weaponized, key=lambda row: normalize_timestamp(row.get("published_at")) or "")
            reference = first_weaponized.get("canonical_url")
            _append(events, _event(
                cve_id=cve, kind="weaponized_exploit_first_seen", category="exploitation",
                timestamp=first_weaponized.get("published_at"), title="First weaponized public exploit observed",
                source_id=str(first_weaponized.get("source") or "public_exploit"),
                source_label=str(first_weaponized.get("source") or "Public exploit source"),
                source_url=reference, identity=str(first_weaponized.get("artifact_id") or reference or ""),
                metadata={"reference": reference, "maturity": "weaponized_turnkey"},
            ))

    shadow = exploitation.get("shadowserver_direct") or {}
    if shadow.get("status") == "ok" and shadow.get("found") and not shadow.get("stale"):
        _append(events, _event(
            cve_id=cve, kind="exploitation_attempt_observed", category="threat_activity",
            timestamp=shadow.get("first_seen"), title="CVE-targeted exploitation attempt observed",
            description="Shadowserver honeypot telemetry indicates scanning or an exploit attempt; it does not prove successful compromise.",
            source_id="shadowserver_reports", source_label="Shadowserver Reports API",
            source_url=shadow.get("canonical_url"), scope="organization",
            metadata={"sighting_count": shadow.get("sighting_count"),
                      "observation_days": shadow.get("observation_days"),
                      "report_type": shadow.get("report_type"),
                      "telemetry_class": shadow.get("telemetry_class")},
        ))
    return events


def _template_digest(template: CustomNucleiTemplate) -> str:
    return template.content_digest or hashlib.sha256((template.template_yaml or "").encode()).hexdigest()


def first_party_detection_events(
    db: Session,
    cve_id: str,
    organization_id: int | None,
) -> list[dict[str, Any]]:
    """Return only detection milestones visible to the selected organization."""
    if organization_id is None:
        return []
    cve = cve_id.upper()
    events: list[dict[str, Any]] = []
    templates = db.query(CustomNucleiTemplate).filter(
        CustomNucleiTemplate.organization_id == organization_id
    ).all()
    for template in templates:
        if cve not in {str(item).upper() for item in (template.cve_ids or [])}:
            continue
        digest = _template_digest(template)
        metadata = {
            "template_id": template.template_id,
            "template_name": template.name,
            "cve_id": cve,
            "version": digest[:12],
            "content_digest": f"sha256:{digest}",
            "provider": "Judah Nuclei",
            "reference": f"/nuclei-templates/{template.id}",
        }
        common = dict(cve_id=cve, source_id="judah_nuclei", source_label="Judah Nuclei",
                      scope="organization", metadata=metadata, identity=f"{organization_id}:{template.id}")
        _append(events, _event(kind="detection_authored", category="detection_authored",
            timestamp=template.created_at, title="Nuclei detection authored", **common))
        _append(events, _event(kind="detection_available", category="detection_available",
            timestamp=template.released_at, title="Nuclei detection released", **common))
        _append(events, _event(kind="detection_enabled", category="detection_enabled",
            timestamp=template.enabled_at, title="Nuclei detection enabled for organization", **common))

    first = (
        db.query(Vulnerability)
        .join(Asset, Vulnerability.asset_id == Asset.id)
        .filter(
            Asset.organization_id == organization_id,
            func.upper(Vulnerability.cve_id) == cve,
            func.lower(func.coalesce(Vulnerability.detected_by, "")).like("%nuclei%"),
        )
        .order_by(Vulnerability.first_detected.asc(), Vulnerability.id.asc())
        .first()
    )
    if first:
        template_id = first.template_id or ""
        _append(events, _event(
            cve_id=cve, kind="first_asset_detected", category="asset_detected",
            timestamp=first.first_detected, title="First affected asset detected by Nuclei",
            description="First Nuclei finding for this CVE in the organization.",
            source_id="judah_nuclei", source_label="Judah Nuclei", scope="organization",
            identity=f"{organization_id}:{first.id}",
            metadata={"template_id": template_id or None, "cve_id": cve,
                      "provider": "Judah Nuclei"},
        ))
    return events


def first_party_response_status(
    db: Session,
    cve_ids: Iterable[str],
    organization_id: int | None,
) -> dict[str, dict[str, Any]]:
    """Summarize recorded response evidence for one organization in two DB reads.

    A missing record means "not recorded in Aegis", not that no work was done.
    Global intelligence must never be mistaken for an organization's response.
    """
    if organization_id is None:
        return {}
    ids = {str(cve).upper() for cve in cve_ids if cve}
    if not ids:
        return {}

    status: dict[str, dict[str, Any]] = {
        cve: {
            "assessment": "not_recorded",
            "detection": "not_recorded",
            "scan": "not_recorded",
            "last_scan_at": None,
            "last_detected_at": None,
            "affected_assets": 0,
            "findings": {},
        }
        for cve in ids
    }
    assets: dict[str, set[int]] = {cve: set() for cve in ids}
    detection_order = {"not_recorded": 0, "disabled": 1, "draft": 2, "active": 3}

    templates = db.query(CustomNucleiTemplate).filter(
        CustomNucleiTemplate.organization_id == organization_id
    ).all()
    for template in templates:
        for cve in {str(item).upper() for item in (template.cve_ids or [])} & ids:
            item = status[cve]
            current = str(template.status or "not_recorded").lower()
            if current in detection_order and detection_order[current] > detection_order[item["detection"]]:
                item["detection"] = current
            run_at = normalize_timestamp(template.last_run_at)
            if run_at and (item["last_scan_at"] is None or run_at > item["last_scan_at"]):
                item["last_scan_at"] = run_at
                item["scan"] = "run_recorded"

    rows = (
        db.query(
            Vulnerability.cve_id,
            Vulnerability.asset_id,
            Vulnerability.status,
            Vulnerability.oracle_enriched_at,
            Vulnerability.oracle_opes_score,
            Vulnerability.last_detected,
            Vulnerability.scan_id,
        )
        .join(Asset, Vulnerability.asset_id == Asset.id)
        .filter(
            Asset.organization_id == organization_id,
            func.upper(Vulnerability.cve_id).in_(ids),
        )
        .all()
    )
    for row in rows:
        cve = str(row.cve_id or "").upper()
        item = status[cve]
        if row.oracle_enriched_at or row.oracle_opes_score is not None:
            item["assessment"] = "completed"
        if row.asset_id is not None:
            assets[cve].add(row.asset_id)
        finding_status = getattr(row.status, "value", row.status) or "open"
        item["findings"][finding_status] = item["findings"].get(finding_status, 0) + 1
        detected_at = normalize_timestamp(row.last_detected)
        if detected_at and (item["last_detected_at"] is None or detected_at > item["last_detected_at"]):
            item["last_detected_at"] = detected_at
        if row.scan_id is not None and detected_at and (item["last_scan_at"] is None or detected_at > item["last_scan_at"]):
            item["last_scan_at"] = detected_at
            item["scan"] = "run_recorded"

    for cve, item in status.items():
        item["affected_assets"] = len(assets[cve])
        item["finding_count"] = sum(item["findings"].values())
    return status


def order_and_dedupe(events: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    unique = {event["id"]: event for event in events if event and event.get("timestamp")}

    def key(event: dict[str, Any]) -> tuple[Any, ...]:
        return (event["timestamp"], _KIND_ORDER.get(event["kind"], 999),
                event["source"]["id"], event["id"])

    chronological = sorted(unique.values(), key=key)
    newest = sorted(unique.values(), key=lambda event: (
        -datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")).timestamp(),
        _KIND_ORDER.get(event["kind"], 999), event["source"]["id"], event["id"],
    ))
    return {"intel_updates": newest, "exploitation_timeline": chronological}


def build_cve_timeline(
    cve_id: str,
    catalog: dict[str, Any] | None,
    exploitation: dict[str, Any] | None,
    detection_events: Iterable[dict[str, Any]] = (),
) -> dict[str, list[dict[str, Any]]]:
    return order_and_dedupe([
        *external_intel_events(cve_id, catalog, exploitation),
        *detection_events,
    ])

