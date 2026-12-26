"""Safe, bounded assessment of Oracle24Shell exposure on an inventoried asset."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

import httpx

from app.models.asset import Asset, AssetType
from app.models.port_service import PortState, Protocol
from app.services.emerging_checks import oracle_xdb_probe as xdb

CVE_ID = "CVE-2026-127507"
CHECK_VERSION = "1"
ADVISORY = "https://www.oracle.com/security-alerts/cspudec2026.html"
_RELEASE = re.compile(r"^(19|21|23)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?$")


def release_assessment(release: str | None) -> str:
    """Classify only canonical Oracle releases listed in the vendor risk matrix."""
    if not release:
        return "unknown"
    match = _RELEASE.fullmatch(release.strip())
    if not match:
        return "unknown"
    major, minor, third, _fourth, _fifth = (int(v or 0) for v in match.groups())
    if major == 19:
        if minor < 3:
            return "unknown"  # unsupported releases are not proven safe
        return "affected_release" if 3 <= minor <= 32 else "outside_affected_release"
    if major == 21:
        if minor < 3:
            return "unknown"
        return "affected_release" if 3 <= minor <= 24 else "outside_affected_release"
    if major == 23:
        if (minor, third) < (4, 0):
            return "unknown"
        return "affected_release" if (minor, third) <= (26, 3) else "outside_affected_release"
    return "unknown"


def _asset_host(asset: Asset) -> str | None:
    if asset.asset_type == AssetType.URL:
        try:
            parsed = urlsplit(asset.value)
            return parsed.hostname.encode("idna").decode("ascii") if parsed.hostname and parsed.scheme in {"http", "https"} else None
        except (ValueError, UnicodeError):
            return None
    if asset.asset_type in {AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP_ADDRESS}:
        value = (asset.value or "").strip()
        if asset.asset_type == AssetType.IP_ADDRESS:
            try:
                ipaddress.ip_address(value)
                return value
            except ValueError:
                return None
        if value and not any(c in value for c in "/:@?# "):
            try:
                return value.encode("idna").decode("ascii")
            except UnicodeError:
                pass
        return None
    return None


def _probe_http(host: str, port: int, ssl: bool) -> dict | None:
    scheme = "https" if ssl else "http"
    authority = f"[{host}]" if ":" in host else host
    try:
        with httpx.Client(timeout=3.0, follow_redirects=False, trust_env=False, verify=False) as client:
            response = client.get(f"{scheme}://{authority}:{port}/")
        matches, server, auth, dav = xdb.is_oracle_xdb_headers(response.headers)
    except (httpx.HTTPError, ValueError):
        return None
    if not matches:
        return None
    return {
        "vector": "xdb_http", "host": host, "port": port,
        "http_status": response.status_code, "server": server,
        "www_authenticate": auth, "dav": dav,
    }


def _probe_tns(host: str, port: int) -> dict | None:
    try:
        observation = xdb.probe_tns(host, port)
    except (OSError, ValueError, UnicodeError):
        return None
    if observation is None:
        return None
    return {
        "vector": "tns_http", "host": host, "port": port,
        "service_name": observation.service_name,
        "http_status": observation.status_code,
        "server": observation.server_header,
        "www_authenticate": observation.www_authenticate,
        "dav": observation.dav_header,
    }


def assess_asset(asset: Asset, *, reported_release: str | None = None,
                 patch_evidence: str | None = None) -> dict:
    """Probe inventoried open ports; never send an exploit Authorization header.

    ``patch_evidence`` is owner/analyst supplied and is displayed as a report,
    not treated as independently verified proof of remediation.
    """
    host = _asset_host(asset)
    if not host:
        return {"status": "inconclusive", "reason": "Unsupported asset address", "observations": [], "ports_checked": []}

    candidates: list[tuple[str, int, bool]] = []
    tns_added = False
    for service in asset.port_services or []:
        if service.state != PortState.OPEN or service.protocol != Protocol.TCP:
            continue
        name = (service.service_name or "").lower()
        product = (service.service_product or "").lower()
        if (service.port == 1521 or name in {"oracle", "oracle-tns", "tns"}) and not tns_added:
            candidates.append(("tns", service.port, False))
            tns_added = True
        elif any(term in name or term in product for term in ("http", "xdb", "oracle")):
            candidates.append(("http", service.port, bool(service.is_ssl or "https" in name)))

    if asset.live_url:
        try:
            parsed = urlsplit(asset.live_url)
            parsed_host = parsed.hostname.encode("idna").decode("ascii") if parsed.hostname else None
            if parsed_host == host and parsed.scheme in {"http", "https"}:
                candidates.append(("http", parsed.port or (443 if parsed.scheme == "https" else 80), parsed.scheme == "https"))
        except (ValueError, UnicodeError):
            pass

    # A single user action has a hard cap; only prior inventory selects ports.
    candidates = list(dict.fromkeys(candidates))[:6]
    observations = []
    for kind, port, ssl in candidates:
        found = _probe_tns(host, port) if kind == "tns" else _probe_http(host, port, ssl)
        if found:
            observations.append(found)

    fingerprint_release = next((s.service_version for s in asset.port_services or []
                                if s.service_version and "oracle" in ((s.service_product or "") + (s.service_name or "")).lower()), None)
    release = reported_release or fingerprint_release
    release_source = "owner_reported" if reported_release else "service_fingerprint" if fingerprint_release else "unknown"
    release_status = release_assessment(release)
    status = "potential_exposure" if observations else "inconclusive"
    reason = ("Oracle XDB's pre-authentication HTTP surface responded to a benign GET. "
              "Patch status cannot be determined by this probe." if observations else
              "No Oracle XDB response was confirmed on inventoried ports; absence is not proof of safety.")
    return {
        "status": status, "reason": reason, "observations": observations,
        "ports_checked": [{"kind": kind, "port": port} for kind, port, _ in candidates],
        "release": release, "release_source": release_source,
        "release_assessment": release_status,
        "patch_evidence_reported": (patch_evidence or "").strip() or None,
        "evidence_level": "reachable_surface" if observations else "no_confirmed_surface",
    }
