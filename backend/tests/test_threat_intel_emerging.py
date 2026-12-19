"""Emerging-feed helpers: never let a slow source empty the list UI."""

import asyncio
from types import SimpleNamespace
from datetime import datetime, timezone

import pytest

from app.api.routes.threat_intel import _feed_or_empty
from app.services.vuln_intel_feeds import fetch_circl_kev_by_source, fetch_vulncheck_kev


@pytest.mark.asyncio
async def test_feed_or_empty_returns_empty_on_timeout():
    async def _hang():
        await asyncio.sleep(5)
        return [{"cve_id": "CVE-2024-1"}]

    result = await _feed_or_empty("slow", _hang(), timeout=0.05)
    assert result == []


@pytest.mark.asyncio
async def test_feed_or_empty_returns_empty_on_error():
    async def _boom():
        raise RuntimeError("upstream down")

    result = await _feed_or_empty("broken", _boom(), timeout=1)
    assert result == []


@pytest.mark.asyncio
async def test_feed_or_empty_passes_through_list():
    async def _ok():
        return [{"cve_id": "CVE-2024-1"}]

    result = await _feed_or_empty("cisa", _ok(), timeout=1)
    assert result == [{"cve_id": "CVE-2024-1"}]


def test_vulncheck_cache_only_skips_network(monkeypatch, tmp_path):
    monkeypatch.setenv("DELPHI_CACHE_DIR", str(tmp_path))

    def _fail(*_args, **_kwargs):
        raise AssertionError("cache_only must not hit the network")

    monkeypatch.setattr("app.services.vuln_intel_feeds._http_get_json", _fail)
    assert fetch_vulncheck_kev("token", cache_only=True) == {}


def test_circl_cache_only_skips_network(monkeypatch, tmp_path):
    monkeypatch.setenv("DELPHI_CACHE_DIR", str(tmp_path))

    def _fail(*_args, **_kwargs):
        raise AssertionError("cache_only must not hit the network")

    monkeypatch.setattr("app.services.vuln_intel_feeds._http_get_json", _fail)
    assert fetch_circl_kev_by_source("shadowserver", cache_only=True) == {}


def test_euvd_default_is_not_paginated():
    import inspect
    from app.api.routes.threat_intel import _fetch_euvd

    params = inspect.signature(_fetch_euvd).parameters
    assert params["paginated"].default is False


def test_cutoff_epoch_is_timezone_aware():
    cutoff = datetime.min.replace(tzinfo=timezone.utc)
    assert cutoff.tzinfo is not None


def test_list_path_vulncheck_is_cache_only():
    import inspect
    from app.api.routes.threat_intel import _fetch_vulncheck_kev

    source = inspect.getsource(_fetch_vulncheck_kev)
    assert "cache_only=True" in source
    assert "cache_only=not bool(token)" not in source


@pytest.mark.asyncio
async def test_cisa_list_path_uses_cache_not_http(monkeypatch, tmp_path):
    monkeypatch.setenv("DELPHI_CACHE_DIR", str(tmp_path))
    from app.services.vuln_intel_feeds import write_json_cache
    from app.api.routes.threat_intel import _fetch_cisa_kev

    write_json_cache(
        "cisa_kev.json",
        {
            "count": 1,
            "vulnerabilities": [
                {
                    "cveID": "CVE-2024-1234",
                    "dateAdded": "2099-01-01",
                    "vendorProject": "Test",
                    "product": "App",
                    "vulnerabilityName": "Test vuln",
                    "shortDescription": "n/a",
                    "knownRansomwareUse": "Unknown",
                }
            ],
        },
    )

    class _BoomClient:
        async def get(self, *args, **kwargs):
            raise AssertionError("CISA list path must not hit the network")

    cutoff = datetime(2020, 1, 1, tzinfo=timezone.utc)
    rows = await _fetch_cisa_kev(_BoomClient(), cutoff)
    assert rows[0]["cve_id"] == "CVE-2024-1234"


@pytest.mark.asyncio
async def test_enisa_list_path_uses_cache_not_http(monkeypatch, tmp_path):
    monkeypatch.setenv("DELPHI_CACHE_DIR", str(tmp_path))
    from app.services.vuln_intel_feeds import write_json_cache
    from app.api.routes.threat_intel import _fetch_enisa_kev

    write_json_cache(
        "enisa_eukev.json",
        {
            "count": 1,
            "rows": [
                {
                    "cveID": "CVE-2024-5678",
                    "dateAdded": "2099-01-01",
                    "vendorProject": "ENISA",
                    "product": "App",
                    "vulnerabilityName": "Test",
                    "shortDescription": "n/a",
                }
            ],
        },
    )

    class _BoomClient:
        async def get(self, *args, **kwargs):
            raise AssertionError("ENISA list path must not hit the network")

    cutoff = datetime(2020, 1, 1, tzinfo=timezone.utc)
    rows = await _fetch_enisa_kev(_BoomClient(), cutoff)
    assert rows[0]["cve_id"] == "CVE-2024-5678"


def test_build_entry_survives_messy_pdcp_payload():
    from app.api.routes.threat_intel import _build_entry

    entry = _build_entry(
        kev={
            "cve_id": "CVE-2024-1234",
            "date_added": None,
            "vendor_project": "Acme",
            "product": "Widget",
            "vulnerability_name": "RCE",
            "short_description": "bad",
            "known_ransomware_use": "Unknown",
            "kev_sources": ["cisa_kev"],
            "cvss_score": "9.8",
        },
        pdcp={
            "cvss_score": "9.8",
            "severity": ["critical"],
            "tags": {"rce": True},
            "affected_products": ["Apache HTTP Server", {"vendor": "Acme", "product": "Widget"}],
            "epss_score": "nan",
        },
        otx_count="3",
        oracle={},
        epss={"epss_score": "0.9", "epss_percentile": "0.99"},
    )
    assert entry["cve_id"] == "CVE-2024-1234"
    assert entry["cvss_score"] == 9.8
    assert entry["severity"] == "critical"
    assert entry["tags"] == []
    assert entry["affected_products"][0]["product"] == "Apache HTTP Server"
    assert entry["epss_score"] == 0.9
    assert entry["otx_pulse_count"] == 3


def test_severity_from_string_cvss():
    from app.api.routes.threat_intel import _severity_from_cvss

    assert _severity_from_cvss("9.8") == "critical"
    assert _severity_from_cvss("not-a-score") == "unknown"
    assert _severity_from_cvss(float("nan")) == "unknown"


def test_parse_intel_date_rfc3339nano():
    from app.api.routes.threat_intel import _parse_intel_date

    parsed = _parse_intel_date("2025-10-22T17:27:39.163357849Z")
    assert parsed is not None
    assert parsed.year == 2025
    assert _parse_intel_date("2024-06-07T00:00:00Z") is not None
    assert _parse_intel_date("2026-08-26") is not None


@pytest.mark.asyncio
async def test_euvd_uses_exploitation_date_in_window():
    from app.api.routes.threat_intel import _entry_in_window, _fetch_euvd

    class _Response:
        status_code = 200
        headers = {"content-type": "application/json"}

        def json(self):
            return [{
                "id": "EUVD-2026-56844",
                "aliases": "CVE-2026-71362\nGHSA-example",
                "datePublished": "Aug 11, 2026, 5:52:48 PM",
                "exploitedSince": "Sep 24, 2026, 12:00:00 AM",
            }]

    class _Client:
        async def get(self, *_args, **_kwargs):
            return _Response()

    rows = await _fetch_euvd(_Client(), datetime(2026, 8, 25, tzinfo=timezone.utc))
    assert len(rows) == 1
    assert rows[0]["cve_id"] == "CVE-2026-71362"
    assert _entry_in_window(rows[0], datetime(2026, 8, 25, tzinfo=timezone.utc), days=30)


def test_merge_keeps_vulncheck_when_cisa_is_recent():
    from datetime import timedelta
    from app.api.routes.threat_intel import _entry_in_window, _merge_intel_sources

    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).date().isoformat()
    merged = _merge_intel_sources([
        [{
            "cve_id": "CVE-2015-3246",
            "date_added": "2015-07-01T00:00:00Z",
            "source_dates": ["2015-07-01T00:00:00Z"],
            "kev_sources": ["vulncheck_kev"],
            "vendor_project": "Red Hat",
            "product": "libuser",
            "vulnerability_name": "race",
            "short_description": "",
            "known_ransomware_use": "Unknown",
        }],
        [{
            "cve_id": "CVE-2015-3246",
            "date_added": yesterday,
            "source_dates": [yesterday],
            "kev_sources": ["cisa_kev"],
            "vendor_project": "Red Hat",
            "product": "Libuser",
            "vulnerability_name": "Race Condition",
            "short_description": "",
            "known_ransomware_use": "Unknown",
        }],
    ])
    assert merged[0]["kev_sources"] == ["cisa_kev", "vulncheck_kev"]
    cutoff = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=30)
    assert _entry_in_window(merged[0], cutoff, days=30) is True


def test_search_matches_full_feed_fields_before_display_limit():
    from app.api.routes.threat_intel import _matches_intel_query

    row = {
        "cve_id": "CVE-2026-155112",
        "vendor_project": "Mitel",
        "product": "MiCollab",
        "vulnerability_name": "OS Command Injection",
        "short_description": "Remote command execution",
    }
    assert _matches_intel_query(row, "cve-2026-155112")
    assert _matches_intel_query(row, "micollab")
    assert _matches_intel_query(row, "command execution")
    assert not _matches_intel_query(row, "grafana")


def test_response_status_uses_recorded_org_evidence():
    from app.models.custom_nuclei_template import CustomNucleiTemplate
    from app.services.threat_intel_timeline import first_party_response_status

    class Query:
        def __init__(self, rows):
            self.rows = rows
        def join(self, *_args):
            return self
        def filter(self, *_args):
            return self
        def all(self):
            return self.rows

    class DB:
        def query(self, *columns):
            if len(columns) == 1 and columns[0] is CustomNucleiTemplate:
                return Query([SimpleNamespace(
                    cve_ids=["CVE-2026-155112"], status="active",
                    last_run_at=datetime(2026, 12, 18, 15, tzinfo=timezone.utc),
                )])
            return Query([SimpleNamespace(
                cve_id="CVE-2026-155112", asset_id=7, status="open",
                oracle_enriched_at=datetime(2026, 12, 18, 14, tzinfo=timezone.utc),
                oracle_opes_score=82.0, last_detected=datetime(2026, 12, 18, 16, tzinfo=timezone.utc),
                scan_id=12,
            )])

    result = first_party_response_status(DB(), ["CVE-2026-155112"], 4)["CVE-2026-155112"]
    assert result["assessment"] == "completed"
    assert result["detection"] == "active"
    assert result["scan"] == "run_recorded"
    assert result["affected_assets"] == 1
    assert result["findings"] == {"open": 1}
    assert result["last_scan_at"] == "2026-12-18T16:00:00Z"
    assert first_party_response_status(DB(), ["CVE-2026-155112"], None) == {}

