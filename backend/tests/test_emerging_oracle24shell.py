from types import SimpleNamespace

import httpx
import pytest
from app.models.asset import AssetType
from app.models.port_service import PortState, Protocol
from app.services.emerging_checks import oracle24shell
from app.services.emerging_checks.oracle_xdb_probe import build_tns_data_packet
from app.services.nuclei_service import routine_excluded_tags


@pytest.mark.parametrize(("release", "expected"), [
    ("19.32", "affected_release"),
    ("19.33", "outside_affected_release"),
    ("19.2", "unknown"),
    ("21.24", "affected_release"),
    ("23.26.3.1", "affected_release"),
    ("23.26.4", "outside_affected_release"),
    ("23.3", "unknown"),
    ("Oracle 19.32", "unknown"),
    (None, "unknown"),
])
def test_release_assessment(release, expected):
    assert oracle24shell.release_assessment(release) == expected


def test_http_probe_uses_benign_get_without_auth_or_redirect(monkeypatch):
    seen = []

    def respond(request):
        seen.append(request)
        return httpx.Response(401, headers={
            "Server": "Oracle XML DB/Oracle Database",
            "WWW-Authenticate": 'Basic realm="XDB"',
        })

    transport = httpx.MockTransport(respond)
    real_client = httpx.Client
    monkeypatch.setattr(oracle24shell.httpx, "Client", lambda **kwargs: real_client(transport=transport, **kwargs))
    result = oracle24shell._probe_http("db.example.test", 8080, False)
    assert result and result["vector"] == "xdb_http"
    assert len(seen) == 1
    assert seen[0].method == "GET" and seen[0].url.path == "/"
    assert "authorization" not in seen[0].headers


def test_asset_assessment_reports_surface_not_patch_status(monkeypatch):
    asset = SimpleNamespace(
        asset_type=AssetType.DOMAIN, value="db.example.test", live_url=None,
        port_services=[SimpleNamespace(port=1521, state=PortState.OPEN,
            protocol=Protocol.TCP, service_name="oracle", service_product="Oracle Database",
            service_version="19.32", is_ssl=False)],
    )
    monkeypatch.setattr(oracle24shell, "_probe_tns", lambda host, port: {
        "vector": "tns_http", "host": host, "port": port,
        "http_status": 401, "server": "Oracle XML DB",
    })
    result = oracle24shell.assess_asset(asset, patch_evidence="owner says CPU applied")
    assert result["status"] == "potential_exposure"
    assert result["release_assessment"] == "affected_release"
    assert result["patch_evidence_reported"] == "owner says CPU applied"
    assert result["evidence_level"] == "reachable_surface"


def test_no_response_is_inconclusive(monkeypatch):
    asset = SimpleNamespace(asset_type=AssetType.DOMAIN, value="db.example.test", live_url=None,
        port_services=[SimpleNamespace(port=1521, state=PortState.OPEN,
            protocol=Protocol.TCP, service_name="oracle", service_product="Oracle Database",
            service_version="19.33", is_ssl=False)])
    monkeypatch.setattr(oracle24shell, "_probe_tns", lambda host, port: None)
    result = oracle24shell.assess_asset(asset)
    assert result["status"] == "inconclusive"
    assert result["release_assessment"] == "outside_affected_release"


def test_tns_data_packet_wraps_only_benign_request():
    request = b"GET / HTTP/1.1\r\nHost: db.example.test\r\n\r\n"
    packet = build_tns_data_packet(request)
    assert packet.endswith(request)
    assert b"Authorization" not in packet


def test_routine_nuclei_scans_exclude_intrusive_templates():
    assert routine_excluded_tags(["custom", "INTRUSIVE"]) == ["custom", "destructive", "dos", "intrusive"]
