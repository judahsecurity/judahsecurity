"""Reachability layer: Internet → IP → (F5) → Asset edges and path serialization."""

from datetime import datetime
from types import SimpleNamespace

from app.models.asset import AssetStatus, AssetType
from app.models.port_service import PortState, Protocol
from app.services.graph_connectivity import (
    EXPOSURE_IP_QUERY,
    HOST_QUERY,
    INTERNET_NODE_QUERY,
    LATERAL_QUERY,
    PRUNE_QUERY,
    build_connectivity_rows,
    serialize_reachability_path,
    sync_connectivity,
    weakest_evidence,
)
from app.services.graph_service import GraphService

ORG = 7
SEEN = datetime(2026, 12, 1, 12, 0, 0)


def port(number, ip=None, state=PortState.OPEN, discovered_by="naabu", verified_state=None):
    return SimpleNamespace(
        port=number, protocol=Protocol.TCP, state=state, scanned_ip=ip,
        discovered_by=discovered_by, verified_state=verified_state,
        service_name="https", last_seen=SEEN,
    )


def asset(id, asset_type=AssetType.SUBDOMAIN, ips=(), ports=(), metadata=None,
          status=AssetStatus.DISCOVERED, value="app.example.com"):
    return SimpleNamespace(
        id=id, asset_type=asset_type, value=value, status=status,
        ip_addresses=list(ips), ip_address=None, port_services=list(ports),
        metadata_=metadata or {}, last_seen=SEEN,
    )


def test_open_port_on_public_ip_is_observed_internet_exposure():
    rows = build_connectivity_rows([asset(1, ips=["8.8.4.4"], ports=[port(443, "8.8.4.4")])], ORG)

    assert len(rows["exposure_ip"]) == 1
    edge = rows["exposure_ip"][0]
    assert edge["ip"] == "8.8.4.4"
    assert edge["props"]["evidence"] == "observed"
    assert edge["props"]["port"] == 443
    assert edge["props"]["hop"] == "exposure"
    # DNS name lands on the IP it resolves to
    assert rows["host"][0]["ip"] == "8.8.4.4"
    assert rows["host"][0]["props"]["source"] == "dns"


def test_private_ips_and_closed_ports_never_get_internet_edges():
    rows = build_connectivity_rows([
        asset(1, ips=["10.0.0.5"], ports=[port(22, "10.0.0.5")]),
        asset(2, ips=["8.8.4.4"], ports=[port(3306, "8.8.4.4", state=PortState.CLOSED)]),
        asset(3, ips=["8.8.8.8"], ports=[port(8080, "8.8.8.8", verified_state="filtered")]),
    ], ORG)

    assert rows["exposure_ip"] == []


def test_ambiguous_and_provider_ports_get_weaker_evidence():
    rows = build_connectivity_rows([
        asset(1, ips=["8.8.4.4"], ports=[
            port(443, "8.8.4.4", state=PortState.OPEN_FILTERED),
            port(8443, "8.8.4.4", discovered_by="crowdstrike"),
        ]),
    ], ORG)

    evidence = {row["props"]["port"]: row["props"]["evidence"] for row in rows["exposure_ip"]}
    assert evidence == {443: "inferred", 8443: "reported"}


def test_crowdstrike_external_ip_is_egress_not_an_inbound_path():
    host = asset(
        5, asset_type=AssetType.OTHER, ips=["10.1.2.3", "8.8.4.4"],
        ports=[port(22, "8.8.4.4")],
        metadata={"crowdstrike": {"host": {"id": "aid-1", "internet_exposure": "no"}}},
    )
    rows = build_connectivity_rows([host], ORG)

    assert [row["ip"] for row in rows["host"]] == ["10.1.2.3"]
    assert rows["host"][0]["props"]["evidence"] == "reported"
    assert rows["exposure_ip"] == []
    assert rows["exposure_asset"] == []


def test_provider_exposure_flags_and_wiz_endpoints_reach_the_asset():
    vm = asset(
        9, asset_type=AssetType.CLOUD_RESOURCE, ips=["10.0.0.9", "8.8.4.4"],
        metadata={"wiz": {"id": "vm-1", "has_wide_internet_exposure": True}},
    )
    endpoints = [
        SimpleNamespace(asset_id=9, is_active=True, exposure_level="HIGH", port=8443, name="https://x:8443"),
        SimpleNamespace(asset_id=9, is_active=True, exposure_level="LOW", port=22, name="ssh"),
    ]
    rows = build_connectivity_rows([vm], ORG, wiz_endpoints=endpoints)

    ports = sorted((row["props"]["port"] or 0) for row in rows["exposure_asset"])
    assert ports == [0, 8443]  # flag without port + the HIGH endpoint, not the LOW one
    assert all(row["props"]["source"] == "wiz" for row in rows["exposure_asset"])
    assert {row["ip"] for row in rows["host"]} == {"10.0.0.9", "8.8.4.4"}


def test_archived_assets_are_skipped():
    rows = build_connectivity_rows(
        [asset(1, ips=["8.8.4.4"], ports=[port(443, "8.8.4.4")], status=AssetStatus.ARCHIVED)], ORG,
    )
    assert rows == {"lateral": [], "exposure_ip": [], "exposure_asset": [], "host": []}


def test_exposure_path_steps_become_lateral_edges():
    steps = [
        SimpleNamespace(from_asset_id=1, to_asset_id=2, proof_state="asserted", edge_type="network_access",
                        source_claim="reachable", observed_at=SEEN, path=SimpleNamespace(source="crowdstrike")),
        SimpleNamespace(from_asset_id=2, to_asset_id=3, proof_state="validated", edge_type="credential",
                        source_claim=None, observed_at=None, path=SimpleNamespace(source="crowdstrike")),
        SimpleNamespace(from_asset_id=4, to_asset_id=None, proof_state="asserted", edge_type="x",
                        source_claim=None, observed_at=None, path=None),
    ]
    rows = build_connectivity_rows([], ORG, path_steps=steps)

    assert [(r["from_asset_id"], r["to_asset_id"], r["props"]["evidence"]) for r in rows["lateral"]] == [
        (1, 2, "reported"), (2, 3, "proven"),
    ]


class RecordingSession:
    def __init__(self):
        self.calls = []

    def run(self, query, params=None):
        self.calls.append((query, params or {}))


def test_sync_writes_edges_with_one_sync_id_and_prunes_only_on_full_sync():
    session = RecordingSession()
    assets = [asset(1, ips=["8.8.4.4"], ports=[port(443, "8.8.4.4")])]

    counts = sync_connectivity(session, ORG, assets, full=True)

    queries = [query for query, _ in session.calls]
    assert queries[0] == INTERNET_NODE_QUERY
    assert EXPOSURE_IP_QUERY in queries and HOST_QUERY in queries
    assert LATERAL_QUERY not in queries  # nothing to write
    assert queries[-1] == PRUNE_QUERY
    sync_ids = {params["sync_id"] for _, params in session.calls[1:]}
    assert len(sync_ids) == 1
    assert counts == {"lateral": 0, "exposure_ip": 1, "exposure_asset": 0, "host": 1}

    partial = RecordingSession()
    sync_connectivity(partial, ORG, assets)
    assert PRUNE_QUERY not in [query for query, _ in partial.calls]


class FakeNode(dict):
    def __init__(self, element_id, labels, **props):
        super().__init__(props)
        self.element_id = element_id
        self.labels = labels


class FakeRel(dict):
    def __init__(self, rel_type, start, end, **props):
        super().__init__(props)
        self.type = rel_type
        self.start_node = start
        self.end_node = end


def test_path_serialization_reports_hops_and_weakest_evidence():
    internet = FakeNode("n0", ["Internet"], value="Internet", organization_id=ORG)
    vip = FakeNode("n1", ["IP"], address="8.8.4.4")
    member = FakeNode("n2", ["IP"], address="10.0.0.5")
    target = FakeNode("n3", ["Asset"], value="api-prod-3", asset_id=3)
    rels = [
        FakeRel("CAN_REACH", internet, vip, hop="exposure", evidence="observed", source="naabu", port=443),
        FakeRel("FORWARDS_TO", vip, member, source="f5"),
        FakeRel("CAN_REACH", member, target, hop="host", evidence="reported", source="wiz"),
    ]
    path = SimpleNamespace(nodes=[internet, vip, member, target], relationships=rels)

    result = serialize_reachability_path({"path": path, "target_cve": "CVE-2025-1", "severity": "critical", "vuln_id": 11})

    assert result["assets"] == ["Internet", "8.8.4.4", "10.0.0.5", "api-prod-3"]
    assert [hop["hop"] for hop in result["relationships"]] == ["exposure", "load_balancer", "host"]
    assert result["relationships"][0]["port"] == 443
    assert result["evidence"] == "reported"
    assert result["target_cve"] == "CVE-2025-1"
    assert result["vuln_count"] == 1


def test_weakest_evidence():
    assert weakest_evidence(["proven", "observed"]) == "observed"
    assert weakest_evidence(["observed", None]) == "inferred"
    assert weakest_evidence([]) == "inferred"


def test_get_attack_paths_uses_raw_records_and_caps_depth(monkeypatch):
    service = GraphService.__new__(GraphService)
    service._connected = True
    captured = {}

    def fake_query_records(cypher, params):
        captured["cypher"], captured["params"] = cypher, params
        return [{"path": None}]

    monkeypatch.setattr(service, "query_records", fake_query_records, raising=False)

    assert service.get_attack_paths(ORG, max_depth=4, limit=5) == []
    assert "CAN_REACH|FORWARDS_TO*1..4]" in captured["cypher"]
    assert captured["params"] == {"org_id": ORG, "target_id": None, "limit": 5}


def test_failed_page_disables_prune():
    from app.services.graph_connectivity import ConnectivitySync

    class FailingOnce(RecordingSession):
        def __init__(self):
            super().__init__()
            self.fail = True

        def run(self, query, params=None):
            if query == EXPOSURE_IP_QUERY and self.fail:
                self.fail = False
                raise RuntimeError("neo4j hiccup")
            super().run(query, params)

    session = FailingOnce()
    writer = ConnectivitySync(session, ORG)
    try:
        writer.add_assets([asset(1, ips=["8.8.4.4"], ports=[port(443, "8.8.4.4")])])
    except RuntimeError:
        pass
    writer.add_assets([asset(2, ips=["8.8.8.8"], ports=[port(443, "8.8.8.8")])])
    writer.finish(full=True)

    assert PRUNE_QUERY not in [query for query, _ in session.calls]
    assert writer.assets_seen == 2


def test_pages_share_one_sync_id_and_prune_once():
    from app.services.graph_connectivity import ConnectivitySync

    session = RecordingSession()
    writer = ConnectivitySync(session, ORG)
    writer.add_assets([asset(1, ips=["8.8.4.4"], ports=[port(443, "8.8.4.4")])])
    writer.add_assets([asset(2, ips=["8.8.8.8"], ports=[port(80, "8.8.8.8")])])
    counts = writer.finish(full=True)

    queries = [query for query, _ in session.calls]
    assert queries.count(INTERNET_NODE_QUERY) == 1
    assert queries.count(PRUNE_QUERY) == 1 and queries[-1] == PRUNE_QUERY
    assert len({params["sync_id"] for _, params in session.calls[1:]}) == 1
    assert counts["exposure_ip"] == 2 and counts["host"] == 2
