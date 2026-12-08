"""Reachability layer against a real Neo4j 5 database.

Skipped unless NEO4J_TEST_URI is set (e.g. bolt://127.0.0.1:7687). The test
wipes the database it connects to, so never point it at a shared instance.
"""

import os
from datetime import datetime

import pytest

from app.models.asset import Asset, AssetStatus, AssetType
from app.models.port_service import PortService, PortState, Protocol
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.services.graph_connectivity import sync_connectivity
from app.services.graph_service import GraphService

NEO4J_URI = os.getenv("NEO4J_TEST_URI")
pytestmark = pytest.mark.skipif(not NEO4J_URI, reason="NEO4J_TEST_URI not set")

ORG = 501
OTHER_ORG = 502
SEEN = datetime(2026, 12, 1, 12, 0, 0)


@pytest.fixture()
def graph():
    neo4j = pytest.importorskip("neo4j")
    service = GraphService()
    service.driver = neo4j.GraphDatabase.driver(
        NEO4J_URI,
        auth=(os.getenv("NEO4J_TEST_USER", "neo4j"), os.getenv("NEO4J_TEST_PASSWORD", "neo4j")),
    )
    service.driver.verify_connectivity()
    service._connected = True
    with service.session() as session:
        session.run("MATCH (n) DETACH DELETE n")
    service.initialize_schema()
    yield service
    with service.session() as session:
        session.run("MATCH (n) DETACH DELETE n")
    service.driver.close()


def make_asset(id, org=ORG, asset_type=AssetType.SUBDOMAIN, value=None, ips=(), ports=(),
               vulns=(), metadata=None, status=AssetStatus.DISCOVERED):
    asset = Asset(
        id=id, organization_id=org, asset_type=asset_type, value=value or f"asset-{id}.example.com",
        name=value or f"asset-{id}", root_domain="example.com", status=status,
        ip_addresses=list(ips), ip_address=ips[0] if ips else None,
        metadata_=metadata or {}, first_seen=SEEN, last_seen=SEEN, is_live=True,
    )
    asset.port_services = list(ports)
    asset.vulnerabilities = list(vulns)
    asset.technologies = []
    return asset


def make_port(id, number, ip, state=PortState.OPEN, discovered_by="naabu"):
    return PortService(
        id=id, port=number, protocol=Protocol.TCP, state=state, scanned_ip=ip,
        discovered_by=discovered_by, service_name="https", last_seen=SEEN,
    )


def make_vuln(id, severity=Severity.CRITICAL, cve="CVE-2025-0001"):
    return Vulnerability(
        id=id, title=f"vuln {id}", severity=severity, status=VulnerabilityStatus.OPEN,
        cve_id=cve, detected_by="nuclei",
    )


def sync(graph, assets, org=ORG, **kwargs):
    with graph.session() as session:
        for asset in assets:
            graph._sync_asset(session, asset, org)
        return sync_connectivity(session, org, assets, **kwargs)


def scenario():
    """Internet → F5 VIP (public) → pool member (private) → Wiz VM with a critical CVE."""
    vip = make_asset(
        1, asset_type=AssetType.IP_ADDRESS, value="8.8.4.4", ips=["8.8.4.4"],
        ports=[make_port(101, 443, "8.8.4.4")],
        metadata={"f5_pool_members": [{"ip": "10.0.0.5", "port": 8443}], "f5_pool": "api-pool"},
    )
    vm = make_asset(
        2, asset_type=AssetType.CLOUD_RESOURCE, value="i-0abc", ips=["10.0.0.5"],
        vulns=[make_vuln(201), make_vuln(202, Severity.HIGH, "CVE-2025-0002")],
        metadata={"wiz": {"id": "vm-1"}},
    )
    site = make_asset(3, value="www.example.com", ips=["8.8.8.8"], ports=[make_port(102, 80, "8.8.8.8")],
                      vulns=[make_vuln(203, Severity.LOW, None)])
    return [vip, vm, site]


def test_internet_to_vulnerable_vm_through_f5(graph):
    counts = sync(graph, scenario(), full=True)
    assert counts["exposure_ip"] == 2

    paths = graph.get_attack_paths(ORG)

    assert len(paths) == 1  # low-severity site is excluded; both VM vulns collapse to one path
    path = paths[0]
    assert path["assets"] == ["Internet", "8.8.4.4", "10.0.0.5", "i-0abc"]
    assert [hop["hop"] for hop in path["relationships"]] == ["exposure", "load_balancer", "host"]
    assert path["relationships"][0]["port"] == 443
    assert [hop["evidence"] for hop in path["relationships"]] == ["observed", "reported", "reported"]
    assert path["evidence"] == "reported"
    assert path["target_cve"] == "CVE-2025-0001"  # critical wins over high
    assert path["vuln_count"] == 2


def test_target_asset_includes_any_severity(graph):
    sync(graph, scenario(), full=True)

    paths = graph.get_attack_paths(ORG, target_asset_id=3)

    assert [p["assets"] for p in paths] == [["Internet", "8.8.8.8", "www.example.com"]]
    assert paths[0]["severity"] == "low"


def test_related_but_unreachable_assets_produce_no_path(graph):
    # Vulnerable host on a private IP, linked only by DNS/hierarchy — no exposure.
    internal = make_asset(4, value="db.internal.example.com", ips=["10.9.9.9"], vulns=[make_vuln(204)])
    sync(graph, [internal], full=True)

    assert graph.get_attack_paths(ORG) == []


def test_crowdstrike_egress_ip_is_not_an_inbound_path(graph):
    host = make_asset(
        5, asset_type=AssetType.OTHER, value="laptop-17", ips=["10.1.2.3", "8.8.4.4"],
        ports=[make_port(105, 22, "8.8.4.4", discovered_by="crowdstrike")],
        vulns=[make_vuln(205)],
        metadata={"crowdstrike": {"host": {"id": "aid-1", "internet_exposure": "no"}}},
    )
    sync(graph, [host], full=True)

    assert graph.get_attack_paths(ORG) == []
    with graph.session() as session:
        landed = session.run(
            "MATCH (ip:IP)-[r:CAN_REACH {hop: 'host'}]->(:Asset {asset_id: 5}) RETURN collect(ip.address) AS ips"
        ).single()["ips"]
    assert landed == ["10.1.2.3"]


def test_provider_reported_exposure_reaches_asset_directly(graph):
    vm = make_asset(
        6, asset_type=AssetType.CLOUD_RESOURCE, value="i-0def", ips=["10.0.0.6"], vulns=[make_vuln(206)],
        metadata={"wiz": {"id": "vm-2", "has_wide_internet_exposure": True}},
    )
    sync(graph, [vm], full=True)

    paths = graph.get_attack_paths(ORG)

    assert [p["assets"] for p in paths] == [["Internet", "i-0def"]]
    assert paths[0]["relationships"][0]["source_system"] == "wiz"
    assert paths[0]["evidence"] == "reported"


def test_full_sync_prunes_exposure_that_disappeared(graph):
    assets = scenario()
    sync(graph, assets, full=True)
    assert len(graph.get_attack_paths(ORG)) == 1

    assets[0].port_services = []  # port 443 on the VIP closed
    sync(graph, assets, full=True)

    assert graph.get_attack_paths(ORG) == []


def test_partial_sync_does_not_prune(graph):
    assets = scenario()
    sync(graph, assets, full=True)

    sync(graph, [assets[2]])  # single-asset sync

    assert len(graph.get_attack_paths(ORG)) == 1


def test_paths_are_isolated_per_organization(graph):
    sync(graph, scenario(), full=True)
    other = make_asset(7, org=OTHER_ORG, value="other.example.org", ips=["8.8.4.4"],
                       ports=[make_port(107, 443, "8.8.4.4")], vulns=[make_vuln(207)])
    sync(graph, [other], org=OTHER_ORG, full=True)

    ours = graph.get_attack_paths(ORG)
    theirs = graph.get_attack_paths(OTHER_ORG)

    assert {p["assets"][-1] for p in ours} == {"i-0abc"}
    assert [p["assets"] for p in theirs] == [["Internet", "8.8.4.4", "other.example.org"]]
    # A full sync of the other org did not prune our edges
    assert len(ours) == 1


def test_exposure_path_steps_create_lateral_hops(graph):
    from types import SimpleNamespace

    front = make_asset(8, value="portal.example.com", ips=["8.8.8.8"], ports=[make_port(108, 443, "8.8.8.8")])
    backend = make_asset(9, asset_type=AssetType.OTHER, value="billing-db", ips=["10.2.0.9"], vulns=[make_vuln(209)])
    step = SimpleNamespace(from_asset_id=8, to_asset_id=9, proof_state="validated", edge_type="network_access",
                           source_claim="portal reaches billing-db:5432", observed_at=SEEN,
                           path=SimpleNamespace(source="crowdstrike"))
    sync(graph, [front, backend], full=True, path_steps=[step])

    paths = graph.get_attack_paths(ORG)

    assert [p["assets"] for p in paths] == [["Internet", "8.8.8.8", "portal.example.com", "billing-db"]]
    assert paths[0]["relationships"][-1]["evidence"] == "proven"
    assert paths[0]["evidence"] == "observed"


def test_query_records_keeps_path_objects_for_the_route(graph):
    sync(graph, scenario(), full=True)

    records = graph.query_records(
        "MATCH path = shortestPath((s:Asset {asset_id: 1})-[*1..6]-(t:Asset {asset_id: 2})) RETURN path"
    )
    flattened = graph.query(
        "MATCH path = shortestPath((s:Asset {asset_id: 1})-[*1..6]-(t:Asset {asset_id: 2})) RETURN path"
    )

    assert hasattr(records[0]["path"], "nodes")  # what /graph/attack-paths needs
    assert not hasattr(flattened[0]["path"], "nodes")  # why query() could never feed it
