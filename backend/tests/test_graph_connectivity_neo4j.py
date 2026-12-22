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


def test_paged_organization_sync_keeps_reachability_across_pages(graph, monkeypatch):
    """End to end: SQL inventory -> paged sync_organization -> Neo4j paths.

    Regression: with paged graph sync, connectivity ran after the loop on the
    (empty) last page, so a full sync wrote no edges and pruned all of them.
    """
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.db.database import Base
    from app.models.organization import Organization
    from app.services import graph_service

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False)
    with Session() as db:
        org = Organization(name="paged-org")
        db.add(org)
        db.flush()
        org_id = org.id
        # Filler first so the VIP, the VM behind it and the site land on different pages.
        for i in range(5):
            db.add(Asset(organization_id=org_id, asset_type=AssetType.SUBDOMAIN, value=f"filler-{i}.example.com",
                         name=f"filler-{i}", status=AssetStatus.DISCOVERED, ip_addresses=[f"10.50.0.{i + 1}"]))
        vip = Asset(organization_id=org_id, asset_type=AssetType.IP_ADDRESS, value="8.8.4.4", name="vip",
                    status=AssetStatus.DISCOVERED, ip_addresses=["8.8.4.4"], in_scope=True,
                    metadata_={"f5_pool_members": [{"ip": "10.0.0.5", "port": 8443}]})
        db.add(vip)
        db.flush()
        db.add(PortService(asset_id=vip.id, port=443, protocol=Protocol.TCP, state=PortState.OPEN,
                           scanned_ip="8.8.4.4", discovered_by="naabu", service_name="https"))
        for i in range(3):
            db.add(Asset(organization_id=org_id, asset_type=AssetType.SUBDOMAIN, value=f"pad-{i}.example.com",
                         name=f"pad-{i}", status=AssetStatus.DISCOVERED))
        vm = Asset(organization_id=org_id, asset_type=AssetType.CLOUD_RESOURCE, value="i-0paged", name="vm",
                   status=AssetStatus.DISCOVERED, ip_addresses=["10.0.0.5"], metadata_={"wiz": {"id": "vm-p"}})
        db.add(vm)
        db.flush()
        db.add(Vulnerability(asset_id=vm.id, title="rce", severity=Severity.CRITICAL,
                             status=VulnerabilityStatus.OPEN, cve_id="CVE-2025-0009", detected_by="nuclei"))
        db.commit()

    monkeypatch.setattr(graph_service, "SessionLocal", Session)
    monkeypatch.setattr(graph_service, "GRAPH_SYNC_BATCH_SIZE", 2)

    for _ in range(2):  # the second full sync must not prune the first one's edges
        assert graph.sync_organization(org_id)["error"] is None
        paths = graph.get_attack_paths(org_id)
        assert [p["assets"] for p in paths] == [["Internet", "8.8.4.4", "10.0.0.5", "i-0paged"]]
        assert paths[0]["target_cve"] == "CVE-2025-0009"
    engine.dispose()


def test_same_ip_gets_one_node_per_organization(graph):
    sync(graph, [make_asset(10, value="a.example.com", ips=["8.8.8.8"])])
    sync(graph, [make_asset(11, org=OTHER_ORG, value="b.example.org", ips=["8.8.8.8"])], org=OTHER_ORG)

    with graph.session() as session:
        rows = session.run(
            "MATCH (ip:IP {address: '8.8.8.8'}) OPTIONAL MATCH (a:Asset)-[:RESOLVES_TO]->(ip) "
            "RETURN ip.organization_id AS org, collect(a.organization_id) AS asset_orgs ORDER BY org"
        ).data()
    assert rows == [{"org": ORG, "asset_orgs": [ORG]}, {"org": OTHER_ORG, "asset_orgs": [OTHER_ORG]}]


def test_shared_f5_vip_keeps_both_organizations_paths(graph):
    """Regression: one FORWARDS_TO edge per VIP/member pair was taken over by the last org to sync."""
    def f5_pair(org, base):
        vip = make_asset(base, org=org, asset_type=AssetType.IP_ADDRESS, value="8.8.4.4", ips=["8.8.4.4"],
                         ports=[make_port(base * 10, 443, "8.8.4.4")],
                         metadata={"f5_pool_members": [{"ip": "10.0.0.5", "port": 8443}]})
        vm = make_asset(base + 1, org=org, asset_type=AssetType.CLOUD_RESOURCE, value=f"i-{org}",
                        ips=["10.0.0.5"], vulns=[make_vuln(base * 10 + 1)], metadata={"wiz": {"id": f"vm-{org}"}})
        return [vip, vm]

    sync(graph, f5_pair(ORG, 20), full=True)
    sync(graph, f5_pair(OTHER_ORG, 30), org=OTHER_ORG, full=True)

    assert [p["assets"] for p in graph.get_attack_paths(ORG)] == [["Internet", "8.8.4.4", "10.0.0.5", f"i-{ORG}"]]
    assert [p["assets"] for p in graph.get_attack_paths(OTHER_ORG)] == [
        ["Internet", "8.8.4.4", "10.0.0.5", f"i-{OTHER_ORG}"]
    ]


def test_shared_infrastructure_lists_only_our_ips(graph):
    ours = make_asset(40, value="a.example.com", ips=["8.8.8.8", "8.8.4.4"])
    theirs = make_asset(41, org=OTHER_ORG, value="b.example.org", ips=["1.1.1.1"])
    for asset in (ours, theirs):
        asset.asn = "15169"
    sync(graph, [ours])
    sync(graph, [theirs], org=OTHER_ORG)

    result = graph.get_shared_infrastructure("8.8.8.8", ORG)

    addresses = {n["properties"].get("address") for n in result["nodes"] if "IP" in n["labels"]}
    assert addresses == {"8.8.8.8", "8.8.4.4"}


def test_migration_splits_legacy_shared_ip_nodes(graph):
    """A graph built before per-organization IP nodes: one node, edges from two orgs."""
    with graph.session() as session:
        session.run("DROP CONSTRAINT ip_org_address IF EXISTS").consume()
        session.run("CREATE CONSTRAINT ip_address IF NOT EXISTS FOR (i:IP) REQUIRE i.address IS UNIQUE").consume()
        session.run("""
            CREATE (ip:IP {address: '8.8.8.8', organization_id: $other})
            CREATE (a:Asset {asset_id: 50, organization_id: $org})-[:RESOLVES_TO]->(ip)
            CREATE (b:Asset {asset_id: 51, organization_id: $other})-[:RESOLVES_TO]->(ip)
            CREATE (ip)-[:BELONGS_TO_ASN]->(:ASN {asn_number: '15169', organization_id: $org})
            CREATE (orphan:IP {address: '9.9.9.9'})<-[:RESOLVES_TO]-(:Asset {asset_id: 52, organization_id: $org})
        """, org=ORG, other=OTHER_ORG).consume()

    graph.initialize_schema()

    with graph.session() as session:
        rows = session.run(
            "MATCH (ip:IP) OPTIONAL MATCH (ip)-[r]-(n) "
            "RETURN ip.address AS address, ip.organization_id AS org, "
            "collect([type(r), n.asset_id]) AS edges ORDER BY address"
        ).data()
        constraints = session.run(
            "SHOW CONSTRAINTS YIELD name WHERE name IN ['ip_address', 'ip_org_address'] RETURN collect(name) AS c"
        ).single()["c"]
    # Our asset's edge left the other org's node; the shared ASN fact stayed.
    for row in rows:
        row["edges"] = sorted(row["edges"], key=str)
    assert rows == [{"address": "8.8.8.8", "org": OTHER_ORG,
                     "edges": [["BELONGS_TO_ASN", None], ["RESOLVES_TO", 51]]}]
    assert constraints == ["ip_org_address"]

    # Resyncing our org rebuilds its own node.
    sync(graph, [make_asset(50, value="a.example.com", ips=["8.8.8.8"])])
    with graph.session() as session:
        owners = session.run(
            "MATCH (a:Asset {asset_id: 50})-[:RESOLVES_TO]->(ip:IP) RETURN collect(ip.organization_id) AS o"
        ).single()["o"]
    assert owners == [ORG]


def test_migration_reports_affected_organizations_and_is_idempotent(graph):
    with graph.session() as session:
        session.run("DROP CONSTRAINT ip_org_address IF EXISTS").consume()
        session.run("CREATE CONSTRAINT ip_address IF NOT EXISTS FOR (i:IP) REQUIRE i.address IS UNIQUE").consume()
        session.run("""
            CREATE (ip:IP {address: '8.8.8.8', organization_id: $other})
            CREATE (:Asset {asset_id: 60, organization_id: $org})-[:RESOLVES_TO]->(ip)
        """, org=ORG, other=OTHER_ORG).consume()
        assert graph.migrate_shared_ip_nodes(session) == [ORG]
        assert graph.migrate_shared_ip_nodes(session) == []  # legacy constraint is gone

# ── Business layer: (:Asset)-[:SUPPORTS]->(:BusinessApplication) ──────────────

class FakeAppDb:
    """Just enough of a Session for graph_business.sync_app_nodes."""

    def __init__(self, apps):
        self.apps = apps

    def query(self, _model):
        apps = self.apps

        class Q:
            def filter(self, *_):
                return self

            def all(self):
                return apps

        return Q()


def make_app(id, level, name, org=ORG):
    from types import SimpleNamespace

    return SimpleNamespace(id=id, organization_id=org, name=name, app_id=f"APM{id}", criticality_level=level,
                           business_criticality=f"{level} - x", owner="Pat", operational_status="Operational",
                           source="servicenow", external_url=None)


def sync_business(graph, assets, apps, org=ORG):
    from app.services.graph_business import sync_app_nodes, sync_asset_links

    with graph.session() as session:
        sync_app_nodes(session, FakeAppDb(apps), org)
        sync_asset_links(session, org, assets)


def supports(graph, asset_id):
    return graph.query(
        "MATCH (:Asset {asset_id: $id})-[r:SUPPORTS]->(b:BusinessApplication) RETURN b.app_pk AS pk, r.source AS src",
        {"id": asset_id},
    )


def test_attack_paths_carry_business_tier_and_rank_by_it(graph):
    vip, vm, site = scenario()
    site.vulnerabilities = [make_vuln(203, Severity.CRITICAL, None)]  # shorter path, also critical
    vm.business_app_id, vm.business_app_link_source = 900, "cmdb"
    sync(graph, [vip, vm, site], full=True)
    sync_business(graph, [vip, vm, site], [make_app(900, 1, "Payments")])

    paths = graph.get_attack_paths(ORG)

    # Tier 1 first even though its path is longer; unlinked site is assumed tier 3.
    assert [p["assets"][-1] for p in paths] == ["i-0abc", "www.example.com"]
    assert paths[0]["business_app"] == {"id": 900, "name": "Payments", "app_id": "APM900", "criticality_level": 1}
    assert (paths[0]["business_tier"], paths[0]["business_tier_assumed"]) == (1, False)
    assert (paths[1]["business_app"], paths[1]["business_tier"], paths[1]["business_tier_assumed"]) == (None, 3, True)
    assert supports(graph, 2) == [{"pk": 900, "src": "cmdb"}]


def test_relinking_moves_the_edge_and_unlinking_removes_it(graph):
    vip, vm, site = scenario()
    apps = [make_app(900, 1, "Payments"), make_app(901, 3, "Marketing")]
    vm.business_app_id = 900  # legacy analyst link: no source recorded
    sync(graph, [vip, vm, site], full=True)
    sync_business(graph, [vm], apps)
    assert supports(graph, 2) == [{"pk": 900, "src": "manual"}]

    vm.business_app_id, vm.business_app_link_source = 901, "cmdb"
    sync_business(graph, [vm], apps)
    assert supports(graph, 2) == [{"pk": 901, "src": "cmdb"}]

    vm.business_app_id = None
    sync_business(graph, [vm], apps)
    assert supports(graph, 2) == []


def test_removed_apps_are_pruned_and_apps_stay_in_their_org(graph):
    vip, vm, site = scenario()
    vm.business_app_id = 900
    other = make_asset(9, org=OTHER_ORG, value="other.example.org", ips=["9.9.9.9"])
    other.business_app_id = 900  # wrong-org id must not create a cross-tenant edge
    sync(graph, [vip, vm, site], full=True)
    sync(graph, [other], org=OTHER_ORG, full=True)
    sync_business(graph, [vm], [make_app(900, 1, "Payments")])
    sync_business(graph, [other], [], org=OTHER_ORG)
    assert supports(graph, 9) == []
    assert supports(graph, 2) == [{"pk": 900, "src": "manual"}]

    sync_business(graph, [vm], [])  # Payments retired in ServiceNow
    assert graph.query("MATCH (b:BusinessApplication) RETURN count(b) AS n") == [{"n": 0}]
    assert supports(graph, 2) == []


def test_runtime_connection_extends_a_path_to_an_internal_host(graph):
    web = make_asset(80, value="portal.example.com", ips=["8.8.8.8"], ports=[make_port(180, 443, "8.8.8.8")])
    db_host = make_asset(81, asset_type=AssetType.OTHER, value="orders-db", ips=["10.3.0.7"], vulns=[make_vuln(281)])
    edge = {"from_asset_id": 80, "to_asset_id": 81, "port": 5432, "count": 12, "last_seen": SEEN.isoformat()}

    sync(graph, [web, db_host], full=True, runtime_edges=[edge])

    paths = graph.get_attack_paths(ORG)
    assert [p["assets"] for p in paths] == [["Internet", "8.8.8.8", "portal.example.com", "orders-db"]]
    last = paths[0]["relationships"][-1]
    assert (last["hop"], last["source_system"], last["evidence"], last["port"]) == \
        ("runtime_connection", "runtime_agent", "observed", 5432)

    sync(graph, [web, db_host], full=True)  # the agent stopped reporting the connection
    assert graph.get_attack_paths(ORG) == []
