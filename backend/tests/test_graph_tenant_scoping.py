"""Tenant isolation of IP / ASN / HostingProvider / Certificate graph nodes.

The same CDN or cloud IP is routinely seen by many organizations. Each one must
get its own IP node, so that a traversal from one tenant's IP never reaches
another tenant's ports, assets or subdomains.

The unit tests run the real ``GraphService._sync_asset`` against a recording
session and replay the MERGE/MATCH patterns into a small in-memory graph keyed
the way Neo4j's uniqueness constraints key it. ``LiveNeo4jTenantScopingTest``
runs the same scenario against a real database when ``NEO4J_TEST_URI`` is set.
"""

import os
import re
import uuid
from contextlib import contextmanager
from pathlib import Path

import pytest

from app.models.asset import Asset, AssetStatus, AssetType
from app.models.port_service import PortService, Protocol, PortState
from app.services import graph_service as graph_module
from app.services.graph_service import GraphService

BACKEND = Path(__file__).resolve().parents[1]
SHARED_IP = "104.16.132.229"
ORG_A, ORG_B = 101, 202

# The properties each label is unique on, as initialize_schema declares them.
# A MERGE pattern that omits one of them (e.g. the old `IP {address}`) keys the
# node with None there, which is exactly how one node became shared by tenants.
KEY_PROPS = {
    "Asset": ("asset_id",),
    "Port": ("port_id",),
    "IP": ("organization_id", "address"),
    "ASN": ("organization_id", "asn_number"),
    "HostingProvider": ("organization_id", "name"),
    "Certificate": ("organization_id", "fingerprint"),
    "Subdomain": ("organization_id", "name"),
    "Domain": ("organization_id", "name"),
}

NODE_RE = re.compile(r"\((\w+):(\w+)\s*\{([^}]*)\}\)")
EDGE_RE = re.compile(r"MERGE\s*\((\w+)\)\s*-\[\w*:(\w+)[^\]]*\]->\s*\((\w+)\)")


class GraphRecorder:
    """Replays the node/edge patterns of recorded Cypher into a tiny graph."""

    def __init__(self):
        self.nodes = {}      # key -> props
        self.edges = set()   # (src_key, type, dst_key)
        self.statements = []

    def run(self, statement, params=None, **kwargs):
        params = dict(params or {}, **kwargs)
        self.statements.append((statement, params))
        bound = {}
        for var, label, body in NODE_RE.findall(statement):
            if label not in KEY_PROPS:
                continue
            props = {}
            for pair in body.split(","):
                if ":" not in pair:
                    continue
                k, v = (x.strip() for x in pair.split(":", 1))
                props[k] = params.get(v[1:]) if v.startswith("$") else v.strip("'\"")
            key = (label,) + tuple(props.get(p) for p in KEY_PROPS[label])
            node = self.nodes.setdefault(key, {})
            if "organization_id" in props:
                node["organization_id"] = props["organization_id"]
            bound[var] = key
        for src, rel, dst in EDGE_RE.findall(statement):
            if src in bound and dst in bound:
                self.edges.add((bound[src], rel, bound[dst]))
        return _Result()

    def nodes_with(self, label, prop, value):
        idx = KEY_PROPS[label].index(prop) + 1
        return [k for k in self.nodes if k[0] == label and k[idx] == value]

    def out(self, key, rel):
        return {d for s, r, d in self.edges if s == key and r == rel}

    def into(self, key, rel):
        return {s for s, r, d in self.edges if d == key and r == rel}


class _Result:
    def consume(self):
        return None

    def single(self):
        return None

    def __iter__(self):
        return iter(())


def _asset(asset_id, org_id, port_id, port, host):
    asset = Asset(
        id=asset_id, organization_id=org_id, asset_type=AssetType.SUBDOMAIN,
        name=host, value=host, root_domain=host.split(".", 1)[1],
        status=AssetStatus.VERIFIED, ip_address=SHARED_IP, ip_addresses=[SHARED_IP],
        hosting_provider="Cloudflare", hosting_type="cdn", asn="13335", isp="Cloudflare",
        is_public=True, is_live=True,
        ssl_info={"fingerprint": "ab" * 32, "common_name": "sni.cloudflaressl.com",
                  "san": [host]},
    )
    asset.port_services = [PortService(
        id=port_id, asset_id=asset_id, port=port, protocol=Protocol.TCP,
        state=PortState.OPEN, service_name="https", scanned_ip=SHARED_IP,
    )]
    asset.technologies = []
    asset.vulnerabilities = []
    return asset


@pytest.fixture
def two_tenants_graph():
    graph = GraphRecorder()
    service = GraphService()
    service._sync_asset(graph, _asset(1, ORG_A, 11, 443, "shop.alpha.test"), ORG_A)
    service._sync_asset(graph, _asset(2, ORG_B, 22, 8443, "api.bravo.test"), ORG_B)
    return graph


def test_same_ip_in_two_orgs_creates_two_ip_nodes(two_tenants_graph):
    g = two_tenants_graph
    ips = g.nodes_with("IP", "address", SHARED_IP)
    assert sorted(ips) == [("IP", ORG_A, SHARED_IP), ("IP", ORG_B, SHARED_IP)]
    for key in ips:
        assert g.nodes[key]["organization_id"] == key[1]


def test_ports_are_not_reachable_from_other_orgs_ip(two_tenants_graph):
    g = two_tenants_graph
    ip_a, ip_b = ("IP", ORG_A, SHARED_IP), ("IP", ORG_B, SHARED_IP)
    assert g.out(ip_a, "HAS_PORT") == {("Port", 11)}
    assert g.out(ip_b, "HAS_PORT") == {("Port", 22)}
    # ...and back up: each org's asset resolves only to its own IP node.
    assert g.into(ip_a, "RESOLVES_TO") == {("Asset", 1), ("Subdomain", ORG_A, "shop.alpha.test")}
    assert g.into(ip_b, "RESOLVES_TO") == {("Asset", 2), ("Subdomain", ORG_B, "api.bravo.test")}


@pytest.mark.parametrize("label,rel", [
    ("HostingProvider", "HOSTED_BY"),
    ("ASN", "BELONGS_TO_ASN"),
])
def test_provenance_nodes_do_not_bridge_tenants(two_tenants_graph, label, rel):
    g = two_tenants_graph
    for org in (ORG_A, ORG_B):
        ip = ("IP", org, SHARED_IP)
        (target,) = g.out(ip, rel)
        assert target[0] == label and target[1] == org
        # Everything that points at this org's provider/ASN is in the same org.
        for src in g.into(target, rel):
            if src[0] == "Asset":
                assert src == ("Asset", 1 if org == ORG_A else 2)
            else:
                assert src[1] == org


def test_shared_certificate_fingerprint_is_scoped(two_tenants_graph):
    g = two_tenants_graph
    certs = g.nodes_with("Certificate", "fingerprint", "ab" * 32)
    assert {c[1] for c in certs} == {ORG_A, ORG_B}
    for cert in certs:
        covered = g.out(cert, "ALSO_COVERS")
        assert covered and all(s[1] == cert[1] for s in covered)


def test_f5_forwards_to_is_scoped():
    g = GraphRecorder()
    service = GraphService()
    for org, asset_id in ((ORG_A, 1), (ORG_B, 2)):
        asset = Asset(id=asset_id, organization_id=org, asset_type=AssetType.IP_ADDRESS,
                      value=SHARED_IP, name=SHARED_IP,
                      metadata_={"f5_pool_members": [{"ip": "10.0.0.5", "port": 443}]})
        service._sync_f5_forwards_to(g, asset, org, [SHARED_IP])
    for org in (ORG_A, ORG_B):
        assert g.out(("IP", org, SHARED_IP), "FORWARDS_TO") == {("IP", org, "10.0.0.5")}


# --- every Cypher pattern that names these labels must carry organization_id ---

SCOPED_LABELS = ("IP", "ASN", "HostingProvider", "Certificate")
PROP_PATTERN = re.compile(r"\(\w*:(%s)\s*\{([^}]*)\}\)" % "|".join(SCOPED_LABELS))


@pytest.mark.parametrize("path", [
    "app/services/graph_service.py",
    "app/api/routes/graph.py",
    "scripts/migrate_graph_tenant_scoped_nodes.py",
])
def test_no_unscoped_key_patterns(path):
    source = (BACKEND / path).read_text()
    offenders = [m.group(0) for m in PROP_PATTERN.finditer(source)
                 if "organization_id" not in m.group(2)]
    # The migration reads legacy nodes by address on purpose, then re-keys them.
    offenders = [o for o in offenders if "oldip.address" not in o]
    assert offenders == []


def test_initialize_schema_drops_global_keys_before_composite_ones():
    service = GraphService()
    service._connected = True
    recorder = GraphRecorder()

    @contextmanager
    def fake_session():
        yield recorder

    service.session = fake_session
    service.initialize_schema()
    statements = [s for s, _ in recorder.statements]
    drops = [i for i, s in enumerate(statements) if s.startswith("DROP CONSTRAINT")]
    creates = {name: i for i, s in enumerate(statements)
               for name in ("ip_org_address", "asn_org_number",
                            "hosting_provider_org_name", "cert_org_fingerprint")
               if f"CONSTRAINT {name} " in s}
    assert {statements[i].split()[2] for i in drops} == set(graph_module.LEGACY_GLOBAL_CONSTRAINTS)
    assert len(creates) == 4 and max(drops) < min(creates.values())
    assert "(i.organization_id, i.address) IS UNIQUE" in statements[creates["ip_org_address"]]
    assert not any("REQUIRE i.address IS UNIQUE" in s for s in statements)


def test_shared_infrastructure_query_is_scoped_to_org():
    service = GraphService()
    service._connected = True
    recorder = GraphRecorder()

    @contextmanager
    def fake_session():
        yield recorder

    service.session = fake_session
    service.get_shared_infrastructure(SHARED_IP, ORG_A)
    statement, params = recorder.statements[0]
    assert "(ip:IP {organization_id: $org_id, address: $ip_address})" in statement
    assert "(ip2:IP {organization_id: $org_id})" in statement
    assert "(ip3:IP {organization_id: $org_id})" in statement
    assert params == {"ip_address": SHARED_IP, "org_id": ORG_A}


def test_migration_step_order():
    from scripts import migrate_graph_tenant_scoped_nodes as m

    steps = [" ".join(s.split()) for s in m.MIGRATION_STEPS]
    first = lambda needle: next(i for i, s in enumerate(steps) if needle in s)  # noqa: E731
    assert first("DROP CONSTRAINT ip_address") < first("SET n:LegacyIP")
    assert first("SET n:LegacyIP") < first("CREATE CONSTRAINT ip_org_address")
    assert first("CREATE CONSTRAINT ip_org_address") < first("MERGE (ip:IP {organization_id: org")
    assert first("MERGE (ip)-[:HAS_PORT]->(p)") < first("DETACH DELETE")
    # Ports are re-attached only to the IP node of the port's own organization.
    has_port = steps[first("MERGE (ip)-[:HAS_PORT]->(p)")]
    assert "organization_id: p.organization_id" in has_port


# --- optional: the same scenario against a real Neo4j ---

@pytest.mark.skipif(not os.getenv("NEO4J_TEST_URI"),
                    reason="set NEO4J_TEST_URI (+ NEO4J_TEST_USER/PASSWORD) to run against Neo4j")
def test_live_neo4j_ports_not_reachable_across_orgs():
    from neo4j import GraphDatabase

    driver = GraphDatabase.driver(
        os.environ["NEO4J_TEST_URI"],
        auth=(os.getenv("NEO4J_TEST_USER", "neo4j"), os.getenv("NEO4J_TEST_PASSWORD", "neo4j")),
    )
    service = GraphService()
    service.driver, service._connected = driver, True
    # Random org/asset ids so the test never touches real tenants' data.
    base = 10**9 + uuid.uuid4().int % 10**6 * 10
    org_a, org_b = base, base + 1
    try:
        service.initialize_schema()
        with driver.session() as s:
            service._sync_asset(s, _asset(base, org_a, base, 443, "shop.alpha.test"), org_a)
            service._sync_asset(s, _asset(base + 1, org_b, base + 1, 8443, "api.bravo.test"), org_b)
            ips = s.run("MATCH (ip:IP {address: $ip}) WHERE ip.organization_id IN $orgs "
                        "RETURN ip.organization_id AS org ORDER BY org",
                        ip=SHARED_IP, orgs=[org_a, org_b]).value()
            assert ips == [org_a, org_b]
            reachable = s.run("""
                MATCH (ip:IP {organization_id: $org, address: $ip})-[*1..4]-(p:Port)
                RETURN collect(DISTINCT p.organization_id) AS orgs
            """, org=org_a, ip=SHARED_IP).single()["orgs"]
            assert reachable == [org_a]
    finally:
        with driver.session() as s:
            s.run("MATCH (n) WHERE n.organization_id IN $orgs OR n.asset_id IN $ids "
                  "OR n.port_id IN $ids DETACH DELETE n",
                  orgs=[org_a, org_b], ids=[base, base + 1]).consume()
        driver.close()
