"""Split globally shared IP / ASN / HostingProvider / Certificate nodes per organization.

Before this migration these nodes were keyed on a single global property
(``IP.address``, ``ASN.asn_number``, ``HostingProvider.name``,
``Certificate.fingerprint``). The same CDN or cloud IP therefore became one node
shared by every organization: ``organization_id`` was last-writer-wins, and a
traversal from one tenant's IP could reach another tenant's ports, assets and
subdomains.

The graph code now keys each of them on ``(organization_id, <key>)``. This
script rewrites an existing graph to match, in plain Cypher (no APOC):

1. Drop the old single-property uniqueness constraints.
2. Relabel every existing node to ``Legacy<Label>`` so the new per-org nodes
   can be created next to it without key collisions.
3. Create the composite per-organization constraints.
4. For every legacy node, create one scoped node per organization that has an
   org-attributable edge to it, and re-point that organization's edges:

   * IP: ``RESOLVES_TO`` from Asset/Subdomain, ``HAS_PORT`` to Port,
     ``FORWARDS_TO`` (by the edge's ``organization_id``), then
     ``HOSTED_BY`` / ``BELONGS_TO_ASN`` re-created for each scoped IP.
   * HostingProvider: ``HOSTED_BY`` from Asset.
   * Certificate: ``SIGNED_BY`` from Asset, ``ALSO_COVERS`` to Subdomain.
   * ASN: only reachable through IPs, so it is rebuilt from step IP.

5. ``DETACH DELETE`` the legacy nodes.

What it cannot recover: ``is_cdn`` / ``is_live`` / ``is_internet_facing`` on IP
nodes, and ``isp`` / ``country`` / ``hosting_type`` / certificate fields, were
last-writer-wins across tenants, so the copied values are a best guess. Run a
refresh sync for every organization afterwards to recompute them::

    python scripts/backfill_graph.py --organization-id <ID> --refresh-existing

Alternative (simpler, with a window of missing data): skip this script,
``MATCH (n) WHERE n:IP OR n:ASN OR n:HostingProvider OR n:Certificate
DETACH DELETE n``, restart the backend (``initialize_schema`` swaps the
constraints) and run the refresh sync above for every organization.

Usage::

    python scripts/migrate_graph_tenant_scoped_nodes.py --dry-run
    python scripts/migrate_graph_tenant_scoped_nodes.py

Every write MERGEs on the composite key, so an interrupted run can simply be
started again. A second full run rebuilds the (already scoped) nodes once more
from their own edges, which changes nothing.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Matches LEGACY_GLOBAL_CONSTRAINTS in app/services/graph_service.py.
DROP_LEGACY_CONSTRAINTS = [
    "DROP CONSTRAINT ip_address IF EXISTS",
    "DROP CONSTRAINT asn_number IF EXISTS",
    "DROP CONSTRAINT hosting_provider_name IF EXISTS",
    "DROP CONSTRAINT cert_fingerprint IF EXISTS",
]

# Move every node of the four labels aside, except ones this script already
# rebuilt (`tenant_scoped`, set during SPLIT) so an interrupted run resumes.
# Nodes the new sync code wrote between deploy and this run are moved aside
# too and rebuilt from their own edges, which loses nothing.
RELABEL = [
    """
    MATCH (n:IP) WHERE n.tenant_scoped IS NULL
    CALL { WITH n SET n:LegacyIP REMOVE n:IP } IN TRANSACTIONS OF 1000 ROWS
    """,
    """
    MATCH (n:ASN) WHERE n.tenant_scoped IS NULL
    CALL { WITH n SET n:LegacyASN REMOVE n:ASN } IN TRANSACTIONS OF 1000 ROWS
    """,
    """
    MATCH (n:HostingProvider) WHERE n.tenant_scoped IS NULL
    CALL { WITH n SET n:LegacyHostingProvider REMOVE n:HostingProvider } IN TRANSACTIONS OF 1000 ROWS
    """,
    """
    MATCH (n:Certificate) WHERE n.tenant_scoped IS NULL
    CALL { WITH n SET n:LegacyCertificate REMOVE n:Certificate } IN TRANSACTIONS OF 1000 ROWS
    """,
]

CREATE_SCOPED_CONSTRAINTS = [
    "CREATE CONSTRAINT ip_org_address IF NOT EXISTS FOR (i:IP) REQUIRE (i.organization_id, i.address) IS UNIQUE",
    "CREATE CONSTRAINT asn_org_number IF NOT EXISTS FOR (a:ASN) REQUIRE (a.organization_id, a.asn_number) IS UNIQUE",
    "CREATE CONSTRAINT hosting_provider_org_name IF NOT EXISTS FOR (h:HostingProvider) REQUIRE (h.organization_id, h.name) IS UNIQUE",
    "CREATE CONSTRAINT cert_org_fingerprint IF NOT EXISTS FOR (c:Certificate) REQUIRE (c.organization_id, c.fingerprint) IS UNIQUE",
]

# Every statement below MERGEs on the composite key, so a partial run can be
# resumed. `tenant_scoped` marks nodes this script produced; the sync code
# does not need it and it is removed in CLEANUP.
SPLIT = [
    # --- IP: one scoped node per organization that references the legacy IP.
    # Org sources: RESOLVES_TO from Asset/Subdomain, HAS_PORT to Port,
    # FORWARDS_TO edge property, and the legacy node's own organization_id
    # (correct whenever only one tenant ever wrote it).
    """
    MATCH (old:LegacyIP)
    CALL {
      WITH old
      OPTIONAL MATCH (old)<-[:RESOLVES_TO]-(n) WHERE n.organization_id IS NOT NULL
      WITH old, collect(DISTINCT n.organization_id) AS a
      OPTIONAL MATCH (old)-[:HAS_PORT]->(p:Port) WHERE p.organization_id IS NOT NULL
      WITH old, a, collect(DISTINCT p.organization_id) AS b
      OPTIONAL MATCH (old)-[f:FORWARDS_TO]-() WHERE f.organization_id IS NOT NULL
      WITH old, a + b + collect(DISTINCT f.organization_id)
                + CASE WHEN old.organization_id IS NULL THEN [] ELSE [old.organization_id] END AS orgs
      UNWIND orgs AS org
      WITH DISTINCT old, org
      MERGE (ip:IP {organization_id: org, address: old.address})
      SET ip.tenant_scoped = true,
          ip.type = coalesce(ip.type, old.type),
          ip.is_cdn = coalesce(ip.is_cdn, old.is_cdn),
          ip.is_live = coalesce(ip.is_live, old.is_live),
          ip.is_internet_facing = coalesce(ip.is_internet_facing, old.is_internet_facing)
    } IN TRANSACTIONS OF 500 ROWS
    """,
    """
    MATCH (old:LegacyIP)<-[:RESOLVES_TO]-(n) WHERE n.organization_id IS NOT NULL
    CALL {
      WITH old, n
      MATCH (ip:IP {organization_id: n.organization_id, address: old.address})
      MERGE (n)-[:RESOLVES_TO]->(ip)
    } IN TRANSACTIONS OF 1000 ROWS
    """,
    """
    MATCH (old:LegacyIP)-[:HAS_PORT]->(p:Port) WHERE p.organization_id IS NOT NULL
    CALL {
      WITH old, p
      MATCH (ip:IP {organization_id: p.organization_id, address: old.address})
      MERGE (ip)-[:HAS_PORT]->(p)
    } IN TRANSACTIONS OF 1000 ROWS
    """,
    """
    MATCH (src:LegacyIP)-[f:FORWARDS_TO]->(dst:LegacyIP) WHERE f.organization_id IS NOT NULL
    CALL {
      WITH src, f, dst
      MERGE (a:IP {organization_id: f.organization_id, address: src.address})
        ON CREATE SET a.tenant_scoped = true
      MERGE (b:IP {organization_id: f.organization_id, address: dst.address})
        ON CREATE SET b.tenant_scoped = true
      MERGE (a)-[r:FORWARDS_TO]->(b)
      SET r += properties(f)
    } IN TRANSACTIONS OF 1000 ROWS
    """,
    # --- HostingProvider: per org from Asset HOSTED_BY, and from each scoped IP
    # whose legacy IP was HOSTED_BY the provider.
    """
    MATCH (a:Asset)-[:HOSTED_BY]->(old:LegacyHostingProvider) WHERE a.organization_id IS NOT NULL
    CALL {
      WITH a, old
      MERGE (h:HostingProvider {organization_id: a.organization_id, name: old.name})
      SET h.tenant_scoped = true, h.hosting_type = coalesce(h.hosting_type, old.hosting_type)
      MERGE (a)-[:HOSTED_BY]->(h)
    } IN TRANSACTIONS OF 1000 ROWS
    """,
    """
    MATCH (oldip:LegacyIP)-[:HOSTED_BY]->(old:LegacyHostingProvider)
    MATCH (ip:IP {address: oldip.address}) WHERE ip.tenant_scoped = true
    CALL {
      WITH ip, old
      MERGE (h:HostingProvider {organization_id: ip.organization_id, name: old.name})
      SET h.tenant_scoped = true, h.hosting_type = coalesce(h.hosting_type, old.hosting_type)
      MERGE (ip)-[:HOSTED_BY]->(h)
    } IN TRANSACTIONS OF 1000 ROWS
    """,
    # --- ASN: only linked from IPs.
    """
    MATCH (oldip:LegacyIP)-[:BELONGS_TO_ASN]->(old:LegacyASN)
    MATCH (ip:IP {address: oldip.address}) WHERE ip.tenant_scoped = true
    CALL {
      WITH ip, old
      MERGE (asn:ASN {organization_id: ip.organization_id, asn_number: old.asn_number})
      SET asn.tenant_scoped = true,
          asn.isp = coalesce(asn.isp, old.isp),
          asn.country = coalesce(asn.country, old.country)
      MERGE (ip)-[:BELONGS_TO_ASN]->(asn)
    } IN TRANSACTIONS OF 1000 ROWS
    """,
    # --- Certificate: per org from SIGNED_BY, then ALSO_COVERS to that org's
    # subdomains only.
    """
    MATCH (a:Asset)-[:SIGNED_BY]->(old:LegacyCertificate) WHERE a.organization_id IS NOT NULL
    CALL {
      WITH a, old
      MERGE (c:Certificate {organization_id: a.organization_id, fingerprint: old.fingerprint})
      SET c.tenant_scoped = true,
          c.common_name = coalesce(c.common_name, old.common_name),
          c.issuer = coalesce(c.issuer, old.issuer),
          c.expiry = coalesce(c.expiry, old.expiry),
          c.san_count = coalesce(c.san_count, old.san_count)
      MERGE (a)-[:SIGNED_BY]->(c)
    } IN TRANSACTIONS OF 1000 ROWS
    """,
    """
    MATCH (old:LegacyCertificate)-[:ALSO_COVERS]->(s:Subdomain) WHERE s.organization_id IS NOT NULL
    CALL {
      WITH old, s
      MERGE (c:Certificate {organization_id: s.organization_id, fingerprint: old.fingerprint})
      SET c.tenant_scoped = true,
          c.common_name = coalesce(c.common_name, old.common_name),
          c.issuer = coalesce(c.issuer, old.issuer),
          c.expiry = coalesce(c.expiry, old.expiry),
          c.san_count = coalesce(c.san_count, old.san_count)
      MERGE (c)-[:ALSO_COVERS]->(s)
    } IN TRANSACTIONS OF 1000 ROWS
    """,
]

CLEANUP = [
    """
    MATCH (n) WHERE n:LegacyIP OR n:LegacyASN OR n:LegacyHostingProvider OR n:LegacyCertificate
    CALL { WITH n DETACH DELETE n } IN TRANSACTIONS OF 1000 ROWS
    """,
    """
    MATCH (n) WHERE (n:IP OR n:ASN OR n:HostingProvider OR n:Certificate) AND n.tenant_scoped IS NOT NULL
    CALL { WITH n REMOVE n.tenant_scoped } IN TRANSACTIONS OF 1000 ROWS
    """,
]

# Statements in execution order. Each is run as its own auto-commit query,
# which `CALL { ... } IN TRANSACTIONS` requires.
MIGRATION_STEPS = (
    DROP_LEGACY_CONSTRAINTS + RELABEL + CREATE_SCOPED_CONSTRAINTS + SPLIT + CLEANUP
)

# Counts shown by --dry-run: how many nodes are shared by more than one tenant.
DRY_RUN_REPORT = """
MATCH (ip:IP)
OPTIONAL MATCH (ip)<-[:RESOLVES_TO]-(n) WHERE n.organization_id IS NOT NULL
OPTIONAL MATCH (ip)-[:HAS_PORT]->(p:Port) WHERE p.organization_id IS NOT NULL
WITH ip, collect(DISTINCT n.organization_id) + collect(DISTINCT p.organization_id) AS orgs
UNWIND CASE WHEN size(orgs) = 0 THEN [null] ELSE orgs END AS org
WITH ip, collect(DISTINCT org) AS orgs
RETURN count(ip) AS ip_nodes,
       sum(CASE WHEN size(orgs) > 1 THEN 1 ELSE 0 END) AS ip_nodes_shared_by_orgs,
       sum(size(orgs)) AS scoped_ip_nodes_after
"""


def run(driver, dry_run: bool) -> None:
    with driver.session() as session:
        report = session.run(DRY_RUN_REPORT).single()
        print(f"IP nodes: {report['ip_nodes']}, shared by >1 org: "
              f"{report['ip_nodes_shared_by_orgs']}, scoped nodes after split: "
              f"~{report['scoped_ip_nodes_after']}")
        if dry_run:
            return
        for i, statement in enumerate(MIGRATION_STEPS, 1):
            print(f"[{i}/{len(MIGRATION_STEPS)}] {' '.join(statement.split())[:90]}...")
            session.run(statement).consume()
    print("Done. Now run scripts/backfill_graph.py --refresh-existing for every "
          "organization to recompute per-org IP flags.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true",
                        help="Only report how many IP nodes are shared across organizations")
    args = parser.parse_args()

    from neo4j import GraphDatabase
    from app.core.config import settings

    driver = GraphDatabase.driver(
        settings.NEO4J_URI, auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
    )
    try:
        run(driver, args.dry_run)
    finally:
        driver.close()


if __name__ == "__main__":
    main()
