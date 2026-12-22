"""
Neo4j Graph Database Service

Stores the canonical chain:
  Domain → Subdomain → IP → Port → Service → Technology → Vulnerability → CVE
                                                              Vulnerability → MITRE (CWE)

Also keeps Asset nodes for API compatibility (get_asset_relationships, get_attack_paths).
"""

import hashlib
import logging
import re
from typing import Optional, List, Dict, Any
from contextlib import contextmanager
from urllib.parse import urlparse

from neo4j import GraphDatabase
from neo4j.exceptions import ServiceUnavailable

from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.db.database import SessionLocal
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.vulnerability import Vulnerability
from app.models.port_service import PortService
from app.models.technology import Technology
from app.services.graph_identity import canonical_script_url, script_key
from app.services.graph_business import sync_app_nodes, sync_asset_links
from app.services.graph_connectivity import (
    REACHABILITY_PATHS_QUERY,
    ConnectivitySync,
    load_exposure_path_steps,
    load_runtime_edges,
    load_wiz_endpoints,
    serialize_reachability_path,
    sync_connectivity,
)

logger = logging.getLogger(__name__)
GRAPH_SYNC_BATCH_SIZE = 200


# Node labels whose organization_id says who owns an edge to them. ASN,
# HostingProvider, Service and Technology are shared public facts; their
# organization_id is not ownership.
IP_TENANT_LABELS = ["Asset", "Subdomain", "Domain", "Port", "IP", "Internet", "NetworkDevice"]

# Edges on an IP node that belong to an organization other than the node's.
IP_SPLIT_QUERY = """
MATCH (ip:IP) WHERE ip.organization_id IS NOT NULL
MATCH (ip)-[r]-(other)
WITH ip, r, coalesce(
    r.organization_id,
    CASE WHEN any(l IN labels(other) WHERE l IN $tenant_labels) THEN other.organization_id END
) AS edge_org
WHERE edge_org IS NOT NULL AND edge_org <> ip.organization_id
WITH collect(DISTINCT edge_org) AS orgs, collect(r) AS rels
FOREACH (rel IN rels | DELETE rel)
RETURN size(rels) AS removed, orgs
"""

# IP nodes with no owner: record which organizations' edges they held, then drop them.
IP_ORPHAN_QUERY = """
MATCH (ip:IP) WHERE ip.organization_id IS NULL
OPTIONAL MATCH (ip)-[r]-(other)
WITH ip, collect(DISTINCT coalesce(
    r.organization_id,
    CASE WHEN any(l IN labels(other) WHERE l IN $tenant_labels) THEN other.organization_id END
)) AS node_orgs
WITH collect(ip) AS nodes, collect(node_orgs) AS org_lists
WITH nodes, reduce(acc = [], o IN org_lists | acc + o) AS orgs
FOREACH (n IN nodes | DETACH DELETE n)
RETURN size(nodes) AS removed, orgs
"""


class GraphService:
    """
    Service for managing the Neo4j graph database.

    Canonical chain (see docs/GRAPH_SCHEMA.md):
    - Domain -[:HAS_SUBDOMAIN]-> Subdomain -[:RESOLVES_TO]-> IP -[:HAS_PORT]-> Port
      -[:RUNS_SERVICE]-> Service -[:USES_TECHNOLOGY]-> Technology -[:HAS_VULNERABILITY]-> Vulnerability
      -[:REFERENCES]-> CVE, Vulnerability -[:MAPS_TO]-> MITRE (CWE)

    Asset nodes and Asset-based edges are kept for API compatibility.
    """
    
    def __init__(self):
        self.driver = None
        self._connected = False
    
    def connect(self) -> bool:
        """Connect to Neo4j database."""
        if self._connected and self.driver:
            return True
        if not settings.NEO4J_URI:
            return False
        try:
            self.driver = GraphDatabase.driver(
                settings.NEO4J_URI,
                auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
            )
            # Verify connection
            self.driver.verify_connectivity()
            self._connected = True
            logger.info(f"Connected to Neo4j at {settings.NEO4J_URI}")
            return True
        except ServiceUnavailable as e:
            logger.warning(f"Neo4j not available: {e}")
            self._connected = False
            if self.driver:
                self.driver.close()
                self.driver = None
            return False
        except Exception as e:
            logger.error(f"Failed to connect to Neo4j: {e}")
            self._connected = False
            if self.driver:
                self.driver.close()
                self.driver = None
            return False
    
    def close(self):
        """Close the Neo4j connection."""
        if self.driver:
            self.driver.close()
            self._connected = False
    
    @contextmanager
    def session(self):
        """Get a Neo4j session context manager."""
        if not self._connected:
            self.connect()
        
        if not self._connected or not self.driver:
            raise RuntimeError("Neo4j not connected")
        
        session = self.driver.session()
        try:
            yield session
        finally:
            session.close()
    
    def initialize_schema(self):
        """Create indexes and constraints for the graph."""
        if not self._connected:
            self.connect()
        
        if not self._connected:
            logger.warning("Cannot initialize schema - Neo4j not connected")
            return
        
        with self.session() as session:
            # Before the per-organization IP constraint: graphs built while IP
            # nodes were keyed by address alone still hold shared nodes.
            self.migrate_shared_ip_nodes(session)
            # Create uniqueness constraints for all node types
            constraints = [
                # Canonical chain: Domain, Subdomain (composite for multi-tenant)
                "CREATE CONSTRAINT domain_org_name IF NOT EXISTS FOR (d:Domain) REQUIRE (d.organization_id, d.name) IS UNIQUE",
                "CREATE CONSTRAINT subdomain_org_name IF NOT EXISTS FOR (s:Subdomain) REQUIRE (s.organization_id, s.name) IS UNIQUE",
                # Core asset nodes
                "CREATE CONSTRAINT asset_id IF NOT EXISTS FOR (a:Asset) REQUIRE a.asset_id IS UNIQUE",
                # IP nodes are per organization: two customers can own the same address.
                "CREATE CONSTRAINT ip_org_address IF NOT EXISTS FOR (i:IP) REQUIRE (i.organization_id, i.address) IS UNIQUE",
                "CREATE CONSTRAINT internet_org IF NOT EXISTS FOR (i:Internet) REQUIRE i.organization_id IS UNIQUE",
                "CREATE CONSTRAINT business_app_pk IF NOT EXISTS FOR (b:BusinessApplication) REQUIRE b.app_pk IS UNIQUE",
                "CREATE CONSTRAINT port_id IF NOT EXISTS FOR (p:Port) REQUIRE p.port_id IS UNIQUE",
                "CREATE CONSTRAINT network_device_key IF NOT EXISTS FOR (d:NetworkDevice) REQUIRE (d.organization_id, d.source, d.device_id) IS UNIQUE",
                "CREATE CONSTRAINT service_name IF NOT EXISTS FOR (s:Service) REQUIRE s.name IS UNIQUE",
                "CREATE CONSTRAINT service_observation_id IF NOT EXISTS FOR (s:ServiceObservation) REQUIRE s.port_id IS UNIQUE",
                "CREATE CONSTRAINT tech_name IF NOT EXISTS FOR (t:Technology) REQUIRE t.name IS UNIQUE",
                "CREATE CONSTRAINT js_resource_id IF NOT EXISTS FOR (j:JSResource) REQUIRE j.script_id IS UNIQUE",
                # Vulnerability nodes
                "CREATE CONSTRAINT vulnerability_id IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.vuln_id IS UNIQUE",
                "CREATE CONSTRAINT cve_id IF NOT EXISTS FOR (c:CVE) REQUIRE c.cve_id IS UNIQUE",
                "CREATE CONSTRAINT cwe_id IF NOT EXISTS FOR (w:CWE) REQUIRE w.cwe_id IS UNIQUE",
                # Web application layer
                "CREATE CONSTRAINT baseurl_id IF NOT EXISTS FOR (b:BaseURL) REQUIRE b.baseurl_id IS UNIQUE",
                "CREATE CONSTRAINT endpoint_id IF NOT EXISTS FOR (e:Endpoint) REQUIRE e.endpoint_id IS UNIQUE",
                "CREATE CONSTRAINT parameter_id IF NOT EXISTS FOR (p:Parameter) REQUIRE p.parameter_id IS UNIQUE",
                # Discovery provenance layer
                "CREATE CONSTRAINT discovery_source_name IF NOT EXISTS FOR (ds:DiscoverySource) REQUIRE ds.name IS UNIQUE",
                "CREATE CONSTRAINT asn_number IF NOT EXISTS FOR (a:ASN) REQUIRE a.asn_number IS UNIQUE",
                "CREATE CONSTRAINT hosting_provider_name IF NOT EXISTS FOR (h:HostingProvider) REQUIRE h.name IS UNIQUE",
                "CREATE CONSTRAINT cert_fingerprint IF NOT EXISTS FOR (c:Certificate) REQUIRE c.fingerprint IS UNIQUE",
            ]
            
            for constraint in constraints:
                try:
                    session.run(constraint)
                except Exception as e:
                    logger.debug(f"Constraint may already exist: {e}")
            
            # Create indexes for common queries
            indexes = [
                # Domain / Subdomain (canonical chain)
                "CREATE INDEX domain_org IF NOT EXISTS FOR (d:Domain) ON (d.organization_id)",
                "CREATE INDEX domain_name IF NOT EXISTS FOR (d:Domain) ON (d.name)",
                "CREATE INDEX subdomain_org IF NOT EXISTS FOR (s:Subdomain) ON (s.organization_id)",
                "CREATE INDEX subdomain_name IF NOT EXISTS FOR (s:Subdomain) ON (s.name)",
                # Asset indexes
                "CREATE INDEX asset_org IF NOT EXISTS FOR (a:Asset) ON (a.organization_id)",
                "CREATE INDEX asset_type IF NOT EXISTS FOR (a:Asset) ON (a.asset_type)",
                "CREATE INDEX asset_value IF NOT EXISTS FOR (a:Asset) ON (a.value)",
                "CREATE INDEX asset_root_domain IF NOT EXISTS FOR (a:Asset) ON (a.root_domain)",
                "CREATE INDEX asset_risk IF NOT EXISTS FOR (a:Asset) ON (a.ars_score)",
                "CREATE INDEX asset_live IF NOT EXISTS FOR (a:Asset) ON (a.is_live)",
                # IP indexes
                "CREATE INDEX ip_org IF NOT EXISTS FOR (i:IP) ON (i.organization_id)",
                # Port indexes
                "CREATE INDEX port_number IF NOT EXISTS FOR (p:Port) ON (p.port)",
                "CREATE INDEX port_risky IF NOT EXISTS FOR (p:Port) ON (p.is_risky)",
                # Vulnerability indexes
                "CREATE INDEX vuln_severity IF NOT EXISTS FOR (v:Vulnerability) ON (v.severity)",
                "CREATE INDEX vuln_status IF NOT EXISTS FOR (v:Vulnerability) ON (v.status)",
                "CREATE INDEX vuln_org IF NOT EXISTS FOR (v:Vulnerability) ON (v.organization_id)",
                # Technology indexes
                "CREATE INDEX tech_categories IF NOT EXISTS FOR (t:Technology) ON (t.categories)",
                # Web application layer
                "CREATE INDEX baseurl_org IF NOT EXISTS FOR (b:BaseURL) ON (b.organization_id)",
                "CREATE INDEX endpoint_org IF NOT EXISTS FOR (e:Endpoint) ON (e.organization_id)",
                "CREATE TEXT INDEX endpoint_path_text IF NOT EXISTS FOR (e:Endpoint) ON (e.path)",
                "CREATE INDEX js_resource_org IF NOT EXISTS FOR (j:JSResource) ON (j.organization_id)",
                "CREATE INDEX js_resource_url IF NOT EXISTS FOR (j:JSResource) ON (j.url)",
                "CREATE TEXT INDEX js_resource_url_text IF NOT EXISTS FOR (j:JSResource) ON (j.url)",
                "CREATE INDEX parameter_org IF NOT EXISTS FOR (p:Parameter) ON (p.organization_id)",
                # Discovery provenance layer
                "CREATE INDEX discovery_source_org IF NOT EXISTS FOR (ds:DiscoverySource) ON (ds.organization_id)",
                "CREATE INDEX asn_org IF NOT EXISTS FOR (a:ASN) ON (a.organization_id)",
                "CREATE INDEX hosting_provider_name_idx IF NOT EXISTS FOR (h:HostingProvider) ON (h.name)",
                "CREATE INDEX cert_org IF NOT EXISTS FOR (c:Certificate) ON (c.organization_id)",
                "CREATE INDEX ip_internet_facing IF NOT EXISTS FOR (i:IP) ON (i.is_internet_facing)",
                "CREATE FULLTEXT INDEX graph_knowledge_text IF NOT EXISTS FOR (n:JSResource|Endpoint|SourceFile|Vulnerability) ON EACH [n.url, n.path, n.title]",
            ]
            
            for index in indexes:
                try:
                    session.run(index)
                except Exception as e:
                    logger.debug(f"Index may already exist: {e}")
        
        logger.info("Neo4j schema initialized with full relationship chain support")
    
    def migrate_shared_ip_nodes(self, session) -> list[int]:
        """Split IP nodes that were shared between organizations.

        IP nodes used to be unique by address alone, so one node could carry
        edges from several customers and ``organization_id`` named whichever
        synced last. This keeps each node for its recorded owner, removes edges
        that belong to another organization (the edge's own organization_id,
        else the other node's), and deletes IP nodes that have no owner. It
        runs only while the legacy ``ip_address`` constraint exists, then drops
        it. Returns the organizations that lost edges; resync each of them
        (``POST /api/v1/graph/sync``) to rebuild those edges on their own nodes.
        """
        legacy = session.run(
            "SHOW CONSTRAINTS YIELD name WHERE name = 'ip_address' RETURN count(*) AS n"
        ).single()["n"]
        if not legacy:
            return []
        session.run("DROP CONSTRAINT ip_address IF EXISTS").consume()
        record = session.run(IP_SPLIT_QUERY, tenant_labels=IP_TENANT_LABELS).single()
        orphan_orgs = session.run(IP_ORPHAN_QUERY, tenant_labels=IP_TENANT_LABELS).single()
        affected = sorted(
            {int(o) for o in (record["orgs"] or []) + (orphan_orgs["orgs"] or []) if o is not None}
        )
        logger.warning(
            "Split shared IP nodes: removed %s cross-organization edges and %s unowned IP nodes. "
            "Resync organizations %s to rebuild their IP edges.",
            record["removed"], orphan_orgs["removed"], affected,
        )
        return affected

    def sync_organization(self, organization_id: int, asset_values: list[str] | None = None):
        """
        Sync all assets from an organization to the graph.
        
        This creates nodes for:
        - Assets (Domain, Subdomain, IP, URL)
        - Vulnerabilities
        - Ports
        - Technologies
        
        And relationships:
        - DISCOVERED_FROM (asset to parent asset)
        - RESOLVES_TO (domain/subdomain to IP)
        - HAS_VULNERABILITY
        - HAS_PORT
        - USES_TECHNOLOGY
        """
        if not self._connected:
            self.connect()
        
        if not self._connected:
            logger.warning("Cannot sync - Neo4j not connected")
            return {"synced": 0, "error": "Neo4j not connected"}

        if organization_id is None:
            logger.warning("Cannot sync - no organization specified")
            return {"synced": 0, "error": "Select an organization to sync. Sync runs for one organization at a time."}
        
        db = SessionLocal()
        try:
            # Get all assets with related data so sync has ports, tech, vulns, endpoints
            query = db.query(Asset).options(
                selectinload(Asset.port_services),
                selectinload(Asset.technologies),
                selectinload(Asset.vulnerabilities),
            ).filter(
                Asset.organization_id == organization_id
            )
            if asset_values is not None:
                query = query.filter(Asset.value.in_(asset_values))
            synced = 0
            last_asset_id = 0
            
            with self.session() as session:
                connectivity = ConnectivitySync(session, organization_id)
                # Business layer: application nodes first, SUPPORTS edges per page
                business_ok = True
                try:
                    sync_app_nodes(session, db, organization_id)
                except Exception as exc:  # noqa: BLE001 — never fail the inventory sync
                    business_ok = False
                    logger.warning(f"Business application sync error for org {organization_id}: {exc}")
                while True:
                    # Eager-load relationships for a bounded page. Loading the
                    # whole organization retains every ORM object in memory for
                    # the duration of a large graph sync.
                    assets = (
                        query.filter(Asset.id > last_asset_id)
                        .order_by(Asset.id)
                        .limit(GRAPH_SYNC_BATCH_SIZE)
                        .all()
                    )
                    if not assets:
                        break
                    for asset in assets:
                        self._sync_asset(session, asset, organization_id)
                        synced += 1
                    # Reachability layer for this page: Internet → IP → (F5) → Asset
                    try:
                        connectivity.add_assets(assets)
                    except Exception as exc:  # noqa: BLE001 — never fail the inventory sync
                        logger.warning(f"Connectivity sync error for org {organization_id}: {exc}")
                    if business_ok:
                        try:
                            sync_asset_links(session, organization_id, assets)
                        except Exception as exc:  # noqa: BLE001
                            logger.warning(f"Business link sync error for org {organization_id}: {exc}")
                    last_asset_id = assets[-1].id
                    db.expunge_all()
                    del assets
                # RedAmon-style: logical links between subdomains on same IP
                if asset_values is None:
                    self._create_same_ip_links(session, organization_id)
                # Organization-wide reachability inputs, then prune on a full sync
                try:
                    connectivity.finish(
                        wiz_endpoints=load_wiz_endpoints(db, organization_id),
                        path_steps=load_exposure_path_steps(db, organization_id),
                        runtime_edges=load_runtime_edges(db, organization_id),
                        full=asset_values is None,
                    )
                except Exception as exc:  # noqa: BLE001 — never fail the inventory sync
                    logger.warning(f"Connectivity sync error for org {organization_id}: {exc}")
            
            logger.info(f"Synced {synced} assets for organization {organization_id}")
            return {"synced": synced, "error": None}
        
        except Exception as e:
            logger.error(f"Sync error: {e}")
            return {"synced": 0, "error": str(e)}
        finally:
            db.close()
    
    def _sync_asset(self, session, asset: Asset, org_id: int):
        """
        Sync a single asset and all its relationships to the graph.
        
        Creates the full relationship chain:
        Domain → Subdomain → IP → Port → Service → Technology → Vulnerability → CVE
        """
        # Asset is an inventory identity. Domain, Subdomain and IP below are
        # canonical topology identities with their own uniqueness constraints.
        # Remove legacy subtype labels before updating a previously synced
        # Asset so a duplicate inventory row cannot violate those constraints.
        session.run("""
            MERGE (a:Asset {asset_id: $id})
            REMOVE a:Domain:Subdomain:IP:URL:Certificate
            SET a.value = $value,
                a.name = $name,
                a.asset_type = $type,
                a.organization_id = $org_id,
                a.root_domain = $root_domain,
                a.is_active = $is_active,
                a.is_live = $is_live,
                a.first_seen = $first_seen,
                a.ars_score = $ars_score,
                a.acs_score = $acs_score,
                a.risk_score = $risk_score,
                a.criticality = $criticality,
                a.device_class = $device_class,
                a.device_subclass = $device_subclass,
                a.operating_system = $operating_system,
                a.hosting_type = $hosting_type,
                a.hosting_provider = $hosting_provider,
                a.country = $country,
                a.region = $region,
                a.in_scope = $in_scope,
                a.http_status = $http_status,
                a.has_login_portal = $has_login_portal
        """, {
            "id": asset.id,
            "value": asset.value,
            "name": asset.name,
            "type": asset.asset_type.value if asset.asset_type else None,
            "org_id": org_id,
            "root_domain": asset.root_domain,
            "is_active": getattr(asset, "status", None) not in (AssetStatus.INACTIVE, AssetStatus.ARCHIVED),
            "is_live": getattr(asset, 'is_live', False),
            "first_seen": asset.first_seen.isoformat() if asset.first_seen else None,
            "ars_score": getattr(asset, 'ars_score', None),
            "acs_score": getattr(asset, 'acs_score', None),
            "risk_score": getattr(asset, 'risk_score', 0),
            "criticality": getattr(asset, 'criticality', 'medium'),
            "device_class": getattr(asset, 'device_class', None),
            "device_subclass": getattr(asset, 'device_subclass', None),
            "operating_system": getattr(asset, 'operating_system', None),
            "hosting_type": getattr(asset, 'hosting_type', None),
            "hosting_provider": getattr(asset, 'hosting_provider', None),
            "country": getattr(asset, 'country', None),
            "region": getattr(asset, 'region', None),
            "in_scope": getattr(asset, 'in_scope', True),
            "http_status": getattr(asset, 'http_status', None),
            "has_login_portal": getattr(asset, 'has_login_portal', False),
        })
        
        # ===== 1. CANONICAL CHAIN: Domain → Subdomain =====
        root_domain = getattr(asset, 'root_domain', None) or (
            asset.value if asset.asset_type == AssetType.DOMAIN else None
        )
        if asset.asset_type == AssetType.SUBDOMAIN and not root_domain:
            root_domain = asset.value  # use self as root if not set
        subdomain_name = (
            asset.value if asset.asset_type in (AssetType.DOMAIN, AssetType.SUBDOMAIN)
            else (getattr(asset, 'root_domain', None) or asset.value)
        )
        if root_domain and subdomain_name:
            session.run("""
                MATCH (a:Asset {asset_id: $asset_id, organization_id: $org_id})
                MERGE (d:Domain {organization_id: $org_id, name: $root_domain})
                SET d.discovered_at = coalesce(d.discovered_at, datetime($first_seen))
                MERGE (s:Subdomain {organization_id: $org_id, name: $subdomain_name})
                SET s.status = $status
                MERGE (d)-[:HAS_SUBDOMAIN]->(s)
                FOREACH (_ IN CASE WHEN $asset_type = 'DOMAIN' THEN [1] ELSE [] END |
                    MERGE (a)-[:REPRESENTS]->(d))
                FOREACH (_ IN CASE WHEN $asset_type = 'SUBDOMAIN' THEN [1] ELSE [] END |
                    MERGE (a)-[:REPRESENTS]->(s))
            """, {
                "asset_id": asset.id,
                "org_id": org_id,
                "root_domain": root_domain,
                "subdomain_name": subdomain_name,
                "asset_type": asset.asset_type.value if asset.asset_type else None,
                "first_seen": asset.first_seen.isoformat() if asset.first_seen else None,
                "status": (asset.status.value if asset.status else "discovered"),
            })

        # ===== 1b. PARENT RELATIONSHIP (Asset hierarchy, for compatibility) =====
        if asset.parent_id:
            session.run("""
                MATCH (child:Asset {asset_id: $child_id})
                MATCH (parent:Asset {asset_id: $parent_id})
                MERGE (parent)-[:HAS_CHILD]->(child)
                MERGE (child)-[:BELONGS_TO]->(parent)
            """, {
                "child_id": asset.id,
                "parent_id": asset.parent_id,
            })

        # ===== 2. IP RESOLUTION: Subdomain RESOLVES_TO IP, Asset RESOLVES_TO IP =====
        ip_addresses = getattr(asset, 'ip_addresses', None) or []
        if not ip_addresses and getattr(asset, 'ip_address', None):
            ip_addresses = [asset.ip_address]
        # IP_ADDRESS assets often store the IP only in `value`
        if (
            not ip_addresses
            and asset.asset_type == AssetType.IP_ADDRESS
            and isinstance(asset.value, str)
            and asset.value.strip()
        ):
            ip_addresses = [asset.value.strip()]
        for ip in ip_addresses:
            if ip:
                ip_type = "ipv6" if ":" in ip else "ipv4"
                is_cdn = bool(getattr(asset, 'hosting_type', None) in ("cdn", "cloud") or getattr(asset, 'hosting_provider', None))
                session.run("""
                    MATCH (a:Asset {asset_id: $asset_id})
                    MERGE (ip:IP {organization_id: $org_id, address: $ip_address})
                    SET ip.type = $ip_type,
                        ip.is_cdn = $is_cdn
                    MERGE (a)-[:RESOLVES_TO]->(ip)
                """, {
                    "asset_id": asset.id,
                    "ip_address": ip,
                    "org_id": org_id,
                    "ip_type": ip_type,
                    "is_cdn": is_cdn,
                })
                if root_domain and subdomain_name:
                    session.run("""
                        MERGE (s:Subdomain {organization_id: $org_id, name: $subdomain_name})
                        MERGE (ip:IP {organization_id: $org_id, address: $ip_address})
                        MERGE (s)-[:RESOLVES_TO]->(ip)
                    """, {
                        "org_id": org_id,
                        "subdomain_name": subdomain_name,
                        "ip_address": ip,
                    })
        
        # ===== 3. PORT/SERVICE: IP HAS_PORT Port, Port RUNS_SERVICE Service =====
        port_services = getattr(asset, 'port_services', None) or []
        for ps in port_services:
            port_num = ps.port
            protocol = ps.protocol.value if ps.protocol else 'tcp'
            state = ps.state.value if ps.state else 'open'
            service_name = ps.service_name or 'unknown'
            ip_for_port = ps.scanned_ip or (ip_addresses[0] if ip_addresses else None)

            session.run("""
                MATCH (a:Asset {asset_id: $asset_id})
                MERGE (p:Port {port_id: $port_id})
                SET p.port = $port,
                    p.protocol = $protocol,
                    p.state = $state,
                    p.is_risky = $is_risky,
                    p.scanned_ip = $scanned_ip,
                    p.organization_id = $org_id
                MERGE (a)-[:HAS_PORT]->(p)
            """, {
                "asset_id": asset.id,
                "port_id": ps.id,
                "port": port_num,
                "protocol": protocol,
                "state": state,
                "is_risky": ps.is_risky,
                "scanned_ip": ps.scanned_ip,
                "org_id": org_id,
            })

            if ip_for_port:
                session.run("""
                    MATCH (ip:IP {organization_id: $org_id, address: $ip_address})
                    MATCH (p:Port {port_id: $port_id})
                    MERGE (ip)-[:HAS_PORT]->(p)
                """, {"ip_address": ip_for_port, "port_id": ps.id, "org_id": org_id})

            session.run("""
                MATCH (p:Port {port_id: $port_id})
                MERGE (s:Service {name: $service_name})
                REMOVE s.version, s.banner, s.product, s.cpe
                MERGE (o:ServiceObservation {port_id: $port_id})
                SET o.organization_id = $org_id,
                    o.version = $version,
                    o.banner = $banner,
                    o.product = $product,
                    o.cpe = $cpe
                MERGE (p)-[:HAS_SERVICE_OBSERVATION]->(o)
                MERGE (o)-[:IDENTIFIES]->(s)
                MERGE (p)-[:RUNS_SERVICE]->(s)
            """, {
                "port_id": ps.id,
                "org_id": org_id,
                "service_name": service_name,
                "version": ps.service_version,
                "banner": ps.banner,
                "product": ps.service_product,
                "cpe": ps.cpe,
            })
        
        # ===== 4. TECHNOLOGY: Asset USES_TECHNOLOGY, Service USES_TECHNOLOGY =====
        technologies = getattr(asset, 'technologies', None) or []
        for tech in technologies:
            categories = tech.categories if tech.categories else []
            category_str = ', '.join(categories) if categories else None
            session.run("""
                MATCH (a:Asset {asset_id: $asset_id})
                MERGE (t:Technology {name: $name})
                SET t.slug = $slug,
                    t.version = $version,
                    t.category = $category,
                    t.categories = $categories,
                    t.cpe = $cpe,
                    t.website = $website
                MERGE (a)-[:USES_TECHNOLOGY]->(t)
            """, {
                "asset_id": asset.id,
                "name": tech.name,
                "slug": tech.slug,
                "version": getattr(tech, 'version', None),
                "category": categories[0] if categories else None,
                "categories": category_str,
                "cpe": tech.cpe,
                "website": tech.website,
            })
            session.run("""
                MATCH (a:Asset {asset_id: $asset_id})-[:HAS_PORT]->(p:Port)-[:RUNS_SERVICE]->(s:Service)
                MATCH (t:Technology {name: $name})
                MERGE (s)-[:USES_TECHNOLOGY]->(t)
            """, {"asset_id": asset.id, "name": tech.name})
        
        # ===== 5. VULNERABILITY: Technology HAS_VULNERABILITY, REFERENCES CVE, MAPS_TO MITRE =====
        vulnerabilities = getattr(asset, 'vulnerabilities', None) or []
        for vuln in vulnerabilities:
            desc = (vuln.description or getattr(vuln, 'evidence', None) or vuln.title or "")[:2000]
            session.run("""
                MATCH (a:Asset {asset_id: $asset_id})
                MERGE (v:Vulnerability {vuln_id: $vuln_id})
                SET v.id = $vuln_id,
                    v.title = $title,
                    v.severity = $severity,
                    v.description = $description,
                    v.cvss_score = $cvss,
                    v.status = $status,
                    v.template_id = $template_id,
                    v.detected_by = $detected_by,
                    v.organization_id = $org_id
                MERGE (a)-[:HAS_VULNERABILITY]->(v)
            """, {
                "asset_id": asset.id,
                "vuln_id": vuln.id,
                "title": vuln.title,
                "severity": vuln.severity.value if vuln.severity else None,
                "description": desc,
                "cvss": vuln.cvss_score,
                "status": vuln.status.value if vuln.status else None,
                "template_id": vuln.template_id,
                "detected_by": vuln.detected_by,
                "org_id": org_id,
            })
            if technologies:
                session.run("""
                    MATCH (a:Asset {asset_id: $asset_id})-[:USES_TECHNOLOGY]->(t:Technology)
                    MATCH (v:Vulnerability {vuln_id: $vuln_id})
                    MERGE (t)-[:HAS_VULNERABILITY]->(v)
                """, {"asset_id": asset.id, "vuln_id": vuln.id})
            if vuln.cve_id:
                session.run("""
                    MATCH (v:Vulnerability {vuln_id: $vuln_id})
                    MERGE (cve:CVE {cve_id: $cve_id})
                    SET cve.cvss_score = $cvss,
                        cve.cwe_id = $cwe_id
                    MERGE (v)-[:REFERENCES]->(cve)
                """, {
                    "vuln_id": vuln.id,
                    "cve_id": vuln.cve_id,
                    "cvss": vuln.cvss_score,
                    "cwe_id": vuln.cwe_id,
                })
            if vuln.cwe_id:
                session.run("""
                    MATCH (v:Vulnerability {vuln_id: $vuln_id})
                    MERGE (cwe:CWE {cwe_id: $cwe_id})
                    MERGE (v)-[:MAPS_TO]->(cwe)
                """, {"vuln_id": vuln.id, "cwe_id": vuln.cwe_id})
                if vuln.cve_id:
                    session.run("""
                        MATCH (cve:CVE {cve_id: $cve_id})
                        MATCH (cwe:CWE {cwe_id: $cwe_id})
                        MERGE (cve)-[:EXPLOITS_WEAKNESS]->(cwe)
                    """, {"cve_id": vuln.cve_id, "cwe_id": vuln.cwe_id})
            
            # ===== 7b. FOUND_AT: link vulnerability to Endpoint when url/path known (web layer) =====
            path_for_endpoint = None
            meta = getattr(vuln, 'metadata_', None) or {}
            if isinstance(meta, dict):
                if meta.get('path'):
                    path_for_endpoint = (meta.get('path') or '').strip()
                elif meta.get('url'):
                    path_for_endpoint = urlparse(meta['url']).path or ''
            if not path_for_endpoint and getattr(vuln, 'evidence', None):
                try:
                    path_for_endpoint = urlparse(str(vuln.evidence)).path or ''
                except Exception:
                    pass
            if path_for_endpoint:
                path_for_endpoint = path_for_endpoint.strip()[:2000]
                endpoint_id = "ep_" + hashlib.sha256(f"{org_id}:{asset.id}:{path_for_endpoint}".encode()).hexdigest()[:20]
                session.run("""
                    MATCH (v:Vulnerability {vuln_id: $vuln_id})
                    MATCH (a:Asset {asset_id: $asset_id})-[:HAS_ENDPOINT]->(e:Endpoint {endpoint_id: $endpoint_id})
                    MERGE (v)-[:FOUND_AT]->(e)
                """, {"vuln_id": vuln.id, "asset_id": asset.id, "endpoint_id": endpoint_id})

        # ===== 7c. NETBRAIN: matched network device + configuration prerequisite verdicts =====
        self._sync_netbrain_evidence(session, asset, org_id, vulnerabilities)
        
        # ===== 8. BASEURL (live HTTP endpoint) =====
        live_url = getattr(asset, 'live_url', None) or (asset.value if getattr(asset, 'asset_type', None) and str(getattr(asset.asset_type, 'value', '')) == 'URL' else None)
        if live_url:
            baseurl_id = f"url_{org_id}_{asset.id}"
            http_headers = getattr(asset, 'http_headers', None) or {}
            server = http_headers.get('Server') or http_headers.get('server') if isinstance(http_headers, dict) else None
            session.run("""
                MATCH (a:Asset {asset_id: $asset_id})
                MERGE (b:BaseURL {baseurl_id: $baseurl_id})
                SET b.url = $url,
                    b.status_code = $status_code,
                    b.title = $title,
                    b.server = $server,
                    b.organization_id = $org_id
                MERGE (a)-[:SERVES_URL]->(b)
            """, {
                "asset_id": asset.id,
                "baseurl_id": baseurl_id,
                "url": live_url,
                "status_code": getattr(asset, 'http_status', None),
                "title": getattr(asset, 'http_title', None),
                "server": server,
                "org_id": org_id,
            })
            # Link Service (80/443) to BaseURL when present
            session.run("""
                MATCH (a:Asset {asset_id: $asset_id})-[:HAS_PORT]->(p:Port)
                WHERE p.port IN [80, 443]
                WITH p LIMIT 1
                MATCH (p)-[:RUNS_SERVICE]->(s:Service)
                MATCH (b:BaseURL {baseurl_id: $baseurl_id})
                MERGE (s)-[:SERVES_URL]->(b)
            """, {"asset_id": asset.id, "baseurl_id": baseurl_id})
        
        # ===== 9. ENDPOINTS (discovered paths from Katana, ParamSpider, Wayback) =====
        endpoints = getattr(asset, 'endpoints', None) or []
        for path in endpoints[:500]:  # Cap for sync performance
            if not path or not isinstance(path, str):
                continue
            path_strip = path.strip()
            if not path_strip:
                continue
            endpoint_id = "ep_" + hashlib.sha256(f"{org_id}:{asset.id}:{path_strip}".encode()).hexdigest()[:20]
            session.run("""
                MATCH (a:Asset {asset_id: $asset_id})
                MERGE (e:Endpoint {endpoint_id: $endpoint_id})
                SET e.path = $path,
                    e.source = $source,
                    e.organization_id = $org_id
                MERGE (a)-[:HAS_ENDPOINT]->(e)
            """, {
                "asset_id": asset.id,
                "endpoint_id": endpoint_id,
                "path": path_strip[:2000],
                "source": "aggregated",
                "org_id": org_id,
            })
        
        # ===== 10. PARAMETERS (discovered params from Katana, ParamSpider) =====
        parameters = getattr(asset, 'parameters', None) or []
        for param_name in parameters[:300]:
            if param_name is None:
                continue
            name_str = str(param_name).strip()
            if not name_str:
                continue
            parameter_id = "pm_" + hashlib.sha256(f"{org_id}:{asset.id}:{name_str}".encode()).hexdigest()[:20]
            session.run("""
                MATCH (a:Asset {asset_id: $asset_id})
                MERGE (p:Parameter {parameter_id: $parameter_id})
                SET p.name = $name,
                    p.organization_id = $org_id
                MERGE (a)-[:HAS_PARAMETER]->(p)
            """, {
                "asset_id": asset.id,
                "parameter_id": parameter_id,
                "name": name_str[:500],
                "org_id": org_id,
            })

        self._sync_js_resources(session, asset, org_id)

        # ===== 11. DISCOVERY PROVENANCE: DiscoverySource nodes + DISCOVERED_VIA edges =====
        # Sync the discovery_chain JSON as a graph so we can visualize HOW each asset was found.
        # Each step in the chain becomes a DiscoverySource node linked by DISCOVERED_VIA.
        discovery_chain = getattr(asset, 'discovery_chain', None) or []
        if not discovery_chain and getattr(asset, 'discovery_source', None):
            # Build a minimal single-step chain from the flat field
            discovery_chain = [{"step": 1, "source": asset.discovery_source}]
        for step in discovery_chain[:20]:
            if not isinstance(step, dict):
                continue
            source_name = str(step.get('source') or '').strip()
            if not source_name:
                continue
            step_num = step.get('step', 1)
            found_value = str(step.get('found') or step.get('value') or '').strip()[:500]
            query_value = str(step.get('query') or '').strip()[:500]
            try:
                session.run("""
                    MATCH (a:Asset {asset_id: $asset_id})
                    MERGE (ds:DiscoverySource {name: $source_name})
                    SET ds.organization_id = $org_id,
                        ds.display_name = $display_name
                    MERGE (a)-[r:DISCOVERED_VIA]->(ds)
                    SET r.step = $step,
                        r.found_value = $found_value,
                        r.query = $query_value,
                        r.confidence = $confidence
                """, {
                    "asset_id": asset.id,
                    "source_name": source_name,
                    "org_id": org_id,
                    "display_name": source_name.replace('_', ' ').title(),
                    "step": step_num,
                    "found_value": found_value,
                    "query_value": query_value,
                    "confidence": getattr(asset, 'association_confidence', 100),
                })
            except Exception as e:
                logger.debug(f"Discovery chain sync error for asset {asset.id}: {e}")

        # ===== 12. HOSTING PROVIDER: HostingProvider node + HOSTED_BY edge =====
        hosting_provider = getattr(asset, 'hosting_provider', None)
        if hosting_provider:
            try:
                session.run("""
                    MATCH (a:Asset {asset_id: $asset_id})
                    MERGE (h:HostingProvider {name: $name})
                    SET h.hosting_type = $hosting_type
                    MERGE (a)-[:HOSTED_BY]->(h)
                """, {
                    "asset_id": asset.id,
                    "name": hosting_provider.lower(),
                    "hosting_type": getattr(asset, 'hosting_type', 'unknown'),
                })
                # Also link IPs to the hosting provider
                for ip in ip_addresses:
                    if ip:
                        try:
                            session.run("""
                                MATCH (ip:IP {organization_id: $org_id, address: $ip})
                                MATCH (h:HostingProvider {name: $name})
                                MERGE (ip)-[:HOSTED_BY]->(h)
                            """, {"ip": ip, "name": hosting_provider.lower(), "org_id": org_id})
                        except Exception:
                            pass
            except Exception as e:
                logger.debug(f"HostingProvider sync error for asset {asset.id}: {e}")

        # ===== 13. ASN: ASN node + BELONGS_TO edge from IP nodes =====
        asn_value = getattr(asset, 'asn', None)
        isp_value = getattr(asset, 'isp', None)
        if asn_value and ip_addresses:
            try:
                session.run("""
                    MERGE (asn:ASN {asn_number: $asn_number})
                    SET asn.organization_id = $org_id,
                        asn.isp = $isp,
                        asn.country = $country
                """, {
                    "asn_number": str(asn_value),
                    "org_id": org_id,
                    "isp": isp_value,
                    "country": getattr(asset, 'country', None),
                })
                for ip in ip_addresses:
                    if ip:
                        try:
                            session.run("""
                                MATCH (ip:IP {organization_id: $org_id, address: $ip})
                                MATCH (asn:ASN {asn_number: $asn_number})
                                MERGE (ip)-[:BELONGS_TO_ASN]->(asn)
                            """, {"ip": ip, "asn_number": str(asn_value), "org_id": org_id})
                        except Exception:
                            pass
            except Exception as e:
                logger.debug(f"ASN sync error for asset {asset.id}: {e}")

        # ===== 14. SSL/TLS CERTIFICATE: Certificate node + SIGNED_BY / ALSO_COVERS edges =====
        # Expand SAN (Subject Alternative Names) as discovery relationships — each SAN entry
        # is a subdomain that may not yet be in the asset inventory.
        ssl_info = getattr(asset, 'ssl_info', None) or {}
        if isinstance(ssl_info, dict) and ssl_info:
            common_name = ssl_info.get('common_name') or ssl_info.get('subject', {}).get('CN') if isinstance(ssl_info.get('subject'), dict) else ssl_info.get('common_name')
            fingerprint = ssl_info.get('fingerprint') or ssl_info.get('sha256') or ssl_info.get('sha1')
            expiry = ssl_info.get('not_after') or ssl_info.get('expiry') or ssl_info.get('valid_to')
            issuer = ssl_info.get('issuer') or ''
            if isinstance(issuer, dict):
                issuer = issuer.get('O') or issuer.get('CN') or ''
            sans = ssl_info.get('san') or ssl_info.get('subject_alt_names') or ssl_info.get('dns_names') or []
            if isinstance(sans, str):
                sans = [s.strip() for s in sans.split(',') if s.strip()]

            if fingerprint or common_name:
                cert_id = fingerprint or hashlib.sha256(f"{org_id}:{common_name}".encode()).hexdigest()[:20]
                try:
                    session.run("""
                        MATCH (a:Asset {asset_id: $asset_id})
                        MERGE (cert:Certificate {fingerprint: $cert_id})
                        SET cert.common_name = $common_name,
                            cert.issuer = $issuer,
                            cert.expiry = $expiry,
                            cert.organization_id = $org_id,
                            cert.san_count = $san_count
                        MERGE (a)-[:SIGNED_BY]->(cert)
                    """, {
                        "asset_id": asset.id,
                        "cert_id": cert_id,
                        "common_name": common_name,
                        "issuer": str(issuer)[:255],
                        "expiry": str(expiry)[:50] if expiry else None,
                        "org_id": org_id,
                        "san_count": len(sans),
                    })
                    # Link each SAN to the certificate as ALSO_COVERS
                    for san in sans[:100]:
                        san = san.strip().lstrip('*.').lower()
                        if not san:
                            continue
                        try:
                            session.run("""
                                MATCH (cert:Certificate {fingerprint: $cert_id})
                                MERGE (s:Subdomain {organization_id: $org_id, name: $san_name})
                                MERGE (cert)-[:ALSO_COVERS]->(s)
                            """, {
                                "cert_id": cert_id,
                                "org_id": org_id,
                                "san_name": san[:255],
                            })
                        except Exception:
                            pass
                except Exception as e:
                    logger.debug(f"Certificate sync error for asset {asset.id}: {e}")

        # ===== 15. INTERNET FACING: tag IP nodes with is_internet_facing =====
        # Marks which IPs are publicly reachable — the boundary for internal hop modeling.
        is_public = getattr(asset, 'is_public', True)
        is_live = getattr(asset, 'is_live', False)
        for ip in ip_addresses:
            if ip:
                try:
                    session.run("""
                        MATCH (ip:IP {organization_id: $org_id, address: $ip})
                        SET ip.is_internet_facing = $is_internet_facing,
                            ip.is_live = $is_live
                    """, {
                        "ip": ip,
                        "is_internet_facing": is_public,
                        "is_live": is_live,
                        "org_id": org_id,
                    })
                except Exception:
                    pass

        # ===== 16. F5 REACHABILITY: VIP IP FORWARDS_TO pool-member IP =====
        self._sync_f5_forwards_to(session, asset, org_id, ip_addresses)

    def _sync_js_resources(self, session, asset: Asset, org_id: int) -> None:
        """Link observed JS URLs to the asset, endpoints and finding evidence."""
        value = str(getattr(asset, "value", "") or "")
        base = getattr(asset, "live_url", None) or (
            value if value.startswith(("http://", "https://")) else f"https://{value}/"
        )
        raw_urls = list(getattr(asset, "js_files", None) or [])[:1000]
        vulnerabilities = getattr(asset, "vulnerabilities", None) or []
        for vuln in vulnerabilities:
            meta = getattr(vuln, "metadata_", None) or {}
            if isinstance(meta, dict) and meta.get("source_js"):
                raw_urls.append(meta["source_js"])

        urls = {url for raw in raw_urls if (url := canonical_script_url(raw, base))}
        if not urls:
            return
        rows = [{"id": script_key(org_id, url), "url": url} for url in sorted(urls)]
        session.run("""
            MATCH (a:Asset {asset_id: $asset_id, organization_id: $org_id})
            UNWIND $rows AS row
            MERGE (j:JSResource {script_id: row.id})
            ON CREATE SET j.first_seen = datetime()
            SET j.organization_id = $org_id,
                j.url = row.url,
                j.last_seen = datetime(),
                j.source = 'asset.js_files'
            MERGE (a)-[:LOADS_SCRIPT]->(j)
        """, {"asset_id": asset.id, "org_id": org_id, "rows": rows})

        evidence_rows = []
        for vuln in vulnerabilities:
            meta = getattr(vuln, "metadata_", None) or {}
            if not isinstance(meta, dict):
                continue
            url = canonical_script_url(meta.get("source_js"), base)
            if url:
                evidence_rows.append({
                    "script_id": script_key(org_id, url),
                    "vuln_id": vuln.id,
                    "path": str(meta.get("url") or "")[:2000],
                    "method": str(meta.get("method") or "GET")[:16],
                })
        if evidence_rows:
            session.run("""
                MATCH (a:Asset {asset_id: $asset_id, organization_id: $org_id})
                UNWIND $rows AS row
                MATCH (a)-[:LOADS_SCRIPT]->(j:JSResource {script_id: row.script_id})
                MATCH (a)-[:HAS_VULNERABILITY]->(v:Vulnerability {vuln_id: row.vuln_id})
                MERGE (v)-[:EVIDENCED_BY]->(j)
                WITH a, j, row
                MATCH (a)-[:HAS_ENDPOINT]->(e:Endpoint {path: row.path})
                MERGE (j)-[r:REFERENCES_ENDPOINT {method: row.method}]->(e)
                SET r.source = 'jsluice'
            """, {"asset_id": asset.id, "org_id": org_id, "rows": evidence_rows})

    def sync_jsluice_paths(
        self, organization_id: int, paths: list, script_hashes: dict | None = None
    ) -> int:
        """Attach every extracted path to the JS file that supplied it."""
        rows = []
        for path in paths[:1000]:
            url = canonical_script_url(getattr(path, "source_js", None))
            raw_path = getattr(path, "url", None)
            if not url or not isinstance(raw_path, str) or not raw_path.strip():
                continue
            rows.append({
                "script_id": script_key(organization_id, url),
                "path": raw_path[:500],
                "method": str(getattr(path, "method", None) or "GET")[:16],
                "call_type": str(getattr(path, "url_type", None) or "")[:100],
            })
        hash_rows = []
        for raw_url, content_hash in (script_hashes or {}).items():
            url = canonical_script_url(raw_url)
            if url and re.fullmatch(r"[0-9a-f]{64}", str(content_hash)):
                hash_rows.append({"script_id": script_key(organization_id, url),
                                  "sha256": content_hash})
        if not rows and not hash_rows:
            return 0
        with self.session() as session:
            if hash_rows:
                session.run("""
                    UNWIND $rows AS row
                    MATCH (j:JSResource {script_id: row.script_id, organization_id: $org_id})
                    SET j.content_sha256 = row.sha256, j.last_analyzed = datetime()
                """, {"org_id": organization_id, "rows": hash_rows})
            if rows:
                session.run("""
                    UNWIND $rows AS row
                    MATCH (j:JSResource {script_id: row.script_id, organization_id: $org_id})
                    MATCH (a:Asset {organization_id: $org_id})-[:LOADS_SCRIPT]->(j)
                    MATCH (a)-[:HAS_ENDPOINT]->(e:Endpoint {path: row.path})
                    MERGE (j)-[r:REFERENCES_ENDPOINT {method: row.method}]->(e)
                    SET r.source = 'jsluice', r.call_type = row.call_type,
                        r.last_seen = datetime()
                """, {"org_id": organization_id, "rows": rows})
        return len(rows)

    def _sync_f5_forwards_to(self, session, asset: Asset, org_id: int, ip_addresses: list) -> None:
        """Create FORWARDS_TO edges from F5 VIP metadata or member reachable-via fields."""
        meta = getattr(asset, "metadata_", None) or {}
        if not isinstance(meta, dict):
            return

        try:
            # VIP side: metadata.f5_pool_members → edges from this VIP to each member
            members = meta.get("f5_pool_members")
            vip_ip = None
            if isinstance(members, list) and members:
                vip_ip = (
                    (ip_addresses[0] if ip_addresses else None)
                    or meta.get("f5_destination")
                    or (asset.value if asset.asset_type == AssetType.IP_ADDRESS else None)
                )
                if isinstance(vip_ip, str) and ":" in vip_ip and vip_ip.count(":") == 1 and "." in vip_ip:
                    # destination may still include :port
                    vip_ip = vip_ip.split(":", 1)[0]
                if vip_ip:
                    pool = meta.get("f5_pool")
                    virtual = meta.get("f5_virtual_name")
                    for member in members:
                        if not isinstance(member, dict):
                            continue
                        member_ip = member.get("ip")
                        if not member_ip or member_ip == vip_ip:
                            continue
                        session.run("""
                            MERGE (vip:IP {organization_id: $org_id, address: $vip_ip})
                            MERGE (member:IP {organization_id: $org_id, address: $member_ip})
                            SET member.is_internet_facing = coalesce(member.is_internet_facing, false)
                            MERGE (vip)-[r:FORWARDS_TO]->(member)
                            SET r.source = 'f5',
                                r.hop = 'load_balancer',
                                r.evidence = 'reported',
                                r.last_seen = toString(datetime()),
                                r.pool = $pool,
                                r.virtual = $virtual,
                                r.port = $port,
                                r.organization_id = $org_id
                        """, {
                            "vip_ip": vip_ip,
                            "member_ip": member_ip,
                            "org_id": org_id,
                            "pool": pool,
                            "virtual": virtual,
                            "port": member.get("port"),
                        })

            # Member side: ensure edge exists from f5_reachable_via_vip / vips
            via_list = []
            if isinstance(meta.get("f5_reachable_via_vips"), list):
                via_list.extend([v for v in meta["f5_reachable_via_vips"] if isinstance(v, str)])
            via_one = meta.get("f5_reachable_via_vip")
            if isinstance(via_one, str) and via_one not in via_list:
                via_list.append(via_one)
            member_ip = (
                (ip_addresses[0] if ip_addresses else None)
                or (asset.value if asset.asset_type == AssetType.IP_ADDRESS else None)
            )
            if member_ip and via_list:
                for vip in via_list:
                    if not vip or vip == member_ip:
                        continue
                    session.run("""
                        MERGE (vip:IP {organization_id: $org_id, address: $vip_ip})
                        SET vip.is_internet_facing = coalesce(vip.is_internet_facing, true)
                        MERGE (member:IP {organization_id: $org_id, address: $member_ip})
                        SET member.is_internet_facing = coalesce(member.is_internet_facing, false)
                        MERGE (vip)-[r:FORWARDS_TO]->(member)
                        SET r.source = 'f5',
                            r.hop = 'load_balancer',
                            r.evidence = 'reported',
                            r.last_seen = toString(datetime()),
                            r.pool = $pool,
                            r.virtual = $virtual,
                            r.port = $port,
                            r.organization_id = $org_id
                    """, {
                        "vip_ip": vip,
                        "member_ip": member_ip,
                        "org_id": org_id,
                        "pool": meta.get("f5_pool"),
                        "virtual": meta.get("f5_virtual_name"),
                        "port": meta.get("f5_member_port"),
                    })
        except Exception as e:
            logger.debug(f"F5 FORWARDS_TO sync error for asset {getattr(asset, 'id', None)}: {e}")
    
    def _sync_netbrain_evidence(self, session, asset: Asset, org_id: int, vulnerabilities: list) -> None:
        """Project NetBrain assessments stored on findings into the graph.

        Source of truth is ``vulnerability.metadata_["netbrain_exposure"]``,
        written by ``netbrain_service.apply_assessment``. For each finding with a
        matched device this writes:

            (NetworkDevice {source: 'netbrain'})-[:MANAGED_AT]->(IP)
            (Asset)-[:IDENTIFIED_AS {source: 'netbrain', basis}]->(NetworkDevice)
            (Vulnerability)-[:PREREQUISITE_EVIDENCE {source: 'netbrain', verdict, ...}]->(NetworkDevice)

        A verdict is NetBrain's assertion about a stored configuration, so its
        evidence level is ``reported``. Earlier NetBrain edges of this asset and
        its findings are replaced, so a device that no longer matches, or a
        finding whose assessment lost its device, does not keep a stale edge.
        """
        rows = []
        for vuln in vulnerabilities:
            meta = getattr(vuln, "metadata_", None) or {}
            nb = meta.get("netbrain_exposure") if isinstance(meta, dict) else None
            if not isinstance(nb, dict):
                continue
            device_id = nb.get("device_id") or nb.get("device_hostname")
            row = {
                "vuln_id": vuln.id,
                "device_id": str(device_id) if device_id else None,
                "hostname": nb.get("device_hostname"),
                "management_ip": nb.get("device_management_ip"),
                "integration_id": nb.get("integration_id"),
                "basis": nb.get("asset_match_basis"),
                "props": {
                    "source": "netbrain",
                    "evidence": "reported",
                    "organization_id": org_id,
                    "verdict": nb.get("verdict") or "unknown",
                    "reason": nb.get("reason"),
                    "analysis": nb.get("analysis"),
                    "exploitable_transports": nb.get("exploitable_transports"),
                    "configuration_time": nb.get("configuration_time"),
                    "configuration_age_hours": nb.get("configuration_age_hours"),
                    "configuration_sha256": nb.get("configuration_sha256"),
                    "evaluated_at": nb.get("evaluated_at"),
                    "status_action": nb.get("status_action"),
                },
            }
            row["props"] = {
                k: v for k, v in row["props"].items()
                if v is not None and not isinstance(v, dict)
                and not (isinstance(v, list) and not all(isinstance(x, str) for x in v))
            }
            rows.append(row)
        try:
            session.run("""
                MATCH (a:Asset {asset_id: $asset_id})-[r:IDENTIFIED_AS {source: 'netbrain'}]->(:NetworkDevice)
                DELETE r
            """, {"asset_id": asset.id}).consume()
            session.run("""
                UNWIND $vuln_ids AS vuln_id
                MATCH (:Vulnerability {vuln_id: vuln_id})-[r:PREREQUISITE_EVIDENCE {source: 'netbrain'}]->()
                DELETE r
            """, {"vuln_ids": [v.id for v in vulnerabilities]}).consume()
            matched = [row for row in rows if row["device_id"]]
            if not matched:
                return
            session.run("""
                MATCH (a:Asset {asset_id: $asset_id})
                UNWIND $rows AS row
                MERGE (d:NetworkDevice {organization_id: $org_id, source: 'netbrain', device_id: row.device_id})
                SET d.hostname = coalesce(row.hostname, d.hostname),
                    d.name = coalesce(row.hostname, d.name, row.device_id),
                    d.management_ip = coalesce(row.management_ip, d.management_ip),
                    d.integration_id = coalesce(row.integration_id, d.integration_id),
                    d.last_seen = toString(datetime())
                MERGE (a)-[i:IDENTIFIED_AS {source: 'netbrain'}]->(d)
                SET i.basis = row.basis, i.organization_id = $org_id
                WITH d, row
                MATCH (v:Vulnerability {vuln_id: row.vuln_id})
                MERGE (v)-[e:PREREQUISITE_EVIDENCE {source: 'netbrain'}]->(d)
                SET e += row.props
                WITH d, row
                WHERE row.management_ip IS NOT NULL
                MERGE (ip:IP {organization_id: $org_id, address: row.management_ip})
                MERGE (d)-[:MANAGED_AT]->(ip)
            """, {"asset_id": asset.id, "org_id": org_id, "rows": matched}).consume()
        except Exception as e:
            logger.debug(f"NetBrain evidence sync error for asset {getattr(asset, 'id', None)}: {e}")

    def _create_same_ip_links(self, session, org_id: int):
        """
        Create SAME_IP_AS relationships between Subdomains that resolve to the same IP.
        Enables queries like "what other subdomains share this IP?" (RedAmon-style graph robustness).
        """
        try:
            session.run("""
                MATCH (s1:Subdomain {organization_id: $org_id})-[:RESOLVES_TO]->(ip:IP)
                MATCH (s2:Subdomain {organization_id: $org_id})-[:RESOLVES_TO]->(ip)
                WHERE s1.name < s2.name
                MERGE (s1)-[:SAME_IP_AS]->(s2)
                MERGE (s2)-[:SAME_IP_AS]->(s1)
            """, {"org_id": org_id})
        except Exception as e:
            logger.debug(f"SAME_IP_AS links: {e}")

    def query(self, cypher: str, params: Dict[str, Any] = None) -> List[Dict]:
        """
        Execute a Cypher query and return results.
        
        Args:
            cypher: Cypher query string
            params: Query parameters
        
        Returns:
            List of result records as dictionaries
        """
        if not self._connected:
            self.connect()
        
        if not self._connected:
            return []
        
        with self.session() as session:
            result = session.run(cypher, params or {})
            return [record.data() for record in result]

    def query_records(self, cypher: str, params: Dict[str, Any] = None) -> List[Dict]:
        """Like ``query`` but keeps driver objects (Node, Relationship, Path)
        intact instead of flattening them with ``record.data()``."""
        if not self._connected:
            self.connect()

        if not self._connected:
            return []

        with self.session() as session:
            result = session.run(cypher, params or {})
            return [dict(record.items()) for record in result]

    def lookup_for_agent(
        self, organization_id: int, kind: str, value: str, limit: int = 25
    ) -> List[Dict]:
        """Bounded graph lookups; agent-supplied text is always a parameter."""
        queries = {
            "asset": """
                MATCH (a:Asset {organization_id: $org_id})
                WHERE a.value CONTAINS $value
                RETURN a.asset_id AS asset_id, a.value AS asset,
                       a.asset_type AS type, a.last_seen AS last_seen
                LIMIT $limit
            """,
            "port": """
                MATCH (a:Asset {organization_id: $org_id})-[:HAS_PORT]->(p:Port {port: $port})
                OPTIONAL MATCH (p)-[:RUNS_SERVICE]->(s:Service)
                OPTIONAL MATCH (p)-[:HAS_SERVICE_OBSERVATION]->(o:ServiceObservation)
                RETURN a.value AS asset, p.port AS port, p.protocol AS protocol,
                       p.state AS state, s.name AS service, o.version AS version,
                       o.product AS product, a.last_seen AS last_seen
                LIMIT $limit
            """,
            "service": """
                MATCH (a:Asset {organization_id: $org_id})-[:HAS_PORT]->(p:Port)-[:RUNS_SERVICE]->(s:Service)
                WHERE s.name CONTAINS $value
                OPTIONAL MATCH (p)-[:HAS_SERVICE_OBSERVATION]->(o:ServiceObservation)
                RETURN a.value AS asset, p.port AS port, p.protocol AS protocol,
                       s.name AS service, o.version AS version, o.product AS product,
                       a.last_seen AS last_seen
                LIMIT $limit
            """,
            "technology": """
                MATCH (a:Asset {organization_id: $org_id})-[:USES_TECHNOLOGY]->(t:Technology)
                WHERE t.name CONTAINS $value
                RETURN a.value AS asset, t.name AS technology, t.cpe AS cpe,
                       a.last_seen AS last_seen
                LIMIT $limit
            """,
            "endpoint": """
                MATCH (a:Asset {organization_id: $org_id})-[:HAS_ENDPOINT]->(e:Endpoint)
                WHERE e.path CONTAINS $value
                WITH a, e LIMIT $limit
                OPTIONAL MATCH (j:JSResource)-[:REFERENCES_ENDPOINT]->(e)
                RETURN a.value AS asset, e.path AS path, e.source AS source,
                       collect(DISTINCT j.url)[..5] AS scripts, a.last_seen AS last_seen
            """,
            "script": """
                MATCH (a:Asset {organization_id: $org_id})-[:LOADS_SCRIPT]->(j:JSResource)
                WHERE j.url CONTAINS $value
                WITH a, j LIMIT $limit
                OPTIONAL MATCH (j)-[:REFERENCES_ENDPOINT]->(e:Endpoint)
                OPTIONAL MATCH (j)-[:MAPS_TO_SOURCE]->(f:SourceFile)
                RETURN a.value AS asset, j.url AS script,
                       j.last_seen AS last_seen, collect(DISTINCT e.path)[..10] AS paths,
                       collect(DISTINCT f.path)[..5] AS source_files
            """,
            "finding": """
                MATCH (a:Asset {organization_id: $org_id})-[:HAS_VULNERABILITY]->(v:Vulnerability)
                WHERE v.title CONTAINS $value
                WITH a, v LIMIT $limit
                OPTIONAL MATCH (v)-[:EVIDENCED_BY]->(j:JSResource)
                WITH a, v, collect(DISTINCT j.url)[..5] AS scripts
                OPTIONAL MATCH (v)-[p:PREREQUISITE_EVIDENCE]->(d:NetworkDevice {organization_id: $org_id})
                RETURN a.value AS asset, v.vuln_id AS finding_id,
                       v.title AS title, v.severity AS severity, scripts,
                       [x IN collect(CASE WHEN d IS NULL THEN NULL ELSE {
                           source: p.source, device: d.name, verdict: p.verdict,
                           evidence: p.evidence, configuration_time: p.configuration_time
                       } END) WHERE x IS NOT NULL] AS prerequisites
            """,
            "memory": """
                MATCH (a:Asset {organization_id: $org_id})<-[:ABOUT_ASSET]-(f:ChainFinding)
                WHERE a.value CONTAINS $value
                RETURN a.value AS asset, f.finding_type AS type,
                       f.severity AS severity, f.description AS finding,
                       f.created_at AS recorded_at
                ORDER BY f.created_at DESC LIMIT $limit
            """,
            "source_file": """
                MATCH (c:SourceCommit {organization_id: $org_id})-[:CONTAINS_FILE]->(f:SourceFile)
                WHERE f.path CONTAINS $value
                WITH c, f ORDER BY c.ingested_at DESC LIMIT $limit
                OPTIONAL MATCH (f)-[:DECLARES]->(s:CodeSymbol)
                OPTIONAL MATCH (f)-[:USES_PACKAGE]->(p:PackageVersion)
                RETURN f.repository AS repository, c.sha AS commit,
                       f.path AS path, f.sha256 AS sha256,
                       collect(DISTINCT s.name)[..20] AS symbols,
                       collect(DISTINCT p.package_key)[..20] AS packages
            """,
            "package": """
                MATCH (f:SourceFile {organization_id: $org_id})-[:USES_PACKAGE]->(p:PackageVersion)
                WHERE p.name CONTAINS $value
                RETURN f.repository AS repository, f.commit AS commit,
                       f.path AS source_file, p.name AS package,
                       p.version AS version
                LIMIT $limit
            """,
            "source_route": """
                MATCH (c:SourceCommit {organization_id: $org_id})-[:CONTAINS_FILE]->(f:SourceFile)-[:IMPLEMENTS_ROUTE]->(r:SourceRoute)
                WHERE r.path CONTAINS $value
                RETURN r.path AS path, r.method AS method, f.path AS source_file,
                       f.repository AS repository, c.sha AS commit
                ORDER BY c.ingested_at DESC LIMIT $limit
            """,
            "search": """
                CALL db.index.fulltext.queryNodes('graph_knowledge_text', $search)
                YIELD node, score
                WHERE node.organization_id = $org_id
                RETURN labels(node) AS types,
                       coalesce(node.url, node.path, node.title) AS matched_text,
                       node.last_seen AS last_seen, node.commit AS commit,
                       score
                LIMIT $limit
            """,
        }
        if kind not in queries:
            raise ValueError(f"Unknown graph lookup kind: {kind}")
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Graph lookup value is required")
        params = {"org_id": organization_id, "value": value.strip()[:500],
                  "limit": max(1, min(int(limit), 50))}
        if kind == "search":
            terms = re.findall(r"[A-Za-z0-9_]+", value)[:8]
            if not terms:
                raise ValueError("Search needs letters or numbers")
            params["search"] = " AND ".join(terms)
        if kind == "port":
            params["port"] = int(value)
            if not 0 < params["port"] <= 65535:
                raise ValueError("Port must be between 1 and 65535")
        return self.query(queries[kind], params)
    
    def get_attack_paths(
        self,
        organization_id: int,
        target_asset_id: Optional[int] = None,
        max_depth: int = 6,
        limit: int = 20,
    ) -> List[Dict]:
        """
        Internet-to-vulnerability paths that follow reachability only.

        Walks CAN_REACH / FORWARDS_TO edges from the organization's Internet
        node to an asset with a vulnerability (critical/high unless a target
        asset is given). DNS, certificate and other "related" edges are not
        traversed, so every hop is a way traffic can actually flow. Each path
        carries per-hop evidence and its weakest evidence level.
        """
        if not self._connected:
            self.connect()

        if not self._connected:
            return []

        depth = max(1, min(int(max_depth or 6), 6))
        cypher = REACHABILITY_PATHS_QUERY.replace("*1..6]", f"*1..{depth}]")
        records = self.query_records(cypher, {
            "org_id": organization_id,
            "target_id": target_asset_id,
            "limit": int(limit),
        })
        paths = []
        for record in records:
            serialized = serialize_reachability_path(record)
            if serialized:
                paths.append(serialized)
        return paths

    def get_asset_relationships(
        self,
        asset_id: int,
        depth: int = 2,
        organization_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Get all relationships for an asset up to a given depth.
        
        Args:
            asset_id: Asset ID to query
            depth: Relationship depth
        
        Returns:
            Dict with nodes and edges for visualization
        """
        if not self._connected:
            self.connect()
        
        if not self._connected:
            return {"nodes": [], "edges": []}
        
        # Scope every path to the center asset's organization. Shared catalog
        # nodes (for example a technology name) may have no organization_id,
        # but traversal must never continue into another tenant's observations.
        safe_depth = max(1, min(int(depth), 5))
        cypher = f"""
            MATCH path = (center:Asset {{asset_id: $asset_id}})-[*0..{safe_depth}]-(connected)
            WHERE center.organization_id IS NOT NULL
              AND ($org_id IS NULL OR center.organization_id = $org_id)
              AND coalesce(center.is_active, true)
              AND all(n IN nodes(path) WHERE
                  (n.organization_id IS NULL OR n.organization_id = center.organization_id)
                  AND (NOT n:Asset OR coalesce(n.is_active, true)))
            RETURN path
            LIMIT 200
        """
        seen_node_ids = set()
        seen_edges = set()
        nodes_out = []
        edges_out = []
        with self.session() as session:
            result = session.run(cypher, {"asset_id": asset_id, "org_id": organization_id})
            for record in result:
                path = record.get("path")
                if path is None:
                    continue
                for node in path.nodes:
                    nid = node.element_id
                    if nid not in seen_node_ids:
                        seen_node_ids.add(nid)
                        nodes_out.append({
                            "id": nid,
                            "labels": list(node.labels),
                            "properties": dict(node),
                        })
                for rel in path.relationships:
                    sid = rel.start_node.element_id
                    tid = rel.end_node.element_id
                    key = (sid, tid, rel.type)
                    if key not in seen_edges:
                        seen_edges.add(key)
                        edges_out.append({"source": sid, "target": tid, "type": rel.type})
        return {"nodes": nodes_out, "edges": edges_out}
    
    def get_discovery_tree(self, asset_id: int, organization_id: int) -> Dict[str, Any]:
        """
        Return the full discovery provenance graph for an asset.

        Traverses DISCOVERED_VIA, HOSTED_BY, BELONGS_TO_ASN, SIGNED_BY, and
        SAME_IP_AS edges to show how the asset was found and what infrastructure
        it shares with other assets.
        """
        if not self._connected:
            self.connect()
        if not self._connected:
            return {"nodes": [], "edges": []}

        cypher = """
            MATCH (a:Asset {asset_id: $asset_id})
            WHERE a.organization_id = $org_id
            OPTIONAL MATCH (a)-[r1:DISCOVERED_VIA]->(ds:DiscoverySource)
            OPTIONAL MATCH (a)-[r2:HOSTED_BY]->(h:HostingProvider)
            OPTIONAL MATCH (a)-[:RESOLVES_TO]->(ip:IP)-[r3:BELONGS_TO_ASN]->(asn:ASN)
            OPTIONAL MATCH (a)-[r4:SIGNED_BY]->(cert:Certificate)-[r5:ALSO_COVERS]->(san:Subdomain)
            OPTIONAL MATCH (a)-[:RESOLVES_TO]->(ip2:IP)-[r6:SAME_IP_AS]-(sibling:Subdomain)
            RETURN a, ds, r1, h, r2, ip, asn, r3, cert, r4, san, r5, ip2, sibling, r6
            LIMIT 200
        """
        seen_node_ids: set = set()
        seen_edges: set = set()
        nodes_out: list = []
        edges_out: list = []

        try:
            with self.session() as session:
                result = session.run(cypher, {"asset_id": asset_id, "org_id": organization_id})
                for record in result:
                    for key in ["a", "ds", "h", "ip", "asn", "cert", "san", "ip2", "sibling"]:
                        node = record.get(key)
                        if node is None:
                            continue
                        nid = getattr(node, "element_id", None) or str(id(node))
                        if nid not in seen_node_ids:
                            seen_node_ids.add(nid)
                            nodes_out.append({
                                "id": nid,
                                "labels": list(getattr(node, "labels", [])),
                                "properties": dict(node),
                            })
                    for rel_key in ["r1", "r2", "r3", "r4", "r5", "r6"]:
                        rel = record.get(rel_key)
                        if rel is None:
                            continue
                        sn = getattr(rel, "start_node", None)
                        en = getattr(rel, "end_node", None)
                        sid = getattr(sn, "element_id", None) or (str(id(sn)) if sn else "")
                        tid = getattr(en, "element_id", None) or (str(id(en)) if en else "")
                        rtype = getattr(rel, "type", None) or ""
                        ekey = (sid, tid, rtype)
                        if ekey not in seen_edges:
                            seen_edges.add(ekey)
                            edges_out.append({"source": sid, "target": tid, "type": rtype})
        except Exception as e:
            logger.error(f"Discovery tree query error: {e}")

        return {"nodes": nodes_out, "edges": edges_out}

    def get_shared_infrastructure(self, ip_address: str, organization_id: int) -> Dict[str, Any]:
        """
        For a given IP, return all assets that share the same IP, ASN, or hosting provider.
        Uses SAME_IP_AS, BELONGS_TO_ASN, and HOSTED_BY to cluster co-hosted assets.
        """
        if not self._connected:
            self.connect()
        if not self._connected:
            return {"nodes": [], "edges": [], "summary": {}}

        cypher = """
            MATCH (ip:IP {organization_id: $org_id, address: $ip_address})
            OPTIONAL MATCH (ip)<-[:RESOLVES_TO]-(direct:Asset {organization_id: $org_id})
            OPTIONAL MATCH (ip)-[:BELONGS_TO_ASN]->(asn:ASN)
            OPTIONAL MATCH (ip2:IP {organization_id: $org_id})-[:BELONGS_TO_ASN]->(asn)
            WHERE ip2 <> ip
            OPTIONAL MATCH (ip2)<-[:RESOLVES_TO]-(asn_sibling:Asset {organization_id: $org_id})
            OPTIONAL MATCH (ip)-[:HOSTED_BY]->(hp:HostingProvider)
            OPTIONAL MATCH (ip3:IP {organization_id: $org_id})-[:HOSTED_BY]->(hp)
            WHERE ip3 <> ip
            OPTIONAL MATCH (ip3)<-[:RESOLVES_TO]-(hp_sibling:Asset {organization_id: $org_id})
            RETURN ip, direct, asn, ip2, asn_sibling, hp, ip3, hp_sibling
            LIMIT 150
        """
        seen_node_ids: set = set()
        seen_edges: set = set()
        nodes_out: list = []
        edges_out: list = []

        try:
            with self.session() as session:
                result = session.run(cypher, {"ip_address": ip_address, "org_id": organization_id})
                for record in result:
                    for key in ["ip", "direct", "asn", "ip2", "asn_sibling", "hp", "ip3", "hp_sibling"]:
                        node = record.get(key)
                        if node is None:
                            continue
                        nid = getattr(node, "element_id", None) or str(id(node))
                        if nid not in seen_node_ids:
                            seen_node_ids.add(nid)
                            nodes_out.append({
                                "id": nid,
                                "labels": list(getattr(node, "labels", [])),
                                "properties": dict(node),
                            })
        except Exception as e:
            logger.error(f"Shared infrastructure query error: {e}")

        summary = {
            "total_nodes": len(nodes_out),
            "direct_assets": len([n for n in nodes_out if "Asset" in n.get("labels", [])]),
        }
        return {"nodes": nodes_out, "edges": edges_out, "summary": summary}

    def get_cert_expansion(self, domain: str, organization_id: int) -> Dict[str, Any]:
        """
        For a given domain, return all subdomains that share a TLS certificate via SAN entries.
        Traverses SIGNED_BY -> Certificate -> ALSO_COVERS.
        """
        if not self._connected:
            self.connect()
        if not self._connected:
            return {"nodes": [], "edges": [], "sans": []}

        cypher = """
            MATCH (a:Asset {organization_id: $org_id})
            WHERE a.value = $domain OR a.name = $domain
            MATCH (a)-[:SIGNED_BY]->(cert:Certificate)-[:ALSO_COVERS]->(san:Subdomain)
            RETURN a, cert, san
            LIMIT 200
        """
        seen_node_ids: set = set()
        seen_edges: set = set()
        nodes_out: list = []
        edges_out: list = []
        sans: list = []

        try:
            with self.session() as session:
                result = session.run(cypher, {"domain": domain, "org_id": organization_id})
                for record in result:
                    for key in ["a", "cert", "san"]:
                        node = record.get(key)
                        if node is None:
                            continue
                        nid = getattr(node, "element_id", None) or str(id(node))
                        if nid not in seen_node_ids:
                            seen_node_ids.add(nid)
                            nodes_out.append({
                                "id": nid,
                                "labels": list(getattr(node, "labels", [])),
                                "properties": dict(node),
                            })
                    san_node = record.get("san")
                    if san_node and dict(san_node).get("name") not in sans:
                        sans.append(dict(san_node).get("name"))
        except Exception as e:
            logger.error(f"Cert expansion query error: {e}")

        return {"nodes": nodes_out, "edges": edges_out, "sans": sans}

    def get_discovery_sources_summary(self, organization_id: int) -> List[Dict]:
        """
        Return asset counts grouped by discovery source for the dashboard.
        Falls back gracefully when DiscoverySource nodes don't exist yet.
        """
        if not self._connected:
            self.connect()
        if not self._connected:
            return []

        cypher = """
            MATCH (a:Asset {organization_id: $org_id})-[r:DISCOVERED_VIA]->(ds:DiscoverySource)
            RETURN ds.name AS source,
                   ds.display_name AS display_name,
                   count(DISTINCT a) AS asset_count
            ORDER BY asset_count DESC
        """
        try:
            return self.query(cypher, {"org_id": organization_id})
        except Exception as e:
            logger.debug(f"Discovery sources summary query error: {e}")
            return []

    def get_vulnerability_impact(
        self,
        vulnerability_id: int,
        organization_id: int
    ) -> Dict[str, Any]:
        """
        Analyze the potential impact of a vulnerability.
        
        Finds all assets that could be affected through relationships.
        
        Args:
            vulnerability_id: Vulnerability ID
            organization_id: Organization ID
        
        Returns:
            Impact analysis with affected assets
        """
        if not self._connected:
            self.connect()
        
        if not self._connected:
            return {"direct": [], "indirect": [], "total_impact": 0}
        
        cypher = """
            MATCH (v:Vulnerability {vuln_id: $vuln_id})<-[:HAS_VULNERABILITY]-(direct:Asset)
            WHERE direct.organization_id = $org_id
            OPTIONAL MATCH (direct)<-[:DISCOVERED_FROM|RESOLVES_TO*1..3]-(indirect:Asset)
            WHERE indirect.organization_id = $org_id
            RETURN 
                collect(DISTINCT {id: direct.asset_id, value: direct.value, type: direct.asset_type}) AS direct_assets,
                collect(DISTINCT {id: indirect.asset_id, value: indirect.value, type: indirect.asset_type}) AS indirect_assets
        """
        
        results = self.query(cypher, {
            "vuln_id": vulnerability_id,
            "org_id": organization_id
        })
        
        if results:
            result = results[0]
            direct = [a for a in result.get("direct_assets", []) if a.get("id")]
            indirect = [a for a in result.get("indirect_assets", []) if a.get("id") and a not in direct]
            
            return {
                "direct": direct,
                "indirect": indirect,
                "total_impact": len(direct) + len(indirect)
            }
        
        return {"direct": [], "indirect": [], "total_impact": 0}


# Global service instance
_graph_service: Optional[GraphService] = None


def get_graph_service() -> GraphService:
    """Get or create the global graph service."""
    global _graph_service
    if _graph_service is None:
        _graph_service = GraphService()
    if not _graph_service._connected and _graph_service.connect():
        _graph_service.initialize_schema()
    return _graph_service


def sync_asset_to_graph(asset_id: int, organization_id: int) -> bool:
    """
    Sync a single asset to the graph database.
    
    This is designed to be called after asset creation/updates
    to keep the graph in sync.
    
    Returns True if sync succeeded, False otherwise.
    """
    try:
        graph = get_graph_service()
        if not graph._connected:
            return False
        
        db = SessionLocal()
        try:
            asset = db.query(Asset).filter(
                Asset.id == asset_id, Asset.organization_id == organization_id
            ).first()
            if not asset:
                return False
            
            with graph.session() as session:
                graph._sync_asset(session, asset, organization_id)
                try:
                    sync_connectivity(session, organization_id, [asset])
                except Exception as exc:  # noqa: BLE001
                    logger.debug(f"Connectivity sync error for asset {asset_id}: {exc}")
                try:
                    sync_app_nodes(session, db, organization_id, [asset.business_app_id])
                    sync_asset_links(session, organization_id, [asset])
                except Exception as exc:  # noqa: BLE001
                    logger.debug(f"Business link sync error for asset {asset_id}: {exc}")
            
            logger.info(f"Synced asset {asset_id} to graph")
            return True
        finally:
            db.close()
    except Exception as e:
        logger.warning(f"Failed to sync asset {asset_id} to graph: {e}")
        return False


def sync_business_layer(organization_id: int, asset_ids: list[int]) -> bool:
    """Refresh business application nodes and the SUPPORTS edges of the given
    assets — run after a ServiceNow sync so attack paths show new tiers
    without waiting for the next full graph sync."""
    try:
        graph = get_graph_service()
        if not graph._connected:
            return False
        db = SessionLocal()
        try:
            with graph.session() as session:
                sync_app_nodes(session, db, organization_id)
                for i in range(0, len(asset_ids), GRAPH_SYNC_BATCH_SIZE):
                    chunk = asset_ids[i : i + GRAPH_SYNC_BATCH_SIZE]
                    assets = db.query(Asset).filter(
                        Asset.organization_id == organization_id, Asset.id.in_(chunk)
                    ).all()
                    sync_asset_links(session, organization_id, assets)
                    db.expunge_all()
            return True
        finally:
            db.close()
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Business layer graph refresh failed for org {organization_id}: {e}")
        return False


def sync_organization_background(
    organization_id: int, asset_values: list[str] | None = None
) -> dict:
    """
    Sync all assets for an organization to the graph.
    
    This is designed to be called from background tasks.
    Returns sync statistics.
    """
    try:
        graph = get_graph_service()
        if not graph._connected:
            return {"synced": 0, "error": "Neo4j not connected"}
        
        return graph.sync_organization(organization_id, asset_values=asset_values)
    except Exception as e:
        logger.error(f"Background graph sync error: {e}")
        return {"synced": 0, "error": str(e)}
