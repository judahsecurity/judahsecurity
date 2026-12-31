"""Asset connectivity layer for the Neo4j graph.

The discovery graph (Domain → Subdomain → IP → Port → Service …) says what is
*related*. This module adds what is *reachable*: directed ``CAN_REACH`` edges
that start at a per-organization ``Internet`` node and walk inward, so an
attack-path query can follow only real reachability instead of any chain of
relationships.

    (Internet)-[:CAN_REACH {hop: 'exposure', port}]->(IP)        open port on a public IP
    (Internet)-[:CAN_REACH {hop: 'exposure', port}]->(Asset)     provider-reported exposure (Wiz, Falcon)
    (IP)-[:FORWARDS_TO]->(IP)                                    F5 VIP → pool member (graph_service)
    (IP)-[:CAN_REACH {hop: 'host'}]->(Asset)                     traffic to this IP lands on this asset
    (Asset)-[:CAN_REACH {hop: <edge_type>}]->(Asset)             provider exposure-path step (ExposurePathStep)
    (Asset)-[:CAN_REACH {hop: 'runtime_connection'}]->(Asset)    runtime agent saw this host connect out

Every edge carries ``organization_id``, ``source``, ``evidence``, ``last_seen``
and ``sync_id``. Evidence levels, strongest first:

    proven    an exploit or validation reproduced it (set by verification, not here)
    observed  Judah saw it directly: our external scan, DNS resolution
    reported  a connected provider asserts it: Wiz, CrowdStrike Falcon, F5 config
    inferred  ambiguous signal, e.g. an ``open|filtered`` port

A path is only as strong as its weakest hop.

CrowdStrike ``external_ip`` is the address a host egresses through (often a
shared NAT), not an inbound path, so it never produces a host edge.
"""

from __future__ import annotations

import ipaddress
import logging
import uuid
from collections.abc import Iterable
from datetime import datetime
from typing import Any

logger = logging.getLogger(__name__)

EVIDENCE_RANK = {"proven": 3, "observed": 2, "reported": 1, "inferred": 0}
REACHABILITY_REL_TYPES = "CAN_REACH|FORWARDS_TO"

PROVIDER_PORT_SOURCES = {"crowdstrike", "falcon", "wiz"}
OPEN_STATES = {"open"}
AMBIGUOUS_STATES = {"open|filtered"}
PROVEN_STATES = {"proven", "validated", "reproduced", "confirmed"}


def weakest_evidence(levels: Iterable[str | None]) -> str:
    """Return the weakest evidence level on a path (unknown counts as inferred)."""
    ranked = [EVIDENCE_RANK.get(level or "inferred", 0) for level in levels]
    if not ranked:
        return "inferred"
    lowest = min(ranked)
    return next(name for name, rank in EVIDENCE_RANK.items() if rank == lowest)


def is_public_ip(value: str | None) -> bool:
    try:
        return ipaddress.ip_address(str(value).strip()).is_global
    except ValueError:
        return False


def _enum_value(value: Any) -> str | None:
    if value is None:
        return None
    return str(getattr(value, "value", value)).lower()


def _iso(value: Any) -> str | None:
    return value.isoformat() if isinstance(value, datetime) else None


def asset_ips(asset: Any) -> list[str]:
    """Same resolution order as GraphService._sync_asset."""
    ips = list(getattr(asset, "ip_addresses", None) or [])
    if not ips and getattr(asset, "ip_address", None):
        ips = [asset.ip_address]
    if not ips and _enum_value(getattr(asset, "asset_type", None)) == "ip_address":
        value = getattr(asset, "value", None)
        if isinstance(value, str) and value.strip():
            ips = [value.strip()]
    return [str(ip).strip() for ip in ips if ip and str(ip).strip()]


def _metadata(asset: Any) -> dict[str, Any]:
    meta = getattr(asset, "metadata_", None)
    return meta if isinstance(meta, dict) else {}


def _crowdstrike_host(asset: Any) -> bool:
    cs = _metadata(asset).get("crowdstrike")
    return isinstance(cs, dict) and isinstance(cs.get("host"), dict)


def _host_source(asset: Any) -> tuple[str, str]:
    """Which source says traffic to the asset's IPs reaches it, and how strongly."""
    meta = _metadata(asset)
    if isinstance(meta.get("wiz"), dict):
        return "wiz", "reported"
    if _crowdstrike_host(asset):
        return "crowdstrike", "reported"
    if _enum_value(getattr(asset, "asset_type", None)) in ("domain", "subdomain"):
        return "dns", "observed"
    return "inventory", "observed"


def _provider_exposure(asset: Any) -> str | None:
    """Provider that flags the asset as internet-exposed, if any."""
    meta = _metadata(asset)
    wiz = meta.get("wiz")
    if isinstance(wiz, dict) and (wiz.get("has_wide_internet_exposure") or wiz.get("has_limited_internet_exposure")):
        return "wiz"
    cs = meta.get("crowdstrike")
    if isinstance(cs, dict):
        for kind in ("host", "external"):
            entry = cs.get(kind)
            if isinstance(entry, dict) and str(entry.get("internet_exposure") or "").lower() == "yes":
                return "crowdstrike"
    return None


def build_connectivity_rows(
    assets: Iterable[Any],
    org_id: int,
    wiz_endpoints: Iterable[Any] = (),
    path_steps: Iterable[Any] = (),
    runtime_edges: Iterable[dict[str, Any]] = (),
) -> dict[str, list[dict[str, Any]]]:
    """Derive reachability edges from inventory records. Pure: no graph access."""
    lateral: dict[str, dict[str, Any]] = {}
    exposure_ip: dict[str, dict[str, Any]] = {}
    exposure_asset: dict[str, dict[str, Any]] = {}
    host: dict[str, dict[str, Any]] = {}

    for asset in assets:
        if _enum_value(getattr(asset, "status", None)) in ("inactive", "archived"):
            continue
        ips = asset_ips(asset)
        source, evidence = _host_source(asset)
        cs_host = _crowdstrike_host(asset)

        # IP → Asset: traffic to this address lands on this asset.
        for ip in ips:
            if cs_host and is_public_ip(ip):
                continue  # Falcon external_ip is egress NAT, not an inbound path
            key = f"{org_id}:host:{ip}:{asset.id}"
            host[key] = {"key": key, "ip": ip, "asset_id": asset.id, "props": {
                "organization_id": org_id, "hop": "host", "source": source,
                "evidence": evidence, "last_seen": _iso(getattr(asset, "last_seen", None)),
            }}

        # Internet → IP: an open port on a public address.
        for ps in getattr(asset, "port_services", None) or []:
            ip = getattr(ps, "scanned_ip", None) or (ips[0] if ips else None)
            if not ip or not is_public_ip(ip):
                continue
            if cs_host:
                continue  # Falcon host ports are not observed from the internet
            state = _enum_value(getattr(ps, "state", None)) or "open"
            verified = (getattr(ps, "verified_state", None) or "").lower()
            if verified in ("closed", "filtered"):
                continue
            if state in OPEN_STATES:
                port_evidence = "observed"
            elif state in AMBIGUOUS_STATES:
                port_evidence = "inferred"
            else:
                continue
            port_source = (getattr(ps, "discovered_by", None) or "judah_scan").lower()
            if port_source in PROVIDER_PORT_SOURCES and port_evidence == "observed":
                port_evidence = "reported"
            protocol = _enum_value(getattr(ps, "protocol", None)) or "tcp"
            key = f"{org_id}:exposure:{ip}:{ps.port}/{protocol}"
            row = {"key": key, "ip": ip, "rank": EVIDENCE_RANK[port_evidence], "props": {
                "organization_id": org_id, "hop": "exposure", "source": port_source,
                "evidence": port_evidence, "port": ps.port, "protocol": protocol,
                "service": getattr(ps, "service_name", None),
                "last_seen": _iso(getattr(ps, "last_seen", None)),
            }}
            current = exposure_ip.get(key)
            if current is None or EVIDENCE_RANK[port_evidence] > EVIDENCE_RANK[current["props"]["evidence"]]:
                exposure_ip[key] = row

        # Internet → Asset: provider says it is exposed but gave no port.
        provider = _provider_exposure(asset)
        if provider:
            key = f"{org_id}:exposure:asset:{asset.id}:{provider}"
            exposure_asset[key] = {"key": key, "asset_id": asset.id, "props": {
                "organization_id": org_id, "hop": "exposure", "source": provider,
                "evidence": "reported", "port": None, "protocol": None,
                "last_seen": _iso(getattr(asset, "last_seen", None)),
            }}

    # Internet → Asset on a specific port: Wiz application endpoints.
    for endpoint in wiz_endpoints:
        if not getattr(endpoint, "asset_id", None) or not getattr(endpoint, "is_active", True):
            continue
        if str(getattr(endpoint, "exposure_level", "") or "").upper() != "HIGH":
            continue
        port = getattr(endpoint, "port", None)
        key = f"{org_id}:exposure:asset:{endpoint.asset_id}:wiz:{port}"
        exposure_asset[key] = {"key": key, "asset_id": endpoint.asset_id, "props": {
            "organization_id": org_id, "hop": "exposure", "source": "wiz",
            "evidence": "reported", "port": port, "protocol": "tcp",
            "endpoint": getattr(endpoint, "name", None),
            "last_seen": None,
        }}

    # Asset → Asset: provider-reported exposure path steps (ExposurePathStep).
    for step in path_steps:
        src, dst = getattr(step, "from_asset_id", None), getattr(step, "to_asset_id", None)
        if not src or not dst or src == dst:
            continue
        proof = str(getattr(step, "proof_state", "") or "").lower()
        path = getattr(step, "path", None)
        source = str(getattr(path, "source", None) or "provider_path")
        edge_type = str(getattr(step, "edge_type", None) or "path_step")
        key = f"{org_id}:lateral:{src}:{dst}:{source}:{edge_type}"
        lateral[key] = {"key": key, "from_asset_id": src, "to_asset_id": dst, "props": {
            "organization_id": org_id, "hop": edge_type, "source": source,
            "evidence": "proven" if proof in PROVEN_STATES else "reported",
            "claim": (getattr(step, "source_claim", None) or "")[:500] or None,
            "last_seen": _iso(getattr(step, "observed_at", None)),
        }}

    # Asset → Asset: outbound connections the runtime agent saw this host make.
    for edge in runtime_edges:
        src, dst = edge.get("from_asset_id"), edge.get("to_asset_id")
        if not src or not dst or src == dst:
            continue
        port = edge.get("port")
        key = f"{org_id}:lateral:{src}:{dst}:runtime_agent:{port}"
        lateral[key] = {"key": key, "from_asset_id": src, "to_asset_id": dst, "props": {
            "organization_id": org_id, "hop": "runtime_connection", "source": "runtime_agent",
            "evidence": "observed", "port": port, "protocol": "tcp",
            "count": edge.get("count"), "last_seen": edge.get("last_seen"),
        }}

    return {
        "lateral": list(lateral.values()),
        "exposure_ip": list(exposure_ip.values()),
        "exposure_asset": list(exposure_asset.values()),
        "host": list(host.values()),
    }


INTERNET_NODE_QUERY = """
MERGE (i:Internet {organization_id: $org_id})
SET i.name = 'Internet', i.value = 'Internet'
"""

EXPOSURE_IP_QUERY = """
MATCH (i:Internet {organization_id: $org_id})
UNWIND $rows AS row
MATCH (ip:IP {organization_id: $org_id, address: row.ip})
MERGE (i)-[r:CAN_REACH {key: row.key}]->(ip)
WITH r, row
WHERE coalesce(r.sync_id, '') <> $sync_id OR row.rank >= coalesce(r.evidence_rank, -1)
SET r += row.props, r.evidence_rank = row.rank, r.sync_id = $sync_id
RETURN count(r) AS written
"""

EXPOSURE_ASSET_QUERY = """
MATCH (i:Internet {organization_id: $org_id})
UNWIND $rows AS row
MATCH (a:Asset {asset_id: row.asset_id, organization_id: $org_id})
MERGE (i)-[r:CAN_REACH {key: row.key}]->(a)
SET r += row.props, r.sync_id = $sync_id
RETURN count(r) AS written
"""

HOST_QUERY = """
UNWIND $rows AS row
MATCH (ip:IP {organization_id: $org_id, address: row.ip})
MATCH (a:Asset {asset_id: row.asset_id, organization_id: $org_id})
MERGE (ip)-[r:CAN_REACH {key: row.key}]->(a)
SET r += row.props, r.sync_id = $sync_id
RETURN count(r) AS written
"""

LATERAL_QUERY = """
UNWIND $rows AS row
MATCH (src:Asset {asset_id: row.from_asset_id, organization_id: $org_id})
MATCH (dst:Asset {asset_id: row.to_asset_id, organization_id: $org_id})
MERGE (src)-[r:CAN_REACH {key: row.key}]->(dst)
SET r += row.props, r.sync_id = $sync_id
RETURN count(r) AS written
"""

PRUNE_QUERY = """
MATCH ()-[r:CAN_REACH {organization_id: $org_id}]->()
WHERE coalesce(r.sync_id, '') <> $sync_id
DELETE r
"""


class ConnectivitySync:
    """Write reachability edges page by page under one sync id.

    Graph sync streams assets in bounded pages, so edges are written as each
    page is processed instead of collecting every asset first. ``finish``
    writes the organization-wide inputs (Wiz endpoints, provider path steps)
    and, on a full sync, prunes edges this run did not touch. A page that
    failed to write disables pruning, so a partial run never deletes edges.
    """

    def __init__(self, session: Any, org_id: int):
        self.session = session
        self.org_id = org_id
        self.sync_id = uuid.uuid4().hex
        self.counts = {"lateral": 0, "exposure_ip": 0, "exposure_asset": 0, "host": 0}
        self.assets_seen = 0
        self.failed = False
        self._internet_ready = False

    def _write(self, rows: dict[str, list[dict[str, Any]]]) -> None:
        if not self._internet_ready:
            self.session.run(INTERNET_NODE_QUERY, {"org_id": self.org_id})
            self._internet_ready = True
        for name, query in (
            ("exposure_ip", EXPOSURE_IP_QUERY),
            ("exposure_asset", EXPOSURE_ASSET_QUERY),
            ("host", HOST_QUERY),
            ("lateral", LATERAL_QUERY),
        ):
            if rows[name]:
                self.session.run(query, {"org_id": self.org_id, "rows": rows[name], "sync_id": self.sync_id})
                self.counts[name] += len(rows[name])

    def add_assets(self, assets: Iterable[Any]) -> None:
        assets = list(assets)
        self.assets_seen += len(assets)
        try:
            self._write(build_connectivity_rows(assets, self.org_id))
        except Exception:
            self.failed = True
            raise

    def finish(
        self,
        wiz_endpoints: Iterable[Any] = (),
        path_steps: Iterable[Any] = (),
        full: bool = False,
        runtime_edges: Iterable[dict[str, Any]] = (),
    ) -> dict[str, int]:
        try:
            self._write(build_connectivity_rows([], self.org_id, wiz_endpoints, path_steps, runtime_edges))
        except Exception:
            self.failed = True
            raise
        if full and not self.failed:
            self.session.run(PRUNE_QUERY, {"org_id": self.org_id, "sync_id": self.sync_id})
        return dict(self.counts)


def sync_connectivity(
    session: Any,
    org_id: int,
    assets: Iterable[Any],
    wiz_endpoints: Iterable[Any] = (),
    full: bool = False,
    path_steps: Iterable[Any] = (),
    runtime_edges: Iterable[dict[str, Any]] = (),
) -> dict[str, int]:
    """Write reachability edges for one batch. ``full`` prunes edges not seen in this run."""
    writer = ConnectivitySync(session, org_id)
    writer.add_assets(assets)
    return writer.finish(wiz_endpoints, path_steps, full=full, runtime_edges=runtime_edges)


# The loaders below read inside a savepoint: if a table is missing, PostgreSQL
# would otherwise refuse every later query in the caller's transaction.

def load_wiz_endpoints(db: Any, org_id: int) -> list[Any]:
    try:
        from app.models.wiz_integration import WizApplicationEndpoint

        with db.begin_nested():
            return db.query(WizApplicationEndpoint).filter(
                WizApplicationEndpoint.organization_id == org_id,
                WizApplicationEndpoint.is_active.is_(True),
            ).all()
    except Exception as exc:  # noqa: BLE001 — table may not exist on older schemas
        logger.debug("Wiz endpoints unavailable for connectivity: %s", exc)
        return []


def load_runtime_edges(db: Any, org_id: int) -> list[dict[str, Any]]:
    try:
        from app.services.runtime_evidence import load_runtime_edges as load

        with db.begin_nested():
            return load(db, org_id)
    except Exception as exc:  # noqa: BLE001 — table may not exist on older schemas
        logger.debug("Runtime connections unavailable for connectivity: %s", exc)
        return []


def load_exposure_path_steps(db: Any, org_id: int) -> list[Any]:
    try:
        from sqlalchemy.orm import selectinload

        from app.models.exposure_evidence import ExposurePath, ExposurePathStep

        with db.begin_nested():
            return db.query(ExposurePathStep).join(ExposurePath).options(
                selectinload(ExposurePathStep.path),
            ).filter(
                ExposurePath.organization_id == org_id,
                ExposurePathStep.from_asset_id.isnot(None),
                ExposurePathStep.to_asset_id.isnot(None),
            ).all()
    except Exception as exc:  # noqa: BLE001
        logger.debug("Exposure path steps unavailable for connectivity: %s", exc)
        return []


REACHABILITY_PATHS_QUERY = """
MATCH (i:Internet {organization_id: $org_id})
MATCH path = (i)-[:""" + REACHABILITY_REL_TYPES + """*1..6]->(a:Asset {organization_id: $org_id})
WHERE all(r IN relationships(path) WHERE r.organization_id = $org_id)
  AND coalesce(a.is_active, true)
  AND ($target_id IS NULL OR a.asset_id = $target_id)
MATCH (a)-[:HAS_VULNERABILITY]->(v:Vulnerability)
WHERE $target_id IS NOT NULL OR toLower(coalesce(v.severity, '')) IN ['critical', 'high']
WITH path, a, collect(v) AS vulns
WITH path, a, vulns,
     head([x IN vulns WHERE toLower(coalesce(x.severity, '')) = 'critical'] + vulns) AS top
OPTIONAL MATCH (top)-[:REFERENCES]->(cve:CVE)
WITH path, a, vulns, top, head(collect(cve.cve_id)) AS linked_cve
OPTIONAL MATCH (a)-[:SUPPORTS]->(b:BusinessApplication {organization_id: $org_id})
WITH path, vulns, top, linked_cve, b
ORDER BY coalesce(b.criticality_level, 9)
WITH path, vulns, top, linked_cve, head(collect(b)) AS app
RETURN path, coalesce(top.cve_id, linked_cve) AS target_cve, top.severity AS severity,
       top.vuln_id AS vuln_id, size(vulns) AS vuln_count,
       app.app_pk AS business_app_pk, app.name AS business_app_name, app.app_id AS business_app_number,
       app.criticality_level AS business_criticality
// Most critical business tier first (unlinked assets count as 3, Decision 4),
// then critical findings, then shortest path.
ORDER BY coalesce(app.criticality_level, 3) ASC,
         CASE toLower(coalesce(top.severity, '')) WHEN 'critical' THEN 0 ELSE 1 END ASC,
         length(path) ASC
LIMIT $limit
"""

# Assets with no linked business application are assumed tier 3 (Medium) —
# Decision 4 in docs/EXPLOITABILITY_PRIORITIZATION.md.
ASSUMED_BUSINESS_TIER = 3


def node_display(node: Any) -> str:
    props = dict(node) if node is not None else {}
    labels = list(getattr(node, "labels", []) or [])
    return str(
        props.get("value") or props.get("address") or props.get("name")
        or (labels[0] if labels else "?")
    )


def serialize_reachability_path(record: dict[str, Any]) -> dict[str, Any] | None:
    """Turn a Neo4j path record into JSON for the API and agent."""
    path = record.get("path")
    if path is None or not hasattr(path, "nodes"):
        return None
    nodes = [{
        "id": getattr(node, "element_id", None) or str(getattr(node, "id", "")),
        "labels": list(getattr(node, "labels", []) or []),
        "properties": dict(node),
    } for node in path.nodes]
    hops = []
    for rel in path.relationships:
        props = dict(rel)
        hops.append({
            "type": getattr(rel, "type", None),
            "source": getattr(getattr(rel, "start_node", None), "element_id", None),
            "target": getattr(getattr(rel, "end_node", None), "element_id", None),
            "hop": props.get("hop") or ("load_balancer" if getattr(rel, "type", None) == "FORWARDS_TO" else None),
            "evidence": props.get("evidence") or ("reported" if props.get("source") == "f5" else "inferred"),
            "source_system": props.get("source"),
            "port": props.get("port"),
            "last_seen": props.get("last_seen"),
        })
    return {
        "nodes": nodes,
        "relationships": hops,
        "assets": [node_display(node) for node in path.nodes],
        "evidence": weakest_evidence(h["evidence"] for h in hops),
        "target_cve": record.get("target_cve"),
        "severity": record.get("severity"),
        "vuln_id": record.get("vuln_id"),
        "vuln_count": record.get("vuln_count") or (1 if record.get("vuln_id") else 0),
        **business_context(record),
    }


def business_context(record: dict[str, Any]) -> dict[str, Any]:
    """The business application a path ends at, or the assumed tier."""
    pk = record.get("business_app_pk")
    level = record.get("business_criticality")
    app = None
    if pk is not None:
        app = {
            "id": pk,
            "name": record.get("business_app_name"),
            "app_id": record.get("business_app_number"),
            "criticality_level": level,
        }
    return {
        "business_app": app,
        "business_tier": level if app and level else ASSUMED_BUSINESS_TIER,
        "business_tier_assumed": not (app and level),
    }
