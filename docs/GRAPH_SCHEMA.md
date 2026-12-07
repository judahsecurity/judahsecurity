# Graph Database Schema

## Layers

The graph has two layers:

1. **Technical topology** — what infrastructure exists and how it connects
2. **Discovery provenance** — how each asset was found and what it shares with other assets

## Technical topology chain

```
Domain → Subdomain → IP → Port → Service → Technology → Vulnerability → CVE
                                                          Vulnerability → MITRE (CWE)
```

## Discovery provenance chain

```
Asset ──[DISCOVERED_VIA]──> DiscoverySource   (subfinder, whoxy, certspotter, etc.)
Asset ──[HOSTED_BY]──────> HostingProvider    (aws, cloudflare, azure, etc.)
IP    ──[BELONGS_TO_ASN]──> ASN               (AS number + ISP)
Asset ──[SIGNED_BY]──────> Certificate
Certificate ──[ALSO_COVERS]──> Subdomain      (SAN expansion → shadow IT discovery)
IP    ──[HOSTED_BY]──────> HostingProvider
```

## Full entity-relationship table

| From            | Relationship      | To                | Notes                                       |
|-----------------|-------------------|-------------------|---------------------------------------------|
| Domain          | HAS_SUBDOMAIN     | Subdomain         | Canonical chain                             |
| Subdomain       | RESOLVES_TO       | IP                | DNS A/AAAA resolution                       |
| IP              | HAS_PORT          | Port              | Canonical chain                             |
| Port            | RUNS_SERVICE      | Service           | Canonical chain                             |
| Service         | USES_TECHNOLOGY   | Technology        | Canonical chain                             |
| Technology      | HAS_VULNERABILITY | Vulnerability     | Canonical chain                             |
| Vulnerability   | REFERENCES        | CVE               | CVE linkage                                 |
| Vulnerability   | MAPS_TO           | CWE               | Weakness mapping                            |
| CVE             | EXPLOITS_WEAKNESS | CWE               | Cross-reference                             |
| Subdomain       | SAME_IP_AS        | Subdomain         | Co-hosted assets (same IP)                  |
| Asset           | HAS_CHILD         | Asset             | Hierarchical parent→child                   |
| Asset           | SERVES_URL        | BaseURL           | Live HTTP endpoint                          |
| Service         | SERVES_URL        | BaseURL           | Port 80/443 → BaseURL                       |
| Asset           | HAS_ENDPOINT      | Endpoint          | Discovered paths                            |
| Asset           | HAS_PARAMETER     | Parameter         | Discovered URL params                       |
| Vulnerability   | FOUND_AT          | Endpoint          | Vuln located at a specific path             |
| **Asset**       | **DISCOVERED_VIA**| **DiscoverySource** | **Provenance: how asset was found**       |
| **Asset**       | **HOSTED_BY**     | **HostingProvider** | **Cloud/CDN hosting context**             |
| **IP**          | **BELONGS_TO_ASN**| **ASN**           | **Network block ownership**                 |
| **IP**          | **HOSTED_BY**     | **HostingProvider** | **CDN/cloud routing context**             |
| **Asset**       | **SIGNED_BY**     | **Certificate**   | **TLS certificate linkage**                 |
| **Certificate** | **ALSO_COVERS**   | **Subdomain**     | **SAN expansion → shadow IT discovery**     |
| **IP**          | **FORWARDS_TO**   | **IP**            | **LB reachability: VIP → pool member (F5)** |

**Bold rows** are the discovery provenance relationships added in the June 2026 update.

**SAME_IP_AS** is created between Subdomains that resolve to the same IP (per organization). Use it to answer "what else is on this IP?" and to reason about shared infrastructure (RedAmon-style graph robustness).

**FORWARDS_TO** links an internet-facing VIP IP to internal pool-member IPs discovered via the F5 BIG-IP integration. Edge properties: `source` (`f5`), `pool`, `virtual`, `port`, `organization_id`. Use it to answer "what internal IPs are reachable from the internet through this VIP?"

## Logical connections (query patterns)

- **Same IP** – Subdomains that share an IP (co-hosted):
  `(s1:Subdomain)-[:SAME_IP_AS]-(s2:Subdomain)`

- **Same technology** – Assets using the same technology:
  `MATCH (t:Technology {name: 'WordPress'})<-[:USES_TECHNOLOGY]-(a:Asset) WHERE a.organization_id = $org_id RETURN a`

- **Technology → CVE** – Technologies with critical CVEs:
  `MATCH (t:Technology)-[:HAS_VULNERABILITY]->(v:Vulnerability)-[:REFERENCES]->(c:CVE) WHERE v.severity = 'critical' AND v.organization_id = $org_id RETURN t, c`

- **Discovery chain** – How an asset was found:
  `MATCH (a:Asset {asset_id: $id})-[r:DISCOVERED_VIA]->(ds:DiscoverySource) RETURN ds.name, r.step, r.confidence`

- **Shared hosting** – All assets on the same provider:
  `MATCH (a:Asset)-[:HOSTED_BY]->(h:HostingProvider {organization_id: $org_id, name: 'cloudflare'}) RETURN a`

- **SAN expansion** – Subdomains sharing a TLS cert:
  `MATCH (a:Asset {organization_id: $org_id})-[:SIGNED_BY]->(cert:Certificate {organization_id: $org_id})-[:ALSO_COVERS]->(san:Subdomain) WHERE a.value = $domain RETURN san.name`

- **ASN cluster** – All of this organization's IPs in the same autonomous system:
  `MATCH (ip:IP)-[:BELONGS_TO_ASN]->(asn:ASN {organization_id: $org_id, asn_number: $asn}) RETURN ip.address`

- **Ports behind an IP** – always start from the organization's own IP node:
  `MATCH (ip:IP {organization_id: $org_id, address: $ip})-[:HAS_PORT]->(p:Port) RETURN p`

## Node types and properties

### Domain (root)
- `name` (string) – root domain name
- `organization_id` (number)
- `discovered_at` (datetime)

### Subdomain
- `name` (string)
- `status` (string) – discovered, verified, etc.
- `organization_id` (number)

### IP
Unique on `(organization_id, address)`: the same address seen by two organizations is two nodes.
- `address` (string)
- `type` (string) – ipv4, ipv6
- `is_cdn` (boolean)
- `is_internet_facing` (boolean) – true for publicly routable IPs
- `is_live` (boolean) – responded to probes
- `organization_id` (number) – part of the key, never overwritten

### Port
- `number` (int)
- `protocol` (string) – tcp, udp
- `state` (string) – open, closed, filtered
- `is_risky` (boolean)

### Service
Global vocabulary node, unique on `name` (`http`, `ssh`, …) and shared by every organization. It holds no tenant data: version, banner, product and CPE live on the per-port `ServiceObservation` node (`organization_id`, unique on `port_id`). Never traverse `Port → Service → Port` without filtering the far `Port` by `organization_id`.
- `name` (string)

### Technology
- `name` (string)
- `version` (string)
- `category` (string)
- `cpe` (string)

### Vulnerability
- `id` (string)
- `severity` (string) – critical, high, medium, low, info
- `description` (string)
- `cvss_score` (number)

### CVE
- `cve_id` (string)
- `cvss_score` (number)
- `cwe_id` (string)

### CWE (MITRE)
- `cwe_id` (string)

### DiscoverySource *(new)*
- `name` (string) – tool/method name: `subfinder`, `whoxy_reverse_whois`, `certspotter`, `manual`, etc.
- `display_name` (string) – human-readable label
- `organization_id` (number)

### ASN *(new)*
Unique on `(organization_id, asn_number)`.
- `asn_number` (string) – e.g. `AS15169`
- `isp` (string) – ISP/org name
- `country` (string)
- `organization_id` (number)

### HostingProvider *(new)*
Unique on `(organization_id, name)`.
- `name` (string) – e.g. `cloudflare`, `aws`, `azure`
- `hosting_type` (string) – cdn, cloud, owned, third_party
- `organization_id` (number)

### Certificate *(new)*
Unique on `(organization_id, fingerprint)`: a shared CDN certificate is one node per organization, and its `ALSO_COVERS` edges only reach that organization's subdomains.
- `fingerprint` (string) – SHA-256 fingerprint
- `common_name` (string) – certificate CN
- `issuer` (string) – issuing CA
- `expiry` (string) – not-after date
- `san_count` (number) – number of SANs
- `organization_id` (number)

## Multi-tenant filtering

All queries must filter by `organization_id` so indexes are used and data is tenant-isolated.

### Tenant scoping of shared infrastructure

The same IP is common across organizations (CDNs, cloud load balancers, shared hosting). Nodes that represent such infrastructure are therefore keyed **per organization**, never on the bare address, number, name or fingerprint:

| Label           | Uniqueness constraint                 | Key                                   |
|-----------------|---------------------------------------|---------------------------------------|
| IP              | `ip_org_address`                      | `(organization_id, address)`          |
| ASN             | `asn_org_number`                      | `(organization_id, asn_number)`       |
| HostingProvider | `hosting_provider_org_name`           | `(organization_id, name)`             |
| Certificate     | `cert_org_fingerprint`                | `(organization_id, fingerprint)`      |

Rules for Cypher that touches these labels:

- `MERGE`/`MATCH` them with both key properties, e.g. `MERGE (ip:IP {organization_id: $org_id, address: $ip})`. A pattern on the address alone matches every tenant's node. `tests/test_graph_tenant_scoping.py` fails on any such pattern in `graph_service.py`, `routes/graph.py` or the migration.
- Never `SET n.organization_id` on them: it is part of the key.
- `is_internet_facing`, `is_live` and `is_cdn` on `IP` describe one organization's view of the address.

Previously these labels were unique on the bare key (`ip_address`, `asn_number`, `hosting_provider_name`, `cert_fingerprint`). One IP node was then shared by every tenant: `organization_id` and the IP flags were last-writer-wins, and `(ip)-[:HAS_PORT]->(p)` edges from different organizations hung off the same node, so a traversal from one tenant's IP could reach another's ports. `initialize_schema` now drops those constraints before creating the composite ones.

`Service`, `Technology`, `CVE`, `CWE` and `DiscoverySource` remain global, name-keyed vocabulary nodes. They are shared on purpose and must only be crossed with an `organization_id` filter on the far side. (`DiscoverySource.organization_id` is still last-writer-wins and should not be relied on; filter on the `Asset` instead.)

### Migrating an existing graph

Deploying the new code is safe on its own: `initialize_schema` swaps the constraints at startup and new syncs write per-org nodes. Old shared nodes and their edges stay until you migrate. Either:

1. **Split in place** (no data gap). Plain Cypher, no APOC, resumable:

   ```bash
   docker exec asm_backend python /app/scripts/migrate_graph_tenant_scoped_nodes.py --dry-run
   docker exec asm_backend python /app/scripts/migrate_graph_tenant_scoped_nodes.py
   ```

   It drops the old constraints, relabels old nodes to `LegacyIP` / `LegacyASN` / `LegacyHostingProvider` / `LegacyCertificate`, creates one scoped node per organization that has an org-attributable edge to each (`RESOLVES_TO` from `Asset`/`Subdomain`, `HAS_PORT` to `Port`, `FORWARDS_TO`'s `organization_id`, `HOSTED_BY`/`SIGNED_BY` from `Asset`, `ALSO_COVERS` to `Subdomain`), re-points those edges, and deletes the legacy nodes. IP flags and provider/ASN/certificate attributes were last-writer-wins, so the copied values are a best guess.

2. **Drop and resync** (simplest; data is missing until the resync finishes):

   ```cypher
   MATCH (n) WHERE n:IP OR n:ASN OR n:HostingProvider OR n:Certificate DETACH DELETE n
   ```

   then restart the backend.

After either option, refresh every organization so per-org IP flags are recomputed from PostgreSQL:

```bash
docker exec asm_backend python /app/scripts/backfill_graph.py --organization-id <ID> --refresh-existing
```

## Implementation notes

- **DiscoverySource**: Created from `asset.discovery_chain` JSON during sync. Each step in the chain becomes a `DISCOVERED_VIA` edge with `step`, `confidence`, and `found_value` properties.
- **ASN**: Created per organization from `asset.asn` and linked to that organization's resolved IPs via `BELONGS_TO_ASN`.
- **HostingProvider**: Created per organization from `asset.hosting_provider` and linked to both the asset and its IPs via `HOSTED_BY`.
- **Certificate**: Created per organization from `asset.ssl_info` JSON. SAN entries are expanded into `Subdomain` nodes via `ALSO_COVERS` — this surfaces shadow IT not yet in the asset inventory.
- **is_internet_facing** on `IP` nodes: derived from `asset.is_public`. This is the boundary marker for internal-hop modeling (e.g. F5 VIP → pool member via `FORWARDS_TO`).

## Troubleshooting: graphs not working on /graph

If https://aegis.judahsecurity.io/graph (or your deployment) shows no data or "Disconnected":

1. **Neo4j not configured**
   Without Neo4j you still get the **Attack Surface** tab using PostgreSQL fallback. The **Relationships**, **Discovery**, **Attack Paths**, and **Vulnerability Impact** tabs only appear when Neo4j is connected.
   - Set `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD` and start Neo4j:
     `docker compose --profile graph up -d`
   - Open the Graph page, select an organization, click **Sync Data**.

2. **Discovery provenance nodes not appearing**
   These are populated during sync from `asset.discovery_chain`, `asset.hosting_provider`, `asset.asn`, and `asset.ssl_info`. If these fields are empty for your assets, the provenance nodes won't exist yet. Run your discovery scanners and re-sync.

3. **API not reachable**
   The frontend calls `/api/v1/graph/status`, `/api/v1/graph/discovery-tree`, etc. Ensure your nginx proxy forwards `/api` to the backend.

4. **Attack Surface tab empty**
   The PostgreSQL fallback returns `risk_distribution`, `discovery_sources`, technologies, and ports. If empty, check backend logs for 401/500 on `/graph/fallback/*`. Ensure the user is in an organization with assets.

5. **Relationships / Explorer tab missing data**
   Populated only after **Sync Data** is run. New ports, tech, and vulns won't appear until you re-sync after scanning.
