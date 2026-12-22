# Graph Database Schema

## Layers

The graph has four layers:

1. **Technical topology** — what infrastructure exists and how it connects
2. **Discovery provenance** — how each asset was found and what it shares with other assets
3. **Reachability** — how traffic can actually flow from the internet to an asset (see below)
4. **Business** — which ServiceNow business application each asset serves (see below)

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

## Reachability layer

Topology and provenance edges say what is *related*. Reachability edges say
what traffic can *reach*, and attack-path queries traverse only these
(`CAN_REACH|FORWARDS_TO`). Built by `backend/app/services/graph_connectivity.py`
on every organization sync.

```
(Internet)-[:CAN_REACH {hop:'exposure', port}]->(IP)      open port on a public IP
(Internet)-[:CAN_REACH {hop:'exposure', port?}]->(Asset)  Wiz / Falcon reported exposure
(IP)-[:FORWARDS_TO {hop:'load_balancer'}]->(IP)           F5 VIP → pool member
(IP)-[:CAN_REACH {hop:'host'}]->(Asset)                   traffic to this IP lands on this asset
(Asset)-[:CAN_REACH {hop:<edge_type>}]->(Asset)           provider exposure-path step
(Asset)-[:CAN_REACH {hop:'runtime_connection', port}]->(Asset)  runtime agent saw this host connect out
```

`runtime_connection` edges are `observed`: the runtime agent on the source
host saw the connection in the last 7 days, and the destination IP belongs to
exactly one asset in the same organization (see `docs/RUNTIME_AGENT.md`).

There is one `Internet` node per organization. Every reachability edge
carries `organization_id`, `source`, `evidence`, `last_seen` and `sync_id`;
a full sync prunes `CAN_REACH` edges it did not re-create.

| Evidence | Meaning |
|---|---|
| `proven` | An exploit or validation reproduced it |
| `observed` | Judah saw it directly (external scan, DNS, runtime agent on the host) |
| `reported` | A connected provider asserts it (Wiz, Falcon, F5 config) |
| `inferred` | Ambiguous signal (e.g. `open|filtered` port) |

A path is only as strong as its weakest hop. Private IPs never get an
`Internet` edge, and a CrowdStrike host's `external_ip` is treated as egress
NAT: it never produces an inbound edge.

`GET /api/v1/graph/attack-paths` (organization-wide or `target_id`) and
`GraphService.get_attack_paths` return each path with per-hop `hop`,
`evidence`, `source_system` and `port`, plus the path's weakest `evidence`.

Not yet modeled: CDN/WAF → origin (no origin data is stored), firewall and
ACL hops (NetBrain path calculation), and cloud identity hops (Wiz).

### Network configuration evidence (NetBrain)

NetBrain assessments are stored on the finding
(`vulnerability.metadata["netbrain_exposure"]`) and projected on every asset
sync, and again for the assessed assets after each NetBrain run:

```
(Asset)-[:IDENTIFIED_AS {source:'netbrain', basis}]->(NetworkDevice)
(NetworkDevice)-[:MANAGED_AT]->(IP)
(Vulnerability)-[:PREREQUISITE_EVIDENCE {source:'netbrain', verdict, evidence:'reported', ...}]->(NetworkDevice)
```

`verdict` is `prerequisite_present`, `prerequisite_absent` or `unknown`. The
edge also carries `reason`, `configuration_time`, `configuration_age_hours`,
`configuration_sha256`, `exploitable_transports`, `analysis` and
`evaluated_at`. Configuration text is never copied into the graph. Each sync
replaces the asset's and its findings' earlier NetBrain edges, so a device
that stops matching leaves no stale link. `query_graph(kind="finding")`
returns these as `prerequisites`.

These are configuration facts about a device, not reachability: they do not
add or remove `CAN_REACH` edges. ACL and firewall hops from NetBrain path
calculation are still to come.

## Business layer

```
(Asset)-[:SUPPORTS {source:'cmdb'|'manual'}]->(BusinessApplication)
```

`BusinessApplication` nodes mirror the `business_applications` table (synced
from ServiceNow `cmdb_ci_business_app`): `app_pk`, `name`, `app_id`
(APM number), `criticality_level` (1 = most critical … 4), `owner`,
`organization_id`. Built by `backend/app/services/graph_business.py` on every
organization sync, and refreshed right after a ServiceNow business-app sync or
an analyst link change.

An asset has at most one `SUPPORTS` edge, from `Asset.business_app_id`:

- `source: 'cmdb'` — set by `business_app_cmdb_links.py`, which walks
  `cmdb_rel_ci` down from each business application (up to 3 hops, never
  through another business application), reads the reached CIs from
  `cmdb_ci`, and matches them to assets by exact IP or fully qualified host
  name. An asset serving several applications links to the most critical one.
- `source: 'manual'` — an analyst link. CMDB never overwrites it, and an
  analyst clearing a link is also kept. `PUT /business-apps/assets/{id}` with
  `{"follow_cmdb": true}` hands the asset back to CMDB.

The ServiceNow account needs read access to `cmdb_ci_business_app`,
`cmdb_rel_ci` and `cmdb_ci`. Without the last two, applications still sync
and the result reports why assets were not linked. A CMDB link that no longer
matches is cleared only after a complete walk.

Attack paths return `business_app`, `business_tier` and
`business_tier_assumed`, and are ordered by tier (most critical first), then
critical findings, then path length. Assets with no linked application count
as tier 3, assumed (Decision 4 in `docs/EXPLOITABILITY_PRIORITIZATION.md`);
no placeholder edge is written for them.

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
  `MATCH (a:Asset)-[:HOSTED_BY]->(h:HostingProvider {name: 'cloudflare'}) WHERE a.organization_id = $org_id RETURN a`

- **SAN expansion** – Subdomains sharing a TLS cert:
  `MATCH (a:Asset)-[:SIGNED_BY]->(cert:Certificate)-[:ALSO_COVERS]->(san:Subdomain) WHERE a.value = $domain RETURN san.name`

- **ASN cluster** – All IPs in the same autonomous system:
  `MATCH (ip:IP {organization_id: $org_id})-[:BELONGS_TO_ASN]->(asn:ASN {asn_number: $asn}) RETURN ip.address`
  ASN and HostingProvider nodes are shared public facts, so always filter the IPs by organization.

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
Unique per organization: `(organization_id, address)`. Two customers that use
the same address (shared hosting, CDN, reused private ranges) get separate
nodes, so edges such as `FORWARDS_TO` and `CAN_REACH` never pass through
another customer's node. Always match an IP with both properties.

Graphs created before this change held one node per address. On startup,
`initialize_schema` detects the old `ip_address` constraint, removes edges on
each IP node that belong to an organization other than the node's owner,
deletes IP nodes with no owner, drops the old constraint, and logs the
organizations that lost edges. Run `POST /api/v1/graph/sync` for each of
those organizations to rebuild their IP edges on their own nodes.

- `address` (string)
- `type` (string) – ipv4, ipv6
- `is_cdn` (boolean)
- `is_internet_facing` (boolean) – true for publicly routable IPs
- `is_live` (boolean) – responded to probes
- `organization_id` (number)

### NetworkDevice
Unique per `(organization_id, source, device_id)`.
- `device_id`, `hostname`, `name`, `management_ip` (strings)
- `source` (string) – `netbrain`
- `integration_id` (number)
- `last_seen` (string)
- `organization_id` (number)

### Port
- `number` (int)
- `protocol` (string) – tcp, udp
- `state` (string) – open, closed, filtered
- `is_risky` (boolean)

### Service
- `name` (string)
- `version` (string)
- `banner` (string)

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
- `asn_number` (string) – e.g. `AS15169`
- `isp` (string) – ISP/org name
- `country` (string)
- `organization_id` (number)

### HostingProvider *(new)*
- `name` (string) – e.g. `cloudflare`, `aws`, `azure`
- `hosting_type` (string) – cdn, cloud, owned, third_party

### Certificate *(new)*
- `fingerprint` (string) – SHA-256 fingerprint (unique key)
- `common_name` (string) – certificate CN
- `issuer` (string) – issuing CA
- `expiry` (string) – not-after date
- `san_count` (number) – number of SANs
- `organization_id` (number)

## Multi-tenant filtering

All queries must filter by `organization_id` so indexes are used and data is tenant-isolated.

## Implementation notes

- **DiscoverySource**: Created from `asset.discovery_chain` JSON during sync. Each step in the chain becomes a `DISCOVERED_VIA` edge with `step`, `confidence`, and `found_value` properties.
- **ASN**: Created from `asset.asn` and linked to all resolved IPs via `BELONGS_TO_ASN`.
- **HostingProvider**: Created from `asset.hosting_provider` and linked to both the asset and its IPs via `HOSTED_BY`.
- **Certificate**: Created from `asset.ssl_info` JSON. SAN entries are expanded into `Subdomain` nodes via `ALSO_COVERS` — this surfaces shadow IT not yet in the asset inventory.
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
