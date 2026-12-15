# Judah capability plan against Strix

Status: proposed product and implementation plan. Capability presence below is based on documented behavior and repository inspection; it is not a claim of equivalent detection quality.

## Product boundary

| Surface | Responsibility |
| --- | --- |
| **Prowl** | Defensive code, dependency, secret, and pull-request scanning. Produces source leads, SARIF, and a source snapshot that can be handed to a live assessment. |
| **Lavi** | Authorized live reconnaissance, browser and API testing, specialist execution, exploit proof, independent verification, and retest. Reuse the current `backend/app/services/agent/` runtime. |
| **Joshua** | The live agent's internal engagement commander and task scheduler; it is not a separate customer-facing product. |
| **Judah platform** | Shared asset inventory, rules of engagement, identity, budgets, evidence, findings, reports, schedules, and integrations. |

The current [Prowl migration document](PROWL_AGENT_MIGRATION.md) names the live runtime Prowl. This plan changes the product labels without forking that runtime. The `injection` specialist currently displays as `David` in [the role map](../backend/app/services/agent/aegis_pantheon.py); Lavi does not require changing that specialist. Keep stable internal role IDs and existing API paths as compatibility aliases during migration.

```text
Pull request ──> Prowl source scan ──> leads + SARIF
                    │
                    └── source snapshot + commit SHA
                                 │
Trusted staging deploy ──────────┴──> live testing agent
                                          Joshua planner
                                          scoped specialists
                                          independent verifier
                                               │
                                               ▼
                              Judah findings, reports, CI result
```

## Capability map

Strix documents these features in its [README](https://github.com/usestrix/strix#readme) and [agent guide](https://github.com/usestrix/strix/blob/main/AGENTS.md). “Partial” means the Judah repo has a related capability but the stated Strix workflow is not yet end to end or not established by the reviewed docs.

| Strix capability | Judah status | Implementation work | Owner |
| --- | --- | --- | --- |
| Reconnaissance and attack-surface discovery | Existing | Reuse ASM discovery, early recon, and target observations; measure coverage against Strix. | Live agent + platform |
| Coordinated specialist agents | Existing | Keep Joshua, Penetration Task Graph, worker pool, and specialist directives; benchmark completed work per budget. | Live agent |
| Browser, HTTP, and interception proxy | Existing | Reuse scoped Playwright, HTTP tools, and Caido capture; ensure every route uses the same scope and egress policy. | Live agent |
| Shell and custom exploit runtime | Partial | Keep active commands in an isolated worker and return redacted evidence receipts; document exact allowed tools and time limits. | Live agent |
| Static source leads plus live dynamic proof | Existing | Preserve `source_ref` and the handoff from Prowl leads to live specialists. Bind the checkout digest to the deployed commit. | Prowl + live agent |
| Working proof of concept and independent validation | Existing | Maintain the fresh verifier and publication gate; benchmark false positives and reproducibility. | Live agent + platform |
| Git, URL, and multiple-target entry modes | Partial | Add a headless target manifest and one job per exact target; use the ASM inventory for batch scheduling. | Platform |
| OpenAPI, Swagger, and Postman as explicit scan inputs | Partial | Add an API-contract input adapter. Judah already discovers OpenAPI endpoints, but a first-class contract-file CI target is not documented. | Live agent |
| Headless CLI with machine-readable results | Partial | Extend beyond `backend/scripts/prowl_pr.py` to a durable live scan client with status polling and final JSON/SARIF artifacts. | Platform |
| Pull-request and deployment CI scanning | Partial | Ship the Prowl advisory PR job now; add a live post-deploy job after durable scan records and source handoff exist. | Platform |
| Local dashboard and finding reports | Existing | Present Prowl leads, live candidates, verified findings, partial coverage, and stop reasons as distinct states. | Platform |
| Auto-fix pull requests and retest | Gap in reviewed docs | Generate a proposed patch from a verified finding, open a reviewable PR, and retest the patched build before closure. | Platform + Prowl |
| Continuous testing and history | Partial | Connect scheduled live assessments to the same run and evidence contract; compare against previous verified findings. | Platform |
| Agent skills and external integrations | Partial | Package safe Prowl and live-scan actions for coding agents; add repository/notification integrations only after the scan API is stable. | Platform |
| Cloud and enterprise controls | Not assessed for parity | Inventory current SSO, tenant isolation, deployment, and reporting against the specific Strix Cloud and Enterprise tier being targeted. | Platform |

The existing [source-aware workflow](SOURCE_AWARE_PROWL.md), [assessment capabilities](ASSESSMENT_CAPABILITIES.md), [tester process](TESTER_PROCESS_AND_ENGAGEMENT_BRAIN.md), [autonomy worker](PROWL_AUTONOMY.md), [Caido capture](PROWL_CAIDO_CAPTURE.md), and [report service](../backend/app/services/report_service.py) provide the main reuse points. The detailed pipeline contract is in [Judah pipeline scanning](PROWL_PIPELINE_SCANNING.md).

## Priority by expected effect

The ordering favors changes that turn existing detection work into dependable developer decisions. Re-rank after collecting real customer and benchmark results.

| Order | Update | Why now | Measure of success |
| --- | --- | --- | --- |
| 1 | Reusable Prowl PR source check | Existing scanner and SARIF need a low-friction customer entry point. | Successful customer runs, median scan time, actionable lead rate, and zero silent scan failures. |
| 2 | Durable Lavi post-deploy CI scan | Judah's live proof is most valuable when tied to the exact code a team is shipping. | Independently verified findings per run and dollar, false positives, completion rate, and time to result. |
| 3 | Explicit API-contract targets | Contract coverage can reach declared operations a crawl misses. | Operations exercised and verified findings per API, with bounded requests. |
| 4 | Fix proposal and retest | Shortens the path from proven finding to resolved issue. | Accepted patches and verified retest closures, not just generated patches. |
| 5 | More integrations and tool packs | Distribution and breadth matter after the result contract is reliable. | Active connected repos and incremental verified coverage. |

Avoid adding another full planner or large tool bundle before these measures show a concrete coverage gap. A present capability is not necessarily a high-performing one; benchmark current behavior before replacing it.

## Build sequence

### 1. Establish names and a baseline

- Reserve Prowl for defensive scanning and Lavi for the live testing product. Leave the legacy `injection` specialist's display epithet intact unless it causes UI confusion; retain its stable role ID.
- Add a migration map for UI labels, documentation, routes, API clients, telemetry, and saved sessions. Keep `/api/v1/agent` and existing `/prowl` links working while clients migrate.
- Record the current Prowl source scan and live agent results on the same controlled corpus before changing the runtime. Use the [Judah harness](../harness/README.md) for verified recall, false positives, time, cost, and scope violations. Treat Strix as a benchmark runner, not the source of Judah findings.

### 2. Ship the defensive pipeline path

- Add the advisory PR workflow around `backend/scripts/prowl_pr.py`; publish SARIF and JSON leads. Do not label a static lead as a verified vulnerability.
- Package that workflow as a reusable customer runner or CLI with per-tenant repository configuration. A workflow in Judah's own repository is only a dogfood check.
- Attach each lead to repository, commit, file, line, rule, severity, and suggested live route. Dedupe repeated leads across commits.
- Let operators select a trusted staging deployment for follow-up. Handoff includes an approved source snapshot digest and exact target scope.

### 3. Make live assessments durable and headless

- Build an idempotent scan-job API with `queued`, `running`, `completed`, `partial`, `inconclusive`, and `failed` states; polling, cancellation, and artifact download. Reuse the scheduled autonomy work queue and action ledger.
- Add a headless CLI or CI client that submits a job, waits, and returns different exit codes for verified findings and infrastructure failures. The existing `POST /api/v1/agent/query` starts an in-process task and returns `running`; it is not yet this contract.
- Run the existing specialist graph with exact target, identity, request, time, parallelism, and spend budgets. Keep active browser and shell work in an isolated execution worker.
- Publish only findings that pass fresh independent verification. Keep unverified leads, stopped coverage, and scan errors visible in the result.

### 4. Close the remaining developer workflows

- Add explicit OpenAPI, Swagger, and Postman inputs and map declared operations into the same coverage ledger as discovered endpoints.
- Generate reviewable fix patches or PRs only from verified findings. Record the source revision of the proposed fix and retest the deployed patched build before marking a finding resolved.
- Package CLI, agent skills, scheduled scans, and integrations around the same scan-job API. Avoid a second assessment planner or a second findings database.

## Shared contracts and gates

One run must bind `repository`, `commit_sha`, `source_snapshot_sha256`, `target_origin`, approved scope, named test identities, allowed action classes, budgets, and idempotency key. The result must expose source leads, live candidates, verified findings, evidence references, coverage, spend, stop reason, and artifact links separately. The publication gate remains in Judah's backend; neither the Prowl PR job nor an optional Strix adapter can bypass it.

For live CI, require a trusted staging deployment and a service identity with narrow privileges. A fork PR must not receive staging credentials or deployment secrets. Review [the current governance defaults](PROWL_GOVERNANCE.md): risky-action approval and risk scoring are in `shadow` unless explicitly enforced. Set the live CI policy deliberately before running autonomous probes.

## What counts as like-for-like

Mark a row complete only when its workflow runs end to end against authorized fixtures, produces a reviewable artifact, and has tests for clean, finding, partial, error, and scope-rejection outcomes. For offensive categories, compare verified recall and false-positive rate on the same targets and budgets. Presence of a tool or prompt alone does not establish parity with Strix.
