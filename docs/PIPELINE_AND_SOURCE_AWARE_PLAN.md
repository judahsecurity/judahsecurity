# Pipeline scanning and source-aware Prowl — implementation plan

Status: phase 1 built (see "Phase 1 as built" at the end). Prompted by a comparison with Strix (open-source AI pentester).
Strix claims we lack: (1) one run that reads the source and attacks the live app,
(2) PR scans in CI with SARIF output and merge-blocking exit codes. We also want
dynamic (live-app) scanning callable from any pipeline.

## Decision: a pipeline mode of Prowl, not a new agent

Prowl's value is its proof discipline: `proof_policy.py`, `finding_gate.py`,
`independent_verify.py`, scope enforcement (`assessment_scope.py`, probe-egress),
rules of engagement, and the action ledger. A separate "CI agent" would either
copy all of that or skip it. Skipping it brings back the unverified findings that
CI users stop trusting after one false merge block.

So the plan adds:

- **one new non-LLM component**: a source route mapper and static-lead adapter;
- **one new entry point**: a pipeline job API, a CLI, and a GitHub Action;
- **one run profile**: `pipeline` (non-interactive, time-boxed, can be limited
  to the diff).

Static-only review, for code with no running app, stays with Vanguard
`/code-scan` and `agent/sast_agents.py`. We reuse their output and don't
rebuild it.

### The `pipeline` run profile

Interactive runs can stop on `awaiting_approval` / `awaiting_question`. CI runs
can't, because no one is there to answer. The profile:

- answers approvals from a policy set when the job is created: `max_risk`, no
  destructive methods unless the job allows them. Anything above the policy is
  recorded as `blocked`, never auto-approved;
- answers questions with "no operator; continue with remaining tests";
- has hard limits: `max_total_seconds` (default 900 for PR runs, 3600 for
  nightly), `price_limit_usd`, `max_turns`;
- uses `assessment_mode="standard"` for PRs and `"deep"` for nightly runs.
  Publication gates are the same in both.

## Workstream A — Source-aware Prowl (source + live in one run)

Goal: Prowl reads the target's code, turns what it finds into hypotheses about
**live URLs**, and proves or rejects each hypothesis against the running app.
A code finding alone never becomes a confirmed finding.

### What already exists
- `external_candidates.py` and `POST /agent/sessions/{id}/candidates` accept
  pending candidates that the session's own verifier must re-prove. They need a
  live `target` URL that is in scope.
- Vanguard SAST: `sast_run_semgrep`, `sast_scan_secrets`, `/code-scan`
  `findings.json` (`location` = path + symbol, `category`, `exploit_scenario`).
- `Vulnerability` already has a `source_verified` tier for source-only findings.

### What's missing, and what to build

1. **Route mapper** — `backend/app/services/agent/source_routes.py`
   (deterministic, no LLM). Walks a checkout and returns
   `[{method, path_template, handler: file:line, params, auth_decorators}]`.
   Start with frameworks we can cover by AST or regex: FastAPI/Flask (Python AST),
   Express/Next.js API routes (regex plus file-based routing), Django `urls.py`,
   and Spring `@*Mapping`. Add an OpenAPI/Swagger/Postman import here too, using
   our existing parsing in `api_test_pipeline.py`.
2. **Static-lead adapter** — `source_leads.py`. Joins SAST hits (Semgrep JSON,
   `/code-scan` `findings.json`) to routes by handler file and line, then emits
   candidates through `submit_external_candidate` with a real URL built from
   `--target` + `path_template`. Map categories to `PROOFS_BY_CLASS` keys.
   Unmapped classes become notes, not candidates. Hits with no route become
   `source_verified` (capped severity, never a pipeline failure by default).
3. **Read-only source tools for the agent** — `source_read`, `source_grep`,
   `source_routes` in `tools.py`, limited to the mounted checkout (path-jail with
   realpath, size caps, no execution). Add them to specialist allowlists in
   `fireteam_service.py` so a hunter can read the handler before it writes the
   probe, for example to see which param reaches the SQL sink, or that the authz
   check is missing on `PUT` but present on `GET`.
4. **Coverage seeding** — feed the route map into
   `application_surface_inventory` / `coverage_cells` so routes that exist in
   code but were never crawled get tested. This is where most of the benefit is:
   hidden admin and API routes a crawler never finds.
5. **Entry** — `source` field on the job (local path, or repo + ref fetched by
   the worker), and `--source` on the CLI below.

Exit criteria: on the class lab (`harness/local_harness/benchmark/class_lab*`),
add a `source` copy of each positive and negative. Recall goes up on routes the
crawler doesn't link to, and precision stays the same (negatives still get an
evidenced rejection). Measure with `product_class_benchmark.py`.

## Workstream B — Pipeline integration (dynamic scanning in CI)

Two ways to run it, because CI targets come in two kinds:

| | Hosted (call the platform) | Self-hosted runner |
|---|---|---|
| Target | Reachable URL: staging, preview env | App started inside the CI job (localhost / compose) |
| Where Prowl runs | Our workers (durable hunt queue) | A container in the CI job |
| Scope / RoE | Platform asset + RoE checks | Loopback or compose network only |
| Build first | **Yes**: smaller lift, reuses everything | Phase 3 |

### B1. Pipeline job API (hosted)

Reuse the durable work queue (`durable_hunt.py`, `AgentAutonomyWork`): claim,
heartbeat, recovery, and terminal notification already work.

- Migration: make `AgentAutonomyWork.schedule_id` nullable; add `origin`
  (`schedule` | `pipeline`), `api_key_id`, `job_config` (JSON: fail policy,
  diff, source ref, commit SHA, PR number).
- `_authorized()` gets a pipeline branch: key active, not expired, has the
  `pipeline:scan` scope; the target is under an **allow-listed asset** for that
  key (preview hosts via a pattern such as `*.preview.example.com` owned by a
  registered asset); `validate_rules_of_engagement` passes. No schedule check.
- Routes (new `app/api/routes/pipeline.py`, auth via `get_agent_key` +
  `require_scope("pipeline:scan")` from `ingestion.py`):
  - `POST /pipeline/scans` → `{job_id}` (202). Body: target, scope, profile
    (`pr`/`nightly`), identities ref (a stored identity set by name, **never raw
    creds in CI logs**), changed files / diff, optional source ref, fail policy.
  - `GET /pipeline/scans/{id}` → status, coverage summary, spend.
  - `GET /pipeline/scans/{id}/results?format=sarif|json|md`.
  - `POST /pipeline/scans/{id}/cancel`.
- Agent sessions run as a dedicated per-org **service user** that has analyst
  role, so ledger and audit entries name the CI key, not a person.

### B2. Diff scoping

Changed files → route mapper (A1) → affected routes. The job's coverage cells
are limited to those routes plus their auth flow, and the profile budget is
smaller. Without source, fall back to a full quick run within the time box.

### B3. Results, gate, and exit codes

- `pipeline_results.py`: build SARIF from the session's **published** findings.
  Promote `harness/local_harness/sarif.py` into a shared module instead of
  copying it. Add fields: `partialFingerprints` (= `root_cause_key`, so GitHub
  removes duplicates across runs), the `proof` tier in `properties`, code
  `locations` when source was mapped (so alerts annotate the PR diff), and the
  live URL as a related location. Also write `report.md` and `findings.json`.
- Gate (the CLI applies it, not the server):
  - `0` — finished, no **verified** finding at or above `--fail-on` (default `high`);
  - `2` — one or more verified findings at or above the threshold;
  - `1` — error, or coverage incomplete under `--fail-on-incomplete` (default off
    for PR runs, on for nightly runs).
  - Candidates and `source_verified` findings never fail the build; they show up
    as SARIF `note`s.
- Baseline: findings matching an existing open or accepted `Vulnerability`
  (by root-cause key) or a `detection_suppression` rule are reported but don't
  fail the build. Without this, every PR fails on old debt.

### B4. CLI and GitHub Action

- `aegis-scan` CLI (`tools/aegis-scan/`, standard library plus httpx):
  `aegis-scan run --target URL [--source DIR] [--diff-base REF] --profile pr
  --fail-on high --out results/`. Reads `AEGIS_API_URL`, `AEGIS_API_KEY`. Creates
  the job, polls with backoff, streams status lines, downloads artifacts, and
  exits with the codes above.
- `.github/actions/aegis-scan/action.yml` (composite): runs the CLI, uploads
  SARIF via `github/codeql-action/upload-sarif`, and posts `report.md` as the job
  summary. Example workflows: PR against the preview URL after deploy, nightly
  deep run against staging. GitLab/Jenkins use the CLI directly; document a
  `.gitlab-ci.yml` snippet.

### B5. Self-hosted runner (phase 3)

A container that runs `harness/local_harness/product_agent.py` against an app
started in the same job: Postgres sidecar for the assessment DB, the LLM key
from CI secrets, scope locked to the compose network. Results still go through
B3. Leave this until B1 to B4 are proven. It pulls the agent runtime into
customer CI, which raises packaging, model-key, and support work.

## Safety requirements (apply to every phase)

- A pipeline key can scan only assets that were already allow-listed for it.
  Getting a key does not grant permission to test.
- No raw credentials in job bodies. Identities are referenced by name from the
  platform's stored identity sets.
- Mounted source is read-only and the agent never executes it. Untrusted repo
  content is data: wrap it the same way `external_candidates.wrapped_description`
  does, because it can contain prompt injection.
- Spend and time caps are enforced by the worker, not only the model.

## Sequencing

| Phase | Scope | Estimated size |
|---|---|---|
| 1 | B1 job API + B3 SARIF/gate + B4 CLI/Action (no source, no diff) | ~2 weeks |
| 2 | A1–A5 route mapper, source leads, source tools, coverage seeding | ~2–3 weeks |
| 2b | B2 diff scoping (needs A1) | ~1 week |
| 3 | B5 self-hosted runner | ~2 weeks |

Phase 1 alone gives "dynamic scanning in any pipeline". Phase 2 closes the main
capability gap against Strix.

## Open questions

1. Preview environments: will customers register a wildcard preview asset, or
   do we need a per-job verification step (DNS TXT or a well-known token file)
   before scanning a new host?
2. Should PR runs default to `--fail-on critical` until precision on real
   customers is measured?
3. Source fetch for hosted runs: the CI job uploads a tarball (simple, but code
   leaves the customer's CI), or the worker clones through the existing GitHub
   integration?

## Phase 1 as built

Usage is documented in [`tools/aegis-scan/README.md`](../tools/aegis-scan/README.md).

- **Queue:** pipeline scans are `AgentAutonomyWork` rows with
  `origin="pipeline"`, `schedule_id` NULL, `api_key_id`, and `job_config`.
  Migrations are in `main.apply_pipeline_scan_migrations` and
  `db/migrations/add_pipeline_scans.sql`.
- **Authorization:** see `app/services/agent/pipeline_scans.py`.
  - The `pipeline:scan` scope must be listed explicitly. The ingestion
    endpoints treat an empty scope list as "all scopes"; the pipeline does not.
  - Allowed targets are set per key in `agent_api_keys.allowed_asset_ids`.
    A domain asset covers its subdomains.
  - Rules of Engagement are checked when the job is queued and before every turn.
  - Scans run as the key's creator, who must still be an analyst or admin.
- **Run profile:** `pr` and `nightly`. Read and probe actions only. The
  objective tells the agent no operator is present. Caps can be lowered, never
  raised. At most 3 active jobs per key. An idempotency key makes CI retries
  reuse the same scan.
- **Cancel:** a queued job is cancelled at once. For a running job, the worker's
  lease heartbeat sees the flag within about 30 seconds and stops the session.
- **Results:** a JSON or SARIF document of the findings the session published.
  - Evidence and PoC are left out on purpose; each finding links to the platform.
  - Fingerprints are title + path + parameter, without the host, so per-PR
    preview hosts match each other.
  - Baseline is limited to the allowed asset that covers the job. It excludes
    resolved findings and findings from earlier scans of the same PR or ref,
    so a re-run can't turn a failing scan green.
- **Client:** `tools/aegis-scan/aegis_scan.py` (standard library only) and the
  composite action `.github/actions/aegis-scan`. Exit codes 0, 1 and 2, as above.

Changes from the plan:
- Jobs run as the key's creator instead of a per-org service user. Same access
  rule as scheduled hunts.
- Identities (authenticated scans) are not wired in yet.
- When the agent needs approval mid-run, the run stops as `blocked`. Approvals
  are not auto-denied per policy, because `resume_after_approval("abort")` may
  end the whole run. Reported as incomplete.
- The harness `local_harness/sarif.py` was not merged with the new
  `pipeline_sarif.py`. The harness has its own inputs.

Still to check against a real deployment:
- How GitHub code scanning displays results whose location is a URL rather
  than a repository file.
- An end-to-end run on a worker with a real LLM key.

## Phase 2 and 2b as built (source-aware Prowl, diff scoping)

Usage: "Source-aware scans" in [`tools/aegis-scan/README.md`](../tools/aegis-scan/README.md).

- **Route mapper** (`source_routes.py`, no LLM): FastAPI/Flask (AST, resolves
  `include_router`/`register_blueprint` prefixes and constants such as
  `settings.API_PREFIX`), Django `urls.py`, Express, Next.js (app and pages
  routers), Spring `@*Mapping`, and OpenAPI files. Each route carries
  `file:line`, handler, params, and auth hints from `Depends(...)`/decorators.
  Test directories and files are skipped, since tests mount routers under
  made-up prefixes. On this repo's backend: 607 routes, 27 with no auth hint,
  all of them plausible public endpoints.
- **Intake** (`source_store.py`): the CLI uploads a `.tar.gz` to
  `POST /pipeline/scans/{id}/source` once; the job waits in `awaiting_source`
  (30 minutes, then cancelled). Extraction keeps regular files only, rejects
  absolute paths and `..`, has size and count caps, and writes read-only files
  under `AEGIS_SOURCE_DIR` (default `AEGIS_EVIDENCE_DIR/sources`, shared by the
  backend and the autonomy worker). Deleted when the scan ends, and swept after
  24 hours. The CLI leaves out dependencies, tests, binaries and
  secret-looking files before upload.
- **Agent tools** (`source_tools.py`): `source_routes`, `source_read` (path
  jail, 200 lines), `source_grep` (literal only), and `ingest_source_routes`.
  All read-only. Code is presented as untrusted data. Specialists get the
  first three when a source is attached. `ingest_source_routes` adds the routes
  to the capability map as API endpoints (`source: source_route`) and reseeds
  coverage cells, so routes nothing links to get tested.
- **Leads** (`source_leads.py`): Semgrep, SARIF and `/code-scan` hits are
  classified to a `PROOFS_BY_CLASS` key and joined to the route whose handler
  contains the line. They become pending candidates (`specialist="source_lead"`,
  max 25), so they go through the same proof gate and verifier as anything else.
  Secrets, crypto and dependency findings are counted as untestable here.
- **Results:** a finding whose URL matches a known route gets
  `code_location {file, line, route}`. SARIF then puts it on that line
  (`%SRCROOT%`), with the URL as a related location.

Changes from the plan:
- Source is uploaded by the pipeline, not fetched by the worker from a repo and
  ref. No repository credentials on the platform.
- Leads use `submit_candidate` with the external-candidate validation
  (`_validated_payload`), not `submit_external_candidate`, because they come
  from the job and not from an API caller.
- Leads with no matching route are listed to the agent as unmapped, not stored
  as `source_verified` findings. Nothing unproven is published.
- Diff scoping orders work (changed routes first in `source_routes` and in
  ingestion) rather than restricting coverage to changed routes. The `pr`
  profile's time box already limits the run; a hard restriction would hide
  regressions in routes the change calls into.

Not done yet:
- The class-lab benchmark with source copies (the exit criterion for A).
- A run on a real worker with a real LLM key and a real repository.
