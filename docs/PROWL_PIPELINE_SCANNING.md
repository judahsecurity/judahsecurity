# Judah pipeline scanning: Prowl and Lavi

Status: proposal for the live assessment path; the source-only PR scan below works with the current code.

## Decision

Prowl owns defensive source and pull-request scanning. Lavi owns live offensive assessments of approved targets; Joshua remains Lavi's internal engagement commander. The Judah platform owns shared assets, scope, evidence, findings, and reports. Prowl hands source leads and a bound source snapshot to Lavi after a trusted build reaches staging. Lavi's specialists and independent verifier decide whether a lead becomes a finding. Strix can serve as a benchmark or optional lead-producing engine, but it does not publish Judah findings directly.

This is a target product boundary. The current code still calls the live agent Prowl, and `David` is currently the display name of the legacy `injection` specialist. Lavi can be adopted without renaming that specialist; preserve existing API identifiers as compatibility aliases. See the [current Prowl consolidation direction](PROWL_AGENT_MIGRATION.md), the [tester process](TESTER_PROCESS_AND_ENGAGEMENT_BRAIN.md), and the [role map](../backend/app/services/agent/aegis_pantheon.py).

## Feature comparison relevant to CI

This table compares documented behavior, not measured detection quality. “Not documented” means the capability should be checked before claiming parity.

| Capability | Strix | Judah today | Pipeline action |
| --- | --- | --- | --- |
| Reconnaissance, browser and HTTP testing, parallel specialists | Documented | Present in the agent currently named Prowl | Rebrand this runtime as Lavi and reuse its tester process and workers. |
| Source plus live target | Documented | Supported through `source_ref` and an agent-mode run | Bind Prowl's source snapshot and Lavi's deployed target to one CI scan. |
| Evidence-backed exploit validation | PoCs and validation are documented | Hunter proof and fresh independent verification are documented | Gate only on Lavi's independently verified findings. |
| Headless pull-request scan | Headless CLI with CI example | `backend/scripts/prowl_pr.py` scans changed source and emits SARIF; its results are leads | Add the source-only job now; build a durable live CI driver. |
| API contract as a direct scan target | OpenAPI, Swagger, and Postman inputs are documented | Judah discovers and stores OpenAPI endpoints; equivalent contract-file input for a CI scan was not found in the reviewed docs | Add an explicit Lavi contract input after the live CI job exists. |
| Patch or fix pull request | Strix documents auto-fix | Remediation guidance exists; an equivalent automated fix PR flow was not found in the reviewed Judah docs | Treat patch generation and retest as a later feature. |
| Continuous scanning | Strix documents CI and cloud scheduling | Judah has scheduled tester-process runs | Reuse scheduled work and results under Lavi. |
| Shareable reporting | Strix documents reports and SARIF output | Judah generates finding reports and the Prowl PR script emits SARIF | Define one CI artifact contract for leads, verified findings, and incomplete scans. |

References: [Strix README](https://github.com/usestrix/strix#readme), [Prowl source-aware scan](SOURCE_AWARE_PROWL.md), [Prowl autonomy](PROWL_AUTONOMY.md), [Prowl assessment capabilities](ASSESSMENT_CAPABILITIES.md), [OpenAPI inventory](../backend/app/services/rest_inventory_service.py), and [report service](../backend/app/services/report_service.py).

## Two pipeline stages

### Stage 1: source leads on every pull request (available now)

Run `backend/scripts/prowl_pr.py` against the PR diff. It requires Semgrep and a full Git history checkout, but no platform database, model key, or deployed target. It emits SARIF and optional JSON. Exit `0` means no lead at the configured threshold, `1` means the scan failed, and `2` means at least one lead met the threshold. A lead is not a verified vulnerability. Keep this check advisory until the team chooses a policy for static leads and measures its false-positive rate.

Example `.github/workflows/prowl-pr.yml`:

```yaml
name: prowl source leads
on: pull_request

permissions:
  contents: read
  security-events: write

jobs:
  source-leads:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: python -m pip install semgrep
      - name: Scan changed source
        env:
          BASE_REF: ${{ github.base_ref }}
        run: |
          set +e
          python backend/scripts/prowl_pr.py \
            --source . --base "origin/$BASE_REF" \
            --sarif prowl.sarif --json prowl-leads.json --fail-on high
          result=$?
          set -e
          if [ "$result" -eq 1 ]; then exit 1; fi
          if [ "$result" -eq 2 ]; then
            echo '::warning::Prowl found high-severity source leads; live proof is still required.'
          fi
      - uses: actions/upload-artifact@v4
        if: ${{ always() && hashFiles('prowl.sarif') != '' }}
        with:
          name: prowl-source-leads
          path: |
            prowl.sarif
            prowl-leads.json
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ always() && hashFiles('prowl.sarif') != '' && github.event.pull_request.head.repo.full_name == github.repository }}
        with:
          sarif_file: prowl.sarif
```

The SARIF upload is limited to same-repository PRs. Fork PRs still run the source scan without repository secrets; the artifact remains available. Pin the Semgrep version and action commit SHAs before making this a required check. Do not use `pull_request_target` to execute PR code with privileged credentials. See [GitHub's SARIF upload guide](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file).

This example dogfoods Prowl in the Judah repository. Customer pipeline scanning also needs a reusable runner or CLI, a repository connection, per-tenant configuration, and a stable result API; a workflow committed only to Judah's repository does not provide that product capability.

### Stage 2: Lavi verifies a deployed build (requires implementation)

Start this only after a trusted build has been deployed to an authorized staging target. A CI service identity submits the commit SHA, Prowl source snapshot, exact target origin, scope policy, and scan budget. Lavi creates a durable work item, runs scoped recon and specialists, independently verifies candidates, and emits a final result. The pipeline polls that result rather than holding one HTTP request open.

The current `POST /api/v1/agent/query` is not a CI job API: it authenticates a user, starts an in-process `asyncio` task, and immediately returns `running`. `source_ref` also names a checkout already under `AGENT_SOURCE_ROOT` on the backend. A hosted CI runner cannot assume its own checkout exists there. Implement a durable Lavi job API and a read-only source snapshot handoff before wiring a live pipeline job to the agent. Reuse the scheduled autonomy worker's durable state and action ledger where practical.

Proposed job contract (names and route are to be settled in implementation):

```json
{
  "repository": "owner/repo",
  "commit_sha": "full git SHA",
  "source_snapshot_sha256": "approved source snapshot digest",
  "target_origin": "https://staging.example.com",
  "scope_id": "preapproved scope record",
  "mode": "live_assessment",
  "max_seconds": 1800,
  "max_cost_usd": 10,
  "idempotency_key": "repo:commit:target:policy"
}
```

The result must distinguish `completed`, `partial`, `inconclusive`, and `failed`. It must include the commit SHA, source digest, target origin, run ID, elapsed time, spend, coverage summary, verified findings, pending candidates, and stop reason. Publish redacted JSON, SARIF, and a human-readable report. A stopped or failed scan must never be represented as clean.

The pipeline check fails on independently verified high or critical findings at the configured policy threshold. A scan error fails the job as an error, with a different message from a security finding. Pending leads and inconclusive proofs remain visible but do not count as verified findings. Any stricter lead policy is a separate, explicit repository setting.

## Scope and execution rules

- Accept only an exact, approved target origin and the source snapshot bound to the deployed commit. Enforce scope at job creation, worker dispatch, and outbound request time.
- Set time, request-rate, parallelism, and dollar budgets for each job. Record a stop reason when any limit is reached.
- Keep production state-changing probes and credential tests outside the default CI policy. Use dedicated test identities and disposable fixtures for authorization or write proofs.
- Run active browser, shell, and exploit work in an isolated worker. The CI service identity must not receive the verifier's publication capability.
- Require Lavi's fresh independent verifier receipt before a candidate can block a merge or publish a finding.
- Review [Prowl governance](PROWL_GOVERNANCE.md) before enabling live CI: risk scoring and risky-action approvals default to `shadow`, which records decisions without enforcing them.

## Implementation sequence

1. Add the source-only PR workflow above and publish its SARIF and JSON as advisory output.
2. Add a durable CI scan record and service authentication with idempotent submission, polling, cancellation, and final artifacts. Preserve the action ledger across worker restarts.
3. Add a source snapshot handoff that records a digest, excludes secrets and build output, and makes the approved checkout read-only to Lavi. Bind it to the deployed commit and reject a changed snapshot.
4. Run Lavi live scans against an approved staging deployment. Reuse the existing tester process, specialist budgets, evidence ledger, and independent verifier.
5. Start in advisory mode. Use the [Judah harness](../harness/README.md) to compare verified recall, false positives, duration, spend, and scope violations against Strix on authorized lab targets. Make the live check required only after its failure and stop states are reliable.
6. Add patch proposals and retests after the scan result contract and proof gate are stable.

## Acceptance criteria for the live CI path

- Re-running the same repository, commit, target, and policy resumes or returns one job rather than launching duplicate probes.
- A worker restart preserves the job state; incomplete actions are reconciled before retry.
- Every published finding names a fresh verifier receipt and the source commit and target it applies to.
- A timed-out, budget-stopped, or failed run has a visible non-clean state and a useful stop reason.
- Fork PRs never receive live-target credentials or deployment secrets.
- Tests cover verified finding, false lead, partial coverage, scan error, duplicate submission, scope rejection, and worker restart.
