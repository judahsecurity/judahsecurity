# aegis-scan: dynamic scanning in CI pipelines

`aegis-scan` asks the Judah platform to run an Aegis Prowl assessment of a
**running** app (a preview deploy, staging, or a nightly environment), waits
for it, saves the results, and exits with a code your pipeline can gate on.

The scan runs on the platform's agent workers with the same proof gates as any
other Prowl run. CI only queues it and reads the result.

| Exit code | Meaning |
|---|---|
| `0` | Scan finished, no **new verified** finding at or above `--fail-on` |
| `2` | One or more new verified findings at or above `--fail-on` |
| `1` | Refused, errored, cancelled, timed out, or incomplete with `--fail-on-incomplete` |

The build never fails on:
- **unverified findings**, such as source-only ones. They are reported as SARIF
  `note`s.
- **baseline findings**: findings Prowl had already published for the same
  asset before this scan, whatever their status, unless it is `resolved`. A
  resolved finding that comes back is a regression and does fail.
  `--include-baseline` turns this off.

Evidence and proof-of-concept requests stay on the platform. CI output has
titles, severity, URL and a link, because CI logs are widely readable and
captured responses can hold secrets.

## One-time setup (platform admin)

1. Create an agent API key with the `pipeline:scan` scope:
   `POST /api/v1/ingest/api-keys` with `{"name": "ci-acme-app", "agent_type": "ci_cd", "scopes": ["pipeline:scan"]}`.
   Scans run as the admin or analyst who created the key, and stop if that
   person loses analyst access.
2. Say which assets the key may scan:
   `PUT /api/v1/pipeline/keys/{key_id}/assets` with `{"asset_ids": [123]}`.
   A domain asset covers its subdomains, so registering `preview.example.com`
   allows `pr-42.preview.example.com`. A key with no assets can scan nothing.
3. The organization's Rules of Engagement still apply to every target, at
   queue time and before every turn.

## GitHub Actions

```yaml
name: dynamic scan
on:
  pull_request:

permissions:
  contents: read
  security-events: write   # SARIF upload

jobs:
  dast:
    runs-on: ubuntu-latest
    needs: deploy-preview          # your job that publishes the preview URL
    steps:
      - uses: actions/checkout@v4
      - uses: judahsecurity/judahsecurity/.github/actions/aegis-scan@main
        with:
          target: https://pr-${{ github.event.number }}.preview.example.com
          api-url: ${{ vars.AEGIS_API_URL }}
          api-key: ${{ secrets.AEGIS_API_KEY }}
          profile: pr
          fail-on: high
```

For a nightly run against staging use `profile: nightly` and
`fail-on-incomplete: "true"`.

## GitLab CI, Jenkins, anything else

Python 3.9+ and network access to the platform are all it needs.

```yaml
dast:
  stage: test
  image: python:3.12-slim
  script:
    - python3 tools/aegis-scan/aegis_scan.py run --target "$PREVIEW_URL" --profile pr --fail-on high
  artifacts:
    when: always
    paths: [aegis-results/]
```

Set `AEGIS_API_URL` and `AEGIS_API_KEY` (masked) as CI variables.

## Source-aware scans

Give the scan your code as well as the running app. Everything here is optional.

```yaml
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0              # so diff-base can be resolved
      - run: semgrep scan --config auto --json --output semgrep.json || true
      - uses: judahsecurity/judahsecurity/.github/actions/aegis-scan@main
        with:
          target: https://pr-${{ github.event.number }}.preview.example.com
          api-url: ${{ vars.AEGIS_API_URL }}
          api-key: ${{ secrets.AEGIS_API_KEY }}
          source: .
          diff-base: origin/${{ github.base_ref }}
          leads: semgrep.json
```

| Flag (input) | What Prowl does with it |
|---|---|
| `--source DIR` (`source`) | Maps the app's routes from code (FastAPI, Flask, Django, Express, Next.js, Spring, OpenAPI), including ones nothing links to, and reads handlers when a test needs it. Findings that map to a route get a `file:line` location in SARIF, so they show up on the right line in code scanning. |
| `--diff-base REF` (`diff-base`) | Tests the routes in files this change touched before anything else. |
| `--leads FILE` (`leads`) | Turns Semgrep JSON, SARIF (CodeQL and others), or Aegis `/code-scan` `findings.json` into hypotheses. Each one still has to be proven against the running app; a lead on its own never becomes a finding or fails the build. Up to 200 are sent, changed files and higher severity first. |

What is uploaded and what is not:

- Only text files under `DIR`. Left out: dependency and build directories
  (`node_modules`, `vendor`, `.venv`, `dist`, `build`, ...), tests, binaries,
  files over 2 MB, symlinks, and secret-looking files (`.env`, `*.pem`,
  `*.key`, `credentials*`, `*.tfvars`, `*.tfstate`, SQLite files, ...). Check
  the CLI's "Source:" log line for the counts.
- The archive must be under 50 MiB compressed. Point `--source` at the app's
  directory in a monorepo.
- The platform reads the code; it never runs or builds it. The code is
  deleted when the scan ends, and within 24 hours at the latest.
- The scan waits for the upload for up to 30 minutes, then is cancelled.

## Profiles

| Profile | Turns | Spend cap | Time cap | Depth |
|---|---|---|---|---|
| `pr` | 2 | $5 | 15 min | standard |
| `nightly` | 4 | $15 | 60 min | deep |

`--max-spend-usd` and `--max-seconds` can lower these caps, never raise them.
Pipeline scans use read and probe actions only. Tests that would change state
or need an operator's approval are skipped and reported as blocked coverage.

## Re-running and cancelling

- **Re-running a step** in the same CI run attempt reuses the same scan.
  The key comes from the CI run id, attempt and target; override it with
  `--idempotency-key`.
- **Giving up:** if the CLI stops waiting (`--wait-seconds`, or Ctrl-C), it
  cancels the scan. A running scan stops within about 30 seconds.
- **Concurrency limit:** each key can have at most 3 scans queued or running.

## API

All calls use `X-API-Key: tfasm_...`.

| Method | Path | |
|---|---|---|
| `POST` | `/api/v1/pipeline/scans` | Queue a scan; returns `job_id` (202) |
| `GET` | `/api/v1/pipeline/scans/{job_id}` | Status, turns, spend |
| `GET` | `/api/v1/pipeline/scans/{job_id}/results?format=json\|sarif` | Findings so far |
| `POST` | `/api/v1/pipeline/scans/{job_id}/source` | Upload the `.tar.gz` source (when queued with `with_source: true`); once only |
| `POST` | `/api/v1/pipeline/scans/{job_id}/cancel` | Cancel |

A scan queued with `"with_source": true` has status `awaiting_source` until
the upload arrives. `changed_files` (paths relative to the uploaded root) and
`leads` (`file`, `line`, `rule`, `category`, `title`, `message`, `severity`,
`tool`) go in the same `POST /scans` body and need `with_source`.
