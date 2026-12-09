# Source-aware Prowl

Prowl can test a live target with its source code next to it. Static-analysis hits are treated as leads. The live specialists then try to prove them on the running application, and they can read the code behind any surface they test.

## Agent runs with a source checkout

1. Put checkouts under one directory on the backend host. Set `AGENT_SOURCE_ROOT` to that directory.
2. Start an agent run with `source_ref` set to the checkout's path relative to that root:

   ```json
   POST /api/v1/agent/query
   {"question": "Assess https://shop.example.com", "target": "https://shop.example.com",
    "mode": "agent", "source_ref": "shop"}
   ```

   A `source_ref` that is absolute or contains `..`, or that resolves outside the root, is rejected with a 400. Models and API callers can only reach code under the root.

3. Early in the run, while the browser crawl proceeds, the tester loop calls `scan_source_leads`. It runs semgrep (`AGENT_SOURCE_SEMGREP_CONFIG`, default `p/default`) over the checkout. Each hit becomes an open hypothesis:
   - It is assigned to the specialist that can prove it live: `sqli`, `xss`, `server_injection`, `ssrf`, `api_authz`, `auth_logic`, `secrets_hunter` or `injection`.
   - It carries `file:line`, the rule, the CWE, and the HTTP route that reaches the sink when the code declares one (Flask, FastAPI, Django, Express, Spring, Go or Rails).
   - Its target is the live URL for that route.
4. Every specialist gets `read_source_file` and `grep_source` for the checkout. `code_sast` also gets `scan_source_leads` and can re-scan a subset of paths.

Leads are not findings. A lead still needs a live proof and an independent verifier. A finding filed from source alone stays `source_verified` and is capped at medium.

## Pull-request scan (headless)

`backend/scripts/prowl_pr.py` scans what a pull request changes. It needs no platform, database or model key, and writes SARIF for GitHub code scanning.

```bash
python backend/scripts/prowl_pr.py --source . --base origin/main --sarif prowl.sarif --fail-on high
```

| Exit | Meaning |
| --- | --- |
| 0 | No lead at or above `--fail-on` |
| 1 | Fatal: semgrep missing, git diff failed, or semgrep could not load its rules |
| 2 | At least one lead at or above `--fail-on` |

With `--base`, only leads on lines the PR adds or modifies are reported. Use `--whole-files` to report every lead in the changed files. `--config` accepts a registry pack or a local rules file, which is useful when CI can't reach semgrep.dev.

```yaml
name: prowl-pr
on: pull_request
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions: {contents: read, security-events: write}
    steps:
      - uses: actions/checkout@v4
        with: {fetch-depth: 0}
      - uses: actions/setup-python@v5
        with: {python-version: "3.11"}
      - run: pip install semgrep
      - run: python backend/scripts/prowl_pr.py --source . --base origin/${{ github.base_ref }} --sarif prowl.sarif --fail-on high
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with: {sarif_file: prowl.sarif}
```

The PR scan is static only. To prove a PR's leads against a running preview environment, start a source-aware agent run on that preview with `source_ref`.
