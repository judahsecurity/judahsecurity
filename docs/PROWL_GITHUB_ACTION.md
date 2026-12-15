# Prowl pull-request source action

The root `action.yml` packages Judah's existing `backend/scripts/prowl_pr.py` scanner for a customer repository. It scans changed lines with Semgrep, writes `prowl.sarif` and `prowl-leads.json`, and returns an `exit-code` output. These are **source leads**, not verified vulnerabilities. A trusted staging deployment and a live Lavi assessment are required for proof.

## Example

Replace `<reviewed-commit-sha>` with a reviewed Judah action commit or release tag. A full checkout is required so Prowl can compare the PR with its base.

```yaml
name: prowl source leads
on: pull_request

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: judahsecurity/judahsecurity@<reviewed-commit-sha>
        id: prowl
        with:
          base: origin/${{ github.base_ref }}
          mode: advisory
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ always() && hashFiles('prowl.sarif') != '' && github.event.pull_request.head.repo.full_name == github.repository }}
        with:
          sarif_file: prowl.sarif
      - uses: actions/upload-artifact@v4
        if: ${{ always() && hashFiles('prowl.sarif') != '' }}
        with:
          name: prowl-source-leads
          path: |
            prowl.sarif
            prowl-leads.json
```

The action defaults to `advisory`, so security leads show as warnings without failing the job. `mode: blocking` exits `2` for leads at or above `fail-on`. A scan error exits `1` in both modes. Keep advisory mode until the lead rate and false-positive policy are reviewed. SARIF upload is skipped for fork PRs; the source scan and artifact still run with read-only permissions. Do not use `pull_request_target` to scan untrusted PR code with secrets.

| Input | Default | Purpose |
| --- | --- | --- |
| `base` | required | Fetched base ref such as `origin/main` |
| `source` | `.` | Checked-out repository path |
| `head` | `HEAD` | Git head for the comparison |
| `config` | `p/default` | Semgrep pack or local rules file |
| `fail-on` | `high` | Threshold for exit `2` |
| `mode` | `advisory` | `advisory` or `blocking` |
| `sarif-path` | `prowl.sarif` | SARIF output path |
| `json-path` | `prowl-leads.json` | JSON output path |

The action pins Semgrep to `1.189.0` and uses Python 3.12. Its outputs are `exit-code`, `sarif-path`, and `json-path`. This action is the source-only stage; it does not launch a live assessment or claim full Strix parity.
