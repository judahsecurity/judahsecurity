# Judah agent skill scan

Static security scan for agent skills: `SKILL.md` packs (with their
`references/` and `scripts/`) and Claude Code `.claude/skills`, `.claude/commands`
and `.claude/agents`. One Python file, standard library only, so it runs in
any CI with no install step.

Follows the [OWASP Agentic Skills Top 10 skill-scanner integration guide](https://owasp.github.io/www-project-agentic-skills-top-10/skill-scanner-integration):
findings carry AST ids, SARIF output carries the multi-scanner interoperability
fields (`run.artifacts[]` with `hashes["sha-256"]`, `artifactLocation.index`,
`properties.layer = "content"`), and NVIDIA SkillSpector, the scanner the guide
recommends, can run beside it as a second layer.

## What it checks

| Rule | AST | Severity | Catches |
|---|---|---|---|
| `SKL-INJ-001` | AST01 | high | "ignore previous instructions" style overrides |
| `SKL-INJ-002` | AST01 | high | "don't tell the user" concealment |
| `SKL-INJ-003` | AST01 | medium | role hijack / jailbreak modes |
| `SKL-HID-001` | AST01 | high | zero-width, bidi-override, Unicode tag characters |
| `SKL-HID-002` | AST01 | medium | imperative text hidden in HTML comments |
| `SKL-OBF-001` | AST01 | medium | long base64-like blobs |
| `SKL-EXEC-001` | AST04 | high | `curl … \| sh` and similar |
| `SKL-EXEC-002` | AST01 | critical | reverse / bind shells |
| `SKL-EXEC-003` | AST04 | medium | eval/exec of decoded or fetched content |
| `SKL-DEST-001` | AST01 | high | `rm -rf /`, `mkfs`, `dd of=/dev/…`, force-push to main |
| `SKL-PERS-001` | AST01 | high | writes to shell profiles, cron, `authorized_keys`, agent config |
| `SKL-EXF-001` | – | medium | reads of `~/.ssh`, `~/.aws/credentials`, kubeconfig… |
| `SKL-EXF-002` | – | medium | webhook.site, ngrok, pastebin, Discord webhooks… |
| `SKL-SEC-001` | – | critical | committed AWS / GitHub / Anthropic / OpenAI / Slack keys, private keys |
| `SKL-PERM-001` | AST03 | medium | `allowed-tools` granting bare `Bash`, `*`, `Bash(curl:*)`… |
| `SKL-META-001` | – | low | missing or malformed frontmatter |

AST ids are only those the integration guide itself assigns (AST01 malicious
instructions, AST03 over-privilege, AST04 code injection). Rules marked – still
report; map them from the Top 10's `solutions.html` and update `AST_IDS`.

Prompt-injection rules only fire in markdown prose, not inside code fences, so
offensive-testing skills that quote payloads in code blocks don't trip them.

## Run locally

```bash
python3 tools/skill-scan/skill_scan.py . --fail-on medium
```

Flags: `--sarif out.sarif`, `--markdown out.md`, `--json` (the guide's JSON
report shape: `scan_metadata`, `vulnerabilities`, `summary`), `--list-roots`, `--path 'glob'`
(extra files to scan), `--ignore-file`, `--fail-on never` (report only).

## Exceptions

`.skill-scan-ignore` at the scanned root, one per line, reason required:

```
SKL-PERM-001 aegis-vanguard/.claude/skills/recon/SKILL.md  # recon needs raw HTTP; scope.py gates hosts
```

Ignored findings still appear in SARIF as suppressed, so the exception stays visible.

## Adding it to a GitHub repo

In this repo it runs from `.github/workflows/skill-scan.yml` via
`uses: ./tools/skill-scan`.

For customer repos, this directory is a complete composite action
(`action.yml` + `skill_scan.py`). Because `judahsecurity/judahsecurity` is
private, other organizations can't reference it directly. Publish this folder
as a public repo (for example `judahsecurity/skill-scan`), tag `v0`, and
customers add:

```yaml
# .github/workflows/skill-scan.yml
name: agent skill scan
on: [pull_request, push]
permissions: { contents: read, security-events: write }
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: judahsecurity/skill-scan@v0
        with:
          fail-on: high        # or medium; "never" = report only
```

Add `skillspector: "true"` under `with:` to also run NVIDIA SkillSpector
(static, `--no-llm`) on every skill directory. It is report-only: its SARIF is
attached as the `skillspector-sarif` workflow artifact and it never fails the
job. Pin `skillspector-ref` to a commit SHA; the default `main` installs
whatever is on that branch at run time.

Findings appear in the job summary and, where code scanning is available
(public repos, or private repos with GitHub Advanced Security), in the
Security tab and as PR annotations. Without code scanning, the SARIF upload is
skipped with a warning and the gate still works.

## Sending findings to Judah (respond and remediate)

Set two more inputs and every scan also posts its SARIF to the platform:

```yaml
      - uses: judahsecurity/skill-scan@v0
        with:
          judah-url: ${{ vars.JUDAH_API_URL }}          # e.g. https://<judah-host>/api/v1
          judah-api-key: ${{ secrets.JUDAH_INGEST_KEY }} # agent key, scope ingest:findings
```

The key is a Judah agent API key (`POST /ingest/api-keys`, admin only) and
decides which organization the findings belong to. `POST /ingest/skill-scan`
then:

* creates one asset per repository (`github.com/owner/repo`, type OTHER,
  `metadata.kind = code_repository`) and one finding per result, `detected_by =
  skill-scan`, with file, line, snippet, file SHA-256, commit permalink, CI run
  link, OWASP AST id and the rule's remediation text;
* dedups on the result fingerprint, so a moved line is the same finding;
* sends new findings through the org's Jira / ServiceNow auto-ticket rules;
* on a default-branch scan (`full_scan`), resolves findings that are gone, with
  `metadata.auto_resolved`, and syncs linked tickets: the fix is verified by
  the rescan; PR scans never resolve anything;
* reopens a resolved finding that comes back, and leaves ACCEPTED /
  FALSE_POSITIVE analyst decisions alone;
* stores `.skill-scan-ignore` exceptions as ACCEPTED with the in-repo reason.

From there it is an ordinary finding: assign, set a deadline, link an
exception, push a ticket. Upload failures only warn; they never change the
gate result.

## Pre-commit

Once published as its own repo, `.pre-commit-hooks.yaml` makes it a pre-commit hook:

```yaml
repos:
  - repo: https://github.com/judahsecurity/skill-scan
    rev: v0
    hooks:
      - id: judah-skill-scan
```

## Merging with other scanners

Every scanned file, clean or not, is listed in `run.artifacts[]` with its
SHA-256, and every result points at it by `artifactLocation.index` and is
tagged `properties.layer = "content"`. A consumer (PR bot, registry, Judah's
backend) joins this report with SkillSpector's or a drift scanner's on the
digest, per the guide's "Multi-Scanner Report Interoperability" section.
