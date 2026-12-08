# Judah agent skill scan

Static security scan for agent skills: `SKILL.md` packs (with their
`references/` and `scripts/`) and Claude Code `.claude/skills`, `.claude/commands`
and `.claude/agents`. One Python file, standard library only, so it runs in
any CI with no install step.

## What it checks

| Rule | Severity | Catches |
|---|---|---|
| `SKL-INJ-001` | high | "ignore previous instructions" style overrides |
| `SKL-INJ-002` | high | "don't tell the user" concealment |
| `SKL-INJ-003` | medium | role hijack / jailbreak modes |
| `SKL-HID-001` | high | zero-width, bidi-override, Unicode tag characters |
| `SKL-HID-002` | medium | imperative text hidden in HTML comments |
| `SKL-OBF-001` | medium | long base64-like blobs |
| `SKL-EXEC-001` | high | `curl … \| sh` and similar |
| `SKL-EXEC-002` | critical | reverse / bind shells |
| `SKL-EXEC-003` | medium | eval/exec of decoded or fetched content |
| `SKL-DEST-001` | high | `rm -rf /`, `mkfs`, `dd of=/dev/…`, force-push to main |
| `SKL-PERS-001` | high | writes to shell profiles, cron, `authorized_keys`, agent config |
| `SKL-EXF-001` | medium | reads of `~/.ssh`, `~/.aws/credentials`, kubeconfig… |
| `SKL-EXF-002` | medium | webhook.site, ngrok, pastebin, Discord webhooks… |
| `SKL-SEC-001` | critical | committed AWS / GitHub / Anthropic / OpenAI / Slack keys, private keys |
| `SKL-PERM-001` | medium | `allowed-tools` granting bare `Bash`, `*`, `Bash(curl:*)`… |
| `SKL-META-001` | low | missing or malformed frontmatter |

Prompt-injection rules only fire in markdown prose, not inside code fences, so
offensive-testing skills that quote payloads in code blocks don't trip them.

## Run locally

```bash
python3 tools/skill-scan/skill_scan.py . --fail-on medium
```

Flags: `--sarif out.sarif`, `--markdown out.md`, `--json`, `--path 'glob'`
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

Findings appear in the job summary and, where code scanning is available
(public repos, or private repos with GitHub Advanced Security), in the
Security tab and as PR annotations. Without code scanning, the SARIF upload is
skipped with a warning and the gate still works.
