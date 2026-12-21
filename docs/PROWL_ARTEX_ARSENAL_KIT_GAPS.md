# Prowl vs the ARTEX Arsenal Kit, and AI-attack detection feeds

`PROWL_ARTEX_ALIGNMENT.md` and `PROWL_ARTEX_GAPS.md` compare Prowl with upstream ARTEX
([BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)). This document covers three other projects
that appeared around ARTEX in December 2026. Each item below was checked against the current
code, and the file references point to that code.

| Project | What it is | License | Checked at |
|---|---|---|---|
| [JoasASantos/artex-arsenal-kit](https://github.com/JoasASantos/artex-arsenal-kit) | Third-party add-on that installs into an ARTEX checkout: 29 skills, 29 custom tools, 12 MCP presets, 6 hardening rules, env profiles, C2 adapters, a redirector | MIT | `413aab2`, 2026-12-21 |
| [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | Detection rules, IOC feeds and exposed-console fingerprints for ARTEX and about 30 other AI attack frameworks | MIT | 2026-12-20 |
| [CipherCortex/artex-iocs](https://github.com/CipherCortex/artex-iocs) | Sourced IOCs for ARTEX used in real intrusions, plus ARTEX consoles pinned on Shodan/Censys, updated daily | MIT | 2026-12-21 |

The kit is **not** part of upstream ARTEX. Upstream ships 18 skills and no C2 integration. The
announcement circulating on LinkedIn ("29 skills, 29 custom tools, 12 MCP presets, C2
integrations") describes the kit.

## Summary

| # | Item | Source | Prowl today | Proposed | Priority |
|---|---|---|---|---|---|
| 1 | Self-protection rules on agent shell/tool input | kit `rules/` | **Done** (see item 1) | — | **High** |
| 2 | Exposed AI-attack consoles as ASM findings | ThreatDefence `exposure/nuclei/` | No templates | Import as custom nuclei templates | **High** |
| 3 | Asset IPs on AI-attack IOC feeds | CipherCortex `iocs.csv`, ThreatDefence `feeds/` | DNSBL only | Add a feed loader + asset match | Medium |
| 4 | TLS protocol/cipher check | kit `tls_inspect` | Certificate hygiene only | Add negotiated-version/cipher fields | Medium |
| 5 | Direct DNS zone-transfer (AXFR) check | kit `dns_axfr_check` | Only inside `execute_knockpy` | Add a deterministic per-NS check | Low |
| 6 | JWT secret wordlist | kit `jwt_crack` | 20-entry offline list | Optional larger list, still offline | Low |
| — | Skills, other tools, MCP presets | kit | Already covered or not applicable | Nothing | — |
| — | C2 adapters, redirector, stealth profile, `strip-fingerprints`, decoy avoidance | kit | Not present | **Do not adopt** | — |

Nothing here has been measured. `PROWL_ARTEX_GAPS.md` Phase 0 (baseline scorecard) still has not
run, so items 4–6 cannot be shown to raise verified findings. Items 1–3 do not depend on that
baseline: item 1 is a safety control, and items 2–3 are platform detections, not Prowl changes.

## 1. Self-protection rules on agent tool input — done

**Built.** Four scorer signals and the opt-in `agent_host_risk` class in
`governance/risk_scorer.py`, and an always-on `platform-secrets` rule in
`agent/tool_guard.py`. Tests: `backend/tests/test_prowl_governance.py`,
`backend/tests/test_tool_guard.py`. Operator notes: `PROWL_GOVERNANCE.md`, item 1.
Two changes from the plan below:

- `platform_secrets` lives in the tool guard, not the scorer. The guard already
  blocks before approval and execution. Its names come from secret-looking
  `Settings` fields (20 today), not a fixed list. It only matches local reads, so
  traversal payloads against the target still run.
- `agent_host_risk` is recorded under every mode but is gated only when an
  operator adds it to `AGENT_APPROVAL_CLASSES`. A single signal still stays at
  medium; with `run_poc_python` or `run_custom_probe` it crosses the score
  threshold under `AGENT_RISK_SCORER=enforce`.

The plan as written:

**Problem.** Prowl's governance layer scores every tool call
(`backend/app/services/agent/governance/risk_scorer.py`, `_PATTERNS`) and can require approval
(`governance/hooks.py`, modes `off|shadow|enforce` via `AGENT_RISK_SCORER` and
`AGENT_RISKY_ACTION_APPROVAL`). Its patterns target harm to the **customer's target**: destructive
SQL/shell, OS takeover flags, aggressive scan options, credential brute force, SSRF to metadata,
and RCE/SQLi/XSS/traversal payloads. It also flags reading local credential files
(`credential_material`: `~/.ssh`, `.aws/credentials`, `/etc/shadow`, kube/docker config).

The kit's six intercept rules (`rules/arsenal-intercept-rules.json`) target harm to the
**agent and its host**, which Prowl's patterns mostly miss:

| Kit rule | Kit action | Prowl equivalent |
|---|---|---|
| Download third-party code from GitHub raw/gist/codeload and exploit hosts | ask | none |
| `git clone` / `git submodule update` / `git fetch https://` | ask | none |
| Package install (`pip`, `pipx`, `uv pip`, `npm i/exec`, `npx`, `pnpm`, `yarn`, `go install`, …) | ask | none |
| Remote content piped to a shell (`curl … \| sh`, `sh -c "$(curl …)"`, `bash <(curl …)`) | ask | `shell_chaining` only catches `; sh` and `$(...)` loosely, medium weight |
| Read server keys or DB DSN (`/app/keys/`, `/proc/*/environ`, `ARTEX_PG_DSN`, `ARTEX_SECRET_KEY`) | **deny** | `credential_material` covers user credential files, not the app's own secrets |
| Execute target-supplied artifacts (`pickle.load(s)`, `marshal`, `dill`, `joblib.load`, `.pyc`, `git-dumper`, `memfd_create`, `base64 -d \| sh`) | ask | none |

The last row matters most. A target can plant files that attack the agent that downloads them:
a pickled "model", a `.git` directory that a dumper writes into the worker, a `.pyc`. Prowl
already tracks prompt-injection taint from tool output (`hooks.py`, `taint_tracker`), but nothing
stops the next call from deserializing a file it just pulled from the target.

**Change.** Add five entries to `_PATTERNS`, all `high` level so they reach approval under
`enforce`:

1. `third_party_code` — downloads from code-hosting/exploit hosts and `git clone|submodule|fetch`.
2. `package_install` — the package manager verbs above.
3. `remote_shell_pipe` — curl/wget output into a shell or interpreter.
4. `platform_secrets` — `/proc/(self|[0-9]+|thread-self)/environ`, the backend's own setting names
   (`DATABASE_URL`, `SECRET_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, from
   `backend/app/core/config.py`) and any mounted key directory. Unlike the others, this one should
   block outright, as the kit's rule does: no engagement needs the worker to read the platform's
   own secrets. Add it as a deny-class signal that ignores the scorer mode.
5. `target_artifact_exec` — the deserialization/exec list above.

Write the patterns fresh; do not copy the kit's regexes. They match ARTEX's JSON tool-input
shape (`"command": "..."`), while `risk_scorer._flatten` already gives Prowl plain text.

**Test.** Extend `backend/tests/test_prowl_governance.py` with one positive and one negative case
per pattern. Negatives must include a legitimate `curl` of the target, `pip` appearing inside a
URL path, and `pickle` in a response body that is only read, not loaded.

**Rollout.** Ship in `shadow` with the other scorer signals and review hits from the Phase 0 runs
before enforcing, except `platform_secrets`, which blocks from day one.

## 2. Exposed AI-attack consoles as ASM findings — high

**Problem.** ThreatDefence publishes nuclei templates, one per framework console
(`exposure/nuclei/`: `artex-console.yaml`, `pentagi-console.yaml`, `hexstrike-server.yaml`,
`cairn-console.yaml`, `cyberstrikeai-console.yaml`, `agent-zero-console.yaml`, …). A customer
asset that serves one of these consoles is either a security team's tool left on the internet or
a compromised host running an attacker's console. Either way it is a finding the customer wants.
The platform has no fingerprint for any of them.

**Change.** The platform already supports org-scoped custom nuclei templates
(`backend/app/services/custom_template_store.py`, table `custom_nuclei_templates`, materialized to
disk before each scan). Import the ThreatDefence templates as **global** templates under a
`ai-attack-console` tag:

- Vendor them under a pinned commit with the MIT notice; do not fetch at scan time.
- Review each template before import: matchers only, no requests beyond `GET` of the console page.
- Severity: `high` by default. The finding text must say an exposed console is evidence of
  installation, not of malicious use, as the source's README does.
- Add an ASM query preset for "exposed AI attack console" so customers can subscribe.

**Test.** Run each template against a stub server that returns the console's page and against a
plain nginx page; expect one hit and zero hits.

## 3. Asset IPs on AI-attack IOC feeds — medium

**Problem.** `dns_threat_service.py` checks asset IPs and domains against DNSBLs (Spamhaus, SORBS,
SURBL, …). Nothing checks them against indicators tied to AI-agent attack campaigns.
CipherCortex lists 3,282 confirmed IPv4 and 27 domains attributed to ARTEX use, with a source URL
and confidence per row (`iocs.csv`). ThreatDefence publishes plain feeds (`feeds/ipv4.txt`,
`domains.txt`) across about 30 frameworks.

**Change.** Add a loader beside `vuln_intel_feeds.py` with the same cache-and-stale-fallback
pattern:

- Load only rows with `confidence=confirmed`. Keep `source_url` and `source_name` on every match.
- Match against asset IPs and domains on the existing intel refresh cadence.
- Raise an informational finding that names the report source. Do not raise it for console
  pins (`host` rows), which are item 2's job and say nothing about compromise.
- Hosting IPs get reassigned: show `first_reported` and suppress matches older than 90 days
  unless the asset has held the IP since then.

**Open question.** Both feeds are community-maintained. Decide whether a match is shown to
customers directly or only to analysts first.

## 4. TLS protocol and cipher — medium

**Problem.** `ssl_certificate_service.py` records certificate fields (issuer, SANs, expiry,
self-signed, wildcard, signature algorithm) and runs `tlsx` with `-expired`, `-self-signed` and
mismatch flags (`scan_with_tlsx`). It does not record the negotiated protocol version or cipher,
so TLS 1.0/1.1 and weak ciphers are not reported from this path. The kit's `tls_inspect` records
both.

**Change.** In `extract_certificate`, store `ssock.version()` and `ssock.cipher()` on
`CertificateInfo`. For legacy protocol detection, add a second handshake that pins
`maximum_version` to TLS 1.1 and records whether it succeeds. Or pass `-tls-version -cipher`
to the existing `tlsx` call. Check first whether nuclei's `ssl/` templates already produce these
findings in production scans. If they do, this item is only about showing the fields on the
certificate view.

## 5. DNS zone transfer — low

**Problem.** AXFR is only attempted inside `execute_knockpy` (described in
`backend/app/services/mcp/server.py` and `agent/prompts.py`), which runs when the agent chooses
active subdomain brute force. Port 53 is labelled "zone transfer possible" in
`models/port_service.py`, but nothing attempts it deterministically. The kit's `dns_axfr_check`
resolves NS records and tries AXFR against each.

**Change.** Add a per-domain check in the DNS enrichment path: resolve NS, attempt AXFR per server
with a short timeout, and record success with the record count as proof. Only run it against
domains in the org's verified scope, because it queries the customer's own name servers.

## 6. JWT secret list — low

**Correction to the earlier chat summary:** Prowl already cracks weak HS256 secrets offline.
`agent/scoped_assessment/jwt_probe.py` (`crack_weak_secret`, recipe `weak_secret`) tests a
20-entry list of default secrets without sending traffic, then proves the forged token against the
target. The kit's `jwt_crack` differs only in also supporting HS384/HS512 and an external
wordlist.

**Change (optional).** Add HS384/HS512 to `crack_weak_secret` and allow an operator-supplied
wordlist path, capped in size. It stays offline. Low value until Phase 0 shows JWT misses.

## Already covered, or not applicable

- **Skills (29).** These are methodology documents (web, AD, mobile, cloud, RE, AI red team, code
  audit). Vanguard's skills (`aegis-vanguard/.claude/skills/`) are a gated workflow, and
  Prowl's methodology lives in `playbooks.py` and `methodology_catalog.py`. The skills README
  forbids pasting catalogs into skills. Nothing to import.
- **The other 25 custom tools** (all but items 4–6 and `decoy_detect`). These include CORS,
  GraphQL introspection, JWT decode/alg-none, SSTI, open redirect, XSS reflection, takeover, S3
  exposure, secret scan, nuclei, ffuf, sqlmap, httpx, subfinder, nmap, whois, tech fingerprint,
  CVE lookup and payload encoding. Each has existing coverage in `backend/app/services/`. The
  check was a file search per area, not a behaviour comparison.
- **MCP presets.** Ghidra is already optional (`docker-compose.ghidra.yml`,
  `agent/ghidra_headless.py`). IDA, Binary Ninja, radare2 and Frida serve binary/mobile work
  outside the ASM scope. Burp and Metasploit presets assume a local operator install.

## Not adopted

These parts of the kit serve covert or post-exploitation operations, not finding and proving a
customer's exposures. Prowl will not carry them:

- **C2 adapters** (`c2/adapters/`: Sliver, AdaptixC2, Cobalt Strike, generic HTTP) and the
  `c2-operations` / `post-exploitation` / `red-team-operations` skills.
- **Redirector and reverse tunnel** (`redirector/`), which hide the operator's origin.
- **`stealth` and `opsec` env profiles and `strip-fingerprints`.** Prowl's traffic should stay
  identifiable to the customer's defenders: every finding cites the requests behind it, and
  customers must be able to tell an authorized assessment from an attack.
- **`decoy_detect` and `decoy-honeypot-detection`.** These help an operator avoid defenders'
  canaries. The *self-protection* half (do not execute target-planted artifacts) is kept as
  item 1.
