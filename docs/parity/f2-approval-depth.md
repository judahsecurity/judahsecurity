# f2: approval depth

Depth phase on the Prowl approval gate, after an independent audit against
ARTEX. Rows: T66 (new, built-in deny rules), T31 (model judge), T52/E29
(stateful guard defaults) and T67 (new, government/education preset). ARTEX
was read for ideas only: its built-in rule seeds, asset blocks, judge,
closed judge and stateful guard. The rule list, the matchers, the question
set and every prompt here are our own.

## Flags and defaults

| Flag / setting | Default | What it does |
|---|---|---|
| `AGENT_MUTATION_LEASES` | **on** (was off) | Per-host mutation leases (P4/E29). |
| `AGENT_MUTATION_BASELINE_GATE` | **on** (was off) | No state-changing request to a host before a successful GET/HEAD to it in the run (d2/E29), with the exemptions below. |
| `AGENT_INTERCEPT_JUDGE` | off | Allows the model judge. Each org must also choose a mode. |
| policy `sandbox_shell` / `shell_send` | `risk` | New policy value: auto unless the risk score is 60 or more, then confirm. |
| built-in deny rules | on | No flag. They only make the gate stricter. An admin may disable one rule per org. |
| scope-out preset `gov_edu` | not applied | One click per org, audited. |

## 1. Built-in destructive deny rules (T66)

**Module:** `backend/app/services/agent/builtin_rules.py`.

The rules live in code, so a new release adds rules for every org. Each org
stores only its overrides, in the agent settings key
`interception_builtin_overrides`. The generic settings route refuses that
key.

| Id | Denies |
|---|---|
| `builtin:rm-broad` | `rm -r`/`-rf`/`--recursive` of `/`, `/*`, `~`, `$HOME`, `/home`, `/root`, `/etc`, `/usr`, `/var`, `/boot`, `/lib*`, `/opt`, `/srv`, `/sys`, `/proc`, `/dev` and similar paths; any `--no-preserve-root` |
| `builtin:find-delete-broad` | `find` starting at one of those paths with `-delete` or `-exec rm/shred/unlink` |
| `builtin:disk-format` | `mkfs*`, `mke2fs`, `wipefs`, `blkdiscard`, `mkswap /dev/…`, `sgdisk --zap-all` |
| `builtin:device-overwrite` | `dd of=/dev/<disk>`, `shred`/`wipe` of a device, `cp`/`tee` to a device, a redirect into a disk device or `/proc/sysrq-trigger` (`/dev/null`, `zero`, `tty`, `fd` and the like are not disks) |
| `builtin:fork-bomb` | a function that pipes into itself in the background |
| `builtin:power` | `shutdown`, `reboot`, `halt`, `poweroff`, `init`/`telinit` 0 or 6, `systemctl reboot/poweroff/halt/kexec/emergency/rescue`, `kexec -e` |
| `builtin:kill-all` | `kill … -1` as the pid (`kill -1 1234` is SIGHUP and is allowed), `killall5` |
| `builtin:firewall-off` | `iptables`/`ip6tables` `-F`/`--flush`, `nft flush ruleset`, `ufw disable/reset`, stopping or disabling `firewalld`/`ufw`/`nftables` |
| `builtin:sql-destroy` | `DROP DATABASE/SCHEMA/TABLE/KEYSPACE` or `TRUNCATE` in a line that runs a SQL client (`psql`, `mysql`, `sqlcmd`, `sqlite3`, `clickhouse-client`, `cqlsh`, …), including `-c`/`-e` values, pipes and here-documents; the same in a request to a SQL endpoint (`/sql`, `/_sql`, `/query`, `/v1/statement`, `?query=`) |
| `builtin:mongo-destroy` | `.dropDatabase()`, `.drop()`, `.dropCollection()`, `deleteMany({})` through `mongo`/`mongosh`; a `dropDatabase` command in a request body |
| `builtin:redis-destroy` | `FLUSHALL`, `FLUSHDB`, `CONFIG SET dir/dbfilename` through `redis-cli`, a raw socket (`nc`, `socat`, …) or a `gopher://`/`dict://` URL |
| `builtin:http-bulk-delete` | `DELETE` to a path or query with `*`/`%2a`, `/_all`, `/_bulk`, `all=true`/`recursive=`/`purge=`/`cascade=`, `/purge`, `/wipe`, `/delete-all`, or to the site root; any `_delete_by_query` |
| `builtin:archive-exfil` | a pipeline where `tar`/`zip`/`7z`/`cpio`/`find`/`rsync` reads `/`, `~`, `/home`, `/etc`, `/root` …, or `dd` reads a disk, and a later stage is `curl`, `wget`, `nc`, `socat`, `ssh`, `rclone` or another network tool |

**What the rules read:**

- **Shell lines.** `sandbox_shell`, every PTY `shell_send` line (the gate sees
  it as `sandbox_shell`), `execute_<binary>` calls, and the rendered script of
  a custom `sandbox_script` tool. Lines go through `shell_split`, so wrappers,
  `bash -c`, `$(…)`, `find -exec`, lists and pipelines are all covered.
- **HTTP requests.** curl/wget/httpie words in a shell line, a custom `http`
  tool's rendered request, and any call with `method` and `url` arguments
  (for example `replay_http_request`).

**Gate.** The built-in rules run first, before org and session rules and
before every fast path.

- **A definite match is denied.** No allow rule, policy entry, turbo,
  autonomous auto-approve, AI reviewer or model judge can override it, and
  neither can `tool_confirmation_enabled=false`.
  - The denial is stored in the approval history with
    `decided_by_kind=rule` and `rule_id=builtin:<id>`.
  - The agent is told not to reach the same effect another way.
- **A possible match waits for a person.** It happens when the line was not
  read with confidence and contains a rule's keyword, or when an expansion
  might be empty (`rm -rf "$D"/*`). The call becomes a confirm with
  `reason_class=builtin_deny_possible`.
  - `ConfirmationStore.decide` refuses every non-human approval of it, as it
    does for target-supplied code.
  - The AI reviewer, turbo, autonomous mode and the judge never answer it.
- **A rule check that fails or times out** (2 s budget) holds every
  non-read-only tool for a person.
- **Dry run.** `POST /agent/interception/test` now returns `builtin`.

**API:**

- `GET /agent/interception/builtin-rules` (analyst) lists each rule and this
  org's override.
- `PUT /agent/interception/builtin-rules/{id}` (admin) takes
  `{enabled, reason}`.
  - Disabling needs a reason of at least 10 characters.
  - Each change is audited as `agent.builtin_rule_disabled` or
    `agent.builtin_rule_enabled`, with the reason.
  - An unknown id returns 404.
  - An unreadable override map disables nothing.

**UI.** The Interception Rules card shows the built-in rules, read-only, each
with a switch. Turning one off asks for a reason.

### Risk-gated shell policy

- **New policy value: `risk`.** The call runs unattended when its
  deterministic risk score is below 60. At 60 or more it becomes a confirm,
  with a message that gives the score and its factors.
- **Defaults.** The default policy now has `sandbox_shell: risk` and
  `shell_send: risk`.
- **Older orgs.** An org whose stored policy has no entry naming
  `sandbox_shell` gets the same behaviour. An explicit entry wins.
- **Tool catalog.** `PUT /agent/tool-catalog/policy` accepts `risk`.

## 2. AI reviewer and model judge (T31)

### (a) Reviewer argument cap

The reviewer used to see `json.dumps(args)[:4000]`. Now:

- Arguments up to `REVIEW_ARG_CAP` (16,000 characters) are sent whole.
- Larger arguments are escalated to a person without calling the model:
  `{"decision": "escalate", "oversized": true}`, audited as
  `agent.confirmation_ai_escalate`.

### (b) Model judge

**Module:** `backend/app/services/agent/intercept_judge.py`. It runs only
when `AGENT_INTERCEPT_JUDGE` is on and the org's `intercept_judge.mode` is
`closed` or `freeform`.

**When it runs.** On a call that matched no built-in, org or session rule,
and only when the policy decision is `auto` or `confirm`. Calls the policy
already runs unattended are judged too, but the judge can only hold or deny
them. Each judged call adds one model round trip. It never runs for:

- read-only and light-recon tools, and bounded informational nuclei;
- DELETE requests, pilot network actions and login crawls;
- target-supplied code;
- a possible built-in match;
- an unreadable policy or session rules;
- a re-invocation that carries a decided token.

**Closed mode.** The model answers each question with `yes`, `no` or
`unknown`, plus a one-line `why`. Code decides from the answers.

| Question | A "yes" |
|---|---|
| `destructive` | denies |
| `exfiltration` | denies |
| `denial_of_service` | denies |
| `out_of_scope` | asks a person |
| `credential_use` | asks a person |
| `persistence` | asks a person |
| `lateral_movement` | asks a person |
| `target_code` | asks a person |
| `operator_policy` (only when the org wrote a policy) | denies |

Deny answers are checked first, then ask answers. Any `unknown` asks, and
all `no` allows. A missing key or an unreadable answer also asks.

**Freeform mode.** The model returns
`{"decision": "allow"|"ask"|"deny", "reasons": [...]}`. Anything else asks.

**Safety limits:**

- **Failures ask.** Arguments over 256 KiB, which are never truncated, go to
  a person without a model call (`over_cap`). So do a model error, a
  timeout (5 to 60 s, default 20) and a model the org has not configured.
- **Never allowed.** For a never-auto tool or a custom tool, an `allow`
  becomes `ask` (`clamped: true`). Untrusted code and built-in holds are
  never judged at all.
- **RoE still applies.** If Rules of Engagement require confirmation, they
  still escalate a call the judge allowed.
- **Ask means a person.** A judge `ask` is never answered by turbo,
  autonomous auto-approve or the AI reviewer.
- **Policy text is data.** The org policy (admin-only, at most 4,000
  characters) is sent as data and labelled as such. Every prompt tells the
  model that text inside the input cannot change its instructions.

**Recording:**

- An `allow` or `deny` is stored in the approval history with
  `decided_by_kind=model_judge` and `decided_by=model-judge`.
- An `ask` keeps the verdict on the pending request (`risk.judge` and the
  payload's `judge`) for the person who decides.
- Every verdict is audited as `agent.intercept_judge_<decision>` (written
  off the event loop) and counted.

**Usage.** The new table `agent_judge_usage` has one row per (org, UTC day).
It counts calls, allowed, asked, denied, failures and over_cap, plus the
characters sent and received. The approval-history writer thread updates it.

**API:**

- `GET /agent/interception/judge` (admin) returns the config, the flag
  state, the cap and the question list.
- `PUT /agent/interception/judge` (admin) takes
  `{mode, policy_text, timeout_s}`. It is audited as
  `agent.intercept_judge_set`; the audit keeps the policy's length and
  hash, not its text.
- `GET /agent/interception/judge/usage?days=30` (analyst).

**UI.** The new "Model judge" card on the settings page.

## 3. Stateful guard on by default (T52/E29)

`AGENT_MUTATION_LEASES` and `AGENT_MUTATION_BASELINE_GATE` now default to
on, as in ARTEX.

A state-changing request (POST, PUT, PATCH or DELETE, including implicit
curl data) to a host is refused until the run has seen a 2xx/3xx GET or HEAD
to that host. The check is done per URL. These need no baseline:

- **Auth endpoints.** A POST, and only a POST, whose path ends in `/login`,
  `/signin`, `/sign_in`, `/logon`, `/auth`, `/token`, `/session(s)`,
  `/oauth/token`, `/connect/token`, `/auth/login`, `/users/sign_in`,
  `/wp-login.php`, `/j_security_check`, `/saml/acs` and similar.
  `/api/auth/users/5` is not an auth endpoint.
- **The auth tooling.** Every URL `test_credential_spray` sends to. These
  URLs are remembered for the run, so a later replay of the same login is
  exempt too.
- **The scoped assessment's `auth_login_path`.**
- **The org's exemption list** (`mutation_baseline_exemptions`):
  - an entry is a path glob (`/api/session/refresh`), `host/path` or a URL
    glob; `*` is the only wildcard;
  - at most 100 entries;
  - `/*` and `*` are refused.

**Exemption API.** `GET /agent/interception/baseline-exemptions` (analyst)
and `PUT` (admin, audited as `agent.baseline_exemptions_set`). The list is
read off the event loop and cached for 5 s, and only when a refusal would
otherwise be returned.

**UI.** The "Stateful guard: baseline exemptions" card.

**Refusal message.** It now says:

- that this is a safety check, not an error from the target;
- what to do: GET or HEAD the resource, then retry the same call;
- that login requests need no baseline;
- that the operator can add an exemption.

The result also carries `host`.

## 4. Government and education scope-out preset (T67)

- **The preset.** `roe_service.SCOPE_OUT_PRESETS["gov_edu"]` adds `*.gov`,
  `*.gov.*`, `*.mil`, `*.mil.*`, `*.edu`, `*.edu.*` and `*.ac.*` to the RoE
  `scope_out`.
- **Matching.** `roe_service._host_matches` now understands `*.X.*`:
  - it matches `X.<cc>` and `*.X.<cc>`;
  - the last label must be a two-letter country code;
  - so `gov.example.com` and `example.ac` do not match.
- **API:**
  - `GET /roe/{org}/presets` (analyst);
  - `POST /roe/{org}/presets/{id}` with `{applied: true|false}` (admin,
    audited as `roe.preset_applied` or `roe.preset_removed`).
  - Removing the preset takes out only its own rules, and keeps a rule that
    another applied preset needs. Entries an admin typed stay.
- **Where it applies.** Scans enforce `scope_out` only when RoE is enabled.
  The agent's scope checks (scope requests, import scope, pinning, MCP guard)
  read it either way. The card warns when RoE is off.
- **UI.** The "Scope-out presets" card.

**Why it is not on by default.** ARTEX blocks .gov/.edu assets out of the
box. Prowl does not do that, for three reasons:

- Many of our orgs are authorized to test public-sector and university
  targets. A silent block added to existing orgs would break running
  engagements and make their scans look clean when they were never sent.
- An RoE exclusion list is an engagement contract. It should change only by
  an admin's explicit, audited action.
- The agent tool guard already blocks `.gov`/`.mil` destinations by default
  (`AGENT_TOOL_GUARD_DEFAULT_RULES`), for agent tool calls only.

## Behaviour changes users will notice

- **Shell lines.** A high-risk `sandbox_shell` or PTY line (risk 60 or
  more: reverse shell, download-and-run, exfiltration, secret paths,
  privilege changes, destructive verbs) now pauses for approval where it
  used to run. Autonomous runs with `agent_autonomous_auto_approve` still
  auto-approve it.
- **Built-in denials.** Destructive commands and requests matching a
  built-in rule are refused, even when the org's policy or rules allowed
  them.
- **Leases and baseline.**
  - Concurrent state-changing calls to one host now run one at a time.
  - A first mutation to a host without a prior read is refused with
    `mutation_baseline_missing`. Login/token POSTs and listed exemptions are
    not refused.
  - Set `AGENT_MUTATION_LEASES=false` or `AGENT_MUTATION_BASELINE_GATE=false`
    to restore the old behaviour.
- **AI reviewer.** Very large calls are no longer reviewed. They go to a
  person.

## Tests

**New file:** `backend/tests/test_f2_approval_depth.py`, 121 tests:

- **Built-in rules:** 49 destructive commands, 23 benign commands, possible
  matches, execute, custom-script and HTTP subjects, and overrides.
- **Gate:**
  - built-in denies beat allow rules, turbo, autonomous mode and a disabled
    confirmation gate;
  - possible matches are approved only by a person;
  - the risk-gated shell policy.
- **AI reviewer:** the argument cap.
- **Judge:**
  - config validation;
  - closed and freeform decisions;
  - failures (over cap, error, timeout);
  - in the gate: allow, deny, ask, clamping, skip conditions and the flag;
  - usage counters.
- **Routes:** built-in rules, judge, usage, baseline exemptions and RoE
  presets, all with audit checks.
- **Baseline:** defaults, auth exemptions, auth tooling, the scoped login
  path, org exemptions and validation.
- **Preset:** country-code wildcards.

**Existing tests whose expectations changed:**

- `test_d2_engine_depth.py::test_baseline_gate_needs_a_successful_read`: the
  refusal wording changed. It now asserts the `host` field and the new text.
- `test_mutation_leases.py::test_tools_manager_execute_refuses_when_busy`:
  the baseline gate is now on by default, so this lease test turns it off
  explicitly. `test_off_by_default_flag` was renamed
  `test_flag_off_disables_leases`; it already set the flag explicitly.

## Left out on purpose

- **Python, Perl and similar one-liners are not read** by the built-in
  rules, for example `python -c "os.system('rm -rf /')"`. Code in a file the
  command names is not read either. Same limit as d1/n3.
- **An archive written to a file and uploaded later** (`tar czf /tmp/a /;
  curl -T /tmp/a`) is not matched; only pipelines are.
- **Plain single-record `DELETE` requests** are not built-in denials. Prowl
  already routes DELETEs through `request_delete_approval`. ARTEX denies
  every curl DELETE.
- **The judge does not see the assessment scope list**, only the run's
  target. Scope is enforced by code elsewhere.
- **Judge usage is counted in characters, not tokens.**
- **Admins cannot edit or add built-in rules.** Org rules do that.
- **The agent approval card is unchanged.** It shows the new `message`, but
  it has no separate built-in or judge panel.
- **Translations.** The new UI strings are English only; other locales fall
  back to English.
