# Prowl governance

Three controls around the Prowl pentest agent's tool calls. The design follows
ARTEX-Ultra (`security/policy/assess.go`, `content.go`, `taint.go`,
`security/audit/`, `server/rbac.go`). The code here is a separate Python
implementation.

| Piece | Code |
|---|---|
| Risk score + taint | `backend/app/services/agent/governance/risk_scorer.py` |
| Runtime hooks | `backend/app/services/agent/governance/hooks.py` |
| Single-approver checks | `backend/app/services/agent/governance/approvals.py` |
| Hash-chained audit | `backend/app/services/audit_chain.py`, model `backend/app/models/governance_audit.py` |
| Audit chain API | `backend/app/api/routes/audit_chain.py` |
| Migration | `db/migrations/add_governance_audit_chain.sql` (fresh DBs: `create_all`; the append-only trigger is also applied at startup on PostgreSQL) |

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `AGENT_RISK_SCORER` | `shadow` | `off` / `shadow` (score and record only) / `enforce` (a score at or above the threshold sends the call to a human) |
| `AGENT_RISK_APPROVAL_THRESHOLD` | `0.65` | Score at which a verdict becomes `high` |
| `AGENT_RISK_TAINT_TTL_SECONDS` | `1800` | How long a prompt-injection taint escalates a run's later calls |
| `AGENT_RISK_INDICATORS` | `""` | Comma-separated IOC substrings or hosts. A match adds a signal. |
| `AGENT_RISKY_ACTION_APPROVAL` | `shadow` | `off` / `shadow` / `enforce`. In `enforce`, calls in the risky classes below need one human approval. |
| `AGENT_APPROVAL_CLASSES` | the first five classes below | The classes that `AGENT_RISKY_ACTION_APPROVAL=enforce` gates. `agent_host_risk` is recorded but not gated until you add it here. |
| `AGENT_NONPRODUCTION_HOST_PATTERNS` | `""` | Hostname globs to treat as non-production |
| `AGENT_APPROVAL_SEPARATE_APPROVER` | `false` | When on, the approver must be a different user from the run's initiator |
| `AGENT_APPROVAL_REQUIRE_REASON` | `true` | A governed approval must give a reason |
| `AUDIT_HASH_CHAIN` | `true` | Write the hash-chained audit records |

With the defaults, nothing new blocks or pauses a run. Verdicts and risky
classes are recorded in the action ledger and the audit chain. To turn gating
on, set `AGENT_RISKY_ACTION_APPROVAL=enforce`, `AGENT_RISK_SCORER=enforce`, or
both.

## 1. Approval for risky actions

The risky classes are computed by `risk_scorer.assess`:

- `state_change_production`: a POST, PUT, PATCH or DELETE request (including
  `curl -d`) to a production host. Every host counts as production unless:
  - a hostname label names it non-production (dev, test, qa, uat, stage,
    staging, sandbox, lab, demo, preprod and similar), or
  - it is a private or loopback IP, or ends in `.test`, `.local`, `.internal`
    or `.lan`, or
  - it matches `AGENT_NONPRODUCTION_HOST_PATTERNS`.
- `credential_testing`: a credential tool (hydra, medusa, kerbrute and similar),
  or brute-force or password-list arguments.
- `destructive`: a DELETE method, a destructive SQL or shell command, or
  sqlmap-style OS takeover or file-write flags.
- `oob_callback`: interactsh, an OAST, collaborator or webhook callback domain,
  or a callback tool.
- `high_risk_score`: a verdict at or above the threshold, built from at least
  two signals.
- `agent_host_risk` (opt-in): the call would harm the worker rather than the
  target. It fetches third-party code (GitHub raw/gist/archive URLs, exploit-db
  downloads, `git clone`), installs packages (`pip`, `npm`/`npx`, `go install`,
  `apt-get` and similar), pipes downloaded content into a shell or interpreter,
  or loads an artifact the target could have planted (`pickle`/`marshal`/`dill`
  loads, `joblib.load`, `torch.load` without `weights_only=True`, unsafe YAML,
  `.pyc` execution, `git-dumper`, `base64 -d | sh`). It is not in the default
  `AGENT_APPROVAL_CLASSES`: review the recorded hits first, then add it. See
  `PROWL_ARTEX_ARSENAL_KIT_GAPS.md`, item 1.

Reading the platform's own secrets is not a class: the tool guard blocks it
outright (rule `platform-secrets`, `tool_guard.py`). The rule matches local
reads only: `os.environ[...]`/`getenv`/`process.env`/`$NAME` for any
secret-named setting in `Settings`, whole-environment dumps (`printenv`, `env |`,
`print(os.environ)`), and `/proc/<pid>/environ` opened by a local reader. A
traversal payload such as `?file=../../proc/self/environ` aimed at the target is
not matched. A target payload that calls `getenv('SECRET_KEY')` is matched; prove
such issues with a harmless marker instead. The rule stays on when
`AGENT_TOOL_GUARD_DEFAULT_RULES` is off and is disabled only with the whole guard
(`AGENT_TOOL_GUARD_ENABLED=false`).

The existing confirmation flow is reused. When a call needs approval,
`confirmation_service.gate` treats it like `request_delete_approval`:

- It always goes to a human. The AI reviewer never sees it, and autonomous
  auto-approval and the `tool_confirmation_enabled=false` setting do not apply.
- An explicit policy `deny` still wins.

The pending confirmation carries a `governance` block (classes, score, reasons,
taint) and the run initiator's user id. `GET /agent/confirmations` returns this
block, and the agent page shows the reasons plus a reason field.

`POST /agent/confirmations/{token}/decide` adds these checks for governed calls
only:

- The approver must hold `agent.approve_tools`. Built-in admins and analysts
  have it. A custom role can withhold it.
- One approval is enough; there is no two-person rule. With
  `AGENT_APPROVAL_SEPARATE_APPROVER=true`, the approver must be a different user
  from the initiator.
- An approval must include a reason when `AGENT_APPROVAL_REQUIRE_REASON` is on.

The decision is written to the audit chain as `agent.governed_approve` or
`agent.governed_deny`. The record holds:

- the approver's id and email,
- `decided_at`,
- the reason,
- the classes, score and reasons.

When a human approves a tainted call, the run's taint is cleared. This follows
Ultra's `taint.Clear`.

## 2. Hash-chained audit log

Records go to `governance_audit_chain`, with one chain per organization
(`chain_org` = organization id, or `0` for platform-wide events). Each record
stores `seq` and `prev_hash` (the previous record's hash, or empty for the
first record). Its own hash is:

```
hash = SHA-256(canonical JSON of {chain_org, seq, created_at, event_type, actor, user_id,
                                  run_id, session_id, target, outcome, risk_class, detail,
                                  platform_audit_id, prev_hash})
```

Canonical JSON means sorted keys, no whitespace and UTF-8, with timestamps in
ISO-8601 to the microsecond. `detail` is redacted and normalised before it is
hashed.

Within one process, appends are serialised by a lock. On PostgreSQL they are
also serialised across processes by `pg_advisory_xact_lock`. A unique
`(chain_org, seq)` constraint plus a retry is the last line of defence.

On PostgreSQL, a trigger rejects UPDATE and DELETE on the table. The table has
no foreign keys, so deleting an organization or user cannot cascade into the
chain. `AUDIT_RETENTION_DAYS` does not prune it.

What gets recorded:

- `agent.run_started` and `agent.run_finished` (from `action_ledger`).
- `agent.tool_risk`: a tool call that has a risky class or a medium-or-higher
  verdict. The record holds the full verdict.
- `agent.taint`: an injection was found in tool output.
- Approvals and denials: `agent.confirmation_*`, `agent.confirmation_ai_*` and
  `agent.governed_*`.
- `finding.published` (from `create_finding`).
- Every `platform_audit.record` row, mirrored into the chain with its
  `platform_audit_id`. This covers settings and scope changes, logins, role and
  user changes, and exports. `platform_audit_log` keeps working as before.

Endpoints (org admins, or superusers for any org; the existing `audit.read`
route permission applies):

- `GET /api/v1/audit/chain`: list records, newest first. Filters:
  `event_type` (a `prefix*` works), `run_id`.
- `GET /api/v1/audit/chain/verify`: walk the chain and return
  `{ok, checked, head_hash, first_break}`. `first_break` reports one of:
  - a sequence gap (a record was deleted),
  - a `prev_hash` mismatch (records were relinked or reordered),
  - a hash mismatch (a record was edited).
- `GET /api/v1/audit/chain/export`: JSON Lines, oldest first.
  `audit_chain.verify_export(lines)` verifies an export offline.

## 3. Explainable risk score with prompt-injection taint

`tools.py` makes one call, `await pre_tool_call(self, tool_name, tool_args)`.
It runs after the tool guard and the active-testing check, just before the
confirmation gate. The scorer combines weighted signals. Each signal has an id,
a title, a level, a weight and evidence:

- **Command and argument shape:** shell chaining, aggressive options (high
  sqlmap risk or level, `-p-`, very high rates), local credential material,
  local file upload.
- **Destructive verbs and methods:** DELETE, state-changing methods, a
  state-changing request against a production host, destructive SQL or shell,
  OS takeover flags.
- **Scope drift:** a destination outside the run's `_assessment_scope`.
  Callback domains are exempt when the call is an OOB call.
- **IOC and rule hits:** `AGENT_RISK_INDICATORS`.
- **Payload class:** RCE or deserialization, SQLi, XSS, traversal, cloud
  metadata or loopback SSRF.
- **Harm to the worker:** third-party code, package installs, remote content
  piped to a shell, loading target-supplied artifacts (class `agent_host_risk`).
  Each is a single `high` signal at +0.45, so alone it stays at medium. With a
  high-impact tool (`run_poc_python`, `run_custom_probe`) it crosses the
  threshold.
- **Tool family:** high-impact, credential or OOB tools.
- **Taint:** `untrusted_followup`.

How signals become a verdict:

- The score is the sum of the weights, capped at 1.0.
- The levels are: info; low; medium (0.4 or more); high (the threshold or more);
  critical (0.9 or more).
- A single signal never goes above medium, so a single weak (or strong) signal
  never requires approval.
- `recommended` is `allow`, `restrict` or `approve`. In `enforce` mode,
  `approve` sends the call to a human through item 1.

**Taint.** `content_shield.shield_tool_output` calls `note_shield_report` when
the injection scan fires. That marks the current run as tainted, keyed by
`active_run_id`, or by the session id outside a ledgered run. The taint lasts
`AGENT_RISK_TAINT_TTL_SECONDS` and is written to the chain.

While the taint is active, every later non-read-only call from that run gets an
`untrusted_followup` signal: +0.5 for a high-severity injection, +0.4 otherwise.
Taint plus any other signal therefore crosses the threshold, and in `enforce`
mode the call needs approval. Taint alone stays at medium. Read-only
bookkeeping tools are not escalated.

The verdict is recorded in two places:

- An action-ledger receipt with `event="risk_assessed"`, `tool_name="risk:<tool>"`
  and phase `governance`, listing the level, score, classes and signal titles.
- An `agent.tool_risk` chain record with the full reasons, when the call has a
  class or a medium-or-higher verdict.

## Not done / follow-ups

- Approvals are held in the in-process `ConfirmationStore`, as before. A
  multi-worker deployment still needs a shared store.
- Fireteam specialists share their run's taint key. Taint is per run, not per
  specialist.
- The chain has no external anchoring yet (for example, periodically
  publishing `head_hash`).
