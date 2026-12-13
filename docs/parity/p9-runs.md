# P9: Runs as objects

Rows: E2, E3, E4, E5, E48, P31, P34, P35, P36, P37, P38, T45, T49, T24.
DONE: E2, E3, E4, E5, E48, P31, P34, P35, P36, P37, T45, T49, T24.
PARTIAL: P38 (see "Left out").

An agent run used to be a chat transcript plus a ledger. It is now a managed
object. A run can have goals, an outcome card, a category and a pin. It can be
made from a template, linked to related runs, started by an event, archived to
a verifiable package and restored, and cloned onto another in-scope target.
Findings can be grouped by the run that produced them.

## What shipped

### 1. Run goals and the ambiguity gate (E2, E3, E4)

`backend/app/services/agent/run_goals.py`.

**Gate.** It runs at launch for new `mode=agent` sessions only, behind
`AGENT_OBJECTIVE_GATE` (default on). An objective is refused with 422 if both
of these hold:
- it names no concrete target (URL, domain, IP or `asset:<id>`), and no target
  field is set;
- it is shorter than `AGENT_OBJECTIVE_GATE_MIN_CHARS`.

The 422 detail has `code: "objective_ambiguous"`, a message and example
objectives. Passing `targetless: true` on the request opts out, for
analysis-only runs. Assist and pilot modes and continuing sessions are never
gated. The flag is on by default because the gate only rejects a launch before
any work starts, and both the request field and the flag turn it off.

**Decomposition** (`AGENT_GOALS`, default **off**). On the first agent turn of
a session, the objective is split into 1 to `AGENT_GOALS_MAX` goals by one
cheap-model call (`LLMTask.RECON`):
- the reply must be strict JSON (`{"goals": [{"title", "done_when"}]}`) and is
  validated;
- a malformed reply gets one corrective retry, then a deterministic fallback
  goal derived from the objective.

Goals are stored once per session (`agent_run_goals`), and that step never
raises.

**Goals in prompts.** The goals are rendered as a quoted, fenced "RUN GOALS
(anchor)" block:
- it is appended last to the commander's steer prompt, so it stays at the end
  of the context;
- it is also added to each specialist's system prompt;
- `===` in goal text is neutralised so a goal cannot close the fence.

**Dispatch.** `fireteam_dispatch` takes `goal_id`:
- an unknown or already-closed goal is an error;
- if it is omitted, the first open goal is cited;
- the goal travels in the `OperationDirective` (new `goal_id` / `goal_title`
  fields) through a ContextVar, so specialists see which goal they serve.

**Proof.** The new tool `prove_goal(goal_id, evidence_ids, finding_ids,
summary)` closes a goal only with evidence from this session:
- evidence ids from the live store, this session's ledger receipts, or the
  session's persisted evidence records;
- finding ids owned by the org whose metadata `session_id` is this session or
  that a retest in this session touched.

Foreign evidence and foreign findings are refused, and the reason says which
ids failed.

**Completion gate.** It sits in front of the existing tester gate. A run cannot
complete while goals are open, and `force_complete` does not bypass it.
Analysts can waive a goal over the API, with a reason (minimum 5 characters).
The waiver is audited as `agent.goal.waive`.

`AGENT_GOALS` is off by default because it changes how runs end: completion
becomes stricter, and there is one extra LLM call per run.

### 2. Outcome card (E5, E48)

`run_outcome.py` produces `GET /sessions/{sid}/outcome`, which contains:
- findings created by the run, by severity, status and POE level;
- a confirmed count (exploit verified or POE ≥ 3, not false positive);
- retests by verdict;
- LLM usage by model (from `LLMUsage`, falling back to the conversation
  totals), tool calls and specialists used;
- wall time, cost per confirmed finding, and goal states.

The UI is in `RunObjectsPanel` on the agent page's Details tab.

### 3. Conversation management (P31, P34, P35)

New columns on `agent_conversations`: `pinned`, `category_id` and
`archived_at`.

- `PATCH /conversations/{sid}` renames, pins and categorises a run. It is
  restricted to the owner or an admin.
- Batch delete is audited, and each session is checked against the org before
  the existing delete path runs.
- Batch stop reuses the stop path for each session and reports per-session
  results.
- Categories have CRUD. Deleting a category leaves its runs uncategorized.
- The conversation list takes `category_id` (0 means uncategorized) and
  `pinned` filters, and puts pinned runs first.

The sidebar gained a category filter, a checkbox per row with a batch bar,
inline rename, and a hover pin/category menu.

### 4. Templates (P36)

`run_templates.py` and the `agent_run_templates` table. A template holds:
- an objective with `{target}`, default targets, mode (agent/assist), depth and
  playbook;
- an LLM chain, a RoE profile (validated as `AgentAssessmentPolicy`), session
  interception rules, a category, and the flags `targetless` and
  `price_limit_usd`.

Launching with `template_id` fills only the fields the request left unset.
After the launch, the template's interception rules and category are applied
to the session.

Templates never bypass scope, RoE or approval gates. They go through the same
`query_agent` path. Deleting a template that a trigger still uses returns 409.

The launch dialog has a template picker. It also accepts `?template=` and
`?targetless=1` URL params.

### 5. Relations (P37, part of T45)

`run_relations.py` and `agent_run_relations`. The relation kinds are
`retest_of`, `follow_up_of`, `spawned_from_finding`, `retargeted_from` and
`triggered_by`. They are recorded automatically:
- continuing a session gives `follow_up_of`;
- a retest-mode objective gives `retest_of` (the parent is the run that
  produced the finding);
- triggers and retarget record their own kinds.

A request can also set an explicit relation: `parent_session_id`,
`relation_kind` and `relation_finding_id`. Recording a relation never fails a
launch. `GET /sessions/{sid}/relations` lists parents and children with titles.

### 6. Event triggers (T45, T49)

`run_triggers.py`, the `agent_run_triggers` and `agent_run_trigger_fires`
tables, and the `/agent/automation` page.

**Events.** Events come in through P7's `notification_service.emit`, which now
calls the matcher first, whether or not any channels are configured. The event
kinds are `finding.created`, `run.finished`, `retest.verdict`, and a new
`asset.added` emitted from asset create and bulk create.

**Matching.** It runs on a small thread pool and never blocks the caller.
Trigger rows are locked while matching. For each event the matcher:
- checks severity;
- resolves the target from the event, then checks it against scope and RoE
  (an out-of-scope target is recorded as `refused`);
- applies a loop guard (a run started by a trigger cannot fire the same
  trigger);
- applies the cooldown and the daily cap.

A matching event reserves `last_fired_at` and writes a `pending` fire.

**Launching.** The worker (`trigger_loop`, started at app startup when
`AGENT_RUN_TRIGGERS_ENABLED`) launches pending fires:
- it respects `max_concurrent` and drops pending fires older than 1 hour;
- it starts runs through the normal `query_agent` path as the trigger's
  `run_as` user, who must be active and at least analyst;
- the run has a `triggered_by` relation, and an HTTP refusal (scope gate,
  approval, template validation) is recorded as `refused`.

Every fire is audited as `agent.trigger.fire`.

**Safety defaults.** Triggers are created **disabled**. Only admins can create,
edit or enable them. The admin who enables a trigger becomes its `run_as` user.
The worker flag is on, which is safe because nothing fires until a trigger is
enabled.

### 7. Archives (P38)

`run_archive_package.py` (stdlib only), `run_archive.py`, the
`agent_run_archives` table, and the CLI `backend/scripts/verify_run_archive.py`.

**Package format.** An archive is a deterministic gzip tar (mtime 0):
- `manifest.json` lists every file with its SHA-256 and size;
- the files under `data/` are the conversation, ledger (runs, receipts,
  coverage), brain snapshot, findings, goals, relations, constraints, the
  session's persisted evidence records, and a P2 HAR export of its traffic.

The row records both the package SHA-256 and the manifest SHA-256.

**Storage.** `AGENT_RUN_ARCHIVE_STORAGE` is `local` (default) or `s3`.
- `local` writes under `AGENT_RUN_ARCHIVE_DIR`, or `~/.aegis/archives`.
  Files are 0600, and paths are root-checked.
- `s3` uses bucket, prefix, region, endpoint and SSE (default `AES256`) from
  `AGENT_RUN_ARCHIVE_S3_*`, with `boto3` imported lazily.

**Archiving.** It refuses live runs (409). Each package is re-read and verified
after the write. With `trim`, the stored transcript is replaced by a marker plus
the last two messages, and `archived_at` is set. Trimming happens only after
verification succeeds.

**Verify and restore.**
- Verify re-reads the stored package and checks the package digest, the
  manifest digest and every file digest.
- Only regular files with safe names are accepted. Duplicate, missing or extra
  members fail verification.
- Restore verifies first, then refills a trimmed conversation or recreates a
  deleted one. Ledger rows that already exist are skipped. It also restores the
  snapshot, goals and evidence; evidence only when `AEGIS_EVIDENCE_DIR` is set.

**Batch.** `POST /archives/batch` (admin) archives finished runs that have been
idle for N days.

**Offline check.**
`python -I backend/scripts/verify_run_archive.py PKG [--sha256 X]
[--manifest-sha256 Y] [--json]` needs no DB or app import. Exit codes: 0
verified, 1 tampered, 2 usage or IO error.

### 8. Retarget (E2-adjacent, part of P37)

`run_retarget.py` and `POST /sessions/{sid}/retarget`, which take a mapping of
old to new host (maximum 10). Validation:
- each old host must appear in the source run;
- each new host must pass `in_scope_host` and the RoE `check_target`.

A refusal is a 422 and is audited. When validation passes, the endpoint:
- creates a new session, rewriting host tokens on boundaries in the objective,
  constraints and brain snapshot (`app.example.com.evil.net` is not matched);
- resets proof: hypotheses go back to open, and receipts, confirmed findings,
  coverage and credentials are dropped;
- copies the goals as open, and records `retargeted_from`;
- starts the run through `query_agent` if `start=true`.

### 9. Findings groups (T24)

`findings_groups.py` and `GET /vulnerabilities/groups?by=run|asset`.
- **By run:** groups by the originating agent session, with titles, severity
  counts and up to 25 items each.
- **By asset:** a tree of root domain, then asset, with severity counts.

The findings page has a "Group" select that shows the tree above the queue.
`/agent?session=<id>` now deep-links to a run.

## Flags

| Flag | Default | Why |
|---|---|---|
| `AGENT_GOALS` | off | Changes completion; one extra LLM call per run |
| `AGENT_GOALS_MAX` | 6 | |
| `AGENT_OBJECTIVE_GATE` | on | Rejects only new vague `mode=agent` launches before any work; opt-out via `targetless` |
| `AGENT_OBJECTIVE_GATE_MIN_CHARS` | 60 | |
| `AGENT_RUN_TRIGGERS_ENABLED` | on | Starts the worker only; each trigger is created disabled (tests set it off) |
| `AGENT_RUN_ARCHIVE_STORAGE` | `local` | `local` or `s3` |
| `AGENT_RUN_ARCHIVE_DIR` | `""` | Defaults to `~/.aegis/archives` |
| `AGENT_RUN_ARCHIVE_S3_BUCKET` / `_PREFIX` / `_REGION` / `_ENDPOINT` / `_SSE` | — / `prowl/run-archives` / — / — / `AES256` | |

## API

All routes are under `/api/v1/agent`, except the groups route. Every route is
scoped to the caller's org through the session's conversation row. Mutating
routes are audited with `platform_audit.record`.

| Method | Path | Role |
|---|---|---|
| GET | `/sessions/{sid}/goals` | viewer |
| POST | `/sessions/{sid}/goals/{goal_id}/waive` | analyst |
| GET | `/sessions/{sid}/outcome` | viewer |
| GET | `/sessions/{sid}/relations` | viewer |
| POST | `/sessions/{sid}/retarget` | analyst |
| PATCH | `/conversations/{sid}` | analyst (owner or admin) |
| POST | `/conversations/batch-delete` | analyst |
| POST | `/sessions/batch-stop` | analyst |
| GET/POST/PATCH/DELETE | `/run-categories[/{id}]` | viewer / analyst |
| GET/POST/PATCH/DELETE | `/run-templates[/{id}]` | viewer / analyst |
| GET/POST/PATCH/DELETE | `/run-triggers[/{id}]` | viewer / admin |
| GET | `/run-triggers/{id}/fires` | viewer |
| POST | `/sessions/{sid}/archive` | analyst |
| GET | `/archives` | viewer |
| POST | `/archives/{id}/verify`, `/archives/{id}/restore` | analyst |
| POST | `/archives/batch` | admin |
| GET | `/api/v1/vulnerabilities/groups?by=run\|asset` | viewer |

`POST /agent/query` (and the WS query message) gained `targetless`,
`template_id`, `category_id`, `parent_session_id`, `relation_kind` and
`relation_finding_id`.

## Left out

- **P38 is PARTIAL.**
  - The offline CLI checks digests only. There is no signature or HMAC, so
    catching a forged package whose manifest is internally consistent needs the
    recorded `--manifest-sha256` (or the package `--sha256`) from the DB row.
  - S3 is not exercised in tests, because `boto3` is not in the test venv.
  - Evidence is archived and restored only when `AEGIS_EVIDENCE_DIR` persists
    it.
  - There is no scheduled automatic archiving; batch archiving is a manual
    admin action.
- **Outcome card.** "Skill misses" are returned as `null`, because the platform
  has no skill-miss telemetry yet. Retests are attributed through finding
  metadata (`retests[]`), not a dedicated table.
- **Templates and scheduled scans.** Scheduled scans (`scan_schedule`) do not
  use run templates yet. Triggers are the only automated template consumer.
- **WS launches with a template.** The server applies only `targetless`,
  interception rules and category. Other template fields are filled in by the
  launch dialog before the message is sent.
- **Goals in pilot mode.** Pilot (playbook) runs do not get goals.
- **Retarget scope.** Retarget rewrites host names only. Paths and parameters
  are kept, and it does not try to remap identities or credentials, which are
  dropped instead.
