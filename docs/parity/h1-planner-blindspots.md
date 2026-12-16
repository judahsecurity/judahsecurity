# Parity phase H1: planner blind spots and the head3..head4 upstream delta

This phase covers the 13 ARTEX commits between `refs/audit/head3`
(`f870da0a`) and `refs/audit/head4` (`f30b1c27`). ARTEX was read for
behavior only. None of its code, prompts or text is used. The alias list and
all prompt text were written from Prowl's own class and tool names.

**New audit baseline:** ARTEX `f30b1c27`.

## Summary

| ARTEX commit | Verdict | Prowl change or evidence |
|---|---|---|
| `b315368b` observation blind spots to the planner | **DONE** | New `observation_blindspots.py`. The block appears in the commander's turn and in the hunt planner prompt. Flag `AGENT_PLANNER_BLINDSPOTS` (on) |
| `859af48b` canonical coverage risk areas | **DONE** | New `coverage_classes.py`. Applied in `coverage_cells`, `coverage_from_traffic`, `engagement_brain.record_surface_coverage` and the `record_surface_coverage` tool. The tool docs name the canonical classes |
| `ba561626` seed budget floor and runner transport timeout | **HAVE**, plus a clarity fix | The hunt worker budget is a configured value, not a share of the run (see [section 3](#3-seed-budget-ba561626)). A runner timeout is already reported as a runner outage. New: a tool cut off by the run deadline now says so |
| `0d9dc54d` compact planner control-state view | **DONE** | New `planner_view.py`. Flag `AGENT_PLANNER_COMPACT_VIEW` (off) |
| `17c136ee` NOA tool results before summary text | **DONE** (latent) | `bedrock_gateway.to_converse_messages` puts every `toolResult` block first in a merged user turn |
| `2079da7d` worker projection names unbound read tools | **HAVE** | See [section 6](#6-other-commits) |
| `af05331b` scheduler consumes trigger events with no trigger enabled | **HAVE** | See [section 6](#6-other-commits) |
| `29edb025` allow removing a task time limit | **DONE** | New route `DELETE /agent/sessions/{id}/deadline` and `run_work.remove_deadline` |
| `f30b1c27` refuse an unexpanded runner token | **DONE** | Settings, `probe_sandbox/runner.py` and `probe_sandbox/egress.py` refuse `$(`, `${` and backticks |
| `310b9cd8` extra host mappings for task containers | **GAP** | Sandbox job traffic leaves through `probe-egress`, which resolves names itself. A mapping would belong in the egress proxy's resolver, with a scope check, not in the job container. Not small |
| `3dcf05dc`, `e800bf40`, `4d1ce66b` Landlock filesystem policy | **GAP** | Prowl has no Landlock layer. Jobs are isolated by the probe-runner container, per-job uid, a read-only root and dropped capabilities. Recorded as a gap, not attempted |

### Suggested parity rows

The coordinator owns the matrix. These are suggestions only.

| Row | Title | Status |
|---|---|---|
| E76 | Observation blind spots in the planner input | DONE |
| E77 | Canonical coverage risk classes (reviewed alias table) | DONE |
| E78 | Seed/worker budget floor; run deadline vs tool or runner timeout | DONE (HAVE + message fix) |
| E79 | Compact planner control-state view | DONE (flag off) |
| E80 | Tool results ordered before interleaved text (Converse) | DONE |
| P75 | Refuse an unexpanded shell token as a runner secret | DONE |
| P76 | Remove a run's time limit | DONE (API only) |
| P77 | Extra host mappings for sandbox job containers | GAP |
| P78 | Landlock filesystem policy for sandbox workers | GAP |

## Flags

| Flag | Default | Why |
|---|---|---|
| `AGENT_PLANNER_BLINDSPOTS` | on | Additive and read-only. It is bounded to 1600 bytes, framed as data, and fails safe. It only appears when facts declare `untested_dimensions`. This breaks the P13a habit of shipping planner-visible blocks off. Set it off to restore the previous prompt exactly |
| `AGENT_PLANNER_COMPACT_VIEW` | off | It changes what the planner sees each turn |

Canonical coverage classes, the runner token check, the Converse ordering
and the deadline route have no flag. They are fixes, or opt-in operator
actions.

## 1. Observation blind spots (`b315368b`)

`observation_blindspots.py` reads the newest 500 `agent_facts` rows of the
session. It renders every scope that still lists `untested_dimensions`.

### Dedupe and resolution

- **Dedupe.** There is one entry per scope: host, path, method and actor.
  - Host and method compare case-insensitively.
  - Path and actor keep their case: `Alice` and `alice` are different
    identities.
  - A scope with neither host nor path is indeterminate. It keeps its own
    entry and is never resolved or superseded.
- **Resolution.** A blind spot closes only when a newer `positive` fact on
  the same scope is confirmed and lists no untested dimensions. Confirmed
  means `verified`, or `confidence=observed`.
  - These never close a blind spot: negatives, neutrals, inferred positives,
    and facts on another scope.
- **Supersede.** A newer confirmed positive, or an observed negative, that
  carries its own dimensions replaces the older list for that scope. A
  neutral or inferred update is shown, but the older entry stays visible.

### Redaction

The dedupe key is built from the raw fields. Redaction applies only to what
is rendered.

| Field | Removed |
|---|---|
| Host | Userinfo (`user:pass@`) |
| Path | Query string, fragment, matrix parameters, and credentials in an embedded URL |
| Actor | Bearer, Basic, token and Cookie values; key-like `name=value` values; long tokens |
| Dimensions | Key-like `name=value` values; values of 16 characters or more; Bearer and Basic values; long tokens |

Every field also goes through `content_shield.redact_sensitive` and a JWT
filter.

### Bounds and framing

| Limit | Value |
|---|---|
| Items | 12 |
| Dimensions per item | 8, then "+N more dimensions" |
| Host | 80 characters |
| Path | 96 characters |
| Actor | 48 characters |
| Each dimension | 48 characters |
| Body | 1600 bytes |

- Lines are marker-neutralised before they are measured, so the frame cannot
  grow past the cap.
- Anything cut ends with an explicit note: "+N more open blind spots not
  shown", or "truncated to the 1600-byte cap".
- The body is wrapped in a `DataEnvelope` frame (`field=observation_blindspots`)
  with the nonce notice.

### Where it shows

- **Commander.** `AgentOrchestrator._blindspot_block` adds the block after
  the engine-memory block, in a worker thread. Pilot mode is skipped.
- **Hunt planner.** The `HuntEngine(blindspots=...)` callback is read once
  per round in a worker thread and rendered with the round's envelope.
  `tools._hunt_blindspots` wires it up.
- **Errors.** Any error produces no block and never stops a turn.

## 2. Canonical coverage classes (`859af48b`)

`coverage_classes.py` keeps an explicit, reviewed alias table. Each entry
maps a folded label to one or more Prowl built-in classes. Examples:

- "SQL Injection" maps to `sqli`.
- "Broken Access Control (IDOR/BOLA)" maps to `authz`.
- "Mass Assignment" maps to `business_logic`.

### Matching rules

- **Folding.** Case, punctuation and whitespace are folded, then the match
  must be exact. There is no fuzzy or substring matching.
- **Built-ins.** Every built-in class maps to itself.
- **Compound labels.** A label such as `A / B / C`, `A, B and C` or `A & B`
  expands in one of two cases:
  - the whole label is in the table; or
  - every part is a built-in class or an alias.
- **Unknown labels.** They pass through unchanged (lower-cased, as before).
  "Authentication / Session Management" is kept, because "authentication" is
  not a Prowl class.

### Where it applies

- **Seeding and migration.** `coverage_cell_id` and `_new_cell` use the
  canonical class. Alias cells therefore get the canonical id and merge on
  the next `migrate_coverage_cells`. In migration, compound cells expand to
  one cell per class, with the right specialist.
- **Writes.** `record_coverage_cell` expands a compound label to one cell
  per class.
  - The write is all or nothing. On any error the ledger is restored.
  - The `MAX_COVERAGE_CELLS` check covers the whole write.
  - A single new cell past the cap is now refused. It used to be appended
    and then silently dropped by the next migration.
  - The result carries `expanded_cell_ids`.
  - `engagement_brain.record_surface_coverage` stores canonical check
    classes. The `record_surface_coverage` tool canonicalises `test_type`
    before its class checks, such as `directory_index`.
- **Reads.** `coverage_from_traffic._class` matches a candidate's
  `vulnerability_class` to cells through the same table.
- **Tool docs.** The doc line (`prompts.py`) and the docstring name the
  canonical classes. The text equals
  `coverage_classes.RECORD_COVERAGE_CLASS_HINT`, and a test checks that.

## 3. Seed budget (`ba561626`)

ARTEX gave a seed intent 20% of the run budget. That could be shorter than
one slow completion.

### What Prowl already did

- `tools.run_hunt_engine` gives each hunt worker
  `AGENT_HUNT_WORKER_SECONDS` (`config.py`, default 540 s). This is not a
  share of the hunt.
- That budget is clamped only to the hunt time left, with a 60 s floor. This
  was inline at `tools.py` `time_budget_seconds=max(60.0, min(...))`. It is
  now `hunt_engine.worker_time_budget`, used at `tools.py:13926`.
- A specialist model call times out at 120 s (`tools._cheap_llm`).

### Runner transport timeout

`custom_probe._post_to_relay_once` (`custom_probe.py:674`) already reports
a runner transport timeout as "probe runner unreachable: ReadTimeout". It is
a tool result: the run deadline is untouched.

### New in this phase

When the orchestrator's per-tool cap was clamped by the turn deadline, the
model was told the tool "exceeded its time budget". That invites a retry of
a healthy tool. `orchestrator.tool_timeout_error` now gives two different
messages:

- the tool ran past its own cap; or
- the run deadline stopped the call, "not because the tool failed".

Tests are in `test_h1_seed_budget.py`.

## 4. Compact planner view (`0d9dc54d`)

`planner_view.py` is behind `AGENT_PLANNER_COMPACT_VIEW`, which is off.

### What the turn keeps

- goals (the closing anchor) and operator constraints;
- the hypothesis queue and the task graph;
- pending candidates and risk assessments;
- coverage and methodology progress;
- gate constants and the capability ledger;
- the blind-spot block.

### What becomes a count

| History | Read it with |
|---|---|
| Brain facts | `list_facts` |
| Proven hypothesis titles | `get_node hyp:<id>` |
| Tried approaches | `get_engagement_brain` |
| Planning-checkpoint list | `list_planning_waits` |
| Untested-asset list | `list_untested_assets` |

If the planning checkpoints cannot be read, the error is shown ("unavailable
this turn (error: X)"). It is not hidden, so a missing list is not read as an
empty one.

### Prompt and docs

- The turn gets `planner_view.COMPACT_NOTE`, which names each on-demand tool.
- The `graph_overview` doc line is swapped for a compact-mode line before
  the docs render. Its first sentence says "compact", so index mode keeps
  that meaning.
- In default mode the docs are byte-identical to before and no note is
  added.
- A test checks that every tool the note or the compact brain text names is
  a commander tool with docs.

## 5. Runner token, Converse ordering, deadline removal

- **Runner token (`f30b1c27`).** Prowl's docs only ever run `openssl rand`
  in a shell, but a copied `.env` line could still hold the literal text.
  - `Settings` refuses `$(`, `${` or a backtick in `AGENT_PROBE_RUNNER_TOKEN`,
    `AGENT_EGRESS_GUARD_FEED_TOKEN` and `SECRET_KEY`.
  - `Settings` now sets `hide_input_in_errors`, so a refused secret is named
    and never echoed.
  - `probe_sandbox/runner.py` and `egress.py` exit at start with the variable
    name only.
- **Converse ordering (`17c136ee`).** Prowl has no NOA compactor and
  produces no `ToolMessage` today, so the bug was latent. It is fixed anyway.
  Any text turn between a tool call and its result used to merge into
  `[text, toolResult]`, which Converse rejects.
- **Deadline removal (`29edb025`).**
  - The route is `DELETE /agent/sessions/{id}/deadline`. It needs the analyst
    role, goes through the same guard as extend (archived, stopped,
    emergency stop), and is audited as `agent.run.deadline_remove` or
    `..._refused`.
  - It is routed to the run's owner process (G1 `work.unbound`).
  - It is idempotent when the run has no deadline.
  - It is refused (409) once the deadline has passed and the run is wrapping
    up. A paused run's deadline can be removed.
  - The process request limit (`AGENT_REQUEST_TIMEOUT_SECONDS`) still bounds
    the run.
  - There is no UI button yet.

## 6. Other commits

- **`2079da7d` (HAVE).**
  - Every specialist gets `search_evidence` and `read_evidence`
    (`fireteam_service.py:2257`).
  - The sandbox guidance names `search_evidence` only when it is allowed
    (`fireteam_service.py:1209`).
  - The hunt `WORKER_RULES` (`hunt_engine.py:141`) names only
    `search_evidence`.
  - Worker missions never name `graph_overview` or `list_facts`.
  - The new compact note goes to the commander only, and every tool it names
    is a commander tool (tested).
- **`af05331b` (HAVE).** Prowl's triggers are push-matched at emit time
  against enabled triggers only (`run_triggers.match_event`, line 356). An
  event emitted while no trigger is enabled is never queued, and pending
  fires older than an hour are dropped. A trigger enabled later cannot fire
  on a backlog.

## Tests

| File | Tests |
|---|---|
| `backend/tests/test_h1_observation_blindspots.py` | 17 |
| `backend/tests/test_h1_coverage_classes.py` | 25 |
| `backend/tests/test_h1_seed_budget.py` | 8 (includes the Converse ordering test) |
| `backend/tests/test_h1_planner_compact_view.py` | 8 |
| `backend/tests/test_h1_runner_token.py` | 10 |
| `backend/tests/test_n6_run_work.py` | +2 (deadline removal) |

## Left out

- Extra host mappings (`310b9cd8`) and Landlock (`3dcf05dc`, `e800bf40`,
  `4d1ce66b`): see the summary table.
- There is no frontend button for deadline removal.
- Blind spots are not reconciled with the coverage ledger. The block says
  so, as ARTEX's does.
- Compact view does not touch the execution trace or objective history.
  Those are the planner's own action log, not graph history.
