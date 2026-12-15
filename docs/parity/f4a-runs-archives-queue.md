# F4a: runs, archives and the run queue

Rows: T45, P38 (archive integrity, delete, hold, retention), P36 (batch ops),
E71 (operator goal CRUD, new row), P67 (run concurrency cap and queue, new
row). All are DONE.

ARTEX was read for behavior only: `server/task_archives.go`,
`db/task_archives_restore.go`, the concurrency admission in `server/goals.go`,
the goal routes in `server/goals_api.go`, and the bulk report-state, batch
category and batch archive routes. None of its code or text is used.

## 1. Archive restore no longer overwrites a newer run (bug fix)

An audit found that `POST /agent/archives/{id}/restore` overwrote the live
conversation. It replaced `messages`, `execution_summary`, `todo_list`,
`token_usage`, `cost_usd` and `llm_chain`, and it set `is_active=False`, even
when the run had moved on since the archive was made. `run_archive.restore_archive`
now works like this:

- **Live run.** Restore is refused with 409 while the run is live
  (`run_is_live`: an in-flight task, or an open ledger row).
- **Row was never trimmed** (`archived_at` is NULL). The conversation is left
  as it is (`"conversation": "kept"`), because the live row is at least as
  new as the package. Only missing ledger rows, the snapshot, goals, evidence
  and workspace files are put back, as before.
- **Row was trimmed by archiving.** The transcript is refilled by merging
  (`merge_messages`):
  1. trim markers are dropped;
  2. the longest archive suffix that the live row starts with is found;
  3. every message after that overlap is newer and is kept after the
     archived ones. `messages_kept_newer` reports how many.

  Cost and per-key token totals take the higher of the two values, so they
  never go down. Other fields are filled only where the live row is empty.
  `is_active` is not touched.
- **Conversation was deleted.** It is recreated from the package, as before.

## 2. Archive get, hold, delete and retention

- **Get one:** `GET /agent/archives/{id}` (viewer). Returns the archive view
  plus `manifest_files` (path and size).
- **Legal hold:** `PATCH /agent/archives/{id}` with `{hold}` (admin, audited
  as `agent.run.archive_hold`). This adds the column
  `agent_run_archives.hold`, default false. A held archive cannot be deleted,
  either by hand or by retention.
- **Delete:** `DELETE /agent/archives/{id}` and
  `POST /agent/archives/batch-delete` with `{archive_ids}`, at most 200 (admin,
  audited as `agent.run.archive_delete`).
  - The stored package is deleted through the store (local or S3) first, then
    the row.
  - If the store fails, the row is kept and the failure is reported.
  - A held archive is refused with 409, or listed under `refused` in a batch.
  - Older rows can share one stored object: two archives with the same bytes
    in the same second got the same name. Such an object is deleted only when
    no other row points to it.
  - New package names carry a random part, so this no longer happens.
- **Batch archive by ids:** `POST /agent/archives/batch` now also takes
  `session_ids`, as an alternative to `older_than_days`. Ids are checked
  against the org: ids from another org read as "not found", and runs already
  archived are skipped.
- **Retention:** `agent_run_archive_schedules.retention_days` (0 means off,
  which is the default), set with `PUT /agent/archives/schedule`. The existing
  lease-guarded scheduled pass handles it:
  - it deletes the org's unheld archives older than N days (`purge_expired`);
  - an org with retention on and archiving off is still due, but only purges;
  - the summary has `purged`, and the pass is audited as
    `agent.run.archive_scheduled`.

  The pass runs only when `AGENT_RUN_ARCHIVE_SCHEDULER` is on.
- **UI:** `components/agent/ArchiveManager.tsx` is in the Archives card on
  `/agent/automation`. It has a hold toggle, delete, multi-select delete,
  archive-by-id and the retention field.

## 3. Operator goal CRUD (E71)

Routes. Each is analyst only, org-checked through `_session_org`, and
audited.

| Method and path | Body or params | Effect | Audit event |
|---|---|---|---|
| `POST /agent/sessions/{id}/goals` | `{title, verify?, scope?, revive?}` | Adds the next free `G<n>`, `source: "operator"`. A run has at most 12 goals. | `agent.goal.add` |
| `PATCH /agent/sessions/{id}/goals/{goal_id}` | `{title?, verify?, scope?, clear_scope?, revive?}` | Edits an open goal. | `agent.goal.edit` |
| `DELETE /agent/sessions/{id}/goals/{goal_id}` | `?reason=&revive=` | Sets the goal to `withdrawn`. The row is kept for the record. | `agent.goal.withdraw` |

- **Scope.** Every host and URL host in `scope` must be an in-scope asset of
  the org (`in_scope_host`), and asset ids must belong to the org; otherwise
  the request gets 422.
- **Withdrawn goals.** They are left out of the goals prompt block, never
  block completion, and do not count against `goal.met`.
- **Planner notice.** Every change queues a steer through `queue_steer`, so a
  live run sees it at its next think turn and an ended run at its next
  continuation. With `revive: true`, an ended run is restarted through the
  existing `revive_run` path instead, and that revive goes through the run
  queue. Revive is refused with 409 when the run is archived, when it is a
  pilot run, or when the emergency stop is engaged.
- **Goals added early.** If an operator adds goals before the first agent
  turn, model decomposition is skipped, because `store_goals` keeps an
  existing set.
- **`AGENT_GOALS` off.** CRUD still works, but goals do not appear in
  prompts; the steer note carries the change.
- **UI:** `components/agent/RunGoalEditor.tsx` is in the Goals card of
  `RunObjectsPanel`. The card now shows even when a run has no goals yet.

## 4. Run concurrency cap and queue (P67)

`services/agent/run_queue.py`, `models/agent_run_queue.py` (new tables
`agent_run_concurrency` and `agent_run_queue`), and
`api/routes/agent_run_queue.py`.

### Caps

Both caps are off by default:

- per org: `max_running_runs`, set by an admin; 0 means no cap;
- global: `AGENT_MAX_RUNNING_RUNS`; 0 means no cap.

With no cap set, a launch never touches the queue tables.

### Admission

The check sits at launch points only:

- `query_agent`, which covers REST launches and every caller that goes
  through it: triggers, scheduled template launches (`launch_kind
  "schedule"`), retarget, the orchestrator chat and MCP `start_run`;
- the WS `query` message;
- `revive_run`, which covers E65 reruns and goal revives.

A launch is admitted when it is under every cap and no older launch is queued
for the same scope. It then gets an `admitted` row and starts exactly as
before.

Otherwise the launch gets a `queued` row. That row holds the run's invoke
arguments as JSON, so any backend process can start it. The response tells
the caller:

- REST returns `current_phase: "queued"` and `queue: {id, position}`;
- WS sends `{"type": "queued", "position", "queue_id"}`;
- a trigger fire's reason says it was queued;
- revive returns `"queued"`.

A session that is already queued is refused with 409.

### Counting running runs

The count comes from the database, so every process sees the same number. It
is the union of:

- ledger rows still `running` and not past their deadline;
- `admitted` or `started` rows younger than 180 s, which covers a run whose
  ledger row is not written yet;
- this process's in-flight run tasks.

### Starting queued launches

The worker `queue_loop` runs when `AGENT_RUN_QUEUE_WORKER` is set (default
on). It wakes every `AGENT_RUN_QUEUE_POLL_SECONDS` (10), and at once when a run
ends in this process, through `kick()` from `action_ledger.finish_run`.

`admit_due` admits queued rows in FIFO order while slots are free. Order is
FIFO within an org; one org at its cap does not block other orgs, but the
global cap does.

- **Locking.** Decisions are made under `pg_advisory_xact_lock` on
  PostgreSQL, with queued rows read `FOR UPDATE SKIP LOCKED`. On SQLite (tests)
  a process lock is used.
- **Starting.** An admitted entry is started from its payload by the same
  background invoke as a REST launch. Status events go to the session's
  WebSocket when it is connected to this process.
- **Before starting.** The worker checks that the conversation still exists,
  is not archived, and has no run in flight.
- **Expiry.** A queued entry older than `AGENT_RUN_QUEUE_MAX_WAIT_HOURS` (24)
  is expired and never started.

### Emergency stop

- Admission is held for an org whose stop is engaged.
- `kill_switch.engage` cancels the org's queued launches; the effect reports
  `queued_cancelled`.

### API and UI

API:

- `GET /agent/run-queue` (viewer): the queued launches with positions, the
  running count, both caps, the halted state, and recent entries;
- `DELETE /agent/run-queue/{id}` (analyst, audited as
  `agent.run_queue.cancel`): cancels a queued launch and adds a note to the
  conversation;
- `GET /agent/run-queue/settings` (viewer);
- `PUT /agent/run-queue/settings` (admin, audited as
  `agent.run_queue.settings`).

UI: `components/agent/RunQueueCard.tsx` on `/agent/automation` shows the
queue with positions and cancel buttons, and has an admin "Concurrency
settings" dialog. On the agent page, the WS client shows a "Run queued" toast.

## 5. Bulk operations

- `POST /vulnerabilities/bulk-update` takes `report_state` (and
  `report_note`):
  - it uses the same values as `PUT /vulnerabilities/{id}/report-state`, and
    any other value gets 422;
  - each changed finding gets the same history entry;
  - the change is audited once per org as `finding.report_state_bulk`;
  - the response reports `report_state_changed`.

  UI: `components/findings/BulkReportStateMenu.tsx` in the findings bulk bar.
- `POST /agent/conversations/batch-category` with
  `{session_ids, category_id | null}` (analyst; owner or admin per run, as for
  PATCH; audited as `agent.conversation.batch_category`). An unknown category
  gets 404. UI: `components/agent/BatchRunActions.tsx` in the sidebar batch
  bar, which also has "archive the selected runs".

## Flags

| Flag | Default | Why |
|---|---|---|
| `AGENT_RUN_QUEUE_WORKER` | on | Only starts the admission worker. Nothing is queued unless a cap is set. Tests set it off. |
| `AGENT_MAX_RUNNING_RUNS` | 0 (off) | Global cap. |
| `AGENT_RUN_QUEUE_POLL_SECONDS` | 10 | Poll interval of the admission worker. |
| `AGENT_RUN_QUEUE_MAX_WAIT_HOURS` | 24 | Queued launches older than this expire. |
| org `max_running_runs` | 0 (off) | Set in the admin dialog. |
| `retention_days` | 0 (off) | Per org; runs in the scheduled pass (`AGENT_RUN_ARCHIVE_SCHEDULER`, off). |

The restore change is a bug fix and has no flag.

## Tests

`backend/tests/test_f4a_runs_archives_queue.py`, 17 tests:

- **Restore.** The audit scenario: archive without trim, continue, restore,
  and nothing is lost. A trimmed then continued run is merged without
  duplicates and its cost is not lowered. Restore is refused while the run is
  live.
- **Archives.** Get, hold and delete, including a held archive refused and
  the file removed. Batch archive by ids, with another org's id skipped, and
  batch delete. Retention purge that skips held archives and leaves the other
  package in place.
- **Goals.** Add, edit and withdraw, with steer notes, the scope check, the
  org check, and withdrawn goals not blocking. Revive, and revive refused on
  an archived run.
- **Queue.** No queue rows without a cap. FIFO with positions, refusal of a
  duplicate session, org isolation, and admission when a slot frees. Cancel,
  the emergency-stop hold and clear, the global cap, and expiry. The
  `/agent/query` route queuing past the cap, after which the worker starts it
  from the payload. Revive queuing past the cap.
- **Bulk operations.** Batch category, and bulk `report_state`.

No existing test was changed. `tests/conftest.py` sets
`AGENT_RUN_QUEUE_WORKER=false`.

## Left out

- **WS streaming across processes.** A queued WS launch that is admitted on
  another process runs normally, but its status events are not streamed to a
  socket held by a different process. The client sees the result through the
  conversation.
- **Approval and answer resumes.** These resume a paused run and do not take
  a new slot.
- **Fail-open admission.** If the queue tables cannot be read, the launch
  starts as before (logged). The queue is a scheduler, not a security gate.
- **Admitted rows are not updated.** An `admitted` row of a direct launch
  stays `admitted`. It counts for 180 s only, after which the ledger row holds
  the slot.
- **Old packages after delete.** Deleting an archive whose run is still
  trimmed by it leaves the trim marker; the earlier messages are then gone.
  The delete response says so (`trimmed_run`).
- **No hard goal delete.** Goal "delete" is a withdraw, so the audit history
  of proofs stays intact.
