# G3: functional gaps left out by P2, P5, P8, P9, P10, P13a and P13b

Rows deepened: T49, P35, E48, P40, P39, E13, E42, T42/P50, T8/T5. All of them
were already DONE in the parity table; this phase closes the items that their
phase docs listed as left out.

| # | Item | Row | Status |
|---|------|-----|--------|
| 1 | Retarget credentials mapping | T49 | DONE |
| 2 | Templates in scheduled scans, and full template on WS launch | P35 | DONE |
| 3 | Goals in pilot mode | E2 | Not implemented on purpose (see below) |
| 4 | Outcome card `skill_misses` | E48 | DONE |
| 5 | bbot agent tool `import_bbot_output` | P40 | DONE |
| 6 | ScopeSentry scheduled sync | P39 | DONE (flag off) |
| 7 | `record_fact` for specialists | E13 | DONE (flag off) |
| 8 | Lesson usage UI | E42 | DONE |
| 9 | Commander `ask_user` answered on browser hand-back | T42, P50 | DONE (behind `AGENT_SHARED_BROWSER`) |
| 10 | Repeater history, re-open/resend, diff of two exchanges | T8, T5 | DONE |

## What shipped

### 1. Retarget with identity mapping (T49)

`backend/app/services/agent/run_retarget.py`

Before this change, retarget dropped every session identity. Now each
identity of the source run gets an explicit action in `identity_map`, keyed by
the source identity's name:

| Action | What happens |
|--------|--------------|
| `drop` | Not carried over. This is the default for any identity left out of the map. |
| `reenter` | The analyst types a new secret, with an optional new target, name, role and tenant. It is validated and sealed like any session credential. |
| `existing` | Reuses a credential (`credential_id`) that another session in the same org already holds for one of the mapped new hosts. |
| `copy` | Copies the sealed secret to the new host. Refused unless `acknowledge_secret_copy: true` is sent. |

Rules:
- Secrets are never moved to a new host silently. `copy` needs the explicit
  acknowledgement, and every other action either drops the secret or uses a
  secret already meant for the new host.
- Each resulting identity target is re-checked with the same scope and RoE
  check as the host map. Any failure is a 422 and nothing is cloned.
- The audit record (`agent.run.retarget`) lists each identity's action and a
  summary that contains no secrets.

API:
- `POST /agent/sessions/{sid}/retarget/identity-options` (analyst) returns
  masked views of the source identities and, per new host, the org identities
  that could be reused.
- `POST /agent/sessions/{sid}/retarget` accepts `identity_map`. The response
  includes `identities` and `cloned.identities`.

UI: the run details panel has an "Identities" step, with a per-identity action
picker.

### 2. Run templates in scheduled scans and WS launches (P35)

**Scheduled runs.** There is a new schedule-only scan type, `agent_run`,
configured as `{run_template_id, max_targets (1..10)}`.
- The schedule's resolved targets go through `web_targets`. CIDRs are skipped,
  and if no targets resolve, the template's own target is used.
- Each target is launched through the same `query_agent` path as a manual
  launch, with `template_id` set. Scope, RoE, budget and the objective gate
  apply unchanged.
- The schedule's creator must still be an analyst or admin in the org when the
  schedule fires.
- On create and update, the template must belong to the schedule's org.
- Each launch is audited as `agent.schedule.launch`.

Code: `run_templates.launch_scheduled_runs`,
`schedule_worker._run_agent_template_schedule`, and
`scan_schedules.validate_agent_run_config`. The schedules page has a template
picker.

**WS launch path.** `routes/agent.py::_ws_launch_request` applies the whole
template on the server: target, mode, playbook, assessment mode, price limit,
assessment policy, LLM profiles and rotation. Fields the client sent itself
still win, so the launch dialog behaves as before. `_check_pilot_session` now
runs after the merge, so a template that selects pilot mode is checked
correctly.

### 3. Goals in pilot mode: not implemented, on purpose (E2)

Pilot runs are bounded playbook runs and cannot satisfy goals:
- `PILOT_ALLOWED_TOOLS` does not include `prove_goal` or `fireteam_dispatch`,
  so the open-goal completion gate could never be met.
- Pilot runs stop fail-closed: on `PILOT_STOP_ERRORS`, on the request budget,
  or on "coverage incomplete". They do not end on a self-declared completion
  that a goal gate could hold back.
- Adding goals would therefore only add an LLM decomposition call and a gate
  that can never pass.

The orchestrator skips goal decomposition and the goal gate when
`mode == "pilot"`. A test in `test_g3_outcome_pilot.py` locks this in. The
playbook itself is the pilot's definition of done.

### 4. Outcome card `skill_misses` (E48)

`run_outcome._skill_misses` groups the session's `agent_skill_events` rows
with `kind='miss'` into this shape:

```
{total, distinct, items: [{name, category, count, agents, last_at}]}
```

If the telemetry table is missing, the value is `null`. The run details panel
lists each missed skill.

### 5. bbot agent tool (P40)

`import_bbot_output(workspace_file | path, dry_run=False)`, an engine memory
tool.
- It reads only from the session workspace (`session_workspace.read_file`), so
  there is no arbitrary file access. Size is capped at `BBOT_IMPORT_MAX_BYTES`.
- Import goes through the same `import_bbot_file` and `ImportScope` rule as the
  upload endpoint.
- It returns a compact summary: counts plus at most 20 out-of-scope samples.
- It is audited as `asset.import_bbot`, with actor `agent:session:<sid>`.
- It is confirmation-gated because it writes assets. `CONFIRM_BY_DEFAULT_TOOLS`
  forces `confirm` unless the org policy names the tool explicitly, and the
  default project policy also lists it as `confirm`.

### 6. ScopeSentry scheduled sync (P39)

`backend/app/services/scopesentry_scheduler.py`
- Each connection has a `sync_interval_minutes`: 0 or null turns it off, and
  otherwise it must be between 15 and 10080, or the request gets a 422.
- New columns: `next_sync_at`, `sync_lease_owner`, `sync_lease_until`. They
  are added through the ALTER list in `main.py`.
- The worker runs only when `SCOPESENTRY_SCHEDULED_SYNC` is on. Each tick it
  takes a lease with a conditional UPDATE, so only one process syncs a given
  connection. It then runs the same sync as the on-demand button, releases the
  lease and sets the next due time.
- Each run is audited as `integration.scopesentry.scheduled_sync`, with actor
  `system:scopesentry-scheduler`.
- The connection view returns `sync_interval_minutes`, `next_sync_at` and
  `scheduled_sync_available`. The integrations page has an interval field.

### 7. Specialists' `record_fact` (E13)

When `AGENT_SPECIALIST_FACTS` is on and a specialist's allowed tool set
includes `record_fact`, its prompt gets short guidance on recording facts.
- Provenance is set on the server: `origin="specialist"`, with
  `origin_detail` set to the specialist name taken from the running specialist
  context. A model cannot forge it.
- With the flag off, the specialist prompt is unchanged.

### 8. Lesson usage UI (E42)

`frontend/src/components/agent/LessonUsageCard.tsx` is on the agent analytics
page. It shows lesson injections and outcomes per mode, with a session filter,
using the existing `lesson_usage` API.

### 9. Commander `ask_user` answered on browser hand-back (T42, P50)

When the commander's `ask_user` asks the operator to act in the shared
browser, the question is noted with `shared_browser.note_commander_question`.
- This happens only when `AGENT_SHARED_BROWSER` is on and the question holds
  the browser.
- The pending question carries `browser_hold`.

When the operator hands the browser back with a note, that note becomes the
answer:
- `routes/agent.py::resume_answer_in_background` saves it as a user message
  (`[shared browser hand-back by X] ...`) and resumes the run as the
  conversation owner.
- It refuses if a task is already running for the session, or if the
  conversation belongs to another org.
- The hand-back audit detail and the response include `answered_commander`.
- A hand-back without a note leaves the question open, as before.
- Answering the question in chat clears the registry entry.

### 10. Repeater history and exchange diff (T8, T5)

Table `agent_replay_history`, model `backend/app/models/agent_replay_history.py`.
- Every analyst replay stores its request, with headers sanitized and redacted
  by the evidence store. It also stores the response status, length, timing,
  the new evidence id and an optional label. Only the last
  `AGENT_REPLAY_HISTORY_MAX` entries per session are kept (default 50, capped
  at 500).
- `diff_exchanges` compares two exchanges of the same session:
  - request line and status equality;
  - request and response header changes (added, removed or changed);
  - unified diffs of request and response bodies. JSON is compared
    pretty-printed with sorted keys, and `equal_normalized` reports when only
    key order or whitespace differ.

TrafficPanel:
- A "Repeater history" section. Each entry can be re-opened into the editor
  (prefilled with what was sent, then changed and resent), diffed against the
  exchange it was made from, or deleted.
- Tick boxes on the traffic list select any two exchanges. "Compare" opens a
  side-by-side dialog: A/B summary columns, an A/B header table and coloured
  body diffs.
- The replay editor has a label field.

API:
- `GET /agent/sessions/{sid}/traffic-replays?limit=` (viewer) returns
  `{items, keep}`.
- `DELETE /agent/sessions/{sid}/traffic-replays/{id}` (analyst) returns 204 and
  is audited as `agent.traffic.replay_history_delete`.
- `GET /agent/sessions/{sid}/traffic-diff?a=&b=` (viewer) sends no traffic.
- `POST .../traffic/{evidence_id}/replay` accepts `label` and returns
  `history_entry`.

These are hyphenated paths so that they do not collide with
`/traffic/{evidence_id}`.

## Flags (`backend/app/core/config.py`)

| Flag | Default | Effect |
|------|---------|--------|
| `SCOPESENTRY_SCHEDULED_SYNC` | `False` | Starts the ScopeSentry scheduled-sync worker. |
| `SCOPESENTRY_SCHEDULED_SYNC_TICK_SECONDS` | `60` | Worker poll interval. |
| `AGENT_SPECIALIST_FACTS` | `False` | Adds `record_fact` guidance to specialist prompts. |
| `AGENT_REPLAY_HISTORY_MAX` | `50` | Repeater history entries kept per session. |

Item 9 sits behind the existing `AGENT_SHARED_BROWSER` (default off). Items 1,
2, 4, 5, 8 and 10 are additive API and UI and are not agent-loop changes. The
bbot tool is new but confirmation-gated by default.

## Schema

- New table: `agent_replay_history`.
- New columns on `scopesentry_integrations`: `sync_interval_minutes`,
  `next_sync_at`, `sync_lease_owner`, `sync_lease_until`.
- New scan type in `CONTINUOUS_SCAN_TYPES`: `agent_run`, schedule-only.

## Deliberately left out / limits

- **Commander question registry is per process**, like the rest of the shared
  browser state. A hand-back that lands on another worker process does not
  answer the question; the operator answers in chat as before.
- **ScopeSentry scheduled sync needs both the flag and a per-connection
  interval.** There is no backoff beyond the next interval after a failed sync.
  Each failure is audited and recorded as the connection's last error.
- **Repeater history stores the redacted request only.** Re-opening an entry
  resends what was recorded. Credentials still come from the chosen identity,
  never from history.
- **The diff compares redacted, capped bodies**, as stored. Binary bodies are
  compared as their recorded text.
- **Retarget `existing`** only offers credentials already held by another
  session of the same org for a mapped new host. There is no org-wide
  credential vault to pick from.
- **Scheduled template runs** launch at most 10 targets per firing. CIDR
  targets are skipped, because agent runs need web targets.
- **Pilot goals** were not implemented; see item 3.

## Tests

| Test file | Tests |
|-----------|-------|
| `test_g3_retarget_identities.py` | 4 |
| `test_g3_templates_scheduled.py` | 4 |
| `test_g3_outcome_pilot.py` | 3 (skill misses, plus the pilot decision) |
| `test_g3_bbot_agent_tool.py` | 3 |
| `test_g3_scopesentry_schedule.py` | 6 |
| `test_g3_specialist_facts.py` | 3 |
| `test_g3_browser_commander_answer.py` | 5 |
| `test_g3_repeater_history.py` | 6 |

All files are in `backend/tests/`.
