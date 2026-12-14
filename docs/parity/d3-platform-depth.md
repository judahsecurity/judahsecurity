# Depth phase D3: platform depth

Rows deepened: P1, P6, P8 (LLM pool), P17, P18 (notifications), P34 (triggers),
P20 (MCP platform server), P14, P15 (chat bridge). All five items are done.
The ARTEX `llmpool`, `notify/filter.go`, `server/triggers.go`,
`cmd/artex-mcp-server` and `chatbridge` code was read for behaviour only.
Everything here is an independent Python/TS implementation.

## 1. LLM pool: context fit and rotation (P1, P6, P8)

`backend/app/services/agent/llm_pool.py`, wired into
`ResilientFallbackChatModel._plan` (`model_router.py`). Each call to a profile
chain now does this before the first attempt:

- **Context fit.** The input is estimated with the context guard's estimator
  (`chars / 3.5` per message, plus the bound tool schemas). The member's
  maximum output is added. That is the profile's `max_output_tokens`, or the
  model's `max_tokens`, or the guard's default. A member whose profile
  `context_window` is smaller than the total is skipped for this call. Each
  skip is recorded in two places:
  - a usage row with `status="skipped"` and `error_class="context_window"`
    (no record body is written);
  - an entry in a bounded in-process ring, shown as `skips` in
    `GET /llm/health` and on the LLM settings health card.

  If no member fits, only the member with the largest window is tried, so the
  context guard and the provider decide; the other members are recorded as
  skipped. A profile with no `context_window` is never skipped.
- **Rotation.** Each chain has a per-call `rotation` setting:
  - `priority` (the default) keeps the chain order, as in P6.
  - `round_robin` sorts members by profile `priority` (lower first, chain
    order breaks ties). Within a group of equal priority, the least recently
    used member goes first. A use is recorded on success, keyed by
    org | session | task.

  Members whose breaker is open are still left out first, as before.
- `rotation` is stored on the session chain only when it is `round_robin`, so
  existing chains and templates are unchanged.
- API: `POST /agent/query` and the WS `query` message accept
  `llm_rotation: "priority" | "round_robin"`.
- UI: the launch dialog has a "Round robin" switch (`?llm_rotation=round_robin`).
- `GET /agent/sessions/{id}/llm/resolution` now reports `rotation`, plus
  `priority` and `context_window` for each chain member.

No flag. Skipping only avoids calls the provider would reject with a context
error. Round robin applies only when a launch asks for it.

## 2. Notifications (P17, P18)

`services/notification_service.py`, `api/routes/notification_channels.py` and
`/settings/notifications`.

New columns on `notification_channels`:

| Column | Meaning |
|---|---|
| `filters` | JSON scope filters, described below. |
| `rate_limit_count` | Messages per window. `0` turns the limit off. |
| `rate_limit_window_seconds` | Window length, 60 s to 1 day. |
| `digest_mode` | `off`, `hourly` or `daily` (UTC). |

`notification_deliveries.digest_id` is also new.

**Filters.** `filters` holds `session_ids`, `asset_ids`, `label_ids` (asset
groups are labels), `vuln_include` and `vuln_exclude`. Lists are validated on
save. An empty list means no restriction.

- The run filter applies to every event that belongs to a run. Finding events
  belong to their run through `metadata.session_id`. Prefixes of 4 or more
  characters are allowed.
- The asset, group and class filters apply to finding events only:
  `finding.created`, `retest.verdict` and `finding.status_changed`.
- Class terms are matched against a haystack built from the finding's CWE,
  `oracle_opes_category`, metadata category, class and type, title, and tags.
  - CWE terms (`CWE-79` or `79`) must match the CWE exactly.
  - Other terms match as case-insensitive substrings.
  - Exclusion wins over inclusion.
- The event context is resolved in the organization: the finding is joined to
  an asset of the same org. An id from another org resolves to nothing, so a
  filtered channel never receives it.

**Status-change events.** The new event kind `finding.status_changed` is
emitted by `PUT /vulnerabilities/{id}` and `POST /vulnerabilities/bulk-update`
when the status really changes. It carries the old status, the new status and
the actor. It is filtered by severity and by the `notify_findings` org switch.
Retest verdicts keep their own kind, `retest.verdict`.

**Rate limit.** When a channel has already received N deliveries inside the
window, further events are stored as `held`. They are due at the end of the
window, or at the time of the earliest held row.

**Digest mode.** Every event is `held` until the next full hour, or until UTC
midnight for `daily`.

**Worker.** `process_due` first calls `flush_digests`. For each channel it
folds the due held rows into one `digest` delivery: the count, counts per kind,
the highest severity, and up to 50 items with title, severity and link. The
held rows become `digested` and point to the digest through `digest_id`. On
Postgres the flush uses `SKIP LOCKED`, so two workers do not send the same
digest. A digest is retried like any other delivery.

**UI.** The channel dialog has a "Scope filters" section and a "Volume"
section (delivery mode, rate limit). The channel list shows the policy and the
number of held events. The delivery log can filter on `held` and `digested`.

## 3. Triggers (P34)

`services/agent/run_triggers.py`, `api/routes/agent_runs.py` and
`/agent/automation`. New columns on `agent_run_triggers`: `interval_minutes`,
`jitter_seconds`, `next_due_at`, `target`, `tool_names` and
`concurrency_policy`.

New conditions:

| Condition | Source | Target |
|---|---|---|
| `interval` | `due_intervals()` in the trigger worker loop. Fires every N minutes (5 min to 7 days) plus a random 0..jitter seconds. Rows are locked while due ones are found; the next slot is scheduled before matching. | `target`, else the template's first target. Out-of-scope targets are refused (422 when the trigger is saved, `refused` when it fires). |
| `goal.met` | `run_goals.prove_goal`, when no goal of the run is left unproven. Waived goals do not count as proven. | The run's seed target. |
| `run.timeout` | `action_ledger.finish_run` with status `timeout`. | The run's seed target. |
| `tool.call` | `action_ledger.append_action` on `started`. A per-org cache (30 s) of enabled tool triggers means a tool call with no matching trigger costs one dict lookup; all database work runs on the trigger pool. Names may use `*` patterns. | The run's seed target. |
| `run.created` | `action_ledger.start_run`. | The run's seed target. |

**Concurrency policy** (per trigger):
- `serial`: a fire is `skipped` while a run this trigger started is running.
- `parallel`: the P9 behaviour. Up to `max_concurrent` runs; extra fires wait
  for up to 1 hour.
- `merge`: if one of the trigger's runs is running, the fire is queued as an
  operator hint on that run with `run_control.queue_steer`, which is
  G1-routed. The fire is recorded as `merged`, with the run's session id. The
  hint says it is context, not new scope. Otherwise a new run starts.

**Loop guards:**
- A run started by a trigger never fires that same trigger, for any
  run-lifecycle condition.
- A run started by any trigger never fires `run.created` triggers. The launch
  runs with the `launching_trigger` ContextVar set, and its fire row is also
  checked, so chains through `run.created` cannot form.

**Unchanged:** triggers are created disabled; changes are admin-only; the
admin who enables a trigger is its `run_as` user; cooldown and daily cap;
every fire is audited (`agent.trigger.fire`; `merged` counts as success);
scope and RoE are checked through the normal `query_agent` path.

**UI.** The new-trigger dialog shows the interval, jitter and target fields
for `interval`, a tool-name field for `tool.call`, and a policy select. The
minimum severity applies only to finding and retest events. The trigger list
shows the schedule, the next due time, the tool names and the policy.

## 4. MCP platform server: read tools (P20)

These tools are in `services/mcp_platform_server.py`. All need `mcp:read` (or
`mcp:run`), take a `run_id` (run id, session id or unique prefix) and resolve it
in the key's organization. Nothing here changes state.

- `get_run_coverage`: the coverage frontier. It uses the same scope as
  `GET /agent/sessions/{id}/frontier` (graph and facts). It returns tested,
  waived (with the reason) and untested assets, with counts, capped by `limit`.
- `get_run_egress`: allowlist, per-host allowed and denied counts, and recent
  denials (reasons go through the chat filter).
  - It reads the local ledger first, then the G1 shared read model.
  - A ledger that belongs to another org is refused.
  - `source` is `local`, `shared` or `none`.
- `get_run_outcome`: the P9 outcome card (`run_outcome.build_outcome`).
- `get_run_goals`: the goals with their state, cited evidence and finding ids,
  and waivers, plus `all_closed`.

## 5. Chat bridge (P14, P15)

`services/chat_bridge.py`.

**Config version binding.**
- `chat_bridge_configs.config_version` is incremented on every
  `PUT /notifications/chat-bridge` that changes anything, and returned by
  `GET`.
- Each approval message stores the version it was sent under, in
  `chat_approval_messages.config_version`.
- On a button press the bridge re-reads the stored settings rather than the
  poller's cached copy:
  - If the bridge is off, the press is refused.
  - The sender is authorized against the current chat and user allowlists.
  - The nonce is spent only if the message's version equals the current one;
    the version is part of the `UPDATE ... WHERE`.
  - The version is read again just before `decide`.
- A version mismatch closes the message with "settings changed, decide in
  Prowl". It is audited as `chatbridge.approval_refused`, and the approval
  stays pending.
- Messages sent before this change have no version, so their buttons are
  refused. That is the safe default.

**Steer relay.** Free text that becomes a steer now gets a short reply. The
reply acknowledges the message (with its length, and whether it was cut to
4000 characters) and says where it went: queued as an operator steer for run
`xxxxxxxx`, read by the commander at its next step. If the run did not
confirm it is still active, the reply says so. With `share_text` on, it also
echoes a filtered excerpt of the message. The audit event records whether the
steer was delivered.

**`/resume`.** Prowl still has no resumable pause:
- `/pause` replies "pause = stop" and points to `/resume`.
- `/resume` explains that the run was stopped and that the way to continue is
  a follow-up message in Prowl, which starts a run continuing the same session.
- `/resume` on a run that is still running says there is nothing to resume.

`/help` lists `/resume`.

## Flags

No new settings. The new behaviours are additive and opt-in per object:

| Behaviour | How it turns on |
|---|---|
| Context-fit skip | A profile declares `context_window`. |
| Round robin | The launch asks for it. |
| Filters, rate limit, digest | Set on a channel. |
| Trigger conditions | Triggers are created disabled. |
| MCP tools | Read-only. |

Chat button version binding is a tightening and is always on (it applies only
when `CHAT_BRIDGE_ENABLED` is on). The existing flags still apply:
`AGENT_RUN_TRIGGERS_ENABLED`, `NOTIFICATION_CHANNELS_ENABLED`,
`MCP_SERVER_ENABLED` and `CHAT_BRIDGE_ENABLED`.

## Schema

These are added through the `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` list in
`main.py`:

- `notification_channels`: `filters`, `rate_limit_count`,
  `rate_limit_window_seconds`, `digest_mode`
- `notification_deliveries`: `digest_id`
- `agent_run_triggers`: `interval_minutes`, `jitter_seconds`, `next_due_at`,
  `target`, `tool_names`, `concurrency_policy`
- `chat_bridge_configs`: `config_version`
- `chat_approval_messages`: `config_version`

## Tests

`backend/tests/test_d3_platform_depth.py` has 30 tests. It covers:

- **LLM pool:** skip with its usage row and ring entry, the largest-window
  fallback, round robin alternation and priority grouping, and chain
  normalisation.
- **Notifications:** filter validation; matching by run, asset, label, CWE,
  category and exclusion (with a foreign-org finding); the run filter on run
  events; status-change emission; rate-limit holding and the digest flush;
  hourly digest; API persistence; route emission.
- **Triggers:**
  - validation, and the interval schedule with jitter;
  - interval scope refusal;
  - goal.met, timeout, run.created and tool.call matching, with both loop
    guards and the ContextVar marker;
  - the cheap tool hook;
  - the serial, merge and parallel policies;
  - the routes (created disabled, scope 422, `next_due_at` on enable);
  - goal.met emission.
- **MCP:** the tools are listed, outcome, goals, coverage and egress return
  data, and cross-org access is refused.
- **Chat:** a press after a settings change is refused; the current
  allowlist is used, not the cached one; the bridge being off is refused; a
  press with unchanged settings works; the steer acknowledgement, with and
  without `share_text`; `/pause` and `/resume` wording.

The `test_chat_bridge.py` fixture now stores the bridge config rows, because
presses re-read them.

## Left out

- **Notification digests.** The rate-limit count is per channel, approximate
  under concurrent emitters (two emit threads may each see N-1). Digest
  boundaries are UTC. There is no per-channel time zone and no "quiet hours".
- **Filters by name.** The asset, group and run filters take ids typed as
  text. There is no picker in the dialog yet.
- **`merge` policy and paused runs.** Merge steers the newest running run of
  the trigger. If that run is owned by a process that has died, the steer is
  queued locally and the fire is still recorded as `merged`. `queue_steer`
  reports in-flight state only.
- **Tool trigger cache.** The `tool.call` trigger cache is per process,
  invalidated on change in the process that served the change, and otherwise
  refreshed within 30 s.
- **Templates.** Run templates do not store `llm_rotation` yet; only a launch
  does.
- **Skip ring.** The skip ring is per process, like breakers. It is not merged
  through the G1 read model; the usage rows are the durable record.
- **`/resume`.** It does not resume, because Prowl has no pause. When pause
  exists, the command is the hook to wire it.
