# N6: run control

Rows: E63, E65, E66, E68. All four are DONE.

ARTEX was read for behavior only: `agent/mainagent.go`, `db/intent_schedule.go`,
and the task routes for intent rerun, rerun-blocked and extend. None of its code,
prompts or text is used.

## Flags (`core/config.py`)

| Flag | Default | Row | Notes |
|---|---|---|---|
| `AGENT_RUN_MAX_SECONDS` | 0 (no deadline) | E68 | Default run deadline. A run or template can set its own `run_max_seconds`. |
| `AGENT_RUN_MAX_EXTENSION_SECONDS` | 7200 | E68 | Total seconds operators may add to one run. |
| `AGENT_RERUN_ATTEMPTS` | 1 | E65 | Attempts one rerun grants. Capped at 3. |
| `AGENT_MAX_WORK_DELAY_SECONDS` | 3600 | E66 | Longest `not_before` delay. |
| `AGENT_MAIN_AGENT` | **off** | E63 | Turns on the orchestrator chat routes. |

Why these defaults:

- Rerun, delay and extend only act when an operator calls them, or when the
  planner passes `not_before`. With no command queued, the think-turn hook
  only publishes a read model.
- The deadline is unset by default, so run behavior is unchanged until someone
  sets it.
- The chat can start and stop runs, so it is off by default.

## E65: rerun live work items

### Work items

A work item is a penetration task-graph node (`penetration_task_graph.py`) in
the run's engagement brain. `run_work.work_items` sorts each node into one of
these states:

- `blocked`: the node has an explicit `blocked_reason`, or a quarantined
  in-flight tool (`recovery_required`);
- `exhausted`: the status is `retry` and the attempts are used up;
- `waiting_dependency`, `delayed`, `ready`, `running`, `retry`, `proven`,
  `killed`, `pending`.

Only `blocked` and `exhausted` items can be rerun. Two kinds of item are
refused:

- items blocked by the authorization matrix, because the next sync would
  block them again;
- items already rerun 5 times.

### Read model (G1)

At the start of each think turn, the run publishes a view of its session:

- the items;
- counts per state;
- the live-budget admission (`RunBudget.admit_specialist`, D2);
- the deadline.

The view goes to the process-local store and to the `run_work` coordination
read model.

`GET /agent/sessions/{id}/work` returns the newest view it can find, in this
order:

1. the local view;
2. the shared view from another process;
3. the saved run snapshot (`source: snapshot`).

Every source is checked against the caller's organization.

### Commands

A rerun or schedule on a live run works like this:

1. The command is validated against the run's view.
2. It goes to the run's owner process (the G1 `work.command` request) and
   waits in a queue there.
3. The think node applies it at its next turn, the same single-writer point
   as the candidate inbox and deepen requests.
4. The changed brain is saved to the snapshot.
5. A trace step and a steer note go to the planner. The note says:
   "Re-queued items are ready: dispatch …".

The live budget is checked when the command is accepted and again when it is
applied.

A rerun does the following:

- raises `max_attempts` to the attempts used plus the allowance;
- clears the block and the quarantine. Clearing a quarantine needs
  `acknowledge_reconciliation`; without it the route returns 428;
- clears any delay;
- sets the item to ready and records the rerun in `last_failure`.

### Ended runs and revive

When no process runs the session, the rerun is written into the saved
snapshot. With `revive` (on by default), `revive_run` then starts a
continuation run on the same session:

- it uses the same background invoke as `POST /agent/query`, with the
  conversation's mode and owner;
- the new run restores its brain from the snapshot.

Pilot sessions are never revived.

### Refusals

Every route answers 409 when:

- the run is archived;
- the org's emergency stop is engaged;
- the run was stopped by an operator, meaning its stop flag is set or its
  last ledger run is `cancelled`.

These refusals are audited as `*_refused`.

### API (analyst, audited)

- `POST /agent/sessions/{id}/work/{item_id}/rerun`
  - Body: `{acknowledge_reconciliation, allowance, revive}`.
  - Audit events: `agent.work.rerun` and `agent.work.rerun_refused`.
- `POST /agent/sessions/{id}/work/rerun-blocked`
  - Reruns every rerunnable item.
  - Reports skipped items with reasons, for example a quarantine without the
    acknowledgement.
  - Audit event: `agent.work.rerun_blocked`.

### UI

`RunWorkSection`, under the specialists list in the run control panel:

- blocked, exhausted and delayed items, each with a Rerun button;
- a "Rerun all blocked" button;
- a note when the budget cannot start another specialist.

## E66: delayed work

- **Due time.** `TaskNode.not_before` holds the due time in epoch seconds,
  rounded up. A delayed node keeps its status.
  - `ready_wave` filters delayed nodes out before it cuts the wave, so a
    delayed critical item never takes a slot from other ready work.
  - `claim_task_leases` and `claim_next` skip delayed nodes.
  - `_clock()` can be replaced by a fake clock in tests.
- **Planner view.** `format_graph_for_scheduler` shows `waiting=N` and a
  "waiting (delayed, not claimable yet; other work proceeds)" section with
  "waiting until <UTC>".
  - A dispatch with nothing leasable says that work is delayed, not finished.
- **Dispatch arguments.** `fireteam_dispatch(not_before=..., defer_hypothesis_ids=[...])`:
  - `not_before` is an RFC 3339 time with a timezone, or a delay in seconds
    such as `"+600"`;
  - `not_before` without ids is an error;
  - the tool doc in `prompts.py` describes both arguments.
- **Operator API.** `POST /agent/sessions/{id}/work/{item_id}/schedule` with
  `{not_before}`. An empty value clears the delay.
  - Running, proven and killed items cannot be delayed.
  - A delay longer than `AGENT_MAX_WORK_DELAY_SECONDS` gets 422.
  - Audit event: `agent.work.schedule`.

## E68: run deadline and extension

- **Arming.** `run_work.arm_deadline` runs in `invoke`. It takes
  `run_max_seconds` from the request, else from the template flag
  `run_max_seconds`, else from `AGENT_RUN_MAX_SECONDS`. It is cleared when the
  run ends.
- **Enforcement.** The deadline is checked in `_route_after_think`,
  `_route_after_analyze` and `_generate_response_node`, which are the turn
  boundaries. Once it has passed, the run reports with completion reason "Run
  deadline reached …".
  - That reason goes through `_enter_budget_wrapup`. Running specialists see
    wrap-up and admission stops, the same as the budget wrap-up.
- **Extension.** `POST /agent/sessions/{id}/extend` with `{seconds}`:
  - analyst only, audited as `agent.run.extend` / `agent.run.extend_refused`;
  - routed to the run's owner process (G1 `work.extend`);
  - refused when the run has no deadline (404);
  - refused when the total extension would pass
    `AGENT_RUN_MAX_EXTENSION_SECONDS`, or the deadline would pass the run's
    hard turn or request limit (409).
- **UI.** The run control panel shows the time left and an Extend button that
  asks for minutes.

## E63: orchestrator chat (`AGENT_MAIN_AGENT`)

The chat is a conversation, not a run. Chats are stored in
`agent_orchestrator_chats`, with one owner per chat in one organization.

The planner answers in a JSON protocol: `{"tool", "args"}` or `{"reply"}`.
Any configured provider works without native tool calling. One user message
allows at most 6 tool steps.

### Tools (`services/agent/orchestrator_chat.py`)

Each tool runs as the chatting user and inside that user's organization.

| Tool | Role | Notes |
|---|---|---|
| `list_runs`, `run_status`, `search_run_traces` | viewer | Runs are resolved in the user's org (`platform_queries.resolve_run`). `run_status` returns the run, goals, outcome card, coverage and the work counts and deadline. |
| `list_llm_profiles` | viewer | Name, provider, model, enabled, priority, context window, max output and posture. It never returns keys, headers, base URLs or bodies. |
| `start_run` | analyst | From a template or an objective. Needs an in-scope target (`in_scope_host`). Goes through `POST /agent/query` as the user, so the objective gate, RoE, templates and approvals all apply. |
| `stop_run`, `pause_run` | analyst | `pause_run` stops the run and says so: Prowl has no pause. |
| `steer_run` | analyst | `queue_steer` plus a durable hint, the same as the steer route. |
| `draft_custom_tool`, `draft_skill`, `draft_mcp_server` | analyst | Each is validated by the existing validators and created with `enabled=False`. Drafts take no secrets and no headers, and `created_by` is `orchestrator-chat:<user>`. A duplicate name is refused. An admin enables a draft in the existing Settings pages. |

Every call is audited as `agent.main.tool` with an argument preview. The
outcome is `success`, `denied` or `failure`. A role refusal still holds when
the call comes from inside the chat loop.

### Routes (`/agent/orchestrator-chat`)

All routes answer 404 when the flag is off.

- `GET /tools`
- `GET ""` (list chats)
- `GET /{chat_id}` (only the owner's chats)
- `POST ""` with `{message, chat_id?}`
- `POST /tools/{name}` (a direct call; returns 403 on a role or scope denial)

### UI

`/agent/orchestrator`: a chat list, the messages with tool-call badges, and
the tools the user may use.

## Tests

| File | Tests | Covers |
|---|---|---|
| `backend/tests/test_n6_run_work.py` | 16 | Classification, allowance, refusals, live-budget checks at accept and at apply, the shared view and org check, a fake clock for delays, no starvation, `not_before` parsing and bounds, deadline arm, expiry, extension cap and org, orchestrator routing to wrap-up, the template flag. Routes: snapshot rerun with revive, live queueing, refusals (halted, stopped, archived), extend. |
| `backend/tests/test_n6_orchestrator_chat.py` | 9 | The flag; viewer read-only, including inside the chat loop; org scoping of runs, status and traces; in-scope start; no key leak; drafts created disabled with no overwrite; chat ownership. |

## Files touched

- **Shared files:**
  - `backend/app/main.py`: 2 routers and 1 model import;
  - `services/agent/orchestrator.py`: invoke `run_max_seconds`, the think-turn
    hook, deadline checks in the routers and in the final report, and cleanup
    in `finally`;
  - `services/agent/tools.py`: the dispatch arguments;
  - `frontend/src/lib/api.ts`: types and methods, additive;
  - `components/agent/RunControlPanel.tsx`: 2 lines.
- **Other edits:**
  - `penetration_task_graph.py`;
  - `run_templates.py`;
  - `prompts.py`;
  - `session_purge.py`;
  - `core/config.py`;
  - `api/routes/agent.py`: the `run_max_seconds` request field.
- **New backend files:**
  - `run_work.py`;
  - `orchestrator_chat.py`;
  - `api/routes/agent_run_work.py`;
  - `api/routes/agent_orchestrator_chat.py`;
  - `models/agent_orchestrator_chat.py`.
- **New frontend files:**
  - `RunWorkSection.tsx`;
  - `app/agent/orchestrator/page.tsx`.

## Left out

- **Hunt-engine intents.** Not rerunnable. They are planner-owned and
  short-lived, and the planner's own rule allows one retry per route. A
  manual rerun would bypass that rule.
- **Latency of live commands.** A command applies at the next think turn, so
  a rerun queued during a long fireteam wave waits for the wave to end.
- **Revive a run paused on a question.** A run that ended waiting for an
  approval or a question is revived as a new invoke. The pending question is
  not resumed.
- **Mid-wave deadline.** The deadline is checked at turn boundaries only. A
  wave in flight finishes first, bounded by the existing per-wave timeouts.
- **Planner-visible countdown.** The deadline is not shown to the planner as
  a countdown.
- **Chat tool calling.** The chat has no streaming and no native provider tool
  calling.
- **Draft badges.** The settings pages show drafts as ordinary disabled
  entries; the `created_by` field marks their origin. No new badge was added,
  to avoid conflicts with the i18n work.
