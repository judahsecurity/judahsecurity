# F4b: pause/resume, side-question depth, chat questions

Rows deepened: P36 (pause/resume), E63 (orchestrator chat `pause_run`),
E44 (side questions), P14 and P15 (chat bridge). All stay DONE; the
"pause = stop" caveats are gone.

ARTEX was read for behaviour only: `server/task_control.go` (pause, resume,
`admitPausedTask`), `server/chatbridge_commands.go`, `sidequestion/*`
(`README.md`, `CONTEXT_BUDGET.md`, `context.go`, `service.go`) and
`server/side_questions.go`. No code, prompts or text were copied.

## 1. Real pause / resume (P36, E63)

Module: `backend/app/services/agent/run_pause.py`. Model:
`AgentRunPause` (`agent_run_pauses`) in `models/agent_run_pause.py`.

### What a pause does

A pause holds the run. It does not stop it and frees nothing.

- **Turn-boundary gates.**
  - The commander checks the gate at the start of every think turn and again
    in the tool node, before it runs a chosen tool.
  - Every specialist checks it before each model call.
  - A held actor makes no new model or tool calls. Tool calls already in
    flight finish, and their results are kept: the specialist appends them
    to its messages, and the commander reaches its next gate with them in its
    state.
  - The fireteam wave does not start refill members while the run is paused.
- **Checkpoint.** The first time the commander reaches a gate, it does two
  things:
  - It saves the run snapshot (brain, work items, phase), using the existing
    `save_run_snapshot`.
  - It writes a checkpoint to the pause row: iteration, phase, token usage,
    the last 12 trace steps, work counts, the actors held, and the run
    deadline seconds left.

  The row moves from `pausing` to `paused` once every running actor is
  held: either the commander, or every running specialist when the commander
  is waiting on a wave.
- **Clocks stop.** Paused time is added to each of these:
  - the run deadline (E68: `run_work.pause_deadline` / `resume_deadline`;
    `deadline_reason` is never raised while paused);
  - the commander turn budget (`turn_deadline_value()`, also used by
    `tester_loop`, `observed_input_batch` and `live_hunt`);
  - each specialist's soft deadline;
  - the fireteam member and wave timeouts (`run_pause.wait`);
  - the outer request timeout of the REST background run, the three
    WebSocket run paths, and revive (`run_pause.wait_run`).
- **Status.** `pausing` / `paused` is shown in these places:
  - `GET /agent/sessions/{id}/pause`;
  - the `pause` block of `GET /run-control`;
  - the `run_pause` G1 read model;
  - run lists (`platform_queries.run_dict`: a `running` ledger row reads
    `paused`, with `operator_pause`), which is also what the chat bridge
    `/runs` and the orchestrator chat use;
  - the Run control panel header (badge, plus a Pause/Resume button).

### Overrides

- **Stop, kill and emergency stop win.** A task cancel (stop, specialist
  kill, emergency-stop broadcast) cancels held actors exactly like running
  ones. A held actor that sees the stop flag (including the cached org halt)
  returns at once. The commander then completes with "Stopped by operator",
  and the specialist ends with `operator_stopped`.
- **Pending approvals and operator questions** are not touched and stay
  pending. Their own expiry timers keep running; that is a safety property,
  so it is not extended.

### Pause timeout

`AGENT_RUN_PAUSE_MAX_SECONDS` (default 86400). A pause held past it ends
like this:

- the run's stop flag is set (without cancelling the task);
- the commander completes with reason `paused_timeout: ...`, and the ledger
  uses the same reason if the task is cancelled;
- held specialists end with a `paused_timeout` hint;
- the row becomes `timed_out`;
- the timeout is audited as `agent.run.pause_timeout`.

A paused row whose process is gone is timed out lazily by `sweep_expired`
when the pause view or a resume reads it. It is never rebuilt after the
maximum has passed.

### Resume

1. **The owner process is alive.** The resume is routed through G1 (`run.resume`,
   the same as extend) and the gates open. The run carries on in the same
   task and the same invoke (`resume_mode: live`). The paused time is added
   to every clock.
2. **The process ended while paused.** The pause row is still open and no
   process owns the run. `rebuild_paused_run` then does the following:
   - checks the conversation (pilot sessions are refused, as with rerun
     revive);
   - calls the admission hook;
   - marks the row `resumed` / `rebuilt`;
   - starts the existing continuation path, `revive_run`. The run uses the
     same session and conversation, its brain and work items are restored
     from the snapshot the checkpoint saved, and its deadline is re-armed
     with the seconds that were left. A note tells the commander what was in
     flight.

   This is a continuation invoke on the same session, not a new session.
   The ledger shows it as a new run row, as a rerun revive does.

A new run started on a session (`invoke`) closes any pause row left open by
a run whose process died (`superseded by a new run`).

### Concurrency cap (F4a)

Choice: **a paused run keeps its slot.** It still holds its asyncio task
and in-memory state, so a live resume never queues or fails on admission.
Only the rebuild path starts a new task, and it asks
`run_pause.ADMISSION_HOOK(session_id, org_id) -> (ok, reason)` first. A
refusal returns 429. F4a's queue was not on this branch, so the hook
defaults to admit. F4a can set it to its admission check (or to enqueue).
ARTEX frees the slot and re-admits through the queue on resume. We do not,
because our pause keeps live state that a queue wait could outlast.

### API (analyst, org-checked, audited)

- `GET /agent/sessions/{id}/pause` (viewer): `state`
  (`none|pausing|paused|resumed|stopped|timed_out`), `paused_by`, `reason`,
  `max_until`, `held`, `checkpoint_at`, `deadline_remaining_seconds`,
  `source` (`local|shared|database`).
- `POST /agent/sessions/{id}/pause` `{reason}`:
  - answers 409 when the run is not running, is already paused, is stopping,
    is archived, is stopped or is under emergency stop;
  - answers 404 when the flag is off;
  - is routed to the owner (G1 `run.pause`);
  - audit events: `agent.run.pause` and `agent.run.pause_refused`.
- `POST /agent/sessions/{id}/resume`:
  - resumes live, or rebuilds the run;
  - answers 409 when the run is not paused;
  - answers 429 when admission refuses the rebuild;
  - audit events: `agent.run.resume` (`mode` is `live` or `rebuilt`) and
    `agent.run.resume_refused`.

### Orchestrator chat (E63)

- `pause_run` now calls the pause route.
- A new `resume_run` tool (analyst) resumes the run.
- The "pause = stop" wording is gone from the tool list and the system
  prompt.

## 2. Side questions (E44)

Module: `services/agent/side_questions.py` (rewritten). Routes are in
`api/routes/agent_run_control.py`. `agent_side_questions` gains these
columns: `request_id`, `client_request_id`, `target`, `seq`, `generation`
and `updated_at`. The side memory is stored in `AgentSideConversation`
(`agent_side_conversations`).

- **Async.** `POST /side-questions` `{question, client_request_id?,
  specialist?, wait?}` answers 202 with the request (`queued`).
  - A repeat of the same `client_request_id` and question returns the
    stored request with 200. The same id with another question answers 409.
  - Only one question runs per session; a second one answers 409.
  - At most `AGENT_SIDE_QUESTION_MAX_CONCURRENT` (4) run per process; past
    that the route answers 429.
  - Each answer, summaries included, is bounded by
    `AGENT_SIDE_QUESTION_TIMEOUT_SECONDS` (120).
  - `wait: true` keeps the old synchronous behaviour.
- **Streaming.** The worker streams the model's answer (`astream`) and
  writes the cumulative answer to the row; `seq` grows with every write.
  `GET /side-questions/{rid}/events` is SSE:
  - `snapshot` events carry the full request each time `seq` or the status
    changes;
  - a `cleared` event is sent if the request was deleted;
  - the stream ends at a terminal state.

  The stream polls the database, so any API process can serve it.
- **Cancel and clear.**
  - `POST /side-questions/{rid}/cancel` cancels one question (audited).
  - `DELETE /side-questions` clears the conversation (audited): it bumps the
    conversation `generation`, resets the summary and cursor, and deletes
    every request.
  - The worker writes only to a row that still exists, is still
    queued/running and belongs to the current generation. So an answer that
    finishes after a cancel, a clear or a session delete is dropped (no late
    save). A session purge deletes both tables and cancels a local worker.
- **History.** `GET /side-questions?before=&limit=` returns these fields:
  - items, newest first;
  - `next_cursor`;
  - `current`, the request still running;
  - `memory`.

  Requests left `running` by a dead process are marked `interrupted` after
  twice the timeout.
- **Context.** The view of the session is built from these sources:
  - **The trace window.** `run_trace_window.py`: the think node publishes
    the last 16 steps (tool, redacted argument and output previews, thought)
    locally and in the G1 `run_trace` read model. When there is no live
    window, the trace saved with the pause checkpoint is used.
  - The latest ledger actions, the brain digest, constraints, running
    specialists and the pause state.
  - **A target specialist** (`specialist`: a handle id or a name) must be
    running (404 otherwise). Its live status and the newest steps of its
    current trace (`agent_specialist_traces`, the latest `run_key`) replace
    the commander's window.
  - Every run-recorded field (state, trace, specialist, memory summary and
    earlier answers) is framed in one `DataEnvelope`, and the code-owned
    `UNTRUSTED_DATA_RULE` is appended to the system prompt (F3).
- **Memory.**
  - The last 6 answered exchanges after the cursor, within 6000 characters,
    are replayed verbatim.
  - Older ones are folded into a rolling summary (3000 characters) by the
    same model. The fold prompt is framed, and the result goes through
    `sanitize_for_model`; a summary that carries injected text is not used.
    The cursor then moves past them.
  - A failed or unsafe summary falls back to a deterministic fold.
  - The summary is saved only if the generation is unchanged.

UI: `SideQuestionsPanel` (new component) replaces the old tab. It has:

- a target picker (whole run or a running specialist);
- a streamed answer;
- stop, clear and "Older questions" controls;
- a memory note.

## 3. Chat bridge free text (P14, P15)

`services/chat_bridge.py`:

- `/pause` and `/resume` use the real pause.
  - `/resume` rebuilds a run whose process ended, by scheduling
    `rebuild_paused_run` on the app loop.
  - Refusals reply with fixed texts only.
  - Audit events: `chatbridge.pause`, `chatbridge.resume` and
    `chatbridge.*_refused`.
- **Free text that reads as a question** is answered through side
  questions, and the reply says the run was not steered.
  - The heuristic: it counts as a question when it ends with `?` or starts
    with an interrogative word. It does not count when it starts with an
    imperative or is a polite request ("can you ...").
  - `/ask <question>` always asks.
  - The answer goes through `filter_text` (code dropped, secrets masked,
    1500 characters) and is sent only with `share_text`. Without it, the
    chat is told an answer exists in Prowl.
  - Audit event: `chatbridge.ask`.
- Imperative text and `/steer <text>` steer, as before.

## Flags (`core/config.py`)

| Flag | Default | Why |
|---|---|---|
| `AGENT_RUN_PAUSE_ENABLED` | true | Additive. The gates do nothing until an operator pauses a run. Off: the routes answer 404. |
| `AGENT_RUN_PAUSE_MAX_SECONDS` | 86400 | Pause timeout (`paused_timeout`), minimum 60. |
| `AGENT_SIDE_QUESTION_MAX_CONCURRENT` | 4 | Side answers per process (429 beyond). |
| `AGENT_SIDE_QUESTION_TIMEOUT_SECONDS` | 120 | Wall clock of one side answer. |
| `CHAT_BRIDGE_ANSWER_QUESTIONS` | true | Question-like free text is answered (read-only) instead of steering. Off: all free text steers, as before. |

## Behaviour changes

- `POST /side-questions` now answers 202 with a request unless
  `wait: true`. The old synchronous answer needs `wait`. The question cap
  went from 2000 to 4000 characters.
- Chat bridge: `/pause` no longer stops a run. Question-like free text is
  answered instead of steered (flag above).
- Orchestrator chat: `pause_run` pauses instead of stopping.
- The REST background run, the WebSocket runs and revive no longer count
  paused time against `AGENT_REQUEST_TIMEOUT_SECONDS`. The two synchronous
  REST approval-resume calls are unchanged.

## Tests

| File | Tests | Covers |
|---|---|---|
| `test_f4b_pause_resume.py` | 23 | Live-run and org checks, no double pause, live resume. Commander gate: held, snapshot and checkpoint (iteration, tokens, trace), state `paused`, stop overrides. Pause timeout to `paused_timeout`, with the stop flag, the row and the audit. Deadline clock frozen. Pause-aware waits and `wait_run`. A specialist finishes its in-flight tool, holds (no model call), keeps the result and resumes; a held specialist ends on stop. Dead-process sweep, stale-row close at run start, run list shows `paused`, G1 routing of pause and resume. Routes: pause, resume and the refusals with their audits; rebuild with the deadline left and a trace note; the admission hook gives 429; emergency stop gives 409; the flag off gives 404. Bridge question heuristic (9 cases). |
| `test_f4b_side_questions.py` | 8 | 202 plus SSE snapshots to `answered` with increasing seq; the untrusted frame and data rule; the live trace window. Idempotent `client_request_id`, conflict, busy session, cancel. Clear refuses a late save. Overflow fold with the summary and cursor, pagination. Deterministic fold fallback. Specialist targeting (its trace only, 404 when not running). Pause-checkpoint trace fallback. Bridge answers questions filtered (share_text off and on), steers imperatives, `/steer` and `/ask`. |
| Updated | | `test_operator_control_routes.py` (side questions use `wait`), `test_n6_orchestrator_chat.py` (`pause_run` pauses, `resume_run`), `test_chat_bridge.py` and `test_d3_platform_depth.py` (`/pause` and `/resume` wording, injected pause, resume and ask). |

## Files touched

- **Shared files:**
  - `main.py`: a model import and 6 ALTERs;
  - `orchestrator.py`: the think and tool-node gates, the checkpoint helper,
    `turn_deadline_value`, `arm_turn`, `begin_run` and `end_run`, the stop
    reason, and the trace-window publish;
  - `fireteam_service.py`: only the loop-control points (the gate and
    soft-deadline shift in the specialist loop, the pause-aware member wait,
    the wave clock, no refill while paused);
  - `api.ts`: additive;
  - `RunControlPanel.tsx`: wires the two new components and drops the old
    tab.
- **Other edits:**
  - `run_control.py` (`mark_stopped`);
  - `run_work.py` (deadline pause);
  - `session_purge.py`;
  - `platform_queries.py`;
  - `agent.py` (pause-aware waits);
  - `agent_run_work.py` (routes, rebuild);
  - `agent_run_control.py` (side-question routes);
  - `orchestrator_chat.py`;
  - `chat_bridge.py`;
  - `config.py`;
  - the three turn-deadline readers;
  - `en.json` (23 keys under `runPause.*` and `sideQuestions.*`).
- **New files:**
  - `run_pause.py`;
  - `run_trace_window.py`;
  - `models/agent_run_pause.py`;
  - `RunPauseControl.tsx`;
  - `SideQuestionsPanel.tsx`.

## Left out

- **Rebuild past the run cap (merge note).** A rebuild goes through the F4a run queue via `revive_run`; past the cap it waits there (`state: "queued"`) and then starts with the default run deadline, not the remaining one. `run_pause.ADMISSION_HOOK` stays unset because the queue already admits it.
- **Mid-wave checkpoint.** A rebuild after a process death mid-wave
  continues from the last commander snapshot. The partial progress of
  specialists that were held is lost: their completed tool calls are in
  `agent_specialist_traces` and the ledger, but their conversations are not.
  A live resume keeps everything.
- **Budgets on rebuild.** A rebuild restores the deadline left but not the
  run's token or cost counters; the continuation run starts its own, as a
  rerun revive does.
- **Approval and question expiry.** These timers are not stopped by a
  pause.
- **No push of pause events.** Pause state is not pushed over the run
  WebSocket; the panel polls (4 s while live).
- **No dedicated sweeper.** There is no timer that times out a dead
  process's pause row. It is swept when the pause is read or resumed.
- **Slack.** Bridge questions use Telegram only; Slack inbound is still not
  built.
- **Token usage.** Side answers record no token usage row of their own
  beyond the router's normal accounting.
