# P5: operator control of a live run

Rows: E6, E7, E8, E9, E10, E14, E44, T36, T43, T44.

## What shipped

### Durable constraints and hints (E6, E7, T36)

- Table `agent_operator_constraints` (`kind` allow | deny | hint, `text`,
  `origin` human | agent, `created_by`, `active`), per organization and session.
- `services/agent/operator_constraints.py` renders active rows into a framed
  block that this module owns (`=== OPERATOR CONSTRAINTS … ===`). Row text is
  quoted line by line and cannot close the frame. Deny rules come first and
  state that a deny wins over goals, directives and allowances. Hints follow
  as softer guidance (the newest 8).
- The commander gets the block on every think turn, next to the operator
  steer section of the knowledge context. Every fireteam specialist gets it
  at the end of its system prompt, which is the same prompt that holds its
  OperationDirective block. While a specialist runs, it checks the block
  before each model turn and, if the operator changed it, receives the new
  version as a message.
- `/agent/sessions/{id}/steer` (REST and WebSocket) still queues the
  in-memory steer for the next think turn. It also stores the message as a
  `hint` with `origin=human` and `created_by`, so it survives a restart and
  reaches specialists. Hints roll: when a session reaches 60 active rows, the
  oldest hint is retired instead of the request failing.
- The agent tool `record_operation_constraint` stores agent-origin `deny` or
  `hint` rows. The agent cannot add `allow` rows, because an allow could widen
  what the run does.
- Reads are cached per session. A write in this process clears the cache, and
  writes from other workers are picked up within 20 s.

### Per-specialist steer and kill, intervention (E8, E9)

- `services/agent/specialist_control.py` keeps an in-memory registry of
  running specialists: id, specialist, role, lease, coverage cell, hypothesis
  ids, start time, tool count, status, whether a tool is in flight, and any
  pending question. `_run_specialist` registers on start and unregisters on
  exit.
- **Steer**: messages are queued per specialist. The queue is drained before
  each model turn. It is drained again after the model has chosen its tools
  and before they run. If a steer arrived in that window, the batch is held
  and the specialist re-plans with the message in view.
- **Kill**: cancels only that specialist's task. `_run_specialist` turns the
  cancellation into a normal report (no error) with `verdict=blocked`:
  - `rewrite_hint=operator_killed` when no tool was in flight. The task-graph
    node becomes `blocked` ("Stopped by operator"), its lease is released, and
    it is not retried on its own.
  - `operator_killed_inflight` when a tool was in flight. The node is
    quarantined with `recovery_required`, the same treatment as an expired
    lease (`penetration_task_graph.apply_executor_summary`).
  - The wave, the other specialists and the run continue. Kills skip the
    auto-prompter rewrite and are recorded as `interrupted` in the action
    ledger.
- **Message a waiting specialist**: when a specialist is paused on
  `ask_operator`, a steer or `/answer` call answers its question.

### Deepen a finding (E10)

- Table `agent_deepen_requests`. The analyst picks a confirmed finding or a
  candidate from the run snapshot (`GET …/findings/deepenable`), or types a
  title.
- The think node drains pending requests at the same point as steers and the
  candidate inbox:
  - `queue_followups_for_finding` adds its chain cards (the machinery behind
    the agent's `queue_finding_followups` tool), and they are promoted to
    `critical`.
  - One `critical` "Operator deepen: …" card is always added. Its specialist
    is inferred from the finding class (`explorer` when no class matches).
    `critical` sorts ahead of every agent-seeded card in `claim_next` and
    `ready_wave`.
- The order is: apply, save the snapshot, then settle. A crash before settle
  re-applies the request, and cards are de-duplicated by id. A request made
  while no run is live is applied on the next run or resume.

### ask_operator from specialists (T43), flag-gated

- `ask_operator(question, screenshot_ref?)` is handled inside the specialist
  loop. It never goes through `tools_manager`. The specialist pauses and its
  status becomes `waiting_operator`.
- A `specialist_question` status event goes over the run's WebSocket. The
  agent page then switches the right panel to **Control** and shows a toast.
  The question, with its screenshot ref, appears on the specialist's card
  with an answer box.
- With no answer within `AGENT_SPECIALIST_ASK_TIMEOUT_SECONDS`, the specialist
  ends with `verdict=blocked`, `stop_reason=blocked` and
  `rewrite_hint=operator_question_timeout`.
- Never offered inside a bounded pilot.

### Side questions (E44)

- `POST /agent/sessions/{id}/side-questions` answers with the `recon` task
  model (the cheap one). Its input is a read-only snapshot of the session:
  - the brain digest from the run snapshot (no raw brain, no credentials);
  - the last 15 action receipts;
  - the active constraints;
  - the running specialists and their questions;
  - the last 3 side Q&As.
- Nothing is written to the run: no steer, no message, no snapshot save. The
  question and answer are stored in `agent_side_questions`. A model failure is
  stored as `status=failed` and does not raise. The response is plain, not
  streamed.

### Credentials tab (T44)

- Table `agent_session_credentials`. Secrets (username, password, cookies,
  headers) are sealed with AES-GCM under
  `sha256("judah-session-credentials-v1\0" + SECRET_KEY)`, the same
  construction as the operator-capture inbox. The associated data is
  `org:session:row_id`, so a blob cannot be moved to another row.
- The API returns only the `masked` view: cookie and header names, and the
  first character of the username. Endpoints: list, add, rotate (new nonce,
  `version + 1`), approve, delete.
- On run start and resume, `orchestrator._arm_operator_controls` loads active
  identities into the run's `IdentityRegistry` as *pending*. Each one
  registers the first time it is used, once its origin is inside the
  engagement scope, so a saved identity never widens scope. Username and
  password stay on the registry session (`login`) and are never described to
  the model.
- The agent tool `propose_test_identity` stores a row as `pending_approval`.
  It is never loaded, used or shown until a person approves it in the panel.
  The tool itself activates nothing.

### Hypothesis close reason and reopen gate (E14)

- `Hypothesis` has new fields: `close_reason`, `closed_at`, `reopen_reason`,
  `reopen_evidence` and `reopen_count`.
- Every close records a reason. Internal callers fall back to the evidence
  text.
- With `AGENT_HYPOTHESIS_REOPEN_GATE` on, the `update_hypothesis` tool:
  - refuses to kill a card without `close_reason`;
  - refuses to reopen a killed or proven card without `new_evidence` and
    `reopen_reason`.
- A gated reopen puts the task-graph node back to `pending`. The scheduler
  otherwise keeps terminal nodes terminal.
- New tool `add_hypothesis` uses `add_hypothesis_checked`. A card that repeats
  a closed one is treated as a variant: same id; or the same specialist and
  target with either the same parameter/operation or a near-identical title
  (token Jaccard ≥ 0.6). With the gate on, a variant needs `new_evidence` and
  `reopen_reason`. With the gate off it is allowed and linked to the closed
  card.

## Flags (`core/config.py`)

| Flag | Default | Why |
| --- | --- | --- |
| `AGENT_OPERATOR_CONSTRAINTS` | on | Additive: the block is empty with no rows. |
| `AGENT_SPECIALIST_ASK_OPERATOR` | **off** | An unattended run must not wait for a person who is not watching. |
| `AGENT_SPECIALIST_ASK_TIMEOUT_SECONDS` | 600 | |
| `AGENT_SIDE_QUESTIONS` | on | Read-only, operator-initiated. |
| `AGENT_HYPOTHESIS_REOPEN_GATE` | **off** | Changes what the agent's `update_hypothesis` and `add_hypothesis` tools accept. |

Per-specialist steer and kill, deepen and the credentials tab need no flag.
They act only when an operator uses them.

## API (all under `/api/v1/agent/sessions/{session_id}`)

Every route is tenant-checked with `_require_session_org`. Reads need a
viewer; changes and credential listing need an analyst. Every change is
audited through `platform_audit`.

- `GET /run-control`
- `GET|POST /constraints`, `PATCH|DELETE /constraints/{id}`
- `GET /specialists`, `POST /specialists/{id}/steer|kill|answer`
- `GET|POST /findings/deepen`, `GET /findings/deepenable`
- `GET|POST /side-questions`
- `GET|POST /credentials`, `POST /credentials/{id}/rotate|approve`,
  `DELETE /credentials/{id}`

## Frontend

`components/agent/RunControlPanel.tsx` adds a **Control** tab to the agent
page's right panel, with five sections:

- Specialists: steer, answer, kill.
- Constraints: editor with an active toggle.
- Ask: side questions.
- Deepen.
- Credentials: add, rotate, approve agent proposals, delete. Values are never
  shown again.

## Deliberately left out

- Constraints are prompt-level, as in ARTEX. Hard enforcement stays with
  scope checks, interception rules and the confirmation gate. They are not
  turned into interception rules.
- The specialist registry, steer queues and pending questions are in memory
  and process-local, like the specialists themselves. On a multi-worker
  deployment the control call must reach the worker running the session.
- A pending `ask_operator` counts against the member and wave timeouts. A
  question still open when the member timeout ends the specialist yields the
  normal interrupted report, not `operator_question_timeout`.
- Side questions are not streamed and cannot be cancelled. The side-question
  history has no paging beyond the last 30.
- Saved identities with only a username and password are not yet logged in
  automatically. The registry holds the login for tools that need it, but no
  login flow uses it yet.
- Commander `ask_user` keeps its own pause-and-resume flow. Specialist
  questions are answered live in the Control tab rather than through
  `/answer`.
