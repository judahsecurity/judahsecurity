# David — a goal-driven planner/worker agent

David is a custom autonomous pentest agent built in the shape of
[ARTEX](https://github.com/BaaRai/ARTEX) — a planner fills a queue of small
intents, workers claim and run them concurrently, results are written back
into a per-run exploration graph, and a goal closes only on verified proof —
while reusing the Prowl machinery worth keeping.

ARTEX is AGPL-3.0 and written in Go. **Only its ideas are borrowed. No code is
copied; every module is an independent Python implementation.** This mirrors
the approach already recorded in `PROWL_ARTEX_ALIGNMENT.md`, which bent Prowl's
single orchestrator toward ARTEX's shape through feature flags. David instead
*is* that shape, as a separate, selectable agent.

David is off by default. Turn it on with `AGENT_DAVID_ENABLED=true`; the
**David** entry in the `/agent` page's agent picker (mode `david`) then becomes
selectable. While it is off, `/agent/status` reports `agents.david: false` and
the picker shows David greyed out as "not enabled". David runs on the same
model router as Prowl, so it uses whichever providers the organization has
keys for. To compare the two, run the same target once with **Prowl** and once
with **David**, each in a new chat.

## What David borrows from ARTEX

| ARTEX idea | In David |
|---|---|
| Goals role: ambiguity gate, decomposition, constraint extraction | `goals.py` |
| Two graphs — shared assets vs per-run exploration | `assets` table (existing) vs `david_*` tables (`david/graph_store.py`) |
| Planner is the only intent-maker; workers claim one and stop | `planner.py`, `worker.py`, `engine.py` |
| Heartbeat lease with an unclaim token | `graph_store.claim_next_intent` / `finish_intent` |
| Strict, fail-closed goal proof; target text never proves | `goal_gate.py` |
| Quiet mode; no-progress backoff to `needs_attention` | `engine.run_engine` |
| Nested run/round/intent budgets with a reserve and a wrap-up round | `budget.py` |

## What David reuses from Prowl (the parts that make it better)

David does **not** reimplement the dangerous or hard-won parts. Every tool call
a worker makes goes through the one guarded chokepoint, so all of this applies
unchanged:

- **`ASMToolsManager.execute`** — scope gate, tool guard, per-tool approval
  (`confirmation_service`), the Praetorium Censor/Lictor/Augur chain, the
  egress governor (ARTEX's "noise governor"), `content_shield` and
  `loop_guard`, and the action ledger.
- **`model_router.get_llm_for_task`** — planner on the `reasoning` model,
  workers on `offensive`; provider fallback, rotation and circuit breakers.
- **Prowl's mapping pipeline** (`david/mapping.py`). Before each planning
  pass, David asks `tester_loop.forced_next_step` what to run next and runs
  the mapping and recon steps through `execute`: crawl (from the named host's
  origin, so links carrying parameters are found), JS inspection, recon
  workers, `sync_engagement_brain` and the observed-input batch. It stops at
  the steps David owns (dispatch, submit, verify, publish), with per-round and
  per-run caps. Each step becomes an inferred fact; the coverage cells
  (value-free: type, method, path, parameter, status) go to the planner as
  the **mapped surface**.
- **Fireteam dispatch** (`runner.dispatch_specialist_runner`). Each intent
  runs through `fireteam_dispatch` with one explicit specialist, so Prowl
  leases a mapped coverage cell to it and the assigned probes
  (`scoped_injection_probe_assigned` and friends) can prove that cell; the
  wave also lifts and independently verifies candidates. Waves run one at a
  time per run (they share the engagement brain).
  `AGENT_DAVID_WORKER_PATH=direct` calls `_run_specialist` without leases.
- **Fireteam specialists** are David's workers. `david/roster.py` is the menu the planner picks from, and each
  name is a real Prowl specialist, so David gets Prowl's tooling with no
  copies. That tooling includes: the deep crawler and katana (`app_mapper`,
  `content_api`); lazy-chunk fetching and JS endpoint, sink and secret
  extraction (`spa_client`, `js_secrets`); and OOB/interactsh blind detection
  (`server_injection`, `sqli`, `ssrf`). A pick that is not on the roster falls
  back by vuln class, never to a bare probe. The planner is told to map
  (crawl, JS) before it probes.
- **Run permissions** (`run_permissions`). OOB callbacks and credential
  testing are off unless the operator's text or policy opts in, exactly as in
  agent mode. With OOB off, `_run_specialist` strips `execute_interactsh` and
  `run_oob_callback_workflow`.
- **The finding pipeline.** After each intent, David verifies pending
  candidates (`independent_verify`) and then files each confirmed one with
  `create_finding`, using its exact title and target so the verifier receipt
  matches. Both calls go through `execute`. A finding node is `verified` only
  once `create_finding` has written a platform `vulnerabilities` row. Nodes
  are deduplicated by candidate id and anchored to the finding's asset
  (`david_anchors`). When `create_finding` reports that an **open** finding
  already covers the same class, host, endpoint and parameter, the candidate
  this run verified is linked to that finding instead of being dropped.

## The exploration graph

Six per-run tables, created by `Base.metadata.create_all` and by
`db/migrations/add_david_exploration.sql` and `add_david_parity.sql`
(the two cross-run lesson tables are in `add_david_memory.sql`, see
Memory below):

- `david_runs` — one row per `david`-mode session: status, round counter, the
  open-goal signature (quiet mode) and no-progress counter (backoff).
- `david_nodes` — `begin | goal | intent | fact | finding | hint`, each with a
  JSON payload (shapes in `david/state.py`), a state, a priority, and (for
  intents) a heartbeat lease and unclaim token.
- `david_edges` — `spawns | derived_from | yields | proves`.
- `david_anchors` — join a node to a shared `assets` row (the two-graph link).
- `david_activities` — every tool call a generic worker made: arguments,
  output (capped), evidence id, and the HTTP signature (method, host, path,
  status, body length and hash). Facts and findings cite these by id.
- `david_host_state` — per (run, host): when the read-only baseline was
  taken, and who holds the mutation lease until when.

Keeping this in its own tables (rather than inside a run snapshot) is the
ARTEX-native choice: it is queryable, survives a restart, and can drive a graph
view without replaying the run.

## The loop

1. **Goal intake** (`goals.derive_goals`). Reject a vague request; otherwise
   split it into goals (each a deliverable, not a recon step) and pull
   allow/deny constraints into every prompt.
   **Scope** (`runner.operator_scope_targets` and `seed_scope`) is registered
   before any worker runs. It contains the intake target, plus any host in a
   goal statement that the operator also typed. A model-derived goal can
   never widen scope.
2. **Map** (`engine._map_surface`): run this round's Prowl mapping steps and
   refresh the mapped surface.
3. **Plan a round** (`planner.plan_round`). First, deterministically prove any
   open goal some graph node already satisfies (`goal_gate`), linking a
   `proves` edge. Then ask the model for a small batch of new intents for the
   goals still open. The planner sees the mapped surface and what was already
   tried, with each attempt's verdict (both framed as untrusted). An intent
   that is open, running, or already tried `MAX_SAME_INTENT_ATTEMPTS` (2)
   times is not queued again.
4. **Run a wave** (`engine._run_wave`). Claim up to `AGENT_DAVID_MAX_CONCURRENCY`
   intents and run each through fireteam dispatch, each with its own DB
   session.
5. **Write back** (`worker.run_intent`). Narrative observations become
   *inferred* facts (planner context only). A verifier-confirmed candidate
   becomes a `verified` finding node. The intent closes `done` only on a
   proven or killed verdict; inconclusive or retry is `exhausted`, and the
   outcome is stored on the intent for the planner.
6. **Terminate.** Done when no goal is open and the intent frontier has
   drained; `needs_attention` when the budget is spent, no round changes the
   graph for `no_progress_limit` rounds, or the time limit is reached.

### Wall-clock limit

`AGENT_DAVID_TIME_LIMIT_SECONDS` (default 3600; 0 = none) sets a deadline on
the first round, stored in the run context. The run settles in order:

1. It stops claiming at the deadline.
2. A running wave gets `settle_grace_seconds` (60s) more. Then its workers
   are cancelled and their intents go back to `open`, with transcripts
   saved.
3. A final deterministic proof pass runs.
4. The run ends `done` or `needs_attention` with the reason `time limit
   reached`.

`POST /agent/david/{session_id}/extend` with `{"seconds": N}` (60–86400)
pushes the deadline out. A running wave sees the new deadline. A run that
already settled on its time limit becomes `interrupted`, and the session's
next David turn resumes it.

## The generic worker (ARTEX core)

`AGENT_DAVID_WORKER_PATH=generic` runs intents with David's own worker
(`david/agent_worker.py`) instead of a Prowl specialist. It is ARTEX's worker
shape, our implementation. One worker runs one leased intent:

- **Projection, not the whole graph.** Each turn it sees its intent, the goal
  it serves, facts and findings on its host or lineage (framed as untrusted),
  and each host's baseline and lease state.
- **JSON protocol.** It replies with up to three tool `calls` and/or
  `actions`: `record_fact`, `report_finding`, `ask_operator`, `finish`.
  Calls are limited to a read-and-request kit (`WORKER_TOOLS`).
- **Every call is an activity.** Results are stored in `david_activities` and
  shown to the model with their `act_...` id, inside untrusted-data markers.
- **Cited facts.** A fact is *observed* only when its quote appears verbatim
  in an activity this intent made; otherwise it is *inferred*. Scope (host,
  method, path) comes from the activity; a negative result without actor,
  method and path carries a "do not generalize" warning.
- **Bound findings.** A finding is verified (`proof: bound_traffic`) only when
  every cited activity is an HTTP exchange this intent made, with the
  finding's host, and every quote is verbatim in one of them. The same class
  and endpoint is linked, not duplicated.
- **Self-challenge.** Before reporting, the worker argues against its claim
  (`challenge`: reachability, preconditions, downstream controls, scope,
  benign explanation, strongest objection, disproof test).
- **Resumable.** The transcript is saved on the intent after every turn.
  Queued operator steering (`payload.steer`) is injected at the next turn,
  and an `ask_operator` pauses the intent (`paused`) until an answer is
  stored in `payload.operator_answer`.

### Stall detectors

`david/detectors.py` watches every call and stops the worker with a named
reason (recorded as a fact, intent `blocked`):

| Detector | Fires when | Effect |
|---|---|---|
| constant gate | 5 different inputs to one host+path all get the same status, length and body hash | note at 5, abort at 8 |
| poll loop | the same read-only call returns the same response 3 times in a row (a mutation resets it) | abort |
| fail loop | the same call fails with the same error 3 times (a success clears it; budget refusals ignored) | abort |
| idle | 3 turns in a row with no call and no action | abort |

### Per-host mutation lease and baseline

`david/hostlock.py` wraps the run's tool chokepoint once (`MutationGuard`),
so the rules hold for the generic worker and Prowl specialists alike:

1. A state-changing call (non-GET/HEAD/OPTIONS on a method tool, or an
   always-mutating tool such as a race or intruder batch) is refused until a
   read-only call to that host has succeeded.
2. Only one intent at a time may mutate a host. Each mutating call takes or
   renews a 900s lease (a compare-and-swap on the previous holder); another
   intent's mutating call is refused with a reason, read-only calls never
   are. Leases are released when the intent ends.

The engine sets the calling intent in a context variable per worker task.

### Proof bar

Which findings prove goals depends on the layer: with
`AGENT_DAVID_PUBLISH=true` the bar is `platform` (independently verified
and filed: a finding id); with publishing off it is `bound_traffic` (the
core's own proof). The bar is stored in the run context; the final answer
counts only findings that meet it and lists core-proven findings awaiting
platform verification separately.

When publishing, a core-verified generic finding is submitted with
`submit_finding_candidate`, citing its activities' evidence ids. A refusal
(for example a missing self-challenge field) is returned to the worker, and
the finding is not recorded until the platform accepts it. The platform's
injection validators (SSTI, command injection, traversal, NoSQL) accept
only a receipt from Prowl's leased-cell probe
(`scoped_injection_probe_assigned`). So for those classes, use the
`dispatch` path to publish. On the generic path such a finding stays
core-proven and the goal stays open (fail closed).

### Reliability

- **Model errors.** A failed model call is retried twice, with a growing
  backoff (3s, then 6s), before the intent is blocked. Retries are counted
  in `model_retries`.
- **Provider refusal.** A safety stop (`stop_reason: refusal` or
  `finish_reason: content_filter`) ends the intent as `blocked`, with stop
  reason `refusal` and a named error. It is never read as a verdict on the
  hypothesis.
- **Wrap-up.** A worker that reaches its turn cap or budget without
  finishing gets up to two settlement turns. Tool calls are closed. It
  records what it observed and has not yet saved, then finishes. A
  non-proven verdict given during wrap-up is recorded as `inconclusive`,
  marked `[wrap-up ...]`: the work was cut short, not answered. A killed
  intent or a dead model gets no wrap-up.
- **Quotes.** Quote matching normalizes whitespace on both sides and is
  exact for everything else. A quote over 20 lines is refused. A fact's
  evidence quote needs at least 8 characters; finding quotes need 4. The
  goal gate applies the same rule, so a fact recorded as observed is not
  then refused when it is used to prove a goal.
- **Stagnation.** The planner is shown up to three directions tried three or
  more times without a finding. A direction is the intent summary,
  lowercased, with digit runs as `#` and whitespace collapsed. The planner
  is asked to change the approach or drop the direction.

## Planner parity (ledgers and validation)

The planner's reply is validated, never trusted (`planner.apply_plan`).
Anything refused is fed back at the top of the next round's context
("Your last reply was partly refused").

- **Intent fields.** `goal_id`, `parent_ids` (must be fact or finding ids,
  linked `derived_from`), `hypothesis_id`, `consumes` / `gains`
  (capabilities), `wait_for_lease` (a host), `not_before_seconds`.
- **Hypothesis ledger** (`david/ledger.py`, node kind `hypothesis`, edge
  `tests`). Every intent tests a hypothesis. One is opened from the
  intent's text if none is named, and a rewording of an open one reuses it.
  After its intents return, a hypothesis is `supported` (one proved it) or
  `refuted` (all killed it). The planner can also close one with a reason.
  A settled hypothesis, or a rewording of one (word Jaccard at least 0.8),
  is refused unless the planner **reopens** it. A reopen needs a reason
  and `new_evidence`: fact or finding ids recorded after the close.
- **Capability ledger.** A capability is held once an intent that `gains` it
  is proven, or once an observed fact names it. `AGENT_DAVID_CAPABILITY_MODE`:
  - `shadow` (the default) records `capability_gaps` on the intent;
  - `enforce` does not claim the intent until its gaps close;
  - `off` ignores capabilities.

  An intent with `wait_for_lease` is not claimed while another intent holds
  that host's mutation lease. Neither kind of skip blocks the intents
  behind it.
- **prove_goal.** The planner may close a goal by citing an observed fact.
  `goal_gate.fact_proves` checks the fact's quote against the cited
  activity's recorded output, and its host against the goal's. A negative
  fact never proves. With publishing on, a vulnerability goal still needs a
  platform finding.
- **Waits.** `wait` must give a reason and cite open, running or paused
  intents. A valid wait is not a stall while the work it cites runs; a wait
  on finished work is a stall.
- **Seed intent** (core only, without Prowl mapping). Before the first plan,
  David queues a fingerprint intent (priority 10). It may use up to 20% of
  the run budget.
- **Discovery gate** (core only). Suppose a round queues nothing while goals
  are open and no work is pending. Before the run may end, five checks must
  show in recorded activity:
  - a wordlist pass, or 50 or more distinct paths;
  - nested paths;
  - parameter discovery;
  - three methods on one path;
  - an API docs or JavaScript review.

  Missing checks become one discovery intent, at most twice per run.

### Schedulers

`AGENT_DAVID_SCHEDULER`:

- `waves` (the default): plan, run a wave of up to `MAX_CONCURRENCY`
  workers to completion, repeat.
- `events`, ARTEX's shape: workers run continuously and a free slot is
  filled at once, without waiting for the slowest worker. The planner wakes
  when a worker finishes, after a short debounce (2s, so a burst of
  completions is one wake), or on its heartbeat
  (`AGENT_DAVID_PLANNER_HEARTBEAT_SECONDS`, 600). The stop checks, time
  limit, spend cap and stall limit are shared with `waves`.

## Operator controls

`david/controls.py` holds the logic and `backend/app/api/routes/agent.py`
serves it. Every control is authenticated to the conversation's owner,
edits the graph only (no tool or model call), and is recorded as an
operator hint node. The planner reads those hints as trusted notes.

| Control | Route | Effect |
|---|---|---|
| answer | `POST /agent/david/{session}/intents/{id}/answer` `{text}` | A paused intent goes back to `open` with the answer. The generic worker resumes from its transcript with it. |
| steer | `.../intents/{id}/steer` `{text}` | Queued on a live intent and injected at the worker's next turn. The generic worker only; a Prowl specialist ignores it. |
| kill | `.../intents/{id}/kill` `{text}` | `stopped`, `cancel_cause: operator_kill`. The lease token is cleared, so the running worker's write-back is rejected, and the generic worker stops at its next turn. |
| rerun | `.../intents/{id}/rerun` | A fresh copy of finished work. The operator may reopen its hypothesis without new evidence. |
| deepen | `POST .../findings/{id}/deepen` `{text}` | An intent that builds on the finding to show more impact. |
| retest | `.../findings/{id}/retest` | An intent that checks whether the finding still reproduces. Its verdict is stored on the finding (`payload.retest`). |
| pause / resume / cancel | `POST .../run/{action}` | `paused` lets running workers finish. `cancel` stops the run and every live intent (`operator_cancel`). |
| extend | `POST .../extend` `{seconds}` | See the wall-clock limit. |

A control that adds work to a run that is not running marks the run
`interrupted`, and its reply says `resume_required`. The session's next
"continue" then resumes the run. If only paused intents are left, the run
stops with the reason `waiting for the operator (n question(s)): ...`, not
a generic stall.

The **Graph & findings** tab shows these controls under the graph. Worker
questions have an answer box. Clicking an intent or a finding shows its
actions. A reply that needs a resume offers to fill "continue" into the
chat input. The read API omits worker transcripts and queued steering from
node payloads.

## Continuations, retest controls and the target fingerprint

- **Continuations.** A worker fact may carry an `outcome`: `verified`,
  `negative`, `blocked` or `incomplete`.
  - An `incomplete` fact carries a `checkpoint` (`done`, `remaining`).
  - A `blocked` fact carries a `revisit_condition`.
  - `verified` holds only with a verbatim citation; otherwise it is dropped.
  - Blocked and incomplete facts cannot prove a goal.

  The planner sees these facts newest first, eight per page, including
  facts folded into digests. It can ask for an older page with
  `"continuations": {"page": n}`; that page is shown once. The planning
  rules say that running out of budget or turns is incomplete work, not a
  negative result. The wrap-up turn asks the worker to leave a checkpoint
  or a revisit condition.
- **Retest negative control.** A retest intent (`retest_of`) may finish
  `proven` only with a `negative_control`: one of its own recorded HTTP
  requests sending the equivalent benign input, plus a note (at least 15
  characters) on how that response differs. The finding records the
  verdict with its control and gets `retest_status`:
  - `reproduced`: proven, with a control;
  - `not_reproduced`: killed;
  - `inconclusive`: otherwise.

  A reproducing retest adds lesson support only when it has a control.
- **Target fingerprint** (`david/fingerprint.py`,
  `AGENT_DAVID_FINGERPRINT`, on by default). Before the first plan, each
  in-scope target (up to five) gets read-only GETs through the guarded
  chokepoint, anonymously: the target itself (same-host redirects followed
  up to three hops; an off-host redirect is noted, never requested), then `/login`, `/signup`, `/app` and
  `/docs`. One fact per host records:
  - status and final URL;
  - a redirect to another host (a canonical vhost mismatch);
  - title, `Server` header, and whether it serves JSON or HTML;
  - which probe paths answer.

  The fact is inferred context, never proof, and a resume does not
  fingerprint again.

## Identities, retarget and finding fingerprints

- **Isolation.** Each request gets its own `DavidRunner` and tool manager.
  The manager holds per-run state (registered scope, the mutation guard
  bound to one run, test identities, spend counters), so it is never
  shared between sessions.
- **Test identities** (`david/credentials.py`, table `david_credentials`,
  `add_david_identities.sql`). An identity is a named session (cookies,
  headers or a storage state, plus a role and tenant) on an in-scope
  target. The operator declares one with `POST /agent/david/{session}/identities`,
  or a worker registers one it obtained with `register_test_identity`.
  - Session material is encrypted with the platform cipher. It is loaded
    into the run's tool manager on every start and resume.
  - It is never shown: the brief, `GET .../identities` and the recorded
    activity of the registering call carry only the name, target, role,
    tenant and origin.
  - Workers use an identity by passing `identity="<name>"`, and have
    `list_test_identities`, `check_test_identity` and
    `test_authorization_boundary`.
- **Retarget** (`POST /agent/david/{session}/retarget {target, reason}`).
  The scope becomes the new target. Open goals that named the old host are
  rewritten, and the original wording is kept. Live intents aimed at the
  old host are stopped (`operator_retarget`). The old host's open coverage
  cells are waived with the retarget as the reason, and the new target is
  seeded. The change is audited and the run is woken.
- **Finding fingerprint** (`david/vocab.py`). A hash of the normalized
  class, the host (with a non-default port), the path (numeric and UUID
  segments folded) and the parameter. Class aliases and CWE ids map to one
  name (`SQL Injection`, `CWE-89` → `sqli`). Dedup merges only equal
  fingerprints. A finding with no class or host gets none and is never
  merged. Goal matching, coverage and lessons use the same class names.

## Scan ingestion, related runs, lookup, outcome and side questions

**Typed scan ingestion** (`scans.py`). When a worker runs ffuf, feroxbuster
or arjun (and nmap, nuclei or httpx where a kit includes them), the recorded
output is parsed into typed records: `path` (URL and status), `param`,
`port` (with service and version) and `lead` (a scanner's own claim, such as
a nuclei template hit). Records off the run's scope hosts are dropped, 404s
are dropped, names are limited to a plain character set, and there are at
most 60 records per call. One inferred fact per scan carries the records,
and its summary marks scanner leads as unconfirmed. A lead is never a
finding. Discovered URLs become coverage surfaces, within the same 40-surface
cap.

**Related runs** (`related.py`). At run start David looks for ended runs in
the same organization that shared a scope host (host plus a non-default
port), with this session's runs first. It keeps at most 3 and 2000
characters. The overview (status, goals met or open, verified findings,
coverage) is shown to the planner in an untrusted frame, as context only.
It is never written into the run's graph, so it cannot prove a goal or
support a finding.

**Knowledge lookup** (`knowledge.py`). The planner may send
`"lookup": ["web_ssti", "idor"]`, using procedure ids or vulnerability
classes. The built-in procedure packs (`methodology_procedures`) appear once
in the next round's context and then drop out. An unknown reference is
refused, and the feedback lists the known ids.

**Outcome record** (`outcome.py`). The record is built when a run stops and
saved to the run context. It is also served live while the run is going, at
`GET /agent/david/{session_id}/outcome`. It covers:

- findings by state (verified, proven-unpublished, other) and by severity;
- retest verdicts;
- tokens, turns and cost, cumulative across resumes;
- tool calls per tool, and failed calls;
- tool gaps: tools a worker asked for that were not in its kit, and calls
  whose error says the tool is unavailable;
- wall time, coverage and completeness.

**Side questions** (`ask.py`). `POST /agent/david/{session_id}/ask` with
`{"question": "..."}` answers from a snapshot of the graph with one model
call. It writes nothing to the run. A session can have one question in
flight at a time (a second one gets 429), and the timeout is 120 seconds
(504). Target-derived text in the snapshot is framed as untrusted. To change
the run, use the operator controls.

### Matching ARTEX: proof level, fixed retests, answers, digest bodies

- **Proof of exploitation (POE).** `report_finding` takes `poe_level` 0-4:
  1 an error, timing or response difference; 2 the input changed what the
  server did; 3 data or behaviour the attacker should not get was obtained;
  4 critical impact shown. A finding is verified only at L3 or L4, with every
  quote of 8 or more characters found verbatim in the cited exchanges. An
  absent level counts as 0, and an invalid one is refused. A lower level is
  kept as an unverified lead (`agent_worker.verify_bound_finding`).
- **Retest verdicts: reproduced, fixed, inconclusive.** Both conclusive
  verdicts need a recorded negative control. Reproduced means proven, with a
  benign request that behaves differently. Fixed means the worker finished
  killed, with a benign request that still works. A killed retest without a
  control is inconclusive: it cannot tell a fix from an outage.
  - A conclusive retest upgrades an unverified finding and never downgrades
    a verified one.
  - Fixed also marks the finding `status: fixed` and moves the platform
    finding to resolved. This applies only from open or in progress; a human
    disposition (accepted, false positive, mitigated) is never overwritten
    (`controls.sync_retests`).
- **Answers resume at once.** An answered intent is flagged `resume_now`.
  Both schedulers start it in an extra worker slot (at most 2 beyond
  `max_concurrency`) on their next poll, within seconds, even mid-wave. The
  flag clears when the intent is claimed (`engine._claim`).
- **Model-written digest bodies** (`AGENT_DAVID_DIGESTS=llm`, the default).
  The deterministic digest is still made at once, then a background model
  call writes a synthesis of the branch, following which fact led to which
  intent and what came of it.
  - It runs off the planner's path, one pass at a time per run, at most 3
    digests per pass, with a 60 s cooldown and a 300 s cap.
  - A body is dropped if the digest was retired or re-signed while it was
    being written.
  - The planner sees the body when it matches the digest, and the
    rule-based summary otherwise. `deterministic` turns the model call off.

The platform run ledger now records how the David run really ended:
completed, needs_attention, cancelled or error. It used to say "completed"
for every run that did not raise an exception.

## Approvals, planner work control, run clock, per-intent controls

**Approval-gated tools** (`approvals.py`). When the organization's policy
marks a tool "confirm", the platform gate holds the call until an analyst
decides. For its runs, David installs the orchestrator's status callback, so
the request reaches the agent page's approve/deny dialog.
- The intent making the call shows `awaiting_approval` (tool, argument
  preview, expiry), and the control panel says it is waiting.
- Every request and its outcome go into the run's `approval_log`, and their
  counts into the outcome record.
- A denial or a timeout is told to the worker in plain words. It is also
  written as a blocked fact whose revisit condition is the approval, so the
  planner sees it among continuations.

**Planner kill and steer.** The planner can send `"kill": [{intent_id,
reason}]` to stop open, running or paused work. A running worker stops at
its next turn. It can send `"steer": [{intent_id, message}]` to give
running work a course correction, which the worker reads next turn labelled
"PLANNER GUIDANCE (not the operator)". Each allows up to 3 per round, with a
reason. Work the operator asked for (`operator_*` origins) cannot be killed,
and the planner context marks who asked for each piece of work.

**Run clock and focus mode.** Each round the planner sees `run_clock`: the
seconds, tokens, turns and money left against the totals. Once any of these
falls under a quarter, the context adds FOCUS MODE: finish what is closest
to proof, kill work that cannot finish, and start no broad exploration.

**Worker cost estimate.** A worker starts only if the run can pay for a
typical one: the average spend of the last 5 finished workers, or a full
worker allowance before any has finished.

**Per-intent pause/resume and rerun-blocked.** These are new operator
controls:
- `POST .../intents/{id}/pause` holds open or running work. A running worker
  stops after its turn and keeps its transcript.
- `.../resume` reopens it.
- `POST .../run/rerun-blocked` queues a fresh copy of each blocked intent
  not already rerun, up to 10.

The control panel has buttons for each.

## Evidence roles, mid-run goals and rules, cross-run duplicates

**Evidence roles.** A finding binds its traffic in reproduction order as
`"traffic": [{activity_id, role, note}]`. The role is baseline (the normal
request it is compared with), proof, verification or supporting. Quotes are
checked only against the proof and verification responses, so text from the
baseline proves nothing. At least one proof or verification exchange is
required, and a bare `activity_ids` list counts as proof. A baseline is
optional, as in ARTEX; a retest still requires its negative control.
`counterevidence` and `confidence_rationale` are optional fields stored on
the finding.

**Mid-run goals, rules and hints** (operator controls, also in the control
panel):
- `POST /agent/david/{s}/goals` adds a goal. Any URL it names must be on the
  run's scope hosts; retarget to move. A new class also gets coverage cells.
- `POST .../goals/{id}/abandon|reopen|edit` abandons a goal (with a reason),
  reopens it, or rewords it (the original wording is kept).
- `POST .../constraints` adds a rule the planner and every worker read from
  their next round or turn. `GET` lists the rules and `DELETE
  .../constraints/{i}` removes one.
- `POST .../hints` adds information for the planner.

All of these are audited as operator actions.

**Cross-run duplicates** (`dedup.py`). Like ARTEX's triage, this is
advisory. A newly verified finding is compared with verified findings from
the organization's other David runs by fingerprint. Matches are stored as
`possible_duplicates` and told to the worker. Nothing is merged or refused,
because finding a bug again is evidence that it is still open.

## Worker kit, probe exchanges as proof, scope growth

**Heavier worker kit** (`agent_worker.WORKER_TOOLS`). As in ARTEX, workers
get the sandboxed shell (`sandbox_shell`), custom probes, sqlmap, nuclei,
httpx, nmap, dalfox, commix, katana, JWT tooling, interactsh/OOB, race,
request smuggling, cache poisoning, 403 bypass, CVE lookup, and passive
subdomain discovery (subfinder, dnsx). Every call still goes through the
platform's confirmation gate and David's per-host mutation lease.
`sandbox_shell` needs `AGENT_CUSTOM_PROBE_MODE=isolated` and
`AGENT_SANDBOX_SHELL=true`. Its network goes only through the probe
runner's scope-checked proxies. Command-line scanners take free-text
arguments, so David checks them itself before the call
(`scope.kit_refusal`): every URL or host they name must be in the run's
scope. Discovery tools may also name the in-scope registrable domain.
HTTP tools are not checked this way: they enforce scope themselves, and
they legitimately carry outside hosts as open-redirect or SSRF payloads.

**Probe exchanges are proof.** Each HTTP exchange that `sandbox_shell` or
`run_custom_probe` sends through the recording proxy becomes its own
`probe_exchange` activity, up to 20 per call. The row records method, host,
path, status and a readable transcript of the request line, status, headers
and body. A finding can cite these exchanges as baseline, proof or
verification traffic, and quotes match the body verbatim. The worker sees
the new activity ids after the call. The outcome record counts them apart
from tool calls.

**Scope growth** (`scope.py`, `AGENT_DAVID_SCOPE_GROWTH=subdomains|off`).
The planner can send `"add_scope": [{"host", "reason"}]`, the equivalent of
ARTEX's `add_task_scope`. David accepts a host only if all of these hold:

- it is a subdomain of an in-scope registrable domain; on a shared hosting
  platform such as github.io or herokuapp.com, it must be a subdomain of
  the in-scope host itself;
- it appears in this run's own recorded tool output;
- it resolves, and only to public addresses;
- a reason is given;
- the run has added fewer than 10 hosts.

An added host joins `scope_targets` and gets coverage cells. It is audited
as a hint node that records who added it, why, and the activity it was
found in. It is registered on the live tool scope when the next worker
starts (`scope.sync`). The planner's context gets a Scope section: what it
may grow under, what it added, and which added hosts no worker has sent a
request to yet (ARTEX's `list_untested_assets`).

Through the API, the operator can add any host they are authorized to test,
and can remove a host that was added during the run. Removing a host stops
its open intents, waives its coverage, and drops it from the live tool
scope. The planner cannot add a removed host back. Routes:
`GET/POST /david/{s}/scope` and `DELETE /david/{s}/scope/{host}`. The
request-time guards (the loopback/SSRF guard included) apply to every
connection regardless.

## The run browser and live takeover

ARTEX gives its agents one shared browser that the operator can watch and
take over. David does the same in `browser.py`.

**One persistent browser per run.** Workers get a `browser` tool. It takes
one action per call: navigate, snapshot, click, type, select, press,
evaluate, wait_for, upload, back, reload, network, console, tabs,
switch_tab, screenshot. Cookies, storage and tabs persist across actions,
turns and intents of the run, and never cross runs. So a worker can follow
a multi-step flow: sign in, move through a wizard, or trigger a DOM sink
and read the alert it fired. After each page-changing action the worker
gets a snapshot: title, text, forms and inputs with selectors, links, and
buttons. Page text is framed as untrusted.

**Scope.** A route check applies to every request the page makes,
WebSockets included:

- only the run's scope hosts are allowed (an exact host, or a `*.`
  wildcard entry; IP addresses only as an exact entry);
- the operator's method policy applies when one is set;
- everything else is aborted, listed, and shown in `network`.

Clicks, typing and evaluate count as state-changing, so David's per-host
mutation lease and read-only-baseline rule apply. An in-scope navigation
marks the baseline.

**Proof.** A browser activity records the page URL and the document status,
so a finding can cite it. In-scope document and XHR/fetch responses an
action causes are recorded as citable `probe_exchange` activities, up to 10
per action.

**One driver at a time.** One intent drives the browser. Its lease lapses
after 90 seconds without a call.

**Human checks.** After each action the page is checked for reCAPTCHA,
hCaptcha, Turnstile, Arkose, a "verify you are human" page, or a one-time
code field. If one is found, the worker is told it cannot solve it and must
use `ask_operator`. The browser stays held for that intent while it waits,
and the question shows "Open live browser" in the UI.

**Takeover.** The live view (`DavidLiveBrowser`) polls a screenshot.

- "Take over" gives the operator control: click on the image, type, send
  keys, scroll, go back, reload, or navigate to an in-scope URL.
- While the operator has control, agent calls are refused. Requests to the
  known human-check providers are allowed then, and only then, so the
  widget can load.
- "Hand back" returns control. The worker continues on the same page with
  the same cookies once the question is answered.
- Operator control lapses after `AGENT_DAVID_BROWSER_OPERATOR_TIMEOUT`
  seconds idle (default 900).
- Text the operator types goes to the page only. It is never recorded in
  the run's activities; the audit notes only who took over and handed back.
- No anti-bot stealth is applied.

**Lifecycle.** The browser closes when the engine stops, unless a worker is
waiting on the operator. In that case it stays open until the hold lapses,
so a resumed run continues on the same page. The browser lives in the
server process: after a restart, the next action starts a fresh one.

Routes:

- `GET /david/{s}/browser` (status)
- `GET /david/{s}/browser/screenshot` (JPEG)
- `POST /david/{s}/browser/{takeover|handback|input}`

Settings: `AGENT_DAVID_BROWSER=true`. The tool is offered only when
Playwright is installed. Chromium is located as by the platform's other
browser tools.

## Egress guard: DNS answers and redirect hops

Scope checks compare host names. The egress guard (`agent/egress_guard.py`,
`AGENT_DNS_GUARD=david|all|off`, on for David runs by default) closes the
two gaps that leaves.

**DNS answers.** A scoped host name may resolve only to public addresses.
A non-public answer is allowed only if the operator scoped that exact IP,
or listed the host in `AGENT_DNS_GUARD_PRIVATE_HOSTS` (for internal
engagements). Cloud metadata addresses are always refused:

- 169.254.169.254, 169.254.170.2, fd00:ec2::254;
- 100.100.100.200;
- 168.63.129.16.

Direct httpx connections resolve, check, and connect to the checked
address (pinned, so a second lookup cannot rebind it); TLS still verifies
the original name. Through an assessment proxy, the target is pre-checked
on every hop instead.

**Redirect hops.**

- The main HTTP exchange already scope-checked each hop; it now also
  checks each hop's addresses.
- Tools that let httpx follow redirects (parameter discovery, race,
  SAML/SSO, credential spray, the homepage fetch) used to check only the
  first URL. They now get a request hook that applies the scope and
  address checks to every hop.

**The run browser.** Playwright's request routing never sees redirect
hops; a test confirmed a page could bounce Chromium to an out-of-scope
host. So the run browser now sends every connection through a local scoped
forward proxy:

- this covers TLS and WebSockets via CONNECT, plain HTTP as one request
  per connection, every redirect hop, subresources, and IP literals;
- the proxy checks scope, resolves the host, and connects to the checked
  address;
- loopback is not bypassed;
- an assessment proxy, if configured, is chained after the checks;
- refused connections appear in the browser's `network` output and the
  live view.

Not covered: the sandboxed shell and custom probes (their egress is
enforced by the probe runner's own proxies), command-line scanners that
follow redirects inside their own process, and the platform's one-shot
scoped browser tool (`scoped_browser_assessment`), which still routes only
the first URL of a redirect chain.

## Coverage ledger and completeness

`david/coverage.py`, table `david_coverage` (`add_david_coverage.sql`).

A run that finds nothing is only worth something if it can say what it
looked at. The ledger has one cell per surface × risk class. A surface is
a host (with any non-default port) plus a path. Every cell starts
uncovered and gets one outcome:

| Outcome | What it needs |
|---|---|
| `reported` | a verified finding in this run (set automatically each planner round) |
| `no_issue_found` | activity ids the worker itself recorded against that host |
| `ruled_out`, `not_applicable` | a reason of at least 15 characters |
| `needs_follow_up` | a reason; it still counts as open |
| `waived` | operator only, with a reason |

A `reported` cell is never downgraded, and a reported cell cannot be
waived.

Cells are seeded from the in-scope targets. The risk classes are the
goals' classes, or a default set of twelve when a goal names none. Each
round adds surfaces workers reached on in-scope hosts (answered, not 404,
up to 40). The planner sees the first 15 open cells. Workers record an
outcome with the `record_coverage` action.

`AGENT_DAVID_COVERAGE` sets the mode:
- `off`: no ledger.
- `track` (the default): the ledger is kept and reported, as above.
- `enforce`: additionally, the run gets a coverage goal. Only the ledger
  can meet it (no finding or fact can), so the run cannot end `done` while
  a cell is open.

**Completeness.** A run is complete only when it ended `done` on its own
(not on the time limit, spend cap, budget or an operator stop) and nothing
in the ledger is open. Otherwise the answer says "the absence of a finding
is not a clean result" and lists up to ten cells not yet examined.

`GET /agent/david/{session}/coverage` returns the cells, a summary and the
completeness verdict. `POST .../coverage/waive {surface, risk_class,
reason}` waives a cell. The waiver is audited as an operator hint, and it
wakes a finished run.

## Memory

`david/memory.py` (within a run) and `david/lessons.py` (across runs).

- **Worker traces.** Every tool call is a recorded activity. A generic
  worker has four read-only memory actions, answered on its next turn:
  `search_traces` (keyword search over every step in the run, all words
  must match), `get_trace` (one intent's steps, plus the full output of up
  to five), `list_traces` (which intents ran, with step counts) and
  `expand_digest`. Trace text is framed as untrusted data, and a worker may
  cite only its own activities as evidence.
- **Task brief.** Each worker turn includes a brief: open goals, live peer
  intents (with operator questions), host leases, open hypotheses, held
  capabilities, and the latest five facts and findings. It is framed as
  untrusted data, because summaries derive from target content.
- **Planner todo.** The planner may send `"todo": [{"text", "done"}]`. The
  list replaces the previous one, is kept in the run context (15 items) and
  is shown back next round. Leaving the key out keeps it.
- **Cold-graph digests.** Each planner round first folds cold nodes into
  `digest` nodes, joined to their members by `covers` edges. A node is hot
  when it is a live intent (open, running, paused), an ancestor of one, or
  the direct output of one. Only confirmed facts and settled intents fold.
  Goals, findings, hypotheses, hints and facts that prove a goal never do.
  Cold groups that hang off the same upstream anchor fold into one digest.
  Compaction starts at 20 uncovered cold nodes. It is deterministic: no
  model call, so it cannot invent anything. The planner sees one line per
  digest in place of its members. It can send `"expand": [ids]` to see the
  members in full next round, and the first expansion of a digest counts as
  progress. A digest whose member turns hot again is retired, and the
  member is shown in full. Covered nodes stay in the graph and the graph view.
- **Cross-run lessons.** When a run ends, its findings are turned into
  lessons scoped to the organization and host (with the port, when not the
  default):

  | Source | Lesson |
  |---|---|
  | Finding that meets the run's proof bar | positive: "Confirmed `<class>` at `<path>`" |
  | Retest that reproduced it | more support for that positive lesson |
  | Retest that did not reproduce it | caution: "Recheck before reporting ..."; the finding's evidence is withdrawn from the positive lesson |
  | Finding dismissed | negative: "Do not re-report without new mechanics ..."; positive evidence withdrawn |

  A lesson needs a cue, an action and at least one live evidence row.
  Evidence rows are unique per (lesson, source), so extracting a run twice
  changes nothing. Withdrawn rows are kept with `withdrawn_at`. A lesson
  left with no live evidence is retired. `AGENT_DAVID_LESSONS` sets the
  mode:
  - `off`: nothing is extracted or selected.
  - `shadow` (the default): lessons are extracted, and the run context
    records which ones would have been shown (`lessons_selected`).
  - `inject`: additionally, up to eight lessons are appended to the
    planner and worker prompts. The block is code-owned and framed as
    untrusted data, and it states that a lesson is a hint to re-verify,
    never proof.

  Lessons stay `candidate`. Nothing adopts or edits a prompt on its own.
  `GET /agent/david/{session}/lessons` lists them;
  `POST .../lessons/extract` re-derives them for a backfill.

## Hostile target content

Workers read tool output through `content_shield` (via `_run_specialist`).
The planner never sees raw target text, but it does see worker summaries,
and a page can plant instructions there (second-order injection). So
`planner._planner_context` frames every fact in a nonce-tagged untrusted-data
block and runs `scan_injection` over it. A suspected injection is labelled
in the frame and recorded on the fact node (`payload.injection`). The goal
gate below is the backstop: inferred facts never prove a goal.

## How a goal is proved (the safety-critical gate)

`goal_gate.py`, fail-closed:

- A **finding** proves a goal only if it is verified, bound to proof evidence,
  not dismissed (false_positive / duplicate / ignored / risk_accepted), and on
  the goal's asset.
- A **fact** proves a goal only if it was observed (not inferred), recorded
  from activity or operator input (not merely asserted), its source is **not**
  the attacker-reachable target response, and its one-line evidence quote
  appears **verbatim** in the cited tool output.

Target-controlled text can say anything, so it can never prove a goal on its
own. This is the rule a compromised or deceptive target would most want to
bend.

## Live progress

`david/progress.py` sends events through the WebSocket `status_callback`, in
the shapes the agent page already renders:
- `thinking`: one per round, with open goals, goals proven and intents planned.
- `tool_start` and `tool_complete`: one pair per intent, named
  `david:<specialist>`, with the outcome and how many findings it produced.
- `cost`: measured spend against the price limit.

The emitter is created per invoke and passed down, never stored on the
shared runner, so events cannot cross sessions. A failing callback never
stops a run.

## Recovery after a restart

- **Heartbeat.** While a wave of workers runs, the engine refreshes the
  run's `updated_at` and every claimed intent's lease every
  `HEARTBEAT_SECONDS` (15s). A specialist that runs for minutes therefore
  keeps its lease (TTL 90s), and the run never looks dead.
- **Startup sweep.** On boot, `main._interrupt_stale_david_runs` marks
  `running` runs with no heartbeat for `RUN_STALE_SECONDS` (120s) as
  `interrupted`. This is safe with several backend processes, because live
  runs keep heartbeating.
- **Resume.** A short "continue" or "resume" message in the same session
  picks up the session's interrupted run. A `running` run that has gone
  stale counts too, in case the sweep has not run yet. A resume releases
  the dead process's leases and restores scope and constraints from the
  begin node. The run continues on its remaining budget, because spend is
  checkpointed every round. Goals, facts, findings and anchors are already
  in the graph. Any other message starts a new run.

## Spend

`david/usage.py` measures spend instead of estimating it. Goal intake and
planner calls are recorded from each model response. Specialist and verifier
calls are drained from `tools_manager._pending_llm_usage`. The engine charges
the run's token budget from those totals, counts planner turns against it,
and stops at the session price limit (`price_limit_usd` on invoke, or
`run_control.set_price_limit`). A final deterministic goal-proof pass runs
first, so a run that already proved its goals still ends `done`. The response
carries `token_usage` and `cost_usd`.

## Testing on Postgres

`backend/tests/test_david_postgres.py` applies both migrations (twice, to show
they can be re-run) to a real Postgres database. It then checks that the
migration covers every model column and that JSONB payloads round-trip. It
also runs ten concurrent claimers against three intents and checks that each
intent is leased exactly once, and that an expired lease is reclaimed while
the stale owner's write is rejected. Ten threads also race for one host's
mutation lease, and exactly one wins. It is skipped unless
`DAVID_PG_TEST_URL` names a disposable database:

```bash
DAVID_PG_TEST_URL=postgresql://postgres@localhost:55432/david_test pytest tests/test_david_postgres.py
```

Claiming is a compare-and-swap on `(state, unclaim_token)` taken from a
plain-value snapshot, so it is safe across threads and processes.

## Hybrid worker: Prowl's detectors in David's own worker

David's generic worker (the ARTEX-style loop) now carries Prowl's typed
detectors, so it no longer has to go through the dispatch path to use them.

* **Coverage cells** (`david/cells.py`). Prowl maps the target into cells: one
  exact input, endpoint or script per test type. Its `*_assigned` probes only
  run on a leased cell. The worker lists open cells on its scope
  (`probe_cells`), leases one (`claim_probe_cell`, at most 3 at a time,
  15-minute leases) and passes the returned `coverage_cell_id` and
  `coverage_lease_id` to the probe the cell names. A probe call with a pair the
  intent did not claim is refused before it runs. `release_probe_cell` returns
  a cell; every claim is returned when the worker ends, and Prowl's lease
  expiry covers a crash. Cells are shared with the dispatch path; lease IDs keep
  the two off the same cell.
* **Probes by test type**: sqli/xss → `scoped_input_probe_assigned`,
  `scoped_input_sweep_assigned`; dom_xss, stored_xss, xxe, csrf,
  race_condition, cors → their own assigned probe; ssti, command_injection,
  path_traversal → `scoped_injection_probe_assigned`; crlf, open_redirect →
  `scoped_response_probe_assigned`; JavaScript cells → `scan_assigned_js`,
  `scan_assigned_js_dependency`, `scoped_client_probe_assigned`. Claiming a
  cell shows that class's proof bar.
* **Other detectors**: `scan_js_sinks`, `scan_js_urls_for_secrets`,
  `scan_js_urls_for_vulns`, `lookup_component_vulns`,
  `fingerprint_passive_stack`, `plan_intruder_mutations`, `run_intruder_batch`,
  `mutate_list`, `scoped_jwt_key_url_probe`, `test_saml_sso`,
  `probe_registry_anonymous`, `search_knowledge_base`.
* **Safety**: cell probes carry no URL, so the mutation guard reads the host
  from the cell. State-changing probes (CSRF, race, stored XSS, intruder) still
  need a read-only baseline and the per-host lease; an unknown cell is refused.
  The platform's confirmation gate and scope checks apply as before.

**Playbooks up front.** A worker whose intent (or its goal) has a vuln class
gets that class's procedure packs in its brief (at most 2 packs, 3,500
characters): steps, preferred tools, pass and kill signals. The planner can
still look packs up for other classes.

A probe's `proof_confirmed` is a strong lead. The worker replays the exchange so
the finding cites its own recorded traffic (the bound-traffic proof bar).

## Systematic coverage: WSTG checklist, CWE IDs, Prowl leads

* **WSTG checklist** (`david/taxonomy.py`). Each David class maps to the OWASP
  WSTG tests it exercises (`CLASS_WSTG`). Every round the planner sees how
  many of those tests the run has touched (an intent, hypothesis, goal or
  coverage record of a mapped class) or found something on, and the untouched
  ones in priority order: authorization and API first, then injection,
  session, client-side, authentication, business logic. The point is that a
  run does not spend everything on the first bug class it finds. The data
  (`david/data/wstg.json`) is derived from OWASP's `checklists/checklist.json`,
  CC BY-SA 4.0; see `david/data/NOTICE.md`.
* **Identifiers on findings.** A recorded finding gets `cwe` and `wstg` in its
  payload (for example SSTI → `CWE-1336`, `WSTG-INJT-07`).
* **Prowl's leads become hypotheses** (`david/leads.py`). After each mapping
  pass, Prowl's open capability-map hypotheses and its coverage cells where a
  first-pass probe saw an unproven signal are opened as David hypotheses
  (on-scope only, each once, 5 per round, 30 per run). Lead text comes from
  the target, so the planner sees it as untrusted.

## Notifications

David's events go out through the platform's notification channels
(`services/chat_notifier.py`): Telegram, Slack (incoming webhook), email
(SMTP_* on the server) and a generic JSON webhook. Each org enables its
channels under Settings -> Notifications; `NOTIFICATION_CHANNELS` limits which
channels a deployment allows at all.

| Event | When | Toggle |
|---|---|---|
| `needs_input` | a worker asks the operator a question, hands the live browser over (CAPTCHA, one-time code), or a tool call waits for approval | `notify_needs_input` |
| `findings` | a verified finding, when the run does not publish to the platform (publishing notifies through the platform's own path); `min_severity` applies | `notify_findings` |
| `run_finished` | the run ends; the message says "David run" | `notify_run_finished` |

Messages carry a summary only: the objective, the kind of wait, the question
(300 characters), a finding's title, severity and asset. Never evidence,
requests or responses. `david/notify.py` swallows every failure, so a broken
channel never breaks a run.

The webhook POSTs `{"event", "text", "data", "sent_at"}` with `X-Judah-Event`
and, when a signing secret is set, `X-Judah-Signature: sha256=<HMAC-SHA256 of
the raw body>`. The URL must be https with a public address (checked when
saved, and the connection is pinned to a checked public address when sent,
through the egress guard); redirects are not followed. Slack and webhook URLs
and the secret are stored encrypted (`*_encrypted` keys), are never returned
by the settings API (it returns `slack_configured`, `webhook_configured`,
`webhook_secret_configured`), and a client cannot write the encrypted keys.

## Chat bridge (two-way)

`services/chat_bridge.py` lets people drive David runs from Telegram or Slack:
`/runs`, `/status <run>`, `/answer <run> [#] <text>`, `/approvals`,
`/approve <#>`, `/deny <#>`, `/pause <run>`, `/stop <run>`. `<run>` is the
first characters of the run ID's hex part.

* **Transports** (`routes/chat_bridge.py`) only prove the request came from
  the chat app: Telegram's webhook `secret_token` header
  (TELEGRAM_WEBHOOK_SECRET), Slack's v0 request signature (SLACK_SIGNING_SECRET,
  five-minute window). Both are 404 until their secret is set. Telegram
  messages older than five minutes are ignored, and only `/commands` are read.
* **Chats**: an org lists the chats it serves in `bridge_chats`
  (`telegram:<chat ID>`, `slack:<channel ID>`). An unlisted chat gets one
  refusal naming its ID; a chat claimed by two orgs is served by neither.
* **People**: an admin links chat accounts to platform users in
  `bridge_users`. A person acts as that user: viewers read only, analysts act on
  their own runs (and their approvals), admins on every run in the org.
  Approvals are decided with `decided_by` "<user> (chat)".
* **What leaves**: fixed wording, statuses, counts, short IDs and tool names.
  Never evidence, requests, responses or tool arguments.
* Every action is in the platform audit log as `chat_bridge.<command>` with the
  chat and chat user.

An answer to a question resumes the worker at once when the run is running;
when the run has stopped, the reply says to send "continue" in the app.

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `AGENT_DAVID_ENABLED` | `false` | Expose `david` mode on `/agent` |
| `AGENT_DAVID_RUN_TOKEN_BUDGET` | `1500000` | Whole-run token allowance |
| `AGENT_DAVID_RUN_TURN_BUDGET` | `120` | Whole-run turn allowance |
| `AGENT_DAVID_MAX_ROUNDS` | `40` | Planner-round cap |
| `AGENT_DAVID_MAX_CONCURRENCY` | `3` | Workers per wave |
| `AGENT_DAVID_WORKER_PATH` | `dispatch` | `generic` (David's own worker), `dispatch` (leased cells) or `direct` |
| `AGENT_DAVID_WORKER_MAX_TURNS` | `12` | Model turns per generic-worker intent |
| `AGENT_DAVID_PUBLISH` | `true` | Verify and file findings on the platform (sets the proof bar) |
| `AGENT_DAVID_TIME_LIMIT_SECONDS` | `3600` | Wall-clock limit per run (0 = none) |
| `AGENT_DAVID_SCHEDULER` | `waves` | `waves` or `events` (continuous workers, event-driven planner) |
| `AGENT_DAVID_PLANNER_HEARTBEAT_SECONDS` | `600` | `events`: plan at least this often |
| `AGENT_DAVID_CAPABILITY_MODE` | `shadow` | `shadow`, `enforce` or `off` |
| `AGENT_DAVID_FINGERPRINT` | `true` | Read-only target fingerprint fact before the first plan |
| `AGENT_DAVID_COVERAGE` | `track` | Coverage ledger: `off`, `track` or `enforce` (coverage goal) |
| `AGENT_DAVID_LESSONS` | `shadow` | Cross-run lessons: `off`, `shadow` (log only) or `inject` |
| `AGENT_DAVID_MAP_SURFACE` | `true` | Run Prowl's mapping steps before planning |
| `AGENT_DAVID_MAP_MAX_STEPS` | `30` | Mapping steps per run |

## Graph view (Phase 2, read-only)

- `GET /agent/david/{session_id}/graph` returns `{run, nodes, edges, legend}`
  for the latest David run of a session, org-scoped. `legend` is the full
  node/edge vocabulary from `david.state.legend()`, so the client renders
  whatever the backend declares instead of hardcoding kinds. Before the first
  run it returns a `not_started` placeholder (not 404) so the panel can poll.
- The `/agent` run panel's **Graph & findings** tab shows
  `DavidExplorationGraph` in `david` mode: a React Flow / dagre view of
  goals → intents → facts → findings, laid out left-to-right, polled every 3s
  while the run is live. Node and edge styling is keyed off the API `legend`
  with an explicit fallback for any unknown kind/state, so a kind added on the
  backend still appears. Components live under
  `frontend/src/components/agent/david/`.

Ensuring every kind is covered: the vocabulary has one source of truth
(`david/state.py`); the graph store validates writes against it; the read API
publishes it as `legend`; the renderer builds its style map from that legend
with a visible fallback; and `test_david.py::test_legend_matches_state_vocabulary`
fails if the API legend ever drifts from `state.py`.

## End-to-end check on the class lab

With only the model scripted, a run against the local SSTI class lab
(`local_harness.benchmark.class_lab --class ssti`) maps the site, leases the
`query:message` cell, proves it with `scoped_injection_probe_assigned`,
verifies and publishes the candidate, and ends **done** with the goal met in
two rounds. The negative lab ends `needs_attention` with no finding. Lictor
still blocks the CLI crawler on loopback, by design; the scoped browser crawl
covers it.

On the `generic` path with publishing off, the worker runs a baseline GET
and then the `{{7*7}}` probe. It records an observed fact citing the probe's
activity (`<p>49</p>`) and reports a bound-traffic finding. The run ends
**done** in two rounds. The host shows a baseline and no leftover lease. The
negative lab records "echoed literally" and files no finding.

With `AGENT_DAVID_SCHEDULER=events`, the seed intent and the probe run side
by side. Both hypotheses end `supported`. The second worker's identical
finding is linked, not duplicated, and the run ends **done** in two
planner wakes. On the negative lab every hypothesis ends `refuted` and the
discovery gate queues its two intents. The run then stops
`needs_attention` with no finding.

## Code map

```
backend/app/services/agent/david/
  state.py        node/edge vocabulary and payload shapes
  graph_store.py  read/write + lease-based intent claiming
  goals.py        ambiguity gate, decomposition, constraints
  goal_gate.py    strict, fail-closed goal proof
  budget.py       nested run/round/intent budgets
  planner.py      prove goals, then propose intents
  worker.py       run one intent, write results back
  agent_worker.py David's generic worker (ARTEX core): projection, cited
                  facts, bound findings, transcript resume
  activity.py     recorded tool calls and their HTTP signatures
  detectors.py    constant-gate / poll / fail / idle stall detectors
  hostlock.py     per-host read-only baseline and mutation lease
  judah.py        the Judah layer switches (mapping, worker path, publish)
  ledger.py       hypothesis ledger (reopen rule), capabilities, discovery
                  checklist
  controls.py     operator controls (answer, steer, kill, rerun, deepen,
                  retest, pause/resume/cancel)
  fingerprint.py  deterministic read-only target fingerprint
  coverage.py     coverage ledger (surface x risk class) and completeness
  credentials.py  per-run test identities (encrypted), redaction
  vocab.py        class aliases/CWE names, finding fingerprint
  scans.py        typed scan ingestion (ffuf, feroxbuster, arjun, nmap,
                  nuclei, httpx) into facts and coverage surfaces
  related.py      read-only overviews of earlier runs on the same hosts
  knowledge.py    planner lookup of built-in procedure packs
  outcome.py      the run outcome record and tool gaps
  ask.py          side questions answered from a snapshot
  approvals.py    approval-gated tool calls: UI request, audit log, blocked facts
  dedup.py        advisory duplicate check across the organization's runs
  scope.py        scope growth to discovered subdomains; worker CLI scope check
  browser.py      the run's persistent browser, human-check handoff, operator takeover
  notify.py       needs-input and unpublished verified-finding notifications
  cells.py        hybrid worker: lease Prowl coverage cells for the assigned probes
  leads.py        Prowl's hypotheses and probe signals opened as David hypotheses
  taxonomy.py     OWASP WSTG checklist for planning; CWE/WSTG IDs on findings
  memory.py       trace search, task brief, planner todo, cold-graph digests
  lessons.py      cross-run, evidence-gated lessons (off/shadow/inject)
  engine.py       the planner/worker loop
  roster.py       which Prowl specialists David dispatches, and when
  mapping.py      Prowl's deterministic mapping steps, before planning
  usage.py        measured spend and the price cap
  progress.py     live chat events
  runner.py       DavidRunner.invoke: scope, permissions, dispatch,
                  verify+publish
backend/app/models/david_exploration.py   SQLAlchemy models
db/migrations/add_david_exploration.sql    schema
db/migrations/add_david_parity.sql         activities + host state
db/migrations/add_david_memory.sql         cross-run lessons + evidence
db/migrations/add_david_coverage.sql       coverage ledger
db/migrations/add_david_identities.sql     per-run test identities
backend/tests/test_david.py                tests
backend/tests/test_david_parity.py         worker, detectors, leases, time limit
backend/tests/test_david_planner_parity.py ledgers, planner validation, seed,
                                           discovery gate, event scheduler
backend/tests/test_david_controls.py       operator controls
backend/tests/test_david_memory.py         traces, brief, todo, digests, lessons
backend/tests/test_david_reliability.py    retries, refusal, wrap-up, quotes, stagnation
backend/tests/test_david_coverage.py       coverage ledger and completeness
backend/tests/test_david_continuations.py  continuations, retest control, fingerprint
backend/tests/test_david_identities.py     isolation, identities, retarget, dedup
backend/tests/test_david_step8b.py         scans, related runs, lookup, outcome, ask
backend/tests/test_david_batch1.py         approvals, planner kill/steer, clock, pause
backend/tests/test_david_batch2.py         evidence roles, mid-run goals/rules, duplicates

frontend/src/components/agent/david/
  davidGraph.ts                 types + kind/state/edge style maps (+ fallbacks)
  DavidExplorationGraph.tsx     polling React Flow panel
  DavidControls.tsx             operator controls under the graph
```

Read API: `GET /agent/david/{session_id}/graph`; time limit:
`POST /agent/david/{session_id}/extend`; both in
`backend/app/api/routes/agent.py`.
