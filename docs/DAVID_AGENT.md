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

Four tables, created by `Base.metadata.create_all` and by
`db/migrations/add_david_exploration.sql`:

- `david_runs` — one row per `david`-mode session: status, round counter, the
  open-goal signature (quiet mode) and no-progress counter (backoff).
- `david_nodes` — `begin | goal | intent | fact | finding | hint`, each with a
  JSON payload (shapes in `david/state.py`), a state, a priority, and (for
  intents) a heartbeat lease and unclaim token.
- `david_edges` — `spawns | derived_from | yields | proves`.
- `david_anchors` — join a node to a shared `assets` row (the two-graph link).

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
   drained; `needs_attention` when the budget is spent or no round changes the
   graph for `no_progress_limit` rounds.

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

`backend/tests/test_david_postgres.py` applies the migration (twice, to show
it can be re-run) to a real Postgres database. It then checks that the
migration covers every model column and that JSONB payloads round-trip. It
also runs ten concurrent claimers against three intents and checks that each
intent is leased exactly once, and that an expired lease is reclaimed while
the stale owner's write is rejected. It is skipped unless
`DAVID_PG_TEST_URL` names a disposable database:

```bash
DAVID_PG_TEST_URL=postgresql://postgres@localhost:55432/david_test pytest tests/test_david_postgres.py
```

Claiming is a compare-and-swap on `(state, unclaim_token)` taken from a
plain-value snapshot, so it is safe across threads and processes.

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `AGENT_DAVID_ENABLED` | `false` | Expose `david` mode on `/agent` |
| `AGENT_DAVID_RUN_TOKEN_BUDGET` | `1500000` | Whole-run token allowance |
| `AGENT_DAVID_RUN_TURN_BUDGET` | `120` | Whole-run turn allowance |
| `AGENT_DAVID_MAX_ROUNDS` | `40` | Planner-round cap |
| `AGENT_DAVID_MAX_CONCURRENCY` | `3` | Workers per wave |
| `AGENT_DAVID_WORKER_PATH` | `dispatch` | `dispatch` (leased cells) or `direct` |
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

## Not yet built (Phase 2 controls, Phase 3)

- Operator controls: `ask_operator` (worker pauses for an answer), steer a
  running worker, deepen a finding. The resume plumbing they need now exists.
- Hypothesis ledger with a reopen rule, the gate-constant/poll-loop detectors,
  and per-host mutation leases (ARTEX ideas noted for a later phase).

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
  engine.py       the planner/worker loop
  roster.py       which Prowl specialists David dispatches, and when
  mapping.py      Prowl's deterministic mapping steps, before planning
  usage.py        measured spend and the price cap
  progress.py     live chat events
  runner.py       DavidRunner.invoke: scope, permissions, dispatch,
                  verify+publish
backend/app/models/david_exploration.py   SQLAlchemy models
db/migrations/add_david_exploration.sql    schema
backend/tests/test_david.py                tests

frontend/src/components/agent/david/
  davidGraph.ts                 types + kind/state/edge style maps (+ fallbacks)
  DavidExplorationGraph.tsx     polling React Flow panel
```

Read API: `GET /agent/david/{session_id}/graph` in
`backend/app/api/routes/agent.py`.
