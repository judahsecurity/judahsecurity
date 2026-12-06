# Aligning Prowl with ARTEX's planner/worker model

Status: proposal. Phase 1 has shipped; phases 2–4 are not started.

Reference: [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) (README and
`docs/ARCHITECTURE.md`). ARTEX is written in Go. Its speed comes from the
loop's shape, not from the language: a planner fills a queue of small intents,
N workers claim and run them concurrently, and the planner wakes only when the
graph changes. This doc maps that shape onto what Prowl already has.

## What Prowl already matches

| ARTEX | Prowl today |
|---|---|
| Planner over a graph | Penetration Task Graph (`penetration_task_graph.py`): schedules ready nodes over methodology cards and hypotheses |
| Short-lived workers with fresh context | Fireteam specialists (`fireteam_service.py`): scoped role, allowlist, brain slice, summary contract |
| Per-intent budgets, no start if unaffordable | Per-specialist turn/tool/time/spend limits and `stop_reason`, with wrap-up turns (`docs/PROWL_AUTONOMY.md`) |
| `search_all_worker_traces` | `search_peer_traces` |
| Quiet mode: no new direction, no planning round | Autonomy worker queues another turn only when the saved hypothesis graph has new work |
| Durable state in Postgres, resumes after restart | Autonomy work items and run snapshots in Postgres (scheduled `tester_process` only) |
| Provider failover | Shared provider breakers (1 / 5 / 30 min) in `model_router.py` |

## Gaps

1. **Waves are batched.** The commander calls `fireteam_dispatch`, waits for
   every specialist in the wave, then plans the next wave. One slow specialist
   holds the others' free slots idle. ARTEX workers claim the next intent as
   soon as they finish.
2. **Recon and the browser walk run one tool at a time** in the commander's
   ReAct loop (`orchestrator.py`: think → execute_tool → analyze_output), before
   any parallel work starts.
3. **Interactive runs are not durable.** The LangGraph checkpointer is
   `MemorySaver`. Only scheduled autonomy runs persist to Postgres.
4. **No shared per-host egress limit.** Request-rate limits exist per specialist
   contract, but nothing caps the total load all specialists put on one host.
   ARTEX's `egress` package has a per-host token bucket, concurrency cap, 429/503
   backoff and short GET caching.
5. **No provider rotation.** Failover moves to another provider only after an
   error. ARTEX assigns successive intents to providers A, B, A, B so parallel
   workers don't share one rate limit.
6. **Commander analysis ran on the flagship model.** Fixed in Phase 1.

## Phases

### Phase 1: shipped

- Tool-output analysis uses `AGENT_ANALYZE_TASK` (default `recon`, which
  resolves to Haiku on Anthropic). Set `offensive` to restore the old behavior.
- Run-level ceilings `AGENT_RUN_TOKEN_BUDGET` and `AGENT_RUN_COST_BUDGET_USD`
  (0 = off) end the loop with a partial report, like the iteration cap.

### Phase 2: continuous worker pool (gaps 1, 2)

- Add a `WorkerPool` next to `run_fireteam`: N asyncio workers (N =
  `max_parallel_specialists`) that loop `claim ready PTG node → run specialist
  → write summary back → claim next`. Use the existing `SpecialistProfile`,
  directives, budgets and wrap-up unchanged.
- The planner becomes an event handler. Wake it on: a specialist summary
  written back, a new observation event, or an operator steer. Debounce the
  wake-ups, so a burst of results triggers one planning call. Skip the planning
  call when a fingerprint of the open nodes and leads has not changed, the way
  the autonomy worker does today.
- Run recon as PTG nodes too (subdomains, live hosts, crawl, JS endpoints), so
  recon specialists start in parallel instead of running inside the commander
  loop.
- `fireteam_dispatch` stays as a compatibility wrapper. It enqueues nodes and
  returns `wave_changes` when they finish, so existing playbooks keep working.
- Keep every existing gate: scope, Lictor/Censor checks, identity and action
  classes, proof policy and independent verification all run inside the
  specialist exactly as now.
- Ship behind `AGENT_WORKER_POOL=1`, starting with `deep` mode.

### Phase 3: durability (gap 3)

- Replace `MemorySaver` with LangGraph's `AsyncPostgresSaver`.
- Store the PTG queue (node status, claim lease, attempts) in Postgres,
  reusing the autonomy work-item lease and reconciliation rules: requeue only
  completed read-only work, and block actionful tools with unknown outcomes for
  the operator.

### Phase 4: egress governor and provider rotation (gaps 4, 5)

- A per-host governor in `assessment_proxy.py`, shared by every specialist in
  a run: token bucket, concurrency cap, jitter, backoff on 429/503, and an
  optional short-TTL GET cache. Profiles: `passthrough` (default), `quiet`,
  `balanced`, `aggressive`.
- Round-robin the org's configured providers per claimed node, keeping the
  breakers for failover.

#### Provider rotation (`AGENT_PROVIDER_ROTATION`, shipped)

Off by default. When it is off, every run resolves one model per task exactly
as before. When it is on, each fireteam specialist run gets the next provider
from the org's pool (A, B, A, B), so parallel specialists stop sharing one
provider's rate limit. Claimed task-graph nodes can use the same mechanism by
passing `rotation_scope` to `get_llm_for_task` once per run.

- **Once per run.** `get_llm_for_task(..., rotation_scope=<session id>)` picks
  the provider when a specialist starts. The specialist keeps that model for
  its whole context. Calls without `rotation_scope` (the commander loop,
  analysis, reports) never rotate.
- **Pool.** The org's own keyed cloud providers. Keys are resolved the same
  way the router resolves them (org key, then server setting) and are only
  passed to the SDK client, never stored in agent state. Ollama and other
  keyless providers are not in the pool. To choose the pool, set
  `task_models["rotation"]` in the org's agent config:
  - a list of provider names, e.g. `["anthropic", "openai"]`. Models follow
    the task's tier.
  - a dict of task to exact specs, e.g.
    `{"offensive": ["anthropic:claude-sonnet-4-6", "openai:gpt-4o"]}`.
    `"default"` covers tasks the dict does not name. A task with neither
    uses the implicit pool.

  Without the key, the pool is the task's own provider plus every other cloud
  provider that has a key, in the router's fallback order.
- **Tiers.** Rotation stays inside the task category. The task's own provider
  keeps its resolved model. Other providers use their default model, except
  for `recon`, which only rotates onto a known cheap model (Anthropic Haiku,
  OpenAI gpt-4o-mini). Vision never rotates. Each task has its own cursor.
- **Breakers.** A provider whose breaker is open (1 / 5 / 30 minutes) is
  skipped. If every provider in the pool is open, or fewer than two have
  keys, routing falls back to the normal per-task model. A rotated run keeps
  the usual fallback chain behind its primary.
- **State.** Cursors are kept in process memory, keyed by organization,
  session and task, so organizations never share one. Bounded LRU (4096
  scopes); picking never awaits, so concurrent specialists can't receive the
  same slot.
- **Accounting.** Each specialist report carries `model` (`provider:model`)
  and its own `token_usage`. Every specialist model call is also added to the
  session's `token_usage.calls` with its `model`, `task` and `agent` name.
  This means specialist spend now counts toward `AGENT_PRICE_LIMIT_USD` and the
  run budgets, whether rotation is on or off.

### Later: Go, only where it measurably helps

Prowl's heavy scanning already runs Go binaries (nuclei, katana, httpx, naabu,
ffuf). Python is not where the time goes in an LLM loop. If a Python probe
becomes CPU- or connection-bound (request fan-out, smuggling or mutation
probes), port that probe to a standalone Go binary called like nuclei. Keep the
agent in Python.

## Not copying

- ARTEX's single binary with an embedded UI. It is a packaging choice and
  doesn't change run speed.
