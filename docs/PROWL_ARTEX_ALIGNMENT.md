# Aligning Prowl with ARTEX's planner/worker model

Status: in progress. Tracking issue: judahsecurity/judahsecurity#226.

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
2. **Attack waves wait for the browser walk.** Recon itself is already
   parallel: at kickoff the orchestrator runs the early recon streams
   (`recon_workers.py`: httpx, WAF, whatweb, archive parameters; subdomains and
   CNAMEs for scheduled runs), queues the Interceptor crawl and runs the
   kickoff checks concurrently (`orchestrator.py`), and spawns directory and
   URL enrichment in the background. What is serial is the hand-off:
   `tool_selector.py` recommends `fireteam_dispatch` only once the browser walk
   is done, because most hunt cards are seeded from its capability map.
3. **Interactive runs are not durable.** The LangGraph checkpointer is
   `MemorySaver`. Only scheduled autonomy runs persist to Postgres.
4. **No shared per-host egress limit.** Request-rate limits exist per specialist
   contract, but nothing caps the total load all specialists put on one host.
   ARTEX's `egress` package has a per-host token bucket, concurrency cap, 429/503
   backoff and short GET caching.
5. **No provider rotation.** Failover moves to another provider only after an
   error. ARTEX assigns successive intents to providers A, B, A, B so parallel
   workers don't share one rate limit.
6. **Commander analysis ran on the flagship model.** Addressed by
   judahsecurity/judahsecurity#219 (`AGENT_ANALYZE_TASK`, and
   `AGENT_FOLD_OUTPUT_ANALYSIS` to drop the separate analysis call).

## Phases

### Phase 1: per-step cost and run ceilings

- Per-step cost: judahsecurity/judahsecurity#219 moves tool-output analysis to
  the cheaper `recon` model (`AGENT_ANALYZE_TASK`), trims the tool docs in each
  planning prompt, and can fold analysis into the next planning call.
- Run-level ceilings `AGENT_RUN_TOKEN_BUDGET` and `AGENT_RUN_COST_BUDGET_USD`
  (0 = off) end the loop with a partial report, like the iteration cap.

### Phase 2: continuous worker pool (gaps 1, 2)

Shipped behind `AGENT_WORKER_POOL` (default off): the claim queue
(`claim_next`, judahsecurity/judahsecurity#227), the pool that refills a
freed slot from it (judahsecurity/judahsecurity#232), and applying each
specialist's result as it finishes so its spawned cards are claimable in the
same wave (judahsecurity/judahsecurity#233).

- Add a `WorkerPool` next to `run_fireteam`: N asyncio workers (N =
  `max_parallel_specialists`) that loop `claim ready PTG node → run specialist
  → write summary back → claim next`. Use the existing `SpecialistProfile`,
  directives, budgets and wrap-up unchanged.
- The planner becomes an event handler. Wake it on: a specialist summary
  written back, a new observation event, or an operator steer. Debounce the
  wake-ups, so a burst of results triggers one planning call. Skip the planning
  call when a fingerprint of the open nodes and leads has not changed, the way
  the autonomy worker does today.
- Start attack work earlier: let the first wave run on hypotheses seeded from
  recon observations (archive parameters, JS endpoints, fingerprinted
  products) while the browser walk is still running, and let later waves pick
  up the map. This trades some first-wave precision for earlier coverage, so it
  needs its own setting and a comparison on staging.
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

### Later: Go, only where it measurably helps

Prowl's heavy scanning already runs Go binaries (nuclei, katana, httpx, naabu,
ffuf). Python is not where the time goes in an LLM loop. If a Python probe
becomes CPU- or connection-bound (request fan-out, smuggling or mutation
probes), port that probe to a standalone Go binary called like nuclei. Keep the
agent in Python.

## Not copying

- ARTEX's single binary with an embedded UI. It is a packaging choice and
  doesn't change run speed.
