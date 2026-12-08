# Aligning Prowl with ARTEX's planner/worker model

Status: phases 1, 2, 4 and item 3a are merged. All five gaps are closed.
Tracking issue: judahsecurity/judahsecurity#226.

Later simplification: the `AGENT_*` switches named below no longer exist. The
worker pool, early attack wave, verifier severity, low-finding verification,
final re-check, native decisions, folded output analysis and Postgres
checkpoints (when the database is Postgres) are always on: the planner submits
each decision through the `submit_decision` tool and reads the previous tool's
output itself, so a tool step costs one model call. The separate analysis call
is gone. Provider rotation, the egress governor and the run token/cost budgets
were removed. Limits live in `backend/app/services/agent/limits.py`.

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

### Phase 2: continuous worker pool (gaps 1, 2) — shipped

- **Claim queue** (judahsecurity/judahsecurity#227): `claim_next` leases the
  single best ready node across all specialists; `release_unstarted_lease`
  hands back a lease that never ran. Expired leases are still quarantined by
  `recover_interrupted_leases`, never replayed.
- **Worker pool** (`AGENT_WORKER_POOL`, judahsecurity/judahsecurity#232):
  `run_fireteam` refills a freed slot from the claim queue while the wave has
  time left, instead of idling until its slowest specialist ends. Attack waves
  outside scheduled autonomy only, one run per specialist per dispatch.
- **Results applied as they arrive** (judahsecurity/judahsecurity#233): with
  the pool on, each finished specialist's summary is applied from its
  completion callback, so its lease closes and its spawned cards are claimable
  in the same wave. Skipping unchanged planning rounds already existed
  (`hypothesis_signature` dedupe, and the autonomy worker's graph check).
- **Early attack wave** (`AGENT_EARLY_ATTACK_WAVE`,
  judahsecurity/judahsecurity#234): one wave on recon-seeded hypotheses while
  the queued Interceptor walk runs; later waves use the full map.

Every existing gate is unchanged: scope, Lictor/Censor checks, identity and
action classes, proof policy and independent verification.

Rollout: turn on `AGENT_WORKER_POOL` and `AGENT_EARLY_ATTACK_WAVE` on staging
in `deep` mode and compare findings and run time with them off.

### Phase 3: durability (gap 3)

- Shipped (judahsecurity/judahsecurity#230): `AGENT_CHECKPOINTER=postgres`
  replaces `MemorySaver` with LangGraph's `AsyncPostgresSaver`.
- Shipped (3b): with `AGENT_CHECKPOINTER=postgres`, interactive run snapshots
  (engagement brain with the task graph and its leases) are stored in the
  `agent_run_snapshots` table that scheduled runs already use, instead of only
  on the backend container's disk. Leases claimed mid-wave, inside a tool call
  the LangGraph checkpoint does not see, are therefore on record for any
  container that resumes the run, and loading the snapshot quarantines them
  (`recovery_required`) rather than replaying them.

### Phase 4: egress governor and provider rotation (gaps 4, 5)

#### 4a: egress governor (shipped)

`AGENT_EGRESS_PROFILE` selects a per-host governor
(`backend/app/services/agent/egress_governor.py`) shared by every specialist
in a run. The default, `passthrough`, adds nothing: clients and openers are
built exactly as before.

| Profile | Rate / host | Burst | Concurrent / host | Jitter | Backoff (no `Retry-After`) | GET cache TTL |
|---|---|---|---|---|---|---|
| `passthrough` | off | – | off | – | none | off |
| `quiet` | 2/s | 2 | 2 | 0–250 ms | 2 s doubling, cap 120 s | 30 s |
| `balanced` | 8/s | 8 | 4 | 0–100 ms | 1 s doubling, cap 60 s | 15 s |
| `aggressive` | 25/s | 25 | 10 | none | 0.5 s doubling, cap 30 s | off |

How it behaves:

- **Keying.** Hosts are keyed by scheme + host + port. Governors are keyed by
  (organization, session, run) from the existing context variables
  (`current_organization_id`, `current_session_id`, `active_run_id`), which
  every specialist task and `asyncio.to_thread` worker inherits. Nothing is
  shared across tenants, sessions or runs; idle governors are dropped after
  an hour.
- **Order.** The governor is in the transport, so a request reaches it only
  after the tool's scope, RoE and method checks. It never replaces them.
- **429/503.** The response goes back to the caller unchanged (no automatic
  retry: a probe may be measuring the limit). The host then cools down for
  `Retry-After` (seconds or HTTP date, clamped to 300 s) or for the
  profile's exponential backoff. A non-429/503 response resets the backoff.
  Each cooldown is logged and written to the run's action ledger as a
  `backoff` receipt from `egress_governor`, with host, status, delay and source.
- **Timing.** Time spent queued in the governor is reported on the response
  (`egress_wait_s`) and subtracted from `observe_get`'s `elapsed_ms` (used by
  the time-based SQLi proof) and from `http_exchange`'s `elapsed_s`.
- **GET cache.** Off unless the profile sets a TTL, and then only for
  requests that opt in (`observe_get(cache=True)`, an httpx request with
  `extensions={"egress_cache": True}`, or a urllib `Request` with
  `egress_cache = True`). Only `scoped_http_get` opts in. The key covers the
  URL and every request header, so identities never share an entry. Never
  cached: non-GET, non-200, `Set-Cookie`, `Cache-Control: no-store/private`,
  `Vary: *`, bodies over 512 KiB or without `Content-Length`, any request
  carrying `X-Aegis-Verify`, and anything sent while an independent
  verification run is active. Proof probes (`response_probe`, `query_probe`,
  `authz_proof`, body/injection/JWT probes) do not opt in. A cached
  `scoped_http_get` result carries `served_from_cache: true`.
- **Concurrency** counts a request from send until its response headers
  arrive; a caller still reading a streamed body no longer holds a slot.
- **asyncio.** httpx waits use `asyncio.sleep`. urllib probes already run in
  `asyncio.to_thread` workers and sleep there; a governed urllib call made on
  the event loop thread is not paced (and logs a warning) instead of blocking it.

What it covers (in-process traffic built from `assessment_proxy.py`):

- httpx clients from `assessment_httpx_options()`: `_http_exchange` (and the
  request tools built on it), the CSRF probe and the assessment-proxy preflight.
- urllib openers wrapped by `assessment_governed_opener()`: `observe_get`
  (`scoped_http_get`, `scoped_http_compare`, query/authz probes), body,
  injection, response/CORS and JWT probes.

What it does not cover:

- **Race probe**: its bounded burst (at most 20) must leave together, so it
  uses `assessment_httpx_options(governed=False)`.
- **External CLIs** (nuclei, katana, httpx, naabu, ffuf, ...) open their own
  connections. Their own rate flags and the specialist contracts still apply.
  Routing them through the assessment proxy does not put them under the
  governor, because the governor is in-process.
- **The Playwright browser**: it uses the assessment proxy but not the
  governor.
- **Agent HTTP not built from the assessment helpers**: `bypass_403`,
  `test_cache_poisoning`, `test_race_condition`, `test_saml_sso`,
  `test_credential_spray`, `discover_parameters`, homepage fetch,
  `js_endpoints`, `js_sinks`, `lazy_chunks`, `assessment_kickoff` and
  `custom_probe`'s relay. Moving these onto `assessment_httpx_options()` would
  bring them under the governor (and the proxy). That is follow-up work.
- Model-provider, search and CVE-database calls, which are not target traffic.

#### 4b: provider rotation (`AGENT_PROVIDER_ROTATION`, shipped)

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
