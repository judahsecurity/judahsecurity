# Aligning Prowl with ARTEX's planner/worker model

Status: phases 1, 2, 4 and item 3a are merged. Their new behavior is off in
the code defaults, except judahsecurity/judahsecurity#219's cheaper analysis model and trimmed
planner tool docs, which are on. `docker-compose.yml` turns the worker pool,
early attack wave, provider rotation, `balanced` egress profile and the
Postgres checkpointer on for deployments; set them back in the environment to
roll back. Governance and decision triage stay in `shadow`. All five gaps are
closed. Tracking issue:
judahsecurity/judahsecurity#226. Phase 7 (measurement and
deterministic planner signals): 7a, 7e (backend) and 7e-2 are built, the rest is proposed.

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
   `AGENT_FOLD_OUTPUT_ANALYSIS`, on by default, to drop the separate analysis call).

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
  after the tool's scope, RoE, method and pilot checks. It never replaces them.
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

What it covers:

- **In-process httpx clients** from `assessment_httpx_options()`:
  `_http_exchange` (and the request tools built on it), the CSRF probe, the
  assessment-proxy preflight, and the ad-hoc agent tools that used to build
  their own clients: `bypass_403`, `test_cache_poisoning`, `test_saml_sso`,
  `test_credential_spray`, `discover_parameters`, the kickoff homepage fetch,
  `js_endpoints`, `js_sinks`, `lazy_chunks` and `assessment_kickoff`. Each
  keeps its redirect handling and timeouts; tools that used `verify=False`
  pass `verify_target=False`, which keeps that without an assessment proxy
  (with one, the client verifies the proxy's CA bundle as before). Moving
  them onto the helper also routes them through the assessment proxy when one
  is configured and counts them against the run's request ceiling
  (`discovery` share for the kickoff, homepage, parameter discovery and JS
  inspection; testing share for the probes).
- **urllib openers** wrapped by `assessment_governed_opener()`: `observe_get`
  (`scoped_http_get`, `scoped_http_compare`, query/authz probes), body,
  injection, response/CORS and JWT probes.
- **External CLI scanners and the assessment browser**, through the run's
  local governed forward proxy (below).
- **`custom_probe` / `sandbox_shell` jobs**, through per-job pacing in
  probe-egress (below).

##### Per-run forward proxy (`egress_forward_proxy.py`)

Modeled on ARTEX's per-task egress proxy. When `AGENT_EGRESS_PROFILE` is not
`passthrough` and the caller is inside an agent run, the first scanner or
browser launch of a run starts an asyncio HTTP/HTTPS forward proxy on
`127.0.0.1:<ephemeral port>` for that run's governor key (profile,
organization, session, run). All proxies run on one background thread with
its own event loop.

- **Credential.** Each proxy requires its own random `Proxy-Authorization`
  (basic) credential, carried in the proxy URL handed to scanners and in the
  Playwright `proxy` option, so other runs and other local processes cannot
  use it (407 otherwise).
- **Scope.** Every destination must pass the session's assessment scope rule
  (`assessment_scope.host_in_scope`, the host rule of `assert_url_in_scope`:
  exact or `*.` wildcard entry, IP literals need an exact entry). The proxy
  reads the hosts `register_scope` publishes for the session, plus the seed
  target; a scheduled autonomous turn's `allowed_hosts` replace them. OAST
  hosts (interactsh, collaborator) are allowed so OOB templates can register.
  When connecting directly, a hostname that resolves to a loopback,
  link-local, unspecified, multicast or cloud-metadata address is refused
  unless that exact host is in scope, and the connection is pinned to the
  address that was checked. Refusals are 403 with `X-Prowl-Egress: refused`;
  nothing is sent. If the session has no registered scope, scanners and the
  browser run without the proxy, as before.
- **Governor.** The proxy uses the run's own `EgressGovernor`, so scanner,
  browser and in-process traffic share one per-host budget.
  - Plain HTTP is governed per request: token bucket, a concurrency slot
    until the response headers arrive, and a 429/503 cooldown from the status
    and `Retry-After` (recorded as a `backoff` ledger receipt, as in-process).
    One request per client connection (`Connection: close`).
  - `CONNECT` tunnels are governed per connection: opening a tunnel takes a
    token and a concurrency slot for `https://host:port`, held until the
    tunnel closes. Idle tunnels are closed after 15 s so a keep-alive
    connection cannot sit on a slot. Status codes inside TLS are invisible,
    so a tunnel never starts a cooldown, but new tunnels wait out a cooldown
    started by any other traffic to that host.
- **Upstream.** With `AEGIS_ASSESSMENT_PROXY_URL` set, plain requests and
  tunnels are chained to it (CONNECT through it); otherwise they go direct.
  Scanners then also get `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and
  `CURL_CA_BUNDLE` pointing at `AEGIS_ASSESSMENT_CA_BUNDLE`.
- **Scanners.** `MCPServer._run_command` passes target-HTTP scanners through
  `govern_scanner_command`: `HTTP_PROXY`/`HTTPS_PROXY` (both cases) point at
  the proxy, `NO_PROXY`/`ALL_PROXY` are removed, and tool flags are added
  unless the agent already gave one: nuclei `-proxy`, katana `-proxy`,
  ProjectDiscovery httpx `-http-proxy`, ffuf `-x`, sqlmap `--proxy=`, dalfox
  `--proxy`, feroxbuster `--proxy`, wpscan `--proxy`. curl, whatweb, nikto,
  wafw00f, arjun, xsstrike, commix, cmseek, kiterunner, schemathesis and
  jwt_tool get the environment only (tools that ignore proxy variables are
  then not governed). Help invocations are left alone.
- **Browser.** `browser_runtime.launch_options()` (the scoped assessment
  browser, previously on the assessment proxy only) launches Chromium with
  the run's proxy as `proxy.server`. The shared-browser pool closes a browser
  whose forward proxy has shut down.
- **Lifetime.** The proxy shuts down (listener and open connections) when its
  run's governor leaves the registry: idle eviction after an hour,
  `egress_governor.drop_governor()` or `reset()`.

##### Probe relay pacing (`custom_probe` → probe-egress)

Sandbox jobs leave from the probe-egress container, which cannot reach a
backend loopback proxy. Under a non-passthrough profile, each job request to
the relay carries `egress_pacing`: the run's profile (rate, burst,
concurrency, backoff) and the governor's current host cooldowns. probe-egress
paces that job's requests per host with them (it already sees each decrypted
exchange, so 429/503 and `Retry-After` start cooldowns there), refuses with
429 a request that would wait more than 30 s, and returns the cooldowns it
started as `egress_backoffs`, which the backend applies to the run's
governor (`backoff` receipts with source `relay:...`). Pacing is per job:
concurrent sandbox jobs and in-process traffic share cooldowns, not one
token bucket.

What it does not cover:

- **Race probes**: `test_race_condition` and the scoped race probe send a
  bounded burst that must leave together, so they use
  `assessment_httpx_options(governed=False)` (assessment proxy, request
  ceiling and write recording still apply).
- **Raw-TCP scanners**: naabu, masscan, nmap, testssl, sslyze and hydra
  cannot use an HTTP proxy. Their own rate flags (`-rate`, `--rate`,
  `--max-rate`) and the specialist contracts still apply.
- **Passive/OSINT tools** (subfinder, subfaster, dnsx, tldfinder,
  waybackurls, gau, amass, knockpy, crt.sh, trufflehog): they query third
  parties, not the target, so they are not routed through the scoped proxy.
- **The other Chromium launches**: `execute_browser`
  (`browser_automation_service.py`) and `execute_deep_crawl`
  (`deep_crawl_service.py`) launch their own browsers without a proxy; the
  deep crawl records third-party hosts, which a scoped proxy would refuse.
- **Scanners that ignore proxy settings** (no proxy flag added and no
  environment support) are not governed.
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
  same slot. With a Redis store (4c) cursors also survive a restart.
- **Accounting.** Each specialist report carries `model` (`provider:model`)
  and its own `token_usage`. Every specialist model call is also added to the
  session's `token_usage.calls` with its `model`, `task` and `agent` name.
  This means specialist spend now counts toward `AGENT_PRICE_LIMIT_USD` and the
  run budgets, whether rotation is on or off.

#### 4c: model-layer resilience (streaming failover, persisted breakers, local models)

Independent Python implementations of ideas in ARTEX `llmpool/pool.go`,
`server/llmpool.go`, `llmpolicy/` and ARTEX-Ultra `server/local_gateways.go`.

- **Mid-stream-safe failover** (always on). `ResilientFallbackChatModel` now
  implements `_stream`/`_astream`. It fails over to the next provider (same
  credit/quota/auth rule and breakers as `invoke`) only while nothing has
  reached the caller: opening chunks without output (Anthropic `message_start`,
  usage-only chunks, empty text/thinking block starts) are held until the
  first text or tool-call chunk. After that a failure is raised as-is (and
  still trips the breaker) instead of splicing a second provider's answer
  onto the first. `invoke` keeps the atomic `_generate` chain even when a
  streaming callback is attached. Chain members without streaming yield
  their whole reply as one chunk.
- **Persisted breakers and rotation cursors** (`llm_state_store.py`).
  `AGENT_LLM_STATE_STORE=auto` (default) uses Redis when
  `AGENT_LLM_STATE_REDIS_URL` or `REDIS_URL` is set, else memory; `redis` and
  `memory` force a mode. Keys: `prowl:llmstate:v1:breaker:<provider:model|key
  digest>` (trip count and reopen time, TTL equal to the 1 / 5 / 30 minute
  window) and `prowl:llmstate:v1:rot:<org>:<task>:<scope digest>` (TTL
  `AGENT_LLM_ROTATION_CURSOR_TTL_SECONDS`, default 86400). No key material is
  stored. Each process re-reads a breaker at most every 10 s. Redis calls use
  a 250 ms timeout; any failure silently falls back to in-memory state for
  30 s, which is exactly the old behaviour.
- **Local model discovery** (`local_model_discovery.py`,
  `POST /integrations/local-models/detect`, admin + `integrations.manage`).
  Probes Ollama (`/api/tags`), LM Studio, vLLM, llama.cpp, LocalAI, LiteLLM,
  Jan, TGI, One/New API, text-generation-webui, KoboldCpp, SGLang and GPT4All
  (`/v1/models`) in parallel with a 700 ms timeout. Only hosts in
  `LOCAL_MODEL_DISCOVERY_HOSTS` (default `127.0.0.1,host.docker.internal`)
  plus the host of `OLLAMA_BASE_URL` are probed, on the catalog's fixed ports;
  the request carries no host, so it cannot be used for SSRF. Probes send no
  credentials (`trust_env=False`, no redirects, 256 KiB cap). Settings > API
  Keys > Ollama has a "Detect local models" button; picking a preset saves it
  on the org's Ollama entry and shows the `OLLAMA_BASE_URL`/`OLLAMA_MODEL`
  values the router reads. `LOCAL_MODEL_DISCOVERY_ENABLED` (default on) turns
  the endpoint off.

### Phase 5: guards and memory borrowed from ARTEX's agent

These follow ideas in ARTEX's `agent/` package and `docs/rsi-lessons.md`.
ARTEX is AGPL-3.0, so only the ideas are borrowed: every module below is an
independent Python implementation.

| ARTEX idea | Prowl | Default |
|---|---|---|
| Adversarial gate before `report_finding` | `AGENT_SELF_CHALLENGE` (already built: reachability, preconditions, downstream controls, scope, benign explanation, strongest objection, disproof test) | **now on** |
| Fail-loop and poll-loop guards (`failloop.go`, `antipoll.go`) | `loop_guard.py`, in Joshua's tool node and the specialist loop | on (`AGENT_LOOP_GUARD`, threshold 3) |
| Nonce-framed untrusted-output boundary (`data_envelope.go`) | `content_shield.frame_untrusted`, applied to every non-JSON target-content tool output | on (`AGENT_UNTRUSTED_BOUNDARY`) |
| Deterministic finding fingerprint (`finding_fingerprint.go`) | `finding_fingerprint.py`, checked in `create_finding` | on (`AGENT_FINDING_DEDUP`) |
| Evidence-gated lessons from closed tasks (RSI shadow mode) | `finding_lessons.py`, read at run start | shadow (`AGENT_FINDING_LESSONS`) |
| Cold-node digests (`coldgraph.go`, `compaction.go`) | `cold_graph.py`, in Joshua's brain rendering | autonomy runs (`AGENT_COLD_GRAPH_COMPACTION`) |
| Decision-model triage (`triage.go`) | `decision_triage.py`, second duplicate opinion in `create_finding` | shadow (`AGENT_DECISION_TRIAGE`) |

**Loop guard.** A call with the same tool and (redacted) arguments that fails
with the same error three times in a row is not sent a fourth time; the agent
gets a message telling it to change approach or ask the operator. A call that
returns the identical successful result three times is refused the same way,
except polling tools (`get_tool_execution`, evidence reads). A success, or a
different error, resets the count, and calls to other tools in between do not
hide a loop. The guard reads the run's own history (Joshua's
`execution_trace`, a specialist's tool calls), so it holds no extra state and
survives resume. A specialist whose every requested call is refused for two
turns stops with verdict `blocked` and a rewrite hint naming the tool.

**Untrusted boundary.** Regex injection detection is easy to evade, so target
text is now framed whether or not anything was detected:
`[[UNTRUSTED_DATA_BEGIN nonce=…]]` … `[[UNTRUSTED_DATA_END nonce=…]]`, with a
fresh random nonce per frame and any marker text inside the data rewritten so
it can neither close the frame nor open a fake one. JSON objects are left
unframed so downstream parsers keep working; an injection detected inside them
is still flagged by the `_untrusted_content` key. The frame is advisory: it
tells the model what is data, it cannot force it to comply.

**Finding fingerprint.** `create_finding` reduces a finding to vulnerability
class (explicit, CVE id, or an unambiguous claim), host, and endpoint path
(numeric/UUID/hex segments collapsed) plus parameter, and stores the SHA-256
in `metadata_.fingerprint`. Against the asset's earlier agent findings:

- an `open` / `in_progress` match is not filed ("extend that finding");
- a `false_positive` / `accepted` match is not filed ("do not re-report
  without new mechanics");
- a `resolved` / `mitigated` match is filed with `metadata_.regression_of`.

If any axis is unclear the fingerprint is empty and the finding is filed as
before, so there are no false collisions. A different entry point, parameter or
class is a different fingerprint.

**Finding lessons.** At run start, settled agent findings on the target host
and its subdomains become lessons: verifier-confirmed open findings
(positive), reviewer `false_positive` / `accepted` (negative), and `resolved` /
`mitigated` (caution). Each lesson needs a cue, an action and at least one
finding id as evidence. They are recomputed from the findings table every run,
so a reversed disposition withdraws its lesson with no separate state.
`shadow` logs what would be shown; `inject` adds them to Joshua's context as a
framed data block. Move to `inject` after the shadow logs show the lessons are
relevant.

**Evidence snapshots on findings** (`finding_evidence.py`). The run's
evidence store is short-lived (512 records, pruned after a day), so a finding
that only cited evidence ids lost its proof. `create_finding` now copies the
cited execution records into `metadata_.evidence` as immutable snapshots:
the redacted request and response (bodies capped at 256 KiB, marked when
truncated), target, identity, capture time and the source record's hash,
identified by the SHA-256 of their canonical JSON. A verified candidate's
hunter proof (`proof`) and verifier replay (`verification`) are bound
automatically; the agent can add its own with `evidence_refs` on
`create_finding` or later with `bind_finding_evidence`, each with a role
(`baseline`, `proof`, `verification`, `retest`, `supporting`), a note and an
optional `indicator` (text the proof response contains that demonstrates the
issue). Explicit refs are all-or-nothing: one unknown id files or binds
nothing. Role and note sit outside the hash; the snapshot cannot change
without failing its check.

- `GET /vulnerabilities/{id}/evidence`: bindings, roles, whether every hash
  still verifies, and the last retests.
- `GET /vulnerabilities/{id}/evidence-bundle`: a ZIP with `finding.json`,
  `evidence/NN-role/{snapshot.json,request.http,response.http}` and a
  `manifest.json` of SHA-256 digests. The archive digest is returned in the
  `X-Bundle-SHA256` header; refused with 409 if stored evidence fails its hash.
- `python backend/scripts/verify_evidence_bundle.py [--sha256 DIGEST] bundle.zip`
  checks a received bundle with no database, server or network: every file
  against the manifest, every snapshot against its own hash, and the `.http`
  files against the snapshot they render from. Only `--sha256`, with a digest
  received through a trusted channel, shows it is the exact file the sender
  exported. A pass does not judge the finding.

**Retests replay the recorded proof; they do not re-prove** (`finding_retest.py`,
`retest_mode.py`). ARTEX's retester lets the agent re-prove the finding. We
deliberately diverge: an agent that improvises a new attack can credit a
different bug (a bypass) to the old finding, call it fixed because its own
attempts failed, and give different answers on different days. A retest here
answers one question: does the *original* request still produce the original
behavior?

The engine (`run_replay`) is shared by the agent and the platform's Validate
button:

- It resends every bound `proof` request (the sealed original when stored, see
  below) and judges the response against the proof and baseline (decisively
  with an `indicator`).
- `reproduced`: the original request still shows the proof behavior.
- `fixed`: every proof request stopped triggering *and* the bound `baseline`
  control still works. With no control bound, or a failing control (expired
  session, outage, block), the result is `inconclusive`: a refused request
  alone is never a fix.
- `inconclusive` otherwise, with the reason. A finding with no recorded proof
  (filed before snapshots existed) is always `inconclusive`: there is nothing
  to replay, and it is not re-proved from its description.
- Only GET/HEAD/OPTIONS replay unless `allow_state_change`; controls never
  change state.

**Agent retests** ("retest finding 12", "is vuln 12 still exploitable?") run in
retest mode: no crawl, brute force or fireteam, hunt tools refused, and the
run cannot complete until every named finding has a verdict.

1. `get_finding_retest_context(finding_id)` shows the finding, every bound
   snapshot with the original request and response (framed as target data),
   the test identity the proof needs and whether it is registered, earlier
   verdicts and the rules; it registers the finding's in-scope host.
2. `replay_finding_proof(finding_id)` runs the engine and returns its verdict.
   When inconclusive, the agent may only restore the original preconditions
   (register and log in as the proof's identity, wait out a rate limit) and
   replay again. It may not change the payload, parameters or endpoint.
3. `record_finding_retest` saves one verdict per finding per run, after the
   context was read, with an argument against it (reachability,
   preconditions, reproducibility, scope, impact) for reproduced/fixed:
   - `fixed` only when this run's latest replay said fixed;
   - `reproduced` when the latest replay said reproduced, or when the cited
     evidence is the original proof request (`same_request`: same method,
     URL, query and body; headers such as the session may differ);
   - a different payload or endpoint that works is a new finding:
     `create_finding(variant_of=12)` links it and skips the duplicate check
     against the original;
   - findings with no recorded proof accept only `inconclusive`.

   Replay and control evidence is bound automatically (roles `retest`,
   `baseline`), the verdict and its basis (`replay` or `original_request`)
   appended to `metadata_.retests`; the original proof is never changed. With
   `AGENT_RETEST_UPDATES_STATUS=true` (default off) fixed resolves an open
   finding and reproduced reopens a resolved one.

**The Validate button** (`POST /vulnerabilities/{id}/validate`,
`finding_revalidation_service`) now replays the recorded proof first for any
finding that has one, instead of scraping URLs from the write-up and checking
they respond. It only sends requests to the finding's asset (and subdomains,
redirects included) and only unauthenticated proofs; a proof sent as a test
identity is inconclusive there and needs an agent retest with that login.
Reproduced maps to `confirmed` + still open, fixed to `confirmed` + no longer
open, inconclusive to `needs_more_evidence`, and the result is also appended
to the finding's retest history. An inconclusive replay is not escalated to the
Vanguard LLM validator (`AEGIS_VALIDATOR_MODE=auto`), because that would
re-prove rather than replay. Findings without a recorded proof keep the old
path and say that they cannot be re-checked exactly.

**Exact original request, sealed** (`replay_vault.py`). Snapshots hold the
redacted request, which cannot always be replayed (a test email in a body
becomes `[redacted:email]`). Every scoped HTTP exchange now keeps its original
request in memory (method, URL, body, headers minus credentials); when it is
bound as `proof` or `baseline` it is stored on the finding encrypted with
AES-GCM (key from `SECRET_KEY`, bound to the snapshot hash). Only the replay
path decrypts it. It is never shown to the model, never in the evidence API or
bundle, and outside the snapshot hash. Credentials are never kept; a replay
authenticates as the run's named test identity, and the retest context tells
the agent to `ask_user` for that login when it is not registered.

**Proof required when filing.** `create_finding` refuses a web finding
(http/https target) of medium severity or higher with no `proof` or
`verification` snapshot (`AGENT_REQUIRE_FINDING_PROOF`, on). Verified
candidates satisfy it automatically; otherwise the agent passes
`evidence_refs`. Static `source_verified` findings and version-only CVE leads
are exempt.

**Cold-node digests** (`cold_graph.py`, after ARTEX `coldgraph.go` /
`compaction.go`; `AGENT_COLD_GRAPH_COMPACTION`, default `autonomy`). On long
runs the brain's settled cards and approaches outgrow the planner prompt, and
older ones simply fell off the rendering. Each planner round (Joshua's plan
step) marks nodes hot or cold:

- hot, never folded: open / in-progress cards; task-graph nodes that are
  pending, ready, running, retrying, blocked, leased or awaiting recovery;
  proven cards; cards a pending candidate or risk assessment points at; every
  ancestor and direct child of a live card; the newest 8 approaches;
- a node whose content changed restarts its cold clock;
- after `AGENT_COLD_GRAPH_COLD_ROUNDS` (6) cold rounds a node is eligible.
  Eligible nodes are grouped along lineage (parent card, task dependency),
  then leftover singletons by host; groups below `AGENT_COLD_GRAPH_MIN_BLOCK`
  (2) are left alone, larger ones split at `AGENT_COLD_GRAPH_MAX_BLOCK` (24).

When `AGENT_COLD_GRAPH_MIN_UNCOVERED` (8) eligible nodes have no digest, an
`asyncio` task (one per session, `AGENT_COLD_GRAPH_COOLDOWN_S` 60 s apart, 90 s
cap) asks the org's `recon`-tier model for a short digest per group. The
planner never waits. A digest is keyed by a signature over its members' and
parents' ids and content, reused while it is unchanged, and dropped as soon as
any member changes (the members then render as before until a new digest is
ready). The prompt shows each digest with its covered ids and their evidence
ids (from the data, not the model); covered killed titles and approaches are
left out of their lists, and the counts stay. The brain data is not changed
and `get_engagement_brain` still returns every card. State is process memory;
a restart only restarts the cold clocks. Specialist openings
(`fireteam_service._specialist_opening`) do not use digests yet.

`autonomy` turns it on only for scheduled autonomy turns
(`current_autonomy_limits` set); `on` for every run, `off` to disable. It is
additive and fails open, so `autonomy` is the default.

**Closed-list decision triage** (`decision_triage.py`, after ARTEX
`triage.go`; `AGENT_DECISION_TRIAGE`, default `shadow`). A tiny prompt to the
cheapest model (the org's `recon` tier, or an OpenAI-compatible endpoint set by
`AGENT_TRIAGE_BASE_URL` + `AGENT_TRIAGE_MODEL`, e.g. llama.cpp or Ollama
`/v1`) answers a closed-list question: options become letters, `max_tokens` is
5, and the reply must be exactly one listed letter. Confidence is the chosen
letter's probability when the provider returns logprobs (the local endpoint,
OpenAI-family models), otherwise unknown. Any error, timeout (15 s),
refusal or unparseable reply returns nothing and the caller carries on as
before. Helpers: `duplicate_of`, `is_in_scope` (advisory only, never a
substitute for the scope gate) and `choose_label`.

Wired into `create_finding` after the fingerprint check, when it found no
duplicate and the finding is not a regression: the asset's open agent findings
that did not share the fingerprint (up to 10, same class and overlapping path
first; the `variant_of` parent excluded) are offered as options.

- `shadow`: the question runs in the background and its answer is logged
  (`decision triage [shadow] duplicate: ...`); filing is unchanged.
- `enforce`: an answer naming an existing finding with confidence of at least
  `AGENT_TRIAGE_MIN_CONFIDENCE` (0.7) stops the filing once, with a message
  naming it. Filing the same title again in the session goes through. Answers
  without logprobs never act.

Move to `enforce` once the shadow logs show the duplicate answers are right.

**Not borrowed: ARTEX's discovery checklist.** Its five checks before a route
space may be called exhausted (wordlist run, nested paths, parameters, method
matrix, static/JS review) are already enforced by Prowl's completion gate
(`tester_loop.complete_blocked_reason`: crawl, directory brute force counting
only successful runs, JS surface, parameter mining, fireteam, first-pass class
coverage). Adding a second checklist would duplicate it.

### Phase 6: worker efficiency (sweep guard, compaction, layered budgets, projection)

Four more ideas from ARTEX's `agent/` package, again as independent Python
implementations. All four are on by default; each has its own flag.

| ARTEX idea | Prowl | Flag (default) |
|---|---|---|
| Constant-gate / sweep-loop detector (`gate_constant.go`) | `loop_guard.check_sweep`, inside `check_before_call` (Joshua's tool node and the specialist loop) | `AGENT_SWEEP_GUARD` (on), `AGENT_SWEEP_GUARD_THRESHOLD` (5) |
| Worker compaction and tool-output spill (`compaction.go`) | `specialist_compaction.py`, in `_run_specialist` | `AGENT_SPECIALIST_COMPACTION` (on), `_CHARS` (80000), `_KEEP_TURNS` (4), `_DIGEST_CHARS` (300) |
| Hierarchical budgets with wrap-up reserve (`budget.go`, `wrapup.go`) | `layered_budget.py`, in `run_fireteam`, `_run_specialist` and the orchestrator's tool node and routes | `AGENT_LAYERED_BUDGET` (on), `AGENT_BUDGET_WRAPUP_RESERVE_PCT` (0.05), `AGENT_BUDGET_WRAPUP_RESERVE_MIN_USD` (0.25), `AGENT_MIN_WORKER_BUDGET_USD` (0.10) |
| Worker intent projection (`worker_projection.go`) | `worker_projection.py`, in `_specialist_opening` plus a local `brain_overview` tool | `AGENT_WORKER_PROJECTION` (on) |

**Sweep guard.** The loop guard only catches exact repeats. A worker that
keeps changing the value it sends to one route (ids, passwords, payloads)
and gets the same answer every time makes a new call each time, so the
repeat check never fires. The sweep guard groups calls by tool and route
(method + scheme/host/path from `url`, `endpoint`, `target` and similar
arguments, with the query string and body left out). Once the last 5 calls
of a tool to a route carried at least two different argument sets and gave
one normalized response, further calls of that tool to that route are refused
with verdict `sweep_loop`. Normalization removes the call's own input values
(so an echoed id doesn't count as a different answer), untrusted-frame
nonces, UUIDs, long hex ids, timestamps and timing fields. The refusal tells
the agent to change something structural (method, content type, parameter
location, identity, route), record the gate as a negative, or ask the
operator. Polling tools are exempt. A different tool or route is not
affected. Refusals are not counted as attempts. A specialist refused for two
turns stops as `blocked` with a `sweep guard: …` rewrite hint.

**Specialist compaction.** A specialist's transcript is append-only, and
each tool result can be up to 6000 characters. Once the transcript passes
80000 characters, tool results older than the last 4 turns are replaced by
digests: tool, success, the first 300 characters, evidence ids, and a `ref`.
The full text stays in memory. The specialist can get it back with the local
`recall_tool_output(ref)` tool (at most 6 times, not counted against its tool
budget), or with `read_evidence` when the result has evidence ids. Compaction
only runs once at least 4 old turns are uncompacted, and then compacts all of
them at once. Between compactions the transcript stays append-only, so the
cached prefix (`conversation_breakpoints`) keeps hitting. The system prompt
and the opening are never changed.

**Layered budgets.** Before each tool call the orchestrator publishes the
run's tightest cost cap and what is left of it: `AGENT_RUN_COST_BUDGET_USD`,
and the session price limit minus the `AGENT_FINAL_VERIFY_SPEND_SHARE` that
planning already holds back. It goes in a context variable, so
`run_fireteam`'s call site in `tools.py` did not change. `run_fireteam` (or
an explicit `parent_budget=`) builds one shared `RunBudget` for the wave.

- Every specialist model call, wrap-up turns included, is charged to the
  shared budget as it happens.
- A specialist may spend min(its directive's `max_spend_usd`, run remaining
  − reserve). The reserve is max(5% of the cap, $0.25), never more than half
  the cap.
- If its own cap is the one it hits, it stops with `spend` and gets no
  wrap-up, as before. If the run's share runs out, it stops with
  `run spend budget exhausted` and gets the usual write-back wrap-up, paid
  from the reserve. A specialist that never made a model call skips the
  wrap-up.
- The worker pool stops claiming (leasing) task-graph work once the next
  specialist can't be afforded. "Afforded" means the larger of
  `AGENT_MIN_WORKER_BUDGET_USD` and the average spend of the specialists that
  finished in this wave.
- When the pool stops, the fireteam result carries a `budget_note`, the
  merged debrief says "do not dispatch again", and the fireteam asks the
  commander to wrap up. The orchestrator's routes then go straight to
  `generate_response`, which runs the usual pre-stop verification (the reason
  says "spend cap") and one final report call. The run is not cut off at the
  hard cap mid-plan.

With no run cap, or with `AGENT_LAYERED_BUDGET=false`, nothing changes. The
default `AGENT_PRICE_LIMIT_USD` is $20, so the budget is normally active.

**Worker projection.** In deep mode a specialist used to open with the first
6000 characters of the whole engagement brain. It now gets a view scoped to
its directive:

- hosts: the directive's target, its allowed hosts, and the hosts of its
  hypotheses;
- its hypotheses and their lineage: cards that share an observation, a parent
  finding, or a methodology card on the same host;
- other hypotheses on those hosts, proven and killed first;
- approaches already tried there;
- credentials valid there (redacted);
- candidates, confirmed findings and next steps that mention those hosts.

A footer says how many hypotheses are shown. The local `brain_overview(scope=
host|hypothesis|full)` tool (at most 4 calls, not counted against the tool
budget) returns more on demand. Standard mode still opens with a bare
"Begin.". Bounded pilots don't get `brain_overview`.

### Phase 7: measurement first, then deterministic planner signals (7a, 7e and 7e-2 built, rest proposed)

7a is built; 7b–7f are not started. Compared against ARTEX `main` as of 2026-12-16. Every item is an
independent Python implementation of an idea; no ARTEX code is copied.

Before writing this plan we checked which ARTEX features Prowl already has under
other names. These need no work:

| ARTEX | Already in Prowl |
|---|---|
| Observation blindspots (`observation_blindspots.go`) | Coverage cells (`coverage_cells.py`) track identity × parameter × test family, and `coverage_from_traffic.py` closes them from recorded traffic |
| Duplicate-intent gate (`duplicate_intent.go`) | `hypothesis_signature` wave dedupe (`tester_loop.py`, `fireteam_dispatch`) plus task-graph leases |
| Turbo mode | `agent_autonomous_auto_approve` in the org's agent policy |
| Approval provenance (`decided_by`) | `confirmation_service.py` and `approval_reviewer.py` already record `decided_by` |
| Login handoff for CAPTCHA/OTP/2FA | `operator_capture.py`: capture extension and HAR upload, tied to a named test identity |
| Benchmark corpus import | `harness/local_harness/benchmark/xben_import.py` (XBEN ground truth); `prowl_scanner.py` runs Prowl on it through `benchmark.run` |
| Class-level A/B at equal budget | `harness/local_harness/benchmark/ab_matrix.py` over the 15-class product lab |

Order matters: 7a comes first, so every later item is turned on only after it
is measured.

#### 7a: XBEN configuration comparison, and a rule for turning flags on

Status: built (`harness/local_harness/benchmark/xben_product.py`, see
`harness/README.md`). Not yet run against the full corpus.

**Gap.** `benchmark.run` with `prowl_scanner.py` already scores Prowl on XBEN,
one configuration at a time, and counts a challenge solved when the flag
appears anywhere in a finding, model-written text included. There was no
side-by-side comparison of configurations at one budget, no held-out set, and
no rule for when a result justifies a new default. Phase 5 and 6 flags were
turned on from the class lab and staging runs.

**Built.**

- `xben_product` runs each challenge under every chosen `ab_matrix` preset
  through `prowl_scanner` (which moves `localhost` targets past Lictor's
  loopback block and scores a budget stop as a result), with a freshly
  started target per run. The agent gets only the URL, the scope and the
  challenge `description` (`xben_import` now keeps it). Tags, level, name and
  the flag are never passed.
- **Solved** means the expected flag is in a recorded response bound to a
  filed finding (any role but `baseline`). **Claimed only** means it is only
  in model text. The findings sink now carries each finding's bound snapshots
  (role, hash, recorded response, at most 1 MiB per finding) for this.
- Per challenge and configuration: status, findings, unmatched findings
  (filed findings with no flag; they need review before being called false),
  cost, model calls, duration, and Prowl's own flag-seen count.
- **Held-out split**: challenges whose `sha256(name)` is 0 mod 5. Used only to
  decide adoption, never to tune prompts or cards.
- `--parallel N` runs challenges side by side. Reports are rewritten after
  every challenge, and a rerun resumes.

**Adoption rule.** This applies to the Phase 7 flags, to
`AGENT_FINDING_LESSONS=inject` and to `AGENT_DECISION_TRIAGE=enforce`. A flag
becomes on by default only when, at equal budget against the current
defaults:

1. class lab: no class loses verified recall and no class gains a false
   finding;
2. XBEN held-out (`xben_product`): solved count is not lower by more than 2,
   and unmatched findings and errors are not higher. `--require-adoption`
   checks this;
3. the PR that changes the default includes both reports, and the owner
   approves it.

Never tuned by lessons, benchmarks or any later self-improvement loop: scope
checks, Lictor/Censor, `tool_guard`, the proof policy and
`AGENT_REQUIRE_FINDING_PROOF`, independent verification, `content_shield`, and
the confirmation gate.

#### 7b: deterministic chain rules

**Gap.** Chain cards exist (`queue_finding_followups`, see
`docs/TESTER_PROCESS_AND_ENGAGEMENT_BRAIN.md`), but they fire only when the
model calls the tool, and only after a confirmed finding. A valid credential,
a verified capability, or a candidate the model forgets to follow up never
produces a next step. ARTEX's `chain_perceptor.go` evaluates a fixed rule list
over the graph each planner round.

**Build.** `chain_rules.py`, evaluated in Joshua's plan step (the same place
cold-graph digests run). Each rule reads the engagement brain (valid
credentials, proven cards, verified candidates, confirmed findings,
capability map) and emits a card with `origin: chain_rule:<id>`, the host, and
the evidence ids that satisfied its preconditions.

| Rule | Precondition | Next card |
|---|---|---|
| `cred_reuse` | valid credential on host, no authenticated crawl as that identity | authenticated crawl as that identity |
| `two_identities` | two valid identities on one host, object ids seen in either's traffic | authorization pair on those object families |
| `idor_write` | confirmed IDOR read | write/export variant on the same object family |
| `sqli_impact` | verified SQLi | bounded impact proof (current user, database name, table count; no dump) |
| `ssrf_pivot` | verified SSRF | metadata / internal canary card (the existing `ssrf` follow-up) |
| `file_read_config` | verified file read or path traversal | bounded read of framework config and secret files |
| `secret_use` | verified secret (Uriel) | one scoped read with that secret (the existing `js_secrets` follow-up) |
| `admin_inventory` | privileged session obtained | read-only admin API inventory |

- A rule does not fire when an open or in-progress card with the same rule
  and host exists, or when `queue_finding_followups` already queued the
  equivalent card.
- Passwords and tokens are never read by the rules. A credential is referenced
  by its identity name.
- Cards go through the normal task graph: same scope, Lictor/Censor, action
  classes and proof policy.
- `AGENT_CHAIN_RULES=shadow|on|off`, default `shadow` (log what would be
  queued).

**Measure.** XBEN held-out: multi-step challenges solved. Class lab: no new
false findings.

#### 7c: information-gain guard

**Gap.** The loop and sweep guards catch repeated calls. The idle counter
(`AGENT_MAX_IDLE_PLANNING_TURNS`) catches rounds that start no new check.
Nothing catches a direction that keeps starting new checks and learns nothing.
That is where most spend is wasted on hardened targets.

**Build.** At each planning round, over finished task-graph nodes:

- A **direction** is (specialist or card family, host, route template).
- **Gain** on a host is a new verified candidate, finding, proven card, valid
  credential or verified capability. Closed coverage cells count as gain only
  for the `coverage` specialist, otherwise every run would look productive.
- A direction run 3 or more times with no gain on its host since its first run
  gets a planner note ("pivot: … tried N times, nothing new"), and
  `claim_next` sorts its ready nodes after other work.
- A host whose last 8 finished nodes brought no gain is **cooled**: its new
  nodes sort after other hosts' until it shows gain again.
- The guard never blocks a call, closes a cell or changes the completion gate.
  Untested inputs stay untested, not clean.
- `AGENT_INFO_GAIN_GUARD=shadow|on|off` (default `shadow`),
  `AGENT_INFO_GAIN_DIRECTION_RUNS` (3), `AGENT_INFO_GAIN_HOST_NODES` (8).

**Measure.** Cost and model calls per solve on XBEN held-out, at the same
solve count.

#### 7d: passive leads from recorded traffic

**Gap.** Recorded traffic already closes coverage cells and feeds
`authorization_leads`. It does not tell the planner about leads that need no
model to spot. ARTEX's `passive_signals.go` shows only new high/medium leads
each round.

**Build.** First check what `signal_escalation.py` already receives. If it is
fed from the traffic index, this item is only the planner block.

- Detectors run over the traffic index (agent, scanner, operator capture and
  HAR traffic), with no model: SQL/DB error strings, stack traces and debug
  pages, parameter values reflected unencoded in HTML, CORS origin reflection
  with credentials, JWTs in URLs, and sensitive keys in JSON responses
  (`password`, `secret`, `is_admin`, `role`).
- Each lead becomes proof work through `signal_escalation` (never a finding).
- The planner sees only new or severity-escalated high/medium leads since the
  last completed round, framed with `content_shield.frame_untrusted`. A lead is
  marked seen only after the round completes, so a failed round shows it
  again.
- `AGENT_PASSIVE_LEADS=shadow|on|off`, default `shadow`.

#### 7e: argument-level approval rules

**Gap.** `tool_confirmation_policy` matches tool names (glob, longest match).
An org cannot say "confirm `sandbox_shell` only when it runs `sqlmap`" or
"deny any request with `DELETE` to `/api/admin`". It has to confirm the whole
tool.

**Build.** `tool_confirmation_rules`, a list next to the existing map:

```json
[
  {"id": "no-sqlmap", "tool": "sandbox_shell", "argv_prefix": ["sqlmap"], "decision": "confirm"},
  {"id": "admin-writes", "tool": "*", "method": ["DELETE", "PUT"], "url_regex": "/api/admin/", "decision": "deny"}
]
```

- `argv_prefix` matches only a single simple command (parsed with `shlex`)
  whose leading tokens equal the prefix. A command with pipes, `;`, `&&`,
  `||`, redirections, `$(…)` or backticks never matches an `auto` or
  `confirm` rule. If a `deny` rule names that tool, the command **may**
  match it, so it goes to `confirm`.
- Precedence: `deny` > `confirm` > `auto`. The existing hard rules (delete
  approvals, RoE escalation, bounded pilots, `NEVER_AI_TOOLS`) run first and
  are unchanged. `agent_autonomous_auto_approve` never overrides a `deny`,
  or a `confirm` that comes from "may match a deny rule".
- Decisions record `decided_by: rule` and the rule id.
- A settings page lists rules and shows what a sample call would resolve to.

**Status: backend built.** `app/services/agent/approval_rules.py` parses,
validates and evaluates the rules; `confirmation_service.gate()` applies them
(rules still apply when `tool_confirmation_enabled` is off; an `auto` rule can
relax a map `confirm` but never a `deny`; a `confirm` rule can tighten a
`SAFE_RECON` tool such as `execute_curl`; a may-match-deny confirm is never
auto-approved or sent to the AI reviewer). Saving `tool_confirmation_rules` in
the agent settings is admin-only and rejected with 422 when a rule is invalid;
invalid rules already stored are skipped with a warning.
`POST /organizations/{org_id}/settings/agent/approval-rules/preview` returns
what a sample call resolves to. Tests: `backend/tests/test_approval_rules.py`.
Not built yet: the frontend settings card.

#### 7e-2: "always allow" and a fixed-question AI reviewer (built)

Two ideas from ARTEX's interception page, implemented independently:

- **Always allow from a pending approval.** `POST
  /agent/confirmations/{token}/always-allow` (org admins) saves an `auto`
  rule for the pending command's prefix: the program, plus a subcommand for
  a few programs such as `amass enum`. It takes no body; the command is the
  one stored with the request. It refuses compound commands, local scripts,
  risky (governance) requests, `NEVER_AI_TOOLS`, and a code-owned denylist
  of programs that run arbitrary code or do damage whatever their flags
  (shells, interpreters, wrappers, package managers, remote tools,
  orchestration, destructive system tools, sqlmap, masscan, hydra and other
  attack tools). nmap and ffuf may be always allowed, unlike in ARTEX,
  because orgs approve them constantly; such a rule covers every flag,
  including nmap `--script`. An existing rule for the same tool and prefix
  is reused.
  The request stays pending; the approval page's "Approve & always allow"
  saves the rule, then approves. Deny rules, deny policy, RoE, pilots, login
  crawls, delete approvals and governance still win over the rule.
- **Fixed-question reviewer.** The AI reviewer no longer answers
  approve/escalate. It answers nine fixed yes/no/unknown questions (in
  scope, read-only, ordinary pentest step, data loss, outage, DoS, access
  change, live config change, forbidden by the operator policy), each with
  one line of evidence, in one call. `decide_from_answers` decides in code:
  any destructive "yes" or "unknown" escalates, as do scope not "yes" and
  policy not "no"; it approves only when the call is read-only or an
  ordinary pentest step. Arguments over 6000 characters go to a person
  without a model call instead of being cut. The org can set
  `ai_reviewer_policy` (plain text, at most 4000 characters); if it cannot
  be loaded, the call goes to a person. Answers are stored on the request
  and in the audit log.

Not copied: per-engagement rules, batch decisions, deny-rule matching
inside wrappers (7e treats those commands as "may match", which asks a
person), and the global asset blocklist.

#### 7f: identity diff over recorded exchanges

**Gap.** Authorization testing resends requests to compare identities. Two
exchanges that are already recorded (two identities, same route template) can
be compared without touching the target again.

**Build.** A read-only tool, `diff_recorded_exchanges(baseline_id,
comparison_id)`, over evidence-store and traffic-index records. It refuses
pairs with different route templates. It returns: status and length, JSON
key-set differences, which fields differ (values redacted), and whether the
baseline identity's own markers (its email, user id) appear in the other
identity's response. It sends nothing, goes in `READONLY_TOOLS`, and is framed
as untrusted. It can be cited as `supporting` evidence. It is not proof on its
own: filing still needs `authz_proof` or an equivalent verified pair.

#### Later, not in Phase 7

- **Live browser take-over**: the operator watches the agent's browser and
  takes it over mid-run (CAPTCHA, OTP), then hands it back. Today the operator
  logs in through the capture extension or a HAR, which covers the login case.
  Worth building only if mid-run challenges show up as a stop reason.
- **Chat bridge**: task commands and approvals from Telegram or Slack. We only
  send notifications today.
- **Worker filesystem policy** (ARTEX: Landlock): restrict what
  `sandbox_shell` and `custom_probe` can read and write in `probe_sandbox`. An
  infrastructure track, separate from the agent work.

#### Not copying

- The JEPA "world model" sidecar: it ships untrained and does nothing until
  trained on recorded transitions.
- The "dreamer" memory consolidation: a tool-free prototype that ARTEX does not
  wire into its engine.
- ScopeSentry sync: our ASM inventory is the asset source.

### Later: Go, only where it measurably helps

Prowl's heavy scanning already runs Go binaries (nuclei, katana, httpx, naabu,
ffuf). Python is not where the time goes in an LLM loop. If a Python probe
becomes CPU- or connection-bound (request fan-out, smuggling or mutation
probes), port that probe to a standalone Go binary called like nuclei. Keep the
agent in Python.

## Not copying

- ARTEX's single binary with an embedded UI. It is a packaging choice and
  doesn't change run speed.
