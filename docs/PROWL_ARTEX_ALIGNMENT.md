# Aligning Prowl with ARTEX's planner/worker model

Status: phases 1–6 are merged; phase 7 (assessment discipline) is shipped (7a–7e). Their new behavior is off in
the code defaults, except judahsecurity/judahsecurity#219's cheaper analysis model and trimmed
planner tool docs, which are on. `docker-compose.yml` turns the worker pool,
early attack wave, provider rotation, `balanced` egress profile and the
Postgres checkpointer on for deployments; set them back in the environment to
roll back. Governance and decision triage stay in `shadow`. All five gaps are
closed. Tracking issue:
judahsecurity/judahsecurity#226.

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

### Phase 7: assessment discipline (how ARTEX runs a test) — proposed

Phases 1–6 copied the *loop machinery*. Reviewed against ARTEX `main` at
`9c5069c` (2026-12-17, v0.7.2+), what remains is how its planner and workers
*reason* during a test: what the planner may do itself, how negatives are
scoped, and which leads come from code instead of the model. Sources are the
prompt bodies in `agent/planner.go` (`plannerDefaultTmpl`) and
`agent/worker.go` (`workerDefaultTmpl`), plus the modules named below. Ideas
only (AGPL-3.0).

Already matched, so not repeated here: per-node `stop_reason`
(`done | exhausted | blocked`) with `progress` carried into the retry
(`penetration_task_graph.py`), worker projection instead of trace reading
(Phase 6), the completion gate instead of ARTEX's discovery checklist
(Phase 5), and the XBEN/class-lab benchmarks (`harness/local_harness/benchmark/`).

#### 7a. The commander plans; it does not probe (highest efficiency gain)

| ARTEX | Prowl today | Change |
|---|---|---|
| Planner may make at most 3 read-only probes, and only while the graph has no facts. After that every probe is written as an intent. | `REACT_SYSTEM_PROMPT` step 2 tells Joshua to run `execute_httpx`, `execute_dnsx`, `execute_wafw00f` and `execute_wappalyzer` itself, one tool per iteration, although `assessment_kickoff` already runs `httpx_tech`, `waf_probe` and `whatweb` in parallel. | Gate the commander's own recon tools in `tool_selector.py`: refuse a tool+host that a kickoff stream already produced, and refuse direct probes once the brain has hypotheses (dispatch them instead). Remove step 2 and the duplicate "Workflow for a web application target" list from the prompt. |
| One wake dispatches 0–4 intents in **one** `add_intent` batch. Zero is allowed with a stated reason: "already covered" or "waiting on running work". | One decision is one tool call. Every iteration is a full commander call, even when nothing changed. | Let a decision carry a batch: `fireteam_dispatch` already takes a list. Have the prompt require a reason for a zero-dispatch round and skip the model call when the brain signature has not changed since the last round (Joshua's equivalent of ARTEX quiet mode, which today exists only for scheduled autonomy). |
| Fixed 9 KB planner body, then a "this round's trigger" block in the user turn: which intent finished, which finding arrived. The system prompt stays the same across rounds so the cache keeps hitting. | `REACT_SYSTEM_PROMPT` is 18 KB, plus 8 KB of `APPLICATION_ASSESSMENT_GUIDANCE`. It holds target-specific rules (`/api/auth/account/?email=`, `SaveSettings`, `*.azurecr.io`, Elasticsearch :9200) that apply to a handful of targets. | Move the target-specific rules into methodology cards or skill packs that attach only when their surface is observed (as ARTEX's `toolrag.go` and `skills/` do). Put "what changed since the last round" first in the user turn. Target: planner system prompt under 8 KB. |
| Route diversity: keep 2–3 routes with different mechanisms open, then go deep on the first route that shows evidence. | Dispatch follows card priority, so several cards for one surface can fill a wave. | In `claim_next`, give a small penalty to a node that shares host+class with a node already running, so one wave covers different mechanisms. |
| Below 25 % of the time budget, dispatch verification and exploitation only. | The layered budget stops the pool when the next worker can't be afforded, but nothing changes what gets dispatched as the deadline approaches. | Add the endgame rule to `claim_next`: under 25 % of the run's time or spend, lease only nodes that hold a candidate or a proven parent. |

**7a shipped** — `commander_probe_gate.py`, checked in Joshua's
tool node after the loop guard; forced pipeline steps and pilot runs skip it.

| Check | Flag (default) | Behavior |
|---|---|---|
| Kickoff duplicates | `AGENT_COMMANDER_RECON_DEDUP` (on) | `execute_httpx`, `execute_wafw00f`, `execute_whatweb`, `execute_wappalyzer` and `execute_subfinder` are refused when every host they name is covered by a queued, running or completed kickoff stream of the matching kind (`recon_workers.stream_for_host`). Hosts compare by hostname plus any non-default port. A failed stream, another host or port, or a list-file input runs as before. The refusal is recorded as a `skipped` action and counts as that scanner having run (`tester_loop.normalized_tools_run`), as does a drained `recon_worker:httpx_tech` / `waf_probe` / `whatweb` / `subdomain_enum` step, so the tool selector stops recommending it. |
| Commander exploit probes | `AGENT_COMMANDER_PROBE_GATE` (`shadow`; `off`, `enforce`) | With open hypothesis cards, `execute_curl`, `replay_http_request`, `mutate_captured_request`, `mutate_list`, `run_custom_probe`, sqlmap, dalfox, xsstrike, commix, ffuf, `bypass_403` and `test_credential_spray` from the commander are logged (`[commander_probe_gate shadow]`) or, in `enforce`, refused with a pointer to `fireteam_dispatch`. `compare_requests` stays with the commander. Move to `enforce` after the shadow logs show the refused calls were specialist work. |

Rounds and dispatch:

| Piece | Flag (default) | Behavior |
|---|---|---|
| Quiet mode | `AGENT_QUIET_WAIT` (on), `AGENT_QUIET_WAITS_MAX` (20) | A planning round that starts no tool while work is in flight becomes a forced wait on that work instead of another planning call: `wait_tool_execution` on a backgrounded execution that is running or unread, else `wait_recon_workers(collect=False)` on pending recon streams. Up to 60 s, never past the turn's last 30 s, not in pilot mode. The wait's result is the next round's change. (`orchestrator._quiet_wait_args`, in `_guarded_think_node`.) |
| Round delta | `AGENT_ROUND_DELTA` (on) | Each planning call's user turn opens with "Since your last round": new tool results, new hypothesis cards, card status changes, new confirmed findings and new candidates, or "Nothing changed" with the dispatch rule. Built from data by `round_delta.py`; the marks are kept in state (`planner_round_marks`). The system prompt is unchanged between rounds, so the cached prefix still hits. |
| Route diversity | always | `claim_next` sorts, within one priority, a node on the same route (its finding, else its methodology) as a running node behind one on a different route. Nodes that follow up a finding are exempt, so an evidenced route still goes deep. |
| Endgame | `AGENT_ENDGAME_FRACTION` (0.25; 0 = off) | Below that share of the run's spend (the wave's run budget, else the commander's parent budget) or of the turn's wall clock, `claim_next`, `ready_wave` and `claim_task_leases` lease only follow-through nodes: a finding's follow-ups, `chain`/`finding` cards and deeper investigation. An auto attack dispatch with none ready returns `selection_source: "endgame"` and tells the commander to verify, record coverage and report. With the default $20 price limit this starts below $5 left. |

Prompt: `REACT_SYSTEM_PROMPT` is 7.9 KB (was 18.1 KB). The guidelines were
rewritten without dropping a rule: the scheduler rule (up to 4 uncovered
directions per wave, different mechanisms first, a stated reason for
dispatching nothing, exploit probes to specialists), what the kickoff already
ran, one 8-step web loop instead of three overlapping lists, and short
sections for CVE questions, phases, unreachable hosts, bulk scans and Ask
Leo. The target-specific proof bars (Elasticsearch, unauth account lookup,
settings write, container registry) come only from their methodology cards
and hunt notes. `PROOF_GUIDANCE` and `APPLICATION_ASSESSMENT_GUIDANCE` are
unchanged.

Not done: ARTEX also skips a planning round outright when nothing changed and
no work is in flight. Here that case already ends through the idle-turn limit
(`AGENT_MAX_IDLE_PLANNING_TURNS`) or the hunt-engine handoff, so it was left
as is.

#### 7b. Scoped negatives and closed hypotheses

| ARTEX | Prowl today | Change |
|---|---|---|
| `fact_scope.go`, `observation_blindspots.go`: a negative fact carries `observation_scope` (host, path, method, actor, status, `untested_dimensions`). It rules out only that tuple. Negatives that still have untested dimensions are shown to the planner after they leave the recent window. | `engagement_brain.update_hypothesis(status="killed")` marks the card's whole `target` path `tested_clean` in surface coverage, whatever identity and method were used. One 403 as `anonymous` closes the path for every identity. | Add optional `observation_scope` to `update_hypothesis` and to `hypothesis_results` in the specialist contract. Record `tested_clean` only for that (method, identity) on the surface. Render the kills that still have `untested_dimensions` in `format_engagement_brain_for_prompt` as a "blindspots" list. |
| `hypothesis.go`: closing a hypothesis needs a `close_reason`. `add_intent` refuses a variant of a closed hypothesis unless the call gives `new_evidence` and `reopen_reason`. | A kill needs the card's own HTTP evidence ids (good). `ensure_spawned_hypotheses` and the observation seeders check only card id and whether the same specialist has an open card, so a new card on a killed direction can come back with a different id. | Require a short `close_reason` category on kill (`negative_sweep`, `waf_block`, `auth_wall`, `not_present`, `state_changed`). Make the seeders skip a card whose (host, path, class) matches a killed card unless the new observation is newer than the kill and is named as `new_evidence`. |
| Planner re-examines a weak negative (inferred, single probe, no evidence) at most once, then respects it. | No rule. | Mark kills backed by a single request as `weak`. Allow one re-test node per weak kill. |

**7b shipped** — `scoped_negatives.py`. The weak-negative re-check row was
already in place (`AGENT_RECHECK_WEAK_NEGATIVES`, `TaskNode.rechecked`), so
7b added the other two rows.

- **Scoped kills.** `update_hypothesis` (the brain function, the commander
  tool and the specialist `hypothesis_results` contract) takes
  `close_reason` (`negative_sweep`, `waf_block`, `auth_wall`, `not_present`,
  `state_changed`, `out_of_scope`; anything else is stored as `unspecified`)
  and `observation_scope` (`host`, `path` or `url`, `method`, `identity`,
  `status_code`, `untested_dimensions`). With a scope, the coverage row is
  recorded for that method with a check for that identity, test type
  (methodology or specialist) and parameter, and its reason names the
  untested dimensions. Without a scope, coverage is recorded as before.
  `Hypothesis` gained `close_reason`, `observation_scope`, `closed_at` and
  `reopen_reason`.
- **Blindspots.** Killed cards whose scope still lists untested dimensions
  are shown in the commander's brain view under "Blindspots", newest first,
  at most 8. They are advisory, as in ARTEX: they don't change coverage
  status or block completion.
- **Killed-variant guard** (`AGENT_KILLED_VARIANT_GUARD`, on).
  `sync_graph_from_brain` first closes any open card created after a kill
  with the same target (host+path), specialist, parameter and identity, and
  the same or an unset methodology, as `variant_of_killed`, so it is never
  scheduled. Exempt: cards with a parent finding, `finding`/`chain`/`manual`
  cards, reopened cards, cards older than the kill, and kills that left
  untested dimensions.
- **Reopen rule.** The `update_hypothesis` tool refuses to move a killed card
  back to `open`/`in_progress` without both `reopen_reason` and
  `new_evidence`. Both are recorded on the card.

The specialist system prompt now asks for the scope of every kill ("a 403 as
anonymous says nothing about a logged-in user").

#### 7c. Leads that come from code instead of the model

| ARTEX | Prowl today | Change |
|---|---|---|
| `passive_signals.go`: zero-LLM leads from recorded traffic for scope hosts (error excerpts, route templates, parameter names). Each round shows only **new** or more severe leads. | `traffic_index.py` and HAR ingest hold the traffic, but nothing turns it into leads unless a model reads it. | Add a deterministic pass over the traffic index: stack traces and verbose errors, debug or version headers, redirect-like and URL-like parameters, numeric or UUID ids in paths, JWTs, internal hostnames in `Location` and CSP. Emit them as `recon_observations`, which already seed methodology cards. Show the commander only the delta. |
| `capability.go` + `chain_perceptor.go`: a capability ledger (`held`, `required`, `closed`; actor can *verb* *object*, with proving ids). Rules unlock the next step of a chain when a capability or credential meets its precondition. A host that has had 8 runs with no new fact is flagged as stagnant. | Chains start only from a confirmed finding (`queue_finding_followups`). A credential found mid-hunt is stored in `brain.credentials` but does not unlock anything until the commander notices it. | Add `capabilities` to `EngagementBrain`, written by `independent_verify` and `add_credential`. Re-run the follow-up rules whenever a capability is added, not only when a finding is filed. Track facts per host and down-rank hosts with 8 runs and no new facts in `claim_next`. |

**7c first row shipped** — `passive_signals.py` (`AGENT_PASSIVE_SIGNALS`,
on). The capability ledger row shipped after it (below).

- **Where it runs.** `EvidenceStore.record` reads every `http_exchange` it
  records (and the persisted ones it reloads on resume) once, after the
  traffic index. Nothing is sent and no model is called. It never raises
  into recording.
- **Rules** (kind, severity → suggested specialist): `sql_error` (high →
  sqli), `stack_trace` (medium → server_injection), `path_disclosure` (low),
  `debug_header` (medium) and `version_header` (low) → vuln_triage,
  `redirect_param` (medium, high when a 30x `Location` echoes the value →
  ssrf), `object_id` in the path (medium → api_authz), `jwt` in a request
  or response body (medium, high for `alg: none` → auth_logic; only `alg` is
  kept, never the token), `internal_host` in `Location`, CSP or the body
  (medium → ssrf).
- **Board.** Leads are kept per session on the evidence store, keyed by kind
  + host + route template (`/orders/{id}`) + parameter, with hit counts, up
  to 5 evidence ids and at most 300 leads. Excerpts are clipped to 140
  characters.
- **Commander.** The "Since your last round" block lists high and medium
  leads that are new, or more severe, since the last round (at most 8),
  framed as untrusted data. Each lead is shown once. `list_passive_signals`
  (min_severity, host, kind, limit) returns the whole board, low leads
  included.
- **Cost.** The SQL, stack-trace and internal-host regexes only run in short
  windows around the first 3 hits of each anchor word. A 200 KB response
  costs about 3.5 ms either way. A real error that comes after 3 harmless
  hits of every one of its anchor words is missed.

Not done: leads don't create hypothesis cards on their own, and specialists
don't see them in their projection yet; the commander decides what to
dispatch.

**7c second row shipped** — `capability_ledger.py`.

- **Ledger.** `EngagementBrain.capabilities`: holder + verb + object on a
  host, `held` / `required` / `closed`, `verified`, source, the proving
  finding and evidence ids (at most 100). Verbs: `authenticate`,
  `read_other_user_data`, `write_other_user_data`, `admin_access`,
  `read_database`, `read_server_files`, `execute_code`,
  `reach_internal_network`, `forge_token`, `obtain_secret`. Shown in the
  commander's brain view.
- **Writers.** The independent verifier's `confirmed` verdict
  (`apply_verdict`) maps the candidate's class: SQL/NoSQL injection →
  `read_database`, authorization → `read_other_user_data`, traversal/XXE →
  `read_server_files`, SSRF → `reach_internal_network`, command injection
  and SSTI → `execute_code`, JWT → `forge_token`; other classes record
  nothing. `add_credential` with `valid_on` records `authenticate` (verified)
  for a login secret, or an unverified `obtain_secret` for a key or client
  secret lifted from a bundle. The commander's `record_capability` tool adds
  one by hand; it is verified only when every cited evidence id is an HTTP
  exchange from this run.
- **Chain rules** (`AGENT_CAPABILITY_CHAINS`, on). The first time a
  capability is held and verified, each rule for its verb adds one card
  (`source="chain"`, high priority, the proving finding as parent): e.g.
  `authenticate` → an authorization matrix as that identity, a read IDOR →
  write/delete reach on the same object class, file read → configuration
  secrets, SSRF → internal services (never cloud metadata), code execution
  → id/whoami/hostname only. Card text carries the same testing bounds as
  7e. A new `authenticate` also turns killed blindspot cards on that host
  whose untested dimensions name an identity into "Re-test as <identity>"
  cards (7b). Unverified capabilities unlock nothing.
- **Host stagnation** (`AGENT_HOST_STAGNATION_RUNS`, 8; 0 = off). The task
  graph keeps, per host, whether each finished specialist run produced a
  positive result (proof, spawn, lead, key finding or observed positive
  fact; kills are not gain), last 40 runs. A host whose last 8 runs all
  produced nothing goes behind other hosts in `claim_next`, whatever the
  priority (follow-through cards exempt), and the scheduler view lists it
  under "stagnant hosts" with the advice to pivot, chain from a capability
  or close.

Not done: `required` capabilities are recorded but nothing plans toward
them yet, and ARTEX's free-text chain detection over facts (its
`chain_perceptor` regexes) was not copied; chains come from capabilities.

#### 7d. Worker write-back

| ARTEX | Prowl today | Change |
|---|---|---|
| Each fact declares a source: `target_response`, `tool_output`, `third_party_intel`, `operator_input` or `inference`. A `target_response` fact can never prove a goal, because the target can plant it. | `content_shield` frames target text, but a specialist's `evidence` string is not tagged by source. | Add `source` and `confidence` (`observed` or `inferred`) to `hypothesis_results`. `independent_verify` should not treat `target_response` text alone as proof. |
| One consolidated fact per intent, delta only, with a verbatim evidence line. | `facts` exists only in the wrap-up contract. Normal summaries are a 1–3 paragraph narrative. | Make `facts` part of the normal `done` contract and drop the narrative `summary` to one sentence. This also shortens what the commander has to read. |
| Operator handoff: after the first environmental failure (missing binary, TLS interception, filtered path), stop and ask for one copy-pasteable command. No flag cycling. | `loop_guard` stops repeats after three. | Classify environmental errors in the specialist loop and stop as `blocked` after the first one, with an `ask_user` hint, instead of letting the specialist try other tools. |
| Per-host mutation leases (`lease_status`, `wait_for_lease`) so two workers never mutate one stateful host at once. | With `AGENT_WORKER_POOL` on, two specialists can run state-changing probes against one host in the same wave. `write_ledger` records writes but does not serialize them. | Add a per-host write lease in the pool. Read-only nodes still run in parallel. |

**7d shipped.**

- **Facts in every result.** The specialist `done` contract now asks for a
  one-sentence `summary` and `facts`: usually one per run, delta only, each
  with a verbatim `evidence` line, `evidence_ids`, `source` (`tool_output`,
  `target_response`, `third_party_intel`, `operator_input`, `inference`)
  and `confidence`. `normalize_facts` keeps `observed` only when the fact
  cites an evidence id that one of the run's own tool calls returned or
  named, downgrades the rest to `inferred`, and maps unknown sources to
  `inference`. The commander's debrief shows the facts, tagged
  `[confidence/source]` (and "target-supplied text" for `target_response`),
  with the narrative cut to one line; `wave_changes` carries the first 3.
  The hunt engine's `negative` and `detail` fields pass through.
- **Environmental failures** (`AGENT_STOP_ON_ENVIRONMENT_FAILURE`, on). A
  failed call whose *error* (never the target's response body) shows a
  missing tool, TLS interception, a proxy refusal, a missing key or no
  available worker stops the specialist at once as `blocked` with
  `environment_block` set. Its node goes to `blocked` instead of `retry`,
  the auto-prompter does not rewrite it, and `fireteam_dispatch` returns
  `environment_blocks` with a `next_action` to ask the operator for the fix.
- **Per-host write leases** (`host_write_lease.py`,
  `AGENT_HOST_WRITE_LEASE`, on). Inside a specialist run, the first
  state-changing request to a host (a non-GET/HEAD/OPTIONS `method` in the
  call's arguments, or a recorded exchange) takes that host's lease for the
  run. Another specialist's call that declares a state-changing method for
  that host is refused before it is sent (`host_write_lease`), without
  waiting, so nothing can deadlock. Leases are per agent run, released when
  the specialist run ends, and expire after 30 minutes. The commander and
  read-only calls are not affected.

Not done from the 7d table: `source` and `confidence` on
`hypothesis_results` (they are on facts only), and `independent_verify`
does not yet read fact sources; it already replays the proof rather than
trusting text. A write the call's arguments don't declare is only seen after
it is sent, so it takes a free lease but can't be refused.

#### 7e. Finding quality

ARTEX's worker gates that Prowl lacks:

- **Measured impact** with a denominator ("3 of 20 payloads returned
  other-tenant rows"). Add an optional `measured_impact` to `create_finding`
  next to `demonstrated_chain`.
- **Proof basis**: `executed-live`, `executed-lab` or `static-unexecuted`.
  Store it on the finding and cap severity for `static-unexecuted` the same
  way version-only CVE leads are capped.
- **Priority discipline**: user enumeration, timing oracles and permissive
  CORS are not standalone findings unless they chain into takeover, auth
  bypass or mass data exposure. Add this to `SELF_CHALLENGE_GUIDANCE`.
- **Testing bounds**: prove on your own objects first, then at most three
  non-owned objects, and record every touched id. `write_ledger` already
  records writes; add the "at most three" check to the authz proof.
- **Verdict vocabulary** from `docs/external-surface-methodology.md`:
  PROVEN, PRESUMED, UNREACHABLE, NOT FOUND. Never "not vulnerable" from
  absence of signal. "An empty sweep is a scanner failure until its output
  proves otherwise": check the scanner's completion trailer before a
  negative counts toward the completion gate.

**7e shipped.**

- **Proof basis** was already there as `verification_level`:
  `exploit_verified` (set only by the independent verifier) and
  `source_verified` (static, capped at medium). No second field was added.
- **Measured impact.** `create_finding(measured_impact=...)` stores
  `metadata_.measured_impact = {text, measured}`, where `measured` says
  whether the text carries a count ("3 of 20", "412 records"). It is never
  refused.
- **Oracle cap** (`AGENT_ORACLE_SEVERITY_CAP`, on). A finding whose title
  claims user/account enumeration, a timing oracle or permissive CORS is
  filed at low unless `chains_into` names `account_takeover`, `auth_bypass`
  or `mass_data_exposure`. The cap is applied after the publish gate, so the
  finding is still verified at the severity it claimed; the cap and its
  reason go to `metadata_.severity_cap`, and `not_demonstrated` says why.
- **Scanner failures.** A scanner step reported as successful whose output
  shows it never ran (root required, unknown flag, no templates, a panic or
  traceback) does not count in `normalized_tools_run`, so it cannot satisfy
  the completion gate (`tester_loop.scanner_run_failed`).
- **Guidance.** `FINDING_QUALITY_GUIDANCE` goes to the commander (after the
  cached template, not inside it) and to every specialist: end-to-end PoC,
  measured impact, the oracle rule, testing bounds (own objects first, then
  at most three you don't own, list every touched id) and the four verdicts
  (proven, presumed, unreachable, not found; never "not vulnerable" from an
  absence of signal).

Not done: the "at most three non-owned objects" bound is guidance, not
enforced in the authz proof tools, and coverage statuses keep their
existing names rather than the four verdicts.

#### Order and measurement

1. 7a gate on commander recon and the prompt trim: biggest cut in
   commander calls and tokens per run, small code change.
2. 7b scoped negatives: fixes a real false-negative path, and the
   killed-variant guard removes repeat work.
3. 7c passive signals: more leads with no model spend.
4. 7d write-back contract, then 7e finding fields.
5. 7c capability ledger and chain rules: largest piece, do it last.

Run each behind its own flag (`shadow` first where it gates anything). Use
`harness/local_harness/benchmark` (class lab, Gin & Juice scorecard, XBEN
import) before and after each step. Compare: commander model calls per run,
total tokens, time to first verified finding, findings recalled, and
duplicates or re-tested killed cards. Keep a step only if recall holds and
cost goes down.

### Later: Go, only where it measurably helps

Prowl's heavy scanning already runs Go binaries (nuclei, katana, httpx, naabu,
ffuf). Python is not where the time goes in an LLM loop. If a Python probe
becomes CPU- or connection-bound (request fan-out, smuggling or mutation
probes), port that probe to a standalone Go binary called like nuclei. Keep the
agent in Python.

## Not copying

- ARTEX's single binary with an embedded UI. It is a packaging choice and
  doesn't change run speed.
