# David: parity tracker

David's goal is to be at least as fast and efficient as ARTEX, plus the parts
of Prowl that are better than ARTEX, written from scratch in Rust. ARTEX is
AGPL-3.0: we take its design, never its code.

"As efficient as ARTEX" is a claim to measure, not to assume. Each item lands
with tests, and the whole set is judged on the same Gin & Juice scorecard as
Prowl (wall time, cost, verified findings, false positives).

Status: **done**, **partial**, or **missing**.

## Scheduling and planning

| Mechanism | What it saves | Status |
|---|---|---|
| Planner never blocks workers; debounced, coalesced wake-ups | Idle worker slots | **done**: `scheduler.rs`, `engine.rs`; tested by `worker_starts_while_planner_round_is_still_running` |
| Refuse duplicate in-flight intents | Repeated work | **done**: fingerprint (class, host, endpoint with ids collapsed, parameter), else strict title similarity on the same host; `dedup.rs`, `planner.rs` |
| One state-changing worker per host at a time (mutation lease) | Workers clashing | **done**: lease taken on the first non-read request, held to the end of the intent; waiters give up after `--lease-wait-secs` |
| Registry of disproved ideas; reopen only with new evidence | Retrying dead ends | **done**: `record_dead_end` needs a fingerprintable claim and responses from that host; reopening needs a reason and request or fact ids the dead end did not cite |
| Audit of overbroad negative claims | Closing areas that were not really tested | **done**: a dead end closes only its own class, host, endpoint and parameter, and needs cited requests to that endpoint with at least two values of the parameter (`recall.rs`) |
| Coverage frontier and discovery gate | Testing blind, missed surface | **done**: `surface.rs` maps links, forms, scripts, robots, sitemaps and OpenAPI from recorded traffic; `prove_goal` is refused once while input is untried, then needs a reason that the report prints |

## Context and tokens

| Mechanism | What it saves | Status |
|---|---|---|
| Shared cached prompt prefix across workers | Re-read tokens | **done** per lane: workers of one specialist share system prompt and tools. Not across lanes, by choice: a shared prefix would give every worker every tool and all guidance |
| Digests of old graph sections | Growing planner input | **done**: the overview keeps live work, findings and dead ends in full and collapses history to one-line summaries, then counts (bounded under 25k chars for a 200-intent, 600-fact run); `search_graph` and `graph_detail` read it back. Deterministic, no model call. |
| Spill large tool output to a file, recall on demand | Context size | **done**: responses are shown as a 4,000-byte preview; the full response stays in the ledger and `read_response` pages through or searches it |
| Worker transcript compaction | Context size | **done** (clearing, not summarizing): server-side `clear_tool_uses_20250919` past 60k input tokens keeps the newest 6 tool results, never clears records; compatible with preserved thinking because the API does the edit |
| Tool schemas loaded on demand, ranked by relevance | Prompt size | **done** another way: each lane is given only its own tools |
| Small model for closed yes/no decisions | Big-model calls | **done**: Claude Haiku 5.5 (`--decision-model`) settles borderline duplicate intents and duplicate findings that the deterministic rules cannot; structured output, low effort; falls back to "not the same" on any failure; tokens charged at its relative price |
| Layered budgets with a wrap-up reserve | Runaway cost | **done** |
| Cost per model in dollars | Knowing what a run cost | **done**: list-price table, usage and cost per model in the report |
| Workers reuse each other's results | Re-discovery | **done**: graph search, `read_response` and `search_traffic` over all recorded requests; identical reads come from the cache |

## Loop health

| Mechanism | What it saves | Status |
|---|---|---|
| Fail-loop and anti-poll guards | Wasted turns | **done** |
| Constant-response detection | Wasted turns | done: `signals.rs` points out catch-all pages and input without effect; advice, not a stop |
| Stop at environmental failure, remember it per engagement | Fighting a broken tool | **done**: stops after 6 failures; missing programs, a sandbox that is down and silent hosts are told to later workers and the planner until they change (`recall.rs`) |
| Resume a run and its workers' transcripts; operator steering | Lost work, slow correction | **done**: `checkpoint.rs` saves state, traffic and transcripts per run; `david resume`, `POST /v1/runs/{id}/resume`, automatic after a David restart, button on the page; interrupted tool calls are never re-run on their own; tested in `resume_tests.rs`. Steering reaches the planner and running workers |

## Network and evidence

| Mechanism | What it saves | Status |
|---|---|---|
| Findings verified against recorded traffic | False positives | **done** |
| Per-host governor: token bucket, concurrency cap, 429/503 backoff, short GET cache | Blocks, duplicate requests | **done**: `governor.rs` (bucket, in-flight cap, jitter, Retry-After or exponential backoff, refusal past `max_wait`), `--noise quiet/balanced/aggressive`; identical GET/HEAD answered from the earlier exchange for `--get-cache-secs` (headers in the key, so users never share) |
| Recording proxy for all agent traffic | Lost evidence | **done**: David's own requests go through one recorded path, and sandboxed tool traffic is recorded by probe-egress (HTTPS intercepted) and added to the same ledger |
| Passive signals, blind diffs, identity diffs over recorded traffic | Extra requests | done: identity diffs (`compare_identities`), leads from recorded traffic (`signals.rs`), blind comparisons (`blind_test`, which does send requests) |
| Race tools: last-byte sync, HTTP/2 single packet | Missed race bugs | **done**: `race_requests` uses one packet over HTTP/2 where the server speaks it, else last-byte sync over HTTP/1.1; 2 to 20 copies, every copy recorded |

## Prowl features to carry over

| Feature | Status |
|---|---|
| Independent verifier, typed proof, receipts, replay | **done**: `proof.rs`, `prove.rs`: code sends the proof and a control again before a finding is confirmed, and keeps a receipt; Judah stores both requests, so Validate can replay them. Blind and timing bugs are proved by a repeated comparison (`blind.rs`), races by repeated trials (`race_proof.rs`) |
| Scoped race probe with canaries and readback | **done**: `race_test`: a new object for each trial, one after another against at once, counted on a readback page |
| Specialists with skill packs and tool allowlists | **done**: `specialists.rs`: nine lanes and a generalist, each with its own guidance and tools; the class decides the lane; tools and read-only lanes are enforced in code; `specialist_tests.rs`. Not measured yet: the scorecard run with and without lanes |
| Governance: approvals, write ledger, autonomy limits | **done**: refuse, ask or allow, answered on the terminal or the page; `--max-writes`; the report lists every state-changing request and every decision (`approval.rs`) |

## Not measured yet

Every row above is tested against scripted models and local targets. No run with
a real model has been scored, so nothing here says yet that David finds as much
as ARTEX or Prowl, or for less. `LIVE_RUN.md` describes that run.

## Platform integration (run from /agent, tied to the organization)

| Feature | Status |
|---|---|
| Launch from the /agent page, stream events over its WebSocket | **done**: `david serve` + backend bridge (`david_bridge.py`, `routes/david.py`); David option, target and write toggle on the page; thinking, tool calls, cost, steering and the final answer stream to the page; stop and steer reach the run |
| Sessions and findings stored against the user's organization | **done**: the session is an `AgentConversation` (mode `david`) for the user's organization; findings are ingested under the session's organization, never one David names. |
| Tool execution through `probe-runner` / `probe-egress` | **done**: `run_command` (sqlmap, ffuf, nmap -sT, curl, python3...) with exact scope rules the relay enforces, write policy, refused flags, per-worker workspaces, and every exchange recorded as evidence |
| Runs in the page's work record, attack graph and replay panels | **done**: `panels.rs`, `david_panels.py` |
| nuclei and httpx in the sandbox | **done**: pinned releases and templates in the probe-runner image, limited to the scope by the relay |
| Traffic through Caido | **done** for David's own HTTP requests (`DAVID_PROXY_URL`). Races, the browser, logins and sandbox tools do not go through it. Caido does not verify the target's certificate |
| Model failover and provider rotation | **done**: profiles with rotation and breakers (1/5/30 min); OpenAI, Ollama and compatible servers through a translation layer (`openai.rs`), also in the middle of a conversation; fallback profiles answer only while all others are paused |
| Browser for pages built by script | **done**: `browse` runs structured steps in the sandbox's Chromium; the visit and its requests are evidence, and XSS is proved by a dialog that comes back; `browser.rs`, `browser_tests.rs`, `backend/tests/test_david_browser.py` |
| Multi-account testing (identities) | **done**: accounts with session material and cookie jars, `as_identity`, `compare_identities` with marker and similarity signals, secrets never shown to the model, two-identity rule for access-control findings, identity in fingerprints; set on the CLI or the /agent page. Login with username, password and one-time code by HTML form, JSON or browser, checked, and renewed when the session ends (`login.rs`). Missing: CAPTCHA, passkeys, codes by email or SMS |
| Retest mode | **done**: `david retest` and the page's retest button, with test accounts; reproduced, fixed or inconclusive without a model, added to the finding's history in Judah |
