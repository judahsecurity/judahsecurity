# David: parity tracker

David's goal is to be at least as fast and efficient as ARTEX, plus the parts
of Prowl that are better than ARTEX, written from scratch in Rust. ARTEX is
AGPL-3.0: we take its design, never its code.

"As efficient as ARTEX" is a claim to measure, not to assume. Each item lands
with tests, and the whole set is judged on the same Gin & Juice scorecard as
Prowl (wall time, cost, verified findings, false positives).

Status: **done**, **partial**, or **missing**.

## What ARTEX can do

Checked against ARTEX's README, docs and tool descriptions at commit 3f7d49b
(after v0.7.3), and against David's code. This is the list to work through for
David to have every capability ARTEX has. The mechanisms behind them are in the
sections below.

### Testing web applications

| ARTEX | David |
|---|---|
| `batch_probe`: many values, grouped by answer | **done**: `batch_probe`; `probe.rs` |
| `verify_sqli`: verdict by code from quote pairs | **done**: `verify_sqli`; no condition pairs (true against false) yet |
| `verify_timing` | **done**: `verify_timing`. The proof check does not repeat delays, so a finding shown only by time stays unverified |
| `param_mine` | **done**: `mine_parameters` |
| `verify_jwt_oidc` | partial: `verify_jwt` covers missing, random and empty-key signatures, alg none and well-known keys; no RS256/HS256 confusion with a published key, no kid/jku, no OIDC metadata |
| `verify_graphql` | **done**: `verify_graphql`, queries only |
| `probe_body_contract`: learn which fields a body needs | missing |
| `RawHTTP` | partial: `raw_request` sends up to 4 requests over HTTP/1.1, anonymous only; the proof check cannot repeat them, so such findings stay unverified |
| `RaceHTTP` | partial: HTTP/1.1 last byte; HTTP/2 single packet missing |
| `AuthMatrix`, `diff_identity` | partial: `compare_identities` and `sweep_endpoints` as up to three accounts; no stored matrix of every route and account |
| WebSocket messages | missing |
| WAF evasion | missing |
| `oob_probe`, `oob_check` | **done**: callback server |
| Browser with operator takeover, session vault from a browser extension | partial: `open_in_browser`; no takeover, no extension |
| Login guard (stops before an account locks) | missing |

### Reading recorded traffic

| ARTEX | David |
|---|---|
| `traffic_search`, `traffic_get` | **done**: `search_traffic`, `read_response` |
| `traffic_signals` | **done**: `traffic_leads` (errors, keys, CORS, cookies, source maps, reflection, redirects, address parameters, message handlers, weak tokens); `leads.rs` |
| `traffic_surface` | **done**: endpoint map, which now also takes the requests a page makes in the browser |
| `traffic_object_flow` | **done**: `traffic_leads`, kinds `object_flow` and `cross_account` |
| Access gaps | **done**: `traffic_leads`, kind `access_gap` |
| `traffic_ai_surface` | partial: endpoints are named by path only |
| `traffic_blind_diff`, `traffic_state_twin` | missing |
| Reading source maps | partial: named as a lead, not unpacked |
| HAR import and export | missing |

### Bringing in other surface

| ARTEX | David |
|---|---|
| OpenAPI | partial: JSON descriptions the target serves; no YAML, no file from the operator |
| Output of nmap, nuclei, httpx, ffuf, bbot | missing: a worker reads tool output itself |
| Android APK, native binaries, Ghidra | missing |
| Active Directory and cloud/Kubernetes graphs with attack paths | missing |
| Source code: symbols, call graph, taint, authorization matrix, diff | missing |

### Directing the work

| ARTEX | David |
|---|---|
| `steer_work`, `kill_work` | **done**: `direct_worker`, at the worker's next turn |
| Goals with `goal_met`, constraints | partial: one goal in text and `prove_goal` |
| Hypotheses, tournaments, negation audit | partial: plan notes and dead ends |
| `ask_operator` | missing: the operator can steer, David cannot ask |
| Coverage ledger and gate before concluding | partial: shown to the planner, not enforced |
| Search over worker transcripts | missing |
| Pivots and network access through a compromised host | missing |
| CTF and coverage modes, objective templates | missing |

### Running tools, knowledge and output

| ARTEX | David |
|---|---|
| Sandboxed commands | **done**: `run_command` |
| Persistent Python and shells | missing: each command starts fresh, files stay |
| Custom tools, MCP servers, skills | missing |
| `cve_lookup`, `knowledge_lookup`, web search | missing |
| Proof bundles, clean-room retest | partial: proof check, receipts and `david retest`; no bundle to hand over |
| Providers other than Anthropic | missing |
| Notifications, chat bridge, MCP server of its own | missing in David |

## Scheduling and planning

| Mechanism | What it saves | Status |
|---|---|---|
| Planner never blocks workers; debounced, coalesced wake-ups | Idle worker slots | **done**: `scheduler.rs`, `engine.rs`; tested by `worker_starts_while_planner_round_is_still_running` |
| Refuse duplicate in-flight intents | Repeated work | **done**: fingerprint (class, host, endpoint with ids collapsed, parameter), else strict title similarity on the same host; `dedup.rs`, `planner.rs` |
| One state-changing worker per host at a time (mutation lease) | Workers clashing | **done**: lease taken for a non-read request and held through the worker's next turn; a steady writer gives way after four turns; waiters queue in order and give up after `--lease-wait-secs` |
| Registry of disproved ideas; reopen only with new evidence | Retrying dead ends | **done**: `record_dead_end` needs a fingerprintable claim and responses from that host; reopening needs a reason and request or fact ids the dead end did not cite |
| Audit of overbroad negative claims | Closing areas that were not really tested | partial: a dead end without class, host and endpoint is refused, and closes only its own fingerprint |
| Coverage frontier and discovery gate | Testing blind, missed surface | partial: endpoints are read from pages, scripts (in full, with the scripts they load) and API descriptions, and from the requests pages make in the browser, and matched with the recorded traffic, so the planner sees each round what was never requested; one tool call sweeps the untouched read endpoints and shows the planner what answered; no gate; `endpoints.rs`, `mapper.rs`, `sweep.rs` |

## Context and tokens

| Mechanism | What it saves | Status |
|---|---|---|
| Shared cached prompt prefix across workers | Re-read tokens | partial: identical system prompt and tools per role |
| Digests of old graph sections | Growing planner input | **done**: the overview keeps live work, findings and dead ends in full and collapses history to one-line summaries, then counts (bounded under 25k chars for a 200-intent, 600-fact run); `search_graph` and `graph_detail` read it back. Deterministic, no model call. |
| Spill large tool output to a file, recall on demand | Context size | **done**: responses are shown as a 4,000-byte preview; the full response stays in the ledger and `read_response` pages through or searches it |
| Worker transcript compaction | Context size | **done** (clearing, not summarizing): server-side `clear_tool_uses_20250919` past 60k input tokens keeps the newest 6 tool results, never clears records; compatible with preserved thinking because the API does the edit |
| Tool schemas loaded on demand, ranked by relevance | Prompt size | missing: workers have up to 26 tools, all loaded; they are in the cached prefix |
| Small model for closed yes/no decisions | Big-model calls | **done**: Claude Haiku 5.5 (`--decision-model`) settles borderline duplicate intents and duplicate findings that the deterministic rules cannot; structured output, low effort; falls back to "not the same" on any failure; tokens charged at its relative price |
| Layered budgets with a wrap-up reserve | Runaway cost | **done** |
| Cost per model in dollars | Knowing what a run cost | **done**: list-price table, usage and cost per model in the report |
| Workers reuse each other's results | Re-discovery | partial: any worker can search the graph, search all recorded traffic and read any response; no search over raw worker transcripts |

## Loop health

| Mechanism | What it saves | Status |
|---|---|---|
| Fail-loop and anti-poll guards | Wasted turns | **done** |
| Constant-response detection | Wasted turns | missing |
| Stop at environmental failure, remember it per engagement | Fighting a broken tool | partial: stops after 6 failures, not remembered |
| Resume a run and its workers' transcripts; operator steering | Lost work, slow correction | **done**: `checkpoint.rs` saves state, traffic and transcripts per run; `david resume`, `POST /v1/runs/{id}/resume`, automatic after a David restart, button on the page; interrupted tool calls are never re-run on their own; tested in `resume_tests.rs`. The operator's steering reaches the planner, which can pass it on with `direct_worker` |

## Network and evidence

| Mechanism | What it saves | Status |
|---|---|---|
| Findings verified against recorded traffic | False positives | **done** |
| Per-host governor: token bucket, concurrency cap, 429/503 backoff, short GET cache | Blocks, duplicate requests | **done**: `governor.rs` (bucket, in-flight cap, jitter, Retry-After or exponential backoff, refusal past `max_wait`), `--noise quiet/balanced/aggressive`; identical GET/HEAD answered from the earlier exchange for `--get-cache-secs` (headers in the key, so users never share) |
| Recording proxy for all agent traffic | Lost evidence | **done**: David's own requests go through one recorded path, and sandboxed tool traffic is recorded by probe-egress (HTTPS intercepted) and added to the same ledger |
| Browser for DOM XSS and JavaScript apps | Real vulnerabilities stay unverified | **done**: `open_in_browser` uses the probe sandbox's Chromium; code decides from a calculation whether injected script ran, and the proof check opens the page again; `browser.rs`, `browse.py` |
| Callback server for blind vulnerabilities | Real vulnerabilities never seen | **done**: HTTP and optional DNS listener inside David; an address per request, callbacks recorded as evidence, proof repeated with a new address against a silent control; `callbacks.rs`. No second-stage files, no blind XSS yet |
| Passive signals, blind diffs, identity diffs over recorded traffic | Extra requests | partial: identity diffs (`compare_identities`), passive signals (`traffic_leads`); blind diffs missing |
| Race tools: last-byte sync, HTTP/2 single packet | Missed race bugs | partial: `race_requests` does last-byte sync over HTTP/1.1 and TLS, 2 to 20 copies, every copy recorded; HTTP/2 single-packet missing |

## Prowl features to carry over

| Feature | Status |
|---|---|
| Independent verifier, typed proof, receipts, replay | partial: `proof.rs`, `prove.rs`: code sends the proof and a control again before a finding is confirmed, and keeps a receipt; Judah stores both requests, so Validate can replay them. Missing: checks for blind, timing and race bugs, which stay unverified |
| Scoped race probe with canaries and readback | missing |
| Specialists with skill packs and tool allowlists | missing |
| Governance: approvals, write ledger, autonomy limits | partial: write policy and `--authorized-by` |

## Platform integration (run from /agent, tied to the organization)

| Feature | Status |
|---|---|
| Launch from the /agent page, stream events over its WebSocket | **done**: `david serve` + backend bridge (`david_bridge.py`, `routes/david.py`); David option, target and write toggle on the page; thinking, tool calls, cost, steering and the final answer stream to the page; stop and steer reach the run |
| Sessions and findings stored against the user's organization | **done**: the session is an `AgentConversation` (mode `david`) for the user's organization; findings are ingested under the session's organization, never one David names. Run state itself is not resumable after a restart |
| Tool execution through `probe-runner` / `probe-egress` | **done**: `run_command` (sqlmap, ffuf, nmap -sT, curl, python3...) with exact scope rules the relay enforces, write policy, refused flags, per-worker workspaces, and every exchange recorded as evidence |
| Traffic through Caido | missing |
| Model failover and provider rotation | partial: Anthropic profiles (`--llm-config`: keys by env var, base URL, workspace, model) with round-robin worker rotation and breakers (1/5/30 min) on rate limit, overload, 5xx, timeout, connection and credit errors; OpenAI and Ollama need a message translation layer, not built |
| Multi-account testing (identities) | **done**: accounts with session material and cookie jars, accounts the run logs into itself (`save_identity`), `as_identity`, `compare_identities` with marker and similarity signals, secrets never shown to the model, two-identity rule for access-control findings, identity in fingerprints; set on the CLI or the /agent page. Login from username and password not yet |
| Retest mode | partial: `david retest` gives reproduced, fixed or inconclusive without a model and adds it to the finding's history in Judah; Validate replays proofs that need no account. Missing: a retest with test accounts started from the page |
