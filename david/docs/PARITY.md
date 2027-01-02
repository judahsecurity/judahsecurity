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
| `verify_sqli`: verdict by code from quote pairs | **done**: `verify_sqli`, and true against false conditions, which confirm a blind injection |
| `verify_timing` | **done**: `verify_timing`; the proof check and retests repeat the whole test; `measure.rs` |
| `param_mine` | **done**: `mine_parameters` |
| `verify_jwt_oidc` | **done**: `verify_jwt`: missing, random and empty-key signatures, alg none, well-known keys, the published key as HS256 secret, a key of our own in the header, kid naming an empty file, and remarks on the provider's metadata. No jku or x5u |
| `verify_graphql` | **done**: `verify_graphql`, queries only |
| `probe_body_contract`: learn which fields a body needs | **done**: `probe_body`; `body.rs` |
| `RawHTTP` | **done**: `raw_request`, up to 4 requests over one or several HTTP/1.1 connections, as a test account if wanted; repeated as a whole by the proof check. No raw HTTP/2 frames |
| `RaceHTTP` | **done**: one HTTP/2 connection with the last frames sent together, else last byte over HTTP/1.1, up to 20 copies (ARTEX 32); `verify_race` proves a race by repeating it with a setup request. HTTP/2 was tested against a local server without TLS only |
| `AuthMatrix`, `diff_identity` | **done**: `access_matrix` (GET routes) and `compare_identities` (any request) |
| WebSocket messages | **done**: `websocket`, text messages; `socket.rs`. Messages that pages send in the browser are not recorded |
| WAF differential | **done**: `probe_filter`: refused parts, other spellings and framings, stops when the sender gets blocked; `filter.rs` |
| `oob_probe`, `oob_check` | **done**: callback server |
| Browser with operator takeover, session vault from a browser extension | partial: `open_in_browser`; no takeover, no extension |
| Login guard (stops before an account locks) | **done** for David's own requests: an operator's account is held after two refusals; `logins.rs`. Commands in the sandbox are not covered |

### Reading recorded traffic

| ARTEX | David |
|---|---|
| `traffic_search`, `traffic_get` | **done**: `search_traffic`, `read_response` |
| `traffic_signals` | **done**: `traffic_leads` (errors, keys, CORS, cookies, source maps, reflection, redirects, address parameters, message handlers, weak tokens); `leads.rs` |
| `traffic_surface` | **done**: endpoint map, which now also takes the requests a page makes in the browser |
| `traffic_object_flow` | **done**: `traffic_leads`, kinds `object_flow` and `cross_account` |
| Access gaps | **done**: `traffic_leads`, kind `access_gap` |
| `traffic_ai_surface` | **done**: `traffic_leads`, kind `ai_surface`: chat, tool, MCP and retrieval endpoints told by what they send and answer, with model and tool names; generic paths only next to a sure sign. Names of the credential headers are not listed; `states.rs` |
| `traffic_blind_diff` | **done**: `compare_recorded`: conditions, delays, and where a marker came back with which characters unescaped; `diff.rs` |
| `traffic_state_twin` | **done**: `traffic_leads`, kinds `workflow`, `mass_assignment`, `race`, and two accounts changing one object under `cross_account`; `states.rs` |
| Reading source maps | **done**: maps that scripts name, inline or as a file, are read with the scripts; `read_source` lists, searches and reads the original files. Maps no script names are not guessed; `sources.rs` |
| HAR import and export | **done** on the command line: `david run --har FILE`, `david export-har DIR --out FILE`; imported requests are leads and never evidence, sessions are removed. Not on Judah's /agent page, and not into a run that already started; `har.rs` |

### Bringing in other surface

| ARTEX | David |
|---|---|
| OpenAPI | **done**: OpenAPI 3 and Swagger 2, JSON or YAML, served by the target or given with `--api-doc`; operations that change data without declared authentication, and deprecated ones, become leads. References to other files are not followed, and of several servers the first is used; `apidoc.rs` |
| Output of nmap, nuclei, httpx, ffuf, bbot | **done**: `--scan FILE`, and `ingest_scan` for a file a worker's own scan wrote in the sandbox. In scope only; reports are leads, never findings. nmap was tested with a file nmap wrote, the others with samples written for the tests; `scans.rs` |
| Android APK, native binaries, Ghidra | missing |
| Active Directory and cloud/Kubernetes graphs with attack paths | missing |
| Source code: symbols, call graph, taint, authorization matrix, diff | **done** on the command line: `--source DIR`, `--source-base` with a commit, a folder or a patch; eleven languages, routes of the common web frameworks; `code_search`, `code_read`, `code_calls`, `code_flows`, `code_access`, `code_changes`, and what stands out becomes leads and endpoints; `david source DIR` does it without a model; `david-source`, `code.rs`. Read from text, so calls by reflection or a framework can be missing. Not on the /agent page |

### Directing the work

| ARTEX | David |
|---|---|
| `steer_work`, `kill_work` | **done**: `direct_worker`, at the worker's next turn |
| Goals with `goal_met`, constraints | **done** on the command line and in the service API: `--objective`, met only with a confirmed finding or answered requests (code checks that they exist, not that they show it), and `prove_goal` is refused while one is open; `--constraint` is stated in every prompt and not enforced by code. No fields for either on the /agent page; `operator.rs` |
| Hypotheses, tournaments, negation audit | **done**: `open_hypothesis`, `settle_hypothesis`; up to 3 workers follow one from different angles and end when it is settled; the planner starts that, not a rule. Code refuses a negative claim resting on refused requests, on a single request for an injection, or on requests without the parameter named; `hypotheses.rs`, `coverage.rs` |
| `ask_operator` | **done**: shown on the page among the thoughts, or in the terminal; answered with a steer `q1: ...`; a worker can wait up to 10 minutes; `operator.rs` |
| Coverage ledger and gate before concluding | **done**: endpoints by weakness, settled by findings, dead ends and `record_coverage` with the requests that went there; shown each round and in the report. The first `prove_goal` is refused while something known is open; in `--mode coverage` that includes every open pair. Seven weaknesses are expected from how an endpoint looks; others are recorded, and not asked for |
| Search over worker transcripts | **done**: `search_transcripts`, also for workers that ended; `transcripts.rs` |
| Pivots and network access through a compromised host | missing |
| CTF and coverage modes, objective templates | **done** on the command line and in the service API: `--mode coverage`, `--mode lab`, `--template` with 7 goals (a retest is `david retest`). No fields on the /agent page; `modes.rs` |

### Running tools, knowledge and output

| ARTEX | David |
|---|---|
| Sandboxed commands | **done**: `run_command` |
| Persistent Python and shells | **done**: `shell_open`, `shell_send`, `shell_close`: any program in the sandbox with a terminal, one per worker and two at once, for 9.5 minutes at most. Scope, write policy and recording apply; `shell.rs`. It cannot receive a reverse shell |
| Custom tools, MCP servers, skills | **done**, in one file (`--extensions`): commands with checked parameters that run in the sandbox, named tools of MCP servers (program or HTTP), and directories of skills, which the planner can assign to an intent; `extend.rs`, `mcp.rs`. No editor for them in the page |
| `cve_lookup`, `knowledge_lookup`, web search | partial: `cve_lookup`, from the CVE program's own repository, sends the id only; no knowledge pack, no web search |
| Proof bundles, clean-room retest | **done**: `david bundle` writes a finding, its requests and a `repro.py` that decides by David's rule, without sessions. Findings shown by a browser, a callback or a test of several requests have no script. `david retest` repeats all of them without a model; `bundle.rs` |
| Providers other than Anthropic | **done** for everything that speaks OpenAI's chat completions, model servers of your own included (`"provider": "openai"`); `openai.rs` |
| Notifications, chat bridge, MCP server of its own | partial: messages to Slack, Telegram or a signed webhook for findings, questions and the end of a run (`notify.rs`); `david mcp` lets an MCP client read saved runs. No chat bridge, and the MCP server starts and changes nothing |

## Scheduling and planning

| Mechanism | What it saves | Status |
|---|---|---|
| Planner never blocks workers; debounced, coalesced wake-ups | Idle worker slots | **done**: `scheduler.rs`, `engine.rs`; tested by `worker_starts_while_planner_round_is_still_running` |
| Refuse duplicate in-flight intents | Repeated work | **done**: fingerprint (class, host, endpoint with ids collapsed, parameter), else strict title similarity on the same host; `dedup.rs`, `planner.rs` |
| One state-changing worker per host at a time (mutation lease) | Workers clashing | **done**: lease taken for a non-read request and held through the worker's next turn; a steady writer gives way after four turns; waiters queue in order and give up after `--lease-wait-secs` |
| Registry of disproved ideas; reopen only with new evidence | Retrying dead ends | **done**: `record_dead_end` needs a fingerprintable claim and responses from that host; reopening needs a reason and request or fact ids the dead end did not cite |
| Audit of overbroad negative claims | Closing areas that were not really tested | **done**: a dead end without class, host and endpoint is refused, closes only its own fingerprint, and has to rest on requests that got past the login or filter |
| Coverage frontier and discovery gate | Testing blind, missed surface | partial: endpoints are read from pages, scripts (in full, with the scripts they load) and API descriptions, and from the requests pages make in the browser, and matched with the recorded traffic, so the planner sees each round what was never requested; one tool call sweeps the untouched read endpoints and shows the planner what answered; the first `prove_goal` is refused while some were never requested; `endpoints.rs`, `mapper.rs`, `sweep.rs` |

## Context and tokens

| Mechanism | What it saves | Status |
|---|---|---|
| Shared cached prompt prefix across workers | Re-read tokens | partial: identical system prompt and tools per role |
| Digests of old graph sections | Growing planner input | **done**: the overview keeps live work, findings and dead ends in full and collapses history to one-line summaries, then counts (bounded under 25k chars for a 200-intent, 600-fact run); `search_graph` and `graph_detail` read it back. Deterministic, no model call. |
| Spill large tool output to a file, recall on demand | Context size | **done**: responses are shown as a 4,000-byte preview; the full response stays in the ledger and `read_response` pages through or searches it |
| Worker transcript compaction | Context size | **done** (clearing, not summarizing): server-side `clear_tool_uses_20250919` past 60k input tokens keeps the newest 6 tool results, never clears records; compatible with preserved thinking because the API does the edit |
| Tool schemas loaded on demand, ranked by relevance | Prompt size | missing: workers have up to 42 tools, 48 with the source given, all loaded; they are in the cached prefix |
| Small model for closed yes/no decisions | Big-model calls | **done**: Claude Haiku 5.5 (`--decision-model`) settles borderline duplicate intents and duplicate findings that the deterministic rules cannot; structured output, low effort; falls back to "not the same" on any failure; tokens charged at its relative price |
| Layered budgets with a wrap-up reserve | Runaway cost | **done** |
| Cost per model in dollars | Knowing what a run cost | **done**: list-price table, usage and cost per model in the report |
| Workers reuse each other's results | Re-discovery | **done**: any worker can search the graph, all recorded traffic and what other workers said and saw, and read any response |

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
| Passive signals, blind diffs, identity diffs over recorded traffic | Extra requests | **done**: `compare_identities`, `traffic_leads`, `compare_recorded` |
| Race tools: last-byte sync, HTTP/2 single packet | Missed race bugs | **done**: `race_requests` and `verify_race`, 2 to 20 copies, every copy recorded |

## Prowl features to carry over

| Feature | Status |
|---|---|
| Independent verifier, typed proof, receipts, replay | partial: `proof.rs`, `prove.rs`: code sends the proof and a control again before a finding is confirmed, and keeps a receipt; Judah stores both requests, so Validate can replay them. Timing, blind SQL injection, races, raw requests and WebSockets are repeated as whole tests, which Judah's own Validate cannot replay |
| Scoped race probe with canaries and readback | partial: `verify_race` compares copies one after another and at once, with a fresh setup each time; no readback request |
| Specialists with skill packs and tool allowlists | partial: the planner names the skills a worker reads first; no tool allowlist per worker |
| Governance: approvals, write ledger, autonomy limits | partial: write policy and `--authorized-by` |

## Platform integration (run from /agent, tied to the organization)

| Feature | Status |
|---|---|
| Launch from the /agent page, stream events over its WebSocket | **done**: `david serve` + backend bridge (`david_bridge.py`, `routes/david.py`); David option, target and write toggle on the page; thinking, tool calls, cost, steering and the final answer stream to the page; stop and steer reach the run |
| Sessions and findings stored against the user's organization | **done**: the session is an `AgentConversation` (mode `david`) for the user's organization; findings are ingested under the session's organization, never one David names. Run state itself is not resumable after a restart |
| Tool execution through `probe-runner` / `probe-egress` | **done**: `run_command` (sqlmap, ffuf, nmap -sT, curl, python3...) with exact scope rules the relay enforces, write policy, refused flags, per-worker workspaces, and every exchange recorded as evidence |
| Traffic through Caido | missing |
| Model failover and provider rotation | **done**: profiles (`--llm-config`: keys by env var, base URL, workspace, model) with round-robin worker rotation and breakers (1/5/30 min) on rate limit, overload, 5xx, timeout, connection and credit errors; profiles of Anthropic and of OpenAI-style servers may be mixed |
| Multi-account testing (identities) | **done**: accounts with session material and cookie jars, accounts the run logs into itself (`save_identity`), `as_identity`, `compare_identities` with marker and similarity signals, secrets never shown to the model, two-identity rule for access-control findings, identity in fingerprints; set on the CLI or the /agent page. Login from username and password not yet |
| Retest mode | partial: `david retest` gives reproduced, fixed or inconclusive without a model and adds it to the finding's history in Judah; Validate replays proofs that need no account. Missing: a retest with test accounts started from the page |
