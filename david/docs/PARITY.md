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
| Audit of overbroad negative claims | Closing areas that were not really tested | **done**: a dead end must name class, host and endpoint, and closes only its own fingerprint; `audit.rs` refuses one whose claim sweeps wider ("anywhere", "the whole application", "no other endpoint"), whose cited requests did not go to the endpoint, carry the parameter (query, form, JSON, header or path) or go as the account it is recorded for, or that rests on a single request for a payload class (SQLi, XSS, SSTI, LFI, RCE, SSRF and the like) |
| Coverage frontier and discovery gate | Testing blind, missed surface | **done**: the planner sees the frontier (endpoints that answered in traffic, static files and 404s left out, that no intent or dead end covers) each round; `prove_goal` is refused while an in-scope host or a frontier endpoint is untested, unless `override_reason` says why (recorded in the conclusion) or the budget is in its reserve; `--no-coverage-gate` turns it off |

## Context and tokens

| Mechanism | What it saves | Status |
|---|---|---|
| Shared cached prompt prefix across workers | Re-read tokens | **done**: every worker of a run gets the same system prompt and tools, with a cache breakpoint after them (the planner too), so the prefix is written once and read from the cache by every later worker and round; a specialist's method and the tools that are off come in the worker's first message, and tool limits are enforced when a tool is called |
| Digests of old graph sections | Growing planner input | **done**: the overview keeps live work, findings and dead ends in full and collapses history to one-line summaries, then counts (bounded under 25k chars for a 200-intent, 600-fact run); `search_graph` and `graph_detail` read it back. Deterministic, no model call. |
| Spill large tool output to a file, recall on demand | Context size | **done**: responses are shown as a 4,000-byte preview; the full response stays in the ledger and `read_response` pages through or searches it |
| Worker transcript compaction | Context size | **done** (clearing, not summarizing): server-side `clear_tool_uses_20250919` past 60k input tokens keeps the newest 6 tool results, never clears records; compatible with preserved thinking because the API does the edit |
| Tool schemas loaded on demand, ranked by relevance | Prompt size | not done on purpose: the full tool list (about 17 tools) is part of the shared cached prefix, so it is read from the cache; loading tools per worker would break that sharing |
| Small model for closed yes/no decisions | Big-model calls | **done**: Claude Haiku 5.5 (`--decision-model`) settles borderline duplicate intents and duplicate findings that the deterministic rules cannot; structured output, low effort; falls back to "not the same" on any failure; tokens charged at its relative price |
| Layered budgets with a wrap-up reserve | Runaway cost | **done** |
| Cost per model in dollars | Knowing what a run cost | **done**: list-price table, usage and cost per model in the report |
| Workers reuse each other's results | Re-discovery | **done**: any worker can search the graph, read any recorded response, and search other workers' transcripts (`search_transcripts`: their calls, results and words, newest first, inside the boundary) |

## Loop health

| Mechanism | What it saves | Status |
|---|---|---|
| Fail-loop and anti-poll guards | Wasted turns | **done** |
| Constant-response detection | Wasted turns | **done**: a `constant-response` signal when a host answers 8 different requests in a row with the same status and body (digits and tokens ignored, not-found pages excluded), shown to workers and the planner |
| Stop at environmental failure, remember it per engagement | Fighting a broken tool | **done**: a worker stops after 6 failures in a row; a sandbox tool whose relay fails twice is off for the rest of the run (refused at once, not offered to new workers, shown to the planner); a host with 3 requests in a row unanswered is paused for every worker |
| Resume a run and its workers' transcripts; operator steering | Lost work, slow correction | **done**: `checkpoint.rs` saves state, traffic and transcripts per run; `david resume`, `POST /v1/runs/{id}/resume`, automatic after a David restart, button on the page; interrupted tool calls are never re-run on their own; tested in `resume_tests.rs`. Steering reaches the planner only |

## Network and evidence

| Mechanism | What it saves | Status |
|---|---|---|
| Findings verified against recorded traffic | False positives | **done** |
| Per-host governor: token bucket, concurrency cap, 429/503 backoff, short GET cache | Blocks, duplicate requests | **done**: `governor.rs` (bucket, in-flight cap, jitter, Retry-After or exponential backoff, refusal past `max_wait`), `--noise quiet/balanced/aggressive`; identical GET/HEAD answered from the earlier exchange for `--get-cache-secs` (headers in the key, so users never share) |
| Recording proxy for all agent traffic | Lost evidence | **done**: David's own requests go through one recorded path, and sandboxed tool traffic is recorded by probe-egress (HTTPS intercepted) and added to the same ledger |
| Passive signals, blind diffs, identity diffs over recorded traffic | Extra requests | **done**: passive signals on every recorded exchange (errors, leaked keys, listings, internal addresses, banners, CORS, cookie flags, missing HSTS/framing, unencoded reflection), shown to workers and the planner; `blind_diff` with baseline noise, status, content and timing checks; identity diffs (`compare_identities`) |
| Race tools: last-byte sync, HTTP/2 single packet | Missed race bugs | **done**: `race_requests` with last-byte sync over HTTP/1.1 and TLS, or `single_packet` over HTTP/2 (every final frame in one write), 2 to 20 copies, every copy recorded |

## Prowl features to carry over

| Feature | Status |
|---|---|
| Independent verifier, typed proof, receipts, replay | **done**: `proof.rs`, `prove.rs`: code sends the proof and a control again before a finding is confirmed, and keeps a receipt; Judah stores both requests, so Validate can replay them. Blind and timing bugs are proved by difference (`baseline_request_ids`: two or more requests in each group, one endpoint and account, consistent within each group and different across, in status, content or time), sent again the same way, and retested the same way. A race or one-time effect is recorded but stays unverified |
| Scoped race probe with canaries and readback | **done**: `race_probe` reads the state, races copies each carrying its own canary, reads it back, and counts the canaries that landed against the allowed number; a write per copy under the write policy, limits and host lock |
| Specialists with skill packs and tool allowlists | **done**: twelve built-in packs (recon, sqli, xss, access-control, auth, server-side, api, logic, http, and for runs from the page android-surface, ghidra, bbot) with tool allowlists, chosen by the planner or by vulnerability class, kept across resumes; operators add or replace packs with `--skills-dir` |
| Android app analysis | **done**: `analyze_apk` (manifest, components, permissions, network and backup rules, signing, split bundles, frameworks, where the code calls sensitive APIs) and a checklist per build whose open items hold up the conclusion. Not done: `.aab` files, and anything on a device |
| Binary analysis with Ghidra | **done**: `analyze_binary`, `inspect_binary` (risk ranking, search, decompilation). An analysis is one blocking call, not a job to poll |
| bbot | **done**: passive, active and loud presets, single modules, crawling, exclusions, stored API keys, and opt-in default-credential checks (legba, medusa) gated on an organization setting plus a per-run choice. What bbot sends is not in David's request record |
| Governance: approvals, write ledger, autonomy limits | **done**: write policy deny/ask/allow with approvals on the terminal or on the /agent page (only the run's user, 5-minute timeout); write limits per run and per host, DELETE off by default; a ledger of every write decision in `writes.json` and the report; `--authorized-by` recorded |

## Platform integration (run from /agent, tied to the organization)

| Feature | Status |
|---|---|
| Launch from the /agent page, stream events over its WebSocket | **done**: `david serve` + backend bridge (`david_bridge.py`, `routes/david.py`); David option, target and write toggle on the page; thinking, tool calls, cost, steering and the final answer stream to the page; stop and steer reach the run |
| Sessions and findings stored against the user's organization | **done**: the session is an `AgentConversation` (mode `david`) for the user's organization; findings are ingested under the session's organization, never one David names. Run state itself is not resumable after a restart |
| Tool execution through `probe-runner` / `probe-egress` | **done**: `run_command` (sqlmap, ffuf, nmap -sT, curl, python3...) with exact scope rules the relay enforces, write policy, refused flags, per-worker workspaces, and every exchange recorded as evidence; run as a test account (the proxy adds the session to every request) |
| Traffic through Caido | **done**: browser capture (`browse`) records a real browser's traffic, API calls included, through the sandbox's recording proxy, as a test account if asked; `--import-traffic` records traffic captured in Caido (or a browser, Burp, ZAP) before the first round, as a HAR file or Judah's Caido exchange objects: in scope only, credentials removed, requests that carried credentials never re-sent; its endpoints seed the coverage frontier. Not yet offered on the /agent page |
| Model failover and provider rotation | **done** (run live against DeepSeek and OpenAI; not yet against a real Ollama): Anthropic profiles (`--llm-config`: keys by env var, base URL, workspace, model) with round-robin worker rotation and breakers (1/5/30 min) on rate limit, overload, 5xx, timeout, connection and credit errors; OpenAI, DeepSeek and Ollama (any OpenAI-compatible Chat Completions API) through a translating transport under the SDK, with the same failover, budgets and costs; a profile's `context_window` fits its requests to a small (local) model |
| Multi-account testing (identities) | **done**: accounts with session material and cookie jars, `as_identity`, `compare_identities` with marker and similarity signals, secrets never shown to the model, two-identity rule for access-control findings, identity in fingerprints; set on the CLI or the /agent page. Accounts can also log in with a username and password (form, JSON with a token, or a real browser), checked before the run and renewed with `relogin`; multi-factor and single sign-on logins not yet |
| Retest mode | **done**: `david retest` gives reproduced, fixed or inconclusive without a model and adds it to the finding's history in Judah; Validate replays proofs that need no account; a run's findings can be retested from the /agent page ("Retest findings", with the run's test accounts entered again), through the service's `POST /v1/runs/{id}/retest`, and the results land in each finding's retest history |
