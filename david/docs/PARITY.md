# David: parity tracker

David's goal is to be at least as fast and efficient as ARTEX, plus the parts
of Prowl that are better than ARTEX, written from scratch in Rust. ARTEX is
AGPL-3.0: we take its design, never its code.

"As efficient as ARTEX" is a claim to measure, not to assume. Each item lands
with tests, and the whole set is judged on the same Gin & Juice scorecard as
Prowl (wall time, cost, verified findings, false positives). The harness scores
David and ARTEX on that scorecard through `harness/local_harness/benchmark/`
(`agent_import.py` → `ginandjuice_scorecard.py --compare`); how to run it is in
`docs/DAVID_BENCHMARK.md`. Running the live comparison and recording the numbers
is the remaining step.

Status: **done**, **partial**, or **missing**.

## Scheduling and planning

| Mechanism | What it saves | Status |
|---|---|---|
| Planner never blocks workers; debounced, coalesced wake-ups | Idle worker slots | **done**: `scheduler.rs`, `engine.rs`; tested by `worker_starts_while_planner_round_is_still_running` |
| Refuse duplicate in-flight intents | Repeated work | **done**: fingerprint (class, host, endpoint with ids collapsed, parameter), else strict title similarity on the same host; `dedup.rs`, `planner.rs` |
| One state-changing worker per host at a time (mutation lease) | Workers clashing | **done**: lease taken on the first non-read request, held to the end of the intent; waiters give up after `--lease-wait-secs` |
| Registry of disproved ideas; reopen only with new evidence | Retrying dead ends | **done**: `record_dead_end` needs a fingerprintable claim and responses from that host; reopening needs a reason and request or fact ids the dead end did not cite |
| Audit of overbroad negative claims | Closing areas that were not really tested | partial: a dead end without class, host and endpoint is refused, and closes only its own fingerprint |
| Coverage frontier and discovery gate | Testing blind, missed surface | partial: per-run asset coverage, no gate |

## Context and tokens

| Mechanism | What it saves | Status |
|---|---|---|
| Shared cached prompt prefix across workers | Re-read tokens | partial: identical system prompt and tools per role |
| Digests of old graph sections | Growing planner input | **done**: the overview keeps live work, findings and dead ends in full and collapses history to one-line summaries, then counts (bounded under 25k chars for a 200-intent, 600-fact run); `search_graph` and `graph_detail` read it back. Deterministic, no model call. |
| Spill large tool output to a file, recall on demand | Context size | **done**: responses are shown as a 4,000-byte preview; the full response stays in the ledger and `read_response` pages through or searches it |
| Worker transcript compaction | Context size | **done** (clearing, not summarizing): server-side `clear_tool_uses_20250919` past 60k input tokens keeps the newest 6 tool results, never clears records; compatible with preserved thinking because the API does the edit |
| Tool schemas loaded on demand, ranked by relevance | Prompt size | not needed yet: all schemas are cached with the prompt |
| Small model for closed yes/no decisions | Big-model calls | **done**: Claude Haiku 5.5 (`--decision-model`) settles borderline duplicate intents and duplicate findings that the deterministic rules cannot; structured output, low effort; falls back to "not the same" on any failure; tokens charged at its relative price |
| Layered budgets with a wrap-up reserve | Runaway cost | **done** |
| Cost per model in dollars | Knowing what a run cost | **done**: list-price table, usage and cost per model in the report |
| Workers reuse each other's results | Re-discovery | partial: any worker can search the graph and read any recorded response; no search over raw worker transcripts |

## Loop health

| Mechanism | What it saves | Status |
|---|---|---|
| Fail-loop and anti-poll guards | Wasted turns | **done** |
| Constant-response detection | Wasted turns | missing |
| Stop at environmental failure, remember it per engagement | Fighting a broken tool | partial: stops after 6 failures, not remembered |
| Resume a run and its workers' transcripts; operator steering | Lost work, slow correction | **done**: `checkpoint.rs` saves state, traffic and transcripts per run; `david resume`, `POST /v1/runs/{id}/resume`, automatic after a David restart, button on the page; interrupted tool calls are never re-run on their own; tested in `resume_tests.rs`. Steering reaches the planner only |

## Network and evidence

| Mechanism | What it saves | Status |
|---|---|---|
| Findings verified against recorded traffic | False positives | **done** |
| Per-host governor: token bucket, concurrency cap, 429/503 backoff, short GET cache | Blocks, duplicate requests | **done**: `governor.rs` (bucket, in-flight cap, jitter, Retry-After or exponential backoff, refusal past `max_wait`), `--noise quiet/balanced/aggressive`; identical GET/HEAD answered from the earlier exchange for `--get-cache-secs` (headers in the key, so users never share) |
| Recording proxy for all agent traffic | Lost evidence | **done**: David's own requests go through one recorded path, and sandboxed tool traffic is recorded by probe-egress (HTTPS intercepted) and added to the same ledger |
| Passive signals, blind diffs, identity diffs over recorded traffic | Extra requests | **done**: `compare_identities`, and `analyze_traffic` (`traffic.rs`: signals, surface, object flow, AI endpoints, blind diffs), for workers and the planner |
| Race tools: last-byte sync, HTTP/2 single packet | Missed race bugs | **done**: `race_requests` releases 2 to 32 equal or different requests by last-byte sync (`race.rs`) or HTTP/2 single packet (`h2race.rs`), up to 25 rounds; single packet is tested over h2c only, not yet over TLS |
| Raw HTTP: exact bytes, request smuggling probes, WAF differentials | Bugs an HTTP library hides | **done**: `raw_http` (`wire.rs`, `wirelab.rs`). Stricter than ARTEX: a Host outside the scope is refused |
| Out-of-band callbacks | Missed blind bugs | partial: `oob.rs`, HTTP only; confirmed by a fresh token; DNS callbacks missing |
| Browser | Missed client-side bugs | partial: `browser` in the sandbox with state kept between calls; no live takeover by a person |
| Attack chains from proven capabilities | Missed multi-step attacks | **done**: discovery and reporting. `capability.rs` maps a confirmed finding's class to a primitive and a table of escalation steps (sqli_to_auth, read_to_secrets, ssrf_to_internal, upload_to_exec, xss_to_account, ssti_to_exec, xxe_to_read_or_ssrf, exec_to_impact, secret_to_access, redirect_to_takeover, authz_matrix); the planner is shown unpursued escalations each round and dispatches the next step from the finding's node, and the graph links finding→intent→finding (`Escalates`), derived only from confirmed classes, never prose, each step proved on its own. Once a sequence is proved, `record_chain` (`graph.rs`, `planner.rs`) packages it into an ordered chain reported to Judah as an `attack-chain` finding with combined impact, confirmed only when a worker demonstrated the whole chain end to end, else a lead. Both the discovered lineage and the composed chains render in `report.md` |
| Skills, MCP servers, source review, Ghidra, Android | Wider targets | missing |
| Approval rules and target gate | Operator time | partial: `--writes ask` asks each time |

## Prowl features to carry over

| Feature | Status |
|---|---|
| Independent verifier, typed proof, receipts, replay | partial: `proof.rs`, `prove.rs`: code sends the proof and a control again before a finding is confirmed, and keeps a receipt; Judah stores both requests, so Validate can replay them. Blind bugs are proved by a second callback. Missing: checks for timing and race bugs, which stay unverified |
| Scoped race probe with canaries and readback | missing |
| Specialists with skill packs and tool allowlists | missing |
| Governance: approvals, write ledger, autonomy limits | partial: write policy and `--authorized-by` |

## Platform integration (run from /agent, tied to the organization)

| Feature | Status |
|---|---|
| Launch from the /agent page, stream events over its WebSocket | **done**: `david serve` + backend bridge (`david_bridge.py`, `routes/david.py`); David option, target and write toggle on the page; thinking, tool calls, cost, steering and the final answer stream to the page; stop and steer reach the run |
| Sessions and findings stored against the user's organization | **done**: the session is an `AgentConversation` (mode `david`) for the user's organization; findings are ingested under the session's organization, never one David names. Run state itself is not resumable after a restart |
| Tool execution through `probe-runner` / `probe-egress` | **done**: `run_command` (sqlmap, ffuf, nuclei, httpx, katana, nmap -sT, curl, python3...) with exact scope rules the relay enforces, write policy, refused flags, per-worker workspaces, and every exchange recorded as evidence |
| Traffic through Caido | missing |
| Model failover and provider rotation | partial: Anthropic profiles (`--llm-config`: keys by env var, base URL, workspace, model) with round-robin worker rotation and breakers (1/5/30 min) on rate limit, overload, 5xx, timeout, connection and credit errors; OpenAI and Ollama need a message translation layer, not built |
| Multi-account testing (identities) | **done**: accounts with session material and cookie jars, `as_identity`, `compare_identities` with marker and similarity signals, secrets never shown to the model, two-identity rule for access-control findings, identity in fingerprints; set on the CLI or the /agent page. Login from username and password not yet |
| Retest mode | partial: `david retest` gives reproduced, fixed or inconclusive without a model and adds it to the finding's history in Judah; Validate replays proofs that need no account. Missing: a retest with test accounts started from the page |
