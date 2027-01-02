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
| One state-changing worker per host at a time (mutation lease) | Workers clashing | **done**: lease taken for a non-read request and held through the worker's next turn; a steady writer gives way after four turns; waiters queue in order and give up after `--lease-wait-secs` |
| Registry of disproved ideas; reopen only with new evidence | Retrying dead ends | **done**: `record_dead_end` needs a fingerprintable claim and responses from that host; reopening needs a reason and request or fact ids the dead end did not cite |
| Audit of overbroad negative claims | Closing areas that were not really tested | partial: a dead end without class, host and endpoint is refused, and closes only its own fingerprint |
| Coverage frontier and discovery gate | Testing blind, missed surface | **done**: endpoints are read from pages, scripts (in full, with the scripts they load) and API descriptions, and matched with the recorded traffic, so the planner sees each round what was never requested; one tool call sweeps the untouched read endpoints and shows the planner what answered; untouched hosts and endpoints keep a run from ending, once each or, in coverage mode, until settled; `endpoints.rs`, `mapper.rs`, `sweep.rs`, `gate.rs` |
| Goals split from the request, operator limits, proof per goal | Stopping on a summary, missed goals | **done**: `goals.rs`, `david-core/src/objective.rs`; code refuses unconfirmed findings and facts without quotes; tested in `goal_tests.rs` |
| Suggested attack chains from confirmed results | Missed follow-ups, planner re-deriving next steps | **done**: `david-core/src/leads.rs` works out next steps per class and pairs on one host, from confirmed findings and facts marked with what they give; shown to the planner as numbered leads; steps that change data held back while writes are denied; an unfollowed next-step lead holds the run up once; tested in `leads.rs` and `e2e_tests.rs` |
| Structured handoffs between workers | Lost context, repeated work | **done**: `finish_intent` carries ruled-out, noticed and next lists, request ids checked against the ledger; stored on the intent, shown in the overview and the next worker's brief (with the parent fact or finding in full); each idea becomes a lead; `leads.rs::Handoff`, `worker.rs` |

## Context and tokens

| Mechanism | What it saves | Status |
|---|---|---|
| Shared cached prompt prefix across workers | Re-read tokens | partial: identical system prompt and tools per role |
| Digests of old graph sections | Growing planner input | **done**: the overview keeps live work, findings and dead ends in full and collapses history to one-line summaries, then counts (bounded under 25k chars for a 200-intent, 600-fact run); `search_graph` and `graph_detail` read it back. Deterministic, no model call. |
| Spill large tool output to a file, recall on demand | Context size | **done**: responses are shown as a 4,000-byte preview; the full response stays in the ledger and `read_response` pages through or searches it |
| Worker transcript compaction | Context size | **done** (clearing, not summarizing): server-side `clear_tool_uses_20250919` past 60k input tokens keeps the newest 6 tool results, never clears records; compatible with preserved thinking because the API does the edit |
| Tool schemas loaded on demand, ranked by relevance | Prompt size | not needed yet (5 tools) |
| Small model for closed yes/no decisions | Big-model calls | **done**: Claude Haiku 5.5 (`--decision-model`) settles borderline duplicate intents and duplicate findings that the deterministic rules cannot; structured output, low effort; falls back to "not the same" on any failure; tokens charged at its relative price |
| Layered budgets with a wrap-up reserve | Runaway cost | **done** |
| Cost per model in dollars | Knowing what a run cost | **done**: list-price table, usage and cost per model in the report |
| Workers reuse each other's results | Re-discovery | partial: any worker can search the graph and read any recorded response; no search over raw worker transcripts |

## Loop health

| Mechanism | What it saves | Status |
|---|---|---|
| Fail-loop and anti-poll guards | Wasted turns | **done** |
| Constant-response and decoy detection | Wasted turns | **done**: `sameness.rs`; a worker is told after 6 and 12 different requests with one answer and stopped after 20; a host that gives one page for 6 paths is named to workers and planner; tested in `account_tests.rs` |
| CVE lookup by number | Testing what cannot apply, wrong numbers from memory | **done**: `lookup_cve` (`cve.rs`) for planner and workers; takes a CVE number only, never anything about the target; NVD record with affected versions, CISA's catalog and references; proof rules in the prompt and `published-cves.md`; tested in `cve_tests.rs` |
| OpenID Connect and OAuth checks | Hand-testing each redirect and PKCE variant | **done**: `check_oidc` (`oidc.rs`): metadata, keys, redirect address, PKCE and response type variants against an unknown client, code reuse and verifier checks; public clients only; the client side is a skill (`oidc.md`), not code |
| Stop at environmental failure, remember it per engagement | Fighting a broken tool | partial: stops after 6 failures, not remembered |
| Resume a run and its workers' transcripts; operator steering | Lost work, slow correction | **done**: `checkpoint.rs` saves state, traffic and transcripts per run; `david resume`, `POST /v1/runs/{id}/resume`, automatic after a David restart, button on the page; interrupted tool calls are never re-run on their own; tested in `resume_tests.rs`. Steering reaches the planner only |

## Network and evidence

| Mechanism | What it saves | Status |
|---|---|---|
| Findings verified against recorded traffic | False positives | **done** |
| Per-host governor: token bucket, concurrency cap, 429/503 backoff, short GET cache | Blocks, duplicate requests | **done**: `governor.rs` (bucket, in-flight cap, jitter, Retry-After or exponential backoff, refusal past `max_wait`), `--noise quiet/balanced/aggressive`; identical GET/HEAD answered from the earlier exchange for `--get-cache-secs` (headers in the key, so users never share) |
| Recording proxy for all agent traffic | Lost evidence | **done**: David's own requests go through one recorded path, and sandboxed tool traffic is recorded by probe-egress (HTTPS intercepted) and added to the same ledger |
| Browser for DOM XSS and JavaScript apps | Real vulnerabilities stay unverified | **done**: `open_in_browser` uses the probe sandbox's Chromium; code decides from a calculation whether injected script ran, and the proof check opens the page again; `browser.rs`, `browse.py` |
| Callback server for blind vulnerabilities | Real vulnerabilities never seen | **done**: HTTP and optional DNS listener inside David; an address per request, callbacks recorded as evidence, proof repeated with a new address against a silent control; `callbacks.rs`. No second-stage files, no blind XSS yet |
| Passive signals, blind diffs, identity diffs over recorded traffic | Extra requests | **done**: passive signals (`signals.rs`, leads from recorded traffic and parameter names), identity diffs (`compare_identities`), and blind diffs by condition and by delay (`check_blind`; `trial.rs`, `trials.rs`), which send requests of their own |
| Variant sweep: the same flaw in neighbouring routes | Repeated bugs missed | **done**: `offer_siblings` in `leads.rs`; up to eight untested routes of the same resource, parameter or shape per confirmed flaw |
| Session renewal in the middle of a run | False dead ends after a session ends | **done** for accounts David logged into: `renew.rs` tells an ended session from a refusal, sends the recorded login once more and repeats the request; configured accounts with a password are logged in again; races, controlled tests after their first request, and proof repeats do not renew |
| Race tools: last-byte sync, HTTP/2 single packet | Missed race bugs | **done**: `race_requests` completes 2 to 20 copies with one write over HTTP/2 where the server offers it (`race_h2.rs`), or else last-byte sync over HTTP/1.1; every copy recorded; `confirm_race` confirms one against the same requests in turn, twice, each round from fresh state; tested in `trial_tests.rs` |
| Known-issue scanning and coded checks | Slow hand-testing of known exposures | **done**: `scan_known_issues` runs nuclei's pinned offline templates in the sandbox (dos/intrusive/fuzz/brute-force excluded, at the run's pace, in scope, recorded), says when a scan was cut short, and presents matches as leads; `check_jwt` (local HS256 crack), `check_graphql` (introspection, GET, batching) and `check_fields` (mass assignment vs two random-named controls) do fixed checks in code; `discover_paths` runs an embedded wordlist calibrated against a miss; tested in `check_tests.rs`; `checks.rs`, `jwt.rs`, `sandbox.rs`, `wordlists/` |

## Prowl features to carry over

| Feature | Status |
|---|---|
| Independent verifier, typed proof, receipts, replay | partial: `proof.rs`, `prove.rs`: code sends the proof and a control again before a finding is confirmed, and keeps a receipt; Judah stores both requests, so Validate can replay them. Blind, timing and race bugs are confirmed by controlled tests (`trial.rs`), which only David can repeat |
| Scoped race probe with canaries and readback | partial: `confirm_race` starts each round from fresh state; it counts answers and does not read the result back |
| Specialists with skill packs and tool allowlists | partial: loadable skills (`skills/*.md`, embedded, `--skills-dir` for the operator's own) indexed in the worker prompt, read with `load_skill`, and put in a brief by the planner; `skills.rs`. Workers still share one tool set rather than a per-specialist allowlist |
| Governance: approvals, write ledger, autonomy limits | partial: write policy and `--authorized-by` |

## Platform integration (run from /agent, tied to the organization)

| Feature | Status |
|---|---|
| Launch from the /agent page, stream events over its WebSocket | **done**: `david serve` + backend bridge (`david_bridge.py`, `routes/david.py`); David option, target and write toggle on the page; thinking, tool calls, cost, steering and the final answer stream to the page; stop and steer reach the run |
| Sessions and findings stored against the user's organization | **done**: the session is an `AgentConversation` (mode `david`) for the user's organization; findings are ingested under the session's organization, never one David names. |
| Tool execution through `probe-runner` / `probe-egress` | **done**: `run_command` (sqlmap, ffuf, nmap -sT, curl, python3...) with exact scope rules the relay enforces, write policy, refused flags, per-worker workspaces, and every exchange recorded as evidence |
| Traffic through Caido | missing |
| Model failover and provider rotation | partial: Anthropic profiles (`--llm-config`: keys by env var, base URL, workspace, model) with round-robin worker rotation and breakers (1/5/30 min) on rate limit, overload, 5xx, timeout, connection and credit errors; OpenAI and Ollama need a message translation layer, not built |
| Multi-account testing (identities) | **done**: accounts with session material and cookie jars, accounts the run logs into itself (`save_identity`), `as_identity`, `compare_identities` with marker and similarity signals, secrets never shown to the model, two-identity rule for access-control findings, identity in fingerprints; set on the CLI or the /agent page. Login from username and password, by form or JSON (`logins.rs`), at the start and when a session ends; no second factor |
| Retest mode | partial: `david retest` gives reproduced, fixed or inconclusive without a model and adds it to the finding's history in Judah; Validate replays proofs that need no account. Missing: a retest with test accounts started from the page |
