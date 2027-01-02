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
| Audit of overbroad negative claims | Closing areas that were not really tested | **done**: a dead end without class, host and endpoint is refused; a fact such as "no SQL injection" that names no place is refused, and a closing summary that says it is marked; workers name what they left untested and the planner sees it each round; `claims.rs`, `steer.rs` |
| Every case ends demonstrated, ruled out or blocked | Silent gaps in a report | **done**: `coverage.rs`, `report.rs`; worked out from the graph for any ending, tested in `coverage_tests.rs` |
| Coverage frontier and discovery gate | Testing blind, missed surface | **done**: endpoints from pages, scripts and API descriptions are matched with the recorded traffic, so the planner sees each round what was never requested; one call sweeps the untouched read endpoints; the run cannot conclude while some were never requested, unless the planner says why; the report lists every input with the classes that fit it and whether the recorded traffic tests them, the planner sees the most valuable gaps each round, code runs the first injection tests on new inputs by itself while workers go on, and the run cannot conclude over serious gaps without a reason; `endpoints.rs`, `mapper.rs`, `sweep.rs`, `planner.rs`, `inputs.rs`, `coverage.rs`, `sweep_inputs.rs`. No word-list requirement |
| Goal split into objectives with proof | Ending on a summary alone | **done**: `set_objectives`, `close_objective`; met needs facts or findings, an effect on the target needs a confirmed finding, not met needs a reason; listed in the report; `objectives.rs` |
| Chains and variant sweeps from findings | Confirmed bugs not followed up | **done**: code lists the next step of each confirmed class and up to five related endpoints not yet tried for it, and asks for proof of unconfirmed or doubted findings; each has an id until an intent takes it on; its worker gets the finding; `follow.rs`. An intent that was cut off is handed on with its requests and facts, and each host is searched once for unnamed paths; `approach.rs`. One step at a time: no search for a path through several findings |
| Spend per host against results | Effort poured into one host | **done**, by requests, not cost: a host with most requests and few results is pointed out to the planner; `steer.rs` |

## Context and tokens

| Mechanism | What it saves | Status |
|---|---|---|
| Shared cached prompt prefix across workers | Re-read tokens | partial: identical system prompt and tools per role |
| Digests of old graph sections | Growing planner input | **done**: the overview keeps live work, findings and dead ends in full and collapses history to one-line summaries, then counts (bounded under 25k chars for a 200-intent, 600-fact run); `search_graph` and `graph_detail` read it back. Deterministic, no model call. |
| Spill large tool output to a file, recall on demand | Context size | **done**: responses are shown as a 4,000-byte preview; the full response stays in the ledger and `read_response` pages through or searches it |
| Worker transcript compaction | Context size | **done** (clearing, not summarizing): server-side `clear_tool_uses_20250919` past 60k input tokens keeps the newest 6 tool results, never clears records; compatible with preserved thinking because the API does the edit |
| Tool schemas loaded on demand, ranked by relevance | Prompt size | not needed yet (about 30 worker tools at most; to be measured) |
| Small model for closed yes/no decisions | Big-model calls | **done**: Claude Haiku 5.5 (`--decision-model`) settles borderline duplicate intents and duplicate findings that the deterministic rules cannot; structured output, low effort; falls back to "not the same" on any failure; tokens charged at its relative price |
| Layered budgets with a wrap-up reserve | Runaway cost | **done** |
| Cost per model in dollars | Knowing what a run cost | **done**: list-price table, usage and cost per model in the report |
| Workers reuse each other's results | Re-discovery | partial: any worker can search the graph and read any recorded response; no search over raw worker transcripts |

## Loop health

| Mechanism | What it saves | Status |
|---|---|---|
| Fail-loop and anti-poll guards | Wasted turns | **done** |
| Constant-response detection | Wasted turns | **done**, as advice: after five different inputs with one identical answer the worker is told to stop varying them; `ignored.rs` |
| Stop at environmental failure, remember it per engagement | Fighting a broken tool | **done**: a worker stops after 6 failures; hosts that stopped answering and sandbox tools that keep failing are shown to the planner and every new worker until they work again; `steer.rs`. The list of tools starts empty after a restart |
| Repair context for a failed proof | Real findings dropped | **done**: the first answer and the repeat are compared and one cause is named (ended session, one-time token, filter, rate limit, changed quote); `repair.rs` |
| Resume a run and its workers' transcripts; operator steering | Lost work, slow correction | **done**: `checkpoint.rs` saves state, traffic and transcripts per run; `david resume`, `POST /v1/runs/{id}/resume`, automatic after a David restart, button on the page; interrupted tool calls are never re-run on their own; tested in `resume_tests.rs`. Steering reaches the planner only |

## Network and evidence

| Mechanism | What it saves | Status |
|---|---|---|
| Findings verified against recorded traffic | False positives | **done** |
| Per-host governor: token bucket, concurrency cap, 429/503 backoff, short GET cache | Blocks, duplicate requests | **done**: `governor.rs` (bucket, in-flight cap, jitter, Retry-After or exponential backoff, refusal past `max_wait`), `--noise quiet/balanced/aggressive`; identical GET/HEAD answered from the earlier exchange for `--get-cache-secs` (headers in the key, so users never share) |
| Recording proxy for all agent traffic | Lost evidence | **done**: David's own requests go through one recorded path, and sandboxed tool traffic is recorded by probe-egress (HTTPS intercepted) and added to the same ledger |
| Browser for DOM XSS and JavaScript apps | Real vulnerabilities stay unverified | **done**: `open_in_browser` uses the probe sandbox's Chromium; code decides from a calculation whether injected script ran, and the proof check opens the page again; `browser.rs`, `crates/david-browser` |
| Blind injection shown only by time | Real vulnerabilities stay unverified | **done**: `test_delay` asks for 0, 2 and 5 seconds in turn; code decides whether the time follows, and the proof check runs the test again; `delay.rs` |
| Injection checks decided by code | Real vulnerabilities missed, turns wasted | **done**: `test_injection` asks true and false conditions in eight SQL contexts (AND only) and has templates and shells work out a product; the proof check runs the conditions again with new numbers; `try_values` compares up to 25 values in one call; `probe_body` tests what a JSON body must hold and which extra fields are taken; `probe.rs`, `inject.rs`. No NoSQL, LDAP or XPath conditions, and no way round filters |
| Callback server for blind vulnerabilities | Real vulnerabilities never seen | **done**: HTTP and optional DNS listener inside David; an address per request, callbacks recorded as evidence, proof repeated with a new address against a silent control; `callbacks.rs`. No second-stage files, no blind XSS yet |
| Passive signals, blind diffs, identity diffs over recorded traffic | Extra requests | **done**: identity diffs (`compare_identities`); leads from recorded traffic for the planner without a request or a model: reflected values, addresses, files and serialised objects in parameters, database errors and stack traces, secret fields, a value that breaks the server or slows it next to ones that work, objects only one account asked for, pages that refused a visitor and no account tried, a number that moves after a write (race); `signals.rs`, `leads.rs` |
| OpenID Connect and OAuth provider checks | Login flaws missed | **done** for the provider: `check_oidc` reads metadata and keys, changes one thing at a time in a working login request next to a control, and with leave tries codes, with the client's secret if the operator gave it; `checks/oidc.rs`. The application's side is a playbook, not a check |
| Race tools: last-byte sync, HTTP/2 single packet | Missed race bugs | **done**: `race_requests` sends 2 to 20 copies in one HTTP/2 packet where the server takes it, else last-byte sync over HTTP/1.1 and TLS; every copy recorded; `race.rs`, `h2.rs`. `confirm_race` proves one: a limit that holds in turn and breaks in at least two races, run again as proof and in a retest, which can also say that it is fixed; `confirm.rs`. One request copied, not different ones together |
| Ways past a filter | Vulnerabilities behind a firewall missed | **done**: `try_variants` (`variant.rs`, up to 13 ways for one place); a way counts only if the application still reads two harmless values through it, and injection tests, proofs and retests then use it |
| Raw requests, other hosts, refused pages | Whole bug classes missed | **done**: `raw_request`, `test_hosts` with the inner names answers give away, `test_refused_path`; `rawhttp.rs`, `raw.rs`. One request per connection, HTTP/1.1; no foreign public Host |
| Request smuggling and HTTP/2 downgrade | Whole bug class missed | **done** for detection: `test_smuggling` tries H2.CL, H2.TE, line breaks in HTTP/2 headers, and CL.TE and TE.CL with seven ways to hide the header; code decides by which probes are left waiting next to a control, and the proof check runs the test again; `smuggle.rs`, `desync.rs`. No exploitation, no raw request tool, no WAF differential |

## Prowl features to carry over

| Feature | Status |
|---|---|
| Independent verifier, typed proof, receipts, replay | partial: `proof.rs`, `prove.rs`: code sends the proof and a control again before a finding is confirmed, and keeps a receipt; Judah stores both requests, so Validate can replay them. The decision model then reads the evidence once; its doubt lowers the confidence to high and asks for a follow-up (`decide.rs`). Race bugs are proved by `confirm_race` |
| Scoped race probe with canaries and readback | **done**: `confirm_race` races something unused in every round and reads back, in code, what the server counted before and after |
| Specialists with skill packs and tool allowlists | partial: 25 playbooks per class or kind of target, written for David's tools; a worker gets the one for its intent and can read the others (`read_playbook`); an operator can add or replace some from a folder (`--playbooks-dir`); `playbooks.rs`. No tool allowlists |
| Governance: approvals, write ledger, autonomy limits | partial: write policy and `--authorized-by` |

## Platform integration (run from /agent, tied to the organization)

| Feature | Status |
|---|---|
| Launch from the /agent page, stream events over its WebSocket | **done**: `david serve` + backend bridge (`david_bridge.py`, `routes/david.py`); David option, target and write toggle on the page; thinking, tool calls, cost, steering and the final answer stream to the page; stop and steer reach the run |
| Sessions and findings stored against the user's organization | **done**: the session is an `AgentConversation` (mode `david`) for the user's organization; findings are ingested under the session's organization, never one David names. Interrupted runs can be resumed (see Loop health) |
| Tool execution through `probe-runner` / `probe-egress` | **done**: `scan_known_issues` (nuclei at the run's pace) and `run_command` (nuclei, httpx, katana, ffuf, sqlmap, nmap -sT, curl, python3...) with exact scope rules the relay enforces, write policy, refused flags, per-worker workspaces, and every exchange recorded as evidence |
| JavaScript analysis: lazy chunks, endpoints, source maps | **done**: `map_javascript` (`david-core/src/js.rs`, `jsmap.rs`) works out webpack, Vite and Next.js file names and lists the API the code uses. Missing: tracing user input to dangerous sinks |
| API fingerprinting | **done**, passive: `fingerprint_api` (`david-core/src/fingerprint.rs`) over the traffic ledger. Not covered: header order, malformed requests, favicon hashes, outside sources such as Shodan |
| Headless browser | **done**: `open_in_browser` runs steps in Chromium through `david-browser` (Rust, over the DevTools protocol) in the sandbox, with its traffic recorded, signed in as a test account when asked, and confirms DOM XSS. A person can take it over to sign an account in (`takeover.rs`, `ask_to_sign_in`) |
| Traffic through Caido | missing |
| Model failover and provider rotation | **done**: Claude, OpenAI (Responses API) and Ollama profiles; `provider.rs`, `translate.rs`; a conversation can change provider in the middle. Set in `--llm-config` (keys by env var, base URL, workspace, model) with round-robin worker rotation and breakers (1/5/30 min) on rate limit, overload, 5xx, timeout, connection and credit errors; no other API formats (Gemini, Chat Completions) |
| Multi-account testing (identities) | **done**: accounts with session material and cookie jars, accounts the run logs into itself (`save_identity`), `as_identity`, `compare_identities` with marker and similarity signals, secrets never shown to the model, two-identity rule for access-control findings, identity in fingerprints; set on the CLI or the /agent page. An account can come with a user name and password: David signs in by form, API or browser (`log_in`), renews the session, and stops after three refusals |
| Retest mode | partial: `david retest` gives reproduced, fixed or inconclusive without a model and adds it to the finding's history in Judah; Validate replays proofs that need no account. Missing: a retest with test accounts started from the page |

## ARTEX: what David does not do

- **Asset graph.** A pentest starts from Judah's assets, endpoints and known findings (`inventory.rs`, `david_inventory.py`); a black-box run on purpose does not. What a run discovers besides findings (hosts, web ports, endpoints, products, login pages, names of further hosts) goes back to the inventory when it ends (`discoveries.rs`, `david_discoveries.py`).
- **CVEs** are looked up at NVD (`cves.rs`); no other source, so those NVD has not tied to versions are missed.
- **Lessons across runs.** ARTEX collects them in shadow mode only, so they do not steer its runs either. David has none.
- **Asking the operator.** An ARTEX worker can ask a person to run a command and wait for the answer. In David a person can steer the planner and approve writes, and a worker can ask for a sign-in, but for nothing else.
- **Several raw requests on one connection**, and requests that two servers read differently. David refuses them on purpose: they can end up in other visitors' sessions.
- Android, binaries, CTF mode, chat bridges: not planned.
