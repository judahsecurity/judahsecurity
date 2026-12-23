# David

David is Judah's autonomous penetration-testing agent, written in Rust. A
planner breaks an engagement goal into intents. Workers each take one intent,
test in-scope hosts over HTTP, and write facts and findings back. A finding is
marked confirmed only when its quotes appear verbatim in the recorded responses
it cites, David's own code gets the same result by sending those requests again,
and a harmless control request does not show it. Findings go to the Judah backend through the same ingest
API that Aegis Vanguard uses.

## How a run works

```
            ┌──────────── exploration graph ────────────┐
            │ goal ─spawns→ intent ─yields→ fact         │
            │                  └──proves→ finding        │
            │ asset coverage: host → intents, requests   │
            └────────────▲─────────────────┬────────────┘
       writes facts,     │                 │ overview each round
       findings, status  │                 ▼
   ┌──────────┐  claims  ┌──────────────────────┐
   │ workers  │◀─intent──│ planner (fresh round │
   │ (N at    │          │ on every wake-up)    │
   │  a time) │          └──────────────────────┘
   └────┬─────┘
        │ http_request / dns_lookup
        ▼
   scope check → write approval → per-host pacing → guarded DNS
        │
        ▼
   target ──response──▶ traffic ledger (r1, r2, ...) ──▶ evidence check
                                                          │
                                         Judah /api/v1/ingest/findings
```

- **Planner.** The planner runs as its own task and never holds up workers.
  When a worker finishes, the planner wakes after a short debounce
  (`--planner-debounce-ms`, default 1500), so several completions are handled
  in one round. Completions during a round schedule one follow-up round. Each
  round reads a fresh overview of the graph: every intent with its outcome, the
  facts, the findings, and which assets are still untested. It can dispatch
  intents, keep plan notes across rounds, or end the engagement with
  `prove_goal`. Each round is a new, short conversation, so its context does not
  grow over a long run.
- **Scheduling.** A free worker slot claims the next queued intent at once,
  including an intent the planner queued a moment ago in a round that is still
  running. The run ends when nothing is running, nothing is queued, and the
  planner has seen every completion without queuing anything new. Intents still
  queued when the planner concludes are recorded as skipped.
- **Workers.** A worker gets one intent and a snapshot of the graph. It has
  `http_request`, `race_requests`, `race_test`, `blind_test`, `read_response`,
  `search_traffic`, `dns_lookup`, `search_graph`, `graph_detail`, `record_fact`, `record_dead_end`,
  `record_finding` and `finish_intent`, and runs until it finishes or hits its turn or token cap.
- **Context.** A response is shown as a 4,000-byte preview; the full response
  stays in the traffic ledger, and `read_response` pages through or searches
  it, for any worker's request. The overview keeps live work, findings and dead
  ends in full and collapses older history to one-line summaries and counts;
  `search_graph` and `graph_detail` read it back. In a worker's conversation,
  the API clears old tool results once input passes 60,000 tokens, keeping the
  newest six and never the records.
- **Evidence.** Every request and response is stored in the traffic ledger with
  an id. `record_finding` must cite ids and quote strings of at least 8
  characters copied from those responses. If the finding passes the proof check
  below, it goes to Judah as `[CONFIRMED]` with confidence `confirmed`, carrying
  the raw requests and responses. Otherwise it goes as unverified, with the
  reason.

### Proof and control

A quote shows that a response said something once. To confirm a finding, David
also needs `control_request_id`: a harmless version of the request (a normal
value in the same parameter, the account's own object) whose response does not
contain the quotes. When the finding is recorded, code, not the model:

1. sends every cited request that holds a quote again, as the same test account
   and never from the read cache. The status and every quote must come back;
2. sends the control again. It must answer as it did, without the quotes.

Both must hold for `[CONFIRMED]`. The receipt (what was sent, what came back, the
verdict and why) is kept with the finding. Repeats pass the same scope check,
pacing and recording as any request, and one that changes data also needs the
write policy and the host's write lock.

Some real vulnerabilities cannot be confirmed this way: a one-time coupon, a
missing header. They are reported as unverified with the reason, so a person can judge them.

### Blind bugs

`blind_test` is for an injection whose result never shows in a response. The
worker writes the request with placeholders and David does the rest:

- **Condition**: `1 AND {a}>{b}`. David fills in random numbers that make it
  true or false, sends 16 requests in random order and looks for something
  that appears on one side every time and on the other never.
- **Delay**: `SLEEP({delay})`. Three requests with no delay, two each with two
  different delays. The answer time has to follow each of them.

It stops at the first request that does not fit. The comparison is a ledger
entry of its own, with the method `COMPARE`. A finding that cites it is
confirmed by making the whole comparison again with new numbers, and a retest
does the same. A test with any method other than GET, HEAD or OPTIONS needs
write permission, like any write.

### Race bugs

`race_test` proves a race. What a race leaves behind can be shown only once on
one object, so every trial works on a new one: `{canary}` is a word David makes
up for each trial, or a `setup` request creates the object and its id fills
`{made}`. A trial sends 2 to 10 copies and counts how often they took effect, on
a page that lists the result (`readback`) or, without one, by how many copies
got the answer the first one gets.

One trial sends the copies one after another and shows the limit. Up to five
send them at once; two must go over that limit, and one after another must
still give the same at the end. The entry (method `RACE`) is cited like any
request, and made anew when the finding is checked or retested. The objects
stay on the target.

### What was not tested

David builds a map of the target from its own traffic: links, forms, scripts,
`robots.txt`, sitemaps and API descriptions (`surface.rs`). A page counts as
tried once it was requested, a parameter once it was sent with two different
values. The planner sees what is open. If it wants to conclude while something
is, it is refused once with the list; after that it has to give a reason, which
the report prints with the list.

### What later workers are told

- Programs the sandbox lacks, a sandbox that is down, and hosts that stopped
  answering, until that changes.
- Dead ends. One is recorded only if the cited requests went to that endpoint
  and sent the parameter with at least two different values.
- `search_traffic` finds any recorded request of the run, by any worker.

### Leads from recorded traffic

David reads every recorded response once, without sending anything, for signs
of a bug: database errors, stack traces, input that comes back unescaped, keys,
open directories, parameters that hold a URL or a file name, and more
(`signals.rs`). The worker whose request showed one is told at once. The
planner sees those no intent has taken up, and the report lists what is left.
A lead is never proof.

The same scan notices answers that never change: one page for many paths (a
catch-all), or many different requests in a row to one endpoint with the same
answer. The worker is then told to change its approach.

### Specialists

Each intent goes to a worker with a lane: guidance on how to test it and what
proves it, and only the tools that serve it.

| Specialist | For | Tools besides the common ones |
|---|---|---|
| `recon` (reads only) | hosts, pages, endpoints, technologies | browser, commands |
| `injection` | SQL, NoSQL, command, template, XXE, deserialization | blind tests, commands |
| `server-side` | SSRF, path traversal, file upload | commands |
| `client-side` | XSS, open redirect, CSRF, CORS, prototype pollution | browser |
| `access-control` | IDOR, privilege escalation, GraphQL | account comparison, browser |
| `authentication` | login, tokens, reset and sign-up | account comparison, browser, commands |
| `business-logic` | races, limits, prices, workflow steps | races and race tests, account comparison, browser |
| `exposure` (reads only) | exposed files, misconfiguration, old versions | browser, commands |
| `http-protocol` | cache poisoning, smuggling, as leads | commands |
| `general` | anything else | all |

- The planner names one, or it follows from the vulnerability class. A class
  the planner states wins over a specialist it does not belong to.
- The limits are enforced in code. A tool outside the lane is refused, and
  `recon` and `exposure` send only GET and HEAD even if the run allows writes.
- A worker that sees something outside its lane records a fact, and the planner
  sends the right one.
- The guidance is in `crates/david/src/specialists.rs`. The report shows which
  specialist took each intent.

## Safety controls

| Control | What it does |
|---|---|
| Scope | Exact hosts, IPs and `*.domain` rules, plus `--exclude`. Anything else is refused before any packet is sent. |
| Redirects | Never followed automatically. The model sees `Location`, and following it is a new request that is checked again. |
| Internal addresses | The resolver drops loopback, private, link-local, CGNAT and metadata addresses, so an in-scope name that points inside the network cannot be used to reach it. `--allow-internal` turns this off for lab targets. |
| Writes | `--writes deny` allows only GET, HEAD and OPTIONS. `ask` (the default) asks for each other request: on the terminal, or on the /agent page. No answer within 15 minutes is a no. `allow` allows every method. A run sends at most `--max-writes` (default 500) such requests. The report lists all of them and who allowed or declined what. |
| Traffic governor | Per host: a token bucket, a cap on requests in flight, jitter, and backoff on 429/503 that honours `Retry-After`; a host that asks for a long pause is left alone and the worker is told to move on. `--noise quiet`, `balanced` (default) or `aggressive`. An identical GET or HEAD within `--get-cache-secs` (default 15) is answered from the earlier response, which keeps its request id; requests with different headers, such as another user's token, are always sent. The report lists requests and throttles per host. |
| Race tests | `race_requests` sends 2 to 20 copies that arrive together. Where an https server speaks HTTP/2, all copies share one connection and their last frames leave in one write; otherwise each has its own HTTP/1.1 connection and the last bytes are released together. The result says which was used. Each copy is recorded with its own request id. A state-changing race needs write permission and the host's lock, like any write. Race connections go directly to the target, not through an HTTP proxy. |
| Repeated work | The planner cannot queue an intent while the same work is queued or running, or repeat a disproved idea without new evidence. Only one intent at a time may change state on a host (`--lease-wait-secs`, default 30). |
| Budgets | Run and per-intent caps on tokens and turns. A reserve is kept so the planner can always write its conclusion. |
| Loop guard | The same failing call is refused after 2 tries, the same call after 4, and 6 failures in a row end the intent. |
| Untrusted output | Target responses are wrapped in markers carrying a per-run nonce. The prompts say text inside them is data, never instructions. |
| Authorization | `--authorized-by` is required and recorded in the run's report. |

## Running it

```bash
cd david
cargo build --release
```

Check the setup first. This asks every model for one tool call, tries the
sandbox, logs the test accounts in and opens the target's first page:

```bash
ANTHROPIC_API_KEY=... ./target/release/david preflight --target app.example.com
```

A dry run writes everything locally and reports nothing to Judah:

```bash
ANTHROPIC_API_KEY=... ./target/release/david run \
  --target app.example.com \
  --scope app.example.com --scope '*.example.com' --exclude vpn.example.com \
  --authorized-by "ENG-1234, signed by J. Smith" \
  --writes deny
```

To report to Judah, create an agent key once as an admin. The default scopes
are `ingest:findings` and `ingest:heartbeat`:

```bash
curl -X POST "$JUDAH/api/v1/ingest/api-keys" -H "Authorization: Bearer $ADMIN_JWT" \
  -H 'content-type: application/json' -d '{"name": "david", "agent_type": "david"}'
```

Then set `JUDAH_API_URL` and `JUDAH_API_KEY`. With Docker Compose, the `david`
service is behind a profile and never starts on `up`:

```bash
docker compose --profile david run --rm david run \
  --target app.example.com --scope app.example.com --authorized-by "ENG-1234"
```

Use `david check-scope --scope '*.example.com' https://a.example.com/x evil.com`
to test scope rules without sending anything.

Each run writes `david-runs/<time>-<target>/` with `report.md`, `findings.json`,
`graph.json`, `traffic.jsonl` (every request and response) and
`reported.jsonl` (exactly what was sent to Judah).

### Resuming a run

David saves its progress as it goes, so a run survives a crash, a restart or
Ctrl-C:

```bash
./target/release/david resume david-runs/20260101T120000Z-app.example.com \
  --resumed-by "J. Smith"
```

- Target, scope, write policy, limits and the authorization come from the saved
  run and cannot be changed. Tokens, turns and cost already used still count.
- Workers continue their saved conversation. A tool call that was running when
  David went down is **not** run again: the worker is told what was recorded and
  to check with a read-only request before repeating anything that changes state.
- Findings Judah already accepted are not sent again.
- Finished runs cannot be resumed, nor can a run another process still holds.
  Each resume is listed in `report.md`.

Progress is in the run's directory: `state.json`, `traffic.jsonl` and
`workers/`. These files hold target data and session tokens; they are readable
by David's user only. The backend's callback token and model keys are never in
them. Neither are test account sessions: a run that used accounts needs the same
`--identities` (or the **Test accounts** box) to resume, with sessions that still
work. Starting a run again under the same id keeps the earlier files in
`<id>.1`, `<id>.2` and so on.

### Retesting findings

`david retest` runs the same check on the findings of a saved run, finished or
not, to see whether they were fixed. It uses no model:

```bash
./target/release/david retest david-runs/20260101T120000Z-app.example.com \
  --finding n4 --retested-by "J. Smith"
```

| Verdict | Meaning |
|---|---|
| reproduced | The proof worked again and the control did not show it. An unverified finding becomes confirmed. |
| fixed | The proof no longer works, and the control still answers normally. |
| inconclusive | Neither can be said, with the reason: the target is down or blocks, a session expired, only part of the proof works, an account is missing, or the finding has no control. |

- Without `--finding`, every finding of the run is checked.
- The run's scope, exclusions and write policy apply. Findings proved with test
  accounts need the same `--identities`.
- Results go to `retest-<n>.json` (with the traffic), `findings.json`,
  `report.md`, and to Judah if `JUDAH_API_URL` is set. The run's own traffic log
  is not changed, so an interrupted run can still be resumed.
- In Judah the result is added to the finding's retest history. The status
  changes only if `AGENT_RETEST_UPDATES_STATUS` is on, and never for a finding a
  person accepted or marked as a false positive.

Judah's **Validate** button replays a confirmed David finding too, if its proof
needs no account and only reads. **Retest David findings** on the /agent page does
the rest: it runs this check on a saved run's findings, with the accounts from
the **Test accounts** box.

## Sandboxed tools

With `DAVID_SANDBOX_URL` and `DAVID_SANDBOX_TOKEN` set (compose sets them from
`AGENT_PROBE_RUNNER_URL` and `AGENT_PROBE_RUNNER_TOKEN`), workers get
`run_command`: a shell command run in Judah's probe sandbox, with curl, wget,
jq, sqlmap, ffuf, python3, nmap (TCP connect scans through `proxychains4`) and
nc. Each worker has its own workspace, so files persist between its commands.

- The command runs as an unprivileged user in `probe-runner`, on a network
  whose only way out is `probe-egress`.
- David sends the run's scope as exact rules (`scope_rules`): exact hosts,
  subdomain rules without the apex, and exclusions. The relay matches them
  exactly, so a tool can reach no more than David's own requests can. David
  checks the relay's `/healthz` for this feature first and sends no job to a
  relay without it.
- With writes denied, the relay lets only GET and HEAD out and closes the
  raw-TCP lane. With writes allowed, the worker first takes the host's write
  lock. In `ask` mode the operator is asked once per command, and a "no" runs
  it read-only.
- Commands that are destructive or cannot work are refused before they are
  sent: sqlmap's OS-shell, file-write and `--risk 3` options, `--dump-all`,
  brute-force tools, nmap's brute/dos/exploit scripts, and raw-packet scans.
- Every HTTP exchange the tool makes is recorded by the relay (HTTPS
  included) and added to the traffic ledger with its own request id, so a
  finding found with sqlmap is cited and verified like any other. The
  exchanges count toward the host's traffic statistics and 429/503 backoff.

### The browser

If the sandbox has its browser (`DAVID_SANDBOX_BROWSER`, on by default; compose
sets it from `AGENT_SANDBOX_BROWSER`), workers also get `browse`: open a page in
Chromium, run its scripts and carry out up to 20 steps (go to, click, fill,
press, select, wait).

- The model gives steps, never code. David's own script (`browser.py`) carries
  them out, so an account's session is never in the reach of a script the model
  wrote.
- Scope and write policy are the same as for `run_command`. Every request the
  page makes goes through the relay and into the ledger, except images, fonts
  and styles.
- The visit is an entry of its own, with the method `BROWSER`: the dialogs the
  page opened, its console and its text. It can be cited, used as a control,
  repeated before a finding is confirmed, and repeated by `david retest`.
- **XSS** cited from a visit is confirmed only by the text of a dialog that the
  payload opened, both times. A payload that is merely displayed is no proof.
- The relay needs the `probe-egress` image from this version or later for pages
  that call an API on another host while writes are denied (`OPTIONS`
  preflights).

## Multi-account testing

Give David test accounts and it tests access control: whether one account can
read or change what belongs to another.

- **Accounts.** Each has a name, session material (headers such as
  `Authorization`, and cookies), notes, and markers: non-secret strings that
  belong to it, such as its email or an order number it owns. On the CLI,
  `--identities accounts.json` (values may be `env:NAME`); on the /agent
  page, the **Test accounts** box in David mode. Over the service API only
  literal values are accepted.
- **Logins.** Instead of a session, an account may have a `login`, and David
  logs it in before the first worker starts:

  ```json
  [{"name": "alice", "markers": ["alice@example.com"],
    "login": {"url": "https://app.example.com/login",
              "username": "alice@example.com", "password": "env:ALICE_PASSWORD",
              "totp_secret": "env:ALICE_TOTP",
              "check_url": "https://app.example.com/account",
              "check_text": "alice@example.com"}}]
  ```

  By default the sandbox's browser does it, which also works for pages built by
  script; without a browser David sends the page's HTML form. `"mode"` can be
  `form`, `json` (posts the credentials to an API and uses the token it
  returns) or `browser`. Field names can be given where they are unusual
  (`username_field`, `password_field`, `totp_field`), and more `fields`.
  - Give a `check_url`: a page that only a logged-in account can open, with
    `check_text` that only it sees there. David then knows that the login
    worked, and can tell an ended session from a refusal. Without one it goes
    by signs, such as a new session cookie.
  - The credentials are sent once per login. An account whose login fails is
    not used in the run and not tried again, so it is not locked out; the page
    and the log say why, and the run goes on without it.
  - When a session ends during a run, David logs in again and repeats a request
    that only read. One that changes data is not repeated; the worker is told.
  - A login may POST although the run denies writes, but only to the login page
    and to paths that look like a login, or that you list in `post_paths`.
  - Hosts the login needs, such as a single sign-on provider, must be in scope.
    CAPTCHAs, passkeys and codes sent by email or text message are not
    supported: give a session for those accounts.
- **Secrets stay out of the model.** Workers name an account
  (`as_identity`), and its session is added when the request is sent. Every
  recorded request and response has the values replaced with labels such as
  `[alice: Authorization]`, including session cookies the target issues and
  tokens it echoes back, even in anonymous responses. The page sends accounts
  with the query only; they are never saved with the conversation.
- **Cookie jars.** Each account's cookies follow `Set-Cookie`, so a login
  made as an account keeps its session.
- **`compare_identities`** sends one request as 2 to 6 accounts (and
  anonymous), records each response, and reports deterministic signals:
  EXPOSED when another account's response contains the owner's marker, SAME
  CONTENT when it matches the owner's, DENIED when it was refused.
- **Code decides.** An access-control finding (IDOR, broken access control,
  auth bypass) is confirmed only when its cited requests were made as at least
  two identities (anonymous counts as one) and a quote appears in both. The
  control is a request the other account is allowed to make.
  Intents and dead ends carry the identity in their fingerprint, so a dead end
  found as one account leaves the others open.

## On the /agent page

`david serve` runs David as a service that Judah's backend starts runs on.
Pick **David** in the agent menu on `/agent`, enter the target host, and
choose what happens to **Writes** (requests other than GET, HEAD and OPTIONS):
refuse them, ask you each time, or allow them.

- The backend owns the user, organization and session. It starts a run with
  the page's session id, the target and its scope (the target host plus any
  hosts the page sends), and records who started it as the run's
  authorization.
- David posts the run's events to `/api/v1/agent/david/callback/{session}`
  with a per-run token the backend issued. Planner thoughts, tool calls, cost
  and steering show on the page as they happen; findings are filed under the
  session's organization through the same ingestion path as other agents;
  the final answer is saved to the conversation.
- **Stop** and **Steer** on the page reach the run. A steer is shown to the
  planner as an operator note and wakes it at once. Workers that are running get
  it with their next tool result.
- The callback address is the service's own setting (`DAVID_CALLBACK_BASE`),
  never taken from a request. Requests to private or internal addresses are
  always refused in service mode.
- If David restarts, the backend notices within about 15 seconds and resumes
  the run, up to three times.
- If the backend stops accepting a run's events (it restarted, or the
  session is gone), David stops the run. Like a run stopped with **Stop**, it
  can then be continued with **Resume David run** on the page.

Service endpoints, all but `/healthz` behind `Authorization: Bearer
$DAVID_SERVICE_TOKEN`: `POST /v1/runs`, `POST /v1/runs/{id}/resume`,
`POST /v1/runs/{id}/stop`, `POST /v1/runs/{id}/steer`,
`POST /v1/runs/{id}/approve`, `POST /v1/runs/{id}/retest`, `GET /v1/runs/{id}`, `GET /healthz`.

Turning it on is described in `ENV_EXAMPLE.md` ("David (Rust agent) on the
/agent page").

## Model

David defaults to `claude-opus-5-5` (`--model` or `DAVID_MODEL` changes it). It
uses adaptive thinking with an explicit effort level (`--planner-effort` and
`--worker-effort`, both `high` by default), prompt caching, and server-side
refusal fallbacks (`fallbacks: "default"`).

**Profiles.** By default there is one profile, from `ANTHROPIC_API_KEY` or a
stored `ant auth login`. To spread load and survive outages, pass
`--llm-config profiles.json`:

```json
{"profiles": [
  {"name": "main", "api_key_env": "ANTHROPIC_KEY_MAIN"},
  {"name": "spare", "api_key_env": "ANTHROPIC_KEY_SPARE", "workspace_id": "wrkspc_..."}
]}
```

Keys are named by environment variable, never written in the file. Workers
are assigned to healthy profiles in turn; the planner uses the first healthy
one. A rate limit, overload, server error, timeout, connection failure,
exhausted credit, or a key or model the server refuses pauses that profile (1, then 5, then 30 minutes) and the same
turn is retried on the next one.

**Other providers.** When Claude does not answer at all, a run can go on with
another model, in the middle of a conversation. The short way is
`--fallback-models openai:MODEL,ollama:MODEL` (`DAVID_FALLBACK_MODELS`), with the
key in `OPENAI_API_KEY` and Ollama at `OLLAMA_BASE_URL`. In the profiles file:

```json
{"name": "local", "provider": "ollama", "model": "qwen2.5:14b", "fallback": true}
{"name": "gw", "provider": "openai_compatible", "base_url": "https://...", "model": "...", "api_key_env": "GW_KEY"}
```

`provider` is `anthropic` (default), `openai`, `ollama` or `openai_compatible`. A
profile with `"fallback": true` answers only while all others are paused;
without it the profile takes its share of the workers. `"reasoning": true`
sends the effort level to models that accept `reasoning_effort`. Thinking,
prompt caching and refusal fallbacks exist only with Claude. Token cost of
other providers is counted, but has no dollar figure. Start Ollama with
`OLLAMA_CONTEXT_LENGTH=65536` or more: its default context is too short for a
worker and it cuts a long conversation without saying so.

**Decision model.** `claude-haiku-5-5` (`--decision-model`, off with
`--no-decision-model`) answers yes/no questions the deterministic rules cannot:
whether a borderline new intent repeats one already in flight, and whether a
new finding is a duplicate of a recorded one. Its answer is used as a yes or no
only; on any failure the answer is "not the same".

**Budget and cost.** The budget counts cost-weighted tokens: cache reads count
a tenth, and the decision model's tokens count at its price relative to the
main model. The report lists calls, tokens and list-price cost per model.

## Layout

| Crate | Contents |
|---|---|
| `crates/david-core` | Scope, exploration graph, traffic ledger, evidence and proof checks, budgets, loop guard, untrusted-output boundary, and the repeated-work rules (intent fingerprints, dead ends, mutation leases). No network, no model. |
| `crates/david-judah` | Client for Judah's ingest API, and the mapping to `UnifiedFinding`. |
| `crates/david` | The binary: planner, workers, guarded HTTP client, run loop, CLI. |

`cargo test` runs the unit tests and two scripted end-to-end runs. Those runs
use the SDK's mock transport, a local target and a stand-in Judah, and check
the plumbing: dispatch, scope and write refusals, evidence verification, and
the payload Judah receives.

## Not built yet

`docs/PARITY.md` tracks David against ARTEX's efficiency mechanisms and Judah's
platform features. Known gaps: logins with CAPTCHA, passkeys, or codes by email or
text message. No run with a real model has been scored yet;
`docs/LIVE_RUN.md` says how to do the first one.

## Provenance

The design (planner and workers over a dual graph, evidence-bound findings,
loop guards, an untrusted-output boundary) follows ideas described in the
public documentation of ARTEX (github.com/BaaRai/ARTEX). No ARTEX source code
was copied or translated: ARTEX is AGPL-3.0, and David is written from scratch.
