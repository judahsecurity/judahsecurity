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
  `http_request`, `race_requests`, `read_response`, `dns_lookup`, `search_graph`,
  `graph_detail`, `record_fact`, `record_dead_end`, `record_finding` and
  `finish_intent`, and runs until it finishes or hits its turn or token cap.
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

Some real vulnerabilities cannot be confirmed this way: a race, a one-time
coupon, a missing header, a blind bug that shows only in timing. They are
reported as unverified with the reason, so a person can judge them.

## Safety controls

| Control | What it does |
|---|---|
| Scope | Exact hosts, IPs and `*.domain` rules, plus `--exclude`. Anything else is refused before any packet is sent. |
| Redirects | Never followed automatically. The model sees `Location`, and following it is a new request that is checked again. |
| Internal addresses | The resolver drops loopback, private, link-local, CGNAT and metadata addresses, so an in-scope name that points inside the network cannot be used to reach it. `--allow-internal` turns this off for lab targets. |
| Writes | `--writes deny` allows only GET, HEAD and OPTIONS. `ask` (the default) asks for anything else: on the terminal, or in service mode on the /agent page (an approval card with Allow and Deny; no answer within 5 minutes is a no, and only the user who started the run can answer). `allow` allows every method, within the limits below. |
| Write limits | Whatever the policy: at most `--max-writes` state-changing requests per run (default 100) and `--max-writes-per-host` per host (default 40); a race counts each copy. DELETE is refused unless `--allow-delete` (sandbox tools never send DELETE: the relay refuses it). A sandbox job that may write is approved as a whole and the writes it made are counted afterwards; with the budget used up it runs read-only. The service API takes `max_writes`, `max_writes_per_host` and `allow_delete`. |
| Write ledger | Every decision on a state-changing request (allowed or refused, by the policy, the operator, a limit, or counted after a sandbox job) is kept with its intent, tool, method, URL and reason, in `writes.json` and the report's Writes section; the page's final answer carries the count. |
| Traffic governor | Per host: a token bucket, a cap on requests in flight, jitter, and backoff on 429/503 that honours `Retry-After`; a host that asks for a long pause is left alone and the worker is told to move on. `--noise quiet`, `balanced` (default) or `aggressive`. An identical GET or HEAD within `--get-cache-secs` (default 15) is answered from the earlier response, which keeps its request id; requests with different headers, such as another user's token, are always sent. The report lists requests and throttles per host. |
| Race tests | `race_requests` sends 2 to 20 copies. `last_byte` (default): HTTP/1.1, one connection per copy, primed with all but the final byte, final bytes released together. `single_packet`: HTTP/2 over TLS, every copy a stream on one connection, each stream's HEADERS (and body minus one byte) sent first and every final DATA frame written in one write, so one TCP packet ends all the requests at once; a server without HTTP/2 gets a clear error. `race_probe` measures the effect instead of the answers: it reads the state (a read-only readback), races copies that each carry their own canary (`{{canary}}` in the URL, a header or the body), reads the state again, and counts the canaries that landed against how many times a correct app allows the action (`allowed`, default 1); landed canaries are quotable in the readback. Each copy is recorded with its own request id and counts as a write (policy, limits and the host's lock). Race connections go directly to the target, not through an HTTP proxy. |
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
needs no account and only reads. Findings proved with a login need
`david retest`.
## Remembered failures

Some failures are the environment's, not the worker's, and every worker would
hit them again. David remembers them for the whole run:

- **Broken tools.** When the sandbox relay fails `run_command` or `browse`
  twice in a row (unreachable, refusing jobs, answering nonsense), the tool is
  turned off for the rest of the run: later calls are refused at once with
  the reason, new workers are not offered it, and the planner sees it under
  "tools off for this run". The operator is told once.
- **Hosts that stop answering.** Three requests in a row to a host with no
  response at all (refused connections, timeouts) pause that host for every
  worker: 2 minutes, doubling up to 15, with a refusal that says why. Any
  answer clears it.
- **Hosts that answer everything alike** are flagged by the
  `constant-response` signal (see passive signals).

## Retesting from the page

When a session's David run has ended with findings, the /agent page offers
**Retest findings**. Test accounts are entered again (their sessions are
never saved), and the backend asks the service (`POST /v1/runs/{id}/retest`)
to send each finding's proof and control again with the run's own scope and
write policy, judged by code as in `david retest`. The verdicts appear in the
conversation, and each finding's retest history in Judah records them.

## Proofs by difference

A boolean-blind or time-based injection has no quote to show. Such a finding
cites, as `request_ids`, two or more requests that show the bug and, as
`baseline_request_ids`, two or more harmless requests to the same endpoint as
the same account. Code accepts it only if each group answers consistently and
the two groups differently, by status, by content beyond their own variation,
or by time (1.5 s or more). It then sends every request again: the same
difference confirms the finding; usable answers that no longer differ, with
the baseline unchanged, count as fixed in a retest; anything else is
inconclusive. Judah receives the baseline requests as the proof's baseline
evidence.

## Importing captured traffic

`david run --import-traffic capture.har` starts from traffic captured
elsewhere: a HAR file (Caido, browsers, Burp and ZAP export one) or Judah's
Caido exchange objects (`method`, `url`, `response_status`,
`request_headers`, `request_body_base64`, `response_body_base64`), as a JSON
array or one per line. Out-of-scope requests are dropped. Cookies,
authorization and API-key headers, and cookies the target set, are removed
before anything is recorded, and a request that carried them is never sent
again by David (its result would not mean the same without them). The
imported endpoints are on the planner's coverage frontier from the first
round, and workers read the responses like any other.

## Coverage gate

Each planner round shows the coverage frontier: endpoints that answered in
the recorded traffic (static files and 404s left out) that no intent or dead
end names. The planner cannot conclude while an in-scope host was never
tested or an endpoint is still on the frontier: `prove_goal` is refused with
what is left, until the planner dispatches intents for it or gives
`override_reason`, which is written into the conclusion. When the budget is
down to its reserve the run may conclude anyway, and the conclusion lists
what was left untested. `--no-coverage-gate` turns the gate off for a CLI
run.

## Specialists

Each intent is worked by a specialist: a methodology for one family of
vulnerabilities (what to test, how to prove it, what is not a finding) and the
tools that family needs. Twelve are built in (`skills/*.md`):

| Specialist | Default for | Tools besides reading, recording and finishing |
|---|---|---|
| recon | info-disclosure, misconfig | http_request, browse, run_command, dns_lookup |
| sqli | sqli, nosqli | http_request, blind_diff, run_command |
| xss | xss, open-redirect, prototype-pollution | http_request, browse |
| access-control | idor, access-control, auth-bypass | http_request, compare_identities, browse |
| auth | jwt, csrf | http_request, browse, race_requests, blind_diff |
| server-side | ssrf, lfi, xxe, ssti, rce, deserialization, file-upload | http_request, blind_diff, browse |
| api | graphql, cors | http_request, browse, compare_identities, blind_diff, race_requests |
| logic | race, business-logic | http_request, race_requests, compare_identities, browse |
| http | smuggling, cache-poisoning | http_request, blind_diff, run_command |
| android-surface | (named by the planner) | list_uploads, analyze_apk, analyze_binary, inspect_binary, record_app_risk, record_app_check, http_request, dns_lookup |
| ghidra | (named by the planner) | list_uploads, analyze_binary, inspect_binary, http_request, dns_lookup |
| bbot | (named by the planner) | bbot_recon, find_subdomains, dns_lookup, http_request |

The planner sees the list and names one in `dispatch_intent`, or leaves it
out and the intent's vulnerability class picks one; an intent with no class,
or `specialist: "general"`, gets the general worker with every tool. The
worker gets its methodology in the system prompt and only its tools (reading,
recording, finishing and `relogin` are always kept). The specialist is part of
the intent, shown in the overview (`(running, sqli)`) and kept across
resumes.

**Uploaded files, Ghidra and bbot.** The last three packs use tools that
Judah's backend runs for a run started from the /agent page
(`david_tools.py`, with the run's own callback token). A command-line run has
no backend, so it does not offer them.

- `list_uploads`, `analyze_apk`, `analyze_binary`: files the operator uploaded
  to the session (`POST /api/v1/agent/sessions/{id}/artifacts`). The planner
  sees an uploaded APK or program at its next round. Files are only read,
  never run. `.xapk`, `.apks` and `.apkm` bundles are read as one app.
  `analyze_binary` needs Ghidra (`docker-compose.ghidra.yml`).
- `inspect_binary`: searches an analysed program's functions, strings, imports
  and exports, ranks functions by risk, and decompiles up to five at a time.
  The Ghidra project is kept for a day (`AGENT_GHIDRA_CACHE_HOURS`), so this
  does not analyse the file again.
- `record_app_check`: reading an app gives the run a list of checks: its
  settings, credentials and code, its exported parts and deep links, and each
  in-scope host it talks to. Code accepts "clean" or "finding" only with
  evidence that exists, and for a server only with requests to it. Open checks
  hold up the conclusion like untested hosts do. Checks that need a device are
  never counted as tested; the report lists them for a person.
- `record_app_risk`: reports a weakness the APK itself shows (debuggable,
  cleartext, trust in user certificates). Code checks it against the analysis;
  it stays unverified, since no request reproduces it. Embedded credentials and
  anything that needs a device are refused.
- `bbot_recon`: passive scans (`subdomain-enum`, `archived-urls`, `ip-info`,
  `emails`) read public sources only and use the API keys saved in Judah.
  Active ones (`web-basic`, `takeover`, `host-details`) contact in-scope hosts,
  and the loud one (`parameters`) guesses names: it needs the aggressive noise
  profile and writes allowed. Single modules can be named instead; the backend
  works out how intrusive they are. Modules that guess passwords are not
  offered unless the engagement allows them: `default-passwords` (legba, medusa)
  tries only well-known default credentials, and runs only when an organization
  admin has turned credential testing on and the operator opted in for the run.
  Callbacks to a public server are off unless the backend sets
  `AGENT_BBOT_INTERACTSH=1`. Active scans are paced at the run's requests per
  second. They
  go from the backend, not through David's client, so what they send is not in
  the request record, and bbot's findings are leads to reproduce. With writes
  denied, the bbot modules that send anything but GET and HEAD are left out;
  otherwise 20 writes per host are set aside from the write budget. A host that
  resolves to an internal address is refused unless the run allows those.
- `find_subdomains`: subfinder and crt.sh, for a server without bbot.
- What an analysis finds goes into the graph by code: in-scope hosts become
  assets the run has to cover, and API paths, credentials (redacted), settings
  and device-only leads become facts. `register_assets` also adds the APK's
  in-scope hosts to Judah's inventory. Full results are kept as session evidence.
- An engine that is not installed is turned off for the run after the first
  call. Hosts a file names are contacted only if they are in scope.

**Your own packs.** `--skills-dir` (or `DAVID_SKILLS_DIR`, for `run`,
`resume` and `serve`) adds every `*.md` in a directory; one with a built-in
name replaces it. A pack is markdown with a header:

```text
---
name: payments
description: One line the planner reads.
classes: business-logic
tools: http_request, race_requests
---
The methodology.
```

Packs are validated (name, a description, known classes, known tools, at most
12,000 characters) and a broken one stops the start rather than being skipped.
They go into the system prompt as instructions, so only trusted files belong
in that directory.

Every worker gets the same system prompt and tool list, so the prompt prefix
is cached once per run and shared: the specialist's method is the start of
the worker's first message, and a tool outside its list is refused when
called, with the list it may use.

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
- **As a test account** (`as_identity`): the job carries the account's
  session and probe-egress puts it on every HTTP request the tool sends,
  replacing any `Authorization` (or other session header) the tool set and
  merging cookies (the account's win; cookies the tool picked up along the
  way are kept). So `sqlmap`, `ffuf` or `curl` run logged in without the
  model ever handling a cookie or token. The recorded traffic, the tool's
  output and the session cookies the site sets are handled as for
  `http_request`: scrubbed, and new cookies join the account's jar. David
  sends such a job only to a relay whose `/healthz` lists `session`; an older
  relay would run the tool anonymously. Raw TCP through `proxychains4` is
  not HTTP and gets no session.

## Multi-account testing

Give David test accounts and it tests access control: whether one account can
read or change what belongs to another.

- **Accounts.** Each has a name, session material (headers such as
  `Authorization`, and cookies), notes, and markers: non-secret strings that
  belong to it, such as its email or an order number it owns. On the CLI,
  `--identities accounts.json` (values may be `env:NAME`); on the /agent
  page, the **Test accounts** box in David mode. Over the service API only
  literal values are accepted.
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

## Passive signals and blind diffs

**Passive signals.** Every exchange the ledger records, from any tool
(requests, the browser, sandbox tools, logins, retests), is checked by fixed
rules at no extra request:

- SQL error text, stack traces, debug pages and phpinfo;
- what looks like a leaked key (AWS, private key, Google, Slack, GitHub,
  Stripe live);
- directory listings and internal IP addresses (not on internal lab hosts);
- version banners in `Server` and `X-Powered-By`;
- CORS that allows a foreign or `null` origin with credentials;
- session cookies without HttpOnly (or Secure over HTTPS);
- HTML pages without HSTS or framing protection (once per host);
- query parameters with markup that come back unencoded in HTML.
- a host that answered 8 different requests in a row with the same status
  and body (digits and long tokens ignored; not-found pages excluded): a
  catch-all page, a WAF block page or a login wall, where a probe's result
  proves nothing until the answer changes.

Each signal names the request, host and endpoint and, where there is
something to quote, the exact text, so a worker can confirm it and cite the
same request and quote in a finding. Each kind is reported once per host and
endpoint. A worker sees the signals of its own requests right after the tool
that made them; the planner sees the weightiest dozen each round. Quotes are
the target's words and are shown inside the untrusted boundary. Signals are
leads, not findings: they go to `signals.json` and the report, not to Judah.

**Blind diffs.** `blind_diff` takes one request with `{{p}}` where the
payload goes, a baseline payload and up to six variants. The baseline is sent
one more time than each variant (sends interleaved), which measures the
page's own variation; code then reports, per variant, a different status,
content less similar to the baseline than the baseline is to itself, or
responses slower than the slowest baseline by 1.5 s (or three times its
spread), and whether that holds in every send. One slow or odd response is
reported as unstable, not as evidence. Every payload must keep the request on
the same in-scope host; at most 25 requests; writes follow the write policy.

## Logging test accounts in

Instead of pasting a session, give an account a username and password and
David logs it in itself, before the planner starts (and again when a resumed
run starts):

```json
[{"name": "alice", "markers": ["alice@example.com"],
  "login": {"url": "https://app.example.com/api/login", "kind": "json",
            "username": "alice@example.com", "password": "env:ALICE_PASSWORD",
            "username_field": "email", "token_path": "data.token",
            "check_url": "https://app.example.com/api/me"}}]
```

- **form** (default) posts `username=…&password=…` (field names and extra
  fields configurable) and keeps the cookies it sets. **json** posts a JSON
  object and keeps the cookies, or with `token_path` the token at that path
  in the answer, sent as `Authorization: Bearer …` (`token_header` and
  `token_scheme` change that). **browser** opens the login page in the
  sandbox's Chromium, fills the email/username and password fields (or the
  selectors given), submits, and keeps the browser's cookies (HttpOnly ones
  too), or with `token_path` that localStorage value. Use it for login pages
  with CSRF tokens or JavaScript; it needs the probe sandbox.
- **Checked.** With `check_url`, the session must open that page and the page
  must show `check_marker` (default the account's first marker), so a login
  that lands on someone else's account, or nowhere, is caught. Without it,
  the login must at least set a cookie or a token.
- **A failed login stops the run at the start** with the reason; nothing is
  sent to the model.
- **Secret.** The model is told only that David logs the account in. The
  password goes only into the login request; every recorded request that
  carried it keeps its head but not its body, and it is scrubbed everywhere
  else. The new session is scrubbed like any other.
- **Expired sessions.** Workers have `relogin` (at most 6 logins per account
  per run).
- On the /agent page: `alice; login: https://app/api/login; username: …;
  password: …; login-kind: json; token-path: data.token; check:
  https://app/api/me; marker: alice@example.com`. Over the service API,
  values are literal (no `env:`); they are passed to David for the run and
  never saved.

## Browser capture

With the probe sandbox configured, workers have `browse`: it opens an
in-scope page in headless Chromium inside the sandbox, optionally runs up to
15 steps (goto, click, fill, press, wait), and records every request the page
makes. A single-page app's API calls become ledger entries with request ids,
citable in findings and testable directly with `http_request`.

- **No model-written code.** The URL and steps are passed as JSON data into
  one fixed Playwright script; the model cannot change the script.
- **Same rules as every other request.** The sandbox's proxy allows only the
  scope and counts and records each request. A `goto` to an out-of-scope URL
  is refused before anything runs. With writes denied, the proxy lets only
  GET and HEAD out, so a click that posts a form is refused there; with
  `ask`, steps that may submit wait for approval; with `allow`, they take the
  host's write lock.
- **As a test account.** `as_identity` sets the account's cookies in the
  browser and its other session headers on every request. Recorded traffic
  and page text have the session replaced by labels, and cookies the site
  sets during browsing join the account's jar for later requests.
- **What the model sees.** The final URL, title, visible text (4,000
  characters), in-scope links, forms and their fields, failed steps, console
  errors and dialogs, inside the untrusted boundary; then the recorded
  requests, with static assets counted rather than listed.

## On the /agent page

`david serve` runs David as a service that Judah's backend starts runs on.
Pick **David** in the agent menu on `/agent`, enter the target host, and
optionally tick **Allow writes** (otherwise only GET, HEAD and OPTIONS are
sent).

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
  planner as an operator note and wakes it at once.
- The callback address is the service's own setting (`DAVID_CALLBACK_BASE`),
  never taken from a request. Requests to private or internal addresses are
  always refused in service mode, and `ask` is not a write policy there.
- If David restarts, the backend notices within about 15 seconds and resumes
  the run, up to three times.
- If the backend stops accepting a run's events (it restarted, or the
  session is gone), David stops the run. Like a run stopped with **Stop**, it
  can then be continued with **Resume David run** on the page.

Service endpoints, all but `/healthz` behind `Authorization: Bearer
$DAVID_SERVICE_TOKEN`: `POST /v1/runs`, `POST /v1/runs/{id}/resume`,
`POST /v1/runs/{id}/stop`, `POST /v1/runs/{id}/steer`, `GET /v1/runs/{id}`, `GET /healthz`.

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
one. A rate limit, overload, server error, timeout, connection failure or
exhausted credit pauses that profile (1, then 5, then 30 minutes) and the same
turn is retried on the next one.

**Other providers: OpenAI, DeepSeek, Ollama.** A profile can be served by any
OpenAI-compatible Chat Completions API. A translating transport sits under the
SDK, so tools, retries, failover, budgets and costs work the same:

```json
{"profiles": [
  {"name": "claude", "api_key_env": "ANTHROPIC_API_KEY"},
  {"name": "gpt", "provider": "openai", "api_key_env": "OPENAI_API_KEY", "model": "gpt-5", "reasoning": true},
  {"name": "deepseek", "provider": "deepseek", "api_key_env": "DEEPSEEK_API_KEY", "model": "deepseek-chat"},
  {"name": "local", "provider": "ollama", "base_url": "http://localhost:11434/v1", "model": "qwen3:32b", "context_window": 32768}
]}
```

Or, for one provider, `DAVID_PROVIDER=openai|deepseek|ollama` with
`OPENAI_API_KEY` / `DEEPSEEK_API_KEY`, `DAVID_PROVIDER_URL` and `--model`.

- Translated: system prompt, text, tools and tool calls, tool results (as
  `tool` messages), tool choice, structured output (as `response_format`),
  the token limit (`max_completion_tokens` for OpenAI, `max_tokens` for
  DeepSeek and Ollama), and effort as `reasoning_effort` for profiles marked
  `reasoning`. Thinking, prompt caching and server-side fallbacks are
  Anthropic features and are dropped.
- Context clearing is Anthropic server-side; for other providers the adapter
  applies the same edit itself before sending (same trigger, kept results and
  excluded tools).
- Errors keep their status and `Retry-After`, so a 429 or 5xx from OpenAI
  pauses that profile and fails over like one from Anthropic.
- Usage is counted per model; models without a known price show their cost
  as unknown.
- The decision model defaults to a Claude model: on a run with no Anthropic
  profile it is turned off unless `--decision-model` names a model the
  provider serves.
- Tool calling quality varies a lot between models; small local models may
  not follow David's tools well.
- `context_window` (tokens; `DAVID_CONTEXT_WINDOW` with `DAVID_PROVIDER`)
  tells David a profile's model has a smaller context than it assumes, as
  local models usually do. Requests sent to that profile are fitted to it:
  the answer may take a quarter of the window, and context clearing starts by
  60% of the rest. Other profiles of the run keep the defaults. At least 16k
  tokens: David's prompt and tools take a good part of that.
- Ollama serves a small context unless told otherwise, and its
  OpenAI-compatible endpoint cannot change it per request: start it with
  `OLLAMA_CONTEXT_LENGTH` set to the same window (for example
  `OLLAMA_CONTEXT_LENGTH=32768 ollama serve`), or Ollama truncates David's
  prompt without saying so.
- Some OpenAI models refuse `reasoning_effort` together with tools in Chat
  Completions (reasoning across tool turns needs OpenAI's Responses API,
  which is not translated). David then warns once and sends that profile's
  requests without it, so those models run without reasoning.
- OpenAI may reject security-testing prompts on some models ("flagged for
  possible cybersecurity risk") unless the organization has OpenAI's access
  for authorized security work.
- Tested live (December 2026) against a local test target: DeepSeek
  (`deepseek-flash`) ran a whole engagement and confirmed a reflected XSS;
  OpenAI `gpt-5.4-mini` ran (without reasoning, as above) but found nothing;
  `gpt-5.5` was refused by OpenAI's filter. Ollama has not been run live.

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
platform features. In short:

- Browser capture for authenticated targets, and logging accounts in from a
  username and password (today an account is given as session material).
- Retests of findings proved with a login from the page (today: `david retest`).
- David runs in the /agent page's ledger, attack-graph and replay panels.
- nuclei and httpx in the sandbox: the probe-runner image does not ship them.

## Provenance

The design (planner and workers over a dual graph, evidence-bound findings,
loop guards, an untrusted-output boundary) follows ideas described in the
public documentation of ARTEX (github.com/BaaRai/ARTEX). No ARTEX source code
was copied or translated: ARTEX is AGPL-3.0, and David is written from scratch.
