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
  grow over a long run. It is also shown the areas (authentication, access
  control, injection, ...) that no intent, finding or dead end names on a host.
  If it concludes while most areas or five or more known endpoints are untested,
  code lists them and holds the conclusion back, at most twice per run; it can
  go on testing or say why the rest needs none.
- **Scheduling.** A free worker slot claims the next queued intent at once,
  including an intent the planner queued a moment ago in a round that is still
  running. The run ends when nothing is running, nothing is queued, and the
  planner has seen every completion without queuing anything new. Intents still
  queued when the planner concludes are recorded as skipped.
- **Workers.** A worker gets one intent and a snapshot of the graph. It has
  `http_request`, `race_requests`, `read_response`, `list_endpoints`,
  `sweep_endpoints`, `graphql_schema`, the probes below, `dns_lookup`, `search_graph`,
  `graph_detail`, `record_fact`, `record_dead_end`, `record_finding` and
  `finish_intent`, and runs until it finishes or hits its turn or token cap.
  The request tools build file uploads (`multipart/form-data`) from a list of parts:
  text, binary, a zip archive, or a file padded to test a size limit (1 MB at most).
  A reply cut off at the length limit is asked for again, twice in a row at most.
  When four different requests to one endpoint get the same answer, the worker is
  told that more values of the kind will not change it.
- **Context.** A response is shown as a 4,000-byte preview; the full response
  stays in the traffic ledger, and `read_response` pages through or searches
  it, for any worker's request. The overview keeps live work, findings and dead
  ends in full and collapses older history to one-line summaries and counts;
  `search_graph` and `graph_detail` read it back. In a worker's conversation,
  the API clears old tool results once input passes 60,000 tokens, keeping the
  newest six and never the records.
- **Endpoint map.** When a worker requests a page or a script, David reads the
  scripts it loads and the scripts those load (ES modules, webpack, Vite and
  Next.js chunks), up to 8 MB each instead of the 512 KB kept of a response. It
  also reads links, forms and OpenAPI descriptions. Each script is fetched once
  per run, in scope, paced and recorded like any other request; a session is
  only sent to the site it was used on. Code, not the model, extracts the
  endpoints with their methods and parameter names, and compares them with the
  recorded traffic. The planner sees each round which were never requested, and
  `list_endpoints` gives planner and workers the full list. `sweep_endpoints` sends
  one GET to each untouched read endpoint, as up to three identities, in one tool
  call; paths that sound as if a GET changes something are left out. The planner
  sees the answers, and a swept endpoint still counts as untested. The map is saved
  with the run. It is read from text, not by running the scripts, so it can miss
  an endpoint or name one that does not exist; "requested" does not mean
  "tested".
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

Before anything is sent, code refuses citations that could not prove the claim:

- a control that could never hold the quotes: `HEAD` or `OPTIONS`, a partial,
  cut-off or empty response. For something exposed to everyone, the control is a
  path next to it that does not exist;
- XSS without a payload that was sent and comes back unescaped in an HTML page,
  where a browser would run it. Source code and JSON are not enough. Script
  that only a browser runs (DOM XSS) needs a visit with `open_in_browser`;
- quotes only from the site's script files, unless the finding is about what
  those files give away.

Both steps must hold for `[CONFIRMED]`. The receipt (what was sent, what came back, the
verdict and why) is kept with the finding. Repeats pass the same scope check,
pacing and recording as any request, and one that changes data also needs the
write policy and the host's write lock.

Some real vulnerabilities cannot be confirmed this way: something that happens
only once and cannot be set up again, or a missing header. They are reported as
unverified with the reason, so a person can judge them.

### Probes

Some weaknesses show only over several requests. For these the model says where
to look and what to try; code chooses the requests, compares the answers and
decides (`david-core/src/probe.rs`, `david/src/probes.rs`).

| Tool | Confirmed when |
|---|---|
| `check_condition` | the page follows a true and a false condition over three rounds with different numbers, beyond what it changes by itself, and one side is like the unchanged page. Text that was sent is left out of the comparison. Up to 9 requests |
| `check_delay` | every delay in the payload made the answer late, against the undelayed requests before and after it, and twice the delay took about twice as long. Up to 11 requests |
| `check_token` | a JWT with a wrong signature, none, `alg: none`, or a signature made with a common secret gets the account's normal answer, while no token and a nonsense token do not |
| `check_race` | more copies succeed together than are allowed, while the same copies sent in turn do not. Setup requests make a new chance before each part |
| `check_smuggling` | the same bytes are answered at once with one length and left waiting with two, three times. It has its own connections and smuggles no request; the lengths differ by one byte |

The other results are *not detected*, *filtered* (a firewall answered) and
*inconclusive*. A probe is recorded with its own id, its recipe and the requests
it sent. A finding cites that id and needs no quote or control; recording it, or
`david retest` later, carries the whole probe out again. A probe only confirms
its own classes: a delay is no access-control finding. Judah cannot replay a
probe with Validate; use `david retest`.

### Firewalls and decoys

Recorded answers are read for two signals, without extra requests
(`david-core/src/signals.rs`, `decoys.rs`). Both are shown on the /agent page
during the run and listed in its answer.

- **Firewalls.** A block, challenge or rate-limit answer of a known product
  (Cloudflare, AWS WAF, Akamai, Imperva, F5, ModSecurity, Sucuri, Wordfence,
  Azure, FortiWeb, SafeLine, Alibaba Cloud) is marked as not the application's
  answer. A filter without a name is seen by comparison: a request with a
  payload is refused where the last ordinary one was answered. Such an answer
  ends a probe as *filtered*, cannot back a dead end, and makes a retest
  inconclusive instead of *fixed*. An application's own 403 behind a CDN is not
  counted. David does not try to get around a firewall.
- **Decoy hosts.** A header that names a honeypot product, or a canary token,
  is enough. Several unrelated products on one site, or changing server
  software, count only together. Answers that look written by a language model
  count only with two of: a delay that grows with the text, pages that address
  an AI agent, and objects that change or vanish by themselves.
- **Decoy paths.** A tempting file or a path named only in a comment, whose
  answer lacks the headers all of the application's answers have. The
  application is what can be reached by links from `/`, so nothing is marked
  before that is known. A file on the server's disk, another application behind
  the same address, and a page shown for every address stay unmarked.

A finding whose whole proof lies on a suspected decoy is kept, with the doubt
in its text and the tag `suspected-decoy`, and is not shown as confirmed. The
doubt is reviewed as the run learns more. Nothing is blocked by a signal.

## Safety controls

| Control | What it does |
|---|---|
| Scope | Exact hosts, IPs and `*.domain` rules, plus `--exclude`. Anything else is refused before any packet is sent. |
| Redirects | Never followed automatically. The model sees `Location`, and following it is a new request that is checked again. |
| Internal addresses | The resolver drops loopback, private, link-local, CGNAT and metadata addresses, so an in-scope name that points inside the network cannot be used to reach it. `--allow-internal` turns this off for lab targets. |
| Writes | `--writes deny` allows only GET, HEAD and OPTIONS. `ask` (the default) asks on the terminal for anything else, and refuses when there is no terminal. `allow` allows every method. |
| Traffic governor | Per host: a token bucket, a cap on requests in flight, jitter, and backoff on 429/503 that honours `Retry-After`; a host that asks for a long pause is left alone and the worker is told to move on. `--noise quiet`, `balanced` (default) or `aggressive`. An identical GET or HEAD within `--get-cache-secs` (default 15) is answered from the earlier response, which keeps its request id; requests with different headers, such as another user's token, are always sent. The report lists requests and throttles per host. |
| Race tests | `race_requests` releases 2 to 20 requests together, copies of one or a mix. Over HTTP/2 the last frames of all of them go out in one write on one connection; where the server speaks only HTTP/1.1 (or allows too few streams, or the requests go to different sites), each has its own connection and the last bytes are released together. Each is recorded with its own request id. A state-changing race needs write permission and the host's lock, like any write. Race connections go directly to the target, not through an HTTP proxy. |
| Repeated work | The planner cannot queue an intent while the same work is queued or running, or repeat a disproved idea without new evidence. Intents take turns changing state on a host: a turn covers a write and the look at its result, and a steady writer gives way after four. Others wait in order (`--lease-wait-secs`, default 180). |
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
them. Neither are the sessions of test accounts you gave: such a run needs the same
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
  accounts you gave need the same `--identities`. Sessions of accounts David
  logged into itself are taken from the run, and may have expired.
- Results go to `retest-<n>.json` (with the traffic), `findings.json`,
  `report.md`, and to Judah if `JUDAH_API_URL` is set. The run's own traffic log
  is not changed, so an interrupted run can still be resumed.
- In Judah the result is added to the finding's retest history. The status
  changes only if `AGENT_RETEST_UPDATES_STATUS` is on, and never for a finding a
  person accepted or marked as a false positive.

Judah's **Validate** button replays a confirmed David finding too, if its proof
needs no account and only reads. Findings proved with a login need
`david retest`.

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

The same relay gives workers `open_in_browser`: Chromium in the same container,
driven by a fixed script (`browse.py`), so a target's pages never load next to
David's keys. The model gives a page, an account, and steps (fill, click, press,
select, go to, wait); it cannot run script of its own from outside the page.

- Whether injected script ran is decided by code. Each run has a calculation,
  such as `57077*19183`, and a payload must show its result in an alert. A page
  that repeats the payload shows the calculation, not the result.
- A visit has its own id and is cited like a request. The proof check opens the
  page and the control page again; `david retest` does too, given `--sandbox-url`.
- Visits are read-only unless the worker asks for `changes_data`, which needs the
  write policy and the host's write lock.
- The container runs one browser at a time, and a visit takes a few seconds, so
  parallel workers wait for each other here.
- WebSockets do not pass the relay. Judah's own Validate cannot repeat a visit
  and says so.

## Callback server

Some vulnerabilities show nothing in the response: blind SSRF, XXE, command or
template injection. The only sign is that the target contacts an address the
attacker chose. With `--oob-url` (`DAVID_OOB_URL`) David listens at such an
address, inside its own process, so nothing about the target goes to a third
party.

```bash
david run ... --oob-url http://callbacks.example.net:8791
```

- **Planting.** A worker writes `{{callback_url}}` in the URL, a header, the body
  or a form part of `http_request`, also inside a zip entry such as a `.docx`.
  Every request gets a random address of its own, so a callback belongs to
  exactly one request.
- **Evidence.** What arrives is recorded in the ledger as a `CALLBACK` with its
  own id, the request that caused it, its source and its delay. The address reads
  `TOKEN` there, so a quote such as `TOKEN/www-data` stays true on a repeat.
- **Proof.** The check sends the request again with a *new* address and needs a
  callback to that one. The control must carry an address too, where the weakness
  cannot use it, and must stay silent for as long as the proof may take. A server
  that fetches any URL it sees fails that control for command injection.
- **Late callbacks.** `check_callbacks` waits up to a minute. What comes after its
  worker has finished is told to the planner, also after a resume.
- **Retests.** `david retest` needs the same `--oob-url`. No callback is reported
  as inconclusive, never as fixed: the target may just not reach the server.

| Setting | Meaning |
|---|---|
| `DAVID_OOB_URL` | Address targets use. Off when empty. |
| `DAVID_OOB_LISTEN` | Where it listens, default `0.0.0.0:8791`, plain HTTP. |
| `DAVID_OOB_DOMAIN`, `DAVID_OOB_IP` | Optional DNS part: a domain delegated to David, and the public IPv4 address it answers with. |
| `DAVID_OOB_DNS_LISTEN` | Default `0.0.0.0:5353` (UDP). Forward port 53 to it. |

With compose, set `DAVID_OOB_URL=http://<your domain>/oob`: nginx passes `/oob/`
on ports 80 and 443 to David, and nothing else has to be opened. DNS catches
targets that can resolve names but not connect out, and adds
`{{callback_host}}`. For it, delegate a subdomain (an `NS` record that points at
this machine) and publish the port with a compose override
(`ports: ["53:5353/udp"]` for `david`).

Limits: the address must be reachable from the target, and a warning is logged at
start if David cannot reach it itself. It must not be in the run's scope, or the
run goes on without callbacks. It serves no files, so payloads that load a second
stage from it (an external DTD) do not work. Blind XSS is not confirmed by a
callback yet. LDAP and other protocols count only through their DNS lookup.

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
- **Accounts David makes.** With writes allowed, workers can log in or register
  and keep the session with `save_identity`, for themselves and every later
  worker. Code takes the session from the recorded response, so a token the
  model wrote is refused, even if the target echoes it. A second login of an account it already knows (same
  name, or a JWT for the same user) replaces the session and is not a second
  identity. These sessions are saved with the run, in `state.json`.
- **Code decides.** An access-control finding (IDOR, broken access control,
  auth bypass) is confirmed only when its cited requests were made as at least
  two identities (anonymous counts as one) and a quote appears in both. A
  request with a token or cookie set by hand counts as neither. The
  control is a request the other account is allowed to make.
  An authentication bypass can be shown another way: with no session or a token
  the target never issued, where the control on the same path got 401 or 403.
  Intents and dead ends carry the identity in their fingerprint, so a dead end
  found as one account leaves the others open.

## Supplied files

`--material PATH` (repeat it for more) gives a run files beside the target:

| What | What code reads from it before the first planner round |
| --- | --- |
| Source tree, or a ZIP of it | routes of common JS, Python, Java, C#, PHP, Ruby, Go and Rust frameworks, with a hint whether an access check is in sight; places where input may reach a query, shell, template, file, address and so on; secrets (shown cut) |
| APK, XAPK | manifest (exported components, deep links, debuggable, backups), network security rules, file providers, addresses and secrets in the code's strings and assets, native libraries |
| ELF, PE, Mach-O | architecture, missing protections, risky calls, versions, strings |
| JSON, YAML, Terraform, Dockerfile, workflows | public or too wide rights and open ports in AWS, Azure, Google Cloud and Kubernetes settings |

Nothing in them is run. The routes join the endpoint map once the target
answers, so an endpoint that only the source knows is still tested. Workers use
`list_material`, `search_material` and `read_material`; what they read gets an
id, so a finding can cite a line of source next to the request that proves it.
A finding that rests on files alone stays unverified and says so.

What is marked is matched by pattern: it is a lead, often harmless. Missing
access checks and flaws in the logic are found by workers who read the routes.
`david inspect PATH` prints the same overview without a model or a request.

For a cloud account, run `scripts/aws-export.sh <folder>` yourself with a
read-only role and pass the folder: David never holds cloud keys. For Azure,
Google Cloud and Kubernetes, pass the JSON or YAML of `az ... list`,
`gcloud ... --format=json` and `kubectl get ... -o yaml`.

To review files with no running target, give a name of your own as target and
scope, such as `--target shop.invalid --scope shop.invalid`.

With `docker-compose.ghidra.yml`, `analyze_program` has Judah's Ghidra service
list a program's functions, imports and strings (`DAVID_GHIDRA_URL`,
`DAVID_GHIDRA_TOKEN`).

## Raw requests

`raw_request` sends the bytes a worker wrote, unchanged, on a connection of
their own, and returns all that came back. Hosts named in the bytes (Host lines,
absolute addresses, CONNECT) must be in scope or belong to nobody
(`x.invalid`). Anything but one plain GET, HEAD or OPTIONS, such as two lengths
or a second request in a body, counts as a request that changes data. A proof
made this way is sent again byte for byte, also by `david retest`; Judah's
Validate cannot repeat it.

## Signing in by hand

For a second factor, a CAPTCHA, a sign-in service, or a password David must not
see, a person takes a browser in Judah's sandbox, shown on the /agent page. A
worker asks for it with `ask_to_sign_in` and waits up to 10 minutes while the
others go on, or you open it yourself with "Sign in for David". When you say you
are signed in, code takes the cookies, local storage and token of the hosts in
scope, and workers use them as a test account, by name.

- What you type and the pages you see are not recorded and reach no model. The
  session is kept in memory only: a resumed run needs a new sign-in.
- While you have the browser, and only then, it may also reach CAPTCHA services
  and the sign-in hosts you name. The page shows hosts it could not reach.
  Exclusions always hold.
- Your own clicks are not held to the run's write policy; workers' are.
- It closes after 15 minutes, or 90 seconds after you leave the page. Workers
  have no browser meanwhile; the sandbox runs one at a time
  (`PROBE_MAX_BROWSER_JOBS`), shared by all runs.
- `probe-egress` and `probe-runner` must be rebuilt from this repository.

## Budget

A run ends when its tokens do: `--run-tokens`, 3 million by default, with cache
reads counted at a tenth. `--run-turns` (1,000) only stops a run of very many
small turns. The last 150,000 tokens and 12 turns are kept for the planner, so
workers stop there and the run still ends with a conclusion. A worker is told to
record what it has when 5 of its `--intent-turns` (40) are left, or when its or
the run's tokens are nearly gone.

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
- **Add source, APK or program** stores a file with the conversation; the backend
  sends David the ones of this conversation when the run starts.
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
`POST /v1/runs/{id}/stop`, `POST /v1/runs/{id}/steer`, `POST /v1/runs/{id}/browser`,
`PUT /v1/material/{id}/{name}`, `DELETE /v1/material/{id}`, `GET /v1/runs/{id}`, `GET /healthz`.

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

**DeepSeek.** DeepSeek serves the same Messages format, so it works as a
profile:

```json
{"profiles": [{"name": "deepseek", "api_key_env": "DEEPSEEK_API_KEY",
               "base_url": "https://api.deepseek.com/anthropic"}]}
```

This file is `profiles/deepseek.json`, in the image at `/etc/david/deepseek.json`.
Run with `--model deepseek-v4-pro --decision-model deepseek-flash`. DeepSeek
ignores some of what David sends: the clearing of old tool results (worker
conversations keep growing, up to the per-intent budget), refusal fallbacks, and
the output format, so the decision model is also told in words to answer in JSON.
Costs in the report use DeepSeek's peak prices; off-peak is half.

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

- Logging configured accounts in from a username and password (today an account
  is given as session material).
- Blind XSS confirmed by a callback from the victim's browser, and second-stage
  files (such as an external DTD) on the callback server.
- Retests of findings proved with a login from the page (today: `david retest`).
- David runs in the /agent page's ledger, attack-graph and replay panels.
- Decompiled code: an Android package is read by its manifest, resources and
  strings, a program by its header, calls and strings (with Ghidra also its
  functions, but no pseudocode).
- Cloud accounts over their own API: David reads an export you make.

## Provenance

The design (planner and workers over a dual graph, evidence-bound findings,
loop guards, an untrusted-output boundary) follows ideas described in the
public documentation of ARTEX (github.com/BaaRai/ARTEX). No ARTEX source code
was copied or translated: ARTEX is AGPL-3.0, and David is written from scratch.
