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
  `http_request`, `test_delay`, `map_javascript`, `fingerprint_api`,
  `race_requests`, `read_response`, `dns_lookup`, `search_graph`,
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
coupon, a missing header. They are reported as unverified with the reason, so a
person can judge them.

### Blind vulnerabilities

Some bugs change nothing in the response. David shows those in two ways, and
confirms both by code, without quotes:

- **By time.** `test_delay` sends one request up to 8 times with 0, 2 and 5
  seconds in place of `{{SECONDS}}`, in turn. It counts only if the time to
  answer follows the number: a slow page, or a filter that holds a request up
  for a fixed time, does not. It stops if the first delay does nothing, or if
  the payload sleeps more than about three times over. Recording the finding
  runs the test again.
- **By callback.** `http_request` replaces `{{CALLBACK}}` with a host name of
  that request's own, and `check_callbacks` lists who contacted it (DNS, HTTP,
  mail and more). Recording the finding sends the request again with a **new**
  host, along with a control that carries a host where it should take no effect.
  Only a contact with the proof's host and none with the control's confirms it,
  so a filter that visits every URL it sees does not pass. For server-side
  request forgery a DNS lookup alone is not enough.

Callbacks need a callback server: David's own (below), or an
[Interactsh](https://github.com/projectdiscovery/interactsh) server. There is no
default, and without one David only tests by time:

| Setting | Meaning |
|---|---|
| `DAVID_OAST_SERVER` | The server, such as `https://oast.example.com` |
| `DAVID_OAST_TOKEN` | Its token, if it was started with one |
| `DAVID_OAST_DOMAIN` | Domain of the host names, if the server is reached under another name |

Do not use a public server: it sees the address of every target that calls back
and what it sends, which a customer may not have agreed to. The target must be
able to reach the server. An Interactsh server must use its default id lengths.

- A callback that comes after its worker has finished goes to the planner, and is
  listed in the report.
- After a resume, hosts handed out before it are no longer heard.
- "Fixed" for a callback means that none came while the callback server was seen
  to work. A firewall that now blocks the target's outgoing traffic looks the same.
- A host from `new_callback_host`, for payloads that the browser or an encoding
  carries, gives a lead but no confirmation.
- Judah's **Validate** button compares responses, so it cannot check a blind
  finding; use `david retest`.

### Your own callback server

`david callback-server` receives callbacks by DNS and HTTP and speaks
Interactsh's protocol. Compose runs it as `david-callbacks`:

1. Choose a subdomain used for nothing else, such as `cb.example.com`, and
   delegate it where `example.com` is managed:

   | Name | Type | Value |
   |---|---|---|
   | `cb-ns.example.com` | A | the server's public address |
   | `cb.example.com` | NS | `cb-ns.example.com` |

2. Open port 53, UDP and TCP, to the internet. Port 80 must be open too, as it is
   for the certificates.
3. Set these in `.env`:

   ```
   DAVID_OAST_SERVER=http://david-callbacks:8054
   DAVID_OAST_DOMAIN=cb.example.com
   DAVID_OAST_PUBLIC_IP=203.0.113.10
   DAVID_OAST_TOKEN=<at least 24 characters, such as from: openssl rand -hex 32>
   ```

4. Start it. nginx is started again because it passes on the callbacks:

   ```bash
   docker compose --profile david --profile david-callbacks up -d --build david david-callbacks nginx
   ```

5. Check from another machine that this prints the public address:

   ```bash
   dig +short test.cb.example.com
   ```

If port 53 is in use on the host (systemd-resolved on Ubuntu), set
`DAVID_OAST_DNS_BIND` to the host's own network address, on EC2 the private one.

- Only names a run handed out are kept, at most 500 contacts a run, in memory.
  They are encrypted for the run that fetches them. After a restart, callbacks to
  hosts handed out before it are lost.
- The API (port 8054) is on the internal network only and needs the token. Do not
  publish it.
- It takes DNS and HTTP, not mail, LDAP or FTP; there the DNS lookup of the name
  is still seen. No certificate covers the names, so of an HTTPS callback from a
  target that checks certificates, too, only the lookup is seen: use `http://` in
  payloads.

## Safety controls

| Control | What it does |
|---|---|
| Scope | Exact hosts, IPs and `*.domain` rules, plus `--exclude`. Anything else is refused before any packet is sent. |
| Redirects | Never followed automatically. The model sees `Location`, and following it is a new request that is checked again. |
| Internal addresses | The resolver drops loopback, private, link-local, CGNAT and metadata addresses, so an in-scope name that points inside the network cannot be used to reach it. `--allow-internal` turns this off for lab targets. |
| Writes | `--writes deny` allows only GET, HEAD and OPTIONS. `ask` (the default) asks on the terminal for anything else, and refuses when there is no terminal. `allow` allows every method. |
| Traffic governor | Per host: a token bucket, a cap on requests in flight, jitter, and backoff on 429/503 that honours `Retry-After`; a host that asks for a long pause is left alone and the worker is told to move on. `--noise quiet`, `balanced` (default) or `aggressive`. An identical GET or HEAD within `--get-cache-secs` (default 15) is answered from the earlier response, which keeps its request id; requests with different headers, such as another user's token, are always sent. The report lists requests and throttles per host. |
| JavaScript map | `map_javascript` reads an app's scripts, including the ones loaded only when needed (webpack, Vite, Next.js), and lists requests with methods and parameters, GraphQL operations, WebSockets, client-side routes, base URLs and exposed source maps, each with the id of the request that shows it. It only downloads scripts and their declared source maps, through the same scope check, pacing and ledger; the code is read, never run. Up to 100 files of 16 MB a call. A test account's session goes only to the hosts named in the call. |
| API fingerprint | `fingerprint_api` reads the run's own recorded traffic, from every worker, tool and browser run, and sends nothing. It lists products and versions with the header, cookie name or error text that shows each, API styles, sign-in schemes, error shapes, path prefixes that may be different backends, endpoints with the status each account got, OpenAPI operations nobody has requested, and what is still unknown. Text that a request itself contained does not count as a sign. |
| Race tests | `race_requests` sends 2 to 20 copies with last-byte synchronisation over HTTP/1.1 (TLS included): every copy is primed, then the final bytes are released together. Each copy is recorded with its own request id. A state-changing race needs write permission and the host's lock, like any write. Race connections go directly to the target, not through an HTTP proxy. |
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
  accounts need the same `--identities`, and callback findings a callback server.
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
two tools that run in Judah's probe sandbox. Each worker has its own workspace,
so files persist between its jobs.

- `run_command` runs a shell command, with curl, wget, jq, python3, nc, sqlmap,
  ffuf, katana, httpx, nuclei (templates in `/opt/nuclei-templates`) and nmap
  (TCP connect scans through `proxychains4`).
- `run_browser` runs a list of steps (open, click, fill, press, wait, read,
  elements, eval) in headless Chromium, for DOM XSS, client-side routes and
  single-page apps. It reports each step, the dialogs that fired and console
  errors. The steps are run by `david-browser`, a Rust program built into the
  `probe-runner` image, so rebuild `probe-egress` and `probe-runner` when you
  update; David refuses `run_browser` until the relay reports support for it.
  The image build needs Docker Compose 2.17 or later. Workers queue for it, because the
  runner has room for one browser at a time. It starts signed out, or signed in as a
  test account (`as_identity`, see [Multi-account testing](#multi-account-testing)). A bug that
  shows only in the rendered page stays unverified, because no recorded response
  contains the proof.

Rules for both:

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
  brute-force tools, nmap's brute/dos/exploit scripts, raw-packet scans, and any
  nuclei run without `-etags dos,fuzz,bruteforce,intrusive` (nuclei's own ignore
  list is not present in the sandbox).
- One job may send 300 requests. When it reaches the limit, the worker is told
  that the result is partial.
- Every HTTP exchange the tool makes is recorded by the relay (HTTPS
  included) and added to the traffic ledger with its own request id, so a
  finding found with sqlmap is cited and verified like any other. The
  exchanges count toward the host's traffic statistics and 429/503 backoff.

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
- **In the browser.** `run_browser` with `as_identity` starts signed in: the
  account's cookies are set for each host the browser contacts and its headers
  are added to every request. Give `local_storage` as well if the app keeps its
  token there, as many single-page apps do; otherwise such an app shows its
  sign-in page. An app with `local_storage` keeps the `Authorization` header it
  sets itself. Page scripts can read the account's anti-forgery cookies but not
  its other cookies. Cookies and stored values the site renews are used from
  then on by plain requests too, except a header such as `Authorization`, which
  stays as given. This needs `probe-egress` and `probe-runner` rebuilt.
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
| `crates/david-browser` | Runs browser steps in Chromium. Its program goes into the `probe-runner` image. Its browser tests need `DAVID_CHROMIUM` set to a Chromium binary and are skipped without it. |

`cargo test` runs the unit tests and two scripted end-to-end runs. Those runs
use the SDK's mock transport, a local target and a stand-in Judah, and check
the plumbing: dispatch, scope and write refusals, evidence verification, and
the payload Judah receives.

## Not built yet

`docs/PARITY.md` tracks David against ARTEX's efficiency mechanisms and Judah's
platform features. In short:

- Logging accounts in from a username and password (today an account is given as session material).
- Retests of findings proved with a login from the page (today: `david retest`).
- David runs in the /agent page's ledger, attack-graph and replay panels.
- Confirming a finding that only the browser can show (DOM XSS).
- Shell tools acting as a test account.

## Provenance

The design (planner and workers over a dual graph, evidence-bound findings,
loop guards, an untrusted-output boundary) follows ideas described in the
public documentation of ARTEX (github.com/BaaRai/ARTEX). No ARTEX source code
was copied or translated: ARTEX is AGPL-3.0, and David is written from scratch.
