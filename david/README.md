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
  intents, keep plan notes across rounds, mark a goal as met with `prove_goal`, or
  end the engagement with `conclude`. It also sees the leads — next steps that
  confirmed results open, and ideas workers left behind — and follows one by
  naming it when it dispatches. Each round is a new, short conversation, so its
  context does not grow over a long run.
- **Goals.** Before the first round, the operator's request is split into goals:
  end results, not steps. Limits the operator states ("no brute forcing") become
  rules in the planner's and every worker's instructions; a rule counts only with
  the operator's own words quoted for it. A goal is proven one at a time and code
  checks the evidence: a confirmed finding (of the right class, if the goal names
  one), or a fact with quotes that stand in recorded responses. A goal without a
  single result that would settle it ("test this site") is open-ended and never
  counts as proven. Without `--goal` the whole run is open-ended. If the split
  fails, the request stays one open-ended goal. Rules are instructions, not
  enforced by code: use `--exclude` and `--writes` for what must not happen.
- **What may end a run.** When the planner wants to stop with goals unproven or
  open-ended, code lists what nobody touched: named hosts without a request, endpoints never
  requested, endpoints that refused an anonymous request and were never tried
  with an account, and unproven goals. In the default `--mode goal` each item holds
  the run up once, at most three times in all. In `--mode coverage` it holds until
  it is tested (a sweep does not count) or left out with a reason, also when the
  goals are proven; a planner that gets nowhere three times in a row is let go. The budget
  and `--max-planner-rounds` end a run in either mode. Endpoints that would change data are not
  asked for while writes are denied. The report lists what stayed untested.
- **Scheduling.** A free worker slot claims the next queued intent at once,
  including an intent the planner queued a moment ago in a round that is still
  running. The run ends when nothing is running, nothing is queued, and the
  planner has seen every completion without queuing anything new, and what may
  end a run (above) allows it. Intents still
  queued when the planner concludes are recorded as skipped.
- **Workers.** A worker gets one intent and a snapshot of the graph. It has
  `http_request`, `race_requests`, `read_response`, `list_endpoints`,
  `sweep_endpoints`, `dns_lookup`, `discover_paths`, `check_jwt`,
  `check_graphql`, `check_fields`, `load_skill`, `search_graph`,
  `graph_detail`, `record_fact`, `record_dead_end`, `record_finding` and
  `finish_intent`, and runs until it finishes or hits its turn or token cap.
  The request tools build file uploads (`multipart/form-data`) from a list of parts:
  text, binary, a zip archive, or a file padded to test a size limit (1 MB at most).
  A reply cut off at the length limit is asked for again, twice in a row at most.
  The worker's brief carries what the intent builds on — its parent fact or
  finding in full, and the handoff of the worker that produced it — and any
  skill the planner chose for it.
- **Coded checks.** Some tools do a fixed check in code, not with the model, so
  it is the same every time. `check_jwt` reads a token's header and claims and
  names what is worth testing, cracking a weak HS256 secret locally. `check_graphql`
  probes introspection, GET queries and batching. `check_fields` tests mass
  assignment: each extra field against two random-named controls, leaving out what
  changes by itself. `discover_paths`
  requests a built-in wordlist of unlinked paths, calibrated against a miss so a
  catch-all is not read as hits, and adds what it finds to the endpoint map.
- **Handoffs.** `finish_intent` takes, besides the summary, what the worker
  ruled out, what it noticed outside its intent, and follow-up ideas. Request
  ids that name no recorded exchange are dropped. The handoff is shown in the
  overview and in the next worker's brief; each idea becomes a lead for the
  planner.
- **Leads.** From the confirmed findings and the facts that `record_fact`
  marked as giving something (a credential, a signing key, source, an internal
  address), code works out the next steps — per class, and pairs on one host —
  and shows them to the planner each round as numbered leads, alongside the
  workers' ideas. Steps that would change data are left out while writes are
  denied. The planner follows one by naming it in `dispatch_intent`'s `lead`, so
  it is offered once; an unfollowed next-step lead holds the run up once before
  it ends, like other untouched surface.
- **Sibling routes.** When a flaw that sits in one route's code is confirmed
  (injection, access control, upload and so on), code looks through the
  endpoint map for the routes most like it — same resource, same parameter, same
  shape — that nobody tested for that class, and offers up to eight as one lead.
- **Signals.** Before each planner round, code looks through the newly recorded
  traffic, without a request or a model call: database errors and stack traces,
  secrets and password fields, input repeated in HTML, redirects that follow a
  parameter, CORS, serialized objects, XML and uploads that are accepted, tokens,
  and objects that only one account was tried on. It also knows parameter names
  that often take an address, a file or a redirect. Each is a lead; it goes away
  once an intent covers the same class, host and endpoint. A value that leaked is
  never repeated in one. Signals do not hold a run up.
- **Skills.** Each worker's instructions list short playbooks it can read with
  `load_skill` (access control, injection, XSS, blind/out-of-band, auth and
  tokens, GraphQL, files and paths, business logic, known issues, content
  discovery). The planner can put one in a worker's brief with `dispatch_intent`'s
  `skill`. The skills ship embedded in the binary; `--skills-dir` (or
  `DAVID_SKILLS_DIR`) adds the operator's own, overriding by name.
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

### OpenID Connect

`check_oidc` (`oidc.rs`) reads a provider's metadata and keys: unsigned tokens,
the implicit flow, missing or plain PKCE, short, private or shared keys. Given an
authorization request that works, it changes one thing at a time: eight kinds of
redirect address, no PKCE, plain PKCE, `response_type=token`. Each answer is
compared with the unchanged request and with one for a client that does not
exist; if that one is answered the same, it says CANNOT TELL. With `redeem` and
leave to write, it also uses a code twice, without its verifier, with a wrong one
and for another address. The results are leads for the worker to prove. A provider
out of scope is not touched, and clients that need a secret are not exchanged.

### Published CVEs

`lookup_cve` (`cve.rs`) reads one record from the National Vulnerability Database
by its CVE number: what it is, affected versions, severity, whether CISA lists it
as exploited, and references. Planner and workers have it. The number is all that
is sent: the tool takes no product, version or host, so nothing about the target
reaches NVD. A record that is missing and a lookup that failed are told apart. An
affected version is a reason to test, never a finding.

David needs to reach `services.nvd.nist.gov`. It keeps to NVD's limit of five
requests in 30 seconds and remembers records while it runs. Set `DAVID_CVE_URL`
to a mirror with the same API, or to `off`.

### Answers that never change

When six different requests in a row to one endpoint, with the same parameters,
get the same answer, the worker is told; after twenty it can send no more of them
(`sameness.rs`). What was sent, times and long tokens are left out of the
comparison, and a slow answer counts as a different one. When a host gives one
page for six different paths, workers and planner are told that a 200 there does
not mean a path exists.

### Blind injections and races

These have nothing to quote, so code measures them (`trial.rs`, `trials.rs`) and
a finding cites the result with `measurement_id`:

- **`check_blind` with `{{condition}}`** sends 14 conditions that code makes up,
  half true and half false, in random order. The status or a word of the page
  must follow them every time. They are sums such as `5120-340=4780`, because a
  filter that blocks `1=1` would answer the two sides differently by itself.
- **`check_blind` with `{{delay}}`** asks for 2, 3, 5 and 6 seconds between four
  requests without a delay, in random order. The answers must be late by what
  was asked, or by the same multiple of it. A page that is just slow fails.
- **`confirm_race`** sends the copies one after another, which shows the limit,
  then at the same moment, each round from something unused. Two races must let
  more through than the limit, which must hold every time in turn.

A result only confirms a finding of a fitting class on the tested path. A retest
makes the same test again; a race that is not won is inconclusive, never fixed,
and one confirmed with single-use values is not sent again. Judah's Validate
button cannot repeat these, so it asks for a retest by David. `confirm_race`
counts answers that say the request took effect; it does not read the result
back.

What is left, such as a missing header or a result that happens only once, is
reported as unverified with the reason, so a person can judge it.

## Safety controls

| Control | What it does |
|---|---|
| Scope | Exact hosts, IPs and `*.domain` rules, plus `--exclude`. Anything else is refused before any packet is sent. |
| Redirects | Never followed automatically. The model sees `Location`, and following it is a new request that is checked again. |
| Internal addresses | The resolver drops loopback, private, link-local, CGNAT and metadata addresses, so an in-scope name that points inside the network cannot be used to reach it. `--allow-internal` turns this off for lab targets. |
| Writes | `--writes deny` allows only GET, HEAD and OPTIONS. `ask` (the default) asks on the terminal for anything else, and refuses when there is no terminal. `allow` allows every method. |
| Traffic governor | Per host: a token bucket, a cap on requests in flight, jitter, and backoff on 429/503 that honours `Retry-After`; a host that asks for a long pause is left alone and the worker is told to move on. `--noise quiet`, `balanced` (default) or `aggressive`. An identical GET or HEAD within `--get-cache-secs` (default 15) is answered from the earlier response, which keeps its request id; requests with different headers, such as another user's token, are always sent. The report lists requests and throttles per host. |
| Race tests | `race_requests` sends 2 to 20 copies that finish arriving together. Where an HTTPS server offers HTTP/2, all are streams of one connection and the frames that complete them leave in one write, small enough for one packet. Otherwise, or with `protocol: http1`, last-byte synchronisation over HTTP/1.1: every copy is primed on its own connection, then the final bytes are released together. The result says which was used. Each copy is recorded with its own request id. A state-changing race needs write permission and the host's lock, like any write. Race connections go directly to the target, not through an HTTP proxy. |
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

Add `--goal "Read another customer's order. Do not touch payments."` to say what
to show, and `--mode coverage` to go on until every known endpoint was tested.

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
jq, sqlmap, ffuf, httpx, katana, python3, nmap (TCP connect scans through
`proxychains4`) and nc. Each worker has its own workspace, so files persist
between its commands. It also gets `scan_known_issues`: a nuclei run over the
image's pinned offline templates, with the
dangerous template groups (dos, intrusive, fuzzing, brute force) excluded, held
to the same scope and read-only policy. nuclei runs as a longer "scanner" job
(up to 300 s and 5,000 requests); a template match is a lead to reproduce with
`http_request`, not a finding. The scan keeps to the run's noise profile, so the
default is a small set (tag `config`, about two minutes at the default pace);
`exposure`, `misconfig` and `cve` are larger than one job. A scan that reached a
limit, ran out of time or was held back says NOT COMPLETE, so it is not read as
clean. Every request either tool makes is recorded.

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
- **Or a user name and a password.** With `login` instead of a session, David
  logs the account in before the first round, and again when its session ends:

  ```json
  [{ "name": "alice", "markers": ["alice@example.com"],
     "login": { "url": "https://app.example.com/login", "username": "alice@example.com",
                "password": "env:ALICE_PASSWORD", "check": "https://app.example.com/me" } }]
  ```

  If the page at `url` has a login form, that form is sent with its hidden
  fields; its target must be on the same origin. Otherwise the credentials go
  there as JSON. Optional: `username_field`, `password_field`, `extra` (more
  fields), `format` (`json` or `form`, to skip the look at the page),
  `token_field`, `header`, and `check`, a page only a logged-in user gets. A
  login is tried once, since a wrong one can lock the account; an account that
  could not be logged in is refused by every tool instead of passing for
  anonymous. This login is sent under every write policy, `--writes deny`
  included: giving the password is the permission for it. The password is never
  recorded, saved or shown to the model. Logins with a second factor, a captcha
  or an outside provider do not work; give a session for those.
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
- **Sessions that end.** When an account is refused (401, or a redirect to a
  login), code asks again for a page that account could read before. If that is
  refused too, or the token's own time is over, the session has ended: an account
  with a `login` is logged in again, and for one David logged into, the recorded login is sent once more, the session
  replaced, and the request repeated. A login that fails is not tried again, and
  a registration is never repeated. Otherwise the worker is told that the
  refusal says nothing about access control. Races and proof repeats do not
  renew a session themselves.
- **Code decides.** An access-control finding (IDOR, broken access control,
  auth bypass) is confirmed only when its cited requests were made as at least
  two identities (anonymous counts as one) and a quote appears in both. A
  request with a token or cookie set by hand counts as neither. The
  control is a request the other account is allowed to make.
  An authentication bypass can be shown another way: with no session or a token
  the target never issued, where the control on the same path got 401 or 403.
  Intents and dead ends carry the identity in their fingerprint, so a dead end
  found as one account leaves the others open.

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
sent) and **Test everything** (coverage mode).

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
- Blind XSS.
- OpenID Connect: clients that need a secret, and the application's side of the
  login as coded checks.

## Provenance

The design (planner and workers over a dual graph, evidence-bound findings,
loop guards, an untrusted-output boundary) follows ideas described in the
public documentation of ARTEX (github.com/BaaRai/ARTEX). No ARTEX source code
was copied or translated: ARTEX is AGPL-3.0, and David is written from scratch.
