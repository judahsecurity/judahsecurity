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
  `http_request`, `race_requests`, `confirm_race`, `read_response`, `list_endpoints`,
  `sweep_endpoints`, `list_inputs`, `sweep_inputs`, `map_javascript`, `fingerprint_api`, `check_jwt`, `check_graphql`, `check_oidc`, `discover_paths`, `test_delay`,
  `test_injection`, `test_smuggling`, `try_values`, `probe_body`,
  `try_variants`, `raw_request`, `test_hosts`, `test_refused_path`, `dns_lookup`, `search_graph`, `graph_detail`, `read_playbook`, `record_fact`, `record_dead_end`, `record_finding` and
  `finish_intent`, and runs until it finishes or hits its turn or token cap.
  The request tools build file uploads (`multipart/form-data`) from a list of parts:
  text, binary, a zip archive, or a file padded to test a size limit (1 MB at most).
  A reply cut off at the length limit is asked for again, twice in a row at most.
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
  with the run. `map_javascript` reads further: files an app loads only when needed,
  source maps, GraphQL operations and client-side routes. The API calls it finds join
  the map. It is read from text, not by running the scripts, so it can miss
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

A race is proved by a test of its own, `confirm_race`. Code sends the copies
one after another, which shows how many the server lets through, and then at
the same moment. At least two races must let more through than that limit, which
must hold every time in turn. Every round needs something unused: requests that
make or reset it, or 8 unused values, half for the test and half for the proof.
With `readback`, a page that shows what changed (a balance, a list), code reads
it before and after every round and judges by that, not by the answers: a server
may answer copies alike and count them once. Without one it counts the answers,
and the receipt says so. Recording the finding runs the test again, and so does
a retest.

A lost race during the run says "cannot tell". A retest of a confirmed race
makes up to 8 races, and says "fixed" if in every one exactly the limit got
through, no copy was turned away before the application, and the HTTP version is
that of the proof. A race confirmed with codes needs new ones, since its own are
spent: `--race-value CODE`, 4 or more, 16 to tell that it is fixed.

Some real vulnerabilities cannot be confirmed this way: a one-time coupon with
no second one, or a missing header. They are reported as unverified with the
reason, so a person can judge them.

## How a run is steered

The model decides what to try. Code decides what it may not forget or claim:

- **Objectives.** The planner splits the goal; each part is closed with evidence
  or a reason. One that asks for an effect needs a confirmed finding.
- **Follow-ups.** Each confirmed finding asks for its next step and for a look at
  related endpoints; an unconfirmed or doubted one asks for proof. An intent
  whose worker ran out of budget or lost the model is offered again, and the
  next worker gets what was done. With the sandbox, each host that answers has
  to be searched once for paths that no page or script names (admin areas,
  backups).
- **Late in the budget.** Once three quarters are used, the planner is told to
  open no new ground and only prove, finish and close.
- **Conclusion.** The run cannot end while objectives, follow-ups or known
  endpoints are open, unless the planner says why. The report lists them. When
  the budget runs low, it may always end.
- **Second look.** After code has repeated a proof, the decision model reads the
  evidence and may doubt what the finding claims. That lowers the confidence
  from confirmed to high; it never removes a finding.
- **Repair.** When a proof fails, the worker is told what probably went wrong.
- **Advice.** Inputs that change nothing, hosts and tools that stopped working,
  hosts that take most requests for few results.
- **Playbooks.** 25 short notes in `crates/david/playbooks`, one per class.
  `--playbooks-dir` (or `DAVID_PLAYBOOKS_DIR`, for `serve` too) adds `.md` files
  of your own, 8,000 bytes each at most. One named after a class David has notes
  on, such as `sqli.md`, replaces them; any other, such as `payments.md`, is
  offered to workers by its name and first line. They are instructions to the
  model, so use only files you trust. They are not saved with a run: give the
  folder again to `resume`. With Docker Compose, put them in
  `data/david-playbooks` and set `DAVID_PLAYBOOKS_DIR=/work/playbooks`.

### Possible honeypots

David's own code watches the recorded traffic for content no real server would
have, and sends nothing extra for it. A host is named as a possible honeypot when:

- it serves the page a known honeypot ships with (Conpot, Glastopf);
- its pages claim to be five or more rival gateway products at once; or
- a login page asked for an HTTP Basic login, then took three or more different
  made-up ones and refused none. A broken login check does this too, and the
  reason says so.

An exposed `.git`, `.env` or backup is never a sign, because it is usually a real
finding. The planner is told to spend little more on such a host and not to have
files or code from it run. The host is named in `report.md` and in the final
answer. Nothing is blocked, and findings are still recorded.

On the /agent page, David is also told at the start which hosts in scope Judah's
own scans suspect (`backend/app/services/honeypot_service.py`).

### Coverage: what became of every case

A case is one vulnerability class at one endpoint (and parameter). The planner
makes one by dispatching an intent that names them; workers add others with
`record_case`; a finding or dead end without a case makes its own. In the report
each has one outcome, worked out by code from what was recorded:

| Outcome | Meaning |
|---|---|
| demonstrated | A finding on it was confirmed by the proof check. |
| ruled out | A dead end covers exactly this case, citing the requests that tested it. |
| blocked | Not tested to a result, with the reason. It does **not** mean the weakness is absent. |

Blocked covers a request the write policy refuses, something else that is missing
(such as a valid session), a finding the proof check did not confirm, and a test
that was never started, was cut off, or ended without a recorded result.

- With `--writes deny` or `listed`, endpoints that only take requests the run may
  not send are listed as blocked even if nobody noted a case for them.
- Responses that only turn a request away (401, 403, 405) cannot rule anything out,
  except in access control. Forged tokens that all get 403 are blocked for want of a
  valid session.
- A worker that finishes without a result for its case is asked for one, once.
  `prove_goal` is refused once per round while cases are open.
- The report is written however the run ends: concluded, out of budget, stopped, or
  with a worker still hanging. A tool call without a result after 10 minutes is
  given up and the worker goes on. A resumed run has its cases open again.

It is in `report.md`, `coverage.json` and the answer on the /agent page. A case
nobody noticed is not in it.

## Safety controls

| Control | What it does |
|---|---|
| Scope | Exact hosts, IPs and `*.domain` rules, plus `--exclude`. Anything else is refused before any packet is sent. |
| Redirects | Never followed automatically. The model sees `Location`, and following it is a new request that is checked again. |
| Internal addresses | The resolver drops loopback, private, link-local, CGNAT and metadata addresses, so an in-scope name that points inside the network cannot be used to reach it. `--allow-internal` turns this off for lab targets. |
| Writes | `--writes deny` allows only GET, HEAD and OPTIONS. `ask` (the default) asks on the terminal for anything else, and refuses when there is no terminal. `listed` allows only the requests named with `--permit-write` (see below). `allow` allows every method. |
| Traffic governor | Per host: a token bucket, a cap on requests in flight, jitter, and backoff on 429/503 that honours `Retry-After`; a host that asks for a long pause is left alone and the worker is told to move on. `--noise quiet`, `balanced` (default) or `aggressive`. An identical GET or HEAD within `--get-cache-secs` (default 15) is answered from the earlier response, which keeps its request id; requests with different headers, such as another user's token, are always sent. The report lists requests and throttles per host. |
| JavaScript map | `map_javascript` reads an app's scripts, including the ones loaded only when needed (webpack, Vite, Next.js), and lists requests with methods and parameters, GraphQL operations, WebSockets, client-side routes, base URLs and exposed source maps, each with the id of the request that shows it. It only downloads scripts and their declared source maps, through the same scope check, pacing and ledger; the code is read, never run. Up to 100 files of 16 MB a call. A test account's session goes only to the hosts named in the call. |
| API fingerprint | `fingerprint_api` reads the run's own recorded traffic, from every worker, tool and browser run, and sends nothing. It lists products and versions with the header, cookie name or error text that shows each, API styles, sign-in schemes, error shapes, path prefixes that may be different backends, endpoints with the status each account got, OpenAPI operations nobody has requested, and what is still unknown. Text that a request itself contained does not count as a sign. |
| Race tests | `race_requests` (and `confirm_race`, 2 to 10 copies) sends 2 to 20 copies: every copy is primed, then the ends are released together, in one packet over HTTP/2 where an https server takes it, else as last bytes over HTTP/1.1. Each copy is recorded with its own request id. A state-changing race needs write permission and the host's lock, like any write. Race connections go directly to the target, not through an HTTP proxy. |
| Repeated work | The planner cannot queue an intent while the same work is queued or running, or repeat a disproved idea without new evidence. Intents take turns changing state on a host: a turn covers a write and the look at its result, and a steady writer gives way after four. Others wait in order (`--lease-wait-secs`, default 180). |
| Budgets | Run and per-intent caps on tokens and turns. A reserve is kept so the planner can always write its conclusion. |
| Loop guard | The same failing call is refused after 2 tries, the same call after 4, and 6 failures in a row end the intent. |
| Untrusted output | Target responses are wrapped in markers carrying a per-run nonce. The prompts say text inside them is data, never instructions. |
| Authorization | `--authorized-by` is required and recorded in the run's report. |

### A list of permitted writes

`--writes listed` keeps the run read-only except for the requests you name:

```bash
david run --target shop.example.com --scope shop.example.com \
  --scope api.example.com --authorized-by "you" \
  --writes listed \
  --permit-write "POST /login" \
  --permit-write "DELETE api.example.com/items/*"
```

- A rule is a method (POST, PUT, PATCH or DELETE), a host if it is not the
  target, and a path. The path must match exactly, including case and a trailing
  slash. `*` stands for one whole segment with a plain value, such as an id.
  At most 50 rules; an unclear rule stops the run from starting.
- A rule does not look at the query or the body, and covers every port. Do not
  list a path where a parameter chooses the action if you would not permit every
  action.
- A listed request with a header or `_method` parameter that could turn it into
  another method, path or host is refused.
- The list applies to `http_request`, `compare_identities`, `race_requests`, the
  repeats that confirm a finding, and later retests. Commands in the sandbox and
  browser visits stay read-only, because the relay cannot hold them to the list.
- The list is saved with the run, so a resume or retest cannot widen it. Everything
  it refused is in the coverage report as blocked.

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
`cases.json` (the outcome of every case), `coverage.json` (which inputs were tested),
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

- A race confirmed with codes needs new ones: `--finding n4 --race-value CODE`,
  repeated (see above).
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
three tools that run in Judah's probe sandbox. Each worker has its own workspace,
so files persist between its jobs.

- `run_command` runs a shell command, with curl, wget, jq, python3, nc, sqlmap,
  ffuf, katana, httpx, nuclei (templates in `/opt/nuclei-templates`) and nmap
  (TCP connect scans through `proxychains4`).
- `scan_known_issues` runs nuclei over the image's templates for the tags it is
  given, at the run's own pace, for up to 5 minutes and 5,000 requests. It is
  always read-only and leaves out the dos, fuzzing and brute-force templates. A
  scan that was cut short says so. A match is a lead, never a finding.
- `open_in_browser` opens a page in headless Chromium and runs a list of steps on
  it (open, click, fill, press, wait, read, elements, eval), for DOM XSS,
  client-side routes and single-page apps. It reports the page's text, links and
  fields, each step's result, the dialogs that fired and console errors. The steps
  are run by `david-browser`, a Rust program built into the `probe-runner` image,
  so a target's pages never load next to David's keys. Rebuild `probe-egress` and
  `probe-runner` when you update: David sends no visit until the relay reports
  support for it. The image build needs Docker Compose 2.17 or later.

Rules for all:

- The command runs as an unprivileged user in `probe-runner`, on a network
  whose only way out is `probe-egress`.
- David sends the run's scope as exact rules (`scope_rules`): exact hosts,
  subdomain rules without the apex, and exclusions. The relay matches them
  exactly, so a tool can reach no more than David's own requests can. David
  checks the relay's `/healthz` for this feature first and sends no job to a
  relay without it.
- With writes denied, or with `--writes listed`, the relay lets only GET and HEAD
  out and closes the raw-TCP lane. With writes allowed, it lets every method out,
  DELETE included, and the worker first takes the host's write lock. (A
  `probe-egress` built before this was added still refuses DELETE.) In `ask` mode
  the operator is asked once per command, and a "no" runs it read-only.
- Commands that are destructive or cannot work are refused before they are
  sent: sqlmap's OS-shell, file-write and `--risk 3` options, `--dump-all`,
  brute-force tools, nmap's brute/dos/exploit scripts, raw-packet scans, and any
  nuclei run without `-etags dos,fuzz,bruteforce,intrusive` (nuclei's own ignore
  list is not present in the sandbox).
- One job other than a known-issue scan may send 300 requests. When it reaches the limit, the worker is told
  that the result is partial.
- Every HTTP exchange the tool makes is recorded by the relay (HTTPS
  included) and added to the traffic ledger with its own request id, so a
  finding found with sqlmap is cited and verified like any other. The
  exchanges count toward the host's traffic statistics and 429/503 backoff.

For `open_in_browser`:

- Whether injected script ran is decided by code. Each run has a calculation,
  such as `57077*19183`, and a payload must show its result in an alert. A page
  that repeats the payload shows the calculation, not the result. A visit with an
  `eval` step proves nothing, because the step could have shown the alert itself.
- A visit has its own id and is cited like a request. The proof check opens the
  page and the control page again; `david retest` does too, given `--sandbox-url`.
- Visits are read-only unless the worker asks for `changes_data`, which needs the
  write policy and the host's write lock.
- The container runs one browser at a time, and a visit takes a few seconds, so
  parallel workers wait for each other here.
- WebSockets do not pass the relay. Judah's own Validate cannot repeat a visit
  and says so.
- It starts signed out, or signed in as a test account (`as_identity`, see
  [Multi-account testing](#multi-account-testing)).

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

## Blind injection by delay

Where a payload runs but nothing comes back and nothing can call out, the time to
answer is the only sign. `test_delay` takes one request with `{{seconds}}` inside
the payload, such as `SLEEP({{seconds}})`, and sends it up to 8 times, asking for
0, 2 and 5 seconds in turn. Code decides: the extra time must follow the number, so
a slow page or a fixed hold-up does not count. If the first delay has no effect, or
runs many times over, the test stops after three requests. `{{seconds}}` as a whole
parameter value is refused, because a target that then waits does what it was asked.

A finding cites one delayed request, leaves the quotes empty, and gives the request
that asked for 0 seconds as control. Recording it, and `david retest`, run the whole
test again. Judah's Validate gets no requests for such a finding, because it compares
responses, which look the same with and without the delay.

## Injection checks and leads

Three worker tools send a bounded set of requests and compare the answers in
code, so the model does not judge pages by eye:

- `test_injection` tests one place, marked `{{value}}`. For SQL it adds a
  condition to a value that works. It counts only if every true condition gives
  the normal page and every false one gives the same other page, several times
  with new numbers. Conditions are added with AND, never OR, which could match
  every row of an UPDATE or DELETE. For templates and shells it sends a
  calculation and looks for the result. A finding by conditions cites the
  requests the tool names, with no quote; the test then runs again.
- `try_values` sends up to 25 values in one place and lists how each answer
  differs from the normal one.
- `probe_body` leaves out, empties and retypes each field of a JSON body, and
  adds fields the client never sends (mass assignment).

Methods that can change data need the same approval and turn as any other write.

Four more checks compare answers in code or work through a fixed list. What they
report names the requests to cite; "not shown" covers only what they try:

- `check_jwt` sends a request without its token, with a signature of zeros, with
  `alg: none`, and signed with a well-known secret if the real token uses one
  (found without a request). Not covered: RS256 to HS256, and the `kid`, `jku`
  and `jwk` fields.
- `check_oidc` reads an OpenID Connect or OAuth provider's metadata and keys:
  unsigned tokens, the implicit flow, missing or plain PKCE, short, private or
  shared keys. Given a login request that works, it changes one thing at a time:
  eight kinds of redirect address, no PKCE, plain PKCE, `response_type=token`.
  Each answer is compared with the unchanged request and with one for a client
  that does not exist; if that one is answered the same, it says CANNOT TELL.
  With `redeem` and leave to write it also uses a code twice, without its
  verifier, with a wrong one and for another address. It reports leads, which
  the worker proves as usual. A provider out of scope is not touched, and
  redirects are not followed. A client that needs a secret is exchanged if you
  give it with an account: `"client_secrets": {"shop": "env:SHOP_SECRET"}`, by
  client id, or `client: shop=…` in the **Test accounts** box. It is sent in the
  header or the form, whichever works, and then also left out and replaced with
  a wrong one. Clients that sign in with a key or a certificate are not
  exchanged.
- `check_graphql` tries introspection and lists the operations, then field-name
  hints, several operations in one request and form posts. It sends queries only,
  and with writes denied or listed, only as GET.
- `discover_paths` asks for about 120 common paths that the site may not name,
  compared with a path that cannot exist. Paths such as `/logout` are left out.

The planner also gets leads each round, read by code from the recorded traffic
without sending anything: parameters that come back in the page or hold an
address, a file name or a serialised object, database errors, secret fields in
answers, values that break the server or make it slow, objects only one account
asked for, pages that refused a visitor and that no account tried, and requests
after which a number such as a balance changes (a race may break its limit). A
lead goes away once an intent is about it.

Not covered: NoSQL, LDAP and XPath injection, and second-order injection. A
refused payload is reported as untested; the next section is about those.

## Which inputs were tested

Each run ends with a checklist of what it tested, in the report ("Inputs
tested") and in full in `coverage.json`. The answer on the /agent page gets one
line of it. It is worked out from the recorded traffic, not from what a model
says it tested, so a resumed run needs nothing extra.

- **Inputs** are query values, form, JSON, GraphQL and multipart fields, ids in
  paths, cookies and the site's own headers. Session and anti-forgery tokens are
  left out. A name that only David used counts when the site mentions it or
  another value alone gives another answer; the others are listed as `guessed`.
- **Classes** fit an input by its name and by how it behaves: a value that comes
  back in a page asks for XSS, one that ends up in a redirect for an open
  redirect, one that is a URL for SSRF, whatever it is called.
- **State** of each pair: `found` is a confirmed finding; `tested` means that
  enough different values of that class were sent and answered; `inconclusive`
  that there were too few, that half or more were refused, that the endpoint
  never gave a normal answer, or that something looks as if it worked and no
  finding says so; `blocked` that everything was refused (403, 406, 429, a
  gateway error); `untested` that nothing was sent. Access to another account's
  object (`idor`) is tested only when two accounts asked for the same one.

`tested` says what was tried, not that the input is safe. Values that a sandboxed
tool hides in an encoding of its own, and requests written byte by byte, are not
recognised.

### Sweeping inputs

`sweep_inputs` runs the first tests on every input nobody has tested: SQL
injection, reflected XSS, template and command injection, file inclusion, open
redirects and, with a callback server, SSRF. The tests are those of
`test_injection`, so a hit comes with the request ids that confirm it. One call
covers many inputs in one model turn. It does no access control, business logic,
NoSQL, uploads or stored XSS.

- It starts from a recorded request and replaces one value; an input that only
  the site's code names is asked with a made-up request.
- Requests that change data are left out unless the run allows writes *and* the
  worker asks for them. Deletions, passwords and paths such as `/logout` are
  always left out.
- A call sends about 200 requests or takes two minutes, all sweeps of a run
  about 2,000 requests, at the pace of any other traffic. It stops at a 429 or
  when three inputs in a row give no usable answer. Each input is tried once per
  account, also after a resume.

David also starts these sweeps itself, without a model call: each time a worker
ends, the inputs it brought get their first tests beside the running workers.
The planner is woken when something looks like a hit and has a worker prove it.
Nobody has looked at these requests first, so more is left to a worker:

- With `--writes allow`, requests that add objects are varied, and changes only
  to objects this run created. Accounts, deletions and whatever may reach people
  or cost something (mail, messages, orders, payments) are not touched, and an
  endpoint gets about 150 such requests at most. With `ask` and `deny`, only reads.
- A read that refused visitors is tried again as an ordinary account once there
  is one. A form nobody has submitted gives no request to start from; the planner
  sees a list of those and is asked to have each submitted once.
- `--no-input-sweep` turns it off; it is always off with `--noise quiet`.

### How it steers the run

Each round the planner sees the 25 most valuable gaps: hits that nobody
recorded, then serious classes on endpoints that work. What an intent or dead
end is about is not shown again. `list_inputs` gives planner and workers the
whole list. `prove_goal` is refused while such a hit, or a serious class on a
working endpoint, is open, unless `leave_open` says why.

## Filters, refused pages and raw requests

- **`try_variants`** looks for a way of writing a request that a filter does not
  read and the application does: other encodings and character sets, the parameter
  given twice, padding, a form as multipart or JSON, small chunks, headers of an
  inside address. A variant counts only if the refused value passes and two harmless
  values still get their own answers through it. `test_injection` and `try_values`
  then send through it (`through`), and so do the proof check and a retest. Getting
  past a filter is no finding by itself.
- **`test_refused_path`** asks for a refused page in up to 23 other spellings
  (`//`, `/./`, `;x=1`, encoded letters, `X-Original-URL` and more), with GET only.
  Each page that opens is compared with the same spelling of a path that does not
  exist.
- **`test_hosts`** asks a server for other sites by the Host header: the inner names
  its answers gave away (`admin.corp`, `db.internal`) and names a worker gives. The
  planner gets a lead when an answer names one.
- **`raw_request`** sends one HTTP/1.1 request as it is written, for paths and
  headers an HTTP library cleans up.

What raw requests may not do:

- They connect to the in-scope host of `url` only, whatever the bytes say.
- A Host or address in them must be in scope, internal, or a name nobody has on the
  internet: a shared server could pass a foreign name on to its owner. An account's
  session is never sent with a name that is not in scope.
- They must be one request that ends in the same place for every server. Two lengths,
  odd `Transfer-Encoding` headers and requests hidden in a body are refused;
  `test_smuggling` looks for that without harm to other visitors.
- Other methods than GET, HEAD and OPTIONS, also in a method-override header, need
  write permission.

They go directly to the target, not through an HTTP proxy, and use HTTP/1.1. Judah's
Validate cannot repeat a finding made with one; `david retest` can.

## Published vulnerabilities (CVEs)

David reads product versions from recorded traffic: response headers, generator
tags, error pages and the script libraries a page loads. In a pentest it also
takes those in Judah's inventory. Each round it looks the products up in the US
National Vulnerability Database (NVD) and code compares the versions.

- The planner sees the CVEs that match, those exploited in attacks (CISA's
  catalog) first, and which products could not be checked.
- A server product with a CVE worth testing (exploited in attacks, or CVSS 7 and
  up over the network) becomes a follow-up, one per product and host. CVEs that
  only stop a service are never tested. Browser libraries are listed only.
- `lookup_cve` lets a worker look up any product, such as a plugin, or read one
  CVE in full.
- A matching version is a lead, never proof: the affected feature may be off, and
  Linux distributions fix bugs without raising the version.

NVD gets product names only, never the target or the version David saw; names
that contain the target's own are refused. Answers are kept for a day.
`DAVID_CVE_URL` sets another address or `off`; `NVD_API_KEY` is optional. CVEs
that NVD has not yet tied to product versions are not found.

## Request smuggling

`test_smuggling` asks whether a proxy or CDN and the server behind it disagree
about where a request ends. It tries HTTP/2 requests whose headers contradict
the end of the stream (H2.CL, H2.TE, and line breaks in header values and
names), and CL.TE and TE.CL over HTTP/1.1 with seven ways to write
`Transfer-Encoding` so that one server misses it.

- Each probe has a control that differs in one place. If the two servers
  disagree, the one behind waits for bytes that never come; the control is
  answered at once. A site counts only if all three probes wait and all three
  controls do not. The proof check and a retest run the test again.
- No second request is ever hidden in the first. The finding shows that the
  servers disagree, not what an attacker reaches with it.
- On a vulnerable site a probe can still break a single request of another
  visitor, so the test needs write permission and the host's lock. TE.CL is not
  tried once a CL.TE probe has waited, because it would leave a byte behind.
- Connections go directly to the target, not through an HTTP proxy. A back end
  that gives up in under five seconds is missed.

## Multi-account testing

Give David test accounts and it tests access control: whether one account can
read or change what belongs to another.

- **Accounts.** Each has a name, session material (headers such as
  `Authorization`, and cookies), notes, and markers: non-secret strings that
  belong to it, such as its email or an order number it owns. On the CLI,
  `--identities accounts.json` (values may be `env:NAME`); on the /agent
  page, the **Test accounts** box in David mode. Over the service API only
  literal values are accepted.
- **OAuth client secrets.** `"client_secrets": {"<client id>": "…"}`, 8
  characters or more, for `check_oidc`. Hidden from the model and the record like
  a session.
- **User name and password.** Instead of a session, an account can have
  `"login": {"username": "…", "password": "…", "url": "https://…/login"}`.
  David then signs it in itself; see below.
- **Secrets stay out of the model.** Workers name an account
  (`as_identity`), and its session is added when the request is sent. Every
  recorded request and response has the values replaced with labels such as
  `[alice: Authorization]`, including session cookies the target issues and
  tokens it echoes back, even in anonymous responses. The page sends accounts
  with the query only; they are never saved with the conversation.
- **Cookie jars.** Each account's cookies follow `Set-Cookie`, so a login
  made as an account keeps its session.
- **In the browser.** `open_in_browser` with `as_identity` starts signed in: the
  account's cookies are set for each host the browser contacts and its headers
  are added to every request. Give `local_storage` as well if the app keeps its
  token there, as many single-page apps do; otherwise such an app shows its
  sign-in page. A worker can also set an entry itself, with `{token}` in its value. An app with `local_storage` keeps the `Authorization` header it
  sets itself. Page scripts can read the account's anti-forgery cookies but not
  its other cookies. Cookies and stored values the site renews are used from
  then on by plain requests too, except a header such as `Authorization`, which
  stays as given. This needs `probe-egress` and `probe-runner` rebuilt.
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

### Signing in with a password

With `url`, David signs the account in when the run starts, and before a retest.
Without it, or where that fails, a worker finds the place and calls `log_in`.

- **Three ways.** The form of a sign-in page, with its hidden fields, cookies
  and redirects; a request to an API, whose token is taken from the answer; or
  the sandbox's browser, for a page that script builds. If a plain request
  cannot send the form, David uses the browser by itself. A page that asks for
  the password on a second screen needs steps from the worker.
- **The model never sees the password.** It writes `{{username}}` and
  `{{password}}`, and code puts the values in. The password goes to in-scope
  hosts only, to an address that looks like a place to sign in, and in the
  browser only into a password field. It is in no prompt, record or state file.
- **Code decides whether it worked**, from the token or cookie, the form coming
  back, and whether a visitor gets the same page. A cookie that opens nothing a
  visitor cannot see is accepted with a note saying so.
- **Renewal.** If a request as the account gets a 401 or is sent to a sign-in
  page, David signs in again and repeats it once, at most every five minutes.
  In the browser the worker sees the sign-in page and calls `log_in`.
- **No lockout.** After three refusals in a row the password is not sent again
  in that run, and the run goes on without the account. Resuming the run
  starts the count again.
- **Until it is signed in an account cannot be used**, so a visitor's request is
  never put down to it.
- Signing in needs no write permission: giving the password is the permission.
- David does not solve a second factor or a CAPTCHA; a person can, see below. A
  page with a CAPTCHA is recognized before the password is sent. Sign-in on a host
  outside the scope (single sign-on) fails; add that host to the scope.
- A password that is a common word, or shorter than eight characters, is hidden
  where it stands as a value, not wherever the word appears.

### Signing in by hand

For a second factor, a CAPTCHA, or a password you keep to yourself, a person signs
the account in, in the sandbox's browser, from the /agent page. Give the account
`"login": {"username": "…", "url": "https://…/login"}` without a password; David
also asks for a person when it could not sign an account in itself.

- **On the page**, a notice says which account needs you and why. **Open browser**
  shows the page as pictures and passes on mouse, keyboard and paste. **Done,
  signed in** hands the session to David; **Skip** goes on without the account.
- **While David waits.** The run does not stop. A worker that needs the account
  calls `ask_to_sign_in` and waits up to five minutes, once for each account. If
  you come later, the planner is told then.
- **What is kept.** The session, as for a password sign-in. What you type is in no
  prompt, event or record: requests from this browser are recorded with the names
  of their fields only, pictures are not stored, and the model sees neither.
- **Code decides whether it worked**: the site must have stored a cookie or token,
  and the page must not still ask for the password.
- **Who.** Only the user who started the run can open the browser, and the run's
  log says who did. The browser reaches in-scope hosts only, but your clicks can
  change data there, whatever the run's write setting.
- **Limits.** Ten minutes, or three without input. The sandbox runs one browser at
  a time, so workers' visits wait meanwhile. If the session ends later, David
  cannot renew it. Only the newest tab is shown. A CAPTCHA that loads from a host
  outside the scope does not appear until that host is added.
- Rebuild `probe-egress` and `probe-runner` first; David says so if they are old.

## Budget

A run ends when its tokens do: `--run-tokens`, 3 million by default, with cache
reads counted at a tenth. `--run-turns` (1,000) only stops a run of very many
small turns. The last 150,000 tokens and 12 turns are kept for the planner, so
workers stop there and the run still ends with a conclusion. A worker is told to
record what it has when 5 of its `--intent-turns` (40) are left, or when its or
the run's tokens are nearly gone.

## Black box and pentest

A run is **black box** by default: David knows its target and scope and finds
out everything else, like an attacker from outside.

A **pentest** also gets an inventory of what is known about the hosts in scope:
products and versions, open ports, endpoints, login pages and earlier findings.
Its hosts and endpoints are on the map from the start, and each open finding of
medium severity or higher (the 20 most severe) becomes a follow-up, to be proved
or disproved before the run may conclude. The inventory never widens the scope,
and it is no evidence: a finding still needs this run's own requests. It is
saved with the run, so a resumed run keeps it.

On the page, pick **Pentest** next to the target; Judah then sends the
organization's own records. On the command line, give a JSON file with
`--inventory` (its fields are in `crates/david/src/inventory.rs`).

### Memory across runs

Judah keeps a graph of each asset, which its own agent reads and writes too:
endpoints, parameter names, the status each account got, and what was tested
with what outcome. Runs from the page share it.

- **Every run adds to it**, after each worker and once in full at the end:
  endpoints that answered or that the site's code names, statuses, findings and
  dead ends. The backend files it under the run's organization, whatever the
  event says.
- **A pentest also reads it.** The planner sees each round what earlier runs
  tested and the findings on file with their status, a worker sees earlier tests
  of its endpoint, and known endpoints join the map once a host has answered. A
  black-box run is told nothing.
- **Never evidence.** The site may have changed, so an earlier dead end is shown
  with its date and refuses nothing.
- **No values.** Ids, tokens and addresses in paths are taken out before the
  report leaves David; parameter values, bodies and sessions are never in it.

A host that is not in the inventory has no memory. `AGENT_APP_GRAPH=false` on
the backend turns it off.

### What a run adds to the inventory

When a run from the page ends, black box or pentest, finished or stopped, what it
discovered goes into the organization's inventory, and the answer says how much
was new:

- hosts in scope that answered, with the web ports they answered on
- endpoints, with parameter names and what a visitor without an account got
- products and versions, and login pages
- names of other hosts seen in answers, if they are under a domain the
  organization already has. They are not contacted and are marked unverified

David guesses many paths, so an endpoint counts only if the site's own pages or
scripts name it, or if it answers unlike the rest of the host. Query values, ids
and anything in a path that looks like a token are left out. Nothing in the
inventory is removed, and hosts marked out of scope there are not touched.

Every run, also from the command line, writes the same to `discoveries.json` in
its directory; a run from the command line does not send it to Judah.

## On the /agent page

`david serve` runs David as a service that Judah's backend starts runs on.
Pick **David** in the agent menu on `/agent`, enter the target host, choose
**Black box** or **Pentest**, and choose under **Writes** whether David may send
no request that changes data (the default), only the requests you list, or every
method. A request to the backend or the service that does not say is read-only.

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
- A run that reaches the backend's time limit (`AGENT_REQUEST_TIMEOUT_SECONDS`, two
  hours by default) or is stopped still shows and saves its report, marked as
  partial; the backend waits up to a minute for it.
- If David restarts, the backend notices within about 15 seconds and resumes
  the run, up to three times.
- If the backend stops accepting a run's events (it restarted, or the
  session is gone), David stops the run. Like a run stopped with **Stop**, it
  can then be continued with **Resume David run** on the page.

Service endpoints, all but `/healthz` behind `Authorization: Bearer
$DAVID_SERVICE_TOKEN`: `POST /v1/runs`, `POST /v1/runs/{id}/resume`,
`POST /v1/runs/{id}/stop`, `POST /v1/runs/{id}/steer`, `POST /v1/runs/{id}/browser`, `GET /v1/runs/{id}`, `GET /healthz`.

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

**OpenAI.** `"kind": "openai"` speaks OpenAI's Responses API:

```json
{"profiles": [{"name": "openai", "kind": "openai", "api_key_env": "OPENAI_API_KEY"}]}
```

This is `/etc/david/openai.json` in the image. Run with `--model gpt-6.2-sol
--decision-model gpt-6-luna`. Nothing is stored at OpenAI (`store: false`); the
model's sealed reasoning goes back with each turn. OpenAI limits what its general
models do in security work, so a worker may be refused; its cyber models need
OpenAI's approval of your organization.

**Ollama.** `"kind": "ollama"` uses a model on your own server:

```json
{"profiles": [{"name": "ollama", "kind": "ollama", "base_url_env": "OLLAMA_BASE_URL",
               "context_tokens": 64000}]}
```

`/etc/david/ollama.json` is this without `context_tokens` (64,000 is the default,
24,000 the least). Set `--model` and `--decision-model` to models that are pulled;
the first must support tools. David asks Ollama for that window on every request,
because its own default can be as small as 4,096 tokens, and tells it to refuse a
conversation that is too long instead of silently dropping the start. A window this
large needs memory: for a 14B model plan on 24 GB of GPU memory or more. Small
models follow the instructions far less well than the ones above.

For both, David clears old tool results himself, as Claude's API does.

**Mixing providers.** Profiles of different kinds can stand in one file. Then give
each its own `model` and `decision_model`. A conversation can move from one to
another in the middle; what only the first one can read is left out.

**Decision model.** `claude-haiku-5-5` (`--decision-model`, off with
`--no-decision-model`) answers yes/no questions the deterministic rules cannot:
whether a borderline new intent repeats one already in flight, and whether a
new finding is a duplicate of a recorded one. Its answer is used as a yes or no
only; on any failure the answer is "not the same". It also takes the second look at
confirmed findings; on any failure there is no doubt.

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

- Blind XSS confirmed by a callback from the victim's browser, and second-stage
  files (such as an external DTD) on the callback server.
- Retests of findings proved with a login from the page (today: `david retest`).
- David runs in the /agent page's ledger, attack-graph and replay panels.
- Shell tools acting as a test account.

## Provenance

The design (planner and workers over a dual graph, evidence-bound findings,
loop guards, an untrusted-output boundary) follows ideas described in the
public documentation of ARTEX (github.com/BaaRai/ARTEX). No ARTEX source code
was copied or translated: ARTEX is AGPL-3.0, and David is written from scratch.
