# k2 — Stubbed browser harvest (depth audit G2)

The deep crawl never submitted anything, and nothing stubbed a login. As a
result, the request bodies of create and edit forms, and the API calls a SPA
makes once a user is signed in, never reached `application_operations`.
Mass assignment, write-side object authorization (write-IDOR/BFLA) and stored
XSS all start from those request shapes. k2 lets the crawler produce them
while guaranteeing the target never receives a write.

Idea from ARTEX's api-recon skill: stub the auth bootstrap, record outbound
requests only, infer parameters from errors. The Python implementation is
Prowl's own; no ARTEX code or text was used.

## What shipped

### 1. Write-request harvest by interception (`agent/stubbed_harvest.py`, `deep_crawl_service.py`)

- `HarvestRecorder` is a Playwright context route. It is registered last, so
  it runs before the asset cache, the scope route (`configure_browser_origin`)
  and the network. Once the operator's own `login` step has finished, it
  handles requests as follows:
  - **In-scope non-safe requests** are answered locally with a plausible stub
    and recorded. Non-safe means any method other than GET/HEAD/OPTIONS, plus
    GETs whose path segment or `action=` query looks state-changing (`/logout`,
    `/items/5/delete`, `?action=delete`, ...). The stubs are:
    - XHR/fetch writes: JSON that echoes the body with `id: 1` (201 for POST,
      200 otherwise).
    - Form navigations: a small HTML "saved" page.
  - **Non-safe requests to any other origin** are aborted.
  - **Requests past the stub cap** are aborted, never sent.
  - **A route that fails to fulfill** aborts. It never falls back to the
    network.
- Every stubbed answer carries the `x-prowl-harvest-stub` header. The crawler's
  request/response listeners use it to keep stubbed requests out of
  `network_requests`, `api_samples`, value flows and operation status.
  `configure_browser_origin`'s listener also checks it, so a stub is never
  written to the write ledger and never becomes a live-hunt lead.
- While the recorder is active, service workers are blocked because their
  fetches bypass routing. In-scope WebSockets are mocked (frames are not
  sent) and off-origin sockets are closed.
- A record contains:
  - the method, the URL and the content type;
  - the headers, with credential-bearing values replaced by `[redacted]`;
  - the body, with secret-named fields (password, token, csrf, api key, card,
    ...) redacted and truncated to 8 KB;
  - the body field names, the reason, the page and the action ref;
  - `sent: false`.
- After the safe-click pass, a new pass (`_stub_submit_page`) runs on each page:
  - It fills visible forms, then submits them. The fill uses the native value
    setter plus input/change events, so React controlled inputs see the values.
  - It skips plain `method=get` forms, which are already in the parameter
    inventory, and login forms (a password field with at most one other text
    field).
  - It fills loose (form-less) inputs and clicks write-looking controls outside
    forms ("Save", "Create", "Add", ...). It never clicks log-out or payment
    controls.
  - After each submit it returns to the page.
- **Operations.** Each record becomes an operation through `normalize_request`
  with `source="stubbed_unsent"`, `fidelity="stubbed_unsent:..."`,
  `harvested_unsent: true` and `evidence_eligible: false`, plus the full
  `harvest_request`. A harvested operation never carries a `status`, a
  `capture_ids` entry or a response, so no proof or finding has anything of it
  to cite. `merge_operations` keeps the mark until a real observation of the
  same operation adds a status or capture. It also unions
  `inferred_parameters`.
- **Output.** The crawl result gains `stubbed_harvest` (counts, caps and
  truncation notes), `harvested_requests` and `inferred_parameters`. The text
  output gains a section headed "Stubbed write harvest (recorded, NOT sent)".

### 2. Logged-in view rendering without credentials (per-call `stub_login`)

- `stub_login: true`, or `{"user": {...}, "local_storage": {...}}`, makes the
  recorder answer in-scope auth bootstrap GETs with one synthetic signed-in
  user body. Covered paths include `/me`, `/session`, `/current_user`,
  `/users/me`, `/auth/refresh`, `/token/refresh`, `/permissions`, `/roles`,
  `/menus`, `/features` and `/bootstrap`. The body carries
  `authenticated`/`loggedIn`, `user`, admin roles, `permissions: ["*"]`,
  placeholder tokens and empty menus.
- **Without a real identity** (no cookies, storage_state, login, basic_auth,
  Authorization/Cookie header or named identity):
  - placeholder token and user keys are seeded into localStorage;
  - every other in-scope XHR/fetch API GET is answered locally with an empty
    success list body and recorded (`reason: logged_in_api`), not sent;
  - static JSON such as locale files still loads.
- **With a real identity in scope**, only the bootstrap calls are stubbed.
  Ordinary GETs go through the existing scope route with that identity.
- Writes are stubbed in both cases.

### 3. Parameter inference from error messages

`infer_parameters_from_error` reads 4xx bodies and returns `location:name`
parameters. It understands these error shapes:

- FastAPI/pydantic `loc` lists
- express-validator `param`/`path` with `msg`
- generic `field`/`property`
- ajv/JSON Schema `params.missingProperty` and `instancePath`
- Rails/Laravel/DRF field-to-messages maps
- free-text patterns: "'x' is required", "missing required parameter: x",
  "must have required property 'x'", "x can't be blank", "unknown field x"

A name with no stated location is a query parameter for GET/HEAD and a body
field for other methods. Names are validated and stop-worded, and each
response yields at most 20.

Inference runs on real responses only:

- In the deep crawl, on in-scope XHR/fetch/document responses with status 400
  or 422 that were not stubbed. At most 60 bodies are read per crawl, each up
  to 256 KB.
- In the scoped HTTP tool (`tools.py`, after `map_application_traffic`), on
  400 and 422 responses. The tool's requests are already scope-checked and
  method-gated.

Results merge into the operation's `parameters` and `inferred_parameters`.

### 4. Coverage and hypothesis seeding (coordinated with h1 `coverage_classes`)

`harvest_test_plan(op)` runs for each harvested non-safe operation and plans
these cells, all using built-in canonical classes:

| Cell | `test_type` | `parameter` | When |
|---|---|---|---|
| Mass assignment | `business_logic` | `endpoint` | POST, PUT, PATCH |
| Write-side authorization | `authz` | first id-like body param, else `endpoint` | an id-like param, an id-like path segment, or PUT/PATCH/DELETE |
| Stored XSS | `stored_xss` | body field | up to 5 body fields; id, secret and structural fields excluded |

- `runtime_mapper.ingest_operations` seeds matching hypotheses
  (`harvest-mass|authz|sxss-<op>`) with specialists `business_logic`,
  `api_authz` and `xss`. At most 150 are seeded per brain, so the cells reach
  the right specialist.
- `coverage_cells.migrate_coverage_cells` adds the cells with
  `source="stubbed_harvest"`. Each cell's reason says the request was not
  sent and must be sent for real through the scoped tools before any claim.
- The usual `operation_review` and `input_boundary` cells also exist for
  harvested operations.
- Harvested operations reach the brain through the existing deep-crawl
  ingestion (`_ingest_observed_operations`).

## Flags and defaults

| Setting | Default | Meaning |
|---|---|---|
| `AGENT_STUBBED_HARVEST` | **True** | Enables the harvest in every `run_deep_crawl` (agent, MCP, interceptor fallback, pentest orchestrator). A per-call `"stub_writes": false` opts out. |
| `AGENT_STUBBED_HARVEST_MAX_FORMS` | 12 | Forms submitted per crawl. Write-control clicks are capped at twice this. |
| `AGENT_STUBBED_HARVEST_MAX_STUBS` | 150 | Stubbed answers per crawl. Past the cap, non-safe requests are aborted. |
| constants | — | 3 forms and 3 write clicks per page; 25 records per page and 200 per crawl (stubbed but not recorded past that, with a note); 8 KB body per record; 60 error-body reads per crawl. |
| `AGENT_ALLOW_WRITES` | False (unchanged) | The harvest never needs it and never sends a write, even when it is on. |

`stub_login` is off unless a call passes it.

**Why `AGENT_STUBBED_HARVEST` defaults to on.** The harvest only adds
locally-answered traffic. The no-network-write test,
`test_harvest_never_sends_a_write`, passes in two runs:

- **Scoped run.** `allowed_origin` is set with no `allowed_methods`, so the
  scope route alone would allow every write.
- **Unscoped run.** There is no scope route at all.

In both runs, real Chromium crawls a local server that fails the test on any
non-GET or state-changing GET. It also covers a second-origin server and fails
on any non-GET there. Form posts, fetch POST/DELETE, `sendBeacon`, an
off-origin form and fetch, and `/items/5/delete` and `/logout` links all fire,
and none reaches either server.

The harvest is bounded by the caps above. Before activation, the operator's
own `login` POST still goes out as before.

**Behaviour change.** With the flag on, in-scope POSTs a page sends on load are
answered by the stub instead of being sent. This includes GraphQL query POSTs.
Scoped runs without `AGENT_ALLOW_WRITES` already aborted them. On unscoped
crawls those POSTs used to go to the target. Set `stub_writes: false` on such a
call if a POST-read API must return real data.

## Tests

`backend/tests/test_stubbed_harvest.py` has 32 tests:

- Classification, redaction, and the route handler's behaviour with fakes:
  stub, abort off-origin, fall back on safe GETs, inactive before login, stub
  cap, per-page cap.
- Logged-in classification, and `recorder_for_crawl` flag and opt-out.
- The harvested-operation mark, including how it merges with a real
  observation.
- The test plan's use of canonical classes.
- Hypothesis and coverage-cell seeding, including idempotence and caps.
- Nine error-inference shapes and their noise rejection, plus brain-level
  inference.
- Real-Chromium tests that run when Playwright and a Chromium are available:
  - the no-network-write test, scoped and unscoped;
  - logged-in stubbing: no `/api/me` and no SPA API GET reaches the server,
    while the guarded `GET` and `POST /api/admin/users` are recorded.

  They were run locally with Playwright 1.66 and the system Chrome, and the
  existing opt-in crawl browser tests still pass with the flag on.

The full suite (`backend/tests` and `harness/tests`) passes. One unrelated
timing test fails intermittently under `-n 8` and passes in isolation: the
interception-rule time budget in one run, the f4b pause/resume test in
another.

## Not done in this phase

- **The scoped assessment browser** (`scoped_assessment/browser.py`, the
  `execute_browser` actions) does not use the recorder. Only the deep crawl
  harvests. Wiring `HarvestRecorder` into that browser's context is the next
  step.
- **Forced client-route navigation.** The harvest does not force-navigate
  client routes extracted from bundles with `pushState`. It also does not read
  auth-gate keys from `js_intelligence` to shape the stub; the stub uses one
  generic synthetic-user body plus the optional caller-supplied
  `user`/`local_storage`.
- **No active error-driven probing.** The harvest never sends an empty or
  partial body to provoke validation errors, because that is a real write.
  Inference only reads responses the run already received.
- **No multi-sample parameter diff.** Required and optional fields are not
  told apart.
- **WebSocket frames** are mocked and only counted while harvesting. They are
  not recorded as operations.
