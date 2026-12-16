# m2: browser harvest, client-route forcing, shaped stub login, WebSocket frames

This phase finishes the "Not done" list of k2 (`docs/parity/k2-stubbed-harvest.md`).

The k2 stubbed harvest only ran in the deep crawl. m2 extends it in four ways:

- It runs in the browser the agent drives (`execute_browser`) and in the
  scoped discovery browser.
- It opens client-side routes that no link points to.
- It shapes the stub login user from the auth checks it finds in the bundles.
- It records the WebSocket frames the client sends.

The hard rule from k2 still holds: **a request that is stubbed never reaches
the network.**

ARTEX was read for ideas only. Its api-recon notes say to force SPA routes and
to stub the auth bootstrap. None of its code, prompts or text is used here.

## What shipped

### 1. Harvest in the interactive browser

#### `execute_browser`

`execute_browser` runs in `browser_automation_service._run_action_chain`. The
shared browser (P10) runs the same chain, so it gets the same behaviour.

When a call carries the run's write rules, a `HarvestRecorder` is added to the
context after the scope route, so it runs first. The tool layer sets these
rules on every call in a scoped run: `allowed_methods`, `approved_post_paths`
and `approved_delete_paths`. The recorder's `write_allowed` is
`stubbed_harvest.write_rule_predicate(...)`, which makes the same decision as
`configure_browser_origin`. For an in-scope non-safe request, it works as
follows:

| What the run's rules say about the request | What happens |
|---|---|
| Allowed. Examples: `AGENT_ALLOW_WRITES` or the policy's `allow_writes` is on; a POST to an approved path such as the auth login path or a body-replay path; a DELETE to a path someone approved. | It goes through the scope route as before. **Unchanged.** |
| Refused. Examples: any write while writes are closed; a DELETE nobody approved; a state-changing GET such as `/logout` or `/x/5/delete` while writes are closed. | It is answered by the stub and recorded. It is never sent. Before m2 the scope route aborted it. |

Non-safe requests to other origins are aborted, as before.

This covers clicks, `submit_form`, and `fetch` calls made from `execute_js`.

While writes are not open, in-scope WebSockets are mocked. Their client frames
are recorded (see item 4) and never sent.

The tool result now includes:

- `stubbed_requests`: one entry per request, with `method`, `path`, `fields`
  (the body field names), `reason`, `event` for WebSocket frames, and
  `sent: false`.
- `stubbed_harvest`: the recorder summary.
- A new section in `output`, "## Stubbed requests (recorded, NOT sent)", which
  lists the method, the path and the field names.

Harvested operations are merged into `application_operations`. The tool layer
already ingests these through `_ingest_observed_operations`, so they get the
same k2 hypotheses (`harvest-mass|authz|sxss-*`) and `stubbed_harvest`
coverage cells.

Stubbed requests are kept out of `network_requests` and out of the normal
"browser" operations.

**Unscoped runs are unchanged.** The existing rules keep writes open there
(`write_ledger.allow_writes`), and no `allowed_methods` reach the browser.
`AGENT_ALLOW_WRITES` only takes effect in scoped runs, through
`set_scoped_assessment_policy`.

#### Scoped discovery browser (`scoped_assessment/browser.check_browser`)

The scoped discovery browser has a new `harvest=` parameter. It applies only to
the discovery operations: `map`, `crawl` and `inspect_js`.

`scoped_assessment_tools._scoped_browser_harvest` builds the recorder when both
of these are true:

- the flag is on;
- writes are not open for the run (`scoped_writes_open` is false).

Its `write_allowed` uses `assessment_scope.assert_method_allowed`, so
operator-approved POST and DELETE paths still go out. State-changing GETs are
stubbed.

Before m2, discovery let every same-origin write the page sent go out. Now
refused writes are stubbed and recorded. The recorder's operations are
ingested into the brain.

The result gains two fields:

- `stubbed_requests`
- `stubbed_harvest`

Mocked sockets are left out of WebSocket evidence (`websocket_sessions`),
because their frames never reached the target.

The check operations (`check_xss`, `check_form_xss`, `check_xhr_xss`,
`check_stored_xss`, `check_client`) keep their exact-approval routing
unchanged.

### 2. Client-route forcing (`agent/client_routes.py`, `deep_crawl_service._force_routes_phase`)

#### Extraction

There was no client-route extractor: `js_intelligence` and the deep crawl's
`_ENDPOINT_PATTERN` only find API URLs. m2 adds `extract_client_routes`, which
reads:

- route records: an object literal with a `path:` key plus a
  `component`/`element`/`loadChildren`/`children`/`redirectTo`/`meta`/...
  key, in either order. This covers React Router, Vue Router and Angular.
- JSX `<Route path=...>`.
- navigations: `navigate()`, `router.push`, `history.push`, `navigateByUrl` and
  similar calls.
- `to:` and `routerLink` props.

It drops API-like paths, assets, wildcards and template expressions. It keeps
parameter segments: `:id`, `[id]`, `{id}`, `$id`. Hash routes keep their `#`.

`JSIntelligence.extract` now returns `client_routes` as well.

#### Forcing

After the main crawl loop, and before the reflection probes, the crawl does the
following:

1. It reads the in-scope bundles it already downloaded, from the crawl's asset
   cache (up to 30), plus the inline scripts.
2. It extracts route templates and fills parameter segments with `1`, or a
   fixed UUID for uuid-named segments.
3. It drops routes it already visited and state-changing routes
   (`/logout`, `/x/delete`).
4. It ranks the rest by `_functionality_score` and keeps at most
   `AGENT_ROUTE_FORCING_MAX_ROUTES`.
5. On the app shell (the first page the crawl landed on), it calls
   `history.pushState` and dispatches `popstate` and `hashchange`. For hash
   routes it sets `location.hash`. The router renders the view without a page
   load.

After each route, the crawl runs the usual steps:

- surface harvest (forms and links);
- the k2 stub-submit pass (fill and submit forms, click write controls);
- a drain of in-page calls.

**Bounds:**

- Each route gets at most `AGENT_ROUTE_FORCING_SECONDS`, enforced with
  `asyncio.wait_for`.
- The whole pass stops before the crawl's navigation deadline.
- The pass stops if the page leaves the origin.

**When forcing runs:** only while the harvest recorder is active, so the same
stubbing rules apply, and only when `interact` is on. It runs in both normal
crawls and logged-in stub mode.

**Opting out:**

- per call: `"force_routes": false`;
- globally: `AGENT_ROUTE_FORCING=false`.

Each forced route is an action checkpoint, `force_route`.

**Output:**

- The crawl result gains `client_routes` and `forced_routes` (route, status,
  `view_changed`).
- The harvest section of the text output lists them.

### 3. Stub login user shaped from auth gates

`client_routes.extract_auth_gates` reads the role, permission and flag names a
bundle checks:

- calls: `hasRole`, `hasAuthority`, `hasPermission` and similar;
- route meta: `roles: [...]` and `permissions: [...]`;
- comparisons and lookups: `user.role === 'x'`, `roles.includes('x')`,
  `permissions.includes('x')`;
- privileged flags: `isSuperAdmin`, `is_staff`, `canXxx` and similar.

`JSIntelligence.extract` returns these as `auth_gate_roles`,
`auth_gate_permissions` and `auth_gate_flags`.

The user is shaped from three sources:

| Source | How it reaches the stub |
|---|---|
| `collect_js_intelligence` results already in the brain | On `execute_deep_crawl` with `stub_login`, the tool layer (`_enrich_stub_login_gates`) merges `brain.js_intelligence` gates into `stub_login.auth_gates`. |
| A caller-supplied `stub_login.auth_gates` | `recorder_for_crawl` applies it. |
| The crawl's own bundles | Before route forcing, the gates are merged and applied. In stub mode without a real identity, the crawl then rewrites the `user` / `currentUser` / `userInfo` localStorage keys and reloads the app shell, so the bootstrap call returns the shaped user. |

`HarvestRecorder.apply_auth_gates` → `client_routes.shape_user` builds the
user from the gates:

- `role` is the most privileged gated role;
- `roles` and `authorities` (`ROLE_*`) list every gated role;
- `permissions` lists `*` plus every gated permission, and `scopes` lists the
  gated permissions;
- every gated flag is set to `true`.

Explicit `stub_login.user` values always win. Without gates, the generic k2
user is used.

The summary lists the applied gates under `stubbed_harvest.auth_gates`.

### 4. WebSocket frames as operations

`stubbed_harvest.harvest_socket_route` is now the single mocked-socket handler.
The deep crawl, `execute_browser` and the scoped discovery browser all use it.

- In-scope sockets are not connected, so they are mocks.
- Off-origin sockets are closed.
- Each client frame goes to `HarvestRecorder.record_frame`.

`websocket_frame_shape` parses three kinds of frame:

| Frame kind | What is extracted |
|---|---|
| JSON | The event name, from `type`/`event`/`action`/`op`/...; the top-level field names. |
| Socket.IO (`42["event",{...}]`) | The event name and the payload's field names. |
| Plain text or binary | Only a length placeholder. Raw text is never stored. |

Bodies are redacted with the k2 secret-field rules.

Each distinct (channel, kind, event, fields) shape is recorded once, up to 40
per recorder. It becomes an operation with these values:

- `protocol="websocket"`
- `method="WS"`
- `operation="message:<event>"`
- `parameters=["message:<field>", ...]`
- `source="stubbed_unsent"`
- `harvested_unsent: true`
- `evidence_eligible: false`

`harvest_test_plan` adds a `websocket` cell (a canonical class) for every
harvested realtime operation. It also adds the authz cell for id-like fields
and stored-XSS cells for `message:` fields. `seed_harvest_hypotheses` seeds
`harvest-ws-<op>` with the `api_authz` specialist, the same lane as the
methodology catalog's `realtime_channel_auth`. The coverage cells carry
`source="stubbed_harvest"`.

## Flags and defaults

| Setting | Default | Meaning |
|---|---|---|
| `AGENT_STUBBED_HARVEST` | True (k2, unchanged) | Also gates the browser harvest (items 1 and 4). A per-call `stub_writes: false` opts out. |
| `AGENT_ROUTE_FORCING` | **True** | Client-route forcing in the deep crawl (item 2). Only runs while the harvest recorder is active. A per-call `force_routes: false` opts out. |
| `AGENT_ROUTE_FORCING_MAX_ROUTES` | 15 | Routes forced per crawl. |
| `AGENT_ROUTE_FORCING_SECONDS` | 6.0 | Wall-clock time per route: the view settles, then the surface harvest and stub-submit run. |
| constants | — | 30 bundles read for routes, 300 route templates, 40 gate names per kind, 40 WebSocket frame shapes per recorder. |
| `AGENT_ALLOW_WRITES` | False (unchanged) | Opens writes in scoped runs. With it on (or a policy's `allow_writes`), the browser's writes are not stubbed. |

**Why the new flags default on:**

- Forcing navigates client-side only. The only requests it adds are the GETs a
  view makes, and those go through the scope route and the request ceiling as
  usual.
- Every write is stubbed by the recorder that must be active for forcing to run.
- The browser harvest only replaces an abort with a local answer for writes
  the run's rules already refused.
- Two cases send less than before: unapproved writes during scoped discovery,
  and client WebSocket frames while writes are closed. Neither is sent any more.

## Behaviour changes

- **Scoped `execute_browser` with writes closed.** A refused write now gets a
  plausible stub response instead of a network error. The page therefore
  continues, for example to a "saved" view, as it does in the k2 crawl.
- **Scoped discovery (`map`/`crawl`/`inspect_js`).** These used to send any
  same-origin write the page made, such as analytics POSTs and GraphQL query
  POSTs. While writes are closed, they are now stubbed unless an operator rule
  approves the path.
- **In-scope WebSockets during discovery and scoped `execute_browser` with
  writes closed.** These are now mocked. In that mode they do not produce
  WebSocket evidence sessions.
- **`execute_browser` without a managed Playwright browser.** It now falls back
  to the system Chromium, as the deep crawl already did.

## Tests

`backend/tests/test_m2_browser_harvest.py` has 18 tests.

**Route and gate extraction:**

- route extraction, materialization and the forceable filter;
- auth-gate extraction and user shaping, where explicit values win;
- the `js_intelligence` keys;
- `auth_gates_from_js_intelligence`;
- `recorder_for_crawl` gate shaping;
- the tool-layer enrichment of `stub_login`.

**Write rules:**

- the write-rule predicate (closed and open);
- `recorder_for_browser` gating (unscoped, flag off, opt-out);
- the recorder letting rule-allowed writes through;
- the scoped discovery recorder following operator rules.

**WebSocket:**

- frame shapes (JSON, Socket.IO, text) and redaction;
- frames becoming harvested realtime operations with a `websocket` cell;
- hypothesis and coverage seeding.

**Real Chromium.** These run when Playwright and Chromium are present. Each
server fails the test on any non-GET, any state-changing GET or any WebSocket
upgrade it receives.

- `test_execute_browser_never_sends_a_refused_write`: `execute_browser` with
  `allowed_methods=[GET, HEAD]`:
  - fill, then click "Save" (`fetch` POST and DELETE);
  - `execute_js` `fetch` PUT;
  - `submit_form` POST;
  - a WebSocket JSON frame.

  None reaches the server. `stubbed_requests` lists each one with its field
  names, and the WebSocket frame with its event. The output section names them.
  The harvested operations are unsent. The secret field value is not stored.
- `test_execute_browser_unchanged_when_rules_allow_writes`: writes open. The
  POSTs reach the server as before. The unapproved DELETE is stubbed.
- `test_route_forcing_renders_unlinked_views_without_writes[stub_login=True|False]`:
  an SPA whose views are reachable only through its router table.
  - The forced `/projects/1/settings` view renders. Its POST is stubbed.
  - With `stub_login`, the bundle's `roles: ["auditor"]` gate shapes the user,
    so the auditor-only `/admin/audit-log` view renders. Its GET and its form
    POST are both answered locally.
  - Without `stub_login`, the forced view's safe GET reaches the target.
- `test_scoped_discovery_browser_stubs_page_writes`: `check_browser` crawl.
  - The rule-approved POST goes out.
  - The refused POST and the Socket.IO frame are stubbed and recorded.
  - The stubbed request is not in the browser's observed `requests`.

**Results:**

- Full suite (`backend/tests` and `harness/tests`, `-n 8`): run 1 had 5619
  passed and 1 failed. The failure was the known f4b pause/resume timing test,
  which passes in isolation. Runs 2 and 3 had 5620 passed and 59 skipped.
- Real-browser tests with Playwright 1.66 (`k2pw`) and the system Chrome, with
  `RUN_ASSESSMENT_BROWSER_TESTS=1` across all six browser test files: 81
  passed. That includes the k2 tests and the opt-in crawl tests, with route
  forcing on.

## Deliberately left out

- **Unscoped runs.** The browser harvest is not applied there. The existing
  rules keep writes open, so behaviour is unchanged. This includes DELETE from
  the browser in an unscoped run, which `assert_method_allowed` would refuse
  for HTTP tools.
- **Logged-in stub mode in `execute_browser`.** `stub_login` there is not
  supported. Only writes are stubbed.
- **The check operations of the scoped browser** (`check_*`). Their
  exact-approval routing already aborts every unapproved write and is part of
  their proof semantics, so they do not use the recorder.
- **Server-rendered route fallback.** A route that does not change the view
  after `pushState` is not retried as a full page navigation.
- **Router-API navigation.** `router.push` through the framework's own
  instance is not used. `pushState` plus `popstate`/`hashchange` covers React
  Router, Vue Router (history and hash modes) and most custom routers. An
  Angular app with a non-default `LocationStrategy` may not react.
- **Binary WebSocket frames, and frames the server sends**, are not recorded
  as operations.
