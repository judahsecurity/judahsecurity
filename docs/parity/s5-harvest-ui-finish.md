# s5: finish the stubbed harvest (T74) and the run page UI

This phase does two things:

- It finishes the "remains" lists of k2, m2 and n1 for the stubbed harvest
  (T74).
- It closes the run page gaps that n3 left out:
  - identity-matrix actions;
  - a per-run findings table;
  - saved analyzer results;
  - a DOCX run report.

ARTEX was read for ideas only. No code, prompts or text were taken from it.

The k2 hard rule still holds: **a request that is stubbed never reaches the
network.**

## 1. Stubbed harvest (T74)

### a. Harvest in the scoped browser's `check_*` operations

**When it applies.** `_scoped_browser_harvest` now gives the `check_*`
operations an **observe-only** recorder (`HarvestRecorder(observe_only=True)`)
when both of these hold:

- writes are closed;
- `AGENT_STUBBED_HARVEST` is on.

**How it works.** The recorder is never registered as a route, and it never
answers a request:

- The check's own exact-approval route still decides every request.
- When that route aborts an in-scope write, the route calls
  `observe_refused(...)`, which records the request shape with reason
  `refused_write`.
- The page sees the same failure as before, so the check's proof semantics
  are unchanged.
- `intercepts()` is always false for this recorder.

**What you get.**

- The records become harvested, never-sent operations with the k2 and m2
  coverage seeding.
- The result gains `stubbed_requests` and `stubbed_harvest`.

**Bug fixed: write gate.** `check_xss` routed every same-origin request
through, including the page's own POST, PUT and DELETE requests. So did
discovery with the harvest flag off.

`check_browser` now takes `write_allowed`, which comes from
`_scoped_browser_write_gate` and uses `assessment_scope.assert_method_allowed`:

- While writes are closed, a POST, PUT, PATCH or DELETE that the run's rules
  refuse is aborted.
- The gate does not depend on the harvest flag.
- With writes open, the gate is `None` and nothing changes.

### b. `stub_login` in `execute_browser`

`stub_login: true`, or `{user, auth_gates, local_storage}`, now works on
`execute_browser`. It uses the same logic as the crawl:

- `apply_stub_login` follows the shaping rules of `recorder_for_crawl`. An
  explicit `user` wins, and after that the `auth_gates` shape the synthetic
  user.
- The tool layer adds the run's `js_intelligence` gates through
  `_enrich_stub_login_gates`, which now also runs for `execute_browser`.
- Without a real identity:
  - the stub keys are seeded into localStorage by an init script, on the
    harvest origin only;
  - the bootstrap and API GETs are answered locally;
  - **every write is held, even if the run's rules open writes**, because
    the app's state is fake.
- With a real identity (cookies, storage state, login, Authorization or
  Cookie headers, or a named identity), only the bootstrap calls are stubbed.
- An unscoped call with `stub_login` holds its writes, the same as
  `stub_writes: true` (n1).
- If the harvest is off or the call opts out, the call returns an error
  instead of silently ignoring `stub_login`.
- **Shared browser:** localStorage is not seeded there, because an init
  script would outlive the call. A note says so. Bootstrap and API calls are
  still stubbed.

### c. WebSocket frames

**Server-sent frames.** `attach_frame_observer` is attached in the deep
crawl, in `execute_browser` and in the scoped browser whenever a recorder
exists.

- It records a shape for every frame the target sends on a socket that
  really connected.
- A JSON or Socket.IO frame gives its event name and field names.
- Every frame gives its length, its opcode and a 12-hex SHA-256 prefix.
- No content is kept.
- The shapes are attached as `server_messages` and `server_events` to that
  channel's `connect` operation. That operation is an ordinary observation,
  not a harvested one.
- Limits: 20 shapes per channel and 10 channels. Repeated shapes are counted.

**Client binary frames.** On a mocked socket, a client binary frame becomes
one harvested `message:binary` operation per channel. It carries:

- `ws_opcode: 2`;
- up to 10 distinct `frame_samples`, each with length, opcode and hash.

A text frame that is not JSON also keeps its length and hash, and never its
content.

`merge_operations` unions `server_messages`, `server_events` and
`frame_samples`.

### d. Route forcing

`force_client_routes` now navigates in this order:

1. **The app's router instance**, when one is detectable (`ROUTER_NAV_JS`):
   - Next.js `window.next.router`;
   - React Router data routers (`__reactRouterDataRouter`, `__remixRouter`,
     `__router`);
   - Vue 3 `__vue_app__.$router` and Vue 2 `__vue__.$router`;
   - Angular: the root component's `Router` through `ng.getComponent`, or
     `location.hash` under a hash location strategy;
   - React Router `navigator`, `router` or `history` props, found by walking
     the fiber tree. The walk stops after 4000 nodes.
2. **`pushState`**, as before.
3. **A full page load.** When the view did not change and the route is a
   path, the route is opened as a same-origin GET. That GET goes through the
   same recorder, scope route and request budget as any other GET.

Each `forced_routes` row says `via`. The harvest summary counts
`routes_full_load` and `routes_via_router`.

### Shared-browser bug fixed

Playwright cannot remove a WebSocket route: `unroute_all` clears HTTP routes
only. A shared-browser call that harvested on origin A therefore left its
socket route behind. Later calls had two problems:

- they kept mocking sockets with a dead recorder;
- they closed every socket to another origin B.

**Fix.** `stubbed_harvest.route_sockets` registers one dispatcher per
context:

- The dispatcher calls the current call's handler. With no handler, it
  connects the socket unchanged.
- `shared_browser._clear_routes` drops the handler.
- Contexts are forgotten when they close.

### Flags

| Setting | Default | Meaning |
|---|---|---|
| `AGENT_ROUTE_FORCING_FULL_LOAD` | **True** | The full-page-load fallback. It sends only same-origin GETs of routes that `forceable_routes` already accepted (state-changing routes are dropped), under the active recorder. A per-call `force_routes_full_load: false` opts out. |

Everything else is gated by the existing flags: `AGENT_STUBBED_HARVEST` and
`AGENT_ROUTE_FORCING`.

The write gate (item a) is always on in scoped runs with closed writes. It is
a fix, and it only sends less.

## 2. Identity-matrix actions

**API.** `POST /agent/sessions/{id}/identity-matrix/cells/{cell_id}/action`

- Role: analyst. Scoped with `_require_session_org`.
- Body: `{action: skip|reopen|requeue, reason}`.

| Action | When it is allowed | Effect |
|---|---|---|
| `skip` | the cell is open; a reason is required | `skipped`, with the reason "Analyst skip by …" and `matrix_analyst_skip`. The blocked and role marks are cleared, so the matrix sync does not reopen the cell. |
| `reopen` | the cell is `skipped` or `tested_clean` | `untested` |
| `requeue` | the cell has a replay result or is not untested | Clears `matrix_replay` and sets `untested`, so the m1 auto-replay picks the cell up again. |

**Refusals.**

- A cell that holds a candidate or a finding is refused. It changes through
  the finding instead.
- A cell leased by a running specialist is refused.
- Every action is recorded on the cell (`matrix_analyst_actions`, last 10).

**Live and finished runs.**

- **Live run** (`has_running_task`, here or in the G1 owner process): the
  action goes through the existing run-work queue as a `matrix_cell`
  command.
  - It is checked against the live brain in the owner process.
  - It is checked again when the think turn applies it. A lease taken in
    between refuses it.
  - It reaches the planner as an operator note.
  - The response is `applied: next_turn`.
- **Finished run:** the snapshot is changed under a per-session lock. If a
  run started meanwhile, the change is refused.
- **Paused run whose process ended:** refused with 409, because resuming
  would restore the checkpoint and drop the change.
- **Archived run:** refused with 409.

**Audit.** `agent.identity_matrix.cell` and
`agent.identity_matrix.cell_refused`.

**GET.** The identity-matrix GET now returns `running` and, for each cell,
`actions` and `analyst_actions`.

**UI.** In the cell dialog of `IdentityMatrixPanel`:

- a reason field and Skip, Reopen and Re-queue buttons, shown only for the
  actions the cell allows;
- the analyst history;
- a note that says whether the change applies at the next turn or to the
  snapshot.

Viewers do not see the controls.

## 3. Per-run findings table

**API.** `GET /agent/sessions/{id}/findings`

- Role: viewer. Scoped with `_require_session_org`.
- It returns the findings the run filed or retested, sorted by severity,
  with:
  - status;
  - verification level and proof-of-exploit level;
  - confirmed and invalid;
  - whether this run filed or retested the finding;
  - the asset;
  - the report-draft state: `none`, `draft`, `accepted` or `discarded`, plus
    `stale`, which means out of date.
- At most 500 findings, with `truncated`.

**UI.** `RunFindingsPanel` on the **Review** tab.

- It is read-only for every role.
- Each row links to `/findings?id=`.
- An **Out of date** badge marks a stale draft.
- Text is rendered as text.

**Bugs fixed.**

- `run_outcome.session_findings` matched the session id as a SQL substring.
  For example, `run-1` also returned the findings of `run-12`, and so did
  any metadata text that contained it. The outcome card, the report, the
  archive and this table all used it. It now keeps only rows whose metadata
  holds the id as a whole string value (`mentions_session`).
- `platform_queries._session_findings`, used by the orchestrator chat, read
  the organization's newest 500 agent findings and filtered them afterwards.
  An older run's findings disappeared. It now narrows by session in SQL
  first.

## 4. Saved analyzer results

**Storage.** A new table, `agent_analyzer_results` (`models/agent_analyzer_result.py`,
imported in `main.py`), stored per organization and run.

**API.**

| Route | Role | What it does |
|---|---|---|
| `POST /agent/sessions/{id}/analyzer-results` | analyst | The server re-runs the analyzer with the given inputs and stores its own output. A client-supplied result is never stored. Same validation as the GET analyzer. Limits: 512 KB per result and 100 results per run. A run with no traffic is refused with 409. |
| `GET …/analyzer-results` | viewer | The list, as summaries |
| `GET …/analyzer-results/{rid}` | viewer | The full result |
| `DELETE …/analyzer-results/{rid}` | analyst | Deletes the result |
| `POST …/analyzer-results/{rid}/attach` | analyst | Body `{finding_id, note}`. Attaches the result to a finding. |

**Attaching.**

- The finding must belong to the same organization and to this run, meaning
  its metadata names the session.
- The result is appended to `Vulnerability.metadata_["evidence_notes"]` as
  `source: traffic_analyzer`, with the analyzer, parameters, summary, note,
  who and when.
- Each result can be attached to a finding once. A finding holds at most 50
  notes.
- A note is not proof. It does not make an accepted draft out of date.

**Audit.** Save, delete, attach and attach refusals are audited
(`agent.analyzer_result.*`).

**UI.** In `TrafficAnalyzersPanel`:

- **Save to run**, with an optional title, for analysts;
- a list of saved results, with **View**, **Attach to finding** (pick a run
  finding and add an optional note) and **Delete**, which asks for a
  confirmation click.

## 5. Run report as DOCX

**Route.** `GET /agent/sessions/{id}/report?format=docx`. It is built from
the same `run_report.collect` data as the other formats
(`services/agent/run_report_docx.py`, python-docx).

**Escaping.** The HTML report's escaping rules carry over to Word:

- Every value goes through `text` or `block`: control characters are
  removed and the same length caps apply.
- Nothing from data becomes structure: no hyperlink, field code, style or
  heading level is built from it.
- Free text and the accepted draft are plain monospace runs. Markdown is
  never interpreted.

**Accepted drafts.** As in HTML and PDF:

- only an accepted draft is included;
- it carries the "Out of date" warning when its evidence changed.

**Response.**

- It is always an attachment, with nosniff.
- python-docx missing gives a 503, and the failure is audited.
- The `agent.run.report` audit records `format: docx`.

**UI.** A **Word** button next to **HTML** and **PDF** in the run Outcome
card.

## Files

| Kind | Files |
|---|---|
| New backend | `models/agent_analyzer_result.py`, `services/agent/identity_matrix_actions.py`, `services/agent/run_report_docx.py` |
| Changed backend | `services/agent/stubbed_harvest.py`, `client_routes.py`, `scoped_assessment/browser.py`, `scoped_assessment_tools.py`, `shared_browser.py`, `runtime_mapper.py` (frame metadata merge), `run_work.py` (`matrix_cell` command), `identity_matrix_view.py`, `run_outcome.py`, `services/browser_automation_service.py`, `services/deep_crawl_service.py`, `services/platform_queries.py`, `api/routes/agent_run_insights.py`, `api/routes/agent_runs.py`, `services/mcp/server.py` (tool description), `core/config.py` |
| Shared | `main.py` (model import only), `tools.py` (stub_login gate enrichment for `execute_browser`), `frontend/src/lib/api.ts`, `frontend/src/app/agent/page.tsx` (mounts `RunFindingsPanel`) |
| Frontend | new `components/agent/RunFindingsPanel.tsx`; changed `IdentityMatrixPanel.tsx`, `TrafficAnalyzersPanel.tsx`, `RunObjectsPanel.tsx` |
| i18n | 63 new keys in each of the 7 locales: `identityMatrix.*` 15, `runFindings.*` 22, `trafficAnalyzers.*` 24, `runReport.*` 2 |

## Tests

| File | Tests | What it covers |
|---|---|---|
| `test_s5_harvest_finish.py` | 20 | Frame shapes (binary, text, server JSON, Socket.IO and binary), caps, merge; the observe-only recorder; the tool-layer recorder and write gate; `stub_login` helpers; socket-route replacement and the shared-browser clear; router and full-load forcing with a fake page. Real Chromium: see below. |
| `test_s5_matrix_actions.py` | 8 | Allowed actions per state; apply, refusals and history; the route on a finished run (skip, reopen, requeue, audit); refusals (candidate, unknown cell, missing reason, bad action); viewer, other org, archived, paused; the live run (not yet published, queued, live-brain check, one command per cell, lease taken before the turn, note) |
| `test_s5_run_page.py` | 14 | The findings table (draft states, stale, created or retested, scope); the `session_findings` substring fix; the platform-query limit fix; save, list, get and delete of analyzer results (roles, other org, other run, validation, forged result, no traffic); attach (once, wrong run, other org, unknown, audit, draft not made stale); DOCX (headers, escaping, no hyperlinks, fields or external relations, accepted draft only, out-of-date note, org scope, 503) |

Two existing tests were updated:

- `test_n3_ui_reports.py`: `docx` is now a valid format, and the test uses
  `xlsx` as the invalid one.
- `test_m2_browser_harvest.py`: check operations now get an observe-only
  recorder.

**Real Chromium.** Playwright 1.66 from `k2pw` and the system Chrome, with
`RUN_ASSESSMENT_BROWSER_TESTS=1`, across the eight browser test files: **109
passed**. Every server fails the test on any write it receives. The new
tests are:

- `execute_browser` with `stub_login`, scoped (with POST allowed by the run's
  rules) and unscoped:
  - no `/api/me`, `/api/projects` GET or POST reaches the server;
  - the page shows the shaped `auditor` user and the stubbed list;
  - the bootstrap, API and write requests are each recorded.
- Server frames on a real socket: JSON, Socket.IO and binary shapes are
  recorded without content.
- A mocked binary client frame becomes `message:binary` with its hash.
- `check_xss`: the page's POST and DELETE are recorded as `refused_write`
  and never sent, and the server frames on the connected socket are
  recorded. The write gate also closes `check_xss` without the harvest.
- Deep crawl:
  - a route that only the router instance renders is forced with
    `via: react_router`, and its PUT is stubbed;
  - a server-rendered route falls back to `full_load`, and its form POST is
    stubbed.

## Deliberately left out

- **Server frames on mocked sockets.** A mocked socket has no server, so
  there are no frames to record. Server frames are recorded only where the
  socket really connects: the crawl before login, `execute_browser` with
  writes open or unscoped, and the check operations.
- **Payload parsing of binary frames.** MessagePack, protobuf and similar
  formats are not parsed. A binary frame is recorded as shape only, as asked.
- **localStorage seeding for `stub_login` in the shared browser.**
- **Angular production builds without the `ng` debug API** fall back to
  `pushState` and then a full load, because a production build exposes no
  router instance.
- **Matrix actions from the orchestrator chat** are not offered.
- **Saved analyzer results are not fed back into the brain.**
- **Snapshot edits are not safe across processes.** The snapshot path takes
  a per-process lock and re-checks that no run started. Two processes
  editing the same finished run at the same moment can still race.
