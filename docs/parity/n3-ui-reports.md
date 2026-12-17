# n3: run page UI for the identity matrix, deadline removal, analyzers; HTML and PDF run reports

This phase adds UI for four things that already had an engine or API but no
screen:

- the identity matrix (k1, m1);
- removing a run's time limit (h1);
- the g1 traffic analyzers;
- the per-run report (g2, P71), which gains HTML and PDF.

No agent-loop behaviour changes. No new flag.

## 1. Identity-matrix grid

**API.** `GET /agent/sessions/{id}/identity-matrix`.

- Role: viewer.
- Scoping: the same check as the traffic workbench (`_require_session_org`,
  then a conversation row in the caller's organization). Another
  organization's run is 404.
- Source: the live run's engagement brain when the run is in this process,
  else the run snapshot. `source` says which (`live`, `snapshot`, `none`).
- It only reads. The view is built by
  `services/agent/identity_matrix_view.py`.

**Response.**

| Field | Contents |
|---|---|
| `actors` | `anonymous`, then every roster identity |
| `roster` | name, host, role, tenant, status, reason. Never secrets |
| `operations` | One row per operation (at most 300), ordered by k1 rank. Each row has `cells` keyed by actor |
| `counts`, `cell_count` | Cell totals by state |
| `truncation` | k1's `dropped`, `dropped_write_or_object`, `cap` and `note` |
| `role_notes` | m1 role-mismatch notes |

Each cell carries its state, raw status, baseline identity, reason, evidence
ids, candidate and finding ids, and a summary of its m1 auto-replay
(outcome, statuses, evidence ids, refusal reason).

**Cell states.**

| State | When |
|---|---|
| `open` | Untested, in focus or inconclusive, with nothing else recorded |
| `needs_model` | Auto-replay was refused or failed, or recorded a result the model must interpret |
| `candidate` | A candidate is attached |
| `finding` | Closed with a finding |
| `tested_clean` | Closed clean |
| `no_identity_with_role` | Skipped with `no_identity_with_role:<role>` |
| `identity_blocked` | Skipped because the actor cannot authenticate |
| `skipped` | Skipped with any other reason. The reason is shown |

**UI.** `IdentityMatrixPanel` on the run page's **Review** tab.

- Count badges per state.
- The truncation note, blocked identities and role notes.
- The grid of operations against actors. A dash marks an actor that has no
  cell there (the owner, or an identity registered for another host).
- Clicking a cell opens its details. Its evidence ids open the recorded
  exchange through the existing traffic detail route.
- The grid refreshes every 15 s while the run is active.

## 2. Remove a run's time limit

The **Remove time limit** button sits next to **Extend** in the run control
deadline row (`RunWorkSection`).

- It calls the existing `DELETE /agent/sessions/{id}/deadline` (analyst).
- A confirmation dialog explains that the server request limit still
  applies and that the action is audited.
- Errors stay in the dialog. Example: the deadline has already passed (409).
- On success, a toast says whether a limit was removed and names the
  remaining server limit.
- Viewers do not see the button. It uses the panel's existing `readOnly`
  rule, the same one that hides **Extend**.
- The button is also hidden once the deadline has expired.

## 3. Traffic analyzer UI

Before this phase, the four g1 analyzers were agent tools only. All four now
have a UI:

- `traffic_surface`
- `ai_surface`
- `object_flow`
- `blind_diff`

No other analyzer in g1 or g2 was listed as having no UI.

**API.** `GET /agent/sessions/{id}/analyzers/{name}`.

- Role: viewer. Organization scoping is the same as above.
- Parameters:
  - `host` and `limit` for the three host analyzers;
  - `baseline_ids`, `probe_ids` and `false_ids` for `blind_diff`. Each is
    comma-separated or repeated, takes 32-hex evidence ids only, and accepts
    at most 10 ids. Anything else is 422.
  - `canary` for `blind_diff`.
- It calls the same analyzer functions the agent tools use, against
  `traffic_workbench.session_store(org, session)`.
- It sends no traffic.
- A run with no recorded traffic returns `ok: false` with a reason.

**UI.** `TrafficAnalyzersPanel` sits under the traffic table on the run
page's **Traffic** tab.

- Pick an analyzer.
- The host suggestions come from the run's traffic hosts.
- Results show as tables:
  - routes;
  - AI endpoints, with categories and models;
  - object-flow leads;
  - boolean, timing and reflection oracles.
- Each analyzer's note is shown, and a collapsible raw JSON view.

## 4. Run report as HTML and PDF

**Route.** The existing `GET /agent/sessions/{id}/report` gains
`format=md|html|pdf`, default `md`. The Markdown output is unchanged.

- Auth, organization scoping, the 503 fail-loud rule and the
  `agent.run.report` audit are the same for every format. The audit now
  records the format.
- `run_report.collect()` reads the data once. Markdown and HTML render from
  it, so the formats cannot disagree.

**HTML** (`services/agent/run_report_html.py`).

- **Escaping.** Every value goes through `html.escape` with quotes, and
  control characters are removed. Free text (steps, proof of concept,
  impact) goes in `<pre>` blocks. No attribute, link or tag is ever built
  from data.
- **Self-contained.** The document has no script and no external resource.
  It has one inline stylesheet, pinned by its SHA-256.
- **CSP in the document.** A `<meta>` CSP: `default-src 'none';
  style-src 'sha256-…'; img-src 'none'; base-uri 'none';
  form-action 'none'`.
- **Response headers.**
  - The CSP adds `frame-ancestors 'none'; sandbox`.
  - `X-Content-Type-Options: nosniff`.
  - The file is always served as an attachment, so it never renders in the
    app's origin.

**PDF.**

- The same HTML is rendered by WeasyPrint, which is already in
  `backend/requirements.txt` (`weasyprint==70.0`) and already used by
  `report_service`. No new dependency.
- The URL fetcher allows no protocol (`URLFetcher(allowed_protocols=())`, or
  a refusing function on older WeasyPrint). Rendering cannot reach the
  network or the file system.
- If WeasyPrint or its system libraries are missing, the route answers 503
  ("PDF export needs WeasyPrint on the server") and audits the failure.
- The Playwright path was not needed.

**UI.** The run Outcome card (`RunObjectsPanel`, **Details** tab) now has
three download buttons: **Report** (Markdown), **HTML** and **PDF**. Server
errors from blob responses are parsed and shown in the toast.

## Files

| Kind | Files |
|---|---|
| New backend | `api/routes/agent_run_insights.py`, `services/agent/identity_matrix_view.py`, `services/agent/run_report_html.py` |
| Changed backend | `api/routes/agent_runs.py` (report `format`), `services/agent/run_report.py` (`collect`, `safe_name`; Markdown output unchanged) |
| Shared | `main.py` (router registration only), `frontend/src/lib/api.ts` (interfaces and four methods), `frontend/src/app/agent/page.tsx` (two panels mounted) |
| New frontend | `components/agent/IdentityMatrixPanel.tsx`, `components/agent/TrafficAnalyzersPanel.tsx` |
| Changed frontend | `components/agent/RunWorkSection.tsx`, `components/agent/RunObjectsPanel.tsx` |
| i18n | 83 new keys in each of the 7 locales (`identityMatrix.*` 25, `trafficAnalyzers.*` 47, `runWorkSection.*` 7, `runReport.*` 4) |
| Tests | `backend/tests/test_n3_ui_reports.py` (12) |

## Tests

`test_n3_ui_reports.py`:

| Area | What is tested |
|---|---|
| HTML report | A finding with `<script>` and an `onerror` attribute in its title, and `</pre><script>` in its steps, appears only escaped. No tag carries an event handler, `src`, `href` or `action`. No script, link, iframe, `@import` or `url(`. CSP meta and header, nosniff, attachment. Audit format |
| Escape helpers | Control characters removed, quotes escaped, length cap |
| Report scoping and auth | Every format: another organization's run is 404, unauthenticated is 401. A bad format is 422 |
| PDF | Rendered through WeasyPrint (faked) from the escaped HTML. The fetcher refuses `file://`. The current-API fetcher allows no protocol. WeasyPrint missing gives a 503 and a failed audit |
| Identity matrix | Every state, including `no_identity_with_role`, `identity_blocked`, reasoned skip, candidate, `needs_model` and `tested_clean` with evidence. Truncation and role notes. Live brain preferred over the snapshot. Organization scoping and auth. Empty view |
| Analyzers | All four over a real on-disk evidence store, including a `blind_diff` reflection hit. Unknown analyzer, missing host, malformed and too many ids. Organization scoping, auth, and no recorded traffic |

There is no new frontend unit test. The repository's node tests cover pure
`src/lib` helpers, and these components add no such helper.

## Left out

- **Writing from the grid.** The grid is read-only. Closing, skipping or
  re-queuing a matrix cell from the UI is not offered. The model and the
  existing coverage tools do that.
- **Analyzer results stay in the browser.** They are not saved or attached
  to findings, and they are not added to the brain. They are recomputed on
  each run.
- **No DOCX.** The run report has no DOCX format. The report builder still
  covers findings DOCX.
- **PDF needs WeasyPrint's system libraries on the host.** These are pango
  and cairo, as for the existing platform PDF reports. The test virtualenv
  does not have WeasyPrint, so PDF tests use a fake module. The real renderer
  was not run here.
