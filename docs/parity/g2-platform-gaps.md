# g2: platform gaps (P46, P1/P2, P36, P6, P9, P71-P74)

Ideas were taken from ARTEX (`844ea02d` log replay de-duplication,
`a706a9aa` model catalog and limits, `44f58d2c` advanced settings group,
`948e9f20` finding ids, `PUT /api/tasks/{id}/llm`); the code, the catalog
data and the text are our own. No new settings flags: every change is either
a new route/page or additive behaviour, listed below.

## P46: backend logs page

The sidebar linked `/admin/logs` but the page was never committed: the root
`.gitignore` rule `logs/` matched `frontend/src/app/admin/logs/`. The rule
stays; `!frontend/src/app/admin/logs/` re-includes the route directory.

`frontend/src/app/admin/logs/page.tsx` (superusers only; others see a notice,
the API was already superuser-only):

- History: in-memory ring buffer, or stored rows when `LOG_VIEW_PERSIST` is
  on, with "Load older" (`before_id`).
- Filters: level, source (logger, from `/admin/logs/meta`), message search.
- Live tail (in-memory history only) over SSE. The client sends
  `Last-Event-ID` with the highest sequence it has seen, reconnects with
  backoff when the stream ends or drops, and merges lines by identity
  (`db:<id>` for stored rows, `mem:<seq>` for live ones) so a replay after a
  reconnect, pause/resume or history reload never shows a line twice. The
  merge helpers are pure (`src/lib/log-lines.mjs`, `npm run test:logs`).
- `GET /admin/logs/stream`: a `Last-Event-ID` ahead of the buffer means the
  backend restarted (sequence numbers start again); the stream now replays
  the new buffer and says `"reset": true` in its `ready` event, and the page
  clears its lines. Before, such a client waited silently until the new
  sequence passed the old cursor.

## P1/P2: model catalog and provider limits

- `llm_profiles.list_models_detailed()` returns `(ids, limits)`; the model
  list routes (`GET /llm/profiles/{id}/models`, `POST /llm/models/preview`)
  add `limits: {model_id: {context_window, max_output_tokens}}`. Read from
  the model's own fields first (`context_window`, `context_length`,
  `max_input_tokens`; `max_output_tokens`, `max_completion_tokens`,
  `max_tokens`), then OpenRouter's `top_provider`. Only positive integers
  that fit an int column are kept. `list_models()` still returns ids only.
- Profile dialog: "Start from a model" picks a preset
  (`src/lib/llm-model-catalog.mjs`, 12 entries across Anthropic, OpenAI,
  OpenRouter, DeepSeek, Groq, Mistral, Ollama) before any key is entered and
  fills format, model id, context window, max output and the vendor's
  official base URL (a custom gateway URL already typed is kept). One-click
  official base URLs for the selected format. Limits reported by the fetched
  model list fill empty fields only.
- Cache prices, rate limits, reasoning (thinking budget / effort),
  `prompt_cache_key`, session headers, extra headers and `extra_body` are in
  a collapsible "Advanced settings" section, which opens itself when one of
  its fields fails validation.

## P74: finding ids

`#<id>` beside each title in the findings list; clicking copies the id
(toast) without opening the finding. Typing `#<id>` in the list search
matches that finding.

## P36: batch pause/resume

`POST /agent/sessions/batch-pause` `{session_ids (1-100), reason}` and
`POST /agent/sessions/batch-resume` `{session_ids}` (analyst). Each id goes
through the single-run route, so it gets the same org check (another
organization's run is refused as 404), the archived/stopped/emergency-stop
refusals and the per-run audit; the batch is audited as
`agent.run.batch_pause` / `agent.run.batch_resume`. Response:
`{paused|resumed: [...], refused: [{session_id, status, reason}]}`. 404 when
`AGENT_RUN_PAUSE_ENABLED` is off. Pause and Resume buttons in the sidebar
batch bar.

## P6: change a run's model chain after launch

`PUT /agent/sessions/{id}/llm`
`{llm_profile_ids: [...], llm_rotate, llm_rotation: priority|round_robin}`
(analyst). The caller's organization must own the run's conversation;
archived runs are refused. Validated with `_validated_llm_chain` (enabled
profiles of the org, at most 8, posture gate for autonomous runs when
`LLM_REQUIRE_POSTURE_CHECK` is on) and stored with `_store_llm_chain`; an
empty list drops the run's chain (back to the org's task routing). Audited
as `llm.session_chain.update` with the previous and the new chain; refusals
are audited as denied.

A running run uses the new chain from its next model call:
`llm_chain.chain_revision(session_id)` is part of the orchestrator's
resolved-model cache key (`orchestrator._resolve_llm`, a one-line change),
and the change is sent to the run's owner process over G1 coordination (new
`llm.chain` handler). If the owner process cannot be reached the response
says `delivery: "stored"` and that process picks the chain up from the
database within the existing 60 s cache TTL. UI: Model chain card in the run
Control tab (pick, order, rotate, round robin; read-only for viewers).

## P9: purge LLM records

`DELETE /llm/records[?older_than_days=1..3650]` (admin; superusers may pass
`organization_id`): deletes the organization's `llm_records`, all or those
captured before the cutoff. `llm_usage` rows (tokens, cost) are kept.
Audited as `llm.records.purge` with the count and cutoff. "Purge records"
button with a confirmation dialog (all, older than 7/30/90 days) on the LLM
usage page Records tab.

## P71: per-run report

`GET /agent/sessions/{id}/report[?download=1]` (viewer; org-scoped through
the run's conversation, another org's run is 404) returns
`text/markdown`: header (status, runs, wall time), outcome (findings by
severity, confirmed, retests, tool calls, model calls and cost, goals),
findings the run filed or retested with their proof fields (verification
level, proof-of-exploit level, last validation, proof packet complete or
what it missed, bound evidence count/roles, hash check, indicators found or
not, retest verdicts, steps, proof of concept, impact), coverage (in-scope
assets tested/waived/untested, coverage-map cells by vector) and gaps
(untested assets, open cells, planner failures, skills not found).

It fails loudly: if the outcome, the findings' proof data, the coverage
frontier or the saved coverage map cannot be read, the route answers 503
naming the section and audits the failure, instead of returning a report
that would read as "nothing to see". A run with no saved coverage map says
so explicitly. Free text from findings is Markdown-escaped or put in a code
fence longer than any backtick run inside it. Audited as `agent.run.report`.
"Report" download button on the run Outcome card.

## P72: server-side findings export

`GET /vulnerabilities/export?format=csv|json` with the findings-list filters
(`severity`, `opes_category`, `status`, `asset_id`, `cve_id`,
`include_out_of_scope`, `detected_by`, `risk_level`, `triage`,
`business_app_id`, `sort`; the list route now uses the same extracted
helpers, unchanged behaviour) plus `q` (title, host, template, CVE,
description), `kev` and `exclude_triaged`, and `limit`.

- One organization: the caller's; superusers name one with
  `organization_id` (a superuser without an organization must). Unlike the
  list, a superuser export is never cross-tenant.
- Ids are resolved in the request (ordered like the list, id as tie
  breaker), then rows are streamed in batches of 500 from a fresh session
  that filters by the organization again.
- Capped at 50,000 rows; `X-Export-Total` and `X-Export-Truncated` report a
  cut (JSON also carries `total`, `truncated` and the filters).
- CSV cells starting with `= + - @` or a tab/CR are prefixed with `'`.
- Audited as `findings.export` with the filters and the row count.

The findings page Export button is now a CSV/JSON menu that calls the
server with the current severity chip, agent-only, search, KEV and
needs-triage filters; before, it exported only the (at most 100) loaded
rows. A truncated export is flagged in the toast.

## P73: backup tooling

`scripts/backup.sh` (POSIX sh, shellcheck clean). See `DEPLOYMENT.md`
("Scheduled backups"). One timestamped set per run: `db.dump`
(`pg_dump --format=custom`), `evidence.tar.gz` (`AEGIS_EVIDENCE_DIR`),
`archives.tar.gz` (`AGENT_RUN_ARCHIVE_DIR`, default `~/.aegis/archives`),
`workspaces.tar.gz` (`AGENT_WORKSPACE_DIR`), `SHA256SUMS`. Keeps the newest
`BACKUP_KEEP` (default 7). Refuses to run (exit 2) without `DATABASE_URL`,
`PGHOST`+`PGDATABASE`, or `BACKUP_PG_DOCKER_SERVICE` with `POSTGRES_USER`
and `POSTGRES_DB`. The URL's password goes to `PGPASSWORD`, not argv,
unless it is percent-encoded. A set is written as `.partial` and renamed on
success; rotation runs only after a complete set. `umask 077`. `--dry-run`,
`--no-files`, `--dest`, `--keep`.

## Tests

`test_log_view.py` (resume, restart reset), `test_llm_model_limits.py`,
`test_llm_platform.py` (limits in the model list, records purge),
`test_g2_batch_pause.py`, `test_g2_session_chain.py`,
`test_g2_run_report.py`, `test_g2_findings_export.py`,
`test_g2_backup_script.py` (runs the script under dash with a stub
`pg_dump`; shellcheck when installed). Node: `npm run test:logs`,
`npm run test:llm-catalog`. Two-org tests for every new org-scoped route.

## Left out

- The logs page live tail is for the in-memory history only; stored history
  is browsed, not tailed (stored rows and ring rows have no shared id).
- The model catalog is a small static preset list in the frontend; it is not
  fetched from a provider registry and its limits are published figures at
  the time of writing.
- The run report is Markdown only (no PDF/DOCX; the platform's report
  builder covers those for findings). Findings beyond 200 per run are not
  listed individually.
- Backups do not include S3-stored run archives (`AGENT_RUN_ARCHIVE_STORAGE=s3`
  is already off-host) or Redis; there is no restore script beyond the
  documented `pg_restore`/`tar` commands.
