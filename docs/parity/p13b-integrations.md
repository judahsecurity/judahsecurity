# Parity phase P13b — integrations long tail

Rows: P39, P40, P42, P46, P47, P48, P3.

## What shipped

### bbot ingest (P40)
- `services/bbot_ingest.py`: reads bbot `output.json` as NDJSON or a JSON array.
  Typed handling of `DNS_NAME`, `IP_ADDRESS`, `OPEN_TCP_PORT`, `URL` / `URL_UNVERIFIED`,
  `TECHNOLOGY`, `FINDING`, `VULNERABILITY`; other types are counted as unsupported,
  unreadable lines as invalid.
- Scope: an event is written only when bbot says `scope_distance == 0` **and** the org's
  scope accepts the host (`services/import_scope.py`, below). Everything else goes into
  the summary (`out_of_scope`, first 200 with a reason) and is never written. Resolved
  IPs are stored on the host asset as DNS data; they become IP assets only through their
  own in-scope `IP_ADDRESS` events.
- Merge (`services/asset_import_merge.py`, shared with ScopeSentry): host lookup by
  value across DOMAIN / SUBDOMAIN / IP types (no duplicates, existing discovery source
  kept), ports deduped on (asset, port, protocol), technologies linked once, URL assets
  by value, findings deduped on (asset, title, detector) and never reactivated (imported
  findings are OPEN leads with `detected_by="bbot"`).
- Free text (descriptions, titles, technology names) is stored inert: control
  characters stripped, lengths capped, never executed or fetched; the UI renders it as
  text (no `dangerouslySetInnerHTML`).
- API: `POST /api/v1/imports/bbot` (multipart `file`, `dry_run`, `organization_id` for
  superusers; analyst role; audited `asset.import_bbot`). Limits `BBOT_IMPORT_MAX_BYTES`
  (50 MiB), `BBOT_IMPORT_MAX_EVENTS` (200k).
- UI: "Import bbot" on the assets page: dry run first with the summary and the
  out-of-scope list, then import.

#### Import scope rule (`import_scope.ImportScope`)
1. A RoE `scope_out` match always excludes (even with RoE enforcement off).
2. RoE enabled with `scope_in` entries: the host must match one (authoritative).
3. Otherwise: the host or a parent domain is an in-scope DOMAIN/SUBDOMAIN/IP asset of
   the org, or matches a `scope_in` entry, or the IP is inside an in-scope netblock.

### ScopeSentry sync (P39)
- Model `scopesentry_integrations` (name, base URL, Fernet-encrypted API key, auth header
  name, dimension `project | task`, targets, asset types `subdomain | asset | url`, page
  size, per-type cap, last test / sync state).
- `services/scopesentry_service.py`: `POST` list calls with `{search, pageIndex, pageSize,
  filter}` to `/api/project/data`, `/api/task/data`, `/api/subdomain/data`,
  `/api/asset/data`, `/api/url/data`; unwraps `{code, data}` envelopes; the key goes in
  `Authorization` (configurable). This follows ScopeSentry's API as best known; the
  mapping accepts several field aliases per value (host/domain/subdomain, ip as list or
  string, port as string or int, statuscode/status, products as strings or objects) and
  skips what it cannot read. Fixtures in `backend/tests/fixtures/p13b/`.
- SSRF: the base URL passes `llm_profiles.check_base_url` (public addresses only unless
  on `LLM_PRIVATE_BASE_URL_ALLOWLIST`; plain http only for allowlisted LAN hosts) on
  save and on every client build; no redirects, no ambient proxy, 16 MiB response cap.
- Sync merges in-scope hosts, ports, URLs and technologies through the same scope rule
  and merge helpers as bbot, and reports the rest.
- API under `/api/v1/integrations/scopesentry`: list (viewer), create (tests the
  connection), update (omitted key keeps it, `""` removes it), delete, `/{id}/test`,
  `/{id}/projects`, `/{id}/tasks`, `/{id}/sync` (analyst). Keys are never returned
  (`api_key_masked`). Create/update/delete/sync are audited.
- UI: ScopeSentry card on the integrations page (add/edit with project/task picker,
  test, sync with a report dialog).

### Backend logs view (P46)
- `services/log_view.py`: a root-logger handler keeps the last `LOG_VIEW_BUFFER_SIZE`
  records at or above `LOG_VIEW_MIN_LEVEL` in memory. Each record is masked before it is
  stored: `observability.redact_string` (bearer, cookies, quoted keys, known token
  shapes), `llm_usage._redact_inline` (`name=value` secrets), URL userinfo passwords,
  and the literal values of secret-looking platform settings (`SECRET_KEY`, `*_KEY`,
  tokens, passwords). Tracebacks are masked the same way.
- Optional persistence (`LOG_VIEW_PERSIST`, off): records at or above
  `LOG_VIEW_PERSIST_MIN_LEVEL` go to `backend_log_records` through a bounded queue and a
  daemon thread (a full queue drops, never blocks); pruned hourly after
  `LOG_VIEW_RETENTION_DAYS`. The writer's own logging is not captured.
- API (superusers only): `GET /api/v1/admin/logs` (level floor, logger prefix, text,
  `since_seq`, `source=memory|db`), `GET /admin/logs/meta`, `GET /admin/logs/stream`
  (SSE, `event: logs`, resumable with `since_seq` / `Last-Event-ID`, 30 min cap).
- Decision: **superuser-only**. Log records carry no tenant id, so filtering by org is
  not reliable; org admins never see this page or API.
- UI: `/admin/logs` (filters, expandable traceback, live tail), linked in the admin
  section of the sidebar for superusers.

### Tool stats and command history (P48)
- `services/agent/tool_stats.py` folds `agent_action_receipts` into one action per
  `(run_id, action_id)`: outcome from the terminal receipt, latency = terminal minus
  start. Per tool: calls, errors, error rate, interrupted / skipped / still running,
  p50 / p95 / max latency; timeline per hour / day / week; per org for superusers.
  Bounded to the newest 250k receipts per query.
- Command history: one row per action (tool, origin-level target, phase, outcome,
  duration, session, redacted detail) with tool / outcome / target / session filters.
  Receipts never hold tool arguments or output, so neither does this view.
- API: `GET /api/v1/agent/analytics/tools`, `GET /api/v1/agent/analytics/commands`
  (analyst; own org; superusers may pass `organization_id` or `all_orgs=true`).
- UI: `/agent/analytics` (Tool Analytics in the sidebar).

### Update check (P47)
- `services/update_check.py`: off unless `UPDATE_CHECK_ENABLED`; then at most one
  `GET UPDATE_CHECK_URL` per 24 hours (failures also wait 24 hours), https only, no
  redirects, a generic User-Agent and nothing else (no cookies, host, org or user data).
- `GET /api/v1/system/update-check` (admin). An admin banner in the main layout shows
  a newer release (dismissible per version). When off, no request is made and no banner
  shows.

### Ghidra (P42)
- `docker-compose.ghidra.yml` overlay (public headless Ghidra REST image, internal
  network, no published port, hardened container), `services/ghidra_client.py`
  (timeouts, no redirects, no proxy, size cap, id/address validation),
  per-session workspace (`services/agent/workspace.py`, upload API
  `/api/v1/agent/sessions/{id}/files`), agent tools `ghidra_analyze`,
  `ghidra_functions`, `ghidra_decompile`, `ghidra_strings`, `ghidra_attack_surface`
  (`services/agent/ghidra_tools.py`). With `GHIDRA_URL` empty the tools are neither
  registered nor in the prompt. Details: `docs/ghidra.md`.

### Native Bedrock SigV4 (P3)
- The `bedrock_gateway` profile format now also signs natively: when the profile key is
  AWS credentials `ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]` (key id `AKIA…` /
  `ASIA…`), Converse requests are signed with SigV4 (service `bedrock`) and the region is
  read from the base URL host (`bedrock-runtime[-fips].<region>.amazonaws.com`, VPC
  endpoint hosts included). Any other key is a bearer token as before.
- Signing uses botocore's `SigV4Auth` (botocore is already a pinned dependency, no new
  package) with an explicit timestamp. Tests check AWS's published SigV4 test vectors
  (get-vanilla, post-vanilla, get-vanilla-query-order-key-case) and cross-check a
  Bedrock Converse request (model id with `:`, session token) against an independent
  reference signer.
- Model listing with AWS credentials calls the control plane
  (`bedrock.<region>.amazonaws.com/foundation-models`), signed.
- The LLM settings form explains both key forms.

## Flags (`backend/app/core/config.py`)

| Setting | Default | Notes |
|---|---|---|
| `LOG_VIEW_ENABLED` | `true` | Additive (in-memory, masked, superuser API). |
| `LOG_VIEW_BUFFER_SIZE` | `5000` | Ring size. |
| `LOG_VIEW_MIN_LEVEL` | `INFO` | Floor for the buffer. |
| `LOG_VIEW_PERSIST` | `false` | DB persistence, off by default. |
| `LOG_VIEW_PERSIST_MIN_LEVEL` | `WARNING` | |
| `LOG_VIEW_RETENTION_DAYS` | `7` | |
| `UPDATE_CHECK_ENABLED` | `false` | Opt-in; no request when off. |
| `UPDATE_CHECK_URL` | GitHub releases API of this repo | Configurable. |
| `GHIDRA_URL` / `GHIDRA_API_KEY` | `""` | Empty hides the tools. |
| `GHIDRA_TIMEOUT_SECONDS` / `GHIDRA_MAX_UPLOAD_BYTES` | `60` / 512 MiB | |
| `AGENT_WORKSPACE_DIR` / `AGENT_WORKSPACE_MAX_FILE_BYTES` | `/tmp/prowl-workspace` / 100 MiB | |
| `BBOT_IMPORT_MAX_BYTES` / `BBOT_IMPORT_MAX_EVENTS` | 50 MiB / 200000 | |

No agent-loop behavior changes: the Ghidra tools only exist when `GHIDRA_URL` is set.

## New tables
`scopesentry_integrations`, `backend_log_records` (created by `create_all`).

## Deliberately left out / remaining
- ScopeSentry: no scheduled (continuous) sync; sync is on demand. The REST paths and
  field names are ScopeSentry's as best known and untested against a live server;
  the "app" asset type (ICP / company records) is not imported. No company creation.
- bbot: upload only, no agent tool to import from a run; `STORAGE_BUCKET`,
  `EMAIL_ADDRESS`, `ASN`, `CODE_REPOSITORY` and other event types are counted, not
  imported. No scheduled bbot runs.
- Logs: records have no tenant, hence superuser-only; the SSE stream and buffer are per
  backend process (each worker has its own buffer).
- Tool stats: computed on request from receipts (no rollup table); very busy installs
  are bounded by the newest 250k receipts per query.
- Ghidra: no `ghidra_job` / `ghidra_status` / xrefs / imports tools (polling is part of
  `ghidra_analyze`); no frontend upload widget for the session workspace yet (API only).
- Bedrock: no `langchain-aws`, no instance-profile / STS credential chain (static keys
  or temporary keys with session token only), no streaming.
