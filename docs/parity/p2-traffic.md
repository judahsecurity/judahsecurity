# P2: Traffic workbench

Rows: T2, T3, T5, T8 (DONE); T15 (still PARTIAL: read-only retention endpoint).

Analysts can now browse, follow, export and replay the HTTP traffic an agent
session recorded. Before this, recorded exchanges were only reachable through
the agent's `search_evidence` tool.

## What shipped

Service `backend/app/services/agent/traffic_workbench.py`, router
`backend/app/api/routes/agent_traffic.py`, UI
`frontend/src/components/agent/TrafficPanel.tsx`. The UI is a new **Traffic** tab
in the agent page's right-hand run panel.

### Where the data comes from

The data is the session's redacted `http_exchange` evidence and its traffic index
(`traffic_index.py`). If the session's runtime is loaded in this process, the
live store is used. If not, the copy persisted under `AEGIS_EVIDENCE_DIR` is
opened with `EvidenceStore(preload=False)`: records are read when needed, the
SQLite index is shared, and a small LRU cache keeps open stores. A cached handle
is dropped once its index file has been purged or recreated. Without
`AEGIS_EVIDENCE_DIR`, only sessions loaded in this process can be browsed.

### API

All routes are under `/api/v1/agent`. Each one is tenant-checked: the session
must have a conversation row in the caller's organization. Any other session
returns 404, including a session id that has no row.

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/sessions/{sid}/traffic` | viewer | Lists exchanges, newest first. Filters: `q` (full text through the FTS index), `host`, `method`, `status` (`404` or `4xx`), `path` (substring), `identity`, `source` (`http_exchange` / `operator_capture` / `analyst_replay`), `since`, `until` (unix). Paged with `limit` (up to 200) and `offset`; also returns the current `cursor`. |
| GET | `/sessions/{sid}/traffic/hosts` | viewer | Distinct hosts with counts, plus the identities seen |
| GET | `/sessions/{sid}/traffic/{evidence_id}` | viewer | One exchange: redacted request and response, headers, body capped by `max_body` (default 256 KB, maximum 2 MB) with `truncated` flags, timing, identity, source, `replay_of`, and `bound_findings`/`bound_to_finding`. `bound_findings` lists the org's findings whose evidence snapshots cite this id. |
| GET | `/sessions/{sid}/traffic/stream` | viewer | SSE live tail. The server polls the index for rows after a cursor (rowid). Starts at "now" unless `cursor` or `Last-Event-ID` is given. Sends `ready`, then `exchanges` events and keepalives. It stops when the client disconnects or after 30 minutes. Takes the same filters as the list. |
| GET | `/sessions/{sid}/traffic/har` | viewer | HAR 1.2 export of the filtered traffic, oldest first, up to 2000 entries, redacted. Each entry carries `_prowl_evidence_id`, `_prowl_identity` and `_prowl_source`. Audited (`agent.traffic.har_export`). |
| POST | `/sessions/{sid}/traffic/{evidence_id}/replay` | analyst | Repeater (see below). Returns the new exchange's detail plus `dropped_headers`. Audited (`agent.traffic.replay`, including refusals). |
| GET | `/traffic/retention` | admin | T15: the effective evidence retention (`AEGIS_EVIDENCE_RETENTION_SECONDS`, minimum 1 h), whether evidence is persisted, and the in-memory record cap. |

### Replay (T8)

- **Refused while the session's runtime is not loaded (409).** The session's
  network scope and registered identities live in that runtime.
- **Method gate.** GET, HEAD and OPTIONS are sent freely. POST, PUT, PATCH and
  DELETE need `allow_state_change: true`, and the route already requires
  analyst or admin. Any other method is refused with 422. An analyst's explicit
  flag is the person's approval, so the agent's own write rules (an approved
  POST path, an approved DELETE path) do not apply here.
- **Rules of Engagement.** `roe_service.check_target` runs for the
  organization. A block returns 403 and nothing is sent.
- **Network scope.** `assert_url_in_scope` runs against the session's
  registered scope, the same check the agent uses. An out-of-scope host returns
  403.
- **Transport.** The request goes out on `assessment_httpx_options()` after
  `ensure_assessment_proxy_ready`: the same proxy, egress governor,
  request-budget hooks and write recording that `_http_exchange` uses.
- **No automatic redirects.** A 3xx is returned as it is, which is normal
  Repeater behavior.
- **Size limits.** The response is capped at 2 MB, with a flag when truncated.
  The request body is capped at 1 MB.
- **Credentials.** They come only from a registered test identity, passed as
  `identity` and resolved through `identity_registry(...).resolve`, which uses
  that identity's cookies and headers. These headers are always dropped from
  the edited request: Cookie, Authorization, Proxy-Authorization, Host,
  hop-by-hop headers, and any header whose value still contains `[redacted]`.
  Their names are returned in `dropped_headers`.
- **Evidence.** The result is recorded as new `http_exchange` evidence with
  `test_type=analyst_replay`, `source=analyst_replay`, `replay_of` and
  `replayed_by`. It shows up in the list and the live tail.

### HAR round-trip (T5)

`operator_capture.har_entries` now reads `_prowl_evidence_id`, and an imported
entry keeps it as `origin_evidence_id` for provenance. The import step that
pulls session material no longer registers cookie or auth-header values that
contain `[redacted]`. Without that fix, re-importing a Prowl export would have
registered placeholder credentials as an identity.

### Smaller changes

- `traffic_index.TrafficIndex`: new `browse()` (richer filters, pages of up to
  1000 rows, a cursor for the tail), plus `latest_cursor()`, `hosts()` and
  `identities()`. The agent-facing `search()` is unchanged.
- `evidence_store`: new `evidence_retention_seconds()` and `session_namespace()`
  helpers, used in place of duplicated inline code, and an
  `EvidenceStore(preload=...)` keyword that defaults to the old behavior.

## Flags

None. Everything here is additive, and the agent loop behaves exactly as
before. Replay is gated by role, the session's scope, the RoE and the explicit
`allow_state_change` confirmation.

## Deliberately left out

- **T15 retention controls.** There is a read-only endpoint, but no per-org
  setting and no UI. Retention is still one environment variable for the whole
  process.
- **Replay after a restart.** Once the session's runtime is gone (process
  restart, or eviction after 256 sessions), replay is refused. Rebuilding the
  scope and identities from the run snapshot would be a follow-up. Browsing and
  export keep working from disk.
- **Repeater tabs, history and diff.** One edit-and-send at a time, inside the
  detail dialog. Comparing two responses is still the agent's
  `compare_requests`.
- **WebSocket and SSE traffic (T14), rewrite rules (T9), tamper hooks (T10).**
  Out of scope for this phase.
- **Live tail transport.** The tail polls the index every 1.5 s on the server
  instead of a push channel from the evidence store. Each poll is a single
  indexed query.

## Tests

`backend/tests/test_agent_traffic.py` (15 tests) covers:

- index filters and the tail cursor;
- 404 for another org's session and for a session with no row;
- namespace isolation by org;
- list filters, detail redaction, body cap and truncation flags, hosts;
- disk fallback without a live runtime, and the 409 for replay in that case;
- HAR shape, the import round-trip, and that redacted credentials are not registered;
- SSE events;
- replay refusals: out of scope, RoE, state change without the flag, the viewer role, unknown method, unknown original;
- a successful replay that uses identity cookies, drops record credentials, records new evidence and writes an audit row;
- the retention endpoint being admin-only.
