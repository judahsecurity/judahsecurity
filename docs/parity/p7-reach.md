# Parity phase P7 "reach": notifications, chat bridge, MCP

Rows: P14, P15, P16, P17, P18, P19, P20, P21 (P22 remains). Independent Python/TS
implementation; ARTEX (notify/, chatbridge/, mcphttp/, docs/chat-bridge.md) was read
for behavior only.

## What shipped

### Notification channels (P17, P18, P19)

- Tables `notification_channels` (per org: `type` slack | teams | discord | webhook |
  email | telegram, `name`, encrypted `config`, `enabled`, `min_severity`,
  `event_kinds`, last status/error) and `notification_deliveries` (status pending |
  sending | sent | failed, attempts, max attempts, next attempt, last error).
- Events: `finding.created` (agent `create_finding`), `run.finished` / `run.failed`
  (run ledger close; `error`/`timeout` count as failed), `approval.pending`
  (confirmation gate, only when a request really waits for a person),
  `retest.verdict` (`record_finding_retest`). Emission runs on a background pool and
  never blocks the agent; `min_severity` applies to findings and retest verdicts.
- Organization-wide switches in the `notifications` settings module
  (`notify_findings`, `notify_run_finished`, `notify_approvals`, `notify_retests`)
  gate every channel. They replace the three unwired `<Switch defaultChecked/>` on
  the Settings page (`NotificationEventsCard`). "New asset discovery" had no event
  behind it and was dropped rather than faked.
- Delivery worker (`notification_service.delivery_loop`, started in `main.py`):
  claims due rows (Postgres `FOR UPDATE SKIP LOCKED`; a claim lapses after 10 min so
  a crash does not strand rows), sends, retries transport errors / 5xx / 408 / 429 with
  exponential backoff (30 s, 1 m, 2 m, ... capped at 1 h, 5 attempts); 4xx, redirects,
  unsafe URLs and bad config fail at once. Manual retry from the log.
- Senders: Slack / Discord / Teams incoming webhooks (https only), generic webhook
  (method POST/PUT/PATCH, headers, JSON template with `{{kind}} {{title}}
  {{severity}} {{text}} {{url}} {{organization_id}} {{occurred_at}} {{event}}`;
  string fields inserted JSON-escaped, template validated on save), e-mail (SMTP per
  channel or `NOTIFY_SMTP_*` defaults, STARTTLS / SMTPS), Telegram (channel token,
  else the org chat-bot token, else `TELEGRAM_BOT_TOKEN`).
- SSRF guard (`services/net_guard.py`): http(s) only, no credentials in URLs, host
  resolved and every address checked; loopback, RFC 1918, ULA, reserved, multicast
  refused unless `NOTIFY_ALLOW_PRIVATE_TARGETS`; link-local / cloud metadata always
  refused; redirects never followed. Checked on save and again on every send.
- Test endpoint sends a sample event immediately and records it in the log.
- UI: `/settings/notifications` (channels CRUD with per-type forms, enable toggle,
  test, delivery log with status filter and retry, chat bot card). The original
  Telegram card and its `/organizations/{id}/notifications/test` path keep working
  unchanged (kept both rather than migrating; the legacy path honors the same
  `notify_*` switches).

### Inbound chat bridge (P14, P15, P16)

- `chat_bridge_configs` (one Telegram bot per org; token encrypted, empty = platform
  `TELEGRAM_BOT_TOKEN`; allowed chat IDs, allowed user IDs, `share_text`, cursor,
  status), `chat_bridge_chats` (run selected per chat), `chat_approval_messages`.
- Worker (`chat_bridge.bridge_loop`, behind `CHAT_BRIDGE_ENABLED`): one long-poll
  (`getUpdates`) task and one approvals task per distinct token; orgs sharing the
  platform token share a poller and updates are routed to the single org whose
  allowlist has the chat (a chat allowlisted by two orgs is refused). Cursor saved
  before a batch is acted on; messages older than 2 min dropped.
- Access: chat must be allowlisted; in groups the sender must be an allowed user; a
  private chat must be its own user. Unlisted chats/users get one refusal naming
  their ID (bounded memory of 1024).
- Commands: `/runs`, `/run <id>` (select; run id, session id or unique prefix),
  `/stop [id]` and `/pause [id]` (Prowl has no resumable pause; both stop the run,
  ledger and evidence are kept), `/findings [id]`, `/whoami`, `/help`. Free text is
  queued as a steer for the selected run if it is running in this process. All
  lookups are scoped to the routed org. Stops, steers and decisions are audited
  (`chatbridge.*`, actor `telegram:<user id>`).
- Remote approvals: for every pending confirmation of a run a chat selected, a
  message with Allow / Deny buttons. Callback data carries a 128-bit random nonce;
  only its SHA-256 is stored; expiry = the confirmation's own expiry capped at
  30 min. A press is spent by one `UPDATE ... WHERE nonce_hash AND org AND chat AND
  message_id AND used_at IS NULL AND status='pending' AND expires_at > now`, so
  replayed, forwarded or second presses cannot act; then
  `get_store().decide(token, approved, decided_by="telegram:<user>", kind="human")`
  (also checks the confirmation belongs to the same org). The message is edited
  with the outcome (buttons removed). A sweep closes messages decided in the UI or
  expired. Groups with no allowed users get no buttons.
- Outbound filter (`filter_text`): fenced blocks (``` / ~~~, unclosed ones run to
  the end) and indented code dropped; credentials in URLs, Authorization / Cookie
  headers, bearer/basic tokens, JWTs, AWS / GitHub / Slack / Google / Stripe /
  OpenAI-style keys, Telegram bot tokens, `curl -u`, session cookies and
  `password=`-style pairs masked (plus `observability.redact_string`); 1500-char
  cap. Free text (objectives, stop reasons, approval arguments) is only sent when
  the org turns on `share_text`; otherwise fixed wording, statuses and counts.
- Run-end messages go to chats that selected the run.
- Slack inbound: not built (Telegram only), see "Left out".

### MCP server exposing the platform (P20)

- `POST /api/v1/mcp/platform`: MCP streamable HTTP, JSON responses only (`GET`
  405, `DELETE` 204). JSON-RPC implemented directly (no MCP SDK in requirements):
  `initialize` (protocol 2025-06-18 / 2025-03-26 / 2024-11-05, returns
  `Mcp-Session-Id`), `notifications/*` (202), `ping`, `tools/list`, `tools/call`,
  batches up to 50. Unknown method -32601, bad JSON -32700, bad request -32600.
- Auth: agent API key (`Authorization: Bearer tfasm_...` or `X-API-Key`), 401 with
  `WWW-Authenticate` when missing/invalid, 403 when the key has no MCP scope. Scopes:
  `mcp:read` (list_runs, get_run, list_findings, get_finding with evidence summary,
  get_report_summary, list_pending_approvals) and `mcp:run` (adds start_run,
  start_retest). Keys without an explicit MCP scope are refused even if their scope
  list is empty.
- Every tool is scoped to the key's organization. `get_finding` returns description,
  remediation and an evidence *summary* (counts by role, proof/steps present,
  verification level, retest history), never raw PoC or evidence.
- `start_run` requires the target (host or URL) to be an in-scope org asset or a
  subdomain of one, then calls the normal `POST /agent/query` handler as the key's
  creator (who must still be an active analyst/admin of that org), so RoE, scope,
  tool gates and human approvals all apply; `pilot` mode is not offered.
  `start_retest` checks the findings belong to the org and starts a retest-only run
  ("Retest finding #...": the existing retest mode). Both are audited
  (`mcp.start_run` / `mcp.start_retest`, actor `apikey:<prefix>`).
- `list_pending_approvals` is read-only and shows an 8-char reference, never the
  deciding token.

Create a key (admin JWT):

```bash
curl -X POST https://prowl.example.com/api/v1/ingest/api-keys \
  -H "Authorization: Bearer $JWT" -H "Content-Type: application/json" \
  -d '{"name": "claude-desktop", "agent_type": "custom", "scopes": ["mcp:read"]}'
```

Claude Desktop (`claude_desktop_config.json`, remote server through `mcp-remote`):

```json
{
  "mcpServers": {
    "prowl": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://prowl.example.com/api/v1/mcp/platform",
               "--header", "Authorization:${PROWL_AUTH}"],
      "env": {"PROWL_AUTH": "Bearer tfasm_your_key_here"}
    }
  }
}
```

Claude Code: `claude mcp add --transport http prowl https://prowl.example.com/api/v1/mcp/platform --header "Authorization: Bearer tfasm_..."`.

### MCP client registry (P21)

- `mcp_server_registrations` (per org: name, url, transport http | sse, encrypted
  headers, enabled, allowed specialists, cached tools, refreshed at, last error).
- API `/api/v1/mcp/servers` (list: analyst; create/update/delete/refresh: admin;
  audited `mcp.registry.*`); headers masked in responses, masked values kept on save.
  URL guard allows private networks (local Burp/Caido) but never link-local/metadata;
  registered sessions never follow redirects and refuse an SSE endpoint on another
  host.
- Agent tools `mcp_registry_list` (read-only, auto) and `mcp_registry_call` (goes
  through the normal confirmation policy, audited, counted as unmetered traffic in
  the request budget like `mcp_call`). Calls only cached tool names when the cache is
  filled. The main agent may use every enabled server; a specialist only servers
  listing it (or `*`) and those specialists get the two tools added automatically
  (`fireteam_service._run_specialist` now sets `mcp_registry.current_specialist`).
  `mcp_connect` / `mcp_call` are unchanged and stay always-human.
- UI: `/settings/mcp-servers`.

## Flags (`backend/app/core/config.py`)

| Flag | Default | Why |
|---|---|---|
| `NOTIFICATION_CHANNELS_ENABLED` | true | Additive: nothing is sent until an admin adds a channel |
| `NOTIFY_ALLOW_PRIVATE_TARGETS` | false | Allow webhook URLs on private networks |
| `NOTIFY_SMTP_HOST/PORT/USERNAME/PASSWORD/FROM` | empty / 587 | Default relay for e-mail channels |
| `CHAT_BRIDGE_ENABLED` | **false** | Remote-control surface; opt in per deployment |
| `CHAT_BRIDGE_POLL_TIMEOUT_SECONDS` | 25 | Long-poll timeout |
| `MCP_SERVER_ENABLED` | true | Additive: needs a key with an `mcp:*` scope |
| `AGENT_MCP_REGISTRY_ENABLED` | true | Additive: needs an admin-registered server |

Settings module `notifications` gained `notify_approvals` and `notify_retests`
(default true). Tests default `NOTIFICATION_CHANNELS_ENABLED=false` in conftest.

## API

```
GET    /notifications/meta
GET    /notifications/channels              POST /notifications/channels
PUT    /notifications/channels/{id}         DELETE /notifications/channels/{id}
POST   /notifications/channels/{id}/test
GET    /notifications/deliveries?channel_id&status&limit
POST   /notifications/deliveries/{id}/retry
GET    /notifications/chat-bridge           PUT /notifications/chat-bridge
POST   /notifications/chat-bridge/test      (getMe; sends nothing)
POST   /mcp/platform                        (JSON-RPC, API key)
GET    /mcp/servers                         POST /mcp/servers
PUT    /mcp/servers/{id}                    DELETE /mcp/servers/{id}
POST   /mcp/servers/{id}/refresh
```

Superusers may pass `?organization_id=` on the org-scoped routes.

## Left out / known limits

- **P22** (task-scoped stdio MCP servers / containers): not built. The registry
  covers HTTP and SSE only.
- **Slack inbound** chat bridge: skipped; Slack is outbound-only (channel type).
  The bridge's router (`Bridge.command`, `handle_callback`) is transport-agnostic
  enough to add a Slack Socket Mode transport later.
- The confirmation store is process-local, so chat approval buttons and steers work
  from the API process that runs the agent (the default single-process deployment);
  a multi-worker deployment needs the store moved to Redis/DB first.
- `/pause` stops the run (no resumable pause in Prowl).
- DNS rebinding: the SSRF guard resolves at send time and the HTTP client resolves
  again; a hard guarantee needs an egress proxy enforcing the same policy.
- Finding emission covers agent findings (`create_finding`); scanner/ingested
  findings do not emit `finding.created` (would flood channels; can be added at
  `ingestion_service` with the same helper).
- Run-scoped finding queries use `metadata.session_id`, which `create_finding` now
  stores; findings filed before this change are not attributed to a run.
- E-mail and Telegram channels have no per-channel rate limit beyond the retry
  backoff.
