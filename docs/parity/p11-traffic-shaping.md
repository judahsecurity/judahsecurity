# Parity phase P11 "traffic shaping and network controls"

Rows: T9, T10, T14, T15, T16, T34, T46, T48, P49, P43, T1 (CA download only).
This is an independent Python/TS implementation. ARTEX was read only to see how it behaves.

## What shipped

### Rewrite rules (T9)

- Table `agent_rewrite_rules`. Each rule belongs to an org, and can optionally be limited to one session.
  - Fields: `phase` (request or response), `priority`, `match` and `actions`.
  - Matchers:
    - host glob;
    - path regex;
    - methods;
    - status, for response rules only.
  - Request actions:
    - `set_header`;
    - `remove_header`;
    - `replace_body` (regex);
    - `set_query_param`;
    - `remove_query_param`.
  - Response actions:
    - `set_header`;
    - `remove_header` (for example, removing CSP for analysis);
    - `replace_body`.
  - New rules start disabled.
- Engine: `services/agent/rewrite_rules.py`.
  - Rules apply in ascending `(priority, id)` order.
  - Each rule applies completely or not at all.
  - A rule may never change the scheme, host, port or path. Such a rule is refused, so scope stays authoritative.
  - Hop-by-hop, Host and Content-Length headers are protected.
  - Body actions are skipped for binary, compressed, or larger-than-1-MiB bodies.
- Where rules apply:
  - Assessment httpx clients, via event hooks in `assessment_proxy`. They are hooks rather than transports, so existing test MockTransports keep working.
  - The governed urllib opener (`ShapingHandler`).
  - Traffic replay.
  - The probe sandbox egress MITM. This supports header rules and the identification header only (see "Left out").
- Shaping only happens for URLs the live session's scope accepts.
- Provenance:
  - Every exchange that was changed carries `rewritten_by` (rule ids) in its evidence record. It may also carry `signed_by` and `signing_errors`.
  - The traffic index has a `rewritten` column.
  - `GET /agent/sessions/{sid}/traffic?rewritten=true` filters on it, and the Traffic panel has a matching filter and a row badge.

### Tamper hooks as a signing DSL (T10)

- Tables `agent_signing_hooks` and `agent_signing_hook_versions`.
- Each save creates a new version. Rollback copies an old version into a new one, so history is never rewritten.
- Secrets are encrypted with `secret_box` and the API returns them masked. Submitting a masked value keeps the stored secret.
- Each hook is either fail-open or fail-closed:
  - **closed:** the request is not sent. Callers get `SigningRefused`; replay returns 409.
  - **open:** the request is sent unsigned and the error is recorded.
- Step types (`services/agent/signing_hooks.py`):
  - `timestamp` (s, ms, or ISO);
  - `nonce` (hex, uuid, or base64url);
  - `hmac` (sha256, sha1 or sha512; hex, base64 or base64url output) over a template;
  - `jwt`: HS256/384/512, either a new token or a re-sign of the token in `source_header`. Claims can use `$now` and `$now+N`;
  - `set_header`.
- Template variables:
  - `{method} {host} {path} {query} {sorted_query} {path_query}`;
  - `{body} {body_sha256} {body_md5} {header:Name}`;
  - the variables of earlier steps.
- Dry run: `POST /agent/signing-hooks/preview` takes a sample request. You can pin `now` and `nonce_hex` so the result is deterministic. The trace it returns never contains secrets.
- **Why there is no script VM.**
  - Running operator-written code (Python, JS, Starlark) inside the backend would mean a sandbox to escape, CPU and memory limits to enforce, and a supply-chain surface. All of that would sit inside the process that holds every org's secrets.
  - The signing schemes people actually need are HMAC over canonical strings, JWT re-signing, timestamps and nonces. A declarative step list covers them.
  - A step list is easy to check, version and preview, and it is safe to store per org. The full rationale is in the docstring of `signing_hooks.py`.

### WebSocket and SSE recording (T14)

- `services/agent/websocket_recording.py` hooks Playwright's `page.on("websocket")` in `check_browser`, which is used by `browser_check` and `scoped_assessment` browser runs. It records:
  - direction;
  - opcode;
  - size;
  - payload, capped at 4 KB per frame and 500 frames, with binary stored as base64 and redacted like other evidence;
  - close and error.
- Each socket becomes one `http_exchange` evidence record with source `websocket`, status 101 and a `websocket` block. The tool result lists `websocket_evidence_ids`.
- Traffic detail (P2) shows a WebSocket frames tab, and an SSE tab that parses the `text/event-stream` response bodies of existing exchanges.

### Retention and encryption at rest (T15, T16)

- `agent_traffic_settings.retention_seconds` holds a per-org retention period.
  - It must be between 1 hour and 365 days.
  - If unset, `AEGIS_EVIDENCE_RETENTION_SECONDS` applies.
  - Evidence bound to a finding is always kept, both the ids cited in the org's vulnerability metadata and records with `finding_id`. The API refuses `keep_bound_evidence=false`.
  - Pruning reads the owning org from `_owner.json` in each namespace.
  - When the store is built on the event loop, it reads org retention from the cache only. If the value is not cached yet, it deletes nothing younger than the maximum.
- Encryption (`services/agent/evidence_crypto.py`):
  - AES-256-GCM. The key comes from HKDF-SHA256 over `SECRET_KEY`, with a per-org salt and a per-purpose label. AAD is `namespace:id`.
  - Encrypted items:
    - Persisted evidence records, stored as the envelope `{"prowl_enc":1,...}`.
    - The traffic index URL column, stored as an `enc1:` prefix.
  - Full-text tables (meta and bodies) are no longer stored on disk. They live in an attached in-memory database and are back-filled from the decrypted records on first search.
  - Legacy plaintext records are still read.
  - A legacy plaintext index is migrated when first opened: the FTS tables are dropped, URLs are encrypted, and the file is VACUUMed.
- **What remains plaintext:**
  - Index metadata needed for filtering and sorting: id, time, method, host, path, status, length, identity label, source, test type, the rewritten flag, and the body hash.
  - `_owner.json`, which holds the org id.
  - The in-memory FTS, while the process runs.
  - Capture files (`*.capture`) from the sandbox.
  - Data already shown in DB rows of other phases, such as finding metadata.

### Target-gate approval flow (T34)

- New agent tool `request_network_access(host, reason)`.
  - It files a row in `agent_scope_requests` and polls for up to `AGENT_SCOPE_REQUEST_WAIT_SECONDS`.
  - On approval it adds the host to the session scope.
  - On denial it returns the operator's note and the instruction "do not ask again for this host".
  - Asking again returns the existing row instead of spamming the queue.
  - The out-of-scope error text now points the agent at this tool.
- Operator queue:
  - `GET /agent/scope-requests`;
  - `POST /agent/scope-requests/{id}/decide` (analyst);
  - a "Network" tab, with a pending badge, in the run control panel.
- Approval rules:
  - Approval re-checks the host and its resolved addresses against the org's RoE `scope_out` exclusions. This happens even when RoE enforcement is off.
  - It also runs `check_target` when RoE is on.
  - It refuses non-public addresses unless `AGENT_SCOPE_REQUEST_ALLOW_PRIVATE` is set.
  - A refusal returns 403 and is audited as `agent.scope.approve_refused`. An RoE-excluded host can never be approved.
- DNS pinning: the addresses resolved at approval are stored. The transport refuses the request (`PinMismatch`) if the host later resolves outside the pin.
- Audit events: `agent.scope.requested`, `agent.scope.approved` and `agent.scope.denied`.
- Notification event `scope.request`, through P7 and gated by `notify_approvals`.

### Scanner identification (T46)

- Per org: User-Agent, plus an optional header name and value (for example, X-Pentest-ID).
- Applied only to approved in-scope origins:
  - assessment httpx and urllib;
  - the Playwright context (`user_agent` and `extra_http_headers`);
  - CLI tools through their own flags (`cli_args_with_identity`: nuclei, httpx, katana, ffuf, dalfox, sqlmap, nikto, wpscan, feroxbuster, gobuster, curl, whatweb, arjun, dirsearch). This can be switched off per org.
- The hard-coded agent UAs were replaced by `AGENT_DEFAULT_USER_AGENT` and the org value.
- A probe that deliberately sets its own UA keeps it. Only empty or library-default UAs are replaced.

### Noise status (T48)

- `GET /agent/sessions/{sid}/noise` returns the active egress profile and live per-host governor counters (`egress_governor.snapshot`), plus whether shaping and the upstream proxy are in use.
- The "Noise" tab in the run control panel shows this.

### Proxy pool (P49)

- Table `agent_upstream_proxies` (http or https; the password is encrypted).
- `POST /agent/proxies/{id}/check` fetches `AGENT_PROXY_HEALTH_URL` through the proxy and stores the latency and result.
- Settings choose one proxy for assessment egress and one for web-search egress. `AEGIS_ASSESSMENT_PROXY_URL` in the environment still takes precedence.

### Web search backends (P43)

- `services/agent/web_search.py` provides a `SearchBackend` interface with Tavily and Brave implementations.
- Org-scoped encrypted keys and a backend choice live in traffic settings. Environment keys (`TAVILY_API_KEY`, `BRAVE_SEARCH_API_KEY`) are the fallback.
- `POST /agent/web-search/test` runs a test search.
- The `web_search` tool uses the org's backend and proxy.

### CA download (T1 part)

- `GET /agent/network/ca-sources` and `GET /agent/network/ca.pem?source=assessment|sandbox` (admin).
- Only `CERTIFICATE` PEM blocks are returned, never a key.
- The sandbox egress relay serves its public CA at `GET /ca.pem` behind its bearer token.

### UI

- `/settings/traffic` (linked from Settings, in the LLM card) has these sections:
  - identification and retention;
  - rewrite rules, with a test;
  - signing hooks, with preview, versions and rollback;
  - upstream proxies, with a health check and selection;
  - web search, with a test;
  - CA downloads.
- Run control panel: Network (scope requests) and Noise tabs.
- Traffic panel: rewritten filter and badge, a "websocket" source, WebSocket and SSE tabs, and provenance in the detail view.

## API

All routes are under `{API_PREFIX}/agent`.

| Method and path | Role |
| --- | --- |
| GET `/traffic-rules` | viewer |
| POST, PUT, DELETE `/traffic-rules[/{id}]` | analyst |
| POST `/traffic-rules/test` | viewer |
| GET `/signing-hooks[/{id}]` | viewer |
| POST, PUT, DELETE `/signing-hooks[/{id}]`, POST `/{id}/rollback`, POST `/preview` | analyst |
| GET `/traffic-settings` | viewer |
| PUT `/traffic-settings` | admin |
| GET `/proxies` | viewer |
| POST, PUT, DELETE `/proxies[/{id}]`, POST `/{id}/check` | admin |
| POST `/web-search/test` | admin |
| GET `/scope-requests` | viewer |
| POST `/scope-requests/{id}/decide` | analyst |
| GET `/sessions/{sid}/noise` | viewer |
| GET `/network/ca-sources`, `/network/ca.pem` | admin |
| GET `/sessions/{sid}/traffic?rewritten=` | viewer (existing route, new filter) |

Every mutating call is audited with `platform_audit.record`.

## Flags (config.py)

| Flag | Default | Why |
| --- | --- | --- |
| `AGENT_TRAFFIC_SHAPING` | **on** | Additive: with no rules, hooks or identification set, traffic is unchanged except that the default identification UA replaces library-default UAs on in-scope requests. |
| `AGENT_EVIDENCE_ENCRYPT_AT_REST` | **on** | Affects storage only, and legacy plaintext is still read. |
| `AGENT_SCOPE_REQUEST_WAIT_SECONDS` | 240 | How long the tool waits for an operator. |
| `AGENT_SCOPE_REQUEST_ALLOW_PRIVATE` | off | Allows approval of non-public addresses (lab use). |
| `AGENT_WEB_SEARCH_ORG_BACKENDS` | **off** | Off: `web_search` is registered only when an environment key exists, as before. On: it is also registered for orgs with their own key. |
| `BRAVE_SEARCH_API_KEY` | none | Environment fallback key for Brave. |
| `AGENT_DEFAULT_USER_AGENT` | `Mozilla/5.0 (compatible; JudahSecurity-Prowl/1.0; authorized assessment)` | Replaces the hard-coded UAs. |
| `AGENT_PROXY_HEALTH_URL` | `https://www.google.com/generate_204` | Target for the proxy health check. |

The `request_network_access` tool is additive and always needs a person to act. It is in the specialists' always-allowed tools.

## Deliberately left out or partial

- **P49:** the LLM/search proxy setting is applied to web search only. It is not applied to the LLM provider clients, which are owned by P6. P49 therefore stays partial.
- urllib probe evidence carries no `rewritten_by`, although urllib requests are shaped. Provenance is recorded by `_http_exchange`, replay and the sandbox.
- **Sandbox egress:** only header rules and the identification header apply there. Body, query and response rules, and signing, are not applied in the sandbox.
- **DNS pinning** is a re-resolve-and-compare check before each request. It is not pinning at connect time, so a rebinding window between the check and the connect remains.
- **WebSocket recording** covers the Playwright browser only. There is no dedicated agent websocket tool; the `record_session` helper is ready for one.
- **The sandbox CA is ephemeral.** It is regenerated whenever the relay restarts.
- **Rotating `SECRET_KEY`** makes encrypted evidence unreadable. There is no re-key tool.
- SOCKS proxies are not supported, because `socksio` is not installed.
