# Parity batch F7: traffic depth and per-run assets

Rows updated: **T11, T14, E17**. New rows: **T69** (organization-wide traffic
list) and **P70** (workspace file write). ARTEX was read for behaviour only.
No code, prompts, text or wordlists were copied.

## Flags

| Setting | Default | Effect |
|---|---|---|
| `AGENT_SANDBOX_WEBSOCKET` | `True` | The agent asks the egress relay to tunnel WebSocket upgrades from sandbox jobs and shells. Off: upgrades are refused and recorded as normal exchanges |
| `AGENT_TCP_CAPTURE_MAX_BYTES` | `262144` | The most an organization may set for raw TCP capture per stream and direction. Capture stays **off** until an organization sets `tcp_capture_bytes` in its traffic settings |
| `AGENT_WORKSPACE_WRITE_MAX_BYTES` | `1048576` | Largest text file one workspace write may store (operator API and agent tool) |
| `AGENT_RUN_ASSET_SET` | `True` | Keep the per-run asset set and widen the run's coverage frontier with it. Additive: the frontier only gains run-only hosts and loses operator-detached ones |

Relay (probe-egress container) settings:

| Variable | Default | Effect |
|---|---|---|
| `PROBE_WEBSOCKET` | `true` | Relay-side switch for WebSocket tunnelling |
| `PROBE_WS_IDLE_SECONDS` | `60` | A tunnel closes after this long with no frame either way |
| `PROBE_WS_MAX_SECONDS` | `300` | Hard limit on one tunnel's lifetime (it also ends when the job ends or is revoked) |
| `PROBE_TCP_CAPTURE_MAX` | `1 MiB` (max 4 MiB) | Relay ceiling for raw TCP capture per stream and direction; a job's total capture is capped at 16 MiB |

Fixed relay caps: 20 WebSockets per job, 500 recorded frames per WebSocket,
4 KiB recorded per frame payload, 256 KiB recorded per WebSocket.

## 1. T14: sandbox WebSockets through the egress relay

The relay already handled plain proxy requests and CONNECT with TLS
interception. It now recognises a WebSocket upgrade (on both paths) and, when
the job allows it, relays the handshake and then tunnels frames both ways.

- The same checks as any request apply first: scope, the never-list (every
  resolved address), the request ceiling and pacing. An upgrade under a
  method policy without writes is refused with 403, since frames can carry
  writes.
- Extension negotiation is stripped from the request, so the upstream never
  compresses frames.
- An incremental frame parser records each frame (direction, opcode, length,
  a capped payload preview, unmasked) with redaction of credential-shaped text.
  Close, idle, the maximum lifetime, job end and revocation all end the tunnel.
- A non-101 answer is relayed and recorded as an ordinary exchange.
- On the backend (`sandbox_streams.record_websocket`), each closed tunnel
  becomes an `http_exchange` with source `websocket`, status 101, and a
  `websocket` block (frames and stats, origin `sandbox`). Shell jobs record them
  the same way. The traffic panel's WebSocket view shows the sandbox stats.

## 2. T11: raw TCP capture

SOCKS streams already had byte counts and capped first bytes. With
`tcp_capture_bytes` set for the organization, the relay keeps up to that many
bytes per direction of each stream, within the job budget.

- Each stream becomes a traffic row: method `TCP`, URL `tcp://host:port`,
  source `socks_tcp`, with a `tcp` block (bytes, truncation, timing).
- Captured bytes are stored as a sealed evidence blob
  (`application/x-prowl-tcp-capture`). They are encrypted at rest like other
  bodies and pruned with retention.
- `GET /agent/sessions/{id}/traffic/{evidence_id}/tcp-capture?direction=up|down`
  (viewer) returns a text or hex preview. `&download=1` returns the raw bytes.
- The traffic panel has a TCP tab, a `TCP` method filter and a `socks_tcp`
  source filter. The org traffic settings page has the capture field (KB).
- HAR export skips TCP rows.

## 3. T69: organization-wide traffic list

`GET /agent/traffic` (analyst) merges the traffic index of the organization's
sessions, newest first. It takes the same filters as the session list (host,
method, status or class, path, source or tool, identity, time range, full
text), plus `session_id`. It reads only the caller's
organization. Each row carries `session_id` and `session_title`. The new page
is at `/agent/traffic` (sidebar: Traffic). Rows link to their run.

## 4. P70: workspace file write

- `PUT /agent/sessions/{id}/workspace/file` takes
  `{path, content, overwrite, expected_sha256}`. It needs an analyst and writes
  to `uploads/` or `artifacts/` only.
  - Errors: 413 over the cap; 409 if the file exists without `overwrite`, or if
    its hash differs from `expected_sha256`; 400 for a bad path, a section that
    is not writable, or NUL bytes.
  - Every write is audited, refused ones too (`agent.workspace.write`).
- The agent's `workspace_write_file` uses the same writer. It may write to
  `artifacts/` only, and its writes are audited with actor `agent`.
- The writer walks each path component with no-follow directory descriptors and
  creates new files exclusively. It opens existing files without truncation,
  checks that they are the same file it looked at, refuses hard-linked files,
  and only then truncates and writes.
- The workspace panel has New file and Edit for writable sections.

## 5. E17: per-run asset set

The `agent_run_assets` table holds one row per (organization, session, host),
apart from the inventory. Each row has a `source`: `scope`, `agent_added`,
`touched` or `operator`. A stronger source replaces a weaker one. Rows also
store the matching inventory asset id, the exchange count, a summary, and
first and last seen times.

How the set is filled:
- Scope hosts and traffic hosts are synced whenever the frontier is computed in
  a run (`list_untested_assets`, the planner block) or the API lists the set.
- `add_asset` notes the host as `agent_added`, whether it was new or already in
  the inventory.
- An analyst can attach or detach a host. A detached host stays out until it
  is attached again; a later sync does not bring it back.

Inside a run, the frontier lists run-set hosts the inventory does not cover
(`asset_id` null; they cannot be waived, only detached). It also drops detached
hosts. `GET /frontier` applies the stored set the same way.

API (session routes, tenant-checked):
- `GET /agent/sessions/{id}/run-assets?include_detached=` (viewer).
- `POST /agent/sessions/{id}/run-assets` with `{value | asset_id, summary}`
  (analyst, audited `agent.run_asset_attached`).
- `DELETE /agent/sessions/{id}/run-assets/{run_asset_id}` (analyst, audited
  `agent.run_asset_detached`).

All of these refuse other organizations' rows and assets. UI: a Run assets tab
in the engine memory panel. Coverage rows show where a host came from.

## Left out

- The relay starts tunnelling after it has read the 101. Bytes a client sends
  before the 101 arrives are not relayed.
- No permessage-deflate: compression is never offered upstream, so frames are
  plain. Recorded payload previews are capped and redacted. Binary frames are
  shown as hex.
- TCP capture blobs hold raw, unredacted bytes. They are encrypted at rest,
  pruned with retention, off unless the organization sets a size, and visible
  to viewers of the session.
- The organization list covers the 300 most recent sessions and a 5000-row
  window. Its detail view is a simple summary with a link to the run; the
  full workbench (replay, diff, HAR) stays in the session's traffic panel.
- Operators cannot write `sandbox/` or `scripts/`. There is no mkdir, rename or
  binary upload through the write API (uploads remain the way to add binary
  files).
- The run asset set has no per-host test history of its own. Tested and
  untested still come from traffic, graph anchors and hypotheses. The bare scope
  root appears as a run-only entry when it is not in the inventory. The set is
  capped at 1000 hosts per run.
