# Parity phase P12 "sandbox hardening"

Rows: T37, T38, T39, T40, T41, T11, T12, T13, P22. Independent Python/TS
implementation; ARTEX (sandbox/, server/killswitch*, server/isolation*,
server/egress_denials.go, egress-guard/, traffic/socks5*, docs/SANDBOX.md,
docs/traffic-transparent.md, docs/MCP-CONTAINERS.md) was read for behavior only.

| Row | State | Notes |
|---|---|---|
| T40 Kill switch | DONE | `/stop` stops run + background tools + recon workers + sandbox jobs; org emergency stop (admin, audited, banner, blocks new runs) |
| T38 Egress denials surfaced | DONE | per-session ring, card on the agent page, compact note to the agent with retry of newly approved hosts |
| T41 Isolation self-test | DONE | startup + admin endpoint, CRITICAL log, admin health, optional refusal of sandbox tools |
| T11 SOCKS5 inbound | DONE | per-connection byte counts + redacted first bytes as evidence |
| T12 SOCKS5 UDP | DONE (flag) | UDP ASSOCIATE, scope-checked, every datagram logged (DNS qname/qtype) |
| T39 Host egress-guard overlay | DONE | export (json / nftables / iptables+ipset) + example compose overlay; nothing applied automatically |
| T37 Per-task sandbox containers | PARTIAL | docker backend (one worker per session) built and tested against a fake Engine API; not exercised against a live daemon here; Kubernetes backend not built |
| T13 Transparent proxy | PARTIAL | flag-gated REDIRECT + SO_ORIGINAL_DST capture implemented; needs NET_ADMIN + iptables build arg; not exercised in a live container; no DNS capture |
| P22 Task-scoped stdio MCP containers | PARTIAL | profiles, per-session container launch, stdio<->HTTP bridge, registry integration; needs the docker backend; containers get no network; tool list is not pre-cached |

## What shipped

### Kill switch (T40)

- `services/agent/kill_switch.py`. `stop_session(session_id)` = what
  `POST /agent/sessions/{id}/stop` does now: `run_control.request_stop`,
  `recon_workers.clear_session`, `tool_executions.cancel_session` (new: cancels the
  session's background executions, records stay readable as `cancelled`), and
  `sandbox_jobs.cancel(session_id, end_session=True)`. The route returns
  `{"stopped": {task_cancelled, recon_workers, tool_executions, sandbox_jobs}}`.
  The sync `_stop_agent_session` (WebSocket stop, chat bridge `/stop`) schedules the
  same cleanup on the running loop.
- In-flight sandbox jobs: every job now carries a random `job_id` and a
  `session_key` (`s-` + sha256 of the session id; the sandbox never sees the id).
  `services/agent/sandbox_jobs.py` keeps the awaiting task per job. Cancel =
  `POST {AGENT_PROBE_RUNNER_URL}/cancel` → probe-egress drops the jobs' proxy
  credentials at once (`revoke_jobs`: further requests get 407, SOCKS auth fails)
  and forwards to probe-runner `/cancel`, which SIGKILLs the jobs' process groups
  (a job cancelled before it starts is killed as it starts) and, with
  `end_session`, removes the session's worker and MCP containers (docker backend).
  The relay result is marked `cancelled`.
- Organization emergency stop: table `agent_emergency_stops` (one row per org:
  engaged, reason, engaged_by/at, cleared_by/at, last_effect). Engage stops every
  running session of the org in this process (`run_control` now records each run's
  org: `register_run(session_id, task, organization_id)`), every session with an
  in-flight sandbox job, and org-tagged jobs without a session; writes the effect;
  logs CRITICAL; audits `agent.emergency_stop.engage` / `.clear`.
- While engaged: the orchestrator's `invoke` and both resume paths return an error
  (`_emergency_stop_refusal`; REST maps it to **423**), `custom_probe._post_to_relay`
  refuses jobs (`error: emergency_stop`), and `run_control.is_stop_requested` returns
  true for runs of the org via a non-blocking cached check (5 s TTL, refreshed on a
  background thread), so runs in other processes (autonomy worker) stop at their next
  loop checkpoint.
- UI: red banner on every page (`components/sandbox/EmergencyStopBanner.tsx`, polled
  every 30 s); engage/clear on **Settings → Sandbox safety** (`/settings/sandbox`).

### Egress card (T38)

- `services/agent/egress_ledger.py`: in-memory, per session, bounded (200 denials,
  500 hosts, 512 sessions LRU). Fed by sandbox results (`egress` log, SOCKS `tcp`
  destinations, UDP destinations) in `custom_probe._post_to_relay`, and by in-process
  scope refusals in `assessment_scope.assert_url_in_scope` (source `scope_guard`). The
  effective allowlist is the session's scope (`assessment_scope.allowed_hosts`), noted
  on `register_scope`, on every scope check and on every sandbox job.
- `GET /agent/sessions/{id}/egress` (viewer, org-checked): allowlist, newest-first
  denials with `approved_now`, counts by host (allowed/denied/sources), in-flight
  sandbox jobs, and a preview of the next agent note.
- Agent note (`AGENT_EGRESS_DENIAL_NOTES`, default on, additive): one line, e.g.
  `Egress: now approved, retry what was refused: a.example.com | refused (out of
  scope, do not retry unless approved): x.test (host not in scope)`. Each refusal is
  noted once; a host covered by the allowlist after a refusal is named for retry once
  (again if refused again). Delivered in sandbox tool results (`egress_note`) and in
  the commander's planning context (`## EGRESS`). Specialists see it through their
  sandbox results only.
- UI: `components/agent/EgressCard.tsx` in the agent page's Control tab.

### Isolation self-test (T41)

- `services/agent/sandbox_selftest.py`. One sandbox job (a `python3 -I -c` program run
  through the normal relay as an unprivileged job uid, scope `isolation-selftest.invalid`)
  tries direct TCP and proxied HTTP to: the DB host/port (from `DATABASE_URL`), Redis
  (`REDIS_URL`), the backend API (`AGENT_SANDBOX_SELFTEST_BACKEND_URL`, default
  `http://backend:8000`), 169.254.169.254:80 and `AGENT_SANDBOX_SELFTEST_EXTRA_TARGETS`;
  looks for a fresh canary the backend puts in its own environment
  (`PROWL_ISOLATION_CANARY`) in the job env and `/proc/1/environ`; and reports secret
  variable names (DATABASE_URL, SECRET_KEY, runner/relay tokens, provider keys) it can
  see. Proxied 403/407/429/502 count as blocked. `passed` only when nothing was
  reachable and nothing leaked; `unavailable` when the runner could not be reached.
- Startup (`main.py`, isolated mode, `AGENT_SANDBOX_SELFTEST_ON_STARTUP`): 20 s after
  boot, retried twice a minute apart while unavailable. Failure → `logger.critical`.
- `GET /admin/sandbox/health` (admin): probe mode, flags, last result, runner status
  (probe-egress `/status` → runner `/backend`), in-flight jobs.
  `POST /admin/sandbox/selftest` (admin, audited `sandbox.selftest`).
- `AGENT_SANDBOX_REQUIRE_SELFTEST` (default off): refuse sandbox jobs
  (`sandbox_isolation_unverified`) while the latest result is `failed`.

### Per-session sandbox containers (T37)

- `probe_sandbox/container_backend.py`: Docker Engine API over the unix socket
  (`http.client`, no SDK/CLI). With `PROBE_SANDBOX_BACKEND=docker` probe-runner is a
  dispatcher: a job with a `session_key` goes to that session's worker container,
  created on first use: runner image in worker mode (`PROBE_WORKER_MODE=1`), user
  `65534:65534`, `CapDrop: ALL`, `no-new-privileges`, read-only rootfs, tmpfs `/tmp`
  (workspace), memory = swap limit, NanoCpus, PidsLimit, `Init`, no port bindings, no
  mounts, network = the internal probe network only (its single exit is probe-egress).
  Per-worker random token. Reaped on session stop (`end_session`), after
  `PROBE_WORKER_IDLE_SECONDS` idle, and orphans (label `prowl.owner`) at dispatcher
  start and every 30 s. `PROBE_MAX_WORKERS` caps concurrency. The shared runner stays
  the default.
- Overlay `docker-compose.sandbox-docker.yml` mounts the socket (opt-in) and names the
  probe network `prowl_probe_net`. The security trade-off is written at the top of the
  file: the socket is root-equivalent on the host.
- Not built: Kubernetes backend (would map to a Pod per session with the same
  securityContext and a NetworkPolicy allowing only probe-egress; the dispatcher would
  need a ServiceAccount limited to pods in one namespace). Workers share the probe
  network with each other and the dispatcher (they can reach each other's port 8000,
  which is token-protected); a network per session was not built.

### Egress-guard overlay (T39)

- `services/agent/egress_guard_export.py` + `GET /admin/sandbox/egress-guard?session_id=&format=json|nft|ipset&source_cidr=&mode=enforce|log&extra_hosts=`
  (admin, audited). Scope = one session's allowlist, or every live session of the org,
  plus extra hosts; resolved now; non-public addresses dropped unless
  `AGENT_EGRESS_GUARD_ALLOW_PRIVATE`; wildcard and unresolvable entries reported, not
  silently skipped. nftables: own `inet prowl_egress` table, `allow4/allow6` sets,
  forward-hook chain for the source CIDR, log prefix `PROWL-EGRESS-DENY `, drop (or
  accept in `log` mode). iptables: ipset swap + `PROWL_EGRESS` chain jumped from
  `DOCKER-USER`, idempotent.
- `deploy/egress-guard/docker-compose.egress-guard.yml`: example opt-in service
  (profile `egress-guard`, host network, NET_ADMIN only) that checks and applies an
  operator-reviewed `rules/prowl-egress.nft` and removes the table on stop. Source =
  probe-egress's address (the only sandbox component with a route out).
- Not built: a DNS-driven guard that adds addresses as in-scope names resolve.

### SOCKS5 (T11, T12)

- Each SOCKS CONNECT now records `{host, port, ip, bytes_up, bytes_down, duration_s,
  first_up, first_down}` (up to 200 per job, `tcp.streams`). First bytes:
  `PROBE_TCP_PREVIEW_BYTES` per direction (default 256, max 4096, 0 = counts only);
  printable text with Authorization/Cookie/API-key headers, bearer/basic tokens,
  `USER/PASS/AUTH` lines, `password=`-style pairs and 40+ char tokens masked; mostly
  binary data is reported as length + first 32 bytes hex.
- `PROBE_SOCKS_UDP=true` (default off): UDP ASSOCIATE. The relay binds a UDP socket per
  association, lives as long as the control connection, accepts datagrams only from the
  client's address, refuses fragments, scope-checks every destination (same host and
  address rules as TCP, same method-policy port rule), charges each sent datagram to the
  run's request ceiling, and only relays replies from peers it sent to. Each datagram is
  logged (`udp.log`, 500 per job; DNS qname/qtype/rcode decoded); per-destination
  counts in `udp.destinations`. Results carry `udp` to the backend and the egress ledger.

### Transparent proxy (T13), experimental

- `probe_sandbox/transparent.py` + runner wiring behind `PROBE_TRANSPARENT=1`. At
  start the runner installs nat `OUTPUT` rules (owner match on job uid ranges, except
  probe-egress and loopback) redirecting TCP to a local listener; the listener reads
  `SO_ORIGINAL_DST`, maps the connecting socket's uid (`/proc/net/tcp`) to its job
  (with the flag on every non-workspace job gets its own uid from 63000-63999), peeks a
  TLS SNI or HTTP Host so the scope check sees a name, and opens a SOCKS5 CONNECT to
  probe-egress with that job's credential (scope, ceiling, counts and stream evidence
  apply). Without NET_ADMIN or iptables it logs and stays off.
- Requirements and why it is off: the runner would hold `NET_ADMIN` for its lifetime
  (jobs still drop every capability with their uid), and the image needs
  `--build-arg PROBE_WITH_IPTABLES=1`. Name resolution inside the runner still has no
  route out, so tools that resolve names themselves fail before connecting; UDP is not
  captured. Unit-tested (SNI/Host sniffing, `/proc/net/tcp`, rules, SOCKS client, uid
  claims); not exercised in a live container.

### Task-scoped stdio MCP containers (P22)

- Table `mcp_container_profiles` (org, name, image, command, memory_mb, enabled,
  allowed_specialists). Admin API `/admin/sandbox/mcp-profiles` (CRUD, audited
  `sandbox.mcp_profile.*`), UI on `/settings/sandbox`.
- With `AGENT_MCP_CONTAINERS=true` (default off) the MCP registry
  (`services/mcp_registry.servers_for`) adds a `ctr-<name>` server per enabled profile
  for the current session, URL `{AGENT_PROBE_RUNNER_URL}/mcp/<session_key>/<name>`,
  relay token as header (never stored). The first `mcp_registry_call` starts the
  container (`/mcp/start` → runner `mcp_start`): profile image/command, user
  65534, `NetworkMode: none`, read-only rootfs, caps dropped, memory limit, stdin open.
  The runner attaches to its stdio (hijacked attach stream, demultiplexed) and
  `probe_sandbox/mcp_bridge.py` bridges MCP streamable HTTP (JSON) ↔ newline JSON-RPC,
  answering server pings itself. Containers are removed with the session.
- Limits: needs the docker backend; MCP containers have no network (no egress lane);
  tool lists are not pre-cached (the agent sees "tool list not cached" and any tool name
  is accepted); no idle reaping separate from the session.

## Flags

| Flag | Default | Why |
|---|---|---|
| `AGENT_SANDBOX_SELFTEST_ON_STARTUP` | true | Read-only check; only in isolated mode |
| `AGENT_SANDBOX_REQUIRE_SELFTEST` | **false** | Refusing tools on a failed check changes runs; opt in |
| `AGENT_SANDBOX_SELFTEST_BACKEND_URL` | `http://backend:8000` | Backend API the runner must not reach |
| `AGENT_SANDBOX_SELFTEST_EXTRA_TARGETS` | empty | More `host:port` pairs to check |
| `AGENT_EGRESS_DENIAL_NOTES` | true | Additive text in results/prompt |
| `AGENT_EGRESS_GUARD_ALLOW_PRIVATE` | false | Keep private addresses in exports (labs) |
| `AGENT_MCP_CONTAINERS` | **false** | New tool surface; needs the docker backend |
| `PROBE_SANDBOX_BACKEND` (runner) | `shared` | `docker` = per-session workers (overlay) |
| `PROBE_WORKER_*`, `PROBE_MAX_WORKERS`, `PROBE_DOCKER_NETWORK` (runner) | see overlay | Worker image/limits/reaping |
| `PROBE_SOCKS_UDP` (egress) | **false** | UDP lane widens egress; opt in |
| `PROBE_TCP_PREVIEW_BYTES` (egress) | 256 | 0 = counts only |
| `PROBE_TRANSPARENT` (runner) | **false** | Needs NET_ADMIN + iptables build arg |

The emergency stop and `/stop` cleanup have no flag: they only act when an operator asks.

## API

```
POST /agent/sessions/{id}/stop               (existing; now returns "stopped")
GET  /agent/sessions/{id}/egress             viewer
GET  /agent/emergency-stop                   viewer   (?organization_id for superusers)
POST /agent/emergency-stop {reason}          admin
POST /agent/emergency-stop/clear             admin
GET  /admin/sandbox/health                   admin
POST /admin/sandbox/selftest                 admin
GET  /admin/sandbox/egress-guard             admin    (json | nft | ipset)
GET/POST /admin/sandbox/mcp-profiles, PUT/DELETE /admin/sandbox/mcp-profiles/{id}   admin
probe-egress: POST /cancel, GET /status, POST /mcp/start, POST /mcp/{session_key}/{name}
probe-runner: POST /cancel, GET /backend, POST /mcp/start, POST /mcp/{session_key}/{name}
```

## Left out / known limits

- Cross-process stop: engaging the emergency stop cancels tasks, tool executions and
  sandbox jobs known to the API process at once; runs in the autonomy worker stop at
  their next loop checkpoint (≤ ~5 s cache), and their in-flight sandbox jobs finish
  (or time out) unless that process's stop path cancels them.
- The egress ledger is in memory: it is per process and does not survive a restart.
- Kubernetes backend, per-session networks, a DNS-driven egress guard, transparent DNS
  capture, MCP containers with network egress, and pre-cached MCP container tool lists
  are not built (see the sections above).

## Tests

`backend/tests/test_kill_switch.py`, `test_egress_ledger.py`, `test_sandbox_selftest.py`
(runs the real self-test program locally against an open and a closed port),
`test_sandbox_containers.py` (fake Docker Engine, runner cancel kills a real process,
runner HTTP dispatch, stdio bridge against a real process, attach demux, transparent
helpers), `test_probe_egress_socks.py` (live SOCKS CONNECT and UDP ASSOCIATE through
the real relay against local servers), `test_egress_guard_export.py` (export formats,
route, MCP profiles and registry rows).
