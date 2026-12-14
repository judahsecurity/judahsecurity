# Phase n5 "shells, target gate, WAF corroboration"

Rows: E64, T61, T62. Builds on P12 (sandbox), D4 (per-job uid reaper, egress
governor), P14a/P15 (worker containers) and SEC2 (tenant isolation). Written
independently; ARTEX was read for ideas only.

| Row | State | Notes |
|---|---|---|
| E64 Interactive PTY shells in the sandbox | DONE (flag, default off) | `shell_open/send/read/close/list` on a long-lived pty under a per-job uid, same egress proxy, every line through the interception gate |
| T61 Target-gate exemptions + posture | DONE | per-org exemption list with full history, refusal rules, posture endpoint, settings UI |
| T62 WAF-event corroboration | DONE | five labels, per-rule/action summary, Cloudflare/Akamai connectors or uploaded JSON, analyst endpoint, run panel, CSV |

## E64 interactive PTY shells

Files: `backend/probe_sandbox/pty_shell.py` (new, stdlib only),
`probe_sandbox/runner.py`, `probe_sandbox/egress.py`,
`probe_sandbox/container_backend.py`, `app/services/agent/sandbox_pty.py` (new),
`tools.py`, `prompts.py`, `fireteam_service.py`, `kill_switch.py`,
`session_purge.py`, `mutation_leases.py`, `constant_gate.py`, `rsi_guard.py`.

- Tools: `shell_open(name?)`, `shell_send(id, text, enter=true)`,
  `shell_read(id, wait_ms, max_bytes)`, `shell_close(id)`, `shell_list()`.
  Only offered when `AGENT_SANDBOX_PTY` and `AGENT_SANDBOX_SHELL` are on and the
  sandbox is in isolated mode. Fireteam members get them only when they are
  allowed `sandbox_shell`.
- Runner: `bash --noprofile --norc -i` on `os.openpty()` (40x160, `TERM=dumb`,
  no history file) in a temp workdir, as a uid claimed from the D4 per-job range,
  with the same proxy / proxychains / CA environment and `PROBE_JOB_TAG` as a
  `/run` job. The process is registered with the runner's job table, so
  `/cancel`, emergency stop and the uid reaper (`reap(uid|env_tag)`) kill it and
  every child, including `setsid`/`nohup` leftovers. In worker mode the
  runner forwards `/shell/<op>` to the session's docker / kube worker.
- Limits (runner env): `PROBE_PTY_MAX_PER_SESSION` 3, `PROBE_PTY_MAX_TOTAL` 16,
  `PROBE_PTY_BUFFER_BYTES` 256 KiB ring buffer (oldest output dropped, reported
  as `dropped_bytes`), `PROBE_PTY_IDLE_SECONDS` 600, `PROBE_PTY_MAX_LIFETIME_SECONDS`
  7200, `PROBE_PTY_MAX_SEND_BYTES` 8000, `PROBE_PTY_MAX_READ_BYTES` 64 KiB. A
  background reaper closes idle / expired shells. ANSI / OSC sequences and
  control characters are stripped from output. Backend cap
  `AGENT_SANDBOX_PTY_MAX_PER_SESSION` (3).
- Egress: `/shell/open` registers a proxy credential like `/run` (scope hosts,
  request cap `PTY_MAX_REQUESTS` 5000, pacing). Each send refreshes the scope
  hosts and the request cap; each response returns the traffic recorded since
  the last call, which the backend stores as evidence (`provenance.kind = "pty"`).
  Close or a missing shell revokes the credential.
- Gate: every `shell_send` line goes through `confirmation_service.gate` exactly
  as `sandbox_shell` with `{"command": text}` (via `sandbox_pty.gate_view`; the
  gate itself is unchanged). The line also passes the existing
  `shell_command_violations` check and the scope host check. `shell_open` is
  gated under its own name; `shell_read/close/list` do not send anything and are
  not gated. `shell_send` joins the mutation-lease, constant-gate and RSI write
  lists like `sandbox_shell`.
- Budget: a shell holds at most one `SANDBOX_JOB_REQUESTS` block from the run's
  request budget; sends top up when the block is used, the unused part is
  refunded at close.
- Ownership: shells are keyed by the session key (`s-` + sha256); another
  session (or org) sees a 404. Kill switch `stop_session`, session delete
  (`session_purge` registrant `sandbox_pty`) and `/cancel` close the session's
  shells.

Flag: `AGENT_SANDBOX_PTY` default **off** (agent-loop change).

## T61 target-gate exemptions and posture

Files: `app/models/agent_target_gate.py`, `app/services/agent/target_gate.py`,
`app/api/routes/agent_target_gate.py`, `assessment_scope.py`,
`frontend/src/components/settings/TargetGateCard.tsx` (Settings > Traffic).

- An exemption lets the agent reach a host the run's scope does not list, for
  one org. Each add / remove writes an `AgentTargetExemptionEvent` (who, when,
  why, resolved addresses) and a platform audit event; removed exemptions stay
  in the list as inactive.
- Refused: loopback, link-local, unspecified, multicast, reserved, cloud
  metadata (169.254.169.254, fd00:ec2::254, metadata.google.internal and other
  metadata names), `localhost` / `.localhost` / `.internal` / `.local`, CIDRs and
  paths, wildcards with more than one `*` or not at the start, wildcards on IPs
  or at / above a registrable domain (`*.com`, `*.co.uk`), hosts excluded by the
  org's RoE, and RFC1918 / ULA / CGNAT addresses (literal or by resolution)
  unless `allow_private` is set. A reason of at least 3 characters is required;
  at most 200 active exemptions per org.
- Applied in `assessment_scope.allowed_hosts`, only when the run already has a
  scope (an unscoped run is not widened). The hot path reads a 30 s per-org
  cache and never blocks the event loop.
- Posture counts unfinished runs (running, not ended, deadline not passed):
  ungated (approvals off, or autonomous auto-approve where the RoE does not
  require confirmation), opted out of RoE (RoE disabled or not requiring agent
  confirmation), turbo, plus stale runs and active exemptions, with samples.

API (prefix `/agent/target-gate`): `GET /exemptions` (viewer,
`include_removed`), `GET /exemptions/history` (admin), `POST /exemptions/validate`
(admin, dry run), `POST /exemptions` (admin, 201 / 422 with reasons; refusals
audited), `DELETE /exemptions/{id}?reason=` (admin), `GET /posture` (viewer).

Flag: `AGENT_TARGET_GATE_EXEMPTIONS` default **on** (additive: an empty list
changes nothing).

## T62 WAF-event corroboration

Files: `app/services/agent/waf_corroboration.py`, `app/api/routes/agent_waf.py`,
`docs/examples/prowl-waf-events.json`,
`frontend/src/components/agent/WafCorroborationCard.tsx` (run outcome panel).

- Requests come from the run's traffic store (or a HAR / list for the export
  endpoint). Events come from an upload in schema `prowl.waf_events.v1`
  (see the example file: `window`, `hosts`, `events[]` with time as ISO or epoch,
  host, method, path, query, client_ip, action, rule_id, rule, status), from
  Cloudflare (GraphQL `firewallEventsAdaptive` per zone of the run's hosts) or
  from Akamai (SIEM API, EdgeGrid auth, strongest action per record).
- Labels: `corroborated` (same host + path within the window and method and
  egress IP match), `candidate` (host + path in the window, method or IP not
  confirmed), `outside_window`, `unmatched` (covered host and time, no event),
  `unresolved` (no time / host, or host / time not covered by the WAF data).
  Each event backs at most one request (nearest in time).
- Summary: label counts, detection coverage, per action and per rule counts,
  events from the egress IPs that match no recorded request.
- Default egress IPs: `ASM_SCANNER_EGRESS_IPS` plus the Cloudflare scanner IPs.

API: `GET /agent/waf-corroboration/sources` (viewer),
`POST /agent/sessions/{id}/waf-corroboration` (analyst; `?format=csv`),
`POST /agent/waf-corroboration` (analyst; requests supplied). Audited as
`agent.waf_corroboration.run`. CSV cells are formula-neutralised.

No flag: analyst-triggered, read-only.

## Left out

- tmux: a plain pty is used instead (no server daemon to reap, stream
  semantics fit the tools). No window resize or attach from the UI.
- Docker / kube worker forwarding of `/shell/<op>`
  (`SessionContainers.forward`) is not tested against a live worker; tests
  cover the local runner path.
- Exemptions widen the in-process scope gate only; the sandbox scope host list
  (`_probe_scope_hosts`) does not include them.
- The exemption cache can miss on the first call from the event loop (it then
  refreshes in the background); a new exemption takes up to 30 s in other
  processes.
- No public-suffix-list dependency; a built-in list of multi-label suffixes.
- Cloudflare / Akamai connectors are tested with mocked transports only.

## Tests

`backend/tests/test_n5_pty_shells.py` (13), `test_n5_target_gate.py` (40),
`test_n5_waf_corroboration.py` (12).
