# Depth phase d4 "traffic and sandbox depth"

Rows: T40, P49/E54, T2, T15, T9, P28, P42, T42. Builds on P2, P11, P12, P14a,
P15, G1 and G2. Independent implementation; the ARTEX tree was not consulted
for this phase.

| Row | State | Notes |
|---|---|---|
| T40 Kill switch: kill everything of the job | DONE | per-job uid in the probe runner; reaper scans /proc and SIGKILLs as that uid in a bounded loop; env-tag reap in worker mode (docker / kube workers) |
| P49/E54 Egress governor | DONE (one flag) | per-host buckets shared by every run of an org; runtime org profile (settings UI + API, audited); sandbox traffic paced in probe-egress; bot checkpoint detection + slow-down; cross-process slots behind `AGENT_EGRESS_DISTRIBUTED_PACING` |
| T2 Traffic deletion | DONE | session delete (host or all), org purge by host (admin), finding-bound evidence kept unless a superuser forces it; all audited |
| T15 Retention run-now + full bodies | DONE | `POST /agent/traffic/retention/run`; full response bodies stored sealed up to a cap and streamed by a tenant-checked blob endpoint |
| T9 Rewrite rule depth | DONE | header / body matchers, set_method / rewrite_path / set_status, per-exchange trace, hit counts + last error, sensitive values encrypted with HMAC fingerprints |
| P28 Workspace hard links | DONE | nlink>1 refused on list / read / download / upload / delete in both workspaces |
| P42 Ghidra async | DONE | `ghidra_analyze` returns at once; `ghidra_job_status`, `ghidra_jobs` (org-scoped via the sec1 ownership table) |
| T42 Shared browser agent lease | DONE | one agent drives the shared browser per session within an idle window; others get a clear refusal; read-only actions allowed |

## What shipped

### Kill switch reaps every process of the job (T40)

`backend/probe_sandbox/runner.py`

- Each job without a workspace runs as its own uid from 63000-63999 (the range
  transparent capture already used), chosen at random and skipping uids that
  still have processes (`_uids_in_use`). Workspace jobs keep the workspace uid.
  `PROBE_PER_JOB_UID=0` goes back to the shared `nobody` uid.
- `reap(uid, env_tag)` scans `/proc` (real / effective / saved uid, zombies
  skipped), kills, and repeats up to `PROBE_REAP_ROUNDS` (default 25) rounds,
  so a process that forks while being killed is caught. With a dedicated uid it
  forks, drops to that uid and calls `kill(-1, SIGKILL)` (refuses uid 0 and its
  own uid), which also catches processes that `setsid`, double-fork or `nohup`.
- In worker mode (the per-session docker worker and kube pods run the same
  runner) jobs share a uid, so the reaper matches the exact `PROBE_JOB_TAG=<random>`
  entry in `/proc/<pid>/environ` instead.
- When: on cancel and timeout (killpg, then reap), and 0.5 s after the main
  process of a finished job exits (leftover daemons). The result carries
  `reaped_processes`. This also fixes a hang: a timed-out job whose `setsid`
  child held stdout made the second `communicate()` wait forever.

### Egress governor (P49/E54)

`services/agent/egress_governor.py`, `bot_checkpoint.py`, `probe_sandbox/egress.py`

- Per-host token buckets, concurrency and cool-downs are now held in a table
  per (org, profile): every run and session of an org paces the same host
  together. `AGENT_EGRESS_PACE_SCOPE=run` restores the per-run tables. This is
  on by default because it only changes anything when a pacing profile is
  active (the default profile is `passthrough`), and then sharing is the point.
- Org profile at runtime: `AgentTrafficSettings.egress_profile` (null = the
  `AGENT_EGRESS_PROFILE` default). `PUT /agent/traffic-settings`
  `{"egress_profile": "quiet"}` validates the name, audits
  `agent.egress_profile.change` with from/to, and takes effect in this process
  at once (others within the 10 s cache). The lookup is cached and refreshed on
  a background thread when called from the event loop. Settings UI: "Egress
  pacing and stored traffic" card on Settings > Traffic.
- Cross-process (G1): with `AGENT_EGRESS_DISTRIBUTED_PACING=1` and a
  distributed coordination backend, each request claims a time slot
  (`SET NX` on `prowl:coord:egress:slot:<key>:<n>`, 64 slots look-ahead) and a
  cool-down from 429/503/checkpoints is published to all processes. A store
  error falls back to local pacing. Default off.
- Sandbox traffic: `custom_probe` sends `pace` (profile numbers + an opaque
  16-hex org key) with each job; probe-egress keeps per (org key, host) buckets
  for HTTP proxy requests and SOCKS connects to web ports (80, 443, 8000, 8008,
  8080, 8443, 8888). A request that would wait longer than `PROBE_PACE_MAX_WAIT`
  (30 s) is refused with 429 "egress pacing". The result has
  `paced_wait_seconds` and `bot_checkpoints`.
- Bot checkpoints: Cloudflare, Akamai, PerimeterX, DataDome and Imperva
  challenge pages are recognised from status + headers + body markers (a 200
  page only on a strong marker; sensor scripts on normal pages are ignored).
  On detection the host cools down (`AGENT_EGRESS_CHECKPOINT_COOLDOWN_SECONDS`,
  30 s) and its rate is halved for 10 x that; the agent sees
  `bot_checkpoint` with a note not to retry or bypass it, in `http_request`
  results, the governed transports (`response.extensions["bot_checkpoint"]`),
  the probe result and the traffic detail. `AGENT_EGRESS_CHECKPOINT_BACKOFF=0`
  keeps the signal without the slow-down. The governor snapshot shows per-host
  `checkpoints`, `last_checkpoint` and `slowed_seconds`.
- probe-egress carries a copy of the marker table (it is stdlib-only); a test
  asserts both tables are identical.

### Traffic deletion, retention, full bodies (T2, T15)

`api/routes/agent_traffic.py`, `traffic_workbench.py`, `evidence_store.py`, `traffic_index.py`

| Method | Path | Auth | Notes |
|---|---|---|---|
| DELETE | `/agent/sessions/{id}/traffic?host=&force=` | analyst | all or one host; bound evidence kept and listed; `force` superuser only; audit `agent.traffic.delete` |
| DELETE | `/agent/traffic?host=&force=` | admin | every session of the org, incl. namespaces only on disk; audit `agent.traffic.purge_host` |
| POST | `/agent/traffic/retention/run` | admin | prunes the org's expired unbound evidence now; superuser without org: all; audit `agent.traffic.retention_run` |
| GET | `/agent/sessions/{id}/traffic/{eid}/body` | viewer | streams the stored full body as an attachment (`nosniff`, `X-Prowl-Content-Type`, `X-Prowl-Body-Sha256`); the stream stops if a chunk fails its check |

- Deletion removes the record, its persisted file, its body blob and its index
  rows (FTS rows via the contentless `delete` command).
- Full bodies: a response larger than the inline 1 MiB preview is stored next
  to the record (`<eid>.body`: header line + length-prefixed chunks, each
  sealed with the per-org evidence key when evidence encryption is on), up to
  `AGENT_TRAFFIC_FULL_BODY_MAX_BYTES` (16 MiB) or the org's
  `full_body_max_bytes` (0 = off, ceiling 64 MiB). Text bodies are stored
  redacted, like the record.
- UI: Traffic panel "Delete host" / "Delete all", "Full response body"
  download, bot checkpoint note and rewrite trace in the exchange dialog;
  Settings > Traffic: run retention now, purge a host.

### Rewrite rules (T9)

`rewrite_rules.py`, `traffic_shaping.py`, `traffic_shaping_store.py`, `TrafficRulesCards.tsx`

- Matchers `headers` (up to 5 `{name, regex?}`, a bare name = present) and
  `body_regex` (the rule then needs the body; sandbox rules exclude these).
- Actions `set_method` (request: only to GET / HEAD / OPTIONS, or unchanged),
  `rewrite_path` (request; GET / HEAD / OPTIONS only; result must be an
  absolute path and stay in the session's scope), `set_status` (response).
- Per-exchange `rewrite_trace`: `{rule, phase, part, before_sha256,
  after_sha256, sensitive?}`; in the traffic detail, provenance and the rule
  test endpoint.
- Per-rule `hit_count`, `last_hit_at`, `last_error`, `last_error_at`: counted
  in memory, flushed to the row every 30 s (`start_stats_flusher` at startup),
  merged with pending counts in the API.
- `"sensitive": true` on set_header / set_query_param / replace_body: the
  value is stored encrypted (`secrets_encrypted`, secret_box), the API shows a
  mask and `value_fingerprint` (HMAC-SHA256 keyed from the key ring), the trace
  shows `hmac:<fingerprint>`; saving the mask keeps the stored value.

### Workspace hard links (P28)

`session_workspace.py` and `workspace.py` refuse files with `st_nlink > 1`
on read, download, attachment, overwrite and delete (checked on the opened
fd, `O_NOFOLLOW`) and leave them out of listings. Writes no longer truncate
before the check.

### Ghidra async (P42)

`ghidra_analyze` uploads and returns the job id at once (`wait_seconds`
optional, default 0). `ghidra_job_status(job_id)` polls one job (ownership
checked); `ghidra_jobs(session_only, limit, refresh)` lists the org's jobs
from `agent_ghidra_jobs` (new columns `file_name`, `status`, `updated_at`),
refreshing up to 10 unfinished ones.

### Shared browser agent lease (T42)

Within a session, the agent (specialist instance or commander) whose
navigating call ran last holds the shared browser until it has been idle for
`AGENT_SHARED_BROWSER_AGENT_LEASE_SECONDS` (90; 0 = off) or its specialist
finished / was stopped. Another agent's navigating call is refused at once
(without queueing) with `error: shared_browser_agent_lease`, the holder and
`retryable_after_seconds`; read-only actions still run. `state()` shows
`agent_lease`.

## Flags

| Setting / env | Default | Effect |
|---|---|---|
| `PROBE_PER_JOB_UID` (runner env) | 1 | per-job uid for jobs without a workspace |
| `PROBE_REAP_ROUNDS` (runner env) | 25 | max kill rounds of the reaper |
| `PROBE_PACE_MAX_WAIT` (egress env) | 30 | longest pacing wait before a 429 |
| `AGENT_EGRESS_PACE_SCOPE` | `org` | `run` = previous per-run buckets |
| `AGENT_EGRESS_DISTRIBUTED_PACING` | off | cross-process slots via G1 coordination |
| `AGENT_EGRESS_CHECKPOINT_BACKOFF` | on | slow down a host after a bot checkpoint |
| `AGENT_EGRESS_CHECKPOINT_COOLDOWN_SECONDS` | 30 | cool-down after a checkpoint |
| `AGENT_TRAFFIC_FULL_BODY_MAX_BYTES` | 16 MiB | full body storage cap (org override, 64 MiB ceiling) |
| `AGENT_SHARED_BROWSER_AGENT_LEASE_SECONDS` | 90 | agent lease idle window (0 = off) |

New columns (main.py `ADD COLUMN IF NOT EXISTS`): `agent_traffic_settings.egress_profile`,
`.full_body_max_bytes`; `agent_rewrite_rules.secrets_encrypted`, `.hit_count`,
`.last_hit_at`, `.last_error`, `.last_error_at`; `agent_ghidra_jobs.file_name`,
`.status`, `.updated_at`.

## Left out / limits

- Worker-mode reaping matches an environment tag; a job that rewrites its own
  environment (`exec env -i`) escapes it there. The workspace uid is shared by
  a task's jobs and is reaped on cancel / timeout only, not after a normal exit.
- The kill switch reaps inside the runner / worker; it does not delete docker
  or kube worker containers beyond what P12/P15 already did on `end_session`.
- Distributed pacing enforces the average rate (slot spacing), not burst or
  concurrency, across processes; concurrency stays per process.
- Sandbox pacing covers HTTP proxy requests and SOCKS connects to web ports;
  other ports are not paced. The sandbox does not see the backend's
  cross-process slots.
- Body blobs are not resealed by the G2 rekey tool (they open with previous
  keys); binary bodies are stored unredacted.
- Bot checkpoint detection is marker based; a vendor that changes its page
  is missed until the table is updated.
