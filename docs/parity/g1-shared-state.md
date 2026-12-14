# Gap phase G1: shared control-plane state across processes

Problem: P1, P5, P6, P10 and P12 kept their control-plane state in the memory
of one process. The Helm chart (P15) runs several backend replicas plus
separate worker Deployments, and compose runs the autonomy worker next to the
API. An operator call could land in a process that does not hold the run, the
approval waiter or the browser.

## What shipped

### Coordination layer (`backend/app/services/coordination.py`)

The stack already ships Redis (compose `redis`, chart `redis.enabled`, and the
`redis` package in requirements), so the layer uses Redis. There is no Postgres
backend.

- **Backends.**
  - `MemoryBackend`: an in-process bus. As the process backend it is not
    distributed, so every helper reports "no remote owner" and every store
    takes its old local path unchanged.
  - `RedisBackend`: uses only SET (PX/NX), GET, DEL, HSET, HGETALL, HDEL,
    PEXPIRE, PUBLISH and SUBSCRIBE.
  - Every backend call is wrapped. A Redis failure logs (rate-limited) and
    returns the "nothing shared" result, so the process falls back to local
    state and the caller does not break.
- **Process identity and heartbeat.** The process id is
  `<host>:<pid>:<random>`. A heartbeat thread runs every quarter of
  `COORDINATION_OWNER_TTL_SECONDS` (default 20 s). Each beat:
  - writes the process into `prowl:coord:procs`;
  - renews the process's ownership keys;
  - publishes its read models.
- **Ownership registry.** `claim(kind, key)` / `release` / `owner` /
  `remote_owner` maintain `prowl:coord:own:<kind>:<key>` (the process id plus
  metadata).
  - The key carries a TTL. When the owner crashes, its keys expire after the
    TTL.
  - A key that another process has taken over (a resumed run) is not stolen
    back.
  - Kinds:
    - `run` is claimed by `run_control.register_run` and released by
      `unregister_run`. This covers both the API and the autonomy worker.
    - `browser` is claimed when the shared browser launches and released when
      it closes.
- **Command channel.** Each process subscribes to its own channel and to one
  broadcast channel, using JSON envelopes. The calls are:
  - `send` (fire and forget);
  - `request` / `arequest` (one reply, `COORDINATION_REQUEST_TIMEOUT_SECONDS`);
  - `broadcast`;
  - `broadcast_request` (collects replies from every other live process).

  Handlers are registered per operation with `@coordination.handler(op,
  is_async=...)`:
  - Async handlers run on the process's main loop (`coordination.start(loop)`
    in FastAPI startup and in `autonomy_worker.main`).
  - Sync handlers run on a small thread pool.
  - Remote `LookupError` / `ValueError` / `SharedBrowserError` come back with
    their type and HTTP status.
- **Relays.** `send_relay` / `add_relay` forward a stream to one process
  (used for the browser screencast).
- **Read models.** `@coordination.read_model(name, ttl, periodic)` registers a
  snapshot provider. Snapshots go into `prowl:coord:rm:<name>:<key>`, with one
  field per process (`{ts, data}`) and a TTL on the hash.
  - Dirty keys (`mark_dirty`) or periodic providers are flushed on each
    heartbeat.
  - Readers ignore entries older than the TTL.

### Per store

| Store | Result | How |
|---|---|---|
| Confirmation store (pending approvals, decisions, waiters) | **shared** | See below. |
| Run stop (`run_control.request_stop`) | **routed** | Sent to the run owner. The owner runs the full `kill_switch.stop_session` (task, recon workers, tool executions, sandbox jobs). |
| Commander steer queue (`queue_steer`), compact, load brief, price limit | **routed** | Fire-and-forget command to the run owner. |
| `has_running_task` | **shared** | True when this process runs the session or another live process owns it. The session-delete guard, batch stop, dreamer and run triggers now see runs in other processes. |
| Specialist registry (list, pending questions), per-specialist steer / kill / `ask_operator` answers | **routed** | Request/response to the run owner. LookupError (404) and ValueError (422) are kept. |
| Side questions | **routed** | `build_snapshot` reads the specialists and run state through the routed calls above. |
| Kill switch: session stop | **routed (broadcast)** | `stop_session` also runs in every other live process. Tool executions and sandbox jobs are cancelled wherever they live, and the counts are summed (`remote_processes`). |
| Emergency stop (`engage`) | **routed (broadcast)** | Every process stops its running sessions and in-flight sandbox jobs of the org at once and sets its halted cache. The effect reported is the sum. `clear` refreshes every cache. The 5 s cached DB check stays as the fallback. |
| Shared browser: lock, take-over, hand-back, navigate, input, state | **routed** | The REST routes proxy to the browser owner (`shared_browser.remote_*`). The lock, rate limits and audit stay in the owner. Hand-back answers held specialist questions there. |
| Shared browser: live stream | **routed (relay)** | See below. |
| Egress ledger (egress card) | **shared read model** | `egress` model, published when a session's ledger or in-flight jobs change. It includes the organization, the in-flight jobs and the agent-note preview. The route falls back to it when this process has no ledger for the session (org-checked). |
| Egress governor noise counters | **shared read model** | `noise` model, published every heartbeat (15 s TTL). The noise route uses it when this process has no governor for the session. |
| LLM breaker health | **shared read model + broadcast reset** | `llm_health` model (30 s TTL). `GET /llm/health` merges every process: a breaker is open if it is open anywhere, totals are summed, and the newest error is kept (`processes` count per row). `POST /llm/health/reset` is broadcast. Breakers still **trip** per process. A trip is not propagated, so model selection in one process is unchanged by another. |
| Interception session-controls cache | **documented only** | 5 s TTL, read from the DB, as P1 built it. |
| Backend log buffer (`/admin/logs`) | **documented only** | Each process has its own ring buffer. `LOG_VIEW_PERSIST=true` aggregates all processes in the DB. |
| Run WebSocket events (`_status_sinks`, specialist question toasts) | **documented only** | They go to the socket that started the run, which is in the run's process. Runs started by the autonomy worker have no live socket, as before. |

#### Confirmation store

- `create` mirrors each request as `conf:item:<token>` and into the
  `conf:pending` hash. Arguments go through `preview_tool_args`, the same
  redaction as the approval queue, so no cookies or storage state are stored.
- `list_pending` in any process hydrates the requests of other processes.
- `decide` claims `conf:decision:<token>` set-if-absent, so the first decision
  wins everywhere. It then records the decision (`agent_approval_decisions`,
  as in P1) and broadcasts `conf.decided`.
- The waiter in the run's process wakes on that message. It also polls the
  decision key every 2 s, in case the message was lost.
- A waiter timeout claims `expired`, so a late decision elsewhere is refused.
- Mirror writes run on one background thread, so the gate never waits on
  Redis on the event loop.
- Approvals decided on the spot (rule, turbo, autonomous) are not shared.

#### Shared browser live stream

When the owner is another process:

- The stream WebSocket opens a viewer on the owner (`browser.viewer_add`).
- The owner forwards that viewer's queue (the same 4 fps / 600 KB caps and
  3-slot drop-oldest queue) as relay messages to the requesting process only.
- Input and state requests go over the command channel.
- The relay pings every 10 s. The owner drops a relay with no ping for 30 s.

## Flags (`core/config.py`)

| Setting | Default | Notes |
|---|---|---|
| `COORDINATION_BACKEND` | `""` | `memory` \| `redis` \| `postgres`. Empty: `redis` when `REDIS_URL` is set, else `memory`. `postgres` is not implemented and falls back to `memory` with an error log. `redis` without `REDIS_URL` also falls back to `memory`. |
| `REDIS_URL` | `""` | Also read from the environment, as before. |
| `COORDINATION_OWNER_TTL_SECONDS` | 20 | Ownership expiry. Heartbeat every TTL/4. |
| `COORDINATION_REQUEST_TIMEOUT_SECONDS` | 5 | Routed operator calls. Stops wait 15 s for remote effect reports. |

This changes no agent decisions. With `memory` every code path is the old one.
With `redis`, operator actions reach the run that already exists. No gate,
breaker trip or tool behaviour changes.

Tests pin `COORDINATION_BACKEND=memory` in `conftest.py`.

## Deployment

- **docker-compose.yml**: the backend and the autonomy worker get
  `COORDINATION_BACKEND=${COORDINATION_BACKEND:-redis}`. Both already had
  `REDIS_URL`.
- **Helm**:
  - New `coordination.backend` value (empty by default).
  - `prowl.platformEnv` sets `COORDINATION_BACKEND` on the backend and every
    worker when `redis.enabled`, or when the value is set. It defaults to
    `redis`.
  - With an external Redis (`redis.enabled: false` + `REDIS_URL` in the
    Secret), the empty default still selects Redis.
  - `deploy/helm/test/check.sh` passes for all 4 profiles, and
    `test_helm_chart.py` passes.

## Tests

`backend/tests/test_coordination.py` (18 tests). Two `Coordinator` instances,
`proc-A` and `proc-B`, run their own listener and heartbeat threads over an
in-file fake Redis (fakeredis is not installed). The fake implements only the
commands used, including expiry and pub/sub. Module state stands for A's
memory, and `coordination.as_process(B)` routes calls the way process B
would, so every operator action crosses the fake pub/sub. Covered:

- Defaults:
  - memory mode is never remote;
  - backend selection: `REDIS_URL`, explicit value, the postgres fallback.
- Ownership:
  - the heartbeat keeps ownership past the TTL;
  - a crashed owner (no release) expires;
  - release;
  - another process's takeover is not stolen back;
  - a request to an unreachable process fails fast.
- Approvals:
  - a request created in A is listed in B (org-filtered);
  - **decided in B, it wakes the waiter in A** through pub/sub, faster than
    the poll interval;
  - a late decision in A is refused;
  - a lost message is caught by polling;
  - the first decision wins across processes;
  - a waiter timeout blocks a later approval;
  - on-the-spot approvals never touch Redis.
- Run control:
  - `has_running_task`, **steer** and compact from B reach A's run;
  - **stop from B** cancels A's task.
- Specialists:
  - list, steer (queued), unknown id → LookupError, oversize → ValueError;
  - pending question listed and **answered from B**;
  - **kill from B** cancels A's specialist task.
- Kill switch:
  - **emergency stop from B cancels a sandbox job in A** (relay `/cancel`
    with the job id) and sets A's halted cache;
  - `engage` sums the remote effect;
  - a broadcast session stop cancels A's job.
- Read models:
  - B reads A's egress snapshot;
  - B reads A's LLM breaker health and merges it with its own;
  - stale snapshots are ignored.
- Shared browser:
  - state (and the cross-tenant 404), take-over, the 423 for a second
    operator, and input reaching A's CDP, all from B;
  - **a screencast frame produced in A arrives in B's viewer queue through
    the relay**;
  - hand-back and viewer removal;
  - ownership is released on close.

Full suite: 3582 passed, 45 skipped. Ruff F821/F822/F823 is clean on
`services/agent`, and `--select F` is clean on the touched files (main.py's
pre-existing F401s are untouched).

## Left out

- **Postgres backend.** Not built, because Redis is part of every deployment
  profile. The value is accepted and falls back to memory with an error log.
- **Breaker trips are not shared.** Only health and reset are. Sharing trips
  would change which model a run in another process picks, which counts as
  agent behaviour.
- **Steers, load briefs and the price limit for a session with no run
  anywhere** still queue in the process that received them, as before. A run
  started later in another process does not see them. Durable constraints
  (P5 hints) already reach every process through the DB.
- **The run WebSocket stream itself is not relayed.** A client watching a run
  must be connected to the process that started it, as before. Runs in the
  autonomy worker have no live stream.
- **No admin endpoint for coordination status yet.** `coordination.status()`
  exists (backend, process id, live processes) for a later health view.
- **Not run against a live Redis or a multi-replica cluster here.** The Redis
  path is exercised through the fake client, which implements the same
  command subset.
