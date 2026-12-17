# n2: sandbox hardening (DNS pinning, per-session networks, host mappings, Landlock)

Rows P77 and P78, plus two gaps left open by m3 (`m3-scope-gaps.md`, "Left
out") and s2 (`s2-sandbox-control.md`, "Left out"). ARTEX was used only as a
source of ideas (task extra hosts `310b9cd8`, Landlock `3dcf05dc`,
`e800bf40`, `4d1ce66b`). All code and text here are independent.

Every new check fails closed: when something cannot be verified (a stub that
is not serving, a network that is not internal, a scope that cannot be read,
a Landlock policy that cannot be built in `required` mode), the job, worker
or mapping is refused.

No Docker daemon was available while building this. Unit tests cover the
logic, and the Landlock tests use the real syscalls of this kernel (ABI 7).
See "Not verified live" at the end.

## 1. DNS pinning for tools that resolve names themselves

### Sandbox CLI scanners (`probe_sandbox/dns_pin.py`, `egress.py`, `runner.py`)

CLI scanners in the sandbox (nmap, nuclei, httpx, dnsx, Go and Rust tools)
ask `/etc/resolv.conf` before they connect. On the internal probe network,
Docker's resolver either cannot answer, or it forwards names to the host's
resolvers, which the scope never sees. With `PROBE_DNS_PIN=1` (overlay
`docker-compose.sandbox-dns-pin.yml`):

1. **Where queries go.** `resolv-pinned.conf` (`nameserver 127.0.0.1`) is
   bind-mounted over `/etc/resolv.conf`. For workers, the host path is given
   in `PROBE_WORKER_RESOLV_CONF`. The runner, or each worker, serves a stub
   on 127.0.0.1:53, over UDP and TCP.
2. **Which job asked.** The stub maps each query to the job that sent it, by
   the socket's uid (from `/proc/net`).
   - On the shared runner, each job has its own uid. If two running jobs
     share a uid, the query is refused.
   - A per-session worker runs every job as the same uid and serves only one
     session, so the stub uses the most recent running job.
3. **Answering.** The query goes through that job's SOCKS UDP lane to
   probe-egress's resolver (`PROBE_DNS_RESOLVER=true`). The resolver answers
   only for names in the job's scope (or a host mapping, item 3). Every
   answer passes the never-list, and private addresses are never answered.
   Each address handed out is **pinned** to its name, per session or, for a
   job without a session, per job, for `PROBE_DNS_PIN_TTL` (600 s, at least
   the 30 s DNS TTL).
4. **Infrastructure names.** Only the names in `PROBE_DNS_PASSTHROUGH`
   (default: the egress host) go to Docker's resolver (`PROBE_DNS_UPSTREAM`,
   127.0.0.11:53). Everything else answers REFUSED or SERVFAIL. Nothing else
   is ever forwarded.

**Connection admission (`egress.admit_destination`).** SOCKS CONNECT, HTTP
CONNECT, absolute-URI proxying and SOCKS UDP all use one function:

- **A bare address** that is not an exact scope entry is admitted only when
  the job's resolver pinned it. It is then treated as the pinned name:
  - the name is checked again against the connecting job's scope (a pin made
    by another job of the session does not widen this job's scope);
  - the address passes the address policy again;
  - the connection goes to exactly that address.

  An HTTPS CONNECT to a pinned address is intercepted under the name: the
  certificate, upstream SNI and verification, and the recorded URL all use
  it.
- **A name that has live pins** connects to the pinned addresses, not to a
  fresh lookup. The job and the relay therefore agree on the destination,
  even when DNS changes in between (rebinding). This also closes the gap
  where transparent capture re-resolved a name the job had already resolved.
- **Anything else** behaves as before: in-scope names are resolved and
  checked, and bare addresses need an exact scope entry.

**Refusals.** While `PROBE_DNS_PIN` is on, the runner refuses jobs and PTY
shells in these cases:

- the stub is not serving;
- `/etc/resolv.conf` does not name the stub;
- the job has no SOCKS credential to resolve through.

A worker created with pinning on but without `PROBE_WORKER_RESOLV_CONF`
fails before any network or container is made. A session's pins are
dropped on `/cancel`.

### Backend browser screenshots (`playwright_screenshot.py`)

`capture_screenshots_playwright(..., scope=...)` handles each URL as
follows:

1. It resolves the host once.
2. It judges every address with the m3 scope validator (never-list,
   loopback, private addresses only where the organization's scope covers
   them).
3. It launches Chromium with
   `--host-resolver-rules=MAP <host> <checked address>, MAP * ~NOTFOUND`.

The page, its subresources and its redirects therefore cannot reach a name
or address the check did not see. A URL whose host fails the check is not
visited and is recorded as failed. The scope is passed by
`_capture_screenshots_async` (API, worker, external discovery) and by
`POST /screenshots/capture/asset/{id}`.

EyeWitness resolves names itself, so on those two paths it is no longer
used as a fallback while pinning is on. The paths then report an error, or
answer HTTP 503, saying Playwright is needed.

## 2. Per-session Docker networks (`container_backend.py`)

With the docker backend, each agent session's worker gets its own network,
`prowl-sbx-<sha256(owner, session)[:24]>`:

- **Properties.** The network is internal, labelled, not attachable and has
  no IPv6.
- **Creation.** The network is created on the session's first job. s2's
  internal check (`network_refusal`) runs on it before anything joins.
- **Who joins.** probe-egress joins under its alias (`probe-egress`), as
  the single exit, and so does the dispatcher (to reach the worker's API).
  The worker joins this network only. A worker found on any other network
  is removed and refused. Workers of different sessions share no network.
- **Removal.** The network is removed when the session ends (hubs
  disconnected first). The reaper removes networks idle with their worker,
  orphans from a previous dispatcher, and networks whose delete failed
  earlier.
- **Finding probe-egress.** It is found by its alias on the probe network,
  and exactly one match is required, or set `PROBE_EGRESS_CONTAINER`. The
  dispatcher is found by its hostname, or `PROBE_DISPATCHER_CONTAINER`.
- **Fails closed.** A failed create, inspect, connect or worker start
  removes what was made, and no worker starts.

**Default ON (`PROBE_SESSION_NETWORKS=1`).** The reaper cleans the networks,
and tests cover create, attach, isolation, end, reap, retry and every
fail-closed path. `PROBE_SESSION_NETWORKS=0` restores the shared probe
network. The Kubernetes backend is unchanged: it uses NetworkPolicies.

## 3. P77: operator host mappings

An admin maps a host to one or more addresses, for example a staging
virtual host. The mapping applies to the whole organization or to one agent
session (`session_id`).

**Model.** `sandbox_host_mappings` (`app/models/sandbox_host_mapping.py`).

**Rules** (`services/agent/sandbox_host_mappings.py`), checked on save and
again for every job:

- the host is a name, not an address, metadata or local name;
- the host is in the organization's scope (inventory exclusions apply);
- there are 1 to 8 addresses;
- every address passes the never-list (metadata, loopback, link-local,
  multicast, unspecified, and their IPv6 embeddings);
- a private or reserved address is accepted only where the organization's
  scope covers that address itself;
- there is no duplicate per organization and session;
- there are at most 200 mappings per organization.

**API** (`/api/v1/agent/sandbox/host-mappings`). Any viewer can list.
Writes are admin-only:

- `GET` lists the mappings;
- `POST /validate` dry-runs the checks;
- `POST`, `PUT /{id}` and `DELETE /{id}` create, change and remove a
  mapping.

Changes are audited as `agent.sandbox_host_mapping.create`, `.update` (with
a field diff) and `.delete`. Refusals are audited as `.refused` with
`outcome=denied`. Other organizations get a 404. `frontend/src/lib/api.ts`
has typed client methods.

**Per job.** `custom_probe` and `sandbox_pty` send `host_map` for mappings
whose host the job's run scope covers. A session mapping overrides the
organization's mapping for the same host. A mapping that no longer passes
is dropped, and the result reports it in `host_map_dropped`. When mappings
exist but the scope cannot be read, the job is refused
(`host_mappings_unverified`). When the mapping table itself cannot be read,
the job is sent without mappings: nothing unverified is applied, and names
resolve through the scope-checked resolver as usual.

**In probe-egress.**

- `parse_host_map` validates the map again, and a bad entry refuses the job
  with HTTP 400.
- The resolver answers a mapped name with its addresses, and pins them.
- Admission connects by name to the mapped addresses.
- A mapped private address is reachable only as that name (`private_ok`),
  never as a bare address and never under another name.
- The never-list applies whatever the entry says.

Mappings do not widen the scope, and container `/etc/hosts` is not touched.
The browser jobs in the sandbox go through the HTTP proxy, which resolves in
the egress, so they need no `/etc/hosts` either.

Flag: `AGENT_SANDBOX_HOST_MAPPINGS` (backend, **on**). It is additive: with
no mappings nothing changes.

## 4. P78: Landlock filesystem policy (`probe_sandbox/landlock.py`)

The runner's job wrapper (one-shot jobs and PTY shells, shared runner and
workers) restricts each job with Landlock, using ctypes and no new
dependency.

**What a job may do.**

- Read and execute: `/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`, `/opt`,
  `/app`, `/proc`, `/sys`, `/dev`, `/var/lib`, `/mnt/extra`, the Python
  prefix, the Playwright browsers and the adb shim directory.
- Read and write: its own job workspace (the working directory, and for a
  hunt task the task workspace; the job-files directory is read-only),
  `/dev/shm`, `/dev/pts`, and the character devices `/dev/null`, `zero`,
  `full`, `random`, `urandom`, `tty` and `ptmx`.
- `TMPDIR` points at the workspace. Other jobs' directories under `/tmp`
  cannot be written.

**How it is applied.**

- The ruleset is built in the runner before the job starts, so a failure
  is known up front. The child only sets `no_new_privs` and calls
  `landlock_restrict_self`.
- Handled rights: the filesystem rights of ABI 1 to 3, which include REFER
  and TRUNCATE. `IOCTL_DEV` is left out so terminals work.

**Modes (`PROBE_LANDLOCK`).**

| Mode | Kernel supports Landlock | Kernel lacks Landlock |
|---|---|---|
| `best_effort` (default) | applied | logged once, job runs (container isolation remains) |
| `required` | applied | job refused |
| `off` | never applied | never applied |

An unknown value counts as `required`. If the module itself is missing from
the image, only `required` refuses.

**Self-report.**

- `GET /identity` and `GET /backend` on the runner carry `landlock`: mode,
  kernel ABI, the effective state (`enforced`, `unavailable`,
  `refusing jobs` or `off`), the handled, read-only and read-write rights,
  and the paths.
- Every job result carries `landlock` (mode, ABI, applied, read-write
  rights), and `custom_probe` passes it through to the tool result.
- `dns_pin` status is in the same endpoints.

## Flags and defaults

| Setting | Where | Default | Notes |
|---|---|---|---|
| `PROBE_DNS_PIN` | runner / workers | off | needs the overlay (resolv.conf bind) and `PROBE_DNS_RESOLVER=true` on probe-egress; refuses jobs while not serving |
| `PROBE_DNS_PIN_LISTEN` | runner | `127.0.0.1:53` | |
| `PROBE_DNS_UPSTREAM` / `PROBE_DNS_PASSTHROUGH` | runner | `127.0.0.11:53` / egress host | passthrough is exact names only |
| `PROBE_WORKER_RESOLV_CONF` | dispatcher | empty | absolute host path; required with `PROBE_DNS_PIN` |
| `PROBE_DNS_PIN_TTL` | probe-egress | 600 s | 30 to 3600 |
| `SCREENSHOT_PIN_BROWSER` | backend | **on** | also off when `EGRESS_PINNING=false` |
| `PROBE_SESSION_NETWORKS` | dispatcher | **on** | docker backend only |
| `PROBE_EGRESS_CONTAINER` / `PROBE_DISPATCHER_CONTAINER` | dispatcher | auto | alias / hostname discovery |
| `AGENT_SANDBOX_HOST_MAPPINGS` | backend | **on** | additive |
| `PROBE_LANDLOCK` | runner / workers | `best_effort` | `required` / `off` |

## Behaviour changes

- **Landlock is now applied to sandbox jobs** on kernels that support it.
  A job that wrote outside its workspace (for example to `/tmp/x` or `$HOME`
  of another job) now gets EACCES. `TMPDIR` is set to the workspace.
- **Docker-backend workers run on per-session networks.** The dispatcher
  needs to find probe-egress: one container with the `probe-egress` alias
  on the probe network, or `PROBE_EGRESS_CONTAINER`. Otherwise workers are
  refused.
- **Scoped Playwright screenshots are pinned.** A redirect to another host
  shows as a failed navigation, and EyeWitness is no longer the fallback on
  the scoped paths (single and async capture).
- **Sandbox job results carry new fields:** `landlock`, `host_map` (the
  mapped names) and `host_map_dropped`.

## Left out

- **EyeWitness on the bulk screenshot route
  (`POST /screenshots/capture/bulk`) and in the screenshot scheduler.**
  These still run unpinned. Refusing EyeWitness there would stop scheduled
  screenshots for deployments without Playwright. They are scope-checked
  before they start (m3), as before.
- **CLI scanners run in the backend process** (whatweb, httpx and subfinder
  in the login-portal scan, the agent's `execute_*` tools) are unchanged.
  Pinning applies to sandbox CLIs and to Playwright screenshots.
- **DNS pinning is opt-in** (overlay). It needs a deployment-level
  resolv.conf bind, and it was not exercised against Docker here.
- **No UI for host mappings.** The API and the typed client methods exist,
  but no settings card was added (so no new i18n keys).
- **DNS over HTTPS/TLS from a tool** goes through the HTTP proxy like any
  HTTPS traffic, so it reaches only in-scope hosts. It is not treated
  specially.
- **Landlock network rules (ABI 4) and `IOCTL_DEV`** are not used.

## Not verified live

- No Docker daemon was available. Not run against one:
  - per-session networks: Engine API create, connect with alias, disconnect
    and delete;
  - the bind of `resolv-pinned.conf` over `/etc/resolv.conf`;
  - Docker's embedded resolver answering passthrough names after
    resolv.conf is replaced;
  - binding port 53 as a non-root worker (relies on Docker's default
    `ip_unprivileged_port_start=0`);
  - whether Docker's default seccomp profile allows the Landlock syscalls
    inside containers. If it does not, `best_effort` reports ABI 0 and
    continues.
- Landlock itself was verified with the real syscalls on this kernel
  (ABI 7):
  - a direct ruleset;
  - a full `runner.run_script` job as its own uid, in `required` mode,
    which could not write a world-writable directory outside its workspace.
- The stub-to-egress path was verified end to end on loopback: the stub
  sent a real SOCKS UDP query to the real egress resolver, then a SOCKS
  CONNECT to the pinned address was admitted as the name.
- Sandbox browser jobs (`sandbox_browser`, Chromium in the runner image)
  under Landlock were not run here. Chromium needs `/dev/shm` (allowed) and
  its profile under `HOME`, which is the workspace.
- Playwright and Chromium are not installed here. `--host-resolver-rules`
  is unit-tested as generated arguments only.
