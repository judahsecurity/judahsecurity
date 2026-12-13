# Parity phase P14a "live container verification"

Rows: T37, P22, T13, T1. P12 built per-session sandbox containers, task-scoped
stdio MCP containers and transparent capture against fakes only. This phase ran
them against a real Docker daemon (Docker Engine 29.9.3, API 1.56, cgroup v1,
overlayfs), fixed what broke, and added an opt-in live test. ARTEX
(sandbox/, docs/MCP-CONTAINERS.md, docs/traffic-transparent.md) was read for
behaviour only.

| Row | State | Notes |
|---|---|---|
| T37 Per-run sandbox containers | DONE (docker) | Live: worker hardening, egress-only network, job output, `/stop` kill + removal, idle and orphan reaping, two sessions isolated. Sessionless jobs no longer run in the dispatcher. Kubernetes backend not built |
| P22 Task-scoped stdio MCP containers | DONE | Live: official MCP SDK server in a container, tools listed and called through the P7 registry path; re-handshake after a container restart; tool lists cached; idle and orphan reaping. Containers stay without network (egress lane not built, reasons below) |
| T13 Transparent proxy | DONE (shared runner, opt-in) | Live: raw sockets and `urllib` without proxy reach in-scope hosts through probe-egress and are recorded; out-of-scope refused. DNS capture built (scope-checking resolver in probe-egress). Not available in the per-session docker workers |
| T1 (capture of proxy-ignoring tools) | DONE with T13 | Same mechanism; TCP + DNS(UDP) captured, other UDP has no route out |

## Bugs found and fixed

1. **Sessionless jobs ran in the dispatcher next to the Docker socket.** In docker
   mode a job without a `session_key` (self-test of an older backend, API probes, any
   caller outside an agent session) ran inside probe-runner, which mounts
   `/var/run/docker.sock`. With default socket permissions (`root:docker 0660`) the job
   uid got `EACCES`, but a socket made world-writable or exposed via a proxy would have
   been a host escape. Now every job in docker mode goes to a worker; sessionless jobs
   share an `s-unscoped` worker (`runner.UNSCOPED_SESSION_KEY`).
2. **Transparent capture never worked.** `probe_net` is an internal network with no
   default route, so `connect()` to an outside address failed with `ENETUNREACH`
   before the nat `OUTPUT` hook could redirect it. The runner now adds an on-link
   default route on the probe interface over rtnetlink (pure Python, no `ip` binary).
   Not via probe-egress: probe-egress has `net.ipv4.ip_forward=1`, so a route through
   it would forward probe traffic past the proxy. With an on-link route, anything not
   redirected only ARPs on the probe network and fails (checked: UDP to a listening
   lab host never arrived).
3. **MCP calls failed after the container was replaced.** The backend cached its MCP
   client session per registry row; when the session's container was removed (stop,
   idle) and a new one started, calls went to an uninitialized server
   (`Invalid request parameters`). `ensure_started` now reports a new container and the
   registry drops the cached session so it re-runs `initialize`.
4. **MCP containers leaked.** Reaping only knew workers: MCP containers of a session
   that never ran a sandbox job, and every MCP container after a dispatcher restart
   (its stdio attach stream is gone), stayed forever. The manager now tracks MCP
   containers, reaps them after `PROBE_WORKER_IDLE_SECONDS` without a call, and
   removes labelled MCP containers it does not hold at start and on every reaper pass.
5. **Deprecated security option.** `no-new-privileges:true` logs a deprecation warning
   on current daemons; the specs now send `no-new-privileges`.
6. **Engine API version.** Requests were pinned to `/v1.41`. Docker 29 still accepts it
   (minimum 1.40), but newer daemons raise the minimum; the client now asks `/version`
   once and moves up to the daemon's minimum when that is newer.
7. **iptables rule order.** The capture chain is now inserted first in nat `OUTPUT`
   (Docker's own `DOCKER_OUTPUT` DNAT for 127.0.0.11 would otherwise win for DNS), and
   re-applying it unhooks the old jump first (idempotent across restarts).

## What shipped

- `probe_sandbox/runner.py`: sessionless jobs to the `s-unscoped` worker; transparent
  start adds the route, installs the rules (DNS redirect when
  `PROBE_TRANSPARENT_DNS`, default on with transparent), starts the DNS stub, logs
  `transparent capture on (dns=on)`; MCP calls refresh the container's idle clock.
- `probe_sandbox/transparent.py`: `interface_for`, `has_default_route`,
  `add_onlink_default_route` (RTM_NEWROUTE, scope link, `EEXIST` tolerated);
  `iptables_rules(..., dns_port=)`; UDP owner lookup (`/proc/net/udp`, wildcard-bound
  sockets); `DnsStub` (UDP 127.0.0.1:15053) that maps a query to its job by uid, sends
  it through the job's SOCKS5 UDP association to probe-egress's resolver, and records
  the answered addresses per job; the TCP listener uses that name for the scope check
  when a stream has no SNI/Host (e.g. SSH, TLS without SNI).
- `probe_sandbox/egress.py`: `PROBE_DNS_RESOLVER` (default off). A job datagram to
  `dns.prowl-egress.internal:53` over its SOCKS UDP association is answered by
  `scoped_dns_answer`: A/AAAA for in-scope names (same public/private address policy as
  connections, TTL 30), empty answer for other types of in-scope names, NXDOMAIN when
  an in-scope name does not resolve, REFUSED for names outside the scope. Queries are
  never forwarded. Each query is logged in the job's `udp` result keyed by the name
  asked, so refusals show as denials of that host (egress card / ledger). Without
  `PROBE_SOCKS_UDP` the association reaches only the resolver.
- `probe_sandbox/container_backend.py`: MCP tracking + reaping, `touch_mcp`,
  `PROBE_WORKER_REAP_SECONDS` (default 30), API version negotiation, status lists MCP
  containers.
- `app/services/agent/mcp_containers.py` / `mcp_registry.py` / `mcp_client.py`: tool
  lists from a live handshake cached per (org, profile, image, command), so
  `describe_for_agent` shows `ctr-echo [http]: echo, add, sandbox_facts` and wrong tool
  names are refused before a container starts; re-handshake after a new container.
- `app/services/agent/custom_probe.py`: results carry `sandbox_backend` ("docker" when
  the job ran in the session's worker).
- `backend/probe_sandbox/Dockerfile`: `PYTHON_IMAGE` (pin a digest / use a mirror) and
  `PROBE_TOOLBOX=full|minimal` build args. `full` (default) is unchanged; `minimal` is
  a Python-only runner for CI and the live tests.
- `docker-compose.sandbox-docker.yml`: network name and owner label configurable
  (`PROBE_DOCKER_NETWORK`, `PROBE_WORKER_OWNER`), `PROBE_WORKER_REAP_SECONDS`.
- `docker-compose.sandbox-transparent.yml` (new, opt-in): runner built with iptables,
  `NET_ADMIN`, `PROBE_TRANSPARENT=1`; egress `PROBE_DNS_RESOLVER=true`.
- Test fixtures: `backend/tests/fixtures/mcp_stdio_echo/` (Dockerfile + server on the
  official `mcp==2.3.0` SDK: `echo`, `add`, `sandbox_facts`),
  `backend/tests/fixtures/live_docker/lab.yml` (private lab targets, fast reaping,
  separate owner label).

## Flags

| Flag | Default | Why |
|---|---|---|
| `PROBE_DNS_RESOLVER` (egress) | **false** | New egress capability; only used by transparent capture |
| `PROBE_TRANSPARENT_DNS` (runner) | 1 (only matters with `PROBE_TRANSPARENT=1`) | DNS capture is part of transparent capture |
| `PROBE_WORKER_REAP_SECONDS` (runner) | 30 | Reaper interval (was fixed at 30) |
| `PYTHON_IMAGE`, `PROBE_TOOLBOX` (build args) | `python:3.11-slim`, `full` | Build-time only |

Unchanged defaults: shared runner (`PROBE_SANDBOX_BACKEND=shared`), transparent off,
no Docker socket mounted anywhere unless `docker-compose.sandbox-docker.yml` is added.

## Live verification

Environment: root in a Linux VM, `dockerd` started by hand. Only Docker Hub,
ghcr.io (manifests, not blobs), PyPI and npm were reachable; `deb.debian.org` was not.
So the images were built from the repo Dockerfile on a local base
(`python:3.11-slim` + the session's proxy CA for pip + Ubuntu's iptables binaries,
which the Debian apt step could not fetch), with `PROBE_TOOLBOX=minimal`. The `full`
runner build stops at `apt-get update` in this environment only; its steps are
unchanged apart from being wrapped in `if [ "$PROBE_TOOLBOX" = full ]`.

```bash
# images (PYTHON_IMAGE only needed where Docker Hub/apt need a local base)
docker build -f backend/probe_sandbox/Dockerfile --target egress -t asm-probe-egress:latest backend
docker build -f backend/probe_sandbox/Dockerfile --target runner --build-arg PROBE_TOOLBOX=minimal \
  -t asm-probe-runner:latest backend
docker build -f backend/probe_sandbox/Dockerfile --target runner --build-arg PROBE_TOOLBOX=minimal \
  --build-arg PROBE_WITH_IPTABLES=1 -t asm-probe-runner:iptables backend
docker build -t prowl-test-mcp-echo:latest backend/tests/fixtures/mcp_stdio_echo

# T37 / P22 by hand: real compose files + socket overlay
docker compose -p prowllive --env-file lab.env -f docker-compose.yml \
  -f docker-compose.sandbox-docker.yml -f lab.yml up -d --no-build probe-egress probe-runner
curl -H "Authorization: Bearer $AGENT_PROBE_RUNNER_TOKEN" http://<egress>:9000/status
# -> {"runner": {"backend": "docker", "containers": {"workers": [], "network": "prowl_probe_net", ...}}}

# opt-in live test (both stacks, ~40 s)
PROWL_LIVE_DOCKER=1 pytest backend/tests/test_live_docker_sandbox.py -v
```

Observed (manual runs, then the same checks in the test):

- **T37 worker**: first job of a session created `prowl-sbx-<key>` in < 1 s; `docker
  inspect`: `User=65534:65534 ReadonlyRootfs=true CapDrop=[ALL] CapAdd=none
  SecurityOpt=[no-new-privileges] Privileged=false Memory=MemorySwap=1 GiB
  NanoCpus=1e9 PidsLimit=256 Tmpfs=/tmp Init=true Ports={} Mounts=[]
  Networks=[prowl_probe_net]`. Inside a job: `CapEff/CapBnd 0`, `NoNewPrivs 1`,
  `Seccomp 2`, `touch /usr/x` → read-only, cgroup memory 1073741824 / pids 256 / cfs
  quota 100000. Direct connects: lab target → name does not resolve, `1.1.1.1:443` →
  `ENETUNREACH`; only probe-egress (and the token-protected dispatcher port) reachable.
  In-scope `urllib` GET through the proxy → 200 and recorded (`egress` entry
  `allowed: true, recorded: true`); out-of-scope → 403 `host not in scope`.
- **Isolation**: sessions A and B got different containers (hostnames differ); B could
  not read `/tmp/a-secret.txt` written by A.
- **Kill / stop**: a `sleep 100` job cancelled by job id returned after 4 s with
  `exit_code -9, cancelled`; `/stop` (`kill_switch.stop_session`) cancelled the job and
  removed the worker.
- **Reaping**: idle workers removed by the reaper (60 s idle in the manual run, 8 s in
  the test); after `docker compose restart probe-runner` the previous workers were
  removed as orphans.
- **Sessionless job** (before the fix): `hostname` = dispatcher container, socket
  visible (`EACCES`). After: runs in `prowl-sbx-s-unscoped`, `no-socket`.
- **P22**: `/mcp/start` → container `NetworkMode=none, ReadonlyRootfs, CapDrop ALL,
  no-new-privileges, Memory 256 MiB, PidsLimit 128`, started in ~0.1 s; through
  `mcp_registry.call(org, "ctr-echo", ...)`: `add(20, 22)` → `42`; `sandbox_facts` →
  `{"uid": 65534, "rootfs_writable": false, "network": "blocked: Network is
  unreachable"}`; tool list cached after the first call; after ending the session the
  next call started a new container and succeeded (failed with `Invalid request
  parameters` before fix 3).
- **T13** (shared runner, `asm-probe-runner:iptables`, `NET_ADMIN`, egress with
  `PROBE_DNS_RESOLVER=true`, targets on a network only probe-egress can reach):
  raw socket `GET` to the in-scope target's IP → 200 via SOCKS, stream recorded with
  first bytes both ways; raw socket to the out-of-scope target → connection reset,
  `tcp.destinations` `target-out.lab.test allowed: false (host not in scope)`;
  `gethostbyname("target-in.lab.test")` → its address, `target-out.lab.test` and
  `example.com` → resolution failure, both logged in `udp.destinations` (resolved /
  host not in scope); `urllib` with proxies disabled by name → 200; a raw connection
  by name with no Host header was still scope-checked by name (from the captured DNS
  answer). UDP to a listening lab host on another port never arrived.

## Decisions and limits

- **MCP containers keep no network.** An egress-proxy-only lane would need probe-egress
  to hold a long-lived credential per MCP container with a scope fixed at start (the
  run's scope can change), its traffic would not be returned to the backend (no job
  result to carry exchanges, so no evidence), and the per-job recording buffers would
  grow for the container's lifetime. Not "straightforward and safe"; not built.
  Profiles that need network should run as registered (external) MCP servers.
- **Transparent capture is shared-runner only.** The per-session workers hold no
  capabilities and run as 65534; adding NET_ADMIN to every worker would undo that.
  In docker mode tools must use the proxy env / proxychains as before.
- **What transparent capture does not cover**: TCP over IPv6 sockets (rules are IPv4),
  DNS over TCP (reaches only Docker's embedded resolver, which on an internal network
  does not forward), other UDP (no route). Scope is decided on the sniffed name
  (SNI/Host, else the captured DNS name, else the IP, which needs an exact scope
  entry) and the connection goes to that name's address, not the IP the tool dialled.
  Transparent HTTP goes through the SOCKS lane, so it is recorded as a TCP stream
  (first bytes, counts) rather than a decrypted exchange, and a run with an operator
  method policy refuses it like any raw TCP to a web port.
- **Workers share the probe network**: a job can open TCP to other workers' and the
  dispatcher's port 8000 (each needs its own token). Inside one session's worker the
  jobs and the worker server share uid 65534, so a job can read its own worker's token
  from `/proc` — that grants nothing outside its own session. Per-session networks are
  not built.
- **Kubernetes backend**: not built (out of scope here; would be a Pod per session with
  the same securityContext, a NetworkPolicy allowing only probe-egress, and a
  namespace-scoped ServiceAccount for the dispatcher).
- Not exercised live: the `full` toolbox image (apt unreachable here), Chromium jobs in
  workers, cgroup v2 hosts, rootless Docker.

## Tests

- `backend/tests/test_sandbox_live_fixes.py` (always run): MCP idle/orphan reaping,
  end-of-session MCP cleanup, API version negotiation, reap interval, sessionless
  dispatch, route helpers + netlink message layout, DNS rule order, UDP owner lookup,
  `scoped_dns_answer` (A, REFUSED, NXDOMAIN, NODATA, non-public), SERVFAIL, DNS stub
  bookkeeping, the resolver over a real SOCKS UDP association against the real egress
  server, registry re-handshake + tool cache.
- `backend/tests/test_live_docker_sandbox.py` (skipped unless `PROWL_LIVE_DOCKER=1`): 7
  tests over two compose stacks — worker hardening + proxied egress, two-session
  isolation, sessionless job, `/stop`, idle + orphan reaping, MCP through the registry,
  transparent TCP + DNS capture. 7 passed in ~38 s here.
- `test_sandbox_containers.py` updated for the security option and rule order.
