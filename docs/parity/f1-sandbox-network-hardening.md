# f1: sandbox and network hardening

Rows T37, T39, T54, T55, plus the new row T66 (read-only host mounts).

This phase closes holes that remained in the probe sandbox, the backend's
connect-time pinning, the Kubernetes backend and the host egress guard. ARTEX
was used only as a source of ideas for what to check. All code and text here
were written independently.

## 1. Never-list (probe-egress and backend)

There is one implementation: `backend/probe_sandbox/never_list.py`. A
byte-identical copy lives at `backend/app/services/never_list.py`, because the
relay image only ships `probe_sandbox/`. A test fails if the two copies drift.

The list covers:

- **Cloud metadata addresses:** 169.254.169.254, 169.254.170.2,
  169.254.170.23, fd00:ec2::254, fd00:ec2::23, fd20:ce::254, 100.100.100.200
  (Alibaba), 168.63.129.16 (Azure wireserver), 192.0.0.192 (OCI). Metadata
  host names such as `metadata.google.internal` are refused before DNS.
- **Address ranges:** 0.0.0.0/8, 169.254/16, 224/4, 255.255.255.255,
  ::/128, fe80::/10, ff00::/8, and loopback.
- **Embedded IPv4:** IPv4 carried inside IPv4-mapped, NAT64 (64:ff9b::/96 and
  64:ff9b:1::/48), 6to4, Teredo and v4-compatible IPv6 addresses is judged
  as the embedded address.
- **Non-public ranges:** 100.64/10 (CGNAT), 198.18/15, 192.0.0.0/24 and
  240/4 now count as non-public. They are reachable only with ALLOW_PRIVATE
  or an explicit scope network.

**probe-egress** (`egress.py`) applies the list on every path, whatever the
scope or `ALLOW_PRIVATE`: HTTP proxy, CONNECT, SOCKS (TCP and UDP),
transparent capture, the PTY relay, scoped DNS answers (REFUSED), and the ADB
broker. Loopback for the ADB broker is allowed only for an N7 lab endpoint
(`policy.allow_loopback`). Tests use a module attribute,
`ALLOW_LOOPBACK_FOR_TESTS`, which has no environment switch.

**Backend** (`pinned_transport.py`) applies the same check through
`hard_refusal()`. The `public_only` validator and `Pinner._judge` run it
before allow_hosts/allow_nets, so a scope entry cannot re-admit a metadata
address. Loopback is still the validator's decision.

## 2. Assessment pinning

`assessment_pinning.validate` now refuses metadata and link-local addresses
even when the operator typed them as the literal target. The previous
literal-target exception is gone.

The default of `AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES` is now `True`. A
public-looking name that resolves to loopback is refused. Literal loopback
addresses and `localhost` / `*.localhost` are still accepted. Local labs that
point names at 127.0.0.1 set it to `False`.

## 3. MCP image allowlist

The runner reads `PROBE_MCP_ALLOWED_IMAGES`: a comma or space separated list
of exact references, or `repo@sha256:` entries that accept any digest of that
repository. If the list is empty, every MCP image is refused. Both backends
check the image before they create anything: docker in
`SessionContainers.start_mcp`, kube in `SessionPods.start_mcp`. The runner's
`/status` shows the list.

In Helm, the `sandbox.mcp.allowedImages` value drives both the runner env and
the admission policy. Rendering fails if MCP is enabled without the value.
`deploy/mcp-rea` was not changed.

## 4. Kubernetes API transport

- An `http://` API server is refused unless `PROBE_KUBE_ALLOW_PLAIN_HTTP=1`.
- An explicit `PROBE_KUBE_CA_FILE` that does not exist is an error. The
  runner no longer falls back to the system trust store.
- A missing in-cluster CA is also an error.
- Schemes other than http and https are refused.

## 5. Admission policy (Helm)

`templates/admission.yaml` now also checks the following for sandbox Pods:

- **Placement:** no nodeName, affinity or custom scheduler. nodeSelector must
  equal the values. Tolerations must be the values plus the default
  not-ready/unreachable tolerations. runtimeClassName is pinned.
- **Security settings:** RuntimeDefault seccomp, procMount Default, no
  sysctls, no Windows hostProcess, no hostAliases, hostUsers not true, and
  imagePullSecrets only from the values.
- **DNS:** dnsPolicy None with nameserver 127.0.0.1, unless
  `probeRunner.env.PROBE_KUBE_WORKER_DNS=cluster`.
- **Resource caps:** `admissionPolicy.maxCPU`, `maxMemory` and
  `maxEphemeralStorage`. Each defaults to the worker's own values.
- **Worker containers:** the command is pinned, along with the env names and
  `PROBE_WORKER_MODE=1`.
- **MCP containers:** no command override, and the image must be in the
  exact list or match a `repo@sha256:` prefix.
- **Volumes:** the KVM hostPath, and the configured extra binds as
  `Directory`, mounted read-only under `/mnt/extra/` without subPath.

`shareProcessNamespace` is still allowed. The pause container reaps zombies,
and each Pod has one container.

`check.sh` adds the `host-mounts` profile and refuse cases for: MCP without
an allowlist, extra binds under restricted PSS, extra binds without roots,
and a mountPath outside `/mnt/extra`.

The new `admission-live.sh` starts k3s v1.31 in docker with the
UserNamespacesSupport and ProcMountType gates. It applies the policy and
server-side dry-runs Pods built by `admission_cases.py` (from the real
`kube_backend` code) as the runner service account. Result: 92 passed,
0 failed across the full, host-mounts and e2e-k3s profiles. A deny case
passes when either the policy or Pod Security refuses the Pod. A
feature-gated field that the API server drops counts as stripped.

## 6. Egress guard

- **Feed:** `GET /admin/sandbox/egress-guard/feed`. It needs no user session.
  Access requires `Authorization: Bearer <AGENT_EGRESS_GUARD_FEED_TOKEN>`.
  The token must be at least 24 characters; otherwise the route answers 404.
  The feed covers every org's live sessions. The guard sends `wait_scope` and
  `timeout` (at most 55 seconds), and the call long-polls until the scope or
  its resolved addresses change. The feed is audited as
  `sandbox.egress_guard.feed` when the hash changes. The responses on this
  route and `/admin/sandbox/egress-guard` carry `X-Prowl-Scope-Key` and
  `X-Prowl-Scope-Hash`. `format=nft-sets` returns only the set contents.
- **Export:** the export now always excludes never-list addresses. The rules
  drop them first, even in log mode, and use named counters
  (allowed/denied/never). The previous script combined `ip saddr` with
  `ip6 daddr`, which nft rejects. It now emits rules for each family
  separately. The ipset format gains a `-never` set.
- **`deploy/egress-guard/guard.sh`:** the sidecar. It does the following:
  - loads the ruleset;
  - refreshes on feed change, every `GUARD_INTERVAL` (default 60s), or on
    HUP;
  - swaps the sets atomically with a single `nft -f`;
  - reloads the full ruleset if the table disappears.

  In `GUARD_MODE=enforce` it starts with a fail-closed table and keeps it if
  the feed fails. On exit the table is kept by default in enforce mode
  (`GUARD_KEEP_ON_EXIT=1`) and removed in log mode. The other settings are
  `GUARD_SOURCE_CIDR`, `GUARD_RULES`, `GUARD_FEED_URL`, `GUARD_TOKEN_FILE`,
  `GUARD_EXTRA_HOSTS`, `GUARD_STATE_DIR` and `GUARD_ONCE`.
- **`selftest.sh`** checks that the never-list and a non-scope address are
  dropped and a scope address is allowed. **`report.sh`** prints DENY, NEVER
  and FAILCLOSED log lines and the counters (`--json` is available).
- **Compose overlay:** it now runs `guard.sh`. `rules/.gitignore` keeps the
  token and the generated rules out of git.

## 7. Read-only extra binds (row T66)

`PROBE_WORKER_EXTRA_BINDS` takes `host[:target]` entries.
`PROBE_WORKER_EXTRA_BIND_ROOTS` is the allowlist of host roots. With no roots
set, no binds are made.

Targets always live under `/mnt/extra/` and are always read-only. The
following are refused:

- paths outside the roots;
- `/proc`, `/sys`, `/dev`, `/run`, `/var/run`, the docker, containerd and
  kubelet state directories, `/etc`, `/root` and `/boot`, and anything that
  overlaps them;
- docker.sock and other runtime sockets;
- symlinks that escape the roots (the docker backend resolves real paths);
- trees that contain sockets, device nodes or FIFOs.

Refused entries are logged and listed in `/status` as `extra_bind_problems`.
The worker still starts without them.

The kube backend adds hostPath volumes (type `Directory`) with `readOnly`
mounts. Helm `sandbox.worker.extraBinds` / `extraBindRoots` require privileged
Pod Security in the sandbox namespace, because restricted and baseline both
forbid hostPath. Rendering fails otherwise.

## Flags and defaults

| Flag | Default | Effect |
|---|---|---|
| `PROBE_MCP_ALLOWED_IMAGES` | empty (refuse all) | runner MCP image allowlist |
| `PROBE_KUBE_ALLOW_PLAIN_HTTP` | off | allow an http:// API server |
| `PROBE_KUBE_CA_FILE` | in-cluster CA | must exist |
| `PROBE_WORKER_EXTRA_BINDS` / `_ROOTS` | empty | read-only host mounts |
| `AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES` | **True** (was False) | refuse names that resolve to loopback |
| `AGENT_EGRESS_GUARD_FEED_TOKEN` | empty (feed off) | bearer token for the guard feed |
| Helm `sandbox.mcp.allowedImages` | `[]` | required when MCP is enabled |
| Helm `admissionPolicy.maxCPU/maxMemory/maxEphemeralStorage` | worker values | admission caps |

## Behaviour changes operators will notice

- MCP containers fail to start until `PROBE_MCP_ALLOWED_IMAGES` lists their
  images. The compose files and the live lab set it.
- Metadata addresses, link-local addresses and IPv6 forms that embed them
  are refused even when they are in scope or typed as the literal target.
  CGNAT and 198.18/15 targets need ALLOW_PRIVATE or a scope network.
- Labs that use hostnames resolving to 127.0.0.1 must set
  `AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES=false`.
- A runner configured with an http API server, or with a missing CA file,
  now fails at startup.
- Helm renders fail for MCP without `allowedImages` and for extraBinds
  without roots or without privileged PSS. The admission policy refuses Pods
  that it accepted before (custom placement, extra pull secrets, oversize
  resources).
- The egress-guard overlay now runs a refreshing sidecar. Enforce mode keeps
  the table, which blocks traffic, when the sidecar stops.

## Verification

- New tests: `test_f1_never_list.py` (133), `test_f1_sandbox_backends.py`
  (22), `test_f1_egress_guard.py` (9, plus a live nft netns lab with
  `PROWL_LIVE_NFT=1`), and f1 cases in `test_helm_chart.py`.
- Full backend and harness suite: 4694 passed, 49 skipped, 1 environmental
  failure. `test_sandbox_reaper` was disturbed by leftover processes from
  another run. runner.py was not changed.
- Live Docker sandbox suite with rebuilt egress and runner images: 8/8
  passed. A pre-existing bug in the test's one-shot worker check was fixed.
- `deploy/helm/test/check.sh`: all profiles pass. `admission-live.sh`: 92/92.

## Left out

- The kube extra-bind check is lexical only. The runner cannot see the node,
  so symlinks on the node are not resolved, and only `Directory` hostPaths
  are used.
- With docker, the bind roots must be mounted into the runner at the same
  path, so it can resolve them.
- The admission policy refuses only `hostUsers: true`. It does not require
  user namespaces.
- `shareProcessNamespace` is allowed (see section 5).
- The feed's audit de-duplication is kept per backend process.
- The iptables runner image was not rebuilt (apt was unreachable). The live
  transparent-capture test used the existing image.
- The full k3s e2e (`e2e-k3s.sh`) was not rerun. Only the admission
  dry-run lab was.
- `adb_access.py` keeps its own address checks. It is in the Android area,
  which another phase owns.
