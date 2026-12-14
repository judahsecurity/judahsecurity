# Parity phase P15 "Kubernetes deployment and sandbox backend"

Rows: T37 (Kubernetes half), P22 (Kubernetes half), plus the deployment gap
(no Helm chart). Independent Python / Helm implementation; ARTEX
(`deploy/helm/**`, `deploy/helm/test/*`, `sandbox/kube*.go`, `docs/SANDBOX.md`)
was read for behaviour only. Nothing copied.

| Item | State | Evidence |
|---|---|---|
| Helm chart `deploy/helm/prowl/` | DONE | lint --strict, render x4 Kubernetes minors (deterministic), kubeconform -strict and property checks pass for 4 profiles; sandbox part installed live on k3s. Platform images (backend, scanner, frontend) were not run in a cluster here (see "Not verified") |
| NetworkPolicies | DONE | Rendered and property-checked; enforced live on k3s (kube-router): worker Pods reach only probe-egress, MCP Pods nothing, probe-egress cannot reach cluster ranges, with an unlabelled control Pod that does connect |
| `PROBE_SANDBOX_BACKEND=kubernetes` (one worker Pod per session) | DONE | 16 unit tests against a fake API server (REST + attach WebSocket); live on k3s 1.31: hardening via kubectl, job output, proxied/blocked egress, reuse, end-of-session, idle and orphan reaping, one-shot sessionless workers |
| MCP containers (P22) on Kubernetes | DONE | stdio over the `pods/attach` WebSocket (v4.channel.k8s.io); live: official MCP SDK server, `add(20,22)=42`, no network, removed with the session |
| Admission policy for the runner's ServiceAccount | DONE | ValidatingAdmissionPolicy; live: the real worker spec admitted, 6 variations (privileged, hostPath, added capability, foreign image, SA token, no labels) refused |
| Tests: `check.sh`, `e2e-k3s.sh` | DONE | Both pass here (output below) |
| DEPLOYMENT.md Kubernetes section | DONE | "Option 3: Kubernetes (Helm)" |
| Security review: worker token readable by jobs, shared `s-unscoped` worker | DONE (fixed, both backends) | Reproduced on Docker before the fix (`/proc/1/environ` showed `PROBE_RUNNER_TOKEN=...`); after: env holds only a SHA-256, server undumpable, each sessionless job gets its own worker. Unit test reproduces the leak and the fix; docker live suite 8/8, k3s e2e checks it |

## What shipped

### Chart (`deploy/helm/prowl/`)

- Components as in compose: frontend, backend (Deployment + Service), workers
  `scanner`, `scheduler`, `autonomy`, `oast`, `intelRefresher`, `severity`
  (one Deployment each from `workers.*`), probe-egress, probe-runner, optional
  PostgreSQL and Redis StatefulSets (`postgres.enabled`, `redis.enabled`; else
  `DATABASE_URL` / `REDIS_URL` from the Secret), PVCs for evidence,
  workspaces, archives (`AGENT_RUN_ARCHIVE_DIR`), caches, screenshots, outputs,
  interactsh state; optional Ingress (`/api`, `/health`, `/docs` ... to the
  backend, `/` to the frontend).
- Secrets from `secrets.existingSecret` or chart-created from
  `secrets.values` (rendering fails without the required keys or with tokens
  under 24 characters). Each component gets only the keys it needs; LLM/API
  keys (`secrets.optionalKeys`) only the backend and workers.
- Non-secret settings in a ConfigMap (`config:`), `envFrom` on backend and
  workers; `AEGIS_VALIDATOR_MODE=subprocess` (no Docker socket on Kubernetes).
- securityContext everywhere: RuntimeDefault seccomp, `allowPrivilegeEscalation:
  false`, `drop: [ALL]`, `automountServiceAccountToken: false`,
  `enableServiceLinks: false`, requests and limits. Non-root and read-only root
  where the images allow: probe-egress (10001), probe-runner (65534 in
  kubernetes mode), sandbox Pods, PostgreSQL (70), Redis (999). Backend and
  frontend non-root (1000 / 1001) but writable root (their images write under
  `/`; `containerSecurityContext.readOnlyRootFilesystem` flips it). Exceptions,
  as in compose: the scanner worker runs as root with NET_RAW/NET_ADMIN
  (`workers.scanner.root: false` to drop), the shared runner (`sandbox.backend:
  shared`) is root with SETUID/SETGID/CHOWN/KILL.
- probe-egress advertises its own Pod IP as the proxy host
  (`PROBE_PROXY_HOST` from `status.podIP`), so probe-runner and the sandbox
  Pods need no DNS (`dnsPolicy: None`, resolver 127.0.0.1): no DNS tunnel out
  of the sandbox.
- RBAC: probe-runner's ServiceAccount gets a Role in the sandbox namespace:
  `pods` create/get/list/delete, plus `pods/attach` create/get when
  `sandbox.mcp.enabled`. No exec, Secrets, patch or cluster-wide rights. Every
  other component's ServiceAccount has no token.
- `sandbox.namespace` + `createNamespace`: sandbox Pods in their own namespace
  with Pod Security `restricted` enforced (the worker and MCP Pods comply).
- ValidatingAdmissionPolicy (`sandbox.admissionPolicy.enabled`, default on):
  for requests from probe-runner's ServiceAccount only, Pods must be CREATEd
  (no updates, no ephemeral containers), carry this release's
  `sandbox.prowl.io/kind` (worker|mcp) and owner labels, use no host
  namespaces, no token, only emptyDir volumes, one container, non-root,
  `allowPrivilegeEscalation: false`, read-only root, `drop: ALL` and no `add`,
  no Secret/ConfigMap references, no host ports, CPU and memory limits; workers
  must run the probe-runner image, MCP Pods an `allowedImages` entry (if set),
  and MCP Pods only when enabled. Limits what a compromised runner can start.

### NetworkPolicies

Always installed with the kubernetes backend (they fence model-written code,
so `networkPolicy.enabled: false` does not remove them): sandbox workers (in:
probe-runner on 8000; out: probe-egress 3128/1080, +UDP with SOCKS UDP), MCP
Pods (deny all), probe-runner (in: probe-egress; out: probe-egress proxy
ports, its worker Pods, API server CIDRs on 443/6443).

With `networkPolicy.enabled` (default): default deny for every release Pod;
probe-egress (relay 9000 only from `prowl.io/relay-client` Pods = backend +
autonomy worker; proxy ports only from the runner and worker Pods; out: DNS,
the runner, and `0.0.0.0/0` / `::/0` minus `clusterCIDRs`, metadata and
private ranges — or only `probeEgressAllowCIDRs`, the public-ranges mode);
backend + workers (DNS, PostgreSQL, Redis, relay 9000 only, internet minus
cluster and metadata ranges, `platformEgressTo`); frontend (in on 3000 from
`ingressFrom`; out to DNS and the backend); PostgreSQL and Redis (in only from
backend/workers; no egress).

### Kubernetes sandbox backend (`backend/probe_sandbox/kube_backend.py`)

- `PROBE_SANDBOX_BACKEND=kubernetes`: probe-runner (non-root, no capabilities)
  is the dispatcher. The pool logic (one worker per session, start
  serialisation, `PROBE_MAX_WORKERS`, idle and orphan reaping, cancel
  forwarding) is the docker backend's `SessionContainers`; `SessionPods`
  overrides create / remove / list / MCP start. `container_backend.py` gained
  `backend_name` and `_remove` for that; behaviour unchanged.
- API client on `http.client` (no `kubernetes` package): in-cluster token
  (re-read every 60 s: bound tokens rotate) and CA, never through
  `HTTPS_PROXY`; RFC 6455 client for attach.
- Worker Pod: runner image in worker mode, uid 65534, `runAsNonRoot`,
  RuntimeDefault seccomp, `drop: [ALL]`, no privilege escalation, read-only
  root, memory-backed emptyDir `/tmp` (`PROBE_WORKER_TMPFS_MB`), CPU / memory /
  ephemeral-storage limits and requests, `automountServiceAccountToken: false`,
  `enableServiceLinks: false`, `shareProcessNamespace` (pause reaps orphaned
  job processes, like docker's `Init`), `restartPolicy: Never`,
  `activeDeadlineSeconds` (`PROBE_KUBE_WORKER_MAX_SECONDS`, 24 h: a Pod dies
  even when no dispatcher is left), no DNS, readiness probe; optional
  `runtimeClassName`, `nodeSelector`, `tolerations`, pull secrets. Names are
  DNS-1123 with a random suffix (a terminating Pod never blocks a new one);
  the session key is an annotation, its hash a label.
- Jobs go over HTTP to the Pod IP (`POST :8000/run`), not exec. Fatal waiting
  reasons (ImagePullBackOff, CreateContainerConfigError, ...) fail fast and
  delete the Pod; a known worker whose Pod vanished or failed is forgotten on
  the next reaper pass.
- MCP Pods: profile image with `stdin: true`, the profile command as `args`
  (keeps the image ENTRYPOINT, like docker's `Cmd`), same hardening, deny-all
  policy; stdin/stdout through `pods/attach` (`KubeAttachChannel` plugs into the
  existing `StdioBridge`).

### Security review fix (both backends)

Finding (verified): workers run as uid 65534 and `_drop_privileges` does not
switch uid there, so jobs share the server's uid. A job read
`PROBE_RUNNER_TOKEN=...` from `/proc/1/environ` of a docker worker (P14a's
`os.environ.pop` does not clear `/proc/<pid>/environ`, and docker-init as PID 1
carried the same env). Sessionless jobs of any organization shared the
`s-unscoped` worker, so one could use that token against another's jobs.

Fix:
- Worker containers / Pods get only `PROBE_RUNNER_TOKEN_SHA256`; the worker
  compares the SHA-256 of the presented bearer token (constant time). Reading
  any environment (init, pause, the server) yields only the hash, which is not
  a credential (tested: the hash as bearer is refused). Pod readers also never
  see the token.
- Every runner process calls `prctl(PR_SET_DUMPABLE, 0)` at start: same-uid
  jobs can no longer read its `/proc/<pid>/environ`, `mem` or fds or ptrace it
  (jobs become dumpable again at their own `execve`).
- Sessionless jobs: a fresh one-shot worker per job (`s-unscoped-<random>`),
  removed right after; they never share a container. Chosen over "per org"
  because the relay payload carries no organization, and this is strictly
  stronger.
- Not changed: jobs of one session still share the worker's uid (same
  session = same trust domain; cross-session isolation is the container /
  Pod). Per-job uids inside a worker would need the worker to keep
  CAP_SETUID/SETGID, which Pod Security `restricted` and the admission policy
  forbid; transparent capture (needs per-job uids and NET_ADMIN) stays
  shared-runner only, as P14a documented.

## Flags / settings

| Setting | Default | Notes |
|---|---|---|
| `PROBE_SANDBOX_BACKEND` (runner) | `shared` | New value `kubernetes`; the chart defaults to it (`sandbox.backend`) |
| `PROBE_KUBE_NAMESPACE`, `PROBE_KUBE_API_URL`, `PROBE_KUBE_TOKEN_FILE`, `PROBE_KUBE_CA_FILE` | in-cluster | API location / credentials |
| `PROBE_KUBE_IMAGE_PULL_POLICY`, `PROBE_KUBE_IMAGE_PULL_SECRETS`, `PROBE_KUBE_RUNTIME_CLASS`, `PROBE_KUBE_NODE_SELECTOR`, `PROBE_KUBE_TOLERATIONS`, `PROBE_KUBE_POD_LABELS`, `PROBE_KUBE_POD_ANNOTATIONS` | none | Pod placement (JSON for maps/lists) |
| `PROBE_KUBE_WORKER_CPU_REQUEST`, `PROBE_KUBE_WORKER_MEMORY_REQUEST_MB`, `PROBE_KUBE_WORKER_EPHEMERAL_MB`, `PROBE_KUBE_MCP_MEMORY_MB` | 100m, 256, 512, 256 | Limits reuse `PROBE_WORKER_MEMORY_MB` / `CPUS` / `TMPFS_MB` |
| `PROBE_KUBE_START_SECONDS`, `PROBE_KUBE_WORKER_MAX_SECONDS` | 120, 86400 | Start timeout, hard Pod lifetime |
| `PROBE_KUBE_WORKER_DNS` | `none` | `cluster` gives workers cluster DNS (the chart's policy still blocks it) |
| `PROBE_RUNNER_TOKEN_SHA256` (worker) | set by the dispatcher | Replaces the plaintext token in worker env |

No backend (`config.py`) flags; the agent loop is untouched. Compose defaults
unchanged (shared runner).

## Verification

### Unit tests

- `backend/tests/test_kube_sandbox.py` (16): Pod specs (hardening, names,
  DNS, placement, MCP), env parsing, a fake API server over real HTTP with
  token auth: one Pod per session, forwarding, worker limit, cancel, end,
  idle reap, orphans (other owners untouched), vanished/failed Pods, image pull
  failure and start timeout delete the Pod, API errors, token rotation, MCP over
  a real WebSocket attach through `StdioBridge` (incl. > 64 KiB frames, ping),
  bad handshake, runner wiring (`/run`, `/backend`, `/mcp/start`, `/cancel`
  end_session), token-hash auth, and the environ leak reproduced (control:
  READ) and fixed (DENIED) as uid 65534.
- `backend/tests/test_helm_chart.py` (7): every profile rendered by helm and
  checked by `deploy/helm/test/assert_rendered.py`; the worker Pod written by
  `kube_backend` against the rendered policy selectors and admission rules;
  checker negative tests (always run). Render tests skip without a `helm`
  binary (`HELM=`).
- Updated: `test_sandbox_containers.py` (hash in worker env),
  `test_sandbox_live_fixes.py` (one-shot sessionless workers),
  `test_live_docker_sandbox.py` (+1 test, sessionless isolation).

### `deploy/helm/test/check.sh`

helm v3.16.4 (built from source via proxy.golang.org: get.helm.sh is blocked
here) and kubeconform v0.6.7:

```
minimal: lint, 4 renders, kubeconform, properties
full: lint, 4 renders, kubeconform, properties
no-netpol: lint, 4 renders, kubeconform, properties
public-ranges: lint, 4 renders, kubeconform, properties
chart checks passed
```

(Kubernetes 1.30-1.33; refusals: no secrets, short token, Kubernetes 1.27.)

### `deploy/helm/test/e2e-k3s.sh` (live)

k3s v1.31.4 in a privileged Docker container, binary and airgap images from
the k3s GitHub release (no registry pulls; Docker Hub not touched). k3s chosen
over kind because its embedded kube-router enforces NetworkPolicy; kind's
default CNI does not. Images built locally from the repo Dockerfiles
(`PROBE_TOOLBOX=minimal`, base with the session proxy CA as in P14a) and
imported with `ctr`. Release: `minimal.yaml` + `e2e-k3s.yaml` (sandbox only).
Two host quirks needed opt-in workarounds, both in the script: k3s's bundled
runc 1.2.1 cannot start containers on this kernel (6.18; `RUNC_BINARY` =
runc 1.5.3 static from the runc release), and the VM refuses negative
`oom_score_adj` even to root (`RESTRICT_OOM=1`, containerd
`restrict_oom_score_adj`). Fresh-cluster run, all 65 checks passed (0 failed):

- job in `prowl-sbx-s-e2e-session-a-*`: uid 65534, CapEff/CapBnd 0,
  NoNewPrivs 1, Seccomp 2, root read-only, no SA token, no
  `PROBE_RUNNER_TOKEN=` in any readable environ; in-scope lab target through
  probe-egress 200, out-of-scope 403, the API service IP (in scope!) 502
  because probe-egress's policy excludes cluster ranges; direct connects to the
  lab target, the API server and 1.1.1.1 refused; DNS fails; control Pod
  without sandbox labels connects to the lab target directly.
- second job reused the Pod; kubectl: runAsNonRoot/65534, RuntimeDefault, drop
  ALL, no escalation, read-only root, no token, memory emptyDir only, three
  limits, dnsPolicy None, activeDeadlineSeconds, token only as hash.
- `kubectl auth can-i --as` the runner SA: create/delete/list pods yes; exec,
  secrets, deployments, pods in kube-system, patch pods no. Server dry-run as
  the runner SA: worker spec admitted; privileged, hostPath, added capability,
  foreign image, SA token, missing labels refused by the policy.
- relay `/cancel` end_session deleted the Pod; sessionless job ran in a
  one-shot Pod that was gone afterwards; idle Pod reaped (20 s idle, 5 s
  reaper); after deleting the probe-runner Pod the new dispatcher removed the
  orphan; MCP Pod started over attach, `initialize` -> `prowl-echo`,
  `add` -> 42, `sandbox_facts` -> uid 65534, root read-only, network blocked;
  removed with the session.

Docker backend regression: `PROWL_LIVE_DOCKER=1 pytest
backend/tests/test_live_docker_sandbox.py` with the new images: 8 passed.

## Not verified / left out

- Platform images (backend, scanner, frontend) were not built or run here
  (their Dockerfiles need apt mirrors this environment cannot reach), so the
  backend/worker/frontend Deployments, PostgreSQL/Redis StatefulSets, PVC
  mounts, the entrypoint as uid 1000, and the platform policies are verified by
  rendering, kubeconform and property checks only, not live. The live run
  played the backend's part with a relay-client Pod.
- No per-Pod PID limit (Kubernetes has none; use the kubelet's
  `podPidsLimit`); each job keeps RLIMIT_NPROC.
- Worker Pods are not given per-session NetworkPolicies: all workers of a
  release share one policy (they cannot reach each other: ingress only from
  the dispatcher).
- `networkPolicy.clusterCIDRs` defaults to k3s's ranges; it has to be set per
  cluster (the chart cannot discover them).
- Transparent capture is not available in worker Pods (needs NET_ADMIN), as
  with docker workers.
- MCP Pods keep no network (same reasons as P14a).
- Not exercised: multi-node clusters / ReadWriteMany storage, Calico/Cilium,
  gVisor RuntimeClass, IPv6.
