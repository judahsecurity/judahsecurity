# Phase n7 "Android device access, KVM workers, multi-format RE"

Rows: T57, T58, P52. Builds on N2 (Android static surface and the P52
design note), P12 / P14a / P15 (sandbox containers, MCP container profiles,
Kubernetes backend), D4 (egress ledger, per-job uids) and N5 (gated shell
lines). ARTEX (`sandbox/adb_allow.go`, `sandbox/adbfilter.go`,
`sandbox/adbproto.go`, `cmd/artex-adb*`, `.env.example`,
`Dockerfile.mcp-rea`, `sandbox/rea`, `skills/rea`) was read for behaviour
only; nothing was copied.

| Row | State | Notes |
|---|---|---|
| T57 Controlled ADB access | DONE (flag, default off) | Endpoint registry, ADB protocol broker in probe-egress, pinned shim, gated commands, ledger audit. Tested against a fake adb server and a fake device over the real SOCKS listener; not against a real device or the real `adb` binary |
| T58 KVM passthrough | DONE (opt-in) | docker device + group, kube device-plugin resource or CharDevice hostPath, Helm values with guard rails |
| P52 Multi-format RE | PARTIAL | jadx MCP sidecar written (`deploy/mcp-rea`) and driven by `re_decompile` through the P22 registry; pure-Python fallback for APK/JAR/AAR/DEX/class and JS source maps. The image was not built or run here (no image pulls or downloads allowed), so the container path is verified only with the server script against a fake jadx. No IPA or WASM |

## T57 controlled ADB access

### Endpoint registry

`models/agent_adb.py` (`agent_adb_endpoints`), `services/agent/adb_access.py`,
`api/routes/agent_adb.py`, `components/settings/AdbEndpointsCard.tsx`
(Settings > Sandbox).

- An org admin registers an **adb server** (`mode=server`, default port 5037,
  with the device serials the agent may use; at least one is required) or a
  **device's adb over TCP** (`mode=device`, default 5555). Also:
  `allow_install`, `forward_ports` (device `tcp:<port>` streams),
  `push_prefixes` (default `/data/local/tmp/`, `/sdcard/`,
  `/storage/emulated/0/`), `enabled`.
- Validation: one host name or IP literal; names are resolved and every
  address checked. Always refused: cloud metadata names and addresses
  (169.254.169.254, 169.254.170.2, fd00:ec2::254, 100.100.100.200,
  `metadata.google.internal`, ...), link-local, multicast, unspecified,
  0.0.0.0/8, 240.0.0.0/4 and reserved space. Loopback (and `localhost`) only
  with `lab_loopback` and a reason, for an emulator next to probe-egress.
  Private LAN addresses are the normal case and are accepted. (Deviation from
  "no metadata unless permitted for a lab": metadata is never accepted, a lab
  has no use for it.)
- Every create / update (with a from/to diff) / delete is audited as
  `agent.adb_endpoint.*`; refused registrations are audited as
  `agent.adb_endpoint.refused` with outcome `denied`. Org-scoped; at most 50
  endpoints per org.

### Agent tool `adb`

`services/agent/device_re_tools.py` (mixin), `adb_access.plan / run`.

- One operation per call: `devices`, `shell`, `exec_out`, `logcat` (`-d`
  forced; `-c`, `-f`, `-G`, shell operators refused), `get_state`,
  `install` (only where the endpoint allows it), `push`, `pull`; on one
  registered endpoint and serial. Offered only with `AGENT_ADB_ACCESS` and
  the isolated sandbox.
- **Gate.** In the executor (`tools.py`, next to the PTY `gate_view`), an
  `adb` call is passed to the existing `confirmation_service.gate` (not
  modified) as what it runs on the device: `adb_shell` with
  `{"command": ...}` for shell / exec_out / logcat, `adb_install` for
  installs, `adb` otherwise. New default policy entries (`adb_shell`,
  `adb_install`, `adb`: `confirm`) in `project_settings`; orgs with a saved
  policy map keep theirs and can add them.
- **Pinning.** The job's ADB policy carries exactly the gated command
  (`commands`), so the broker refuses any other `shell:` / `exec:` command
  the job might send: a command the gate never saw cannot run.
- The job is a sandbox shell job (`adb -s <serial> shell '<cmd>'`) with an
  `adb` field: endpoint re-resolved and re-validated now, `ip:port`, mode,
  serials, the serial, commands, install / forward / push policy.

### Broker (probe-egress)

`probe_sandbox/adb_proto.py` (stdlib), `probe_sandbox/egress.py`.

- A SOCKS CONNECT from the job to the exact registered `ip:port` of its ADB
  policy is not relayed as raw TCP: it goes to `adb_proto.relay`. Without
  the policy, or to any other address / port, the normal scope rules apply
  (a private address is refused). HTTP proxying to the endpoint is never
  possible. A loopback endpoint may not name one of probe-egress's own ports.
- **Smart-socket protocol (adb server).** The first request is decided before
  the upstream is opened, so a refused request never reaches the server.
  Allowed: `host:version`, `host:features`, `host:devices[-l]` (answer
  filtered to the allowed serials), `host:list-forward` (answered empty
  locally), `host:transport:<serial>` / `host:tport:serial:<serial>` for an
  allowed serial (the transport id is relayed), `host-serial:<serial>:`
  `features|get-state|get-serialno|get-devpath`. Refused: foreign serials,
  `transport-any/usb/local/id`, `host:kill`, `connect`, `disconnect`,
  `pair`, `mdns`, `track-devices`, any `forward` / `killforward` /
  `reverse` (forwards are set up on the remote server), anything else.
- **Device services** (after a transport, or in an `OPEN`): refused always:
  `reboot*`, `tcpip:`, `usb:`, `root:`, `unroot:`, `remount:`,
  `disable-verity:` / `enable-verity:`, `reconnect`, `backup:`, `restore:`,
  `jdwp`, `track-*`, `sideload`, `reverse:`, `dev:`, `local*:`,
  interactive shells (no command to gate), and shell commands that reboot,
  restart adbd, switch adbd to TCP, remount or change verity. Installs
  (`pm install*`, `cmd package install*`, `abb_exec:package\0install*`)
  only with the task's `allow_install`. `shell:` / `shell,v2,...:` /
  `exec:` only with an approved command (exact match). `sync:` allowed with
  a streaming parser: pulls / stats / lists pass, pushes (`SEND`, `SND2`)
  only under the push prefixes (no `..`); a violation cuts the stream.
  `framebuffer:` allowed (read only). `tcp:<port>` only for
  `forward_ports`.
- **Transport protocol (device adb over TCP).** CNXN / AUTH pass; every
  client `OPEN` is classified (a refused one gets `CLSE` from the broker and
  never reaches the device); `WRTE` only on streams the broker let open,
  sync streams through the same parser; `STLS` ends the connection (TLS
  could not be inspected); a device-initiated `OPEN` (reverse) gets `CLSE`.
- Each decision is recorded as `allow_adb` / `deny_adb` (kind, request,
  reason, serial) in the job result `adb.decisions` (200 max).
- Connections count against the job's TCP budget and request ceiling and are
  listed as streams like other SOCKS connections.

### Sandbox shim

`probe_sandbox/adb_shim.py`, installed as `/opt/prowl-adb/bin/adb` in the
runner image (`Dockerfile`). probe-runner puts that directory first on
`PATH` only for a job with an ADB policy and exports `PROWL_ADB_ENDPOINT`,
`PROWL_ADB_MODE`, `PROWL_ADB_SERIAL`, `PROWL_ADB_SOCKS`, `ANDROID_SERIAL`
(validated again by the runner; forwarded unchanged to docker / kube
workers). The shim connects only through the job's SOCKS credential to the
broker; `-H` / `-P` / `-L` and `ADB_SERVER_SOCKET` are ignored and `-s` must
name the job's serial. Built-in client: devices, shell, exec-out, logcat,
get-state / get-serialno, install (streamed `cmd package install -S`),
push / pull (sync). If `PROWL_ADB_REAL` names a real adb client (not
shipped: no downloads here), it runs behind a loopback tunnel over the same
SOCKS path (server mode). Device mode with ADB key authentication is not
implemented in the built-in client (it says so); register the adb server the
device is attached to instead.

### Audit in the egress ledger

`egress_ledger.record_adb` keeps the session's ADB decisions (bounded) and
counts a `deny_adb` as an egress denial of `adb:<endpoint>` (egress card,
agent note). Refusals made by the backend before a job is sent (unknown
serial, disallowed install, bad logcat args) are recorded the same way.
`GET /agent/sessions/{id}/adb` (viewer, org-checked) lists them; the egress
snapshot has an `adb` list.

## T58 KVM passthrough

`probe_sandbox/container_backend.py`, `kube_backend.py`, Helm chart,
`docker-compose.sandbox-kvm.yml`.

- `PROBE_WORKER_KVM=1` (runner env): docker workers get
  `Devices: [/dev/kvm rwm]` and `GroupAdd` (`PROBE_WORKER_KVM_GID`, else the
  device's own gid). The dispatcher checks that `PROBE_WORKER_KVM_DEVICE`
  (default `/dev/kvm`) is a character device before creating a worker and
  refuses otherwise. All other hardening is unchanged (non-root, no
  capabilities, read-only root, no-new-privileges). The compose overlay bind
  mounts the node read-only into the dispatcher for the check (no cgroup
  permission: it cannot open it).
- Kubernetes: `PROBE_KUBE_KVM_MODE=resource` (default) requests one unit of
  `PROBE_KUBE_KVM_RESOURCE` (default `devices.kubevirt.io/kvm`, from a KVM
  device plugin) and keeps Pod Security `restricted`; `hostpath` mounts
  `/dev/kvm` with `type: CharDevice` (the kubelet refuses the Pod on a node
  without it). `PROBE_WORKER_KVM_GID` becomes `supplementalGroups`. MCP Pods
  never get it.
- Helm `sandbox.worker.kvm` (`enabled`, `mode`, `resource`, `gid`) with a
  security note in `values.yaml`. hostpath mode with a `restricted` sandbox
  namespace fails to render (Pod Security would reject the Pods); the
  admission policy then allows exactly one host path, `/dev/kvm` as a
  CharDevice, for workers only. `deploy/helm/test/check.sh` gained two refusal
  cases; all profiles still lint, render and pass kubeconform.
- Security: KVM is a large kernel attack surface reachable from model-written
  code. Use dedicated, tainted nodes / hosts (nodeSelector + tolerations).

## P52 multi-format reverse engineering

- **Sidecar** (`deploy/mcp-rea/Dockerfile`, `server.py`): Temurin JRE +
  jadx release archive pinned by `JADX_SHA256` (the build fails without it),
  uid 65534, stdio MCP server (standard library). Tools: `upload` (base64
  chunks, 512 KiB, because the relay caps a request at 1 MB; 24 MiB input
  cap), `open`, `classes`, `decompile` (one class via `--single-class`, so the
  64 MiB `/tmp` never holds a whole tree), `search` (regex over up to 20
  decompiled classes), `manifest`, `close`. Class names are validated before
  they reach jadx; outputs are clipped.
- **Profile**: template `rea` (`mcp_containers.TEMPLATES`,
  `GET /admin/sandbox/mcp-profile-templates`): image `prowl-mcp-rea:1`,
  2048 MB. An admin creates the profile from it; the P22 registry then offers
  `ctr-rea` per session, org-scoped and specialist-checked as before.
- **Tool `re_decompile(path, classes, filter, pattern)`**: reads the file
  from the session workspace, uploads it in chunks through
  `mcp_registry.call`, decompiles up to 5 classes, optionally searches, and
  closes the job. Without a `ctr-rea` server it runs `re_archive` and says why.
- **Fallback (pure Python, `services/reverse/`)**:
  - `re_archive(path)`: APK / JAR / AAR (nested `classes.jar`) / DEX / class
    file: dex `string_ids` / `type_ids` / `class_defs`, class-file constant
    pools (all tags, wide constants), class inventory, package counts, string
    constants (type noise dropped), URLs. Zip-bomb ratio, member, per-member
    and total-read caps; every skip listed.
  - `re_sourcemap(path)`: `sourceMappingURL` (`//#`, `//@`, `/*# */`, last
    wins), inline `data:` maps (base64 or percent-encoded), a `.map` next to
    the bundle in the workspace, a `.map` given directly, index maps with
    inline sections. Remote maps are never fetched. Paths are normalised so
    they cannot leave the output directory (schemes, `..`, absolute roots,
    unsafe characters, duplicates). Caps: 5000 sources, 2 MiB each, 64 MiB
    total. Sources are written under `artifacts/re/<sha12>/src/`.
- **Evidence and facts**: each RE result is saved as a workspace artifact,
  recorded in the evidence store (`evidence_id` in the result) and summarised
  as a fact (`source=tool_output`, `origin=ingest`) whose `evidence_ids` cite
  it.

## Flags

| Flag | Default | Why |
|---|---|---|
| `AGENT_ADB_ACCESS` | **off** | New device-control surface; needs the isolated sandbox |
| `AGENT_RE_TOOLS` | on | Read-only workspace analysis, no traffic, additive |
| `PROBE_WORKER_KVM`, `PROBE_WORKER_KVM_GID`, `PROBE_WORKER_KVM_DEVICE` (runner) | off / device gid / `/dev/kvm` | Opt-in device exposure |
| `PROBE_KUBE_KVM_MODE`, `PROBE_KUBE_KVM_RESOURCE` (runner) | `resource`, `devices.kubevirt.io/kvm` | How kube workers get KVM |
| `PROWL_ADB_REAL` (runner image) | unset | Optional real adb client behind the broker |
| Helm `sandbox.worker.kvm.*` | disabled | Chart side of T58 |

`re_decompile` additionally needs `AGENT_MCP_CONTAINERS`, the docker or
kubernetes sandbox backend and the `rea` profile.

## API

```
GET    /agent/adb/endpoints                       viewer
POST   /agent/adb/endpoints/validate              admin (dry run)
POST   /agent/adb/endpoints                       admin, audited (refusals too)
PUT    /agent/adb/endpoints/{id}                  admin, audited
DELETE /agent/adb/endpoints/{id}                  admin, audited
GET    /agent/sessions/{id}/adb                   viewer (allow_adb / deny_adb)
GET    /admin/sandbox/mcp-profile-templates       admin
probe-egress POST /run: optional "adb" policy; result "adb": {endpoint, serial, decisions}
probe-runner POST /run: optional "adb": {endpoint, mode, serial}
```

Tools: `adb`, `re_archive`, `re_sourcemap`, `re_decompile` (TOOL_PHASE_MAP:
all phases; docs in the informational tools block).

## Shared files touched

`backend/app/main.py` (model import, router), `backend/app/core/config.py`,
`backend/app/services/agent/tools.py` (mixin, tool map, gate hook),
`prompts.py` (docs, phase map), `custom_probe.py` (result passthrough),
`egress_ledger.py`, `mcp_containers.py`, `api/routes/sandbox_control.py`,
`models/project_settings.py`, `probe_sandbox/egress.py`, `runner.py`,
`container_backend.py`, `kube_backend.py`, `Dockerfile`, the Helm chart,
`frontend/src/lib/api.ts` (types + 4 methods),
`frontend/src/app/settings/sandbox/page.tsx` (one card).

## Left out

- No real device, emulator or `adb` binary here: the broker, shim and
  egress path are tested with a fake adb server and a fake transport-protocol
  device (also through the real SOCKS listener), and the runner / worker
  wiring by unit tests only.
- The built-in shim client does not do ADB RSA authentication (device mode
  against a device that requires a key); no interactive shell, no
  `adb forward` (server-side forwards are refused by design), no
  `install-multiple`.
- `adb` jobs run one command each; scripts in `sandbox_shell` jobs cannot use
  adb (their jobs carry no ADB policy, so the endpoint is refused).
- Pulled files stay in the sandbox task workspace (when the run has one); they
  are not copied to the session workspace beyond the existing text snapshot.
- P52: the sidecar image was not built (no image pulls or downloads); IPA,
  WASM and resource decoding beyond jadx's manifest are not covered; the
  fallback does not decompile.
- KVM on Kubernetes was not exercised on a cluster with a KVM device plugin.

## Tests

`backend/tests/test_n7_adb_broker.py` (77: framing, policy validation, every
refused host request and device service, sync filter byte by byte, broker in
server and device mode with fakes, shim commands, egress SOCKS end to end,
runner env), `test_n7_adb_access.py` (37: endpoint validation, planning,
gate view, executor gate wiring, run + ledger, routes with audit and org
isolation), `test_n7_kvm.py` (13 incl. parametrised: docker and kube specs, device check, Helm
renders), `test_n7_reverse.py` (16: dex / class / archive parsing, zip
bomb, source maps, the jadx MCP server against a fake jadx, the rea template,
the RE tools with evidence and facts). Full suite: 4509 passed, 39 skipped, 1 failed
(the timing-flaky `harness/tests/test_signal_escalation.py::test_compare_requests_automatically_queues_proof`, unrelated; 5/5 passes on rerun).
