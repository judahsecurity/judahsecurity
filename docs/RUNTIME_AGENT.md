# Judah runtime agent (eBPF)

The runtime agent answers the exploitability questions an external scan
cannot: **is the vulnerable package on this host, is it loaded by a process,
and is that process running now?** Oracle already writes those questions as
preconditions (`components.<name>.installed`, `.used`, `.executing`), and
`precondition_verification.py` sorts them into the *needs host evidence* tier.
Until now nothing answered them. The agent does.

It is a single static Go binary for Linux. It reads `/proc` for a complete
snapshot and, when the kernel allows it, attaches eBPF programs that record
what happens between snapshots (short-lived processes, library loads,
connections). Without eBPF it still reports snapshots, which is the
*fallback* mode.

## What it collects, and what it never collects

| Collected | Why |
|---|---|
| Executable path of each process, its container ID, owning package and version | Which software runs |
| Shared libraries and native modules mapped executable by each process, with owning package | Which packages are loaded, not just installed |
| Listening sockets (protocol, address, port) and the process that owns each | Which service sits behind a scanned port |
| Outbound TCP connections: remote IP and port, the process, a count | Real host-to-host paths for the graph |
| Installed package inventory (dpkg, rpm, Python dist-info) per host and container | `installed` without guessing from banners |

Never collected: command-line arguments, environment variables, file
contents, network payloads, DNS names, user names, or anything a process
reads or writes. The agent does read package-manager metadata (dpkg lists,
Python `RECORD` files) and the first four bytes of package-owned files, to
tell compiled code from scripts; none of that content is sent. Arguments and environments routinely hold secrets, so they
are not read at all, not even redacted. As a result the agent does not
produce `runtime_flags.<process>` (those come from arguments).

## Enrollment and delivery

1. An organization admin creates an agent key of type `runtime_agent`
   (`POST /api/v1/ingest/api-keys`, `agent_type: "runtime_agent"`). Its only
   scope is `ingest:runtime`: it can submit host evidence for that one
   organization and nothing else. The key is stored hashed and shown once.
2. The agent is installed on the host with the key and the Judah URL, and
   runs as root (eBPF and `/proc/<pid>/maps` of other users need it).
3. Every interval (default 15 minutes) it sends one report over HTTPS:
   `POST /api/v1/runtime/reports` with `Authorization: Bearer tfasm_...` and a
   gzip-compressed JSON body. Nothing listens on the host. Failed reports are
   retried with backoff and the next window's report supersedes them.

Limits: 8 MiB compressed, 64 MiB decompressed, and the per-list caps below.
A report over a cap is rejected, not truncated, so the backend never treats a
partial list as complete.

## Report schema, version 1

```json
{
  "schema_version": 1,
  "agent": {"version": "0.1.0", "mode": "ebpf"},
  "host": {
    "host_id": "sha256 hex of /etc/machine-id",
    "hostname": "web-01",
    "ips": ["10.0.0.12"],
    "cloud_instance_id": "i-0abc...",
    "falcon_aid": "...",
    "os": "ubuntu 24.04",
    "kernel": "6.8.0-45-generic"
  },
  "window": {
    "started_at": "2026-12-22T10:00:00Z",
    "ended_at": "2026-12-22T10:15:00Z",
    "continuous_since": "2026-12-21T08:02:11Z",
    "lost_events": 0
  },
  "packages": [
    {"manager": "python", "name": "Pillow", "version": "13.0.0", "container_id": "8f3c...",
     "has_native_code": true}
  ],
  "processes": [
    {"key": "p:...", "exe": "/usr/local/bin/python3.12", "container_id": "8f3c...",
     "package": {"manager": "dpkg", "name": "python3.12", "version": "3.12.3-1"},
     "running": true, "first_seen": "...", "last_seen": "..."}
  ],
  "libraries": [
    {"path": "/app/.venv/lib/python3.12/site-packages/PIL/_imaging.cpython-312-x86_64-linux-gnu.so",
     "container_id": "8f3c...",
     "package": {"manager": "python", "name": "Pillow", "version": "13.0.0"},
     "process_keys": ["p:..."], "running": true, "first_seen": "...", "last_seen": "..."}
  ],
  "listeners": [
    {"protocol": "tcp", "address": "0.0.0.0", "port": 8000, "process_key": "p:..."}
  ],
  "connections": [
    {"protocol": "tcp", "remote_ip": "10.0.0.5", "remote_port": 5432,
     "process_key": "p:...", "count": 42, "first_seen": "...", "last_seen": "..."}
  ]
}
```

Field rules:

- `agent.mode` is `ebpf` when the eBPF collectors were attached for the whole
  window, otherwise `proc` (snapshot only).
- `host.host_id` is the SHA-256 of `/etc/machine-id`, so the raw ID never
  leaves the host. It identifies the host across reports and restarts.
- `window.continuous_since` is when eBPF tracing last started with no event
  loss since. It is `null` in `proc` mode. Lost events or an agent restart
  reset it.
- `process.key` is stable for one executable in one container on one host
  (`p:` + SHA-256 of `container_id`, `exe`, `host_id`). It is not a PID.
- `running` means present in the snapshot taken at `window.ended_at`.
  Entries seen only through eBPF during the window have `running: false`.
- `package` is `null` when no package manager claims the file. The agent
  never infers a package from a file name.
- `has_native_code` is `true` when the package owns at least one ELF file
  (a shared object or executable), `false` when it owns none, and `null` when
  the agent did not check. Only native code shows up as an executable mapping,
  so this decides whether absence can be claimed (see below).
- `connections` are outbound only (this host connected out). Loopback and
  link-local destinations are dropped.
- Caps: 50,000 packages, 5,000 processes, 20,000 libraries, 5,000 listeners,
  10,000 connections.

## How Judah turns reports into evidence

Each report is tied to one asset. Matching uses, in order: the Falcon AID
(assets imported from CrowdStrike), the cloud instance ID (Wiz/AWS imports),
then a hostname or IP that matches exactly one asset in the organization. A
host that matches nothing, or more than one asset, is stored and listed as
unmatched; it is never merged by a shared IP.

Oracle names components the way advisories do (`openssl`, `pillow`,
`log4j`); hosts name packages the way their package manager does
(`libssl3t64`, `python3-pil`, `liblog4j2-java`). Names are compared
lowercase with letters and digits only, and a component matches every
package `backend/app/services/component_aliases.py` lists for it, plus its
own name. A component without an entry also matches the distribution
conventions `python3-<name>`, `node-<name>` and `ruby-<name>`; a listed one
does not, so `git` never matches `python3-git` (GitPython). A package key
ending in `t64` (Debian's 64-bit time rename) also matches the key without
it. Presence of any member counts as presence of the component.

Judah writes verified signals on the asset with source `runtime_agent`:

| Signal | `true` when | `false` when |
|---|---|---|
| `components.<name>.installed` | the package is in the inventory | never: a name mismatch between ecosystems must not read as absence |
| `components.<name>.used` | a library or executable from the package was loaded in the last 24 hours | it is installed with native code, the host has been traced by eBPF continuously with no lost events for at least 24 hours, and nothing from the package was loaded |
| `components.<name>.executing` | a running process has it loaded at the latest snapshot | it is installed with native code and no running process has it loaded at the latest snapshot |

Absence is only claimed where the agent could have seen presence:

- A `proc` mode host never produces `used = false`, because a snapshot misses
  anything that started and stopped between snapshots.
- A package without native code (`has_native_code` not `true`) never reads as
  unused or not executing. Pure Python, Java or Node code is read by an
  interpreter and never appears as an executable mapping.
- A component with no matching package gets no answer at all. A missing
  alias must stay "unknown", not become "not installed"; add it to the alias
  table instead.
- Absence needs every installed member to have native code, and is never
  claimed for components the table marks `VENDORED` (OpenSSL, zlib, SQLite,
  expat, libxml2, curl, image codecs, Log4j and others). Those are often
  bundled or statically linked into Python wheels, Node, Go binaries or Java
  jars, where the agent sees the program run but cannot attribute the
  library inside it.

Only the components that open findings on the asset ask about are written,
because Oracle sends every verified signal to the model. The full inventory
stays on the host record, and a newly asked question is answered by the next
report.

`components.<name>.attacker_reachable` is deliberately not derived. A loaded
library in a process that listens on an internet-facing port shows that
network input reaches the process, not that it reaches the vulnerable code.

While the agent on an asset has reported in the last 2 hours, Oracle's
verification tasks for `components.<name>.installed`, `.used` and
`.executing` are planned in the **runtime agent** tier: answered passively at
the next report, instead of asking an analyst to approve an active check.
This needs no scan scope, because Judah sends nothing to the host.

Signals follow the existing verification rules: Oracle treats them as fresh
for 24 hours, and a changed value re-queues that asset's open findings for
Oracle, so OPES re-scores with the new evidence.

### Graph

Outbound connections whose remote IP belongs to exactly one asset in the same
organization become reachability edges:

```
(Asset)-[:CAN_REACH {hop:'runtime_connection', source:'runtime_agent', evidence:'observed', port}]->(Asset)
```

They are `observed`: the host actually made the connection. Like other
reachability edges they are pruned on the next full graph sync once the
connection stops being reported.

## Managing hosts

- `GET /api/v1/runtime/hosts` lists the organization's reporting hosts: match
  status and basis, mode, last report, continuous tracing start, lost events,
  list counts, executing components and listeners.
- `PUT /api/v1/runtime/hosts/{id}/asset` with `{"asset_id": 123}` links an
  unmatched or ambiguous host by hand; `{"asset_id": null}` unlinks it.
  Both are kept: automatic matching never overrides a manual decision.

## Running it

```sh
judah-runtime-agent --url https://judah.example.com --key-file /etc/judah/agent.key
```

| Flag | Default | |
|---|---|---|
| `--url` | | Judah base URL (HTTPS required unless `--insecure-http` for local testing) |
| `--key-file` | `/etc/judah/agent.key` | File holding the `tfasm_...` key (mode 0600) |
| `--interval` | `15m` | Report window |
| `--mode` | `auto` | `auto`, `ebpf` (fail if unavailable) or `proc` |
| `--once` | | Take one snapshot, send it, exit |
| `--dry-run` | | Print the report instead of sending it |

eBPF needs Linux 5.8 or later with BTF (`/sys/kernel/btf/vmlinux`) and
`CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_RESOURCE` (or root). In `auto` mode the
agent falls back to `proc` and says so in every report.
