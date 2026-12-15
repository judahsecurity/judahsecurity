# s2: sandbox control

Rows T12, T14, T37, T40, T57.

This batch closes gaps in how the probe sandbox is controlled and observed.
ARTEX was used only as a source of ideas for what to check. All code and text
here were written independently.

## 1. Emergency stop fails closed (T40)

`kill_switch.state(org)` now reports whether the state is known. If the
database cannot be read, the last successful read is used for up to 60
seconds (`FALLBACK_MAX_AGE_SECONDS`). After that the org counts as halted with
an "unknown" state. New agent runs, queued runs, revived runs, custom probes
and orchestrator jobs are refused with a message saying the emergency stop
state could not be verified. The API returns HTTP 503 for that refusal.

The non-blocking cached check used by the agent loop's checkpoint does not
stop a run that is already going when the cache is cold. Only new work fails
closed.

## 2. Worker network and isolation self-test (T37)

- **Internal network required.** Before a docker worker is created, the
  runner asks the Docker Engine for its network. The worker is refused if the
  network name is empty, the network does not exist, the lookup fails, or
  the network is not `Internal`. The Kubernetes backend is unchanged; it
  relies on NetworkPolicies.
- **Public egress lane in the self-test.** The isolation self-test also tries
  to reach public addresses directly, bypassing the proxy
  (`AGENT_SANDBOX_SELFTEST_PUBLIC_TARGETS`, default
  `1.1.1.1:80,8.8.8.8:443,[2606:4700:4700::1111]:80,1.1.1.1:53/udp,8.8.8.8:53/udp`,
  at most 8). A TCP target counts as reachable only if a plain HTTP request
  gets an answer. A UDP target counts only if a DNS query gets a matching
  reply with rcode 0. A bare connect does not count, so a transparent
  capture layer does not cause false failures.
- **Self-test required by default.** `AGENT_SANDBOX_REQUIRE_SELFTEST` now
  defaults to true, also in `docker-compose.yml`. Sandbox jobs are refused
  only when the self-test result is "failed". A self-test that has not run or
  could not run does not block jobs.
- Per-session internal networks were not added (see "Left out").

## 3. Runner reap fails closed (T37)

`/proc` errors other than "process gone" (ENOENT/ESRCH) now raise during a
reap. Before, they were ignored, so a scan could miss processes. When the scan
fails:

- the reap result carries `remaining: -1` and an `error`;
- the job result is `ok: false` with `reap_error`;
- the job's uid is quarantined: it stays reserved and is not handed to a new
  job. It is scanned again on release and when a uid is claimed, and is freed
  only after a clean scan finds it idle;
- a uid claim returns no uid (so the job is refused) when the scan itself
  fails.

## 4. S3 archive prefix confinement (T37)

`AGENT_RUN_ARCHIVE_S3_PREFIX` is validated when the store is created. A bad
prefix raises an error naming the setting. One trailing slash is ignored.
Every key used for put, fetch and delete must be well formed (no empty, `.` or
`..` segment, no leading slash, no backslash or control characters, at most
1024 characters) and must sit under `prefix/`. Other keys are refused.

## 5. ADB wait-for-device (T57)

The broker now allows `wait-for-device` and the `-any-`, `-usb-` and `-local-`
variants. A bare `host:wait-for-*` request is rewritten to the job's pinned
serial. It is refused if the job allows several serials and none is pinned. A
`host-serial:` request for a serial the job does not allow is still refused.
The broker waits at most 90 seconds (`WAIT_FOR_DEVICE_SECONDS`) for the
device; after that it sends a FAIL saying the device did not come online.
Other wait states (such as `recovery`) are refused.

The in-sandbox `adb` shim supports `adb wait-for-device` in server mode. In
device mode it returns once the device handshake succeeds.

## 6. Frida and port forwarding (T57)

The full runner toolbox (`PROBE_WITH_FRIDA=1`, the default build argument)
installs Frida from `backend/probe_sandbox/requirements-frida.txt` with
`pip install --require-hashes --only-binary :all:`. Every package is pinned by
version and hash: frida 17.32.0 and frida-tools 14.13.2 with their
dependencies. Set `PROBE_WITH_FRIDA=0` to leave it out.

How frida-server ports map to `forward_ports`:

1. frida-server listens on the device, by default on tcp 27042.
2. The device endpoint's `forward_ports` in the ADB registry must include
   27042. A port not listed is refused by the broker.
3. Inside the sandbox, run `adb forward tcp:27042 tcp:27042`. The shim binds
   127.0.0.1:27042 in the job's container and, for each connection, opens
   `tcp:27042` on the device through the broker. `tcp:0` picks a free local
   port and prints it.
4. Connect with `frida -H 127.0.0.1:27042 ...` or `frida-ps -H 127.0.0.1:27042`.

Real `adb forward` requests sent to the adb server are still refused by the
broker; forwarding is done by the shim, one broker-checked stream per
connection. It works only in server mode.

## 7. UDP capture as evidence (T12)

When an org sets `udp_capture_bytes` (off unless set; capped by
`AGENT_UDP_CAPTURE_MAX_BYTES`, default 4096, hard ceiling 65535), the SOCKS5
UDP relay keeps a preview of each datagram sent and received. Text is
redacted the same way as other traffic. Binary data is shown as hex with any
secret-shaped spans masked. Limits: 100 flows per job, 50 previews per flow
and direction, 1 MiB per job; anything beyond is counted as dropped.

Each flow becomes a traffic row with method `UDP`, URL `udp://host:port` and
source `socks_udp`. The traffic page can filter on it and shows a UDP tab
with the previews. UDP rows are left out of HAR exports. The new column
`udp_capture_bytes` is added through the ALTER TABLE list in `main.py`.

## 8. Streaming through the relay (T14)

Before, the egress relay read a whole response before passing it on, so
Server-Sent Events and long chunked responses stalled until the socket
timeout. Now the relay reads the response head and decides:

- **Streamed:** SSE (chunked, sized or length-less), chunked responses and
  length-less responses that end when the connection closes. Bytes go to the
  client as they arrive. A copy is recorded with bounded decoding (chunked,
  gzip/deflate), a 256 KiB body cap, and for SSE up to 500 events of at most
  4 KiB each, redacted, with time offsets.
- **Buffered as before:** sized non-SSE responses, HEAD/204/304/1xx, and any
  chunked response that a response body rewrite rule needs to see.

A stream ends when it is idle for 60 seconds (`PROBE_STREAM_IDLE_SECONDS`),
after 300 seconds in total (`PROBE_STREAM_MAX_SECONDS`), when the job ends or
is revoked, or when either side closes. The traffic row records the stream
mode, how it ended, its length and whether it was truncated. Pacing is
released once the head has been sent.

Settings: `AGENT_SANDBOX_HTTP_STREAMING` (backend, on) turns streaming off per
job; `PROBE_HTTP_STREAMING` (relay, on) turns it off for the whole relay.

## Flags and defaults

| Setting | Default | Notes |
|---|---|---|
| `AGENT_SANDBOX_REQUIRE_SELFTEST` | **true (changed)** | refuses jobs only after a failed self-test |
| `AGENT_SANDBOX_SELFTEST_PUBLIC_TARGETS` | see section 2 | at most 8 targets |
| `AGENT_UDP_CAPTURE_MAX_BYTES` | 4096 | ceiling; org `udp_capture_bytes` is off unless set |
| `PROBE_UDP_CAPTURE_MAX` | 4096 | relay-side cap |
| `AGENT_SANDBOX_HTTP_STREAMING` | true | additive; off restores buffering |
| `PROBE_HTTP_STREAMING` | true | relay-wide switch |
| `PROBE_STREAM_IDLE_SECONDS` / `PROBE_STREAM_MAX_SECONDS` | 60 / 300 | |
| `PROBE_WITH_FRIDA` (build arg) | 1 | full toolbox only |
| `WAIT_FOR_DEVICE_SECONDS` (constant) | 90 | |
| emergency stop fallback (constant) | 60 s | |

## Behaviour changes

- Docker workers refuse a missing or non-internal network.
- An unreadable emergency stop state refuses new work (HTTP 503 at the API).
- The isolation self-test is required by default and checks direct public
  egress.
- A failed reap marks the job failed and keeps its uid reserved.
- S3 archive keys outside the prefix are refused; a bad prefix fails at start.
- ADB wait-for-device is allowed; the shim supports `adb forward`.
- SSE, chunked and length-less responses stream through the relay.

## Left out

- Per-session internal docker networks. Workers share the configured internal
  network.
- `adb forward` in device mode, and real `adb forward` through the adb server.
- The runner image with Frida was not built here (no Docker daemon). The
  pinned requirements were installed with `--require-hashes` in a scratch
  virtualenv, and frida imported.
- Response body rewrite rules are not applied to streamed bodies; header
  rules still apply.
- UDP evidence keeps previews only, not full datagram blobs.
