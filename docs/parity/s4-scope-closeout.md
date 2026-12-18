# s4: scope close-out

This phase closes six items r1, r2 and m3 left open. Each fix fails closed
and has a regression test that fails without it. No ARTEX code or text was
used.

## 1. Four more services refuse without a scope

m3 held `chatbot_detection_service`, `wappalyzer_service`, `http_service`
and the LLM red-team scanner to a scope only when the caller passed one.
They now follow r1's rule: no scope, no request.

### `target_scope`

- **`resolve_fetch_policy(scope=None, extra_hosts=(), *, service)`** returns
  the policy for one call:
  - an explicit `OrgTargetScope` (wrapped by `org_fetch_policy`, with the
    approved hosts) or `FetchPolicy` wins;
  - otherwise the ambient `platform_scope`;
  - with neither, it raises `PlatformScopeMissing` before any lookup or
    request.
- **`policy_client_kwargs(policy, *, verify, asynchronous)`** gives the
  httpx options for a policy: `trust_env=False`, the pinned transport (or
  the policy's explicit proxy) and the per-hop check. `platform_client_kwargs`
  and `platform_sync_client_kwargs` now use it.

### Services

| Entry point | Without a scope |
|---|---|
| `ChatbotDetectionService.detect_url` | raises `PlatformScopeMissing` |
| `WappalyzerService.analyze_url`, `analyze_url_sync` | raises |
| `HTTPService.probe_url`, `probe_host`, `probe_hosts` | raises |
| `HTTPService.get_ssl_info` | raises; with a scope it checks the host first and connects through the policy's pinner (`connect_pinned`) instead of `socket.create_connection` |
| LLM red team `run_scan`, `discover_chat_endpoints`, `send_payload` | raises. A caller passes both the per-hop hook and the pinned transport factory, or runs inside `platform_scope`. A transport factory alone is not a scope. |

All four accept an `OrgTargetScope` or a `FetchPolicy` as `scope`.

### Callers

- **Routes** (`/discovery/technology`, `/assets/{id}/scan-technologies`,
  `/llm-red-team/discover` and `/scan`): unchanged; they already pass the
  organization's scope (403 when unreadable).
- **Technology scan service** (API, worker, external discovery): now always
  passes its loaded scope (it already refused when the scope was unreadable).
- **Discovery `/full`**: unchanged; it passes the organization's scope.
- **Agent `execute_llm_red_team`**: runs inside
  `platform_scope(self._platform_fetch_policy())`: the run's assessment
  scope, the organization's scope (hosts approved for the run skip only that
  check), the assessment pinner or the assessment proxy. Before, it used the
  organization scope only.
- **Scanner worker LLM red-team job** (`handle_llm_red_team`): **was not
  scoped at all**; it now runs under the organization's scope
  (`_org_platform_scope`, the job fails when the scope cannot be read).
- **MCP `execute_wappalyzer`**: uses `_tenant_fetch_policy()` like r1's
  wrappers. With no calling organization (or an unreadable scope) it returns
  `scope_unavailable`. Before, no organization meant an unscoped fetch. The
  now-unused `_tenant_scan_scope` helper was removed.

### Tests

`test_r1_pinned_clients.py::test_no_scope_no_fetch` gains twelve entry
points (the four services, both chatbot render modes, the sync Wappalyzer
wrapper, every HTTP service method, the three red-team entry points and the
"factory only" case). `test_every_client_in_the_scoped_services_takes_the_policy`
now covers the four modules, checks every `httpx.Client` / `AsyncClient`
call (not only `with` blocks) and fails on a raw `socket.create_connection`.
`test_s4_scope_closeout.py` checks the worker and agent red-team calls sit
inside their scope blocks.

## 2. Upstream proxy for the CLI egress proxy

r2's pinning proxy connected directly, so a deployment behind a corporate
proxy had to set `CLI_EGRESS_PINNING=false`. It can now chain.

| Setting | Default | Effect |
|---|---|---|
| `CLI_EGRESS_UPSTREAM_PROXY` | `""` | `""`: direct (r2). `http://[user:pass@]host:port`: that proxy. `env`: the backend's own `HTTPS_PROXY` / `HTTP_PROXY`. `assessment`: `AEGIS_ASSESSMENT_PROXY_URL`. |
| `CLI_EGRESS_UPSTREAM_RESOLVE` | `false` | CONNECT by name and let the upstream resolve (see below). |

**Address mode (default).** Admission is unchanged: scope, never-list, one
lookup through the job's pinner, every address judged. The proxy then opens
`CONNECT <checked-ip>:<port>` through the upstream (with `Proxy-Authorization`
from the URL's userinfo) instead of a direct socket, and relays the tunnel.
The tool's own TLS runs end to end inside it, so SNI and the certificate
check keep the original name, and the upstream never chooses the address.
Plain-HTTP forwards go through the same tunnel. Through an upstream, the
upstream's answer is read byte by byte, so nothing the target sends first is
lost.

**Name mode (`CLI_EGRESS_UPSTREAM_RESOLVE=true`, explicit).** For networks
where the backend cannot resolve public names. The name must still pass the
scope and the never-list (`localhost`, `*.internal`, metadata names), and a
bare address still goes through the address policy, but the proxy sends
`CONNECT <name>:<port>` and the upstream resolves it. **Weaker:** the
address the upstream picks is not judged, so rebinding and private-address
protection do not hold for names in this mode.

**Fail closed.** A setting that names no usable proxy (`https://`,
`socks5://`, a path, `env` with no proxy variable, `assessment` with no
assessment proxy) does not fall back to direct egress: the job's proxy
refuses every connection (`upstream proxy unusable: ...`). An upstream that
refuses a CONNECT gives the tool a 502 (or a SOCKS failure).

Only HTTP upstreams with CONNECT are supported (no TLS to the upstream, no
SOCKS upstream). An upstream that MITMs TLS (the assessment proxy) needs the
tool to trust its CA, as for any other client of that proxy.

Tests (`test_s4_cli_egress_upstream.py`, against a local fake upstream and
real curl): forward, CONNECT and SOCKS5 through the upstream reach the
checked address and the upstream sees only `CONNECT <ip>:<port>`; a TLS
server sees the original name as SNI and curl verifies the certificate for
it; redirects to metadata, loopback, `localhost` and out-of-scope names never
reach the upstream; upstream credentials; a refusing upstream; name mode
(name sent, backend never resolves, out-of-scope and local names refused,
unchecked addresses refused); settings parsing; a bad setting refuses all.

## 3. Legacy discovery assets re-checked

`services/legacy_scope_recheck.py`, run once per API start off the event
loop (`LEGACY_DISCOVERY_SCOPE_STARTUP_CHECK`, default on; tests set it off in
`conftest.py` and drive it directly).

**Which assets.** In-scope assets with `discovery_source` in:

- `tldfinder`: Discovery `/full` before m3 added every tldfinder host in
  scope;
- `android_surface`: the Android ingest before q3 (bugs 6 and 7 of
  `q3-android-depth.md`) created in-scope host and API-endpoint assets for
  never-list names, inventory-excluded hosts, run-scope-only hosts and hosts
  admitted while RoE had no accepted document;

plus their auto-discovered descendants (`parent_id` chain, any non-empty
`discovery_source`). Assets a person added (`discovery_source` empty) are
never judged.

**How.** Such an asset covers itself: `OrgTargetScope` counts every in-scope
asset. So the organization's scope is loaded, the hosts only these assets
contribute are removed from it, and each asset is checked against what is
left (other assets, netblocks, RoE rules, exemptions, rules, never-list). An
asset that fails gets `in_scope=False`, a `metadata_.scope_note` naming the
source and the reason, and an audit row
`asset.legacy_scope_recheck.marked_out_of_scope` (actor `startup_check`,
capped at 200 per organization plus a summary row). The org's cached scope is
invalidated. **Nothing is deleted.**

**Once per asset.** Every judged asset (kept or not) gets
`metadata_.legacy_scope_recheck` and is skipped afterwards, so a person who
puts one back in scope is not overruled at the next start. An organization
whose scope cannot be read, or whose only refusal is the transient "RoE
enabled without an accepted document", is left unmarked for the next start.

## 4. Nuclei tcp / ssl templates on checked addresses

r2 excluded `tcp,ssl,websocket,javascript` templates in every job because
they dial by themselves. Now (`CLI_EGRESS_NUCLEI_NETWORK_TEMPLATES`, default
on; off restores r2):

- **`cli_egress.wire`** gives nuclei one `-ept` (the caller's own `-ept` /
  `-exclude-type` values are merged into it and the caller's flags removed).
  When every target (`-u`, `-target`, `-l`, `-list`) is an IP, `ip:port`,
  `[v6]:port` or range that this job checked (the scope covers it, or the
  job's pinner handed it out for an admitted name, or it was vouched for),
  the `-ept` is `websocket,javascript` and tcp / ssl templates run against
  exactly those addresses. Otherwise it stays `tcp,ssl,websocket,javascript`.
- **At launch** (`apply_env`), a nuclei argv that could run websocket or
  javascript templates is refused, and one that could run tcp / ssl
  templates is refused unless its targets pass the same check. Repeated
  `-ept` / `-pt` flags are read pessimistically (a protocol counts as
  excluded only if every `-ept` names it), so the check does not depend on
  how nuclei merges repeated flags.
- **Platform scans** (`NucleiService.scan_targets`, worker and routes): when
  some targets are names, a second pass runs with `-pt tcp,ssl` on the
  addresses those names were pinned to (`cli_egress.pin_network_targets`;
  explicit ports kept). Its findings take the name back in `host` (the
  address stays in `ip` and `matched_at`). The summary carries
  `network_templates_pass` (`targets`, `findings`, names refused).
  "No templates" from that pass is not reported as an error. Scans whose
  targets are all addresses (netblocks, IP assets) run once with tcp / ssl.

**What runs where, inside a job:**

| Template type | Name targets | Checked-address targets |
|---|---|---|
| http, headless, dns, file, code, whois | as r2 (http through the proxy) | as r2 |
| tcp (network), ssl | second pass on the pinned addresses (platform scans); refused for agent calls that name hosts | run, dialling exactly those addresses |
| websocket | never | never (they resolve `{{Hostname}}` URLs themselves) |
| javascript | never | never (a script can dial any host) |

A tcp / ssl template that names a fixed host of its own (rather than the
target) is not held by this; the official corpus uses the target
(`{{Hostname}}` / `{{Host}}`).

## 5. PTY ring-buffer flake

**Can the marker be missed?** Not by the ring: DONE is the last output and
the ring drops the oldest bytes first, so it never splits it. The old test
did poll a copy of the ring every 50 ms against a 20 s wall clock, so it
could not tell "slow" from "the reader stopped", and one way the reader
does stop was a real product bug:

**`select()` cannot watch a descriptor numbered 1024 or more.** The PTY
reader's `select.select` then raised `ValueError`, which the loop treats as
the end of the shell: no output is ever fed, the shell reads as exited, and
a waiter for DONE waits until its deadline. Reproduced by holding 1100
descriptors open: the shell read as exited before the first command.

Measured in this suite at `-n 3` (a probe plugin recording the lowest free
descriptor before every test): at most 58, and 27 in the n5 file. So this
is probably not what r1's overloaded `-n 8` run hit; that one is most
likely plain CPU starvation of the reader. Both are now handled:

- **Product fix.** `probe_sandbox/pty_shell.py` (reader and writer) uses a
  poll-based `_poll_ready` helper. The same `select` pattern was in every
  relay loop, where a long-lived process with many connections cut
  connections as if the peer had closed. Also fixed:
  - `probe_sandbox/egress.py`: HTTP/WebSocket relay, SOCKS TCP relay, the
    plain pipe, SOCKS UDP association;
  - `probe_sandbox/runner.py` `_pipe`; `probe_sandbox/adb_proto.py` (both
    relays);
  - `app/services/cli_egress_proxy.py` relay.
- **Deterministic test.** `test_ring_buffer_drops_oldest_and_strips_ansi`
  now feeds the ring directly (400 lines plus the marker, in 1000-byte
  reads) and checks the dropped count exactly, the tail, the 4096-byte cap,
  the single cursor and ANSI stripping. No shell, no clock.
- **Real-pty check kept** as `test_real_pty_output_overflows_the_ring`: it
  waits on the shell's condition (woken by every byte fed, no polling
  window) with the same 20 s bound, and fails at once with a clear message
  if the reader stops. It passed three times under eight CPU burners on four
  cores.
- **Regression tests:** a shell whose pty fd is above 1024
  (`test_shell_works_when_its_pty_fd_is_above_select_limit`); the CLI
  egress relay with descriptors above 1024 (curl through the proxy); every
  `_poll_ready` helper on a socket above 1024, and no `select.select(` left
  in those modules.

## 6. Network guard: name lookups

`backend/tests/conftest.py` now also wraps `socket.getaddrinfo`,
`gethostbyname`, `gethostbyname_ex` (kind `dns`) and `gethostbyaddr`
(`dns-reverse`). A lookup of a non-loopback name raises `socket.gaierror`
(as a failed lookup in this sandbox did before) and is recorded, and the
autouse `_no_network` fixture fails the test, as for connections. Allowed:
`localhost` and the loopback names, `*.localhost`, literal addresses (no
lookup; connecting to them is still guarded), `None`, this machine's own
host name, and `testserver` / `testclient` (Starlette's in-process client).
`@pytest.mark.allow_network` turns it off for one test. Asyncio's
`loop.getaddrinfo` goes through it too.

**What tripped it:** four tests (`test_agent_external_candidates.py`
three times, `test_operator_control_routes.py` once) looked up `neo4j`, the
default `NEO4J_URI` host: the agent's EvoGraph driver tries to connect on a
code path those tests run. The same tests also had libpq look up `db`, the
default `DATABASE_URL` host, which the guard cannot see (libpq resolves in
C). Fixed in `conftest.py` by pointing both defaults at a closed loopback
port (`127.0.0.1:1`): the attempt is refused at once, no name is looked up.
Nothing else in the suite tripped it.

## Flags

| Setting | Default | Effect |
|---|---|---|
| `CLI_EGRESS_UPSTREAM_PROXY` | `""` | item 2 |
| `CLI_EGRESS_UPSTREAM_RESOLVE` | `false` | item 2, weaker name mode |
| `CLI_EGRESS_NUCLEI_NETWORK_TEMPLATES` | `true` | item 4 |
| `LEGACY_DISCOVERY_SCOPE_STARTUP_CHECK` | `true` | item 3 |

The defaults that are on are security fixes or restore coverage under the
same pinning guarantee; none changes the agent loop.

## Behaviour changes

- Chatbot detection, Wappalyzer, the HTTP service and the LLM red-team
  scanner refuse a call with no scope (no fallback). Chatbot detection never
  renders in a headless browser now (it only did without a scope).
- The worker's LLM red-team job is held to the organization's scope and
  fails when it cannot be read.
- Agent `execute_llm_red_team` is held to the run scope as well as the
  organization scope.
- MCP `execute_wappalyzer` needs a calling organization.
- `HTTPService.get_ssl_info` is scope-checked and pinned.
- With `CLI_EGRESS_UPSTREAM_PROXY` set, network CLIs in jobs leave through
  that proxy.
- At the first start, legacy tldfinder / Android assets outside the scope
  become `in_scope=false` (reviewable, audited, not deleted).
- Nuclei in jobs runs tcp / ssl templates again on checked addresses
  (platform scans add a second pass); a nuclei argv with its own `-ept` is
  rewritten to one merged `-ept`; a launch that could run websocket /
  javascript templates, or tcp / ssl templates on names, is refused.
- Relays and PTY shells keep working with descriptors above 1024.
- Tests may not look up non-loopback names.

## Left out

- **Upstream proxy for address-only tools** (nmap, naabu, masscan, ...):
  they cannot use a proxy at all; unchanged from r2.
- **HTTPS or SOCKS upstream proxies**: only `http://` with CONNECT.
- **Per-organization upstream proxies** (the p11 traffic-settings proxy
  pool): the setting is deployment-wide.
- **websocket / javascript nuclei templates** stay excluded in jobs.
- **Legacy assets from other sources**: only the sources m3 and q3 named
  (`tldfinder`, `android_surface`) and their descendants are re-checked.
  Assets of other auto-discovery sources are not re-judged.
- **Lookups made in C** (libpq, other native clients) are not seen by the
  guard; the compose-name defaults that caused them are now loopback.
- **`nuclei` repeated-flag semantics** were not verified against the binary
  (not installed); the launch check is written not to depend on them.

## Files

- **Item 1:** `app/services/target_scope.py`,
  `chatbot_detection_service.py`, `wappalyzer_service.py`,
  `http_service.py`, `llm_red_team/scanner.py`,
  `technology_scan_service.py`, `agent/tools.py` (`execute_llm_red_team`),
  `mcp/server.py` (`_execute_wappalyzer`, `_tenant_scan_scope` removed),
  `workers/scanner_worker.py` (`handle_llm_red_team`).
- **Item 2:** `app/services/cli_egress_proxy.py` (`Upstream`,
  `upstream_from_settings`, `_via_upstream`, `_connect_by_name`),
  `cli_egress.py` (`EgressJob.proxy`), `core/config.py`.
- **Item 3:** `app/services/legacy_scope_recheck.py` (new), `main.py`,
  `core/config.py`, `tests/conftest.py`.
- **Item 4:** `app/services/cli_egress.py`, `nuclei_service.py`,
  `core/config.py`.
- **Item 5:** `probe_sandbox/pty_shell.py`, `egress.py`, `runner.py`,
  `adb_proto.py`, `app/services/cli_egress_proxy.py`.
- **Item 6:** `tests/conftest.py` (guard; `DATABASE_URL` / `NEO4J_URI`
  test defaults).
- **Tests:** new `test_s4_scope_closeout.py`, `test_s4_cli_egress_upstream.py`;
  changed `test_r1_pinned_clients.py`, `test_r1_network_guard.py`,
  `test_m3_scope_pinning_schedules.py`, `test_n5_pty_shells.py`.
