# r1: pinned clients on every path, ASTF token off argv, no network in tests

This phase closes three items that q5 left open. Each fix fails closed and has
a regression test that fails without it. There is no new setting: these are
security fixes and are always on.

No ARTEX code or text was used.

## 1. Target-fetching services always run under a scope

q5 pinned seven services for scanner-worker jobs: takeover (`_probe_http`),
GraphQL, JS recon, jsluice, JS URL secrets, retire.js and the discovery HTTP
probe. Outside a worker job they still used unpinned clients. Now every call
path sets a fetch policy, and a service called with none refuses.

### `target_scope`

- **`FetchPolicy`** holds four things:
  - `check(url)`, which returns a refusal reason or None. It runs before every
    request and every redirect hop.
  - a `pinner`, which judges every address at connect time.
  - an optional explicit `proxy` (with `proxy_verify`), used for the
    assessment proxy.
  - `organization_id`.
- **`org_fetch_policy(scope, extra_hosts=())`** builds the policy for one
  organization's `OrgTargetScope`. The pinner is `scope_pinner`. Hosts a
  person approved for the current agent call (`extra_hosts`) skip the
  organization check, but the never-list still applies to them.
- **`platform_scope(...)`** takes an `OrgTargetScope` or a `FetchPolicy`, so
  the worker code is unchanged.
- **`require_platform_scope()`** and **`PlatformScopeMissing`**:
  `platform_client_kwargs()` and `platform_sync_client_kwargs()` now raise
  without a policy. Before, they returned an unpinned `{"trust_env": False}`.
  With a policy, they return `trust_env=False`, the policy's pinned transport
  (or the explicit proxy) and the per-hop check.
- **`platform_check(url)`** now refuses when there is no policy. Before, it
  allowed.

### Service entry points

Each entry point refuses before any DNS lookup or request:

- These raise `PlatformScopeMissing`:
  - `scan_takeovers`
  - `_probe_http`
  - `scan_graphql_endpoints`
  - `run_js_recon`
  - `run_jsluice_scan`
  - `_probe_single_host`
  - `_probe_hosts_async`
- These return `{"success": False, "error": "scope_unavailable"}`:
  - `scan_js_urls_for_secrets`
  - `scan_js_urls_for_vulns`

### Callers

- **Scanner-worker jobs.** Unchanged (the organization's scope, from q5).
- **Agent tools.** Four tools now run inside
  `platform_scope(self._platform_fetch_policy())`:
  - `scan_js_urls_for_secrets`
  - `scan_assigned_js`
  - `scan_assigned_js_dependency`
  - `execute_retirejs` / `scan_js_urls_for_vulns`

  `ASMToolsManager._platform_fetch_policy()` checks two scopes:
  - the run's assessment scope (`assessment_scope.scope_check`);
  - the organization's scope (`target_scope.agent_check`). A host a person
    approved for this run (`_scope_grants` or the current call's approvals)
    skips this check, but the never-list still applies to it.

  Connections use the assessment pinner: never-list, RoE exclusions and
  approval pins. When an assessment proxy is set, connections go through it
  with its CA bundle.
- **MCP wrappers.** `_scan_js_urls_for_secrets` and `_execute_retirejs` use
  `_tenant_fetch_policy()`: the calling organization's scope, loaded off the
  event loop, plus the hosts approved for the current call. With no calling
  organization, or a scope that cannot be read, they return
  `scope_unavailable` and fetch nothing.
- **Routes.** `POST /external-discovery/run` with `run_http_probe` (the
  default) reads the organization's scope through `refuse_unless_in_scope`
  before any discovery work. When the scope cannot be read, it returns 403
  with an audit row (`external_discovery.http_probe.target_refused`). The
  background `run_http_probe_for_hosts(..., scope=)` behaves as follows:
  - it runs under the scope the route checked;
  - with no scope given, it loads the organization's scope;
  - it refuses when no scope can be read, or when the scope belongs to
    another organization;
  - out-of-scope hosts are skipped (`skipped_out_of_scope`) before any DNS
    lookup.

### Enumeration test

`test_r1_pinned_clients.py::test_no_scope_no_fetch` calls every entry point
with no scope and asserts that no request is sent and no lookup is made.
`test_every_client_in_the_scoped_services_takes_the_policy` parses the seven
modules and fails on any httpx client created without
`platform_(sync_)client_kwargs`. The one listed exception is JS recon's
`lookup` client (see below).

### Adjacent bug fixed

JS recon sent its secret-liveness checks (api.github.com, slack.com,
api.stripe.com, api.sendgrid.com) and its npm lookups (registry.npmjs.org)
through the job's target client. Inside a worker job (q5), the scope hook
refused those hosts, so dependency-confusion candidates were never verified:
the result was always `info`. These lookups now use their own client, which
follows no redirects and only reaches those fixed third-party hosts.

### Behaviour changes

- A direct call of these services, with no worker job, agent run, MCP
  organization or route scope, now refuses instead of fetching.
- MCP JS-secrets and retire.js calls need a calling organization.
- External discovery returns 403 when the organization's scope cannot be
  read, unless `run_http_probe` is false.

### subjack and puredns under the r2 CLI egress job

r2 holds network CLIs to a per-job pinning proxy through `scanner_env` and
a job context variable. Two launches built their environment inside a
`run_in_executor` lambda, which does not carry context variables. As a
result, `scanner_env` never saw the job:

- **subjack** in `takeover_scanner_service._subjack_engine`. It ran
  unpinned, although r2 lists it as "refused when a scope applies".
- **puredns** in `wildcard_filter_service`.

Both now build the environment in the caller's context and run through
`asyncio.to_thread`. Inside a scoped job, subjack is refused and the engine
returns no findings, with a warning. A refused puredns falls back to the
in-process wildcard filter, as it does on any other puredns failure.

Tests:

- `test_subjack_environment_is_built_in_the_jobs_context`
- `test_subjack_is_refused_inside_a_scoped_cli_egress_job`

## 2. ASTF bearer token off the command line

The ASTF CLI (picocli) reads no token from the environment. Its config file
(`-c`, YAML/JSON/properties) has no bearer-token key. Picocli does expand
`@file` arguments itself.

`astf_service.run_astf` now works as follows:

- **Argument file.** It writes every argument to `astf.args`, mode 0600,
  inside the run's private `TemporaryDirectory` (mode 0700). This covers the
  structured form and a raw `cli` string alike, so `--token`, `--password`,
  `--api-key` and the rest are all included. The directory is removed after
  the run.
- **Command line.** It runs `java -jar <jar> @<file>`, or `astf @<file>` for
  the PATH wrapper. `/proc/<pid>/cmdline` and the log line show only
  `@<file>`.
- **Quoting.** Each argument is double-quoted, with backslash and double
  quote escaped (`write_argfile`). An argument that holds a control character
  is refused (`bad_arguments`). In a token, such a character would also be a
  header injection.

This was checked against the released v2.0.1 jar. A token with a quote,
space, backslash, apostrophe and `#` arrived byte for byte as
`Authorization: Bearer ...` at a local listener. The tests do not need the
jar:

- one test captures the spawned argv and the file's mode;
- one test spawns a stand-in `astf` wrapper that records its own
  `/proc/self/cmdline`.

## 3. Stray network request in tests, and the network guard

### Hunt

The suite was run as follows:

- **Recording proxy.** One full run had `HTTP(S)_PROXY`, `ALL_PROXY` and the
  JVM proxy properties pointed at a recording proxy in the scratchpad. The
  proxy mapped each connection to its PID through `/proc/net/tcp`, then read
  that PID's `PYTEST_CURRENT_TEST` and command line. A plugin logged, with
  the running test:
  - every in-process non-loopback `connect`;
  - every `subprocess.Popen`.
- **Guard runs.** Four more full runs used the new guard: one plain, two
  under four CPU burners, and one with `--dist loadfile`. Three more runs,
  under eight CPU burners, covered only the 69 files that use
  `app.example.com`.

The `app.example.com:443` CONNECT **did not recur**. No test sent anything
through a proxy, and the only non-loopback connects were these:

- a UDP route probe to 192.0.2.1 in the harness, which sends nothing;
- 127.0.0.2, which is loopback.

The subprocess log shows no client subprocess aimed at a non-loopback host.
The scanner CLIs are not installed here, and playwright is not installed in
the venv.

The most likely source is work that outlives its test: a thread started with
`to_thread` or an executor after `wait_for` timed out under load (the
original run used `-n 8`), which then calls the real client once monkeypatch
has been undone. That client honours the environment proxy. This is a
hypothesis, not a finding.

### Guard

The guard is added to `backend/tests/conftest.py`. Each test process gets a
refusing proxy on loopback. The following are pointed at it:

- `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (both cases);
- `JAVA_TOOL_OPTIONS` (the JVM proxy properties).

`NO_PROXY` is set to loopback only.

The guard catches three kinds of traffic:

- **Subprocesses and in-process clients that honour the proxy variables**
  (curl, Go tools, java, httpx/requests/urllib with environment proxies).
  They land on the refusing proxy, which answers 403 and records the request
  line.
- **In-process TCP `connect` / `connect_ex`** to a non-loopback address or
  name. It is refused at the socket. UDP `connect` is allowed, because it
  sends nothing; UDP `sendto` off loopback is refused.
- **In-process clients that dial the guard proxy.** Their call site is
  recorded (thread name and the last app frames), so a failure names the code
  and not only the request line.

The autouse `_no_network` fixture fails the running test when any of these
happen. A test that truly needs the network can use
`@pytest.mark.allow_network`. No test uses it today.

`harness/tests/conftest.py` holds harness tests to the same guard when it is
installed, that is in a run that includes `backend/tests`. The guard state is
published as `socket._r1_net_guard`, because the two `conftest` modules
collide in `sys.modules`.

The guard does not cover a subprocess that ignores the proxy variables and
connects directly. In this sandbox, such a connection fails at DNS.

### Flaky test fixed along the way

`probe_sandbox/dns_pin.PinStub.serve` with port 0 binds UDP first, then tries
the same port number for TCP. That port may already be in use for TCP. The
error was `test_stub_serves_udp_and_tcp` failing with `EADDRINUSE` under
xdist. With port 0, it now picks again, up to 20 times.

Also seen once under an 8-way CPU overload, and not changed:
`test_n5_pty_shells::test_ring_buffer_drops_oldest_and_strips_ansi`. The loop
did not finish within its 20 s deadline.

## Files

- **Item 1:**
  - `app/services/target_scope.py`
  - `app/services/wildcard_filter_service.py` (puredns context)
  - `app/services/{takeover_scanner,graphql_scanner,js_recon,jsluice,js_url_secrets,retirejs,http_probe}_service.py`
  - `app/services/agent/tools.py`
  - `app/services/mcp/server.py`
  - `app/api/routes/external_discovery.py`
- **Item 2:** `app/services/astf_service.py`
- **Item 3:**
  - `backend/tests/conftest.py`
  - `harness/tests/conftest.py`
  - `backend/probe_sandbox/dns_pin.py`
- **Tests:**
  - New: `test_r1_pinned_clients.py`, `test_r1_astf_argv.py`,
    `test_r1_network_guard.py`
  - Changed: `test_q5_scoped_fetches.py`. The no-scope kwargs now raise.
  - Changed after merging r2: `test_r2_cli_egress_wiring.py::test_no_job_changes_nothing`.
    Under the guard, the ambient proxy variables point at loopback, so the
    test now compares against the process environment instead.

## Left out

- **CLI scanners and EyeWitness.** Proxy settings for CLI scanners run in the
  backend process, and for EyeWitness, belong to r2's pinning forward proxy.
  They were not touched.
- **Other platform probes.** `chatbot_detection`, `wappalyzer`,
  `http_service` and `llm_red_team` were already on the m3 "scope when the
  caller passes one" pattern, and were not part of q5's worker-job list. A
  caller that passes no scope still gets the old behaviour there.
- **Direct DNS lookups by tests.** The guard does not block them
  (`getaddrinfo`).
