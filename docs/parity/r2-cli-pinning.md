# r2: pinning network CLIs the backend launches

m3, n2 and q5 left one gap open: scanners the backend or the scanner worker
start outside the probe sandbox (nuclei, httpx, katana, ffuf, whatweb, curl,
the agent's `execute_*` tools, and EyeWitness on the bulk screenshot route
and in the screenshot scheduler) resolve names and follow redirects by
themselves. A target could redirect them, or DNS-rebind a name they look up,
to cloud metadata, loopback or an internal service. Sandbox jobs already go
through probe-egress. This phase gives backend-launched CLIs their own
chokepoint.

No scanner binary other than curl is installed here. curl stands in for the
CLIs in the end-to-end tests. The behaviour of the other tools' proxy
options is taken from their documentation (see "Not verified live").

## 1. The local pinning proxy (`services/cli_egress_proxy.py`)

`PinningProxy` serves one job.

**Listening and authentication**

- It listens on `127.0.0.1` on an ephemeral port.
- It speaks HTTP (CONNECT tunnels, and absolute-URI `http://` requests) and
  SOCKS5 (CONNECT only). The first byte tells them apart.
- Every request must carry the job's random credential (`cli:<32 hex>`):
  `Proxy-Authorization: Basic`, or SOCKS5 user/password. Without it the
  answer is HTTP 407, or a SOCKS auth failure. SOCKS without authentication,
  BIND and UDP ASSOCIATE are refused.

**Admitting a destination (`admit`)**

1. The host must pass the job's `EgressPolicy.refusal`. `scope_policy`
   builds it from:
   - the never-list (`target_scope.never_refusal`);
   - `OrgTargetScope.check`;
   - for agent calls, also the run's scope (`tool_target_scope._in_run_scope`,
     as the agent gate does), plus hosts the gate passed for the call and
     approved scope requests.
2. The name is resolved **once for the whole job** through
   `pinned_transport.Pinner`, with q5/m3's `target_scope.scope_validator`:
   - the never-list applies;
   - loopback is refused;
   - a private address is accepted only where the organization's scope
     covers it.

   Every address is judged. One bad address refuses the name. The checked
   addresses are pinned to the name for the life of the job (`Pinner.seed`),
   so a later DNS answer (rebinding) is never consulted.
3. The socket is opened to exactly one of those checked addresses. There is
   no second lookup.
4. A bare IP destination is admitted in two cases:
   - the scope covers the address itself;
   - this proxy handed the address out for an admitted name, or it was
     vouched for as the stored address of an in-scope asset (see item 2).
     The name is then checked again.

   This covers tools that resolve first and then connect by address.

**Forwarding**

- CONNECT is tunnelled as is. There is no TLS interception, and the tool
  verifies the certificate itself.
- An absolute-URI request is rewritten to origin form. `Proxy-*` headers are
  dropped and `Connection: close` is forced, so a second request on the same
  client connection cannot reach another host unchecked.
- The order of checks follows probe-egress's `admit_destination`: scope
  first, metadata names, pinned addresses before fresh lookups, and connect
  only to checked addresses. The policy code is the backend's own
  (`target_scope`, `Pinner`). Nothing new was invented.

**Limits**

- At most `CLI_EGRESS_MAX_CONNECTIONS` (64) concurrent connections. Beyond
  that, a connection is closed at once.
- Idle tunnels are closed after `CLI_EGRESS_IDLE_SECONDS` (120).
- The proxy closes itself after `CLI_EGRESS_MAX_LIFETIME_SECONDS` (6 h).
- `close()` shuts down the listener and every open socket when the job ends.
- Refusals are logged and kept in a bounded list (`refusals`), and so are
  connections (`connections`).

## 2. Jobs and wiring (`services/cli_egress.py`)

### Jobs

A job sets a contextvar for the work it covers. The proxy starts the first
time a tool needs it, and is closed when the job ends.

| Job | Where | Policy |
|---|---|---|
| `org_job(org)` | scanner worker: every job in `process_message` (organization from the message, or from its scan row) | the organization's `OrgTargetScope` |
| `org_job(org)` | `/ports/scan`, `/ports/scan/asset/{id}`, `/ports/scan-and-analyze` routes | the same |
| `scope_job(scope)` | `/ports/verify`, `/ports/scanners/network-test`, `/tools/{id}/test`, technology scans (`_scan_hosts_async`: API, worker, external discovery), login-portal scans with a scope | the scope the route or service already loaded |
| agent call | `MCPServer.call_tool` around the handler (`_cli_egress_job`) | organization scope, plus run hosts (`call_run_scope`, from the manager the agent gate saw), plus call-approved hosts and grants. A direct MCP call that did not pass the agent gate gets the organization scope only. |

In every job type, when the scope cannot be read, every network CLI is
refused. Without an organization (a worker job with no organization, the
CLI, unit tests), nothing changes.

### Enforcement

`subprocess_env.scanner_env(argv)` calls `cli_egress.apply_env` for every
launch. The `asm_scanner_core` runner gets the same check through a new
`set_launch_hook`, registered when `cli_egress` is imported. Inside a job:

- **`env` tools.** They get `HTTP(S)_PROXY` and `http(s)_proxy` (the HTTP
  proxy URL with the credential) and `ALL_PROXY` (`socks5h://...`).
  `NO_PROXY` is set to empty, so a deployment exclusion (`127.0.0.1`,
  `.internal`) cannot send a redirect around the proxy.
- **`flag` tools.** They must have been passed through `cli_egress.wire`,
  which inserts their proxy flag. Otherwise the launch is refused. They get
  the environment too.
- **`addresses` tools.** These cannot be proxied. They run only on IP / CIDR
  targets:
  - targets are read from positionals, target flags (`-host`, `-u`, `-a`)
    and target files (`-iL`, `-l`, `-list`);
  - each address must be covered by the scope, or have been resolved or
    vouched for in the job. Ranges must be inside the scope;
  - options that send traffic elsewhere (`--proxies`, `-sI`, `-b`, `-D`,
    `--dns-servers`, naabu `-r` ...) are refused;
  - `pin_targets` / `apin_targets` / `pin_argv` / `apin_argv` resolve names
    once through the job's pinner and replace them by the checked addresses
    (target files are rewritten to new temp files). `vouch(ip, asset)`
    admits the stored address of an in-scope asset.
- **`refuse` tools, and any tool not in the table, are refused.** The
  message says to use the sandbox (`sandbox_shell` / `custom_probe`).
- **A tool's own proxy options are refused for `env` and `flag` tools**
  (curl `-x`, `--noproxy`, `-K`, `--resolve`, `--connect-to`; ffuf `-x`;
  nuclei `-p` ...), because they would replace the pinning proxy.
- **Help, version, template update and `nuclei -validate`** runs count as
  local.

### Wrapper table

The mode column says how each tool is held to the scope:

- **env**: proxy honoured via the environment;
- **flag**: proxy honoured via a flag (the environment is set too);
- **addresses**: cannot be proxied; it runs on checked addresses only;
- **refuse**: cannot be proxied; it is refused when a scope applies;
- **third-party**: it talks only to fixed third-party services, so it is not
  proxied;
- **dns**: DNS queries to resolvers only;
- **local**: no network.

| Tool | Mode | How | Launched from |
|---|---|---|---|
| curl | env | libcurl `http_proxy` / `HTTPS_PROXY` / `ALL_PROXY` | agent `execute_curl` |
| wget | env | `http_proxy` / `https_proxy` | — |
| arjun, xsstrike, wafw00f, cmseek, jwt_tool, schemathesis, knockpy, graphql-cop | env | python requests | agent `execute_*`; graphql-cop in GraphQL jobs |
| commix | env | python urllib | agent |
| nuclei | flag | `-proxy URL -ept tcp,ssl,websocket,javascript` | nuclei_service (worker), agent |
| httpx / pd-httpx (ProjectDiscovery) | flag | `-http-proxy URL` | dns_resolution_service, projectdiscovery_service, login_portal_service, agent |
| katana | flag | `-proxy URL` | katana_service (2), projectdiscovery_service, agent |
| ffuf | flag | `-x URL` | ffuf_service, agent |
| feroxbuster, dalfox | flag | `--proxy URL` | agent |
| whatweb | flag | `--proxy 127.0.0.1:P --proxy-user cli:...` | whatweb_service (technology scans), agent |
| wpscan | flag | `--proxy http://127.0.0.1:P --proxy-auth cli:...` | agent |
| sqlmap | flag | `--proxy http://127.0.0.1:P --proxy-cred cli:...` | agent |
| sslyze | flag | `--https_tunnel URL` | agent |
| nmap | addresses | names replaced by checked addresses, results mapped back to the names | port_scanner_service, `/ports/verify`, worker port verify / service detect (vouched stored IPs), revalidation, agent |
| naabu | addresses | the same | port_scanner_service, projectdiscovery_service, `/ports/scanners/network-test`, `/tools/naabu/test`, agent |
| masscan, rustscan, ping, nerva | addresses | IP / CIDR only | port_scanner_service, routes, asm_scanner_core nerva, agent |
| tlsx | addresses | IP only (no caller today: `scan_with_tlsx` is unused) | ssl_certificate_service |
| nikto, testssl, hydra, kr (kiterunner) | refuse | no authenticated proxy option | agent `execute_*` (refused in a scoped call: use the sandbox) |
| amass (active) | refuse | `-passive` / `intel` count as third-party | agent |
| subjack | refuse | fasthttp, no proxy option | takeover_scanner_service (see "Left out") |
| astf, java, zap*.sh/.py, docker (ZAP image) | refuse | JVM proxy credentials cannot be passed | astf_service, asm_scanner_core janus |
| eyewitness, gowitness, aquatone | refuse | the browser resolves names itself and cannot take proxy credentials | see item 3 |
| subfinder, subfaster, subcat, chaos, uncover, tldfinder, waybackurls, gau, paramspider, vulnx, interactsh-client, prowler (and docker prowler), trivy, retire, pius, titus, trufflehog, garak, interceptor | third-party | fixed third-party services; not the target | discovery services, agent |
| dnsx, puredns, massdns, shuffledns, dig, host, nslookup | dns | resolvers only | dns_resolution_service, wildcard_filter_service |
| jsluice, semgrep, gitleaks, git (diffs), grep / sgrep, which, node, python (custom probes) | local | — | various |

### Tests that fail when a new wrapper is not wired

`test_r2_cli_egress_wiring.py` walks `backend/app` and `asm_scanner_core`
with the AST:

- every literal tool at a launch site must be in `cli_egress.TOOLS`;
- every file that launches a command built at run time must be registered in
  `LAUNCH_SITES`, with its tools classified;
- a file that starts a `flag` tool must call `cli_egress.wire`;
- a file that starts an `addresses` tool must pin its targets;
- every `MCPServer._HANDLER_BINARY` binary must be classified.

An unclassified tool launched inside a job is refused at run time.

## 3. EyeWitness (bulk route and scheduler)

EyeWitness's browser resolves names itself, and neither its Firefox nor its
Chromium path can be given the proxy's credential. So the proxy cannot carry
it. A new helper handles the bulk and scheduled paths:
`screenshot_service.capture_scoped_screenshots(urls, org, scope=...)`.

- It visits only the URLs the scope covers, and none when there is no scope.
- It uses n2's pinned Playwright path when Playwright is installed.
- Otherwise, while browser pinning is on (`SCREENSHOT_PIN_BROWSER` and
  `EGRESS_PINNING`), it captures nothing and returns a visible reason
  (`EYEWITNESS_UNPINNED_REASON`).
- EyeWitness runs only while browser pinning is switched off.

The callers:

- `POST /screenshots/capture/bulk` (and `POST /schedules/{id}/run`, which
  calls it) answers 503 with that reason. The scan row is marked `failed`,
  with the reason in `error_message` and `results.skipped_reason`. The old
  "EyeWitness not installed" 503 gate is gone, so the route now works with
  Playwright alone.
- The screenshot scheduler (`_run_schedule` and the default daily run) now
  loads each organization's scope. **Before this phase it checked no scope
  at all.** A skipped schedule raises the reason into `results["errors"]`;
  the default run records it per organization.

Inside a CLI egress job, EyeWitness is also refused by the table. Using it in
worker jobs needs both `SCREENSHOT_PIN_BROWSER` and `CLI_EGRESS_PINNING` off.

## Bug found and fixed on the way

**`GET /ports/scanners/network-test`** let any active user make the scanner
host resolve and TCP-connect any target, ping it and naabu it. That
included loopback and metadata addresses. It now:

- needs the analyst role;
- requires the target to be in the caller organization's scope (403
  otherwise, with an audit row);
- resolves the target once through the scope pinner;
- connects to the checked address;
- runs ping and naabu on that address inside a CLI job.

## Flags

| Setting | Default | Effect |
|---|---|---|
| `CLI_EGRESS_PINNING` | **on** | the jobs above; off: no proxy, no refusals (`EGRESS_PINNING=false` also turns it off) |
| `CLI_EGRESS_MAX_CONNECTIONS` | 64 | concurrent connections per job proxy |
| `CLI_EGRESS_IDLE_SECONDS` | 120 | idle tunnel timeout |
| `CLI_EGRESS_MAX_LIFETIME_SECONDS` | 21600 | proxy lifetime |

The flag is on by default, as q5's and n2's security fixes are: it closes
an SSRF path. It is not an agent-loop feature.

## Behaviour changes

- **Network CLIs ignore the deployment's egress proxy inside a job.** They
  go through the job proxy, which connects directly. A deployment that must
  leave through a corporate proxy needs `CLI_EGRESS_PINNING=false`, or
  direct egress for the backend and worker.
- **nuclei, in worker jobs and agent calls,** no longer runs tcp, ssl,
  websocket or javascript templates (`-ept`). Those protocols dial directly
  and cannot be pinned.
- **Port scans run on checked addresses.**
  - nmap and naabu targets are resolved in the backend once. Names that fail
    the scope are skipped and reported in `errors`. Results are mapped back
    to the names.
  - Worker port verify / service detect skip stored addresses whose asset is
    out of scope (reported in `errors`).
  - Agent `execute_nmap` / `execute_naabu` with names now scan the checked
    addresses. The output names addresses, with a note listing refused
    names.
- **Agent `execute_*` tools.**
  - nikto, testssl, hydra, kiterunner, active amass, astf and unclassified
    binaries are refused in a scoped call (`error: cli_egress_refused`, with
    a pointer to the sandbox).
  - A call that sets its own proxy (`curl -x`, `ffuf -x`, `nuclei -p` ...)
    or curl `-K` / `--resolve` / `--connect-to` is refused.
- **Platform jobs that cannot be proxied are refused inside a worker job:**
  - astf (`astf_service`);
  - ZAP through asm_scanner_core janus;
  - nerva with names.
- **Without a readable scope, platform jobs fail closed for network CLIs.**
  A worker job whose organization scope cannot be loaded, or that has no
  organization, refuses every network CLI. Third-party, DNS and local tools
  still run.
- **Bulk screenshots and the scheduler** need Playwright while browser
  pinning is on. They answer 503 or record the reason, instead of running
  EyeWitness unpinned.
- **`/ports/scanners/network-test`** now needs the analyst role and an
  in-scope target. It takes `organization_id` for superusers.

## Left out (and why)

- **`takeover_scanner_service` (subjack) and `astf_service`** belong to the
  concurrent r1 batch and were not edited.
  - subjack is launched inside `loop.run_in_executor`, which does not copy
    contextvars. It therefore sees no job and still runs unpinned.
  - Fix for r1 or a follow-up: compute `env=scanner_env(cmd)` before the
    executor call, or use `asyncio.to_thread`. scanner_env then refuses it
    in a job, since subjack is `refuse`.
  - astf is refused in jobs through `scanner_env` with no edit to its file.
- **The Vanguard validator** (`AEGIS_VALIDATOR_MODE=subprocess|docker`, opt
  in) runs a whole agent harness that needs its model provider as well as
  the target. It is not held by this proxy, and is listed as a known gap in
  the wiring test.
- **Interceptor** (`interceptor spider`) drives the operator's Interceptor
  browser service. That service's egress is its own.
- **The in-process Python TLS extraction** (`/assets/extract-ssl-certs`,
  `ssl_certificate_service.extract_certificate`) is not a CLI. It was left
  to the in-process client sweep.
- **Proxy credentials on argv.** Flag tools that take credentials by flag
  (whatweb, wpscan, sqlmap, and the URL userinfo of the others) show the
  per-job credential in the local process list for the job's lifetime. It
  is random per job, valid only on loopback, and dies with the job.
- **Sandbox routing.** The probe-sandbox dispatcher runs agent-session jobs
  only. Platform jobs cannot be routed into it, so `refuse` tools are
  refused, not rerouted.

## Not verified live

- Only curl was available. These were not run against the real binaries:
  - the proxy flags of nuclei, httpx, katana, ffuf, feroxbuster, dalfox,
    whatweb, wpscan, sqlmap and sslyze;
  - the env-proxy behaviour of the Python tools;
  - whether nuclei's headless and rawhttp paths, and katana's headless
    Chrome, honour `-proxy`.

  They come from each tool's documentation. If a tool ignores its flag, its
  traffic fails or goes direct; the wiring tests cannot see that.
- **Go's environment proxy.** Go's `ProxyFromEnvironment` never proxies
  `localhost` or loopback literals. A Go tool that relied on the environment
  alone could therefore reach a loopback redirect directly. That is why
  every Go scanner here is `flag`, not `env`.
- **Verified with curl:** in-scope names going to the checked address over
  HTTP forward, CONNECT and SOCKS5h; 407 and SOCKS refusals without or with
  wrong credentials; redirects to 169.254.169.254, 127.0.0.1, `localhost`,
  and an in-scope name that resolves to loopback, all refused, with the
  internal server never hit; rebinding (one lookup, the second answer never
  used); bare-address admission; the connection bound; lifetime; the
  listener closed after the job.

## Files

- **New:**
  - `backend/app/services/cli_egress_proxy.py`
  - `backend/app/services/cli_egress.py`
  - `backend/tests/test_r2_cli_egress_proxy.py`
  - `backend/tests/test_r2_cli_egress_wiring.py`
  - `backend/tests/test_r2_cli_egress_callers.py`
- **Core:**
  - `app/core/config.py` (flags)
  - `app/core/subprocess_env.py` (`apply_env` hook)
  - `packages/asm_scanner_core/asm_scanner_core/runner.py`
    (`set_launch_hook`)
- **Jobs:**
  - `app/workers/scanner_worker.py` (`org_job` around every job,
    `_job_organization_id`, vouching in port verify / service detect)
  - `app/services/mcp/server.py` (`_cli_egress_job`; `_run_command` wires
    and pins, with the process part split out as `_run_command_pinned`)
  - `app/services/agent/tool_target_scope.py` (`_call_manager`,
    `call_run_scope`)
- **Wrappers:**
  - `nuclei_service.py`
  - `katana_service.py`
  - `ffuf_service.py`
  - `whatweb_service.py`
  - `dns_resolution_service.py`
  - `projectdiscovery_service.py`
  - `login_portal_service.py`
  - `port_scanner_service.py`
  - `finding_revalidation_service.py`
  - `technology_scan_service.py`
- **Routes:**
  - `api/routes/ports.py`
  - `api/routes/tools.py`
  - `api/routes/screenshots.py`
- **Screenshots:**
  - `services/screenshot_service.py` (`capture_scoped_screenshots`)
  - `workers/screenshot_scheduler.py`
