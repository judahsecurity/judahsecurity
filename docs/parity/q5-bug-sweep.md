# q5: bug sweep (scoped fetches, lease heartbeats, scanner environments)

This phase fixes the items q1 found and left out, and sweeps the backend for
more of the same kind. Each fix fails closed and has a regression test that
fails without it. There is no new setting: these are security fixes and are
always on.

## 1. Native finding revalidation stays in the organization's scope

`finding_revalidation_service` (the Validate button, native mode):

- **Scope.** The scanner worker now puts `organization_id` in the finding
  payload. `revalidate_finding(finding, *, scope=None)` loads the
  organization's `OrgTargetScope` (off the event loop) when no scope is
  given. Without an organization, or when the scope cannot be read, nothing
  is probed and the verdict is `needs_more_evidence` (`evidence:
  scope_unavailable`).
- **HTTP probes.** `_http_probe` no longer uses urllib. It is now async on
  httpx, with:
  - the pinned, scope-checked transport (`target_scope.scoped_client_kwargs`);
  - `trust_env=False`, so environment proxies are ignored;
  - redirects followed by hand, at most five. Every hop must be http(s),
    carry no userinfo and pass the scope. A refused hop keeps the redirect
    answer as the result and records `redirect_blocked`;
  - at most 512 bytes of body read.
- **Endpoints.** Endpoints taken from the write-up (steps, evidence,
  description) are checked first. Out-of-scope ones are never probed, and
  are listed in `skipped_out_of_scope`. When all of them are out of scope,
  the verdict is `needs_more_evidence`.
- **Nmap port check.** The host is checked against the scope before Nmap
  runs. If it is out of scope, the port state is `refused`. Nmap now runs
  with `scanner_env("nmap")`.
- **Nuclei template replay.** The target is checked against the scope first.
- **Recorded proof replay.** It keeps its asset-host check. It also gets the
  organization-scope check on the URL and on every redirect hop, the pinned
  transport, and `trust_env=False`.

**Behaviour changes:**

- A 4xx/5xx answer still counts as "not reachable", as it did with urllib.
- TLS is no longer verified on the reachability probe (`verify=False`).
  Before, a self-signed service read as "unreachable" and could produce a
  false `false_positive`.

## 2. Pentest exploit agents

`pentest/exploit_agents._run_curl(url, ..., scope=)` refuses when it has no
scope. `ExploitScope` (built from the organization id and the pentest
target) allows only:

- the target host, or a name under it;
- URLs inside the organization's `OrgTargetScope`;
- http(s) URLs with no userinfo.

Requests use the pinned transport and both hooks: the organization scope and
the target host. Every redirect hop is checked (at most five) and
`trust_env=False`.

`BaseExploitAgent` takes `organization_id=`, loads the scope once (in a
thread), and every agent now calls `self._curl`.

The `EXPLOIT_AGENTS` registry is not used by any caller today. The fix makes
it safe before anyone wires it up.

## 3. Lease heartbeats

`app/services/lease_keeper.py` contains `LeaseKeeper`, `LeaseLost` and
`cancel_task_threadsafe`. It is the thread-based form of q1's
`durable_hunt._heartbeat`:

- **Renewal.** It renews every interval, in its own thread, with a timeout.
  The jobs run in `asyncio.to_thread`, so the event loop is never blocked.
- **Deadline.** The local deadline is the send time of the last confirmed
  renewal, plus the lease length, minus one interval.
- **Lost lease.** The lease counts as lost when any of these happens:
  - a renewal fails;
  - a renewal times out;
  - a renewal finds the lease owned by another worker;
  - the deadline passes.
- **Stopping.** Work calls `check()` at its checkpoints, which raises
  `LeaseLost`.

| Job | Lease | Heartbeat | Checkpoints | On loss |
|---|---|---|---|---|
| `scopesentry_scheduler.run_one` | 1800 s | 60 s | before each page fetch (`iter_assets(checkpoint=)`), each merge and the commit (`sync_integration(checkpoint=)`) | rollback, nothing written; `abandon()` drops the lease only if still ours; audit outcome `failure` |
| `run_archive_schedule.run_org` | 3600 s | 60 s | before each run archived (`batch_archive(checkpoint=)`) and each archive purged (`purge_expired` / `delete_archives(checkpoint=)`) | no result row written and nothing rescheduled; `abandon()`; summary `lease_lost: true` |
| `dreamer.run_pass` | 300 s | 30 s | the model call runs in a task that is cancelled on loss; publish and finish call `check()` | `status: lost_lease`, nothing published |

Each job gets a `renew()` (and `abandon()`) that updates only a row this
worker owns.

**Dreamer fixes:**

- `_commit` now re-reads the row `FOR UPDATE` and refuses an expired or
  foreign lease. Before, it checked only the owner name.
- `_release` no longer writes the run count, `last_error` or the cursors
  when the lease is not ours.

Work that is already inside one blocking unit (one `archive_session`, one
page request) finishes that unit. The next checkpoint stops it.

## 4. Scanner environments

`app/core/subprocess_env.scanner_env(tool, extra=None, *, inherit=())`
builds a scanner's environment from these parts:

- `PATH` and `HOME`;
- locale, `TZ`, `TMPDIR`, `USER`/`LOGNAME` and the `XDG_*` directories;
- the proxy variables (`HTTP(S)_PROXY`, `ALL_PROXY`, `NO_PROXY`, upper and
  lower case);
- the CA bundle variables;
- the tool's own entry in `TOOL_VARS`.

**`TOOL_VARS`**, audited from the wrappers' `os.environ` reads and each
tool's documented variables:

| Tools | Variables |
|---|---|
| chaos | `PDCP_API_KEY` |
| vulnx | `PDCP_API_KEY` |
| uncover | its engine keys (Shodan, Censys, FOFA, Quake, Hunter, ZoomEye, Netlas, CriminalIP, PublicWWW, HunterHow, Odin, BinaryEdge, Onyphe, Google CSE) |
| wpscan | `WPSCAN_API_TOKEN` and the Ruby gem paths |
| whatweb | Ruby gem paths |
| katana, EyeWitness | browser variables (`EYEWITNESS_USE_XVFB` for EyeWitness) |
| Python tools (`python`, garak, sqlmap, xsstrike, graphql-cop, ...) | `PYTHONPATH` and `VIRTUAL_ENV` |
| ZAP, java | `JAVA_HOME` |
| retire, node | `NODE_PATH` |
| trivy | `TRIVY_CACHE_DIR` |

`NEVER_PASS` lists names that are never passed, even when a tool entry or a
caller asks for them: `SECRET_KEY`, `DATABASE_URL`, `REDIS_URL`, model
provider keys, AWS keys, OTLP headers and runner tokens.

**Where it applies:**

- **MCP `_run_command`.** It now defaults to `scanner_env(command)`. A caller
  passing `env` gets exactly that.
- **Platform services and routes.** Every `subprocess` / `asyncio`
  subprocess launch under `backend/app` now passes `env=scanner_env(...)`:
  nuclei, naabu, nmap, httpx, subfinder, dnsx, katana, ffuf, tldfinder,
  waybackurls, whatweb, eyewitness, trufflehog, uncover, jsluice,
  graphql-cop, paramspider, astf, interactsh-client, retire, gitleaks,
  semgrep, git (source leads), the tool test and network-test routes, and
  the worker's nmap service scans.
- **Enforcement.** A test walks `backend/app` and
  `packages/asm_scanner_core` with the AST and fails on any launch without
  `env`. The scan-runtime process tracker is exempt, because it forwards the
  caller's kwargs.
- **`asm_scanner_core`.** `runner.run_command` defaults to the package's own
  `safe_env()`. The package cannot import `app`. Hermes (TruffleHog) and
  Themis (Prowler) used to merge `os.environ` with the scan's credentials.
  They now merge `safe_env()` with those credentials.

**Behaviour changes:**

- **Prowler** (MCP `execute_themis` and the Themis worker scan) no longer
  sees the platform's own `AWS_*` keys. Before, a scan without credentials
  audited the platform's AWS account. It now uses only the credentials the
  scan supplies, or the `~/.aws` profile under `HOME`.
- **garak** no longer sees the platform's model keys. A probe that targets
  a hosted model needs that model's key passed on purpose.
- **Tool `-h` and `-version` runs** get the same minimal environment.

## 5. API keys off the command line

- **chaos.** `chaos_service` removed `-key <key>` from all three commands.
  The key goes only in the child's environment: `minimal_env` with PATH,
  HOME and `PDCP_API_KEY` (q1's set), built by `_chaos_env`.
- **TruffleHog (adjacent fix).** The `github` source passed
  `--token $GITHUB_TOKEN` on argv. The token now goes in the child's
  environment, where trufflehog reads it.

## 6. Kickoff reads bodies with a cap

`assessment_kickoff._get_capped` streams each response and stops reading at
the body limit: `body_limit * 4 + 4` bytes for UTF-8, then sliced to
`body_limit` characters. Before, `resp.text` read the whole body first, so a
huge or endless answer could hold the kickoff and its memory. Test doubles
that have no `stream` keep using `get`.

## 7. Sweep

### Fixed in this phase

- **`commoncrawl_service.search_domain_local`: shell injection.** The domain
  went into a `create_subprocess_shell` string in single quotes, so a quote
  in the domain ran commands. The domain must now be a plain host name, and
  the search runs as argv (`grep -e ^pattern -- file` or `sgrep`) with
  `scanner_env`.
- **Platform scan jobs.** These services used bare httpx: environment
  proxies honoured, redirects followed to any host, no pinning:
  - takeover (`_probe_http`);
  - GraphQL scanner;
  - JS recon;
  - jsluice;
  - JS URL secrets (sync client);
  - retire.js (sync client);
  - HTTP probe (geo enrichment).

  **The fix:**
  - `target_scope` gained `platform_scope(scope)` (a contextvar),
    `platform_client_kwargs()`, `platform_sync_client_kwargs()`,
    `scoped_sync_client_kwargs()` and `load_org_scope()`.
  - Each client above now takes `**platform_client_kwargs()`. That always
    means `trust_env=False`. Inside a job scope it also means the pinned
    transport and the per-hop scope hook.
  - The scanner worker runs these jobs inside
    `platform_scope(await _org_platform_scope(organization_id))`: takeover,
    GraphQL, JS recon (both the standalone job and the pipeline's JS
    security step, secrets included), jsluice and geo enrichment.
    `_org_platform_scope` raises when the scope cannot be loaded, so the job
    fails and nothing is sent.
- **`js_url_secrets._fetch_range_tail`** followed redirects anywhere. It now
  follows none: a redirect simply means there is no tail.
- **`POST /assets/probe-live`** probed every asset of the organization,
  including assets marked out of scope, with redirects followed to any host.
  It now loads the scope (403 when unreadable, through
  `refuse_unless_in_scope`), skips out-of-scope assets (reported as
  `skipped_out_of_scope`), and uses the pinned transport with the hop hook
  and `trust_env=False`.

### HTTP client hits, and why the rest are safe

| File:line | Use | Status |
|---|---|---|
| finding_revalidation_service.py:136, :661 | revalidation probe, proof replay | fixed (item 1) |
| pentest/exploit_agents.py:137 | exploit requests | fixed (item 2) |
| agent/assessment_kickoff.py:490 | kickoff | q1 transport; streaming cap (item 6) |
| takeover_scanner_service.py:380, graphql_scanner_service.py:394, js_recon_service.py:562, jsluice_service.py:224, js_url_secrets_service.py:289, retirejs_service.py:197, http_probe_service.py:85 | platform scan jobs | fixed (sweep) |
| api/routes/assets.py:2028 | probe-live route | fixed (sweep) |
| agent/tools.py:8207, :10129, :11378, :11389, :11625, :11664, :11735, :11844, :11864, :11893, :12056, :12464 | agent target tools | already on `_target_client_options()` / pinned assessment options (q1) |
| agent/lazy_chunks.py:277, :318; js_endpoints.py:188; js_sinks.py:88; registry_surface.py:358 | agent target fetches | q1 scoped options |
| agent/scoped_assessment/* (response, http_observe, jwt, injection, body: urllib openers; race, csrf: httpx) | scoped assessment probes | assessment urllib handlers / options, redirects not followed |
| agent/traffic_workbench.py:664; custom_tools.py:504; upload_exec.py:307 | agent replay and tools | pinned assessment options, no redirects |
| chatbot_detection_service.py:135; wappalyzer_service.py:1524; http_service.py:86; llm_red_team/scanner.py:142 | platform target probes | m3: pinned + per-hop scope hook when the caller passes a scope (all platform routes do) |
| agent/tools.py:5765, :5978, :10151; api/routes/custom_templates.py:337 | ProjectDiscovery API | fixed third-party host |
| mcp/server.py:2183, :2221 | crt.sh, crt.name | fixed third-party hosts (redirects stay on those services) |
| uncover_service.py:215; whatruns_service.py:411; domain_validation_service.py:267 (Whoxy); dns_enrichment_service.py:38 (WhoisXML); external_discovery_service.py:109; whoisxml_*; whoxy_service; securitytrails_service; urlhaus_lookup_service; ripestat_service; geolocation_service; email_breach_service; hackerone_service; tracxn_service; censys_asm_service; shadowserver_reports; cwe_service; exploit_intelligence; external_vuln_indexes; vuln_intel_feeds; vuln_intel_enrichment; delphi_enrichment_service; oracle_enrichment_service; api/routes/threat_intel.py | third-party lookup APIs | fixed hosts (s3: not a target) |
| commoncrawl_service.py:47, :160, :324, :361, :454; commoncrawl_live_service.py:331, :412; commoncrawl_s3_service; sni_s3_service.py:694, :781; sni_scanner_service.py:180; subdomain_service.py:871, :903, :932 | Common Crawl, SNI index, crt.sh and other passive sources | fixed third-party hosts |
| jira_service; servicenow_service; tenable_vm_service; wiz_service; crowdstrike_service; panorama_service; netbrain_service; f5_service; akamai_waf_service; cloudflare_waf_service; agent/waf_corroboration.py:439; business_app_sync; rest_inventory_service; scopesentry_service.py:75; notification_service.py:634; chat_bridge.py:216; ghidra_client.py:88 | integrations | URLs configured by an admin (s3: not a target; `net_guard` / `trust_env=False` where applicable) |
| agent/llm_profiles.py:674; model_router.py:253; bedrock_gateway.py:389, :400; mcp_client.py:141; web_search.py:278; agent/observability.py:460 (q4's file, not touched) | model, MCP, search, telemetry endpoints | admin-configured or fixed hosts; web search is public-only pinned |
| agent/sandbox_jobs.py:87; sandbox_pty.py:141; mcp_containers.py:187; sandbox_selftest.py:164; custom_probe.py:683; api/routes/sandbox_control.py:138; prowl_service_bridge.py:316; assessment_proxy_bootstrap.py:78, :126; api/routes/oracle.py:44; api/routes/agent_traffic_shaping.py:464, :672 | internal services (sandbox runner, assessment proxy API, Oracle, upstream proxy test) | platform-internal URLs, `trust_env=False` |
| interceptor_recon.py:779; interceptor_worker.py:131 | interceptor CLI / worker API | operator-configured API base |
| core/captcha.py | captcha verify | fixed provider host |
| probe_sandbox/egress.py:3395, :3427; container_backend.py:1011, :1021 | sandbox control-plane calls | internal, `ProxyHandler({})` |
| packages/asm_scanner_core/http_client.py:76 | findings submit | configured platform API |

### Subprocess hits not changed (and why)

- **`custom_probe.py`, `workflow/script_runner.py`, `agent/tools.py`
  (vulnx), `scanner_worker` (Vanguard validator),
  `scoped_assessment/technology.py`.** They already pass a minimal `env`
  (q1 or earlier).
- **`probe_sandbox/runner.py:429`** (iptables), **`:670`** (tool `--version`
  in the sandbox image) and **`:790`** (`du` as the workspace uid). Each runs
  inside the sandbox container with a fixed argv. These are not backend
  processes, and that container's environment holds no backend secrets.
- **`probe_sandbox/adb_shim.py:659`, `mcp_bridge.py:34`, `runner.py:903`,
  `:1120`, `:1296`.** They already pass an explicit `env`.
- **`scan_runtime.py`.** This is the process tracker. It wraps the launchers
  and forwards the caller's `env`.

### Found, not fixed

- **ASTF.** It takes the target bearer token as `--token` on argv. The token
  is an agent-supplied test credential, and the ASTF jar documents no
  environment option. It is left as is and listed here.
- **Services with no job scope.** When the services above (takeover, JS,
  GraphQL, geo probe) run outside a scanner-worker job, they still use
  unpinned clients. They do ignore environment proxies. These callers are
  the agent's own JS-secrets and retire.js tools, the MCP `execute_*`
  wrappers, and the external-discovery and asset routes that call the HTTP
  probe. The agent and MCP paths check their URLs against the run scope
  first. retire.js follows no redirects. The JS-secrets fetch follows
  redirects only with `same_origin_only=False`.
- **CLI scanners resolve names themselves** (nuclei, httpx, katana, ...).
  They now get a minimal environment, but pinning a CLI's own DNS and
  redirects is still out of reach, as m3 noted.

## Files

- **New:**
  - `backend/app/services/lease_keeper.py`
  - `backend/tests/test_q5_lease_heartbeat.py`
  - `backend/tests/test_q5_scoped_fetches.py`
  - `backend/tests/test_q5_scanner_env.py`
- **Core:**
  - `app/core/subprocess_env.py` (`scanner_env`)
  - `app/services/target_scope.py` (platform scope helpers)
- **Items 1 to 6:**
  - `finding_revalidation_service.py`
  - `pentest/exploit_agents.py`
  - `scopesentry_scheduler.py`
  - `scopesentry_service.py`
  - `agent/run_archive_schedule.py`
  - `agent/run_archive.py`
  - `agent/dreamer.py`
  - `mcp/server.py`
  - `chaos_service.py`
  - `trufflehog_service.py`
  - `agent/assessment_kickoff.py`
  - `workers/scanner_worker.py`
- **Sweep, subprocess `env`:** the scanner services and routes listed in
  item 4, plus `packages/asm_scanner_core` (`runner.py`, `hermes.py`,
  `themis.py`).
- **Sweep, HTTP:**
  - `commoncrawl_service.py`
  - `takeover_scanner_service.py`
  - `graphql_scanner_service.py`
  - `js_recon_service.py`
  - `jsluice_service.py`
  - `js_url_secrets_service.py`
  - `retirejs_service.py`
  - `http_probe_service.py`
  - `api/routes/assets.py`
- **Existing tests adapted to pass a scope** (revalidation now fails closed
  without one):
  - `test_agent_finding_revalidation.py`
  - `test_port_exposure_revalidation.py`
  - `test_finding_evidence_retest.py`
