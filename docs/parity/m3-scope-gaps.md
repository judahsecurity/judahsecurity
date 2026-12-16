# m3: closing s3's scope gaps

s3 (`s3-scan-target-scope.md`) added one check for "is this target in the
organization's approved scope": `target_scope.check_target_in_org_scope` /
`OrgTargetScope`. It also listed what it left out. This phase closes those
items. Everything fails closed: when a file cannot be read, a scope cannot be
loaded or a hook raises, the call or probe is refused.

## 1. Targets in files: DONE

**Agent gate** (`services/agent/target_files.py`, `tool_target_scope.refusal`):

- **Which arguments are read as target files.** Scanner calls that name a
  file of targets now have that file read:
  - `-l` (nuclei, httpx, naabu, dnsx, tlsx, katana, subfinder, sqlmap);
  - `-list`, `-iL`, `-dL`, `-hL`, `-hl`, `-input`, `-input-file`,
    `--includefile`, `-df`, `--targets_in`;
  - `testssl --file`, `whatweb` / `wafw00f` / `arjun` `-i`, `hydra -M`,
    `gospider -S`, `sqlmap -m`, `dalfox file <path>`;
  - a `-u` / `-target` / `-host` / `-d` value that names a file (a path, or
    a name ending in `.txt`, `.lst`, `.list`, `.csv` and similar);
  - request files: `sqlmap -r`, `ffuf -request`, `commix -r`. These yield
    the request-line URL and the `Host` header;
  - curl config files (`-K` / `--config`). These yield their `url` and
    `proxy` entries and every URL in them. `resolve` and `connect-to` are
    refused inside a config file.
- **Where the file may be.** Only inside the run's session workspace
  (`AGENT_WORKSPACE_DIR/<org>/<session>/`): uploads, `sandbox/`, `scripts/`
  and `artifacts/`. A relative path is read from there, and an absolute path
  must resolve inside it. These are refused:
  - `..` and `~`;
  - symlinks in any path component;
  - hard links;
  - other sessions' or tenants' directories;
  - anything else on disk, such as `/etc/hosts`.

  Without a session context there is no workspace, so any file reference is
  refused.
- **What is checked.** Every line must name a host, IP, CIDR or URL. A line
  that names none (for example an nmap range `10.0.0.1-50`, or junk) refuses
  the call. Each target goes through the same checks as an inline target:
  - the never-list;
  - the organization's scope;
  - the run scope;
  - scope-request grants.

  One bad target refuses the whole call. The answer names the target and the
  file.
- **Caps.** The caps are `AGENT_TARGET_FILE_MAX_BYTES` (default 1 MiB) and
  `AGENT_TARGET_FILE_MAX_TARGETS` (default 20 000). A file over either cap
  refuses the call, and the answer gives the size and the cap.
- **No change after the check.** The checked bytes are copied to a private
  snapshot (`<workspace root>/.target-snapshots/<org>/<session>/`, mode
  0600, purged after 6 hours). The call's `args` are rewritten to read that
  snapshot.
- **Also refused or checked in the same pass:**
  - `nmap -iR` (random targets) is refused;
  - an ffuf URL whose host contains a fuzz keyword is refused, because the
    wordlist would then be the target list. Vhost fuzzing with a `Host`
    header is still allowed;
  - proxy and DNS-override flags name where the traffic goes, so their
    values are checked like targets: `-x`, `--proxy`, `-proxy`,
    `-http-proxy`, `--preproxy`, the `--socks*` flags, `-replay-proxy`,
    `--doh-url`, `--resolve` (every address) and `--connect-to` (the
    destination). Before this phase `-x` was skipped as a value flag. Some
    tools use `-x` for something else and are excepted: the httpx, hydra,
    feroxbuster and sqlmap meanings of `-x`. `nuclei -p` is a proxy.

**Lictor's own scope hook: on (`AGENT_ENFORCE_ORG_SCOPE`, now default true).**

Lictor runs in `MCPServer.call_tool`, the chokepoint every scanner call
passes, including calls that do not come through the agent's `_execute_impl`
gate. Turning on the package's `enforce_scope` hook as it was would not have
been safe:

- its extraction read `-d` / `-h` as hosts for every tool, so `curl -d a=b`
  would be refused;
- it read no files and no proxy flags;
- its `_AssetTableScopeResolver` queried the database on the event loop,
  ignored `in_scope`, RoE and rules, and failed open on errors;
- it did not know the run's approved scope requests.

`aegis_bootstrap` now replaces that hook, in place, with the platform hook
`tool_target_scope.lictor_hook`. The new method `Lictor.replace_pre_hook` in
the package does the swap. The platform hook:

- uses the agent gate's extraction, target files included (snapshots are
  readable);
- accepts the hosts the agent gate passed for the same call (a per-call
  ContextVar), so a host a person approved is not refused twice;
- checks everything else with `target_scope.agent_check`. A scanner call
  that bypasses the agent gate therefore gets the organization check only,
  so a host approved through a scope request is refused there;
- never blocks the event loop: `call_tool` first awaits
  `target_scope.ensure_loaded(org)`;
- refuses on any error;
- does nothing without an organization context (CLI) or with
  `AGENT_RUN_ORG_SCOPE` off.

The scope resolver is now `_OrgScopeResolver`, backed by `agent_check`, and
it fails closed.

## 2. Connect-time pinning: DONE

The pinned transport already in the codebase is reused
(`services/pinned_transport.py`: `Pinner`, `pinned_transport`). New in
`target_scope`:

- **`scope_validator(scope)`.** It works on top of the pinner's own
  refusals (metadata, link-local, unspecified and multicast addresses):
  - loopback is refused, IPv4-mapped forms included;
  - a private or reserved address is accepted only when the organization's
    scope covers that address itself: an IP asset, a netblock or IP range,
    an RoE `scope_in` rule or a target-gate exemption;
  - public addresses of a host that passed the scope check are accepted.
- **Helpers.** `scope_pinner`, `pinned_transport_factory(scope)` (a fresh
  transport per client, one shared pinner) and
  `scoped_client_kwargs(scope, extra_hosts)`. The last one returns the
  pinned transport plus the s3 per-hop `redirect_guard`.

Each host is resolved once and every address is judged. The connection goes
to a judged address, while SNI, the certificate check and `Host` keep the
name. A different DNS answer later (rebinding) is not used while the pin is
fresh (60 s), and a redirect to another host is judged again.

Used by:

- the LLM red-team scanner (`ScanConfig.transport_factory`, and the
  `discover_chat_endpoints` / `send_payload` argument), from
  `/llm-red-team/discover` and `/scan`;
- the agent's `execute_llm_red_team` tool (scope plus the run's approved
  hosts);
- `WappalyzerService.analyze_url(scope=...)`, from `/discovery/technology`,
  `/assets/{id}/scan-technologies`, the technology scan service (API,
  worker, external discovery), discovery `/full` and the agent's
  `execute_wappalyzer`;
- `ChatbotDetectionService.detect_url(scope=...)`. With a scope the
  headless-browser render is skipped, because browser connections cannot be
  pinned this way;
- `HTTPService.probe_url` / `probe_hosts(scope=...)`, the discovery HTTP
  probe.

`EGRESS_PINNING=false` still turns pinning off everywhere, as an emergency
switch. The pre-checks stay on.

## 3. Schedules: DONE

`services/schedule_scope.py`.

**At fire time** (`schedule_worker.run_schedule`): every target the schedule
resolved goes through `OrgTargetScope`, after the IPv6 filter and before the
RoE check. That covers explicit targets, labels, and every in-scope asset
and netblock.

- **Some targets refused.** They are skipped, with one audit row
  `scan_schedule.target_refused` per target (actor `scheduler`, capped at 50
  rows plus a summary row). The refusals are visible in these places:
  - on the schedule: `scope_status = "partial"`, `scope_refusals` (a list of
    target and reason) and `last_error` ("N of M target(s) skipped ...");
  - on each queued scan: `config.scope_status` and
    `config.scope_refused_targets`.

  agent_run and tester_process schedules receive only the targets that
  passed.
- **All targets refused.** Nothing runs:
  - the schedule records `scope_status = "failed_scope"` and `last_error`
    ("All N target(s) are outside ...");
  - `consecutive_failures` goes up by one;
  - a scan row with `status=failed`, no targets, `config.scope_status =
    "failed_scope"` and `error_message` naming the refused targets becomes
    `last_scan_id`.
- **Scope unreadable.** Every target is refused.

**Startup check.** `run_startup_check`, run once per API start off the event
loop (setting `SCAN_SCHEDULE_SCOPE_STARTUP_CHECK`, default on), re-checks
every schedule with explicit targets:

- out-of-scope targets set `scope_status = "flagged"` and `scope_refusals`,
  with an audit row `scan_schedule.scope_flagged` only when the flag or its
  target set is new;
- nothing is deleted or disabled;
- a flag clears when the targets come into scope.

Creating or updating a schedule (which already runs the route check) resets
the fields to `ok`.

**API.** `ScanScheduleResponse` adds `scope_status`, `scope_refusals` and
`scope_checked_at`. New columns are added with `ALTER TABLE scan_schedules
ADD COLUMN IF NOT EXISTS ...` in `main.py`.

## 4. Discovery /full with tldfinder: DONE

`DiscoveryService.discover_domain` loads the organization's scope once.
Without it nothing is probed.

- **Hosts found by tldfinder.** Each one is checked before anything happens
  to it:
  - a host the scope covers is added as before and is now also HTTP-probed;
  - a host outside the scope is not probed. It is recorded as an
    out-of-scope asset (`in_scope=False`, metadata `scope_note`,
    `discovered_not_probed`), so it can be reviewed and is never
    auto-targeted. Before this phase it became an **in-scope** asset that
    later schedules and agent runs targeted.
- **Every probe candidate.** The seed, live subdomains and tldfinder hosts
  are all checked before probing. RoE `scope_out`, block rules and hosts
  marked out of scope are reported, not probed.
- **Probes.** The HTTP probe and Wappalyzer use the pinned, per-hop-checked
  client. Only in-scope probe URLs are fingerprinted.
- **Report.** `DiscoveryResult.discovered_not_probed` holds entries of host,
  source and reason. It appears in the `/discovery/full` response
  `summary.discovered_not_probed`, in the scan's `results`, and in the
  worker's `full_discovery` return value.

## 5. Other senders found

### Fixed

- **Shared check: inventory exclusions.** A host whose asset is marked
  `in_scope=false` was accepted when it sat under an in-scope domain.
  `OrgTargetScope` now refuses it with "the asset inventory marks this host
  out of scope (not an in-scope asset)". The exception is the same value
  also being an in-scope asset, for example of another type. This applies
  everywhere the shared check is used.
- **`POST /assets/{id}/scan-technologies`.** Without `url`, it probed
  `https://<asset>/` with no check. The asset's own URL is now checked (403
  on refusal) and the request is pinned.
- **Technology scan service.** `_scan_hosts_async` serves bulk
  `/assets/scan-technologies` (which selected every DOMAIN or SUBDOMAIN
  asset, in scope or not), external discovery's follow-up and the
  technology-scan worker.
  - Hosts outside the scope are skipped and reported
    (`skipped_out_of_scope`, `out_of_scope`).
  - A stored `live_url` on another host is not used.
  - WhatWeb (a CLI) runs only for URLs that passed.
- **Screenshots.**
  - `POST /screenshots/capture/asset/{id}` refuses (403) a URL outside the
    scope, including a stored `live_url` on another host.
  - Bulk capture and `_capture_screenshots_async` (API, worker, external
    discovery) skip hosts outside the scope and report
    `skipped_out_of_scope`.
- **Login-portal scans.** The route `/discovery/login-portals` and the
  worker now pass the scope. Enumerated subdomains, live hosts and candidate
  URLs outside it are not probed or verified. The worker fails the scan when
  the scope cannot be read.
- **Agent `execute_llm_red_team`.** It had no per-hop check. It now checks
  every hop against the scope plus the run's approved hosts, and is pinned.
- **Agent `execute_wappalyzer`.** It is now scoped and pinned. When the
  scope cannot be read it refuses.

### Safe as is

These send no target traffic, or are already checked:

- **sandbox_shell and sandbox jobs.** Commands such as `nuclei -l` run
  inside the probe-runner sandbox, whose files the backend cannot read. Its
  egress relay (f1) only reaches the run scope, so a list file there cannot
  widen it.
- **`/mcp/call` and `/mcp/execute`.** They already refuse every target-file,
  proxy and DNS-override flag (`mcp_direct_guard`). Lictor's platform hook
  now also applies to them.
- **WhatRuns, waybackurls, crt.sh and subfinder sources.** These query
  third parties, not the target.
- **The scanner worker's scan types.** They act on Scan rows whose targets
  were checked at creation (s3 routes) or at fire time (schedules, above).

## Flags

| Setting | Default | Effect |
|---|---|---|
| `AGENT_ENFORCE_ORG_SCOPE` | **true** (was false) | Lictor platform scope hook at the MCP chokepoint |
| `AGENT_TARGET_FILE_MAX_BYTES` | 1048576 | per target file |
| `AGENT_TARGET_FILE_MAX_TARGETS` | 20000 | per target file |
| `SCAN_SCHEDULE_SCOPE_STARTUP_CHECK` | true | one re-check of schedules at API start |

`AGENT_RUN_ORG_SCOPE` (s3) off turns the agent gate and the Lictor hook off.
`EGRESS_PINNING` off turns pinning off. Tests set
`SCAN_SCHEDULE_SCOPE_STARTUP_CHECK=false` in `conftest.py`, and
`test_m3_*.py` drives the check directly.

## Behaviour changes for API clients

- **Agent tool calls.** Calls that name a target file outside the workspace,
  a file with any out-of-scope, unreadable or unparsable target, or a file
  over the caps now fail with `assessment_scope_denied` (`reason:
  target_file`), and so do proxy or DNS-override flags pointing outside the
  scope. `nmap -iR` and ffuf host fuzzing are refused.
- **Scan schedules.** Responses carry `scope_status`, `scope_refusals` and
  `scope_checked_at`. Fired schedules skip out-of-scope targets instead of
  scanning them. A schedule whose targets are all out of scope now gets a
  failed scan row and a `last_error`, where before it would have run.
- **`/discovery/full`.** `summary.discovered_not_probed` is new. tldfinder
  hosts outside the scope become `in_scope=false` assets, not in-scope ones.
- **Technology scans.** Results add `skipped_out_of_scope` and
  `out_of_scope`. `/assets/{id}/scan-technologies` answers 403 for an asset
  outside the scope.
- **Screenshots.** Single capture answers 403 outside the scope. Bulk
  capture skips such assets, and the async results add
  `skipped_out_of_scope`.
- **Shared check.** Hosts marked out of scope in the asset inventory are now
  refused by every route that uses it.
- **Internal hosts.** Discovery, technology, red-team and chatbot requests
  to a name that resolves to a private address now fail unless the
  organization's scope covers that address. Loopback and metadata addresses
  always fail.

## Left out

- **Browser-based probes** (screenshots through Playwright or EyeWitness,
  the chatbot render) are scope-checked before they start but not pinned.
  The chatbot render is skipped when a scope applies.
- **CLI scanners** (`whatweb`, `httpx` / `subfinder` inside the
  login-portal scan, and the agent's `execute_*`) resolve names themselves.
  Their targets are checked first, and the agent's run in the backend
  process as before. Pinning a CLI's own DNS is out of reach here.
- **tldfinder assets created before m3** stay in scope. Mark them out of
  scope, or let the startup check flag schedules that name them explicitly.
- **No UI change.** The schedule's `last_error` already shows the reason.
  The new fields are API-only, so no i18n keys were added.
