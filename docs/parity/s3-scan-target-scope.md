# s3: scan targets stay in the organization's scope

The requirement: scans started from the platform only target hosts in the
caller organization's approved scope, and the agent stays inside its
organization. The s1 audit listed the LLM red-team scan and discover,
discovery subdomains and the custom template re-check as accepting any
target. This phase closes those gaps, sweeps the other launchers, and holds
agent runs and their tools to the same rule.

## The scope rule

One check: `backend/app/services/target_scope.py`.
`check_target_in_org_scope(db, org_id, target) -> (ok, reason)` decides, in
this order:

1. **Never-list.** These are refused whatever the scope says:
   - cloud metadata names and addresses, including 169.254.169.254;
   - link-local, loopback, unspecified, multicast and broadcast addresses;
   - `localhost`, `*.localhost`, `*.internal` and `*.local` names;
   - ranges that overlap any of these.

   The lists come from `app/services/never_list.py`.
2. **An accepted RoE document.** With the Rules of Engagement enabled and no
   document accepted, every target is refused, as `roe_service` does.
3. **Exclusions.** These refuse the host:
   - asset block/allow rules (f6, including the run's own rules);
   - the RoE `scope_out` list, even with RoE enforcement off;
   - with RoE enforcement on and `scope_in` entries, any host not matched by
     one of them.
4. **Coverage.** The host must match one of these:
   - an in-scope DOMAIN, SUBDOMAIN, URL or API_ENDPOINT asset of the
     organization, or a name under one;
   - an in-scope IP asset;
   - an address inside an in-scope netblock or IP_RANGE asset (a CIDR target
     must fit inside one);
   - an RoE `scope_in` rule.

   The decision data is `import_scope.ImportScope` (imports and the f6
   `add_asset` check use it too), plus URL and IP_RANGE assets.
5. **Explicit approval.** An active **target-gate exemption** (n5, admin
   managed, validated and audited) counts as covered. On top of that, an
   agent run also keeps hosts a person approved through
   `request_network_access` (the scope pins).

   Nothing else bypasses the check, superusers included. A superuser acts
   on the organization it names, or its own.

The check does not resolve host names. Traffic still goes through the
existing transport checks: the agent's pinned assessment transport. On the
LLM red-team routes, a new httpx request hook (`target_scope.redirect_guard`)
also checks every hop, redirects included, against the same scope.

Route helper: `refuse_unless_in_scope(db, organization_id=..., targets=...,
action=...)`. It answers **403**: `Target <host> is outside this
organization's approved scope: <reason>.` and writes an audit row
`<action>.target_refused` with outcome `refused`.

## Platform routes changed

Every check runs before any request is sent, job queued or scan row written.

| Route | Targets checked |
|---|---|
| `POST /llm-red-team/discover` | `target_url` (optional `organization_id` for superusers); redirect hops |
| `POST /llm-red-team/scan` | `target_url` and every manual `endpoints[].url`; redirect hops during discovery and payloads |
| `POST /discovery/full` | `domain` |
| `POST /discovery/subdomains/{domain}` | `domain`, also when no assets are created |
| `POST /discovery/login-portals` | `domain` |
| `POST /discovery/technology` | every URL (optional `organization_id` query for superusers) |
| `POST /nuclei-templates/refine` | `target` when `recheck` is true (checked before the LLM call). Without a re-check the target is only prompt context. |
| `POST /scans/`, `/scans/adhoc`, `/scans/by-label`, `/scans/bulk-domain-scan`, `/scans/quick/dns-resolution`, `/scans/quick/http-probe` | every target, explicit or from labels / assets / netblocks, before the RoE check |
| `POST /scan-schedules/` create, update, run now | every target |
| `POST /tools/{tool_id}/test` | `target` (the default `example.com` is now refused unless in scope) |
| `POST /ports/verify` | `ip` (optional `organization_id` for superusers) |
| `POST /assets/{id}/scan-technologies` | the override `url` |

### Already scoped before s3 (unchanged)

These routes already checked their targets:

- `POST /mcp/call` and `/mcp/execute/{tool}` (`mcp_direct_guard`, sec3);
- pentest routes (`pentest/tenant.py`);
- `POST /agent/custom-tools/{id}/test` (asset check);
- screenshot capture (URL bound to the asset);
- shared browser navigate (session browser scope);
- `POST /agent/traffic/...` replay (RoE and session);
- agent retarget, which now uses the shared check.

### Intentionally not scoped

**Not a target:**

- Configured integrations: LLM `base_url`, MCP registry URL, ScopeSentry
  `base_url`, Jira, Tenable, notification channels and webhooks, chat bridge,
  OOB test. These send to an endpoint an admin configured, not to a scan
  target. `net_guard` protects them.
- Third-party lookups: GitHub secret search, `assets/whatruns-test` (WhatRuns
  API), waybackurls and Common Crawl, SNI and S3 index search, threat intel,
  URLhaus, BGP and email-breach lookups. These query a third-party service,
  not the target.
- `POST /discovery/dns/{domain}`. Plain DNS lookups through the resolver.

**Diagnostics:**

- `GET /ports/scanners/network-test`: a scanner egress diagnostic (default
  8.8.8.8).

**No traffic yet:**

- `POST /nuclei/scan`: still a TODO stub that queues nothing.

**Worker-authenticated:**

- recon worker routes (`recon.py`), which report results rather than launch
  scans.

## Agent: runs stay inside the organization

Setting: `AGENT_RUN_ORG_SCOPE`, default **on**. Off restores the old
behaviour. Without an organization context (CLI) nothing changes.

- **Run scope ⊆ organization scope.** `assessment_scope.allowed_hosts` now
  keeps only these:
  - seed, fallback, registered and identity hosts that the organization's
    scope covers;
  - hosts approved through `request_network_access`;
  - target-gate exemptions.

  Every tool that checks `assert_url_in_scope` inherits this, along with the
  egress scope it feeds. That includes the browser, crawl, replay,
  workbench, traffic shaping, custom tools, live hunt, operator capture and
  external candidates. A seed taken from the model's own reasoning cannot
  widen the run. The organization scope is cached for 30 seconds, primed off
  the event loop at run start (`orchestrator._initialize_node`), and never
  read on the loop.
- **Target-taking tools** (`services/agent/tool_target_scope.py`, called in
  `_execute_impl` before the confirmation gate):
  - **Which tools.** Every `execute_*` scanner (targets in `-u` / `-host` /
    `-d` style flags, `http(s)://` tokens, positional hosts of nmap, masscan,
    testssl and similar, JSON `url` / `target`), plus `create_scan`,
    `execute_llm_red_team` (`target_url`, `endpoint_url`) and the other
    tools that take a URL or host argument: `bypass_403`, request smuggling,
    cache poisoning, race, SAML, `replay_http_request`,
    `discover_parameters`, the JS scanners, `run_hunt_engine`,
    `spawn_recon_workers`, `fireteam_dispatch` and others.
  - **What refuses a call.** A call is refused (`assessment_scope_denied`)
    when a target is never-listed, is outside the organization's scope
    (unless a person approved it for the run), or is outside the run scope.
  - **The run scope.** It means a run host, a `*.` entry, a name under a run
    host, or a name under the same registrable domain as a run host. That
    last case lets recon cover the seed's parent domain. Literal IPs may
    also be organization IP assets or netblock addresses.
- **Sandbox jobs.** `run_custom_probe`, `sandbox_shell` and
  `sandbox_browser` no longer take the model's `allowed_hosts` as their
  egress scope. Hosts outside the run scope are dropped.
- **Launches.**
  - `_launch_gate_and_template` refuses a seed outside the organization's
    scope with 403 and audits `agent.run.target_refused`. The seed is the
    explicit `target`, the pilot target, or, for a new agent or pilot run,
    the first URL or domain of the objective. Every launch path goes through
    it: REST `/agent/query`, the WebSocket, run triggers, run templates,
    orchestrator chat `start_run`, custom assistants (through the chat),
    the MCP platform server `start_run`, and relaunch from runs.
  - Scheduled tester runs skip out-of-scope targets (audited, actor
    `scheduler`).
  - Retarget uses the shared check.
  - Queued launches were checked when they were queued.
  - Revive and durable-hunt continuations keep the original seed, and the
    run scope filter applies to them.
  - Leo and other internal runs target organization findings, and the run
    scope filter applies.

The tests in `backend/tests/test_s3_agent_target_scope.py` cover each of
these. Each tool family and launch path accepts an in-scope target and
refuses three others: another organization's asset, an out-of-scope host,
and 169.254.169.254.

## Behaviour changes for API clients

- The routes above answer **403** with a string `detail` naming the host
  and the reason when a target is out of scope. Before s3 they accepted it.
  Add the host as an in-scope asset, or have an admin add a target-gate
  exemption.
- **Scans.** Explicit targets must be in scope. Label-selected assets marked
  out of scope are now refused too.
- **`POST /tools/{id}/test`.** Needs an in-scope `target`. The
  `example.com` default fails unless it is an asset.
- **RoE `scope_out`.** Exclusions now apply to retarget and scans even with
  RoE enforcement off, as they already did for imports and scope requests.
- **Agent.** These calls now fail as out of scope:
  - `/agent/query` (and the WebSocket) with an out-of-scope `target`, or an
    out-of-scope URL as the first host of a new agent or pilot objective;
  - agent tools aimed outside the run.

  An assist-mode chat that only mentions a host is not refused. The run
  scope still keeps that host unreachable.
- **UI.** The agent page and finding template refinement show "Target
  outside your organization's scope", with the server's reason and a hint.
  The new i18n keys are `common.targetOutsideScope` and
  `common.targetOutsideScopeHint`, in all 7 locales.

## Left out

- **Names are not resolved.** A name under an organization domain that
  points to a private or never-listed address is refused only where the
  transport pins (agent) or by the redirect hook's literal checks. The LLM
  red-team scanner and Wappalyzer use plain httpx; only the hook (redirect
  hops) was added to the red-team scanner.
- **Target files.** Targets passed in files (`-l hosts.txt`, `-iL`) are not
  read by the agent gate. The sandbox egress relay and Lictor remain the
  backstop. Lictor's own `enforce_scope` hook is still behind
  `AGENT_ENFORCE_ORG_SCOPE` (off).
- **Existing schedules and the schedule worker.** Schedules created before
  s3 are not re-validated, and the schedule worker only runs the RoE check
  at fire time. Discovery `/full` may still probe hosts it finds under other
  TLDs (`use_tldfinder`).
- **CLI target extraction is heuristic.** Unknown flags whose value looks
  like a host may cause a false refusal. Header, data, output and wordlist
  flags are skipped.
- **Unit tests.** `backend/tests/conftest.py` sets
  `AGENT_RUN_ORG_SCOPE=false` for tests that set an organization context
  without modelling its assets. The s3 tests turn it on.
