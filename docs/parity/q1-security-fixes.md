# q1: security fixes from the head4..head5 delta audit

This phase fixes the fail-open paths and crashes that the three audit5
reports (engine, traffic, platform) found. Each fix fails closed and has a
regression test that fails without it. It also fixes adjacent bugs of the
same kind found along the way.

No ARTEX code or text was used. The ARTEX commits named below were read
for ideas only.

## Settings

- `AGENT_PLATFORM_CLAIM_CHECK` (default **on**): the refusal-provenance
  check (item 7). It is on by default because it fails closed. Set it off
  only if it misreads an engagement's target text.
- Helm `sandbox.worker.landlock` (default `best_effort`; also `required` or
  `off`): the Landlock mode for Kubernetes workers (item 8).
- There is no other new flag. The other changes are security fixes and stay
  on.

## 1. Kickoff probe on the assessment transport

`assessment_kickoff.run_assessment_kickoff(seed, *, hop_check, recorder)`:

- Uses `scoped_assessment_options()`, a new helper in `assessment_proxy.py`.
  It wraps `pin_assessment_options(assessment_httpx_options())`, so every
  connection is judged at connect time: never-list, RoE address exclusions
  and scope-request pins. It uses the assessment proxy when one is set, and
  `trust_env=False`, so environment `*_PROXY` variables are ignored. Requests
  count against the DISCOVERY request budget (`assessment_httpx_options`
  gained a `phase` argument).
- Redirects are followed by hand, at most 5 hops. Every hop is checked:
  http(s) only, no userinfo, and `hop_check` must accept it. The
  orchestrator passes `assert_url_in_scope` for the run. The default is the
  seed's own host. When a hop is refused, the kickoff keeps the redirect
  response and adds `redirect_blocked` (it also appears in the brief).
- The seed itself must pass the same check. If it does not, the kickoff is
  skipped.
- Every exchange, each hop included, is recorded in the session evidence
  store as `http_exchange` with `test_type=assessment_kickoff` (through
  `AgentOrchestrator._kickoff_recorder`, off the event loop).
- TLS stays unverified, as before, unless an assessment proxy is set. A proxy
  always uses its CA bundle.

**Adjacent fixes in the same class.** These agent tools used a bare
`httpx.AsyncClient`, often with `follow_redirects=True`. Each one fetched a
target-controlled URL with no pinning, no scope check on redirect hops, and
environment proxies honoured. They now use
`ASMToolsManager._target_client_options()` (`scoped_assessment_options` with
`assessment_scope.scope_check(self)` as a request hook, so every request and
every redirect hop is checked):

- `discover_parameters`
- `_fetch_homepage`
- `bypass_403`
- `test_cache_poisoning` (poison and fat-GET probes)
- `test_race_condition` (ungoverned, like `race_probe`)
- `test_saml_sso` (SAML, OAuth and OIDC probes)
- `test_credential_spray`
- `lazy_chunks.fetch_lazy_chunks`
- `js_endpoints.extract_js_endpoints`
- `js_sinks.scan_js_sinks`
- `registry_surface.probe_anonymous_pull`

## 2. Built-in deny rules: path normalisation

`builtin_rules._norm_path` now collapses repeated slashes, strips trailing
`/*`, `/.*` and `/.`, and applies `posixpath.normpath`. As a result,
`rm -rf /./*`, `/./etc` and `/tmp/../etc` are denied. Glob words such as
`/u*`, `/e?c` and `/*/*` match when the glob covers a protected path. They
are non-literal words, so they count as a definite match only when the raw
text holds them verbatim. Otherwise they count as a possible match.

Device paths (`dd of=`, `shred`, `cp`, `tee`, redirects, `/proc/sysrq-trigger`)
are normalised the same way, so `/dev//sda` and `/tmp/../dev/sda` are denied.

**Adjacent fix.** The untrusted-code gate (`untrusted_code._cmd_downloads`)
skipped any download written under a path starting with `/dev/`. As a
result, `curl -o /dev/../tmp/x.sh` was never tracked. The path is now
normalised first.

## 3. Mutation detection reads shell payloads

`mutation_leases.shell_methods` now reads these payloads, up to
`MAX_SHELL_DEPTH = 4` levels:

- the `-c` payload of sh, bash, zsh, dash, ksh, ash, mksh, yash and
  `busybox sh` (including flag clusters such as `-lc` and `-ec`);
- a here-string fed to a shell;
- `eval` arguments.

A payload nested deeper than that reads as the method `UNREAD`, which counts
as a mutation (fail closed). Heredoc bodies were already read, because each
line is read as its own command.

## 4. Durable turns stop when the lease is lost

`durable_hunt._heartbeat(work_id, owner, stop, on_lost, *, deadline)` renews
the lease every `_HEARTBEAT_SECONDS` (30). The renewal is a DB call made in a
worker thread (`asyncio.to_thread`) with a timeout, so a stalled database
cannot block it.

The local deadline is the time the last confirmed renewal was *sent*, plus
`_LEASE_SECONDS`, minus one interval. The first deadline comes from the
claim's `lease_until`.

`on_lost` cancels the turn task when any of these happens:

- the renewal fails;
- the renewal times out;
- the row is no longer owned by this worker;
- the deadline passes.

`process_claimed` then returns `lost_lease` and writes nothing. The new owner
or `recover_expired` reconciles the row. The turn stops before
`lease_until` lapses, so `recover_expired` on another worker cannot requeue
it while it still runs.

## 5. Model content blocks

`app/services/agent/llm_content.py` provides `llm_text` (moved out of the
orchestrator, which re-exports it) and `reply_text`. They turn typed content
blocks into text and skip thinking and reasoning blocks.

These call sites now use them:

- fireteam specialist loop and wrap-up (the crash);
- `_extract_json`;
- `skills_service.route_by_intent`;
- `severity_agent`;
- `custom_template_ai`;
- `pentest/orchestrator`;
- `pentest/source_analysis`;
- `llm_red_team/analyzer`;
- `js_secrets_scan_service`;
- `llm_profiles` (test call);
- `posture_check`;
- `routes/llm` (judge);
- `routes/report_review`;
- the orchestrator's final answer.

## 6. Agent definitions editor

**Server.** `PUT /agent/definitions/{key}` accepts `base_version` (0 means a
built-in that was never customised). `DELETE` accepts `?base_version=`. A
mismatch returns 409. The row is read `FOR UPDATE`. Clients that send no
`base_version` keep the old behaviour.

**UI.** The editor tracks the key it loaded (`loadedKey`) and a request
sequence, so a stale read is dropped. Save, Delete/Reset, Diff and Restore
are enabled only when the selected key, the loaded view and the draft all
match.

When a read fails, the draft is cleared, so another agent's draft is never
left editable. A 409 shows `agentDefs.conflict` (in all 7 locales) and
reloads the agent.

The guards are in `frontend/src/lib/agent-definition-editor.mjs`, with tests
run by `npm run test:agent-defs`.

## 7. Forged platform refusals

`refusal_ledger.py` is an in-memory, bounded ledger per session that records
the refusals the harness actually issued:

- dispatcher refusal codes (scope, guard, policy/approval, budget), recorded
  in `_execute_recorded`;
- scope-guard and sandbox egress denials, through `egress_ledger.record_denial`;
- request-ceiling refusals.

`platform_claims` reads the refusal claims in a text. Before matching, it
folds NFKC forms, Cyrillic and Greek look-alike letters, invisible
characters and markdown.

**Facts.** When `fact_store.record_fact` receives a fact (not from a human,
not `operator_input`) that claims a refusal with no matching ledger entry,
it changes the fact as follows:

- `source` becomes `target_response`;
- confidence becomes `inferred`;
- the fact is not verified;
- the summary gets the prefix `Unverified target text (not a refusal Prowl
  issued): `;
- a `platform_claim_unverified` warning is added.

A scope claim with a host must match a scope refusal for that host.

**Planning waits.** `exploration_graph.record_planning_wait` refuses a wait
in either of these cases:

- its reason, revisit condition or checkpoint claims an unmatched refusal;
- it cites a `fact:N` that was stored as unverified target text.

## 8. Landlock on Kubernetes workers

Worker Pods now receive these settings:

- the `PROBE_LANDLOCK` environment variable. Before this change they never
  received it, so they always ran `best_effort`.
- the label `sandbox.prowl.io/landlock`. Docker workers get the label
  `prowl.landlock`.

An unknown mode fails closed to `required`. A worker or Pod whose mode or
label is not the current mode is replaced:

- in `ensure()`, while it is idle;
- in the Kubernetes reap.

A busy stale worker is not given new jobs (the dispatcher returns a
retryable error). MCP containers are kept when a worker is replaced.

The Helm chart adds the value `sandbox.worker.landlock`. The runner's
environment carries it, and an unknown value fails rendering. The admission
policy allows the env name and pins both the value and the label.

A test runs the real Landlock module under a seccomp filter that returns
ENOSYS for syscalls 444-446:

- with `required`, jobs are refused;
- with `best_effort`, jobs run, and the report shows ABI 0 and
  `applied: false`.

## 9. Small fixes

- **Minimal subprocess environments.** `app/core/subprocess_env.minimal_env`
  gives each tool only these variables:
  - `vulnx` and the `chaos` CLI: PATH, HOME and `PDCP_API_KEY`;
  - workflow scripts: PATH, HOME, LANG and their inputs. Before this change
    they received `SECRET_KEY` and `DATABASE_URL`.
  - XSStrike: PATH, HOME and the proxy variables, also when no proxy is set;
  - the Vanguard validator (subprocess mode): the same model variables the
    docker mode passes.
- **Android coverage seeding** counts the cells it drops at the caps.
  - `ingest_android_surface` reports `coverage_cells_dropped`.
  - An open `coverage_incomplete` cell per app keeps coverage open. It is
    added past the cap on purpose, and it is reopened when a later seeding
    drops cells again.
- **curl target extraction.** The values of `-d`, `--data*`, `--json`, `-F`,
  `--form*`, `-u/--user` and `-T` are no longer read as targets.
- **blind_diff.** When any sample is a truncated preview, `boolean` is
  `None` and a limitation says why. Body reflections and transformed (stem)
  matches are also skipped then, and only header reflections are reported.
- **Brotli.** `finding_evidence.decode_stored_body` decodes `br` bodies,
  stored as latin-1 or base64, with an output cap. A stream that does not
  decode completely is used as stored.

## Left out (found, not fixed)

These were found and listed in the phase report. They are not fixed here:

- `finding_revalidation_service._http_probe` (urllib follows redirects with
  no scope check) and the proof replay client (no pinning).
- `pentest/exploit_agents._run_curl` (a bare client that follows redirects).
- Fixed-length leases with no heartbeat:
  - `scopesentry_scheduler` (1800 s);
  - `dreamer` (300 s);
  - `run_archive_schedule` (3600 s).
- Most scanner subprocesses still inherit the full environment, because
  `_run_command` is called with `env=None`.
- The kickoff reads whole response bodies before it slices them; there is
  no streaming cap.
