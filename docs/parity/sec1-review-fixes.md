# sec1: security review fixes

Fixes for the findings of the first security review of Prowl. Before each fix
the code was read to confirm the finding. All nine findings were confirmed and
fixed; finding 9 was confirmed for turbo and session rules only (see below).
Each fix has a regression test.

No feature flag was added: these changes close gaps and do not change agent
behavior that an organization relies on. There is one new setting,
`AGENT_PROXY_CHECK_ALLOW_PRIVATE` (default off). It only affects the proxy
health check.

## 1. HIGH: generic settings write was open to every org user

**Finding.** Confirmed. `PUT /organizations/{org}/settings/{module}` only
required admin for notifications and the approval-policy keys. Any active org
user, a viewer included, could write the rest of the `agent` module
(`custom_system_prompts`, `llm_records`, `llm_retry`, `llm_provider`,
`tool_confirmation_policy` ...) and all of `rules_of_engagement` (`enabled`,
`scope_out` ...).

**Fix** (`backend/app/api/routes/organizations.py`, `_authorize_settings_write`). Writes are now denied by default:

- **Admin-only modules** (`ADMIN_WRITE_MODULES`). Writing these needs an org
  admin or a superuser:
  - `agent`: prompts, models, approval policy, autonomy.
  - `rules_of_engagement`: scope.
  - `notifications`: where alerts go.
  - `security_checks`: `hermes_env` credentials and the raw `*_cli_args`
    passed to the Argus, Hermes and Nerva CLIs.
  - `cve_enrichment`: `api_keys`.
  - `target`: domain-ownership verification and Tor.
- **Every other module** (scanner tuning, `scan_toggles`, `commoncrawl` ...)
  needs at least the analyst role. Viewers cannot write any module.
  `POST /settings/ensure-defaults` also needs analyst.
- **Rules of Engagement** writes through this route are always refused with
  422, which points to `PUT /roe/{organization_id}`. That route is admin-only
  and records `accepted_by`/`accepted_at`.
- **Agent keys with their own validated routes** are refused with 422, which
  names the right route:
  - `custom_system_prompts`: `PUT /agent/prompts/{role}`
  - `tool_confirmation_policy`: `PUT /agent/tool-catalog/policy`
  - `interception_rules`: `PUT /agent/interception/rules`
  - `llm_retry` and `llm_records`: `PUT /llm/policy`
- **Audit.** Every successful write is audited as `settings.update`; the detail
  now lists the keys and flags policy modules. Every refusal is audited with
  `outcome="denied"`.
- **Frontend flows checked.** The CommonCrawl card (analyst) still works. The
  approval reviewer card (`agent` module) and the notifications cards were
  already admin-only.

**Tests** (`backend/tests/test_project_settings_concurrency.py`):

- `test_viewer_cannot_write_any_settings_module`
- `test_policy_modules_are_admin_only_and_analyst_keeps_scanner_tuning`
- `test_rules_of_engagement_cannot_be_written_through_generic_merge`
- `test_dedicated_agent_keys_are_refused_with_pointer`
- `test_approval_policy_keys_are_admin_only` was updated: an analyst can no
  longer write `llm_model`.

## 2. MEDIUM: allow rules and turbo could approve never-auto tools

**Finding.** Confirmed on every point:

- `validate_rule` had no never-auto check.
- The gate applied `rule_allowed` before any never-auto test.
- Glob tool patterns such as `execute_*`, `run_*` or `mcp_*` covered
  never-auto tools.
- Run templates validated their rules with the same `validate_rule`, so they
  carried the same gap.
- `custom_tool_call` was not a never-auto tool, so turbo accepted admin
  custom tools.

**Fix** (`backend/app/services/agent/interception_rules.py`, `confirmation_service.py`):

- `allow_pattern_hits_protected(tool)` rejects an allow rule if its tool glob
  could match any of these:
  - a `NEVER_AUTO_TOOLS` name, tested with `fnmatchcase`;
  - `custom_tool_call`;
  - a name that starts with a never-auto prefix or with `custom:`. This is
    tested conservatively on the glob's literal prefix, so `[e]xecute_masscan`
    or `*masscan` are refused too;
  - anything, for a bare wildcard (`*`, `?*`).

  This applies to every match type. Deny and confirm rules on the same
  patterns are still accepted. Org rules, session rules, run templates and
  the generic settings route all go through `validate_rule`. Stored rules
  that are now invalid are skipped when loaded (`parse_rules`).
- `needs_person(tool)` returns true for never-auto tools, `custom_tool_call`
  and `custom:<name>`. It is used in two places:
  - The gate's `person_only` check. When it is true, the gate skips both
    allow-rule approval and turbo approval. This is defence in depth for
    rules stored before this change.
  - `derive_always_allow`, which now also refuses custom tools.
- An explicit admin policy entry `custom:<name>: auto` (P8) still lets a
  custom tool run unattended. That entry is an admin decision, not a rule or
  turbo.

**Tests** (`backend/tests/test_interception_rules.py`):

- `test_allow_rules_cannot_cover_protected_tools` (13 patterns × 3 match types)
- `test_narrow_allow_rules_still_validate`
- `test_always_allow_refuses_custom_tools`
- `test_gate_ignores_legacy_allow_rules_and_turbo_for_protected_tools`

## 3. MEDIUM: ReDoS through operator regexes

**Finding.** Confirmed:

- `POST /agent/traffic-rules/test` was viewer-level and ran user regexes in a
  synchronous route: `path_regex` with `re`, and `replace_body` with `re.sub`.
- Saved rewrite rules ran the same regexes in the assessment transport.
- Interception `regex` rules were searched synchronously inside the async
  `gate`.

**Fix:**

- **New `backend/app/services/agent/safe_regex.py`.** The `regex` module was
  already installed and pinned (via tiktoken); it is now a direct dependency
  in `requirements.in`. Patterns compile with it, and every search or
  substitution runs with a timeout: 0.25 s per search, 0.5 s per substitution.
  - **Fallback when `regex` is missing.** Patterns are capped at 500
    characters. A static `sre_parse` check refuses a repeat that contains
    another repeat or an alternation, such as `(a+)+` or `(a|aa)+`. Subjects
    are capped at 64 KiB.
- **Interception rules** use `safe_regex`. A timeout fails closed: a
  deny/confirm rule counts as matched, and an allow rule as not matched.
- **The gate** evaluates rules with `asyncio.to_thread` under
  `asyncio.wait_for`, with a budget of `RULE_EVAL_BUDGET_S` = 2 s. If the
  budget runs out, the call goes to a person (`confirm`).
- **Rewrite rules** (`rewrite_rules.py`) use `safe_regex` for both
  `path_regex` and `replace_body`. A timeout skips the rule; rewrite rules
  already fail open by design.
- `POST /agent/traffic-rules/test` now needs analyst, the same role as saving
  a rule.

**Tests:**

- `test_catastrophic_regex_rule_returns_quickly` (`(a+)+$` and `(a|aa)+$`)
- `test_static_nested_quantifier_check_when_regex_module_is_missing`
- `test_gate_rule_evaluation_has_a_time_budget`
- `test_rule_test_endpoint_needs_analyst_and_bounds_regex_time`, in
  `test_traffic_shaping_routes.py`

## 4. MEDIUM: stored keys could be sent to a new destination

**Finding.** Confirmed in two places:

- **ScopeSentry.** `PUT /integrations/scopesentry/{id}` (analyst) could change
  `base_url` or `auth_header` and keep the stored key. `/test` and `/sync`
  then sent the key to the new host or in the new header.
- **LLM model preview.** `POST /llm/models/preview` with `profile_id` reused
  the saved key and extra headers for any `base_url`. This route is already
  admin-only, so the risk is lower: a key could leave for a host the person
  who entered it never chose.

**Fix:**

- **`same_origin()`** is a new helper in
  `backend/app/services/agent/llm_profiles.py`. It compares scheme, host and
  port, so an `https` to `http` downgrade also counts as a change.
- **ScopeSentry** (`_guard_key_destination`). Changing the origin or the auth
  header now needs an org admin (403 otherwise, audited as denied). It also
  needs the key in the same request (400 otherwise); send `""` to drop the
  key. Saves with an unchanged URL still work for analysts; the UI always
  sends `base_url` back.
- **LLM model preview.** The saved key and extra headers are reused only when
  the effective base URL has the same origin as the saved profile's. Another
  host without a key gets 400. With a key, the saved headers are still not
  sent.

**Tests:**

- `test_changing_destination_needs_admin_and_the_key_again`, in
  `test_scopesentry_sync.py`
- `test_model_preview_reuses_saved_key_only_for_the_same_host`, in
  `test_llm_platform.py`

## 5. LOW-MEDIUM: Ghidra jobs were not bound to an organization

**Finding.** Confirmed. The read tools and `ghidra_analyze(job_id=...)` passed
any job id to the shared sidecar. The sidecar deduplicates by content, so
`cache_hit` revealed that another tenant had analyzed the same binary.

**Fix:**

- **New table `agent_ghidra_jobs`** (`backend/app/models/agent_ghidra_job.py`).
  The primary key is `(job_id, organization_id)`, plus the session id. It is
  created by `create_all`; the model is imported in `main.py`.
- **`ghidra_analyze`** claims the job for the caller's organization. It
  reports `cache_hit` only if that organization already owned the job.
  Otherwise the job is reported as new.
- **Every read tool, and polling by `job_id`,** first calls `_require_owned`.
  An unknown job id and another organization's job id get the same error, so
  the answer does not reveal anything. The database is accessed off the event
  loop.

**Residual risk.** A cross-tenant cache hit can still finish faster than a
fresh analysis. This is a timing signal only; no data is returned.

**Tests** (`backend/tests/test_ghidra_integration.py`):

- `test_job_ids_are_bound_to_the_creating_organization`
- `test_cross_tenant_cache_hit_is_reported_as_a_new_job`

## 6. LOW: confirmations for users without an organization

**Finding.** Confirmed in `backend/app/api/routes/agent_confirmations.py`:

- `_check_access` skipped the check when a confirmation had no organization.
- For a user without an organization, `/summary` and `batch-decide`
  (`session_id`) passed `None` to `list_pending`, which means every
  organization.
- `/history` filtered on `organization_id IS NULL`.

**Fix:**

- `_caller_org`: a non-superuser without an organization gets 403 on the list,
  summary, history and batch routes.
- `_may_access`: confirmations without an organization are superuser-only.
  `batch-decide` skips them for everyone else.

**Test:** `test_org_less_user_cannot_see_or_decide_other_orgs_requests`, in
`test_interception_routes.py`.

## 7. LOW: two organizations could allowlist the same chat on one bot

**Finding.** Confirmed. `Bridge.route` refused a chat at message time if more
than one organization allowlisted it, but nothing stopped the clash when a
config was saved.

**Fix** (`backend/app/api/routes/notification_channels.py`,
`_chat_owned_elsewhere`). `PUT /notifications/chat-bridge` returns 409, and is
audited, if another organization allowlists the same chat id on the same bot.
"Same bot" means the same bot id: the part of the token before `:`. This still
matches after a token rotation, and when both organizations fall back to the
platform token.

**Test:** `test_chat_bridge_chat_belongs_to_one_org_per_bot`, in
`test_notification_channels.py`.

## 8. LOW: proxy check and sandbox health

**Finding.** Confirmed:

- `POST /agent/proxies/{id}/check` connected to any host and port, and
  returned the raw exception text.
- `/admin/sandbox/health` and `/admin/sandbox/selftest` were open to org
  admins, but they report and act on deployment-wide runner state.

**Fix:**

- **Proxy check.** The proxy host goes through `net_guard.check_url` first.
  Metadata and link-local addresses are always refused. Loopback and private
  addresses are refused unless `AGENT_PROXY_CHECK_ALLOW_PRIVATE=true`. A
  refusal is stored as `last_health` with the reason. Errors now report only
  the exception class.
- **Sandbox health and self-test** need `get_current_superuser`, the same
  dependency the `admin_logs` routes use. The sandbox settings page now loads
  the MCP container profiles separately, so org admins still see them. It
  shows "Platform superuser access required" in place of the health card.

**Tests:**

- `test_proxy_check_refuses_internal_hosts_and_hides_error_text` and
  `test_check_proxy_reports_only_the_exception_class`, in
  `test_traffic_shaping_routes.py`
- `test_admin_health_and_rerun_routes`, updated: an org admin gets 403 and a
  superuser gets 200.

## 9. Session controls keyed only by session id

**Finding.** Confirmed for turbo and session interception rules.
`_require_session_org` lets a caller act on a session id that has no
conversation row yet. `agent_session_controls` rows kept the writer's
organization, but nothing checked it:

- another organization could overwrite the row;
- a run of another organization under the same session id inherited the
  turbo setting and the session rules.

Dreamer state and the engine-memory tables are already keyed by
`(organization_id, session_id)`, so they were not affected.

**Fix** (`backend/app/services/agent/interception_store.py`, gate,
`agent_interception.py`). `AgentSessionControl.organization_id` already
existed, so no `ALTER` was needed.

- **Writes.** `_ensure_control` raises `ControlOwnedElsewhere` when the row
  belongs to another organization. The routes return 404, and `always-allow`
  returns 409. A legacy row without an organization is bound to the first
  organization that writes to it.
- **Reads.** `get_control` and `list_session_rules` take the caller's
  organization and hide rows of another organization.
- **Gate.** `controls_apply`: the gate uses a row's turbo setting and session
  rules only when the row's organization is the run's organization.

**Test:** `test_session_controls_are_bound_to_the_writing_org`, in
`test_interception_routes.py`.

## Not changed: product decision for the user

Viewers can start agent runs today: `POST /agent/query` and the related routes
use `get_current_user`. This was left as it is on purpose. Restricting it to
analysts is a product decision. Note that the confirmation gate, Rules of
Engagement and the role checks above still limit what a viewer's run can do
unattended.

## Verification

- Backend and harness suite with 8 workers: 3545 passed, 38 skipped. One
  timing-sensitive test failed in each full run, a different one each time:
  `test_multi_user_regression` (time-based verdict) and
  `test_operator_control_specialists`. Both pass when run alone. They do not
  touch code changed here.
- `ruff check --select F821,F822,F823 backend/app/services/agent`: clean.
  `ruff check --select F` on the touched files: clean, apart from unused
  imports that were already in `main.py`.
- `npx tsc --noEmit`: clean.
