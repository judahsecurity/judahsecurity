# sec3: tenant isolation follow-ups

This phase covers the "Remaining" list of `sec2-tenant-isolation.md`.

There is no new agent-loop flag. Every change closes an access gap. New
settings:

- `PENTEST_REPO_DIR` (default empty). It sets where white-box repositories
  are read from. While it is empty, `repo_path` is refused.
- `AGENT_ARCHIVE_WORKSPACE_MAX_BYTES` (default 64 MB). It caps the workspace
  bytes that a run archive carries.

The tests are in four files:

- `backend/tests/test_sec3_mcp_direct_calls.py`
- `backend/tests/test_sec3_pentest_tenant.py`
- `backend/tests/test_sec3_session_purge.py`
- `backend/tests/test_sec3_session_ids.py`

The sec2 guard scan in `test_sec2_tenant_isolation.py` now also covers
`services/pentest`.

## 1. `/mcp/call` and `/mcp/execute/{tool}`: fixed

**Before.** These routes ran the raw scanners with no tenant context, so
Lictor's scope hook saw no organization and let any target through.

**Now.** Both routes go through `app/services/mcp_direct_guard.py`, then run
the tool under the caller's `current_organization_id` and `current_user_id`.
The guard does three things.

### Targets

- **What is checked.** Every host, IP, CIDR or URL in the arguments:
  - CLI tokens and `--flag=value` values;
  - URLs anywhere in the arguments, including inside header values such as
    `Host: x`;
  - JSON arguments, for the browser, crawler and interceptor tools;
  - list arguments such as `urls`.
- **Not treated as hosts.** Tokens that look like file names (`.txt`, `.yaml`,
  `.json` and similar), and paths.
- **Refused flags.** Flags whose targets or destination cannot be checked
  are refused:
  - target-list files: `-l`, `-list`, `-iL`, `-dL`, and `-iR` (random
    targets);
  - request files: `-r`, `-request`;
  - proxy and resolve flags: `-x`, `--proxy`, `--resolve`, `--connect-to`.

  Each tool has its own exceptions where a flag means something harmless. For
  example, hydra `-l` is a login name.
- **Network tools.** A network tool (`NETWORK_TOOLS`) with no inline target is
  refused.

### Scope

- **Assets.** Each target must be an in-scope asset of the caller's
  organization, or a subdomain of one, the same rule as retarget and the MCP
  platform server use. An IP or CIDR target must sit inside an in-scope IP or
  range asset.
- **Rules of Engagement.** Each target must also pass the organization's RoE:
  - `scope_in` and `scope_out`, with CIDR containment and overlap;
  - "RoE enabled but no document accepted" refuses;
  - `restricted_scan_types` is matched against the tool name (`sqlmap` or
    `execute_sqlmap`). `allowed_scan_types` is not applied: it lists platform
    scan types, not tool names.

### Policy

The guard evaluates the organization's agent tool-confirmation policy the
same way `confirmation_service.gate` does. It does not create a pending
confirmation, and turbo, session rules and autonomous auto-approve do not
apply, because there is no run.

- `deny` from the policy or from an interception rule refuses everyone.
- `confirm` comes from:
  - the policy (the default policy sends every `execute_*` except light
    recon);
  - a confirm rule;
  - RoE `requires_agent_confirmation`;
  - never-auto tools.

  A `confirm` decision needs an **admin** caller, whose direct call counts as
  the human approval. An analyst gets 403 with a pointer to run the tool from
  an agent session, where it waits for approval.

**Decision.** Policy enforcement outside a run is only meaningful as "who may
approve". Admin-only for confirm-gated tools keeps light recon, such as
httpx, subfinder, curl and katana, usable by analysts. That is what the
Vanguard harness's `prowl tool` uses.

### Other changes

- **Audit.** Every call is audited as `mcp.direct_call`, with outcome
  `success`, `failed` or `denied`. The audit row holds the targets, the policy
  decision, whether an admin approved, and a preview of the arguments.
- **Refusals** answer 403.
- **Permission map.** `POST /mcp/call` and `/mcp/execute/*` map to
  `agent.active_testing` for custom roles.

### Remaining

- Target extraction is best effort for exotic CLI syntax. It fails closed
  only for the cases listed above.
- Lictor's own `enforce_scope` hook is still behind `AGENT_ENFORCE_ORG_SCOPE`.
  The new gate does not depend on it.

## 2. Pentest services: fixed and verified

### Fixed

- **Session target.** `POST /pentest/sessions` refuses (403):
  - a `target_url` that is not in the organization's scope or RoE;
  - an `auth_config.login_url` that is not in scope;
  - a `repo_path` outside `PENTEST_REPO_DIR/<org id>/`, including through
    symlinks and `..`.

  `PentestOrchestrator.run` repeats the check, because rows written before
  sec3 exist. A failing check marks the session FAILED before anything runs.
- **Tool executions.** Before sec3 they ran with no organization context, and
  the LLM could call any tool on the agent tool manager, with any target.
  - `_execute_tool` now allows only the active pentest agent's declared tools.
  - It refuses tools the organization's policy denies.
  - Every target must pass the scope and RoE check from item 1.
  - Network tools need an inline target.
  - The run now sets `current_organization_id` and
    `current_session_id = "pentest-<id>"`. Platform tools are therefore
    scoped to the organization, and Lictor, the egress controls and the
    evidence namespace see the tenant.
- **Session row access.** After the first load, the orchestrator reads and
  writes its session row filtered by the session's organization
  (`_load_session`), including when it persists findings.
- **Report.** `generate_pentest_report` takes `organization_id`, and the
  route passes it.
- **Report crash.** The report no longer crashes on a finding whose
  `exploit_response` is null. This bug was found while testing.

### Verified

- **Results** are written only to the run's own session id.
- **Status messages** go only to the WebSocket that started the run. There is
  no broadcast manager in the pentest module.
- **Background tasks** carry only the session id. The organization is read
  from the row, and the route already checked that the caller owns it.
- **Dead code.** `exploit_agents.py` and `auth_testing.py` are not imported
  anywhere and make no database queries.

### Guard test

`test_pentest_services_have_no_unscoped_org_owned_queries` runs sec2's AST
scan over `services/pentest`. `PentestSession` was added to the
organization-owned model list.

### Remaining

- Pentest runs do not pause for `confirm` decisions. A pentest is an
  analyst-started autonomous engagement with no approval loop. Only `deny`,
  scope and RoE are enforced.
- Connecting the pentest WebSocket still starts a run without checking the
  session's phase. This is not a tenant issue.

## 3. Purge on delete: fixed

### Entry point

`app/services/agent/session_purge.py` has two entry points:

- `apurge_session(org, session, durable=True)`, which is async;
- `purge_session(...)`, which is sync and skips async callbacks.

Modules register callbacks with `register(name, fn, durable=...)`. Modules
that register at import time are listed in `_REGISTRANTS`, so a purge never
misses a module that is not loaded yet.

### Callers

- `DELETE /agent/conversations/{id}`, which replaces the ad-hoc cleanup there.
- `POST /agent/conversations/batch-delete`, through the same function.
- An archive with `trim`, which does a memory-only purge. The conversation
  still exists, so rows, files and the checkpoint stay.

### Memory callbacks

These always run.

| Callback | What it purges |
| --- | --- |
| `run_control` | steers, compact, load briefs, price limit, stop flag, run org, candidate inbox. A live task is refused. |
| `egress_ledger` | the session's ledger (`forget`) |
| `interception_controls_cache` | cached turbo and rules |
| `specialist_registry` | handles and status sink |
| `confirmations` | pending approvals, denied as "session deleted" |
| `shared_browser` | `schedule_close` |
| `mutation_leases` | idle lease tables, any run id |
| `request_budget` | the session's request budget |
| `egress_governor` | governors, any run id |
| `llm_chain_cache` | the cached model chain |
| `tool_runtime` | the session's bucket on the singleton tool manager: run budget, constant-response gate (held by the evidence store in the bucket), identities and receipts |

Dispatch dedup reads the specialist registry, so it has nothing of its own to
purge.

### Durable callbacks

These run on delete only.

- **`checkpoint`**: the LangGraph thread.
- **`evidence`**: the evidence files.
- **`run_snapshot_file`**: the snapshot file on disk.
- **`workspace`**: the workspace folder.
- **`session_rows`**:
  - always deleted: run snapshot, autonomy work, candidate inbox, session
    controls, operator constraints, deepen requests, side questions, session
    credentials, scope requests and run goals;
  - **engine memory**: facts, graph nodes and edges, specialist traces,
    capabilities, coverage waivers and Dreamer state.

### Decisions on archived sessions

- **Engine memory and traces** are deleted with the conversation unless a
  verified archive of the session exists. The archive does not package them,
  and a restore brings back a run whose memory is still useful.
- **Workspace.**
  - Archives now carry the workspace as `data/workspace/<path>`, up to
    `AGENT_ARCHIVE_WORKSPACE_MAX_BYTES`. Files over the cap are counted as
    `workspace_skipped`.
  - A restore writes the files back, without overwriting existing ones.
  - On delete, the folder is removed unless the session's only verified
    archives predate sec3 (their manifest has no `workspace_files` count). In
    that case the folder is kept, so nothing is lost.
- **Kept on purpose:**
  - approval decision history (audit);
  - LLM usage (billing);
  - palace drawers, notes and skill events (organization memory);
  - scoped-assessment run records.
- **Coordination modules.** The callbacks for the modules being reworked for
  cross-process coordination live in `session_purge.py`. They only call those
  modules' public functions: confirmation store, specialist registry, shared
  browser and egress ledger. The kill switch is per organization, so it has
  nothing to purge.

### Tests

- After delete, a session with the same id starts clean in every store
  listed above.
- `session_owner_org` returns None.
- Another organization's session is untouched.

## 4. Session id pre-claim: fixed (opt in), behaviour documented

**Current behaviour.**

- Session ids chosen by the client still work.
- The owner is fixed at first use (sec2 owner lookup).
- Org B can squat an id that org A later picks. The only effect is that org
  A is refused: nothing leaks.
- The UI uses `crypto.randomUUID()`.
- `POST /agent/query` without an id already issues a UUID.

**New, backward compatible.**

- `POST /agent/sessions` (analyst) returns a fresh server-issued UUID.
- Connecting to `/agent/ws/new` gets a server-issued id in the `connected`
  message.
- A server-issued id is 122 random bits that no one knows before first use,
  so it cannot be pre-claimed. No reservation row is stored.
- The permission map covers `POST /agent/sessions` (`agent.run`).
- The frontend is unchanged and can switch to these routes later.

## Not done

- The checkpointer is still keyed by session id with no organization prefix.
  The sec2 guard plus the purge keep it safe.
- The `if organization_id:` filters in `findings_groups` and similar
  services are unchanged. They are not called from agent or pentest code.
