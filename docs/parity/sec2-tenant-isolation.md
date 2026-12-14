# sec2: agent roles and tenant isolation

Two decisions from the user:

- Starting or controlling an agent run needs at least the **analyst** role.
  Viewers keep read access.
- The agent must only read or write data of its **own organization**.

There is no feature flag. Both changes close access gaps. Analysts and
admins see no change in how runs behave.

The new module `backend/app/services/agent/tenant_guard.py` holds the shared
helpers:

- `session_owner_org` and `session_owned_elsewhere`
- `require_run_org` and `org_filter` (fail closed when the org is missing)
- `can_drive_agent`

Most tests are in `backend/tests/test_sec2_tenant_isolation.py`.

## 1. Roles

| Surface | Before | Now |
| --- | --- | --- |
| `POST /agent/query`, `/approve`, `/answer`, `/scoped-assessments` | any user | `require_analyst` |
| `POST /agent/sessions/{id}/stop`, `steer`, `compact`, `load`, `candidates`, `capture-token`, `har` | any user | `require_analyst` |
| `POST /agent/sessions/{id}/side-questions` | viewer | `require_analyst` |
| Agent WebSocket `/agent/ws/{id}` (query, approval, answer, steer, compact, load, stop) | `user_can("agent.run")`, which viewers had | refused at `init` for viewers (`code: role_required`, close 4003), and for inactive users |
| `POST /pentest/sessions`, `/action`, `DELETE /pentest/sessions/{id}`, pentest WebSocket | any user, any organization | analyst, own organization |
| `POST /mcp/call`, `/mcp/execute/{tool}` (raw scanners) | any user | `require_analyst` |

These surfaces were already analyst or admin, so nothing changed for them:

- the rest of run control (specialists, constraints, deepen, credentials);
- retarget, batch-stop, run templates (analyst) and triggers (admin);
- shared-browser control, traffic replay, workspace writes and confirmations.

The other paths that drive runs were checked and already enforce the role:

- A trigger fires as its `run_as` user and refuses one who is not an active
  analyst or admin of the org.
- The MCP platform server's `start_run` and `start_retest` require the key
  owner to be an active analyst or admin.
- The Telegram chat bridge acts only for chats and users an admin
  allowlisted. Its config is admin-only.

Permissions (`backend/app/core/permissions.py`):

- The built-in **viewer** role no longer includes `agent.run` or
  `agent.active_testing`.
- The `agent.run` route map, used for custom roles, now also covers:
  `capture-token`, `har`, `retarget`, `side-questions`, `findings/deepen`,
  specialist `steer`/`kill`/`answer`, `sessions/batch-stop`, and pentest
  session writes.

Frontend:

- `app/agent/page.tsx` reads the role from `useAuth`. For a viewer it:
  - shows a read-only notice;
  - disables the composer, Send, Stop, Compact, Turbo, Plan workflow,
    approval buttons and uploads;
  - does not open the run WebSocket, so the page polls over REST;
  - guards each handler with a toast.

  A user whose role has not loaded yet is not treated as a viewer, so the
  page keeps working while auth loads. The backend enforces the rule either
  way.
- `RunControlPanel` shows a read-only note for viewers.
- `app/pentest/page.tsx` disables New Pentest and hides Start, Stop and Retry
  for viewers.

Tests:

- `test_viewer_gets_403_on_every_run_driving_rest_route`: 16 routes plus
  pentest delete.
- `test_builtin_viewer_role_has_no_agent_run_permission`
- `test_websocket_refuses_viewer_before_any_query`

## 2. Tenant isolation: item-by-item

### Fixed (each has a test)

1. **CRITICAL: `/agent/approve` and `/agent/answer` had no session-ownership
   check.**
   - **Problem.** Both resolved the caller's org and resumed the LangGraph
     thread `thread_id = session_id`. An org-B user who sent org A's
     session id resumed org A's checkpoint (messages, brain) and got the
     result. `/answer` also appended to org A's conversation row.
   - **Fix.** Both routes call `_require_session_org` first.
   - **Test:** `test_resume_and_control_of_other_org_session_is_404`

2. **The orchestrator now guards session ownership.**
   - **Fix.** `invoke`, `resume_after_approval` and `resume_after_answer`
     call `_session_tenant_refusal` before `clear_stop` or anything else
     keyed by the session id. They refuse when:
     - the session id belongs to another org;
     - the run has no org;
     - the ownership check fails.
   - **Why.** This covers every caller: REST, WebSocket, triggers, MCP,
     scheduled and durable hunts, and Leo.
   - **Test:** `test_orchestrator_refuses_foreign_session_and_missing_org`

3. **Owner lookup beyond the conversation row.**
   - **Problem.** `_require_session_org` and the WebSocket connect check only
     looked at `agent_conversations`. A session with no conversation row
     counted as "free". That includes scheduled and durable sessions, and a
     WebSocket or REST run in flight before its row exists. Org B could then
     steer, stop or load-brief it, or start a run on it and inherit the
     checkpoint, in-memory controls, shared-browser profile and egress
     ledger.
   - **Fix.** `session_owner_org` checks, in order:
     1. the conversation row;
     2. the live run org in `run_control`;
     3. `agent_run_ledger`;
     4. `agent_run_snapshots`.

     `/agent/query`, `_require_session_org` (used by every session route) and
     the WebSocket connect all use it. REST and WebSocket runs now pass the
     org to `register_run`.
   - **Tests:** `test_session_owner_lookup_covers_every_source`,
     `test_websocket_refuses_session_owned_by_other_org`, and the live-run
     case in `test_resume_and_control_of_other_org_session_is_404`.

4. **`_save_conversation` could append to another org's row.** It now
   refuses and returns `False`.
   - **Test:** `test_save_conversation_never_appends_to_other_org_row`

5. **Checkpoint survived conversation delete.**
   - **Problem.** The LangGraph checkpoint is keyed by the session id only.
     After `DELETE /agent/conversations/{id}`, the id could be claimed again
     and the old thread state resumed.
   - **Fix.** Delete now also calls `checkpointer.adelete_thread`.
   - **Test:** `test_deleting_a_conversation_drops_its_checkpoint_thread`

6. **Tools treated a missing org as "every org".**
   - **Problem.** `query_assets`, `query_vulnerabilities`, `query_ports`,
     `query_technologies`, `analyze_attack_surface`, `get_asset_details` and
     `search_cve` used `if org_id: query.filter(...)`.
   - **Fix.** They now refuse with `NO_ORG_MESSAGE` when the org is missing,
     and the filter is unconditional.
   - **Test:** `test_platform_query_tools_fail_closed_without_org_and_hide_other_org`

7. **`assess_finding_risk` skipped the org check when the org was missing.**
   It also gave different errors for "missing" and "another org's" finding.
   It is now a single org-scoped join, and a missing org is refused.
   - **Test:** `test_assess_finding_risk_refuses_other_org_finding`

8. **Per-run state on the process-wide `ASMToolsManager` singleton.**
   - **Problem.** These attributes were plain instance attributes, shared by
     concurrent runs of every org:
     - `_retest_context_loaded`, `_retest_recorded`, `_retest_replays` (org
       A's retest replay bodies);
     - `_sample_refs` (captured request samples, which `mutate_captured_request`
       resolves by reference);
     - `_packet_refusals`, `_scoped_general_get_count` (one org's run used
       another's GET budget);
     - `_early_verdict_observer`.
   - **Fix.** They are now `SessionValue`s, keyed by (org, session).
   - **Test:** `test_singleton_tool_state_is_per_org_session`

9. **`tool_executions.get` without a run id returned any execution by id.**
   It now needs a matching run id or session id.
   - **Test:** `test_background_execution_lookup_needs_a_matching_run_or_session`

10. **`ingest_scan_output(path=...)` read the shared `AGENT_SCAN_INGEST_DIR`.**
    Paths now resolve under `AGENT_SCAN_INGEST_DIR/<organization_id>/`; no org
    means refused. **Operator action:** move existing files into per-org
    folders.
    - **Test:** `test_scan_ingest_path_is_confined`, extended

11. **Network access requests.**
    - **Problem.** `scope_requests.file_request` matched an existing request
      by session id only, so another org's approval could be returned. It
      also accepted a missing org, and then no RoE was checked.
      `request_network_access` passed the missing org through.
    - **Fix.** Both queries now filter on the org, and a missing org is
      refused.
    - **Test:** `test_scope_requests_are_org_scoped_and_need_an_org`

12. **Palace memory.**
    - **Problem.** `store_drawer(None, ...)` stored a drawer with no org,
      which every tenant reads as a global drawer.
    - **Fix.** A drawer without an org is now only accepted for admin
      `knowledge` docs, or for `manual` drawers without a session. Run
      output (`tool`, `specialist_diary`, `engagement_brain`,
      `conversation`, or anything with a session id) is dropped.
    - **Test:** `test_palace_drops_run_memory_without_org`

13. **Leo (`run_leo_for_finding`) loaded the finding by id only.** The route
    checked the org, but the service did not. It now joins on the run's
    org.
    - **Test:** `test_leo_refuses_other_org_finding`

14. **Pentest module had no tenant scoping at all.**
    - **Problem.**
      - `GET /pentest/sessions` listed every org.
      - Create took any `organization_id`.
      - Get, results, report, action and delete loaded by id only.
      - The WebSocket accepted any valid token for any session and started
        the run.
    - **Fix.** All routes are now scoped to the caller's org (superusers
      keep cross-org access), with analyst for writes. The WebSocket checks
      the token's user, role and org.
    - **Test:** `test_pentest_sessions_are_scoped_to_the_callers_org`

15. **Autonomy snapshot read without an org check.** The scan schedules
    autonomy view now ignores a snapshot of another org under the same
    session id. One-line fix, no dedicated test.

16. **Guard tests.**
    - `test_agent_code_has_no_unscoped_org_owned_queries` parses every
      `backend/app/services/agent/*.py` file. It flags
      `.query(<org-owned model>)` calls that have no `organization_id`
      nearby. 15 reviewed exceptions are listed in `ALLOWED_UNSCOPED`, each
      with a reason (keyed by a server-generated run id, filter built in a
      variable, or session already verified).
    - `test_agent_tools_never_make_the_org_filter_optional` forbids the
      `if org_id: query.filter(organization_id == ...)` pattern in the tool
      modules.

### Verified OK (no change)

- **Lookups by id in the tools.** These are all scoped by org, or by (org,
  session):
  - findings: `_load_org_finding`, used by retest context, replay, record
    retest and evidence binding; `variant_of`;
  - prior findings, dedup and reconfirm;
  - mentions and attachments (`chat_context_block`);
  - workspace list, read and write (`session_dir(org, session)`);
  - evidence store and traffic index (namespace is
    `sha256(org:session)`), so `read_evidence`, `search_evidence`,
    `diff_identity`, compare and replay are scoped too;
  - engine memory (`get_node`, `get_specialist_output`, facts, capabilities,
    planning waits, frontier, specialist traces);
  - run goals (`prove_goal`), side questions, deepen, operator constraints;
  - `load_prior_hunt` and `load_prior_conversation_brief`;
  - notes, palace search and wake-up, knowledge base (own org plus global
    docs);
  - custom tools, MCP registry and MCP client (org argument, refuse without
    org);
  - lessons (`finding_lessons`) and Dreamer (org taken from the state row);
  - capability ledger and the shared browser
    (`_require(session_id, organization_id)`).
- **Background contexts.**
  - `asyncio.create_task` and `asyncio.to_thread` copy context variables.
    `_in_worker_thread` uses `to_thread`.
  - Every `ThreadPoolExecutor.submit` in the agent and notification code
    passes the org explicitly: run triggers, kill switch, chat bridge,
    notifications, interception audit, LLM usage.
  - Scheduled hunts use `sched-<org>-<hash>` session ids. Durable hunts check
    the snapshot's org.
  - Leo uses `leo-<finding id>`.
  - The notification `emit` drops events without an org.
- **Shared stores keyed by session id**, all now safe because a session id
  can only belong to one org (item 3):
  - in-memory stores: `run_control` (steers, compact, load briefs, price
    limits, stop flags), the egress ledger, mutation leases, `llm_chain`
    and the tool single-flight key;
  - the shared-browser profile directory, on disk;
  - the LangGraph checkpointer (`thread_id = session_id`).

  The tool single-flight key and the follow-up runtime also include the org
  themselves.

### Remaining

- **The checkpointer is still keyed by `thread_id = session_id`**, with no
  org prefix. The ownership guard (items 1 to 3 and 5) is what keeps it
  safe. Moving to `"{org}:{session}"` would orphan every existing checkpoint
  and was left out.
- **Session ids are still chosen by the client.** Org B can squat an unused
  id that org A later picks. This is denial of service only: org A is
  refused and nothing leaks. The UI uses UUIDs.
- **In-memory session state after a conversation delete.** The egress ledger
  and `run_control` entries (stop flags, steers, load briefs, price limits,
  the candidate inbox) are not purged on delete. The checkpoint, evidence,
  tool runtime and browser are purged. The id stays owned while ledger or
  snapshot rows exist. The delete route removes ledger rows, but not the
  snapshot.
- **Raw scanners on `/mcp/call` and `/mcp/execute`** (now analyst) run
  nuclei, naabu and similar tools without scope or RoE checks. They should
  get the same scope gate as agent tools, or become admin-only. This was
  out of scope here.
- **The pentest orchestrator's internal tools** (`app/services/pentest`) were
  not audited. The routes that start pentests are now scoped.
- `findings_groups`, `oracle_enrichment_service`, `risk_driver_service` and
  `ip_classifier_service` use `if organization_id:` filters. They are called
  from routes or workers with an explicit org (superusers see all), not from
  agent tools, so they were left as they are.

## Verification

- Backend and harness suite with 8 workers: 3582 passed, 45 skipped. The 19
  new tests are in `test_sec2_tenant_isolation.py`.
- Existing tests updated:
  - route tests now use analyst users that have `is_active` and `role`;
  - sqlite fixtures now create `agent_run_ledger` and `agent_run_snapshots`
    for the owner lookup;
  - the scan-ingest test uses per-org folders.
- `ruff check --select F821,F822,F823 backend/app/services/agent`: clean.
  `ruff check --select F` on touched files: only warnings that were already
  there (`agent.py`, `pentest.py`, `scan_schedules.py`).
- `npx tsc --noEmit`: clean.
