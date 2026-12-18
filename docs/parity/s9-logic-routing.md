# s9-logic-routing: business-logic, race and mass-assignment work reaches a lane that can close it

s8 opened `business_logic` and `race_condition` endpoint cells from evidence,
but `specialist_for_class` sent them to `auth_logic`. The dedicated
`business_logic` profile had neither `record_surface_coverage` nor
`scoped_race_assigned`. Mass-assignment work was split: stubbed-harvest
writes went to `business_logic`, the `write_echoes_object` lead went to
`api_authz`. The s6 class-lab manifest expects business-logic work under
`business_logic` and mass assignment under `api_authz`.

This phase does three things:

- routes that work to the lane the manifest names;
- gives each lane the tools to close its cells;
- runs the twins through the real dispatch and scorer, with a scripted
  specialist in place of the model.

## Routing, before and after

| Work | Before | After | Where |
|---|---|---|---|
| `business_logic` cell (inventory, s8 evidence, route word) | auth_logic | **business_logic** | `vulnerability_catalog.specialist_for_class` |
| `race_condition` cell | auth_logic | **business_logic** | same |
| `business_logic` cell whose only evidence is an object update (PUT/PATCH JSON, no money, code, negative number or line item) | auth_logic | **api_authz**, with `check=mass_assignment` | `vulnerability_catalog.business_logic_check`, `coverage_cells._specialist_for` |
| Lead cell from `write_echoes_object` | auth_logic | **api_authz**, with `check=mass_assignment` | `coverage_cells.seed_lead_endpoint_cells` |
| Lead cells from `ledger_response`, `state_transition` (and their race twins) | auth_logic | **business_logic** | class routing |
| Passive-lead hypothesis, `race_condition` | auth_logic | **business_logic** | `passive_signals._CLASS_SPECIALIST` |
| Recon idea, `race_condition` | auth_logic | **business_logic** | `recon_inventory._CLASS_ROUTES` |
| Stubbed-harvest "mass" hypothesis and cell | business_logic | **api_authz**, with `check=mass_assignment` | `stubbed_harvest._HYPOTHESIS_TEXT`, `harvest_test_plan` |
| `jwt` / `websocket` cell (commander records, escalations, harvested channels past the hypothesis cap) | app_mapper | **auth_logic** | `coverage_cells._specialist_for` fallback |
| `ml_pipeline_rbac` proof escalation | business_logic | **api_authz** | `signal_escalation._strategy` |
| Stall recovery, mass-assignment cell | stage 2 (injection/logic) | **stage 1** (authorization) | `stall_recovery.stage` |
| Thin-map `business_logic` hunt card | dropped | **business_logic** | `capability_map.select_specialists_for_map` |
| `authz`, `csrf`, `oauth`, `saml_sso` | auth_logic | auth_logic (unchanged; identity matrix unchanged) | |

`check` is a new optional cell field. It never changes the cell id, so
re-seeding is still idempotent. It survives `migrate_coverage_cells` and
snapshots. A hypothesis-linked cell still takes its hypothesis's specialist,
as before.

Checked and left unchanged, because they already agree:

- `penetration_task_graph` (nodes are hypotheses) and `claim_next`;
- `claim_coverage_cell_leases`, which matches `cell.specialist`;
- the fireteam dispatch lane maps (`coverage_followup` takes specialists from
  the cells);
- `hunt_engine` / `AGENT_HUNT_SPECIALISTS`, which already lists
  `business_logic`;
- the capability-map hunt cards and the methodology catalog, which already
  use `business_logic` for workflow cards;
- the identity matrix.

### Why mass assignment goes to `api_authz`

Mass assignment is OWASP API3 (BOPLA). The codebase already treats it as API
authorization in several places:

- the `api_authz` role names it;
- its prompt carries the writable-serializer and
  `queue_finding_followups(vuln_type='mass_assignment')` rules;
- the `write_echoes_object` lead was already `api_authz`;
- the capability-map hunt `mass_assignment` maps to `api_authz`;
- the s6 manifest expects it there.

Only the stubbed harvest disagreed, and it now agrees.

A request that carries workflow evidence as well as an object update (for
example `PATCH {note, amount: 19.99}`) stays a `business_logic` cell. That
lane tests the workflow and the extra fields together.

## Tools granted

| Lane | Added | Why |
|---|---|---|
| business_logic | `record_surface_coverage`, `scoped_race_assigned`, `get_api_operation_inventory`, `list_captured_requests`, `queue_finding_followups` | It closes its own cells and races. The two inventories give it the observed or stubbed-harvest request shape. `compare_requests`, `replay_http_request`, `mutate_captured_request`, `run_custom_probe` and `submit_finding_candidate` were already present. `search_evidence` and `read_evidence` are added at run time to any lane that sends HTTP. `record_fact` comes with `AGENT_SPECIALIST_FACTS`. |
| api_authz | `replay_http_request` | A mass-assignment check is a plain write plus a read-back of the object. The benchmark run found this gap: the read-back was refused. |
| saml_sso, graphql_api, vuln_triage, app_mapper, js_secrets | `record_surface_coverage` | Cells reach these lanes through `recon_inventory` routes (`saml_sso`, `graphql`, `known_cve`, `exposure`, `js_secrets`) or through class routing (`surface_review` and `operation_review` → app_mapper). Each lane was leased cells it had no tool to close. |

Not granted:

- **`transport_variant_probe`.** It switches content type for injection. A
  workflow tamper does not need it.
- **Anything that changes write rules.** `assessment_scope.assert_method_allowed`
  still gates every write. A scoped policy without `allow_writes` refuses
  POST/PUT/PATCH outside the approved path lists. `scoped_race_assigned` still
  needs `race_action_paths` and `race_cleanup_paths`.

### Closed writes are recorded, not skipped

- **Up front.** `operation_directive.annotate_write_permission` marks every
  state-changing endpoint assignment `writes=open|closed`. It uses the same
  rule the transports use, and `fireteam_dispatch` calls it.
- **In the directive.** When writes are closed, the directive says so. It
  tells the specialist to plan from the observed or stubbed-harvest shape and
  to record the cell inconclusive with reason
  `needs write permission: <METHOD> <path>`.
- **As a backstop.** If the specialist returns without closing the cell, the
  lease release does the same: reason `needs write permission: …` and
  `needs_write_permission: true`. The cell stays open (inconclusive). It
  becomes testable once writes are approved.

## Bugs found and fixed on the way

1. **Endpoint cells never got their class guidance.**
   `OperationDirective.to_prompt_block` put the per-class text (csrf → call
   `scoped_csrf_assigned`, race → `scoped_race_assigned`, cors, xxe) under the
   observed-input branch. csrf, cors and race cells are endpoint cells, so
   that text never reached them. It now applies to both branches. New
   business-logic and mass-assignment blocks are added.
2. **Lead cells duplicated observed cells on non-default ports.**
   `seed_lead_endpoint_cells` matched a lead's bare host (`127.0.0.1`)
   against the cell's netloc (`127.0.0.1:8080`). The result was a second cell
   with identity `unspecified` next to the observed one. The lead's origin
   netloc is now used. Hosts match when the netloc is equal, or when the
   hostname is equal and one side has no port. Another port stays another
   origin.
3. **Passive-lead cells could never close clean.** Their identity is
   `unspecified`, and `record_surface_coverage` required the evidence's
   identity to equal it. An `unspecified` cell now accepts any identity's live
   exchange. Named identities must still match.
4. **Routing mismatches.** `ml_pipeline_rbac` escalations went to
   business_logic, and `jwt`/`websocket` cells went to app_mapper. Both are in
   the table above.

## Benchmark: s6 twins through dispatch and scoring (no model)

Source: `backend/tests/test_s9_logic_routing.py::test_class_lab_twins_through_dispatch_and_scoring`.

**Method.** Each twin runs on loopback. The landing-page requests are made
and turned into a capability map, cells and passive leads, as in s8. A
`ScriptedSpecialist` replaces `run_fireteam`, the model loop. It applies a
fixed tool plan to whatever cell the lane was leased. Every tool runs for
real on `ASMToolsManager`, with the same scope, write rules and evidence
store. A tool outside the directive's `allowed_tools` is refused.

`manager.fireteam_dispatch(specialists=[lane])` does the following for real:

- claims the task lease and the coverage lease;
- builds the directive;
- folds the report into the task graph;
- releases the lease.

The ledger rows are the task-graph nodes, mapped with
`action_ledger.latest_run`'s rule. They are scored with
`product_class_benchmark.score_case`.

| Case | Lane that claimed the cell | Cell | Tools used | Cell after | Scorer |
|---|---|---|---|---|---|
| business_logic positive | business_logic | `POST /api/cart/lines` business_logic | compare_requests, replay_http_request, record_surface_coverage | `in_focus`, evidence | attempted, evidence; `tested_no_signal` (not published) |
| business_logic negative | business_logic | same | same | `tested_clean`, evidence | **pass** (`negative_with_evidence`) |
| mass_assignment positive | api_authz | `PATCH /api/me` business_logic, `check=mass_assignment` | compare_requests, replay_http_request, record_surface_coverage | `in_focus`, evidence; role restored | attempted, evidence; `tested_no_signal` (not published) |
| mass_assignment negative | api_authz | same | same | `tested_clean`, evidence | **pass** |

Before s9, the same cells were leased by `auth_logic`. The `business_logic`
lane could not close them and the scorer saw no `business_logic` cell work.

With writes closed (scoped policy without `allow_writes`):

- the directive says `writes=closed`;
- the transport refuses the POST;
- the cell ends `inconclusive` with `needs write permission: POST /api/cart/…`
  and no evidence.

### What "verified" still needs

A positive stops at "attempted with evidence". These classes have no
deterministic validator:

- `proof_policy` lists `quoted_replay` for business_logic, but no
  independent replay verifies a tamper;
- `COVERAGE_TO_PROOF["business_logic"]` is `None`.

A proven executor claim therefore goes back to the graph as retry and waits
for independent verification (`penetration_task_graph.apply_executor_summary`).
The ledger maps a ready node to `not_attempted` with `attempts > 0`, and the
scorer reports `tested_no_signal`.

Reaching "verified" needs two things:

- a scripted verifier that replays the tamper (negative count or client price
  → charged/total read-back; extra field → object read-back) with a fresh
  canary and cleanup;
- a proof kind for `business_logic` that `independent_verify` accepts.

That is not faked here.

## Class → lane → tools cross-check

`test_every_class_lane_holds_the_tools_to_close_its_cells` checks every
`coverage_classes.BUILTIN_CLASSES` entry, plus business_logic with the
mass-assignment check. Each class's lane must hold `record_surface_coverage`
and the class's own assigned tool (race → `scoped_race_assigned`, csrf →
`scoped_csrf_assigned`, jwt → `scoped_jwt_probe`, …).

`test_hypothesis_routing_tables_point_at_lanes_that_can_close_cells` applies
the same check to `recon_inventory._CLASS_ROUTES`,
`passive_signals._CLASS_SPECIALIST` and `stubbed_harvest._HYPOTHESIS_TEXT`.

## Mismatches found and left (file:line)

These lanes have the tools to close the cells, but the benchmark manifest
names a different lane, or the class has no dedicated lane:

- `harness/local_harness/benchmark/class_lab_manifest.py:30`: `xxe` expects
  `server_injection`, but xxe cells go to `injection`
  (`vulnerability_catalog.py:603`; also `recon_inventory.py` and
  `source_leads.py`). Only `injection` holds `scoped_xml_entity_assigned`.
  Fix: either change the manifest to `injection`, or move the class and grant
  the tool. Tests (`test_scoped_xml_xxe.py`, `test_m1_transport_multipart.py`)
  pin xxe to `injection`.
- `class_lab_manifest.py:22,35`: `graphql_authz` and `graphql_batching`
  expect `graphql_api`. `graphql` cells go to `injection`
  (`vulnerability_catalog.py:603`). Only recon ideas go to `graphql_api`
  (`recon_inventory.py:45`), which now has `record_surface_coverage`.
- `class_lab_manifest.py:21,34`: `idor` and `bfla` expect `api_authz`.
  `authz` cells go to `auth_logic` (`vulnerability_catalog.py:594`, identity
  matrix). The brief keeps this unchanged.
- `class_lab_manifest.py:36`: `cswsh` expects `auth_logic`. Websocket cells
  now go there. The harvested-channel hypothesis stays `api_authz`
  (`stubbed_harvest.py:1250`, `capability_map.py:874` `realtime`), because
  cross-user channel access is authorization.
- `operator_deepen.py:35,41`: "oauth" contains "auth", so the auth_logic
  pattern matches first. OAuth deepen requests never reach `saml_sso`.
  Harmless, because auth_logic holds the OAuth tools.
- `finding_lessons.py:150`: `file_upload` lessons go to `server_injection`,
  not to the `file_upload` lane. This affects lesson injection only.
- `tools.py:2594`: `scoped_race_assigned` accepts only
  `source=surface_applicability` cells. A race cell opened only by a passive
  lead (`source=passive_lead`, identity `unspecified`) cannot use it. It can
  still be closed with `record_surface_coverage` (fix 3). Observed requests
  merge into the surface cell (fix 2).
- `tester_loop.py:680,701` and `tools.py:15998`: the `coverage_followup` lane
  takes only `parameter_inventory`, `surface_applicability` and
  `js_inventory` cells. Lead-only cells are dispatched through their
  hypothesis or through stall recovery, never through the first-pass
  follow-up.
- `action_ledger.py:291` with `penetration_task_graph.py:771`: a proven
  executor claim becomes a `ready` node (awaiting verification). The ledger
  maps it to `not_attempted` with `attempts > 0`, so the scorer says
  `tested_no_signal` for a positive that has its signal in hand. A
  `pending_verification` ledger state would make that visible.

## Flags

No new flag:

- routing and tool grants are additive;
- the write gate is unchanged;
- the new directive text and the closed-write reason are informational.

The ARTEX profile, which is on by default, is unaffected. The suite passes
with it on.

## Files

- `backend/app/services/agent/vulnerability_catalog.py`: routing,
  `business_logic_check`, `MASS_ASSIGNMENT_CHECK`. Endpoint classes are
  unchanged.
- `coverage_cells.py`: `check`, `_specialist_for`, lead host and check.
- `fireteam_service.py`: profiles.
- `operation_directive.py`: class guidance for endpoint cells, business-logic
  and mass-assignment blocks, `annotate_write_permission`.
- `tools.py`: dispatch annotates writes, the closed-write release reason,
  `unspecified` identity in `record_surface_coverage`.
- `passive_signals.py`, `recon_inventory.py`, `stubbed_harvest.py`,
  `signal_escalation.py`, `stall_recovery.py`, `capability_map.py`.
- Tests: `backend/tests/test_s9_logic_routing.py` (new) and
  `test_stubbed_harvest.py` (mass → api_authz).
