# v2-routing-fixes: class-lab lanes, cell routing and tools agree

s9 listed eight places where the class-lab manifest expected one lane and the
code routed the work to another, or where a lane could not use the tool that
closes its cell. This phase fixes each one, sweeps the other routing tables,
and runs the five affected twins through the real `fireteam_dispatch` with a
scripted specialist.

## Routing, before and after

| Work | Before | After | Where |
|---|---|---|---|
| `xxe` cell | injection | **server_injection** | `vulnerability_catalog.specialist_for_class` |
| `xxe` recon idea / source lead (CWE-611, `xxe\|xml`) / methodology card `xxe_xml_parser` | injection / injection / ssrf | **server_injection** | `recon_inventory`, `source_leads`, `methodology_catalog` |
| `ssti`, `command_injection`, `path_traversal`, `nosql` recon ideas | injection | **server_injection** (the lane their cells already went to) | `recon_inventory._CLASS_ROUTES` |
| `graphql` cell | injection | **graphql_api** | `specialist_for_class` |
| `authz` cell (captured references, observation follow-ups, harvested writes) | auth_logic | **api_authz** | `specialist_for_class`; `authorization` in `coverage_cells._specialist_for` |
| Operation hypothesis `operation-<id>` (and so identity-matrix, `operation_review`, `input_boundary` cells) | auth_logic | **api_authz**; a WebSocket connect stays **auth_logic** | `runtime_mapper.ingest_operations` |
| Legacy authorization-matrix hypotheses, matrix-replay candidates, threat `T-privilege` (BFLA) | auth_logic | **api_authz** | `authorization_engine`, `identity_matrix_replay`, `threat_model` |
| Proof escalation of an `authz` cell (generic response differential) | auth_logic (moved the cell) | **api_authz** | `signal_escalation.queue_signal_escalation` |
| `websocket` cell | auth_logic | auth_logic (unchanged) | `coverage_cells._specialist_for` |
| Realtime hunt card, `realtime_channel_auth` methodology, harvested-channel `ws` hypothesis | api_authz | **auth_logic** | `capability_map`, `engagement_brain._HUNT_CARDS`, `methodology_catalog`, `stubbed_harvest._HYPOTHESIS_TEXT` |
| Observed (sent) WebSocket connect | no websocket cell | **websocket cell** (auth_logic, rank 1) | `coverage_cells.migrate_coverage_cells` |
| Deepen request "oauth …" | auth_logic | **saml_sso** | `operator_deepen` |
| Deepen "forced browsing" / "trace header" / "lesson" | server_injection / business_logic / saml_sso | explorer | `operator_deepen` (word-start keys) |
| `file_upload` finding lessons | server_injection | **file_upload** | `finding_lessons.CATEGORY_LANES` |
| `cors` finding lessons | auth_logic, api_authz | + **injection** (the lane holding cors cells) | same |
| `csrf`, `oauth`, `saml_sso`, `jwt` cells | auth_logic | auth_logic (unchanged) | |

## Decisions and why

**xxe → server_injection.** `server_injection` is the lane for
deterministic computed-output and known-file proofs. In-band XXE is a
known-file proof: `inband_xxe_probe` reads an allowlisted file and quotes it
against missing-file and no-DTD controls. `server_injection` already held
`inband_xxe_probe` and `transport_variant_probe`. `finding_lessons` and
`operator_deepen` already sent xxe there, and the manifest expects it. The
lane now also holds `scoped_xml_entity_assigned`. `injection` keeps it too,
so nothing loses the tool. The xxe hypothesis sources (recon, source leads,
methodology) follow.

**graphql → graphql_api.** Everything except the cell routing already used
`graphql_api`: the capability-map hunt, the forced slot, the
`graphql_authz` methodology card, recon ideas, deepen and the manifest. The
lane gained `list_captured_requests`, `replay_http_request`,
`mutate_captured_request`, `run_custom_probe` and `queue_finding_followups`,
plus a prompt for resolver-authz and batching checks.

**Object- and function-level authz → api_authz.** The `api_authz` role
already named IDOR and missing auth. Its hunt card is "IDOR/BOLA", and so are
the recon routes (`authz`, `idor`), `finding_lessons`, `passive_signals`
(`authz`), source leads (CWE-639/284/285/862/863), the idor chain cards and
the manifest (idor, bfla). `auth_logic` keeps login, session, token (JWT,
OAuth, SAML), CSRF and WebSocket handshake checks.

The identity matrix rides on the `operation-<id>` hypothesis. That
hypothesis now belongs to `api_authz`, its card text is
"authorization and input-boundary assessment", and the matrix follows it.
k1's tests changed only where the claim specialist is named
(`auth_logic` → `api_authz`). Materialization, caps, blocked identities,
the completion gate and replay are unchanged.

`fireteam_service` gave the authorization proof tools
(`run_authorization_proof`, `generate_authorization_matrix`, …) to a lane
named `"api_logic"`. No profile has that name, so this is fixed to
`api_authz`.

**cswsh stays auth_logic, and realtime follows it.** A WebSocket cell is a
handshake check: auth on upgrade and a foreign Origin. That is the CSRF
family (`cswsh` accepts the `csrf` category in the manifest). s9 already sent
websocket cells to `auth_logic`. The realtime hunt, the methodology card and
the harvested `ws` hypothesis therefore move from `api_authz` to
`auth_logic`. `socketio_idor`, an object-level stream IDOR, stays
`api_authz`. `auth_logic` gained `replay_http_request` for the session-less
re-read.

**Race on lead- and evidence-opened cells.** `scoped_race_assigned` accepts
`surface_applicability`, `passive_lead` and `observation_followup` cells
(`tools.RACE_CELL_SOURCES`). Every other check is unchanged:

- lease;
- POST/PUT/PATCH;
- allowed path;
- `race_action_paths` and `race_cleanup_paths` approvals;
- nonce cleanup template;
- scope;
- observed readback page.

An `unspecified` (passive-lead) identity runs without a session.

**Coverage follow-up includes passive leads.** `passive_lead` is in
`tester_loop.COVERAGE_FOLLOWUP_SOURCES`, which feeds the wave planner, the
dispatch claim filter and the pending-lane keep-alive. This stays bounded
three ways:

- lead cells are capped at `MAX_EVIDENCE_ENDPOINT_CELLS` (48);
- at most four specialists run per wave;
- at most 32 follow-up waves run per run.

Passive-lead cells now also get the endpoint class guidance and
`writes=open|closed` in their directive.

## Bugs found and fixed on the way

1. **The retry wave dropped follow-up identity narrowing.** The rewrite wave
   rebuilt directives without the approved-identity list, so a rewritten
   follow-up ran with the run's default identities. The narrowing now
   applies to both waves (`tools.fireteam_dispatch`).
2. **Hypotheses opened during a wave were lost.**
   `_preserve_live_execution_state` copied live cells and candidates but not
   hypotheses, so a hypothesis a tool opened mid-wave disappeared while its
   cell stayed. New live hypotheses are now kept.
3. **Cell evidence could never back the leased node.** The task lease is
   claimed by graph priority before the coverage cell. Tools refuse a
   hypothesis the cell does not belong to, and the graph folds a report only
   into the leased node. `_align_task_leases_to_cells` now gives back the
   unstarted lease and leases the cell's own hypothesis when that node is
   ready for the same specialist. Nothing has run yet, so the swap has no
   side effects. `coverage_followup` waves are untouched.
4. **In-band probe receipts could never back a verdict.**
   `transport_variant_probe`, `inband_xxe_probe` and `inband_ssrf_probe` took
   no `hypothesis_id`, and in-band receipts were named
   `attack_evidence_id`. The executor keeps only `"evidence_id"` exchanges
   made for the call's hypothesis. These tools now take `hypothesis_id`,
   tag their exchanges with it, and `inband_xxe_probe` lists `receipts`.
5. **An accepted XML variant opened an unowned, low-rank cell.**
   `seed_xml_document_cell` now opens one `server_injection` XXE hypothesis
   per path and ranks the cell 0, because observed XML acceptance is
   evidence.
6. **Command-injection cells never got the scoped-probe guidance.** An
   earlier `elif kind == "command_injection"` branch in
   `OperationDirective.to_prompt_block` shadowed the
   ssti/cmd/traversal branch. The texts are now merged. New guidance covers
   `graphql`, `websocket` and `authz` cells, and the xxe text names
   `inband_xxe_probe`.
7. **One socket was two operations.** A `ws://` connect and an `http://`
   Upgrade request to the same path had different ids, so the second opened
   a duplicate handshake cell. Both are now keyed on the ws scheme
   (`runtime_mapper.normalize_request`).
8. **Deepen matched inside words.** "oauth" matched "auth", "rce" matched
   "forced", "race" matched "trace" and "sso" matched "lesson". Keys now match
   at word starts, and the SSO/OAuth row comes before auth.

## Benchmark: twins through dispatch and scoring (no model)

Source: `backend/tests/test_v2_routing_fixes.py::test_v2_twins_claimed_and_closed_by_the_manifest_lane`.
The method is s9's:

- the twin runs on loopback;
- the observation is mapped into a capability map, operations, parameter and
  lead cells, and the A/B lab accounts are registered;
- `TwinSpecialist` replaces the model;
- every tool runs for real on `ASMToolsManager`, and a tool outside the
  directive is refused;
- evidence ids are kept by the executor's own receipt rule;
- `product_class_benchmark.score_case` scores the result.

The k1/m1 matrix replay is off in this test so the specialist's own claim is
what is measured. With replay on, the same matrix cells close mechanically,
still under `api_authz` (`test_idor_with_matrix_replay_on_…`).

| Case | Manifest lane | Lane that claimed the cell | Cell | Tools that closed it | Cell after | Scorer |
|---|---|---|---|---|---|---|
| xxe positive | server_injection | server_injection | POST /api/v2/items xxe | transport_variant_probe, inband_xxe_probe, record_surface_coverage | in_focus | attempted + evidence, `tested_no_signal` |
| xxe negative | server_injection | server_injection | same | same | tested_clean | **pass** |
| graphql_batching positive | graphql_api | graphql_api | POST /graphql graphql | compare_requests, replay_http_request, record_surface_coverage | in_focus | attempted + evidence, `tested_no_signal` |
| graphql_batching negative | graphql_api | graphql_api | same | same | tested_clean | **pass** |
| idor positive | api_authz | api_authz | GET /api/objects/1 authz (B, anonymous) | compare_requests, replay_http_request, record_surface_coverage | B in_focus, anon tested_clean | attempted + evidence, `tested_no_signal` |
| idor negative | api_authz | api_authz | same | same | both tested_clean | **pass** |
| bfla positive | api_authz | api_authz | POST /api/accounts/B/suspend authz (B, anonymous) | same | B in_focus, anon tested_clean | attempted + evidence, `tested_no_signal` |
| bfla negative | api_authz | api_authz | same | same | both tested_clean | **pass** |
| cswsh positive | auth_logic | auth_logic | GET /live websocket | compare_requests, replay_http_request, record_surface_coverage | in_focus | attempted + evidence, `tested_no_signal` |
| cswsh negative | auth_logic | auth_logic | same | same | tested_clean | **pass** |

All five negatives pass. All five positives stop at "signal in hand, awaiting
independent verification", as in s9: a proven executor claim returns to the
graph as retry, and the scorer reports `tested_no_signal`. Nothing is
published without a verifier, and v1 owns that path.

Before v2, the same cells would have gone as follows:

- **xxe:** leased by `injection`. Its hypothesis was dropped at wave end, and
  its receipts could not back a verdict.
- **graphql:** leased by `injection`.
- **idor/bfla:** matrix cells leased by `auth_logic`.
- **cswsh:** no websocket cell for an observed socket, and the realtime card
  sat in `api_authz`.

In every case the scorer found no cell work under the manifest lane.

## Extra mismatches found

Fixed: see the routing table and the bugs above (the realtime cards, recon
server-side routes, source-lead and methodology xxe, `api_logic`, authz
escalations, lessons for cors and file_upload).

Listed, not changed:

- `passive_signals.py:868` routes `cors` to `api_authz`, while cors cells go
  to `injection` (`vulnerability_catalog.py:620`). `scoped_cors_probe_assigned`
  is only in `injection`. The `api_authz` prompt and the `cors_credentials`
  hunt card also do CORS. Either grant `api_authz` the tool or move the hunt.
- `passive_signals.py:871` and `vulnerability_catalog.py:601` route
  `saml_sso`/`oauth` to `auth_logic`, while recon (`recon_inventory.py:67`),
  the capability-map hunt and deepen use `saml_sso`. Both lanes hold
  `test_saml_sso` and `record_surface_coverage`, so either can close the
  cell.
- `source_leads.py:50,74` route deserialization to `injection`, while
  deepen and lessons treat it as server-side. Open redirect source leads go
  to `spa_client` (`source_leads.py:51,75`) while the class goes to
  `injection`.
- `methodology_catalog.py:1693` `param_injection` is titled
  "SQLi/SSTI/cmd" but belongs to `sqli`. No methodology card opens a
  `server_injection` hypothesis for observed inputs, so the scorer sees
  server-side cell work only through the new XXE hypothesis or passive
  `ssti` leads.
- `config.py:804` `AGENT_HUNT_SPECIALISTS` has no `graphql_api` or
  `file_upload`, so the hunt engine cannot plan those lanes. `injection` and
  `explorer` can chase GraphQL there.
- `identity_matrix.py`: the specialist's own replays as B are mapped as
  observations of B. A then gets a matrix cell with B as baseline, which
  the benchmark closes as a reasoned skip. Test traffic should not change
  who observed an operation.
- `identity_matrix.py:580,598`: the matrix plan tells the specialist to run
  `diff_identity`, but no profile is granted it. It is a commander tool
  (`engine_memory_tools`).
- Matrix cells closed by the m1 replay do not feed a verdict into the
  `operation-<id>` node, so a replay-only negative scores
  `negative_not_evidenced`. That needs a change in how the graph folds
  verdicts, which v1 owns.

## Flags

No new flag:

- the routing and grant changes are consistent with each lane's role;
- the race, follow-up and lease-alignment changes keep every approval and
  bound.

The ARTEX profile, which is on by default, is unaffected. The suite passes
with it on.

## Files

Agent services:

- `vulnerability_catalog.py`
- `coverage_cells.py`
- `runtime_mapper.py`
- `fireteam_service.py`
- `operation_directive.py`
- `tools.py`
- `tester_loop.py`
- `transport_variant.py`
- `operator_deepen.py`
- `finding_lessons.py`
- `recon_inventory.py`
- `source_leads.py`
- `methodology_catalog.py`
- `capability_map.py`
- `engagement_brain.py` (the realtime card)
- `stubbed_harvest.py`
- `signal_escalation.py`
- `identity_matrix_replay.py`
- `authorization_engine.py`
- `threat_model.py`
- `prompts.py` (tool args)

Tests:

- `backend/tests/test_v2_routing_fixes.py` (new, 41 tests);
- deliberate routing expectations updated in `test_k1_identity_matrix.py`,
  `test_observation_followups.py` (plus a retry-wave identity assertion),
  `test_scoped_xml_xxe.py`, `test_m1_transport_multipart.py`,
  `test_m2_browser_harvest.py` and `test_s9_logic_routing.py`
  (routing table and `CLASS_TOOLS`).

Not touched: `proof_policy`, `independent_verify`, `action_ledger`,
`penetration_task_graph`, the s6 scorer, and `docs/PROWL_ARTEX_PARITY.md`.
