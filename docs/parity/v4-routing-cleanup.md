# v4-routing-cleanup: the mismatches v2 listed, and a lane-name sweep

v2 (`v2-routing-fixes.md`, "Listed, not changed") left eight places where a
lead, a cell, a card and the tool that closes the work pointed at different
lanes. This phase fixes all eight, sweeps every routing table and grant for
lane names that do not exist, and adds a test that keeps them honest.

## Routing, before and after

| Work | Before | After | Where |
|---|---|---|---|
| `cors` cells, recon idea | injection | **api_authz** | `vulnerability_catalog.specialist_for_class`, `recon_inventory._CLASS_ROUTES` |
| `scoped_cors_probe_assigned` | injection | **api_authz** (removed from injection) | `fireteam_service` |
| `cors_credentials` hunt → lane | (no mapping: the card picked no lane) | **api_authz** | `capability_map.select_specialists_for_map` |
| cors lessons | auth_logic, api_authz, injection | auth_logic, api_authz | `finding_lessons.CATEGORY_LANES` |
| deepen "cors" | explorer | **api_authz** | `operator_deepen` |
| `oauth`, `saml_sso` cells | auth_logic | **saml_sso** | `specialist_for_class` |
| passive `oauth`/`saml_sso` leads, recon `oauth` | auth_logic | **saml_sso** | `passive_signals._CLASS_SPECIALIST`, `recon_inventory` |
| source lead deserialization (CWE-502, pickle/yaml.load/marshal) | injection | **server_injection** | `source_leads` |
| source lead open redirect (CWE-601, "redirect") | spa_client | **injection** (the class's lane); a client-side sink (DOM rule, `window.location`, `.tsx/.vue/...`) becomes `dom_open_redirect` → **spa_client** | `source_leads.lead_class` |
| finding lessons "deserialization" | (fell into command_injection via "RCE") | own category → server_injection | `finding_lessons` |
| `param_injection` card | "SQLi/SSTI/cmd", sqli lane | **SQL only** (CWE-89) | `methodology_catalog`, pack |
| server-side classes on observed inputs | no card | new **`server_side_injection`** card → server_injection | `methodology_catalog`, new pack, topics |
| `file_path_traversal` card | injection | **server_injection** | `methodology_catalog` |
| `open_redirect` card | auth_logic | **injection** | `methodology_catalog` |
| `sqli` hunt card | "SQLi/SSTI/command injection" | SQL only; new `server_injection` hunt card | `engagement_brain._HUNT_CARDS` |
| hunt names `server_injection`, `xxe` | no lane | **server_injection** | `capability_map` |
| `AGENT_HUNT_SPECIALISTS` | no graphql_api / file_upload / saml_sso / agent_tools | all four added | `config.py`, fallback in `tools.run_hunt_engine` |
| scoped browser `recommended_specialists` | `wordpress_assessment`, `api_assessment`, `auth_assessment` (not lanes) | injection, api_authz, auth_logic | `scoped_assessment/planning.py` |

## Decisions and why

**1. CORS → api_authz.** Six of the eight places that know about CORS
already named `api_authz`: its role prompt (the canary-Origin procedure,
Keycloak webOrigins), the `cors_credentials` hunt card, both CORS methodology
cards (`cors_acao_credentials`, `keycloak_cors_web_origins`), passive cors
leads and the lessons. Only the cell routing, the recon idea and the tool
grant said `injection`. CORS is a cross-origin read policy (CWE-942/346), not
input abuse; `injection`'s role and prompt do not mention it. So the cells,
the recon route and the tool moved to `api_authz`, and `injection` lost the
tool. The probe is unchanged: it still requires a leased
`surface_applicability` cors cell, and the lease check does not depend on the
lane name. The api_authz prompt now names the tool for a leased cors cell.

**2. OAuth/SAML → saml_sso.** The dedicated lane is what most sources
already used: recon (`saml_sso`), the capability-map hunt and its
`has_oauth_sso` slot, the `saml_sso` hunt card, the `oauth_sso_misconfig`
methodology card, and deepen (v2). Only the cell routing, passive-lead
hypotheses and recon's `oauth` alias said `auth_logic`. Keeping two lanes for
one class meant a passive OAuth lead opened an `auth_logic` hypothesis and an
`auth_logic` cell while the hunt dispatched `saml_sso`. `auth_logic` keeps
login, session, JWT, CSRF and WebSocket handshakes. `saml_sso` had only
`test_saml_sso`, `compare_requests` and curl/browser, which cannot re-send the
exchange a lead cell names, so it gained `get_api_operation_inventory`,
`list_captured_requests`, `replay_http_request`, `mutate_captured_request`,
`queue_finding_followups`, `log_engagement_approach` and `save_note`, plus a
short prompt for leased oauth/saml cells (tamper one thing: redirect_uri,
state/PKCE, code reuse, assertion signature). Max turns 6 → 8. Every one of
these tools already runs through the scope, method and request-ceiling checks.

**3. Source leads.** Deserialization is a server-side sink (deepen and the
`server_injection` role say so; the proof class is `quoted_replay`), so the
lead goes to `server_injection`, whose prompt now covers it: a benign
serialized value against a control, `proof_quotes` + `control_evidence_id`,
never a command gadget. Open redirect leads now follow the class
(`open_redirect` → injection, which holds the Location-header probe); a sink
that is clearly client-side is `dom_open_redirect`, which routes to
`spa_client` like the cells.

**4. Server-side injection card.** `param_injection` is now SQL only. The new
`server_side_injection` card opens whenever there are parameter-rich paths, a
search box, or any query/form/body input in the parameter inventory (s7's
baseline: every such input gets command injection, traversal and SSTI, NoSQL
for JSON). Its evidence prefers an input whose observed value shape raises a
server-side class. Its pack and the Web Security topics for SSTI, command
injection, NoSQL and traversal point at it.

New cells link to "the lane's first open hypothesis". With a lane card
seeded early, that captured the XML-variant XXE cell, so the XXE hypothesis
could never be backed by its own cell's evidence (v2's xxe twin regressed to
`evidence_captured = False`). `coverage_cells._lane_hypothesis` now prefers a
hypothesis opened for the exact input (`Hypothesis.parameter`), then the
first open one as before.

**5. Hunt specialists.** `graphql_api`, `file_upload`, `saml_sso` and
`agent_tools` are added; a test checks that every attack lane any built-in
class routes to is plannable (inventory/triage lanes app_mapper, js_secrets
and vuln_triage are not hunt workers). The hunt stays bounded by
`AGENT_HUNT_WORKERS`, `AGENT_HUNT_MAX_INTENTS`, rounds and spend; the planner
still refuses an unlisted name.

**6. Test traffic is not observation.** `_http_exchange` maps every exchange
into the operation ledger. An exchange made for a hypothesis, a coverage cell
or a verifier run (`hypothesis_id`, `coverage_cell_id`, `verification_run`)
now maps the operation with no observer identity
(`runtime_mapper.normalize_request(identity=None)` → `identities: []`).
Before, a specialist replaying A's request as B made B an observer: A got a
matrix cell with B as baseline (the twin closed it as a reasoned skip) and B
got operation-review cells for every parameter of A's operation. Untagged
exchanges (the commander browsing as B) still count as observations.

**7. `diff_identity` granted to api_authz.** It compares two recorded
exchanges from the session evidence store and sends nothing
(`engine_memory_tools`), and the matrix plan's first step after an
automatic replay is exactly that comparison. So the lane that claims matrix
cells now holds it, and the plan text is unchanged. A test checks that every
tool the plan names is held by that lane (profile plus the authorization
grant in `_run_specialist`).

**8. Replay verdicts reach the operation hypothesis.** New
`identity_matrix_replay.feed_operation_verdicts`, called at the end of
`replay_open_cells`. When every matrix cell of an `operation-<id>` hypothesis
is closed (`tested_clean` or reasoned `skipped`), none carries a signal or a
candidate, and at least one was closed by a replay deny, it folds one
`killed` result with the baseline and actor evidence ids through the graph's
own `apply_executor_summary`. No `penetration_task_graph` change was needed,
and no proof/verifier file was touched. It skips a node that is terminal or
leased, and marks the cells `matrix_verdict_fed` so the same receipts are
never fed twice.

Because it uses the normal fold, `AGENT_RECHECK_WEAK_NEGATIVES` applies: one
technique (`compare_requests`) is a weak negative, so with the ARTEX profile
on (the default) the node goes back once with a RE-CHECK instruction, exactly
as a specialist's single-technique negative would, and the specialist's
second technique kills it. With re-check off, the replay-only idor negative
twin now scores **pass** / `negative_with_evidence` (before:
`negative_not_evidenced`). Counting the replay as two techniques would have
been a policy change in verifier territory (v3), so it was not done.

## Lane-name sweep

`test_v4_routing_cleanup.py::test_every_lane_any_routing_table_or_grant_names_exists`
collects every lane name from: recon routes, source-lead CWE and keyword
tables, deepen keys, lesson lanes, passive-lead tables, hunt cards, the
capability map's attack list, `hunt_to_specialist` and `thin_hunt_map`,
signal-escalation lane strategies, hunt-engine class map,
`AGENT_HUNT_SPECIALISTS`, the return values of `specialist_for_class` and
`coverage_cells._specialist_for`, every `profile.name in (...)` grant in
`fireteam_service`, and every `specialist=` keyword / `"specialist":` value
in the agent package (methodology cards, hypotheses, threat cards). Four
candidate source labels are allowed (`client_first_pass`, `exposure_check`,
`hygiene_check`, `orchestrator`). A second test plants `"api_logic"` to show
the sweep catches it.

The sweep found one real mismatch: the scoped browser's
`recommended_specialists` (shown to the model) named `wordpress_assessment`,
`api_assessment` and `auth_assessment`, which are not lanes; they are now
`injection`, `api_authz` and `auth_logic`.

## Bugs found on the way

1. **The XXE cell lost its hypothesis to a lane card** (see decision 4):
   fixed with `coverage_cells._lane_hypothesis`.
2. **Scoped browser recommended non-lanes** (see the sweep): fixed.
3. **`sync_engagement_brain` dropped `followup_planning`** when its output
   was over `AGENT_TOOL_OUTPUT_MAX_CHARS`: the compact fallback kept the
   graph prompt and coverage counts but not the follow-up planner status the
   caller reads. One more open hypothesis (the new card) pushed
   `test_observation_followups` over the limit. The compact view now keeps it.
4. **The CORS hunt card selected no lane**: `cors_credentials` had no entry in
   `hunt_to_specialist`, so the card never put a lane in the wave. Same for
   the `xxe` card. Both mapped.

## Flags

No new flag. The routing and grant changes follow each lane's role. Test
traffic not counting as observation and the replay verdict fold change no
approval or bound, and the fold respects the existing weak-negative re-check.
The ARTEX profile (on by default) is unaffected; the suite passes with it on.

## Left out

- `scoped_cors_probe_assigned` still accepts only `surface_applicability`
  cells. Passive cors leads open a hypothesis, not a cell, so this does not
  strand work.
- Request captures (`request_capture`) are still recorded for untagged 2xx
  exchanges of a named identity. Tagged test traffic was already excluded
  there by `hypothesis_id`; cell-only tagged traffic is not, and it feeds
  authorization leads, not observers. Not changed.
- `hunt_engine.SPECIALIST_CLASS` has no class for the new hunt lanes, so a
  confirmed finding on an input blocks any of them there, as for auth_logic
  and api_authz today.

## Files

Agent services: `vulnerability_catalog.py`, `passive_signals.py`,
`recon_inventory.py`, `source_leads.py`, `finding_lessons.py`,
`operator_deepen.py`, `methodology_catalog.py`, `methodology_procedures/`
(`packs/param_injection.json`, new `packs/server_side_injection.json`,
`web_security_topics.json`), `engagement_brain.py` (hunt cards),
`capability_map.py`, `coverage_cells.py` (`_lane_hypothesis`),
`fireteam_service.py` (api_authz, injection, saml_sso, server_injection
profiles), `runtime_mapper.py`, `tools.py` (`_http_exchange` observer rule,
hunt fallback list), `identity_matrix_replay.py`,
`scoped_assessment/planning.py`; `core/config.py`.

Tests: new `backend/tests/test_v4_routing_cleanup.py`; deliberate
expectation updates in `test_v2_routing_fixes.py` (routing table, extra class
tools for oauth/saml_sso/cors, a stale comment), `test_s9_logic_routing.py`
(routing table) and `test_scoped_client_response_dependency.py` (cors lease
lane).

Not touched: `proof_policy`, `independent_verify`, the authorization proof
path, in-band XXE, GraphQL/WebSocket verification, `penetration_task_graph`,
`action_ledger`, the s6 scorer, and `docs/PROWL_ARTEX_PARITY.md`.
