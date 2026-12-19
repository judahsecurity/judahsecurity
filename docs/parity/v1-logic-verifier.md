# v1-logic-verifier: business-logic and mass-assignment proof, a scripted verifier, and claims awaiting verification

s9 routed business-logic and mass-assignment cells to lanes that can close
them, but a positive stopped at "attempted with evidence":

- `COVERAGE_TO_PROOF["business_logic"]` was `None`;
- the only business-logic proof was the j1 quoted replay, which needs the
  proof text to be absent from every request (a tampered value is *sent*);
- mass assignment had no proof kind of its own (the class inferred
  `authorization`, whose `state_change` proof needs a second identity);
- the ledger showed the proven claim as `not_attempted`, and the scorer as
  `tested_no_signal`.

This phase adds the proof kinds, a hunter tool that produces their receipt, a
scripted independent verifier, and a distinct ledger state. The s9 twins now
reach **verified**.

## 1. Proof kinds (`proof_policy.py`, `logic_tamper.py`)

| Class | Proof kinds | New |
|---|---|---|
| `business_logic` | `quoted_replay`, **`logic_tamper`** | `logic_tamper` |
| **`mass_assignment`** (new class) | **`mass_assignment_readback`**, `state_change` | class and kind |

`_CLAIM_PATTERNS` now infers `mass_assignment` (mass assignment, BOPLA)
before `authorization`. "mass assignment" stays in the authorization pattern,
so an explicit `authorization` claim that mentions it is not a conflict, and a
cross-identity canary write keeps `state_change`.
`COVERAGE_TO_PROOF["business_logic"] = "business_logic"`.

### The receipt: `test_logic_tamper`

One bounded sequence against an observed write and the GET that shows its
effect:

```
read-back -> control write -> read-back -> restore
read-back -> tamper write  -> read-back -> restore -> final read-back
```

| Mode | Class / kind | Control | Tamper |
|---|---|---|---|
| `workflow` | `business_logic` / `logic_tamper` | The observed body, or a near-miss `control_value` in the same field | Only `field` changes, to `tamper_value` (price, quantity, coupon, state) |
| `mass_assignment` | `mass_assignment` / `mass_assignment_readback` | The observed body; it must **not** carry `field` | The observed body plus `field` = `tamper_value` |

Arguments: `mode`, `write_url`, `write_method` (POST/PUT/PATCH), `body`,
`field` (dotted path), `tamper_value`, `control_value` (workflow),
`readback_url`, `readback_field`, `cleanup {method, url, body?}`, `headers`
(credential headers dropped), `identity`.

### What proves it (`receipt_check`)

Every check is recomputed from the stored `http_exchange` records the receipt
names. The receipt's own booleans and values are never trusted. Any missing
piece fails closed.

1. Six recorded exchanges, in time order, one explicit identity: pre-control
   read-back, control write, post-control read-back, pre-tamper read-back,
   tamper write, post-tamper read-back.
2. Both writes are the receipt's method and URL and send JSON objects. The
   tamper body equals the control body with only `field` set to the tamper
   value. Workflow: the control sends a different value there. Mass assignment:
   the control does not send the field.
3. Both writes answer 2xx. Every read-back is the same GET and answers 2xx with
   a scalar at `readback_field`.
4. Same starting state: pre-control and pre-tamper values are equal. Without
   a restore between the runs, an accumulating state (cart lines) fails here.
5. The tamper changed the state (post-tamper differs from pre-tamper), and
   the tampered state differs from the control's (post-tamper differs from
   post-control).
6. Mass assignment: the read-back shows exactly the sent value. The field did
   not hold it before, and the control did not change it.
7. Quotes, using the j1 helpers on **responses only**. The quote is the JSON
   member as written in the tampered read-back (for example `"total": -75.0`).
   It must:
   - be in that response;
   - be absent from the control's read-back and from the read-back request;
   - carry the tampered value.

### Pair rule (`proof_valid`, both kinds)

- Two distinct `logic_tamper_probe` receipts: the hunter's, cited by the
  candidate, and a newer one from the verifier run. Both pass
  `receipt_check`.
- The candidate class matches the mode.
- Same write method and URL, field, read-back URL and field, and identity.
- The candidate target is the write URL.
- The verifier's exchanges are its own and come after the hunter's.
- The tamper value must be fresh:
  - numbers must differ;
  - a string may repeat only as the recorded `hunter_value` fallback (below);
  - a boolean may repeat.

## 2. Scripted verifier (`logic_tamper.verify_candidate`)

Runs in `independent_verify` after the upload-execution verifier, before
`verify_from_receipt`, the generic quoted replay and the model verifier.

- **No confirmed receipt.** It returns `None`, so the other routes still
  apply (a business-logic claim can still use quoted replay).
- **Write rules.** `assessment_scope.assert_method_allowed` is checked first. When
  the write is closed, nothing is sent. The candidate goes inconclusive with
  `needs write permission: <METHOD> <path>`, plus the next step "approve
  writes".
- **Fresh canary.** Integers move by 1-3 and keep their sign. Floats are
  scaled by 0.6-1.4 and keep their sign. Strings get `prowl-<hex>`.
- **String fallback.** An enumerated field may refuse a random string
  (`role=admin`). For mass assignment only, the hunter's string value is then
  retried, recorded as `canary: hunter_value`. The run's own pre-state
  read-backs still show the field did not hold that value.
- **Fresh control.** The verifier also sends its own control, then restores.
- **Cleanup:**
  - an explicit `cleanup` request (a DELETE needs the operator's approved
    path; otherwise a person is asked);
  - or, for PUT/PATCH, the same write path with the original value;
  - the final read-back must equal the original, or the residue is reported.
- **Cleanup ledger (n1 style).** Each canary write is a `logic_canary` row and
  each restore outcome a `logic_canary_cleanup` row ("restored and verified"
  or `RESIDUAL (...)`), in the run's action ledger.
- **Severity.** Capped at high (`verified_severity`), basis
  `logic_tamper_readback`. The publish re-check is unchanged: a high
  publication severity still needs the model re-check before
  `create_finding` (tested).

Tool grants:

| Lane | Tool | How it is used |
|---|---|---|
| `business_logic` | `test_logic_tamper` | Workflow mode |
| `api_authz` | `test_logic_tamper` | Mass-assignment mode |
| `independent_verifier` | `test_logic_tamper` | Model verifier: `record_verify_verdict` takes `{kind, hunter_artifact_id, artifact_id}` |

Other wiring:

- `SENDS_HTTP_TOOLS` and the phase map include the tool.
- The result lists every exchange as `{"evidence_id": …}`, so the specialist
  loop credits them to the hypothesis.
- `evidence_store.validate` and `proof_packet` accept `logic_tamper_probe`.

## 3. Ledger state `awaiting_verification`

A proven executor claim with evidence still goes back to the graph as retry
(so a failed verification can be retried), but is now reported distinctly:

| Where | Change |
|---|---|
| `penetration_task_graph` | `TaskNode.awaiting_verification`, set by `apply_executor_summary` on a proven claim with evidence; cleared on killed/blocked and when the hypothesis turns proven/killed. `ledger_status()`; snapshot rows carry `awaiting_verification` and `ledger_status`. |
| `independent_verify.apply_verdict` | Confirmed: node `proven` with the verified evidence ids. Refuted or inconclusive: the flag clears, and `last_failure` says why. |
| `action_ledger` | `record_hypotheses` stores `awaiting_verification`. `latest_run` maps it through the new `hypothesis_coverage_state()`, the single rule the benchmark tests use too. |
| `run_work` | Work-item state `awaiting_verification` (not rerunnable while waiting). |
| `run_outcome` | `hypotheses: {by_status, awaiting_verification}` for the latest run. |
| `product_class_benchmark` | New miss reason `awaiting_verification`, after `found_not_published`. |
| UI | `TrustBoundaryMap` label "claimed · awaiting verifier" (7 locales). `ProofFunnel` counts it as tested and agent-confirmed. `AgentRunWorkItem.state` union. |

## 4. Benchmark: s9 twins through dispatch, verifier, gate and scorer (no model)

Source: `backend/tests/test_v1_logic_verifier.py::test_twins_reach_verified_through_dispatch_verifier_and_scorer`.

**Method.** As in s9: twins on loopback, observation → capability map →
cells → passive leads, and the real `manager.fireteam_dispatch` with a
scripted specialist (`LogicSpecialist`).

**The scripted lane.** It does the following:

1. Runs `test_logic_tamper`:
   - cart: `count` 1 → -3, read-back `GET /api/cart` `total`, cleanup
     `DELETE /api/cart` (operator-approved path);
   - profile: add `role`, read-back `GET /api/me`.
2. Reads the object back once more with `replay_http_request`.
3. Records the cell.
4. Submits the receipt when `proof_confirmed`, with severity medium.

**Real steps.** The dispatch runs the real independent verifier. Publication
uses the real `finding_publish_allowed` gate and the `_emit_finding_to_sink`
contract. Scoring is `score_case`.

| Case | Lane | Cell | Candidate | Receipts (hunter + verifier) | Published | Scorer |
|---|---|---|---|---|---|---|
| business_logic positive | business_logic | in_focus | **confirmed** (fresh count, e.g. -5) | 2, both cleanup verified; cart total back to 0 | 1 | **pass**, verified TP 1 |
| business_logic negative | business_logic | tested_clean | none (tamper refused, 400) | 1, cleanup verified | 0 | **pass** (negative with evidence) |
| mass_assignment positive | api_authz | in_focus | **confirmed** (fresh `prowl-…` role) | 2, both cleanup verified; role back to `member` | 1 | **pass**, verified TP 1 |
| mass_assignment negative | api_authz | tested_clean | none (role ignored) | 1, cleanup verified | 0 | **pass** |

Before v1, the same positives ended `tested_no_signal` with 0 verified
(s9 table).

The s9 test's own plan still sends no receipt (compare_requests and a replay).
Its positive now scores `awaiting_verification` instead of
`tested_no_signal`.

The positive also asserts that the ledger checkpoint taken after verification
already records the hypothesis as `proven` with evidence. Bug 1 below broke
this.

## Bugs found and fixed

1. **The ledger checkpoint after verification recorded the pre-verification
   graph.** `tools.py:16657` (fireteam_dispatch) reloaded the brain after
   `run_independent_verifiers` but checkpointed the stale `graph`. A hypothesis
   the verifier had just confirmed was written to the run ledger as
   `not_attempted` until the next dispatch. Now the graph is re-synced from the
   verified brain first.
2. **A verified hypothesis carried no evidence on its graph node.**
   `independent_verify.py:2617` (`apply_verdict`). When the claim came through
   a coverage lease rather than a task lease, the node had no executor
   evidence. It stayed `ready` until a re-sync, then read `proven_unverified`.
   On confirmation the node is now `proven` with the verified evidence ids.
3. **Nodes the graph sent back were stranded as lease-less "running".**
   `penetration_task_graph.py:282` (`sync_graph_from_brain`).
   `apply_executor_summary` leaves the hypothesis `in_progress` for a proven
   claim and for a weak-negative re-check. The next sync turned the `ready`
   node into `running` with no lease:
   - it could never be claimed again, so the weak-negative re-check
     (`AGENT_RECHECK_WEAK_NEGATIVES`, on in the ARTEX profile) never ran;
   - the ledger showed it in progress (or interrupted).

   A ready node that has run before and holds no lease now stays ready. A
   never-run node put in progress by hand still reads running.
4. **`aegis-vanguard/data/vuln_classes.json` had drifted from
   `PROOFS_BY_CLASS` since j1.** The quoted-replay classes were missing, and
   `test_vuln_classes_sync` failed; it is outside the default suite.
   Re-synced, and `sync_vuln_classes.COVERAGE_TO_PROOF` maps business_logic.

## Flags

`AGENT_LOGIC_TAMPER_PROOF`, **default ON**. Off means:

- the tool refuses;
- both proof kinds are refused;
- the scripted verifier steps aside, so these claims stay inconclusive as
  before.

Why on by default:

- the route is additive and fails closed;
- writes go only through the run's existing write rules;
- DELETE cleanup still needs a person's approval;
- severity is capped at high.

The ledger state and the bug fixes are not flagged (reporting and
correctness). The ARTEX profile is unaffected.

## Deliberately left out

- **The model publish re-check.** It is not replaced for these kinds. A high
  claim still needs it, so a scripted run without a model publishes only up
  to medium.
- **Multi-step workflow skips.** Step order or a missing step is not a single
  field change on one write; those stay with quoted replay or the model
  verifier.
- **Non-JSON bodies.** Form-encoded and multipart bodies are not handled.
  Read-back fields are dotted JSON paths only.
- **Write-path restore for POST.** No restore is guessed for a POST without a
  `cleanup` request. It is recorded as residual, and the proof usually fails
  on rule 4.
- **The v2 batch's routing files.** Untouched: `vulnerability_catalog`,
  `class_lab_manifest`, `stubbed_harvest`, `capability_map`,
  `operator_deepen`, `finding_lessons`, `scoped_race_assigned`, and
  tester_loop's follow-up lane.

## Files

- New: `backend/app/services/agent/logic_tamper.py` and
  `backend/tests/test_v1_logic_verifier.py` (24 tests).
- Backend:
  - `proof_policy.py`, `independent_verify.py`, `evidence_store.py`,
    `proof_packet.py`, `external_candidates.py`;
  - `tools.py` (tool registration, docstring, post-verification re-sync);
  - `fireteam_service.py` (grants, prompts);
  - `prompts.py`, `penetration_task_graph.py`, `action_ledger.py`,
    `run_work.py`, `run_outcome.py`;
  - `core/config.py`.
- Harness: `product_class_benchmark.py`, `README.md`.
- Vanguard: `data/vuln_classes.json`, `scripts/sync_vuln_classes.py`.
- Frontend: `TrustBoundaryMap.tsx`, `ProofFunnel.tsx`, `lib/api.ts`, and the
  i18n messages in 7 locales.
- Tests: `test_s9_logic_routing.py`. `_ledger_rows` uses the real ledger rule,
  and the positive expects `awaiting_verification`.
