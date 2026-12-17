# Prowl vs ARTEX: remaining gaps

`PROWL_ARTEX_ALIGNMENT.md` brought most of ARTEX's design into Prowl: the planner/worker
loop, loop guards, compaction, layered budgets, fingerprints, replay vault and provider
rotation. This plan covers what is still different. Each item below was checked against the
current code, and the file references point to that code.

The rule ARTEX follows throughout: **the model proposes and code decides.** A negative result,
a chain or a finding counts only when a deterministic check accepts it. The gaps below are the
places where Prowl still accepts the model's word.

## Phase 0: baseline before any change

There are no recorded results in the repo. The only figures are the Gin & Juice runs
mentioned in docstrings: 42 candidates reached the verifier with 0 verified
(`proof_receipt.py`), and other runs had 42 and 53 unconfirmed (`receipt_verify.py`). Without
a baseline we can't tell whether any change below helps.

- Run `harness/local_harness/benchmark/ginandjuice_scorecard.py` and the class lab
  (`class_lab.py`, 15 classes with positive and negative twins). Use the `docker-compose.yml`
  flag set, which already turns on the hunt engine, proof packet, settlement and streaming
  first pass.
- Commit the scorecards under `docs/benchmarks/` with the commit SHA and flag set.
- Track these metrics:
  - verified, reproduced, unverified, refuted and missed counts, with the miss cause for each
    miss
  - candidate→verified conversion
  - false positives on the negative twins
  - target requests used against the ceiling
  - cost
- The baseline runs also produce logs for the three features still in `shadow`:
  `AGENT_DECISION_TRIAGE`, `AGENT_RISK_SCORER` and `AGENT_FINDING_LESSONS`. Use those logs to
  decide whether to enforce or remove each one (see Phase 4).

Every later phase is re-run against this scorecard. Keep a change only if it holds or raises
verified findings without adding negative-twin false positives.

## Phase 1: a killed hypothesis is scoped and never counts as clean — done

**Problem.** The `record_surface_coverage` tool that the model calls already refuses
`tested_clean` without validated transport evidence. `release_coverage_cell_lease` already
turns an executor's "killed" verdict into `inconclusive`. Killing a hypothesis bypassed both
rules: `engagement_brain.update_hypothesis` wrote `tested_clean` for the hypothesis target,
and the write was scoped to anonymous GET with no evidence. So a dead IDOR idea tested as
`alice` closed the surface for every identity and method. That is ARTEX's
"unexamined ≠ clean" failure (`fact_scope.go`, `observation_blindspots.go`).

**Change.**
1. **A kill no longer closes coverage.** `update_hypothesis(status="killed")` writes an
   *advisory* `inconclusive` record. The record carries:
   - the hypothesis's own identity, tenant, parameter and operation
   - the method of the cited evidence
   - the kill evidence IDs

   An advisory write never overrides a row or cell that is already settled or leased, and it
   can't settle anything itself. This is the `advisory=` flag on `record_surface_coverage`
   and `record_coverage_cell`.
2. **Blindspots.** `Hypothesis.untested_dimensions` lists the scopes the kill didn't
   exercise: other known identities, and other methods seen on the same path. Reopening the
   hypothesis clears the list. The planner prompt
   (`format_engagement_brain_for_prompt`) shows these hypotheses under "Blindspots".
3. **Callers pass evidence.** The `update_hypothesis` tool and the task graph
   (`penetration_task_graph.apply_executor_summary`) now pass evidence IDs to the kill.

**Tests.** `tests/test_engagement_brain.py`, which has four new tests:
- A kill leaves coverage open and records it under the hypothesis's own identity.
- Blindspots are listed, shown in the prompt, and cleared on reopen.
- A kill doesn't reopen a validated clean cell.
- An advisory write can't settle a surface.

**Expected effect.** Runs close fewer surfaces from kills alone, so they may do more work.
Check this against the Phase 0 scorecard: watch requests used and negative-twin results.

## Phase 2: dead ideas stay dead

**Problem.** Hypotheses are de-duplicated by an id built from target and title
(`_hyp_id`, `ensure_spawned_hypotheses` at `engagement_brain.py:2935`). A rephrased variant of
a killed idea gets a new id and runs again. `update_hypothesis` can also move `killed` back to
`open` without a reason.

ARTEX's `add_intent` refuses a variant of a closed hypothesis unless `new_evidence` and
`reopen_reason` are given (`hypothesis.go`, `checkClosedHypothesis`).

**Change.**
1. Add a normalized fingerprint for each hypothesis: vulnerability class + surface template +
   mechanism. Reuse the normalization in `finding_fingerprint.py`. Refuse a new hypothesis
   whose fingerprint matches a killed one.
2. Moving `killed` → `open` requires `new_evidence_ids` and `reopen_reason`. Write the reopen
   to the action ledger.
3. When `loop_guard.check_sweep` fires (same response for 5 different values on one route),
   kill the matching open hypotheses. Add a "constant gate" note telling the planner not to
   brute-force that route again. First check whether part of this already happens.

**Tests.**
- A rephrased killed hypothesis is refused.
- A reopen with evidence is accepted.
- A sweep closes the hypothesis it matches.

**Metric.** Fewer duplicate attempts per run, and fewer requests used for the same
verified count.

## Phase 3: chains from proven facts, not from text

**Problem.** `capability_primitives.primitives_from_text` (`capability_primitives.py:159`)
runs keyword regexes over `hyp.title + hyp.evidence` for proven hypotheses. There is no
negation handling. Evidence such as "not vulnerable to SSRF" or "potential RCE, unconfirmed"
can grant a primitive and queue a chain card.

ARTEX unlocks chains only from observed facts that the target didn't author, and filters
"no RCE" or "potential RCE" with negation regexes (`chain_perceptor.go`).

**Change.**
1. Derive primitives from the **typed proof kind** of verified findings (the kinds in
   `proof_policy.validate_proof`) and from validated credentials. Stop reading free text for
   them.
2. Keep the text path only as a fallback for hypotheses with no proof kind, behind a negation
   filter. Port the patterns from ARTEX's `nonConfirmedRCEPrefixRe` and its suffix
   counterpart.
3. Compare Prowl's `ChainPattern` set with ARTEX's 8 rules and add the missing ones. Likely
   candidates are `multi_account_bola_matrix` (2 or more identities: replay A's objects as B
   and as anon) and `lfi_to_secret_or_rce`.

**Tests.** Negated evidence grants no primitive, and a verified SSRF proof kind unlocks the
internal-pivot chain.

## Phase 4: proof for findings outside the typed proof kinds

For the classes `proof_policy.validate_proof` covers (SQLi variants, browser XSS, CSRF, JWT,
CORS, race and the others), Prowl's typed proofs are stricter than ARTEX's. Keep them.

**Confirm first.** Trace what happens to a medium+ candidate whose class has no typed proof
kind: business logic, IDOR outside `authz_proof`, information disclosure.

If such findings can be published on a receipt plus model judgement, add ARTEX's generic rule
(`server/finding_verification.go`):
- every evidence quote must appear verbatim in an attached response body, gzip decoded
- a declared impact level, where "data extracted" or higher is needed for `verified`

Below that bar, the status stays `unverified`.

In the same phase, decide on the three features still in shadow, using the Phase 0 logs:
- decision triage: promote it if its duplicate calls matched the fingerprint result
- risk scorer: enforce it if it caught nothing harmless
- finding lessons: switch to inject only after the negative-twin false-positive rate is known

## Phase 5: passive traffic analysis and cross-identity diff

ARTEX gets leads without sending requests through `traffic_signals` (weak JWT, CORS
mistakes, secret leaks, source maps, error disclosure, reflected parameters, cookie flags).
It also has these BOLA tools:
- `diff_identity`: a JSON-path diff of two exchanges
- `traffic_object_flow`: object IDs that overlap between actors
- `access_gaps`: which identities hit which routes

Prowl has parts of this: `value_flow.ValueFlowTracker`, `parameter_inventory.py`,
`signal_escalation.py` and `seed_authorization_capture_cells`.

**Confirm first.** Check whether a pass over `traffic_index` with no outbound requests runs
after each crawl and feeds leads into planning. If it doesn't:
1. Add the passive detectors as a pass over `traffic_index` that seeds coverage cells, not
   findings. That matches the `signal_escalation` rule that signals never become findings.
2. Add a two-identity diff tool for specialists (`api_authz`, `host_tenant`), using
   `IdentityRegistry` and `har_traffic` identity substitution.

**Metric.** IDOR/BOLA and misconfiguration recall on the class lab.

## Phase 6: smaller prompt-level items

- **Put the goal last.** Put the operator's goal last in each planner round input
  (`hunt_engine` and `orchestrator` think). ARTEX places a code-owned goal anchor at the end
  of every round input (`plannerGoalAnchor` in `planner.go`).
- **Planning-wait check.** When the goal is unmet and no work is queued, the planner must
  either dispatch work or name the real prerequisites it is waiting for. The check is made
  against the queue, not the model's text. This is ARTEX's `report_planning_wait`. Today
  Prowl ends the turn after `AGENT_MAX_IDLE_PLANNING_TURNS` rounds instead.
- **Worker self-check.** Make sure the worker self-check in `independent_verify` /
  `AGENT_SELF_CHALLENGE` covers ARTEX's 5 axes: reachability, preconditions, downstream
  controls, scope, simpler explanation. Also require impact stated with a denominator (for
  example "3 of 20 payloads").

## Not planned

- **JEPA world model.** It ships untrained and is advisory only.
- **Dreamer background consolidation.** Reconsider after Phase 2, when hypotheses are
  reliable enough to consolidate.
- **RSI loop C, the harness editing itself.** It isn't built in ARTEX either.
- **ARTEX's discovery gate.** `tester_loop.complete_blocked_reason` covers it, per the
  alignment doc. Phase 1's blindspots should make the remaining shallow-404 misses visible in
  the scorecard; revisit then.

## Order and sizing

| Phase | Size | Depends on |
|---|---|---|
| 0 Baseline | S (runs) | — |
| 1 Scoped, evidenced negatives | M | 0 |
| 2 Closed-hypothesis registry | S–M | 1 |
| 3 Chains from typed proofs | S | 0 |
| 4 Untyped-finding proof + shadow decisions | M | 0 |
| 5 Passive signals + identity diff | M–L | 0 |
| 6 Prompt items | S | — |

Phases 1–3 change what Prowl believes. Re-run the scorecard after each one.
