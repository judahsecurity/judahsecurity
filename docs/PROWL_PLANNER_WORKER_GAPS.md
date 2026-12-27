# Prowl planner/worker design: remaining gaps

`PROWL_PLANNER_WORKER_ALIGNMENT.md` brought most of a public planner/worker agent's design ("the reference design") into Prowl: the planner/worker
loop, loop guards, compaction, layered budgets, fingerprints, replay vault and provider
rotation. This plan covers what is still different. Each item below was checked against the
current code, and the file references point to that code.

The rule the reference design follows throughout: **the model proposes and code decides.** A negative result,
a chain or a finding counts only when a deterministic check accepts it. The gaps below are the
places where Prowl still accepts the model's word.

## Status (all phases)

| Phase | State | Commit |
|---|---|---|
| 0 Baseline | **not run**: nothing below has been measured on a target | — |
| 1 Kills are scoped, never clean | done | 4a09ad6 |
| 2 Killed hypotheses stay dead | done (sweep → kill not adopted) | 00a3bbd |
| 3 Chains from verified proof | done | 046f1c0 |
| 4 Verbatim proof indicators | done (shadow-flag decisions wait on Phase 0) | 9c8b906 |
| 5 Passive traffic signals | done | c986656 |
| 6 Goal anchor + planning recovery | done | 60f0a44 |
| 7 Price runs, count gate refusals | done | d7118b4 |
| Re-check 2026-12-20 | built, unmeasured; see "Still open after Phase 7" | 10d983a–16513b7 + follow-up |

Phases 1, 3 and 5 add work per run; Phase 2 removes repeats. Their net effect on requests,
cost and verified findings is unknown until Phase 0 runs.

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
`alice` closed the surface for every identity and method. That is the reference design's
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

## Phase 2: dead ideas stay dead — done

**Problem.** Hypotheses were de-duplicated only by an id built from source, target and title.
A reworded variant of a killed idea got a new id and ran again. Any `update_hypothesis` call
could also move `killed` back to `open` or `in_progress`. `compare_requests` did this on
every call that named a killed hypothesis. The reference design's `add_intent` refuses a variant of a
closed hypothesis unless it gets `new_evidence` and `reopen_reason` (`hypothesis.go`,
`checkClosedHypothesis`).

**Change.**
1. **Fingerprint.** `hypothesis_fingerprint` hashes five things:
   - the vulnerability class: inferred from the title or assumption, then the CWE, then the
     methodology
   - the host
   - the endpoint with ids collapsed, plus the parameter
   - the identity
   - the tenant

   It reuses `finding_fingerprint`'s normalizers. When the class, host or endpoint is unclear
   it returns "", so it never matches by guesswork.
2. **One way in.** All 12 places that create hypotheses now go through `add_hypothesis`. It
   refuses a hypothesis that restates a killed one, and counters and "created" lists count
   only the ones it admits. Two exceptions:
   - A different identity is a blindspot, so it is allowed.
   - Chain cards and cards that come from a finding are allowed, because they carry new
     mechanics from a proven parent.
3. **Reopen gate.** A kill now saves its `kill_evidence_ids`. Moving `killed` → `open` or
   `in_progress` needs `reopen_reason` plus `new_evidence_ids` that the kill did not cite. In
   the tool, those IDs must also exist in the evidence store. A refused reopen leaves the
   hypothesis unchanged, and the tool returns the reason. Accepted reopens go to
   `Hypothesis.reopen_log`. `proven` still overrides a kill.
4. **`compare_requests`.** It now reports the hypothesis's real status rather than
   `in_progress`.

**Not done: killing hypotheses on a sweep.** `loop_guard.check_sweep` only refuses the next
call. Killing hypotheses whenever a constant response is seen would make a kill without kill
evidence, which conflicts with Phase 1. It needs its own design: what counts as evidence,
and which hypothesis the sweep belonged to.

**Tests.** Three new tests in `tests/test_engagement_brain.py`:
- the fingerprint is stable across wording and ids, and empty when the class is unclear
- a restated variant is refused, while another identity and chain cards are admitted
- a reopen needs fresh evidence and a reason, and proof wins over a kill

## Phase 3: chains from verified proof, not prose — done

**Problem.** `capability_primitives.brain_primitives` ran keyword regexes over
`title + evidence` of proven hypotheses, with no handling for negation. Verifier prose such as
"No API key exposed" granted a `secret` primitive and could queue a chain card. Confirmed
finding candidates, which carry an explicit `vulnerability_class`, were never consulted.

**Change.**
1. **Confirmed candidates first.** `brain_primitives` reads `brain.candidates` with status
   `confirmed`. It maps their `vulnerability_class`, or failing that their `test_type`,
   through an alias table: sqli → sql_injection, idor/bola/authz → authorization,
   lfi → path_traversal, and so on. A confirmed candidate speaks for its hypothesis, so that
   hypothesis's prose is not read.
2. **Negation filter.** A proven hypothesis with no confirmed candidate falls back to text.
   The class comes from the title (the claim) only. A keyword counts only if it is not
   negated or hedged within three words, before or after. The rule is
   `capability_primitives.affirmed`, after the reference design's `nonConfirmedRCEPrefixRe` and its suffix
   counterpart. Examples that no longer count: "no API key exposed", "potential SSRF",
   "stack trace ruled out".
3. **Four single-step escalation patterns** from the reference design's chain rules:
   - `read_to_secrets` (lfi_to_secret_or_rce)
   - `ssrf_to_internal` (ssrf_to_internal_pivot)
   - `sqli_to_auth` (sqli_to_auth_or_exec)
   - `upload_to_exec_or_xss`, with a new `upload` primitive from `file_upload`

   the reference design's `xss_to_privileged_action` was already covered by `xss_to_admin_action`.
   `multi_account_bola_matrix` is covered by `authorization_engine`, which builds the
   identity × operation matrix. `ai_surface_oob_chain` is based on an observed surface, not
   on a proof, so it fits Phase 5.

**Tests.** Eight new tests in `tests/test_capability_primitives.py`:
- negated and hedged evidence grants nothing
- a confirmed class beats prose
- refuted candidates don't count
- a verified SSRF queues `ssrf_to_internal`

**Trade-off.** Each verified file read, SSRF, SQLi or upload now queues one escalation card.
That is more follow-up work by design. Each card still needs its own receipts.

## Phase 4: proof quotes are verbatim — done (shadow decisions wait on Phase 0)

**What tracing showed.** The original concern, that findings outside the typed proof kinds
could be published on model judgement, does not hold:

- **Medium+ publication needs a verified candidate.** `create_finding` calls
  `finding_publish_allowed` → `check_verify_receipt`, which needs an independently
  confirmed candidate. It publishes the verified description, not the model's rewording
  (`verified_publication_claim`).
- **The verifier can't confirm an unclassed or unsupported claim.** `proof_kind_allowed`
  rejects a claim with no supported class or no proof kind for that class. Classes with no
  validator, such as business logic, stay inconclusive.
- **The generic kinds are already stricter than the reference design's rule:**
  - `response_match` needs a literal marker of 12+ characters in a successful anonymous GET
    body.
  - `authorization` needs two verified identities that both see the owner's field.
  - `state_change` needs a canary that is written, read back and cleaned up.

**Gap found.** A proof binding's `indicator` is stored on the finding as "text the proof
response contains" and is never checked against that response. `finding_retest.judge_replay`
reports **fixed** when the indicator is absent from the replay. So an indicator the proof
response never contained would make a live issue retest as fixed.

**Change.** `finding_evidence.bind_evidence` now refuses a proof binding whose indicator
isn't in the recorded response body, verbatim. For non-HTTP snapshots it checks the
snapshot's content. When the stored body was cut at 256 KiB, the error says so. Indicators
are trimmed of surrounding whitespace. In `create_finding`, a refused explicit ref returns an
error and nothing is filed. `bind_finding_evidence` behaves the same way. In both cases the
model can retry with a real quote.

**Not done.** The reference design's declared proof-of-exploit level has a counterpart already: the
verifier's assessed severity is a ceiling on publication (`publication_severity`). The
decisions on the three shadow features (decision triage, risk scorer, finding lessons) need
the Phase 0 run logs, so they wait.

**Tests.** Three new tests in `tests/test_finding_evidence_retest.py`.

## Phase 5: passive traffic signals — done (identity diff already present)

**What the "confirm first" step showed.**
- **Object flow is already present.** `value_flow.py` (`ValueFlowTracker`) records id-like
  values that one response produces and a later request consumes, in the capability map,
  and `tester_loop` uses them. This is the reference design's `traffic_object_flow`.
- **Cross-identity comparison is already present.** `compare_requests` takes a per-request
  identity, and the `authorization` proof kind requires two verified identities.
  `authorization_engine` builds the identity × operation matrix.
- **There was no pass over recorded traffic.** The checks existed only as active probes
  (`hygiene_checks`, `jwt_probe`, `response_probe`) or for JS bundles (`js_intelligence`).

**A catch.** `EvidenceStore.record` redacts every payload before saving it: bearer tokens,
cookies, secret-named keys, and the AWS/GitHub/Stripe formats. A pass over stored records
can't see JWTs or leaked secrets.

**Change.** A new module, `passive_signals.py`, plus `AGENT_PASSIVE_SIGNALS`, which is on by
default:
1. **Markers before redaction.** `raw_markers` runs inside `EvidenceStore.record` on the raw
   payload and keeps only `{signal, detail, where, hash}`. No token or secret value is
   stored. It covers:
   - JWTs the target issued whose header has `alg: none`, a `jku`/`x5u` key URL or a
     path-like `kid`. It reads the response side only, because `jwt_probe` sends forged
     tokens on purpose.
   - Credential formats in responses: AWS key, GitHub token, live Stripe key, Slack token,
     private key.
2. **Signals read from the stored record:**
   - CORS that reflects a foreign or `null` Origin with credentials
   - stack traces and database errors (a SQL error routes to `sqli`)
   - query values echoed unencoded into HTML. Attack traffic (records with a `test_type`)
     is skipped, because it reflects its own payloads.
3. **Each signal becomes a lead, not a finding.** It becomes an open hypothesis
   (`source="passive_signal"`) that cites the evidence id. It goes through `add_hypothesis`,
   so a lead that restates a killed idea is not re-added (Phase 2). The orchestrator runs the
   pass on the `AGENT_COVERAGE_FROM_TRAFFIC_SECONDS` interval, reads each record once, and
   adds at most 20 leads per pass.

The reference design's source-map and cookie-flag signals were already covered by `js_intelligence` and
`hygiene_checks`.

**Tests.** `tests/test_passive_signals.py`, six tests:
- markers survive redaction without the values
- normal and self-sent JWTs are ignored
- CORS needs credentials and a foreign origin
- error and reflection rules, including skipping attack traffic
- leads queue once and respect a killed idea's fingerprint
- the orchestrator hook respects the flag and queues only once

**Expected effect.** More low/medium-priority leads per run with zero extra requests from
the pass itself. Testing those leads does cost requests, so this is another reason to measure
against the Phase 0 baseline.

## Phase 6: goal anchor and planning recovery — done

**Change.**
1. **Goal anchor in the hunt engine.** `PLANNER_PROMPT` now ends with the objective,
   restated after the facts, to-do list and state, which grow every round. It appears there
   once. This follows the reference design's `plannerGoalAnchor`.
2. **Goal anchor in the commander.** The orchestrator's think node restates the objective in
   the final message, just before "what is your next action?". Operator steers still come
   first. The cached system prompt is unchanged.
3. **Rejections fed back.** The hunt engine rejects planned tasks in code: out of scope,
   no parent fact, duplicate, retry without new mechanics. The reasons only ever reached the
   end-of-run summary. The next round's prompt now lists the previous round's rejections.
4. **One recovery round.** A round that queued nothing, while nothing was running and the
   planner had not set `done`, used to end the hunt as idle. That included rounds where
   every proposed task was rejected. Now the planner gets one immediate re-plan with a note
   saying so. A second empty round goes idle as before, and the recovery resets once work is
   queued. This is the reference design's `report_planning_wait` single recovery.

**Already present.** The hunter self-check (`SELF_CHALLENGE_FIELDS`, enforced by
`AGENT_SELF_CHALLENGE`) covers the reference design's five axes plus a strongest objection and a disproof
test, and code rejects short answers.

**Not adopted.** The reference design's "impact with a denominator". Prowl's typed proofs already require
controlled repeats, such as matching double sequences for SQLi, so a model-written "3 of 20"
would add prose, not proof.

**Tests.** Three new tests in `tests/test_hunt_engine.py`:
- the goal is the last thing in the prompt
- rejection reasons and the recovery note reach the next round
- only one recovery round per idle streak

The commander's goal anchor has no unit test, because the think node needs a full run.

## Phase 7: price the run and count what the gates refused — done

**Problem.** The Gin & Juice scorecard (`harness/local_harness/benchmark/ginandjuice_scorecard.py`)
already scores recall against `ground_truth/GINANDJUICE.json`, but not what a run cost. And
Phases 1, 2, 4, 5 and 6 each added a check that can drop real work, with no record of how
often it fired. A change could raise recall by spending more, or a gate could refuse a real
bug, and the scorecard would not show it.

**Change.**
- `engagement_brain.gate_events` (saved in the snapshot) counts each gate through
  `count_gate_event`: `killed_variant_refused`, `reopen_refused`, `hypothesis_killed`,
  `kill_left_blindspot`, `proof_indicator_refused`, `passive_leads_queued`,
  `planner_recoveries`, `planner_tasks_rejected`.
- `scripts/export_agent_run.py` adds `cost` (spend, spend per confirmed candidate, seconds to
  the first confirmed candidate) and `gates` (the counts, hypothesis outcomes, open
  blindspots, what passive leads became).
- The scorecard prints both, prices the run per proven core issue, and lines them up in
  `--compare`.

**Not covered.** Requests sent are not in the snapshot, so the card has no requests-per-finding
figure yet.

**Reading it.** A gate with a high count next to a missed issue of the same class is the first
place to look for a refusal that cost recall.

## Still open after Phase 7 (re-check, 2026-12-20)

The reference design's agent code was read again and compared against Prowl's current code. Items already
covered above are left out:
- carrying dead ends forward is covered by Phases 1–2, through the shared engagement brain
- the discovery gate is covered by `tester_loop.complete_blocked_reason`
- identity diff and object flow are covered by Phase 5

The items below had no counterpart in the code. None of them is sized against a baseline,
because Phase 0 hasn't run.

1. **Measure per task.** The reference design serves `GET /api/tasks/{id}/outcome` and `/api/skill-gaps`:
   - findings by disposition and retest verdicts
   - tokens, tool calls and wall time
   - skills the agent asked for but didn't have (`server/task_outcome.go`,
     `server/skill_gaps.go`)

   Prowl's Phase 7 card has cost and gate counts but no requests per finding (see above).
   It also has no ledger of missing skills. Run Phase 0 first: nothing in this list can be
   ranked without it.
2. **Efficiency flags are off in code.** These are set only in `docker-compose.yml`, and
   `backend/app/core/config.py` defaults them to off:
   - `AGENT_WORKER_POOL` (L192)
   - `AGENT_EARLY_ATTACK_WAVE` (L197)
   - `AGENT_PROVIDER_ROTATION` (L216)
   - `AGENT_EGRESS_PROFILE`, which defaults to `passthrough` (L277)

   Any run started outside compose (tests, the harness, a different deploy) gets the slow
   path. Change the code defaults after Phase 0 confirms the compose flag set.
3. **One cached prompt prefix shared by all workers.** The reference design splits the worker system prompt
   into a fixed prefix shared by sibling workers and a per-worker tail (`agent/worker.go`). It also leaves deferred MCP tool schemas out of the prompt and
   lists them by name only (`agent/deferred.go`). An earlier bug there (#809) re-billed the
   whole prompt every round.
   - In Prowl, the static/tools/dynamic split in `prompt_cache.build_system_message` is used
     only by the orchestrator.
   - Specialists, hunt workers and the verifier get only `conversation_breakpoints`.

   Check whether the specialists' system prompts share a byte-identical prefix. Measure the
   cache-read ratio per role before changing anything.
4. **Duplicate in-flight intents and host mutation leases.** `hunt_engine` refuses an intent
   that duplicates an existing task by its key (L863, L929). The reference design does two more things:
   - It also refuses an in-flight intent with the same normalized summary and the same
     targets (`agent/duplicate_intent.go`; bug #1193 sent two workers to one PoC).
   - It keeps per-host mutation leases, so two mutating intents can't run against one host
     at once (`agent/task_brief.go:246`).

   Prowl's leases cover task claims and coverage cells, not mutations per host.
5. **Blind differential checks over recorded traffic.** `passive_signals.py` covers CORS,
   errors, unencoded reflection, JWT headers and leaked credentials. The reference design also runs
   zero-request boolean, timing and reflection diffs across recorded exchanges
   (`traffic/blind_diff.go`). Prowl has these only as active probes.
6. **Race and raw-wire tooling.** The reference design has `RawHTTP` and `RaceHTTP` (`agent/wiretools.go`):
   - races are sent with last-byte sync or as a single HTTP/2 packet
   - the prompt forbids emulating races with threads

   Race, smuggling and desync classes appear in Prowl's catalog and prompts, but no tool
   sends synchronized requests. Without one, race findings are mostly out of reach.
7. **Environmental-block handoff.** After the first environmental failure, a reference-design worker
   stops and asks the operator for one exact command (`agent/worker.go`). A paused,
   blocked or exhausted intent resumes its own transcript with "Continue." instead of
   starting over. Prowl's `loop_guard` stops after 3 identical failures; it doesn't hand off,
   and specialists don't resume.
8. **Mid-run steering.** The reference design's `steerBox` queues a planner correction that the worker
   picks up before its next tool call, so the run isn't restarted. Prowl has no equivalent
   for a running specialist.
9. **Egress governor coverage.** Raw-TCP scanners (nmap, naabu and others) and the
   `execute_browser` / `deep_crawl` Chromium launches bypass `egress_governor`. The reference design sends
   all agent HTTP through its recording proxy.
10. **Negation audit on reports.** Phase 1 stops a kill from counting as clean. The reference design also
    audits *text* claims that over-generalize one negative probe, such as "no SQLi anywhere"
    (`agent/negation_audit.go`). Prowl's report and debrief text is not checked this way.

Suggested order, after Phase 0: 2 → 3 → 4 (cheap; they cut waste) → 6 → 5 → 7–10.

### What was built (2026-12-20)

None of this has been measured on a target: the Phase 0 baseline still has not run (it needs
model API keys and a lab target). Each change has unit tests, and the backend and harness
suites pass.

| # | Built | Commit | Not done |
|---|---|---|---|
| 1 | The snapshot carries the request-ceiling counter. The export and scorecard show requests used and refused, and requests per confirmed candidate or proven issue. `brain.tool_gaps` counts calls to tools a profile lacks, and the refusal names them to the model. | c995b74 | Done in the follow-up: runs without a ceiling count in-process HTTP clients (`requests_counted: lower_bound`; sandbox jobs and scoped sessions count only under a ceiling). No `/outcome` HTTP endpoint; the export script plays that role. |
| 2 | `AGENT_WORKER_POOL`, `AGENT_EARLY_ATTACK_WAVE` and `AGENT_PROVIDER_ROTATION` default to true; `AGENT_EGRESS_PROFILE` defaults to `balanced`. Tests pin `passthrough` in `backend/tests/conftest.py`. | 10d983a | — |
| 3 | The specialist system prompt is three blocks (shared, role, task). The shared block is identical for every specialist in a run, about 3.4k tokens. | 10d983a | Done in the follow-up: `token_usage.cache_by_agent` is saved in the snapshot and the export shows `cache_read_ratio_by_agent`. On Haiku 4.5 the shared block alone is under the 4096-token minimum, so the shared+role prefix is what caches there. |
| 4 | `hunt_engine` refuses a task that restates an in-flight one on the same input under another specialist. State-changing tasks on one host never overlap: the second waits in the queue. Counted as `host_lease_waits`. | 10d983a | Mutating tasks are recognised by keywords in the title and objective. |
| 5 | `blind_diff.py` finds boolean, timing and quote-induced-5xx differentials across recorded exchanges and queues them as passive leads (`differential_leads_queued`). | f27e7b2 | Bodies are compared by length and status only. |
| 6 | The existing `test_race_condition` sent N fresh clients with `gather`, so connection and TLS setup spread the burst; the "last byte sync" comment was wrong. `last_byte_sync.py` now opens every connection first, holds each request one byte short, and releases the last bytes together. Requests still draw from the ceiling, and writes are recorded. | 4905626 | Done in the follow-up: `sync="single_packet"` sends HTTP/2 streams on one connection with every final frame in one packet (`h2` dependency); without h2 it falls back to last-byte before sending. `scoped_race_probe` uses last-byte sync, and never re-sends after a failed burst. Behind an assessment proxy both use the old path and say so. |
| 7 | `environment_block.py`: missing binaries (seeded from the MCP server), and an unreachable probe runner, assessment proxy or browser service, are recorded once per engagement. The tool is hidden from later specialists and refused before it runs. A turn that failed only for environmental reasons stops the specialist as `blocked`, with the operator fix as its hint. | e1c9319 | Done in the follow-up: `specialist_resume.py` keeps the transcript tail (≤60k chars) of a run that ran out of budget or hit the environment, keyed by task (hunt route, or leased hypothesis + coverage cell), and the next run of that task continues it once. |
| 8 | The hunt planner can `steer` a running task with a note. The worker reads it before its next model call (`planner_steers`). | 16513b7 | Done in the follow-up: operator steers from the UI (`queue_steer`) are also broadcast to every specialist running in the session, before its next model call; the commander still receives them as before. |
| 9 | nmap, naabu and masscan get a packet-rate cap (profile rate × 25), and hydra a task cap, unless the agent set one. Scoped `execute_browser` sessions launch through the run's forward proxy. | b508022 | Left as designed: `execute_deep_crawl` records third-party hosts, which the scoped proxy would refuse, and unscoped browser sessions are not limited to the target. testssl and sslyze open a handful of connections. |
| 10 | `negation_audit.py` keeps an overbroad negative hunt fact ("no SQLi anywhere") as `inferred` with a local-only note, so the planner may re-check it (`negations_scoped`). | a163517 | Done in the follow-up: a specialist kill (overall or per hypothesis) argued for the whole class becomes `inconclusive` with the local-only note. Final report prose is not rewritten. |

## Parity pass 2 (2026-12-22)

Checked against the reference design's shipped defaults: it ships Tool RAG, RSI lessons and JEPA off, and its
decision-model triage acts only once a decision-model profile is configured.

| Reference design | Prowl now | Default |
|---|---|---|
| Deferred tool schemas | Already present: `AGENT_TOOL_DOCS_MODE=index` (one line per tool, ~4.9k tokens for ~178 tools; `describe_tools` loads full docs). | index |
| Tool RAG (`toolrag.go`, BM25) | `tool_rag.py`: with `AGENT_TOOL_RAG_TOP_K>0` only core, used and the top-k relevant tools keep an index line, the rest are named; new `search_tools(query)` ranks the whole catalog. | off (as the reference design) |
| Decision-model triage (`triage.go`) | Already present for duplicates; `AGENT_DECISION_TRIAGE=auto` enforces when `AGENT_TRIAGE_BASE_URL` names a local model. `docker-compose.triage.yml` runs llama.cpp (Qwen2.5 3B) on an internal network. | auto |
| Closed-question approval judge (`closed_judge.go`) | `approval_reviewer.py` asks nine fixed yes/no/unknown questions and decides in code. Any destructive or unsure answer goes to a human; a free-form approve no longer approves; oversized arguments are never reviewed truncated. | on with the AI reviewer |
| `/api/tasks/{id}/outcome`, `/api/skill-gaps` | `GET /agent/sessions/{id}/outcome`, `GET /agent/skill-gaps` (`run_outcome.py`, shared with the export script). | on |
| RSI lessons inject (`lessons.go`) | `AGENT_FINDING_LESSONS=inject` reaches the commander, the hunt planner and every specialist. | inject |
| JEPA sidecar (`jepa/`, `jepa_service/`) | `jepa.py` records secret-free exchange pairs and scores them in shadow, keeping only calibration (`world_model` in the outcome); `jepa_sidecar/` is a numpy JEPA-style model, stdlib scorer and `train.py`; `docker-compose.jepa.yml`. Active mode is not built. | off (as the reference design) |
| Dreamer | Not built; the reference design does not install it either. | — |
| Go runtime | Not a feature; Prowl stays Python. | — |

Fixed on the way: `tool_gaps` was dropped whenever the engagement brain was re-parsed; it and
`jepa` are now declared fields of `EngagementBrain`.

The sidecar and triage images were not built here (no Docker daemon); `docker compose config`
validates both overlays.

## Parity pass 3: whole-system audit (2026-12-22)

Three read-only audits compared the reference design's remaining subsystems with Prowl
(intercept/guard/sandbox/egress; llmpool/llmpolicy/llmrec/sidequestion/knowledge;
traffic/wire/android/sourceintel/report/notify). Built:

| Reference design | Prowl | Default |
|---|---|---|
| llmpool failover on refusals, transient errors; rate limit is not quota | `model_router.classify_llm_failure`: cyber_policy / content-policy refusals, 429/5xx/overload/transport fail over without tripping the breaker; real credit/quota/auth trips it | on |
| Window-aware pool order | fallback members too small for the request are skipped (`AGENT_OLLAMA_CONTEXT_TOKENS`) | on |
| noa_budget pre-flight, overflow recovery | trace compacts by size (`AGENT_COMPACT_TRACE_CHARS`); a provider overflow error compacts on the next turn | on |
| llmrec context telemetry | `context_telemetry.py`: sizes per part per call kind, `context` in the outcome | on |
| llmrec wire recorder | `llm_recorder.py`, redacted gzip JSON | off (`AGENT_LLM_RECORD`) |
| session affinity / prompt_cache_key | official OpenAI members get `prompt_cache_key` | on |
| reassessment advisory | `reassessment.py`: 3+ recent kills on one route without a candidate point to untested cells | on |
| taskclock | run clock (time, spend, iteration) in the planner prompt | on |
| target_redirect per-hop scope | in-process clients never follow a redirect off scope | on |
| target_gate host approval / network_access | `request_scope_host(host, reason)`: always a person | on |
| asset block rules | RoE `scope_out` refuses agent calls (`roe_exclusions.py`) | with RoE enabled |
| interception rules allow/deny/ask | `operator_rules.py`, org setting `tool_rules`, validated on save | per org |
| always-allow | approve with `remember: "run"` (tool + hosts, per session; never risky/forced approvals) | per decision |
| risk score on every approval | `/agent/confirmations` returns `risk` | on |
| closed judge operator_policy + timeout | RoE text as a policy question; 20 s timeout to a human | with AI reviewer |
| stateful guard (per-host mutation lease) | `host_lease.py` across all specialists | on |
| egress checkpoint detection | `bot_checkpoint.py` (Cloudflare, Vercel, AWS WAF, DataDome, PerimeterX, Akamai) | on |
| target health | `target_health.py`: warn at 6, pause 60 s at 12 consecutive transport failures | on |
| sandbox never-reach list | CGNAT and IPv4 inside mapped/NAT64/6to4 are non-public | on |
| wire RawHTTP / H2 | `send_raw_http` (`raw_wire.py`): exact bytes, pipelined, H2 unnormalised; a person approves every call | human-gated |
| access gaps / producer-consumer / ai_surface | `traffic_intel.py` passive leads | on |
| sourceintel route inventory | `list_source_routes` + api_authz hypotheses | source runs |
| scan_ingest | `ingest_scan_artifact` + `scan` upload kind | on |
| report quality, CSV/Markdown | verification level, retest, bound exchanges; `format=csv|md` | on |
| android split/FileProvider/frameworks | `android_surface.py` | on |
| side questions | `POST/GET /agent/sessions/{id}/ask` | on |
| skill index | `load_skill(name, reference)`, names in the tool index | on |
| settlement wrap-up | `AGENT_SETTLEMENT_BACKFILL` defaults on | on |

Deliberately not built, with the reason:

- **Landlock, argv AST shell parsing, kernel egress guard (iptables/ipset/dnsmasq), persistence-tool
  approval.** probe-runner already holds no secrets and reaches only scope + OAST through
  probe-egress; Prowl has no tool that writes skills or MCP config. Separate infra finding:
  the scanner service mounts `docker.sock` and holds `DATABASE_URL`/`SECRET_KEY`; worth a
  deployment review.
- **Proxy rewrite rules, SOCKS5/raw TCP/UDP capture, task archive/S3, inbound chat bridge.**
  Infrastructure or thick-client features outside web assessments; Caido covers rewrite rules.
- **Multi-channel notifications (Slack/Teams/webhook), Ghidra per-function decompile, offline
  identity diff by evidence id, OTel GenAI per-call spans, offline ATT&CK/CWE/WSTG pack, NOA
  model-chosen compaction, DEX call-site anchors.** Low value for the core loop; the taxonomy
  pack also needs a licensing review (CC-BY-SA for WSTG) and the source data.
- **JEPA active mode, Dreamer.** As before: off/unbuilt in the reference design too.

## Not planned

- **JEPA world model.** Built as a recorder plus a shadow scorer (see "Parity pass 2" below);
  active mode (hint nodes, held calls) is not built.
- **Dreamer background consolidation.** Reconsider after Phase 2, when hypotheses are
  reliable enough to consolidate.
- **RSI loop C, the harness editing itself.** It isn't built in the reference design either.
- **The reference design's discovery gate.** `tester_loop.complete_blocked_reason` covers it, per the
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

## A public end-to-end agent run: what it showed that Prowl lacked

A public write-up ran the reference agent with DeepSeek V4 Pro against Juice Shop 20.5.0. The run
ended "done" with all five task goals met by proof in 13 minutes, for about $0.49. Compared
with Prowl:

| # | Reference design | Prowl | State |
|---|---|---|---|
| A1 | Task goals from a template; the task is done when every goal is met by proof | One objective sentence restated in prompts | **done**: `run_goals.py` |
| A2 | Every worker is a throwaway container with no route out except its task's egress proxy | Only model-written probes (`probe-runner` on `probe_net`). Scanners and the browser run in the backend; raw-TCP scanners bypass the forward proxy | **built, off by default**: `AGENT_SCANNER_SANDBOX` |
| A3 | Every egress allow/deny decision is kept in a tamper-evident audit log and shown on the task | Decisions go to the application log; counts stay in memory | **done**: `egress_audit.py` |
| A4 | Goal → intent → fact → finding graph with spawns/yields/proves edges, findings anchored to assets | Hunt facts carry lineage inside one hunt; the brain keeps flat lists | **done**: `exploration_graph.py` |
| A5 | Base images pinned by digest; downloaded scanner binaries checksummed | Floating tags (`python:3.11-slim`, `ubuntu:24.04`, `:latest` probe images) | **done** for images and downloads; pip/npm installs open |
| A6 | Model reasoning mode off for workers and the judge (it burned budget and broke JSON) | Not set per role | **done**: `AGENT_MODEL_THINKING` |

### A1: run goals (`backend/app/services/agent/run_goals.py`)

- The `web` template has five goals: authentication bypass or session forgery, access to
  another user's data, server-side injection, client-side execution or redirection, and
  sensitive data exposure. Each lists the `PROOFS_BY_CLASS` classes that satisfy it. Hygiene
  classes and `known_cve` close none.
- Code closes a goal, never the model. A goal is met only by a candidate the verifier marked
  `confirmed` that cites an evidence_id in this run's evidence store.
  A confirmed candidate without in-run evidence is listed as `unbound` on the goal and in the
  hunt summary, so the gap between found and counted shows.
- Saved as `engagement_brain["run_goals"]`; shown to the hunt planner before the goal anchor.
- `AGENT_RUN_GOALS`:
  - `off`
  - `track` (default): evaluate, show the planner, and stop the hunt with
    `stop_reason=goals_met` once all goals are met.
  - `enforce`: also lets `complete` pass the tester-loop and methodology gates when every goal
    is met. The background-execution block still applies.
- `AGENT_RUN_GOAL_TEMPLATE` selects the template (`web`).
- Operator goals per session: `PUT /agent/sessions/{id}/run-goals` (refused while a run is
  in progress) stores up to 10 goals in `agent_run_goal_specs`. Each goal has a title, proof
  classes from `PROOFS_BY_CLASS`, and an optional title pattern. `DELETE` returns to the
  template. A new spec version starts the goals over the next time they are evaluated.
- `GET /agent/sessions/{id}/run-state` returns the goals, the exploration graph and its
  summary, and the latest run's egress audit check. The agent page's Details tab shows it as
  "Run goals": met/total, what proved each goal, confirmed findings missing in-run traffic,
  egress allowed/denied with whether the log is intact, graph counts, and a goal editor.
- Unmeasured, like everything else here, until Phase 0 runs.

### A3: egress audit (`backend/app/services/agent/egress_audit.py`)

- Every egress decision is a row in the run's action ledger: event `egress_allow` or
  `egress_deny`, phase `egress`, with source, method, host, port and reason. No new table.
- Sources: `forward_proxy` (scanners and the browser), `probe_egress` (model-written probes,
  chained from the relay's per-job log) and `in_process` (Prowl's governed httpx client).
- The rows form a hash chain per run (`fingerprint = sha256(previous + record)`). `verify`
  and `verify_run` report edited, deleted or reordered rows. The chain continues across
  restarts from the last row in the ledger.
- One background writer keeps rows in decision order and off the event loop. Past
  `AGENT_EGRESS_AUDIT_MAX` rows (20000) allowed decisions are only counted; denials are
  always written. `AGENT_EGRESS_AUDIT=false` turns it off.
- `scripts/export_agent_run.py` adds `egress` (allowed, denied, by source, top denied
  targets, `chain_intact`) and `run_goals`.
- Not done: the run's UI card. Raw-TCP scanners still bypass every proxy (A2), so their
  connections are not in the log.

### A6: reasoning mode per task tier, and DeepSeek V4 (`llm_factory.py`, `model_router.py`)

- `AGENT_MODEL_THINKING` is a default mode plus `task=mode` overrides, e.g. `off` (default)
  or `off,reasoning=provider`. Tasks are the router tiers (reasoning, offensive, report, recon,
  vision); modes are `off`, `on`, `provider` (send nothing). `get_llm_for_task` passes the
  tier's mode to the model and to its credit fallbacks; other `build_chat_model` callers get
  the default.
- DeepSeek V4 takes it as `thinking: {"type": "enabled" | "disabled"}` in the request body.
  Other providers get nothing yet: Anthropic thinking is already off unless configured, and
  OpenAI reasoning models cannot turn it off.
- DeepSeek retired `deepseek-chat` and `deepseek-reasoner`, the same mistake that broke the
  write-up's judge. The default is now `deepseek-v4-pro`; old names in org configs map to
  `deepseek-flash` / `deepseek-v4-pro` with a warning (`RETIRED_MODEL_ALIASES`).
- The price table has both V4 models at peak rates, with their cache-hit price (2-3% of
  input, not the 50% assumed for other providers). The write-up's run, 6.65M input (6.34M
  cached) and 78k output on V4 Pro, prices at about $1.00 peak and $0.50 off-peak; the
  write-up reports $0.49 off-peak.

### A5: pinned images and verified downloads

- Every external `FROM` in the seven Dockerfiles, every image docker-compose pulls, and the
  Go toolchain copied into the scanner builder are pinned by multi-arch index digest
  (`image:tag@sha256:…`). All 18 digests resolved on 2026-12-21. The probe images stay
  `:latest` because compose builds them from this repo.
- Every release archive both backend images download goes through
  `scripts/fetch_verified.sh`. It checks the file against `backend/tool-checksums.sha256` (48
  entries, amd64 and arm64) and deletes it on a mismatch or a missing line. Most hashes come
  from each release's published checksum file. naabu, katana, feroxbuster, ZAP, the Docker
  CLI and ASTF publish none, so they were hashed from the download on 2026-12-21 and are
  marked as trust-on-first-use.
- The two `curl | sh` installers from `main` are gone: trivy (both images, now v0.77.0) and
  trufflehog (scanner image, now v3.100.2) install from checksummed release archives. The
  scanner image's Go comes from the pinned `golang` image instead of go.dev.
- `git clone` of masscan, massdns, EyeWitness, jwt_tool, WhatWeb and testssl.sh, and the
  ParamSpider pip install, fetch a fixed commit. puredns' resolver list is read at a fixed
  commit.
- `tests/test_image_pinning.py` fails on an unpinned `FROM` or compose image, a download
  without checksums for both architectures, a piped installer, a release download outside
  `fetch-verified`, a bare clone, or an unpinned `git+` install.
- Not done:
  - Unpinned `pip install` of single tools (knockpy, schemathesis, sqlmap, sslyze, semgrep,
    prowler, …) and `npm install -g retire`. They need version pins plus hashes (`pip
    --require-hashes`).
  - apt packages are not pinned.
  - Images were not built end to end here: the sandbox can't reach the Debian mirror. The
    checksum helper was run against real downloads (match, mismatch, missing entry).

### A2: scanners in probe-runner (`backend/app/services/agent/scanner_sandbox.py`)

- With `AGENT_SCANNER_SANDBOX` on, during an agent run `MCPServer._run_command` sends nuclei,
  httpx, katana, ffuf, sqlmap, nmap and naabu to probe-runner as a shell job through the
  sandbox_shell relay. Those jobs sit on `probe_net` (no route out) and exit only through
  probe-egress. Scope, method policy, the request ceiling, pacing, exchange recording, the
  write ledger and the egress audit all apply.
- Each HTTP tool gets its own proxy flag pointing at the job's `$HTTPS_PROXY`, and any
  proxy flag the agent passed is dropped. nmap runs as `proxychains4 nmap -sT -Pn` and naabu
  as `-s c`. nuclei uses the image's templates (`-ud /opt/nuclei-templates -duc`).
- Modes:
  - `off` (default): unchanged.
  - `prefer`: sandbox what can be sandboxed. A command with a local file argument (other than
    `/opt/wordlists`), a raw-packet scan type, no scope or no runner runs in the backend as
    before, and is logged.
  - `isolated`: inside an agent run, refuse every target-facing tool that cannot be sandboxed:
    the toolbox, plus every tool in `SCANNER_PROXY_FLAGS` and `RAW_TCP_RATE_FLAGS`. That
    includes dalfox, nikto, wpscan, masscan and hydra, which the runner does not carry yet.
    Every `execute_browser` session, scoped or not, launches through the run's forward
    proxy, or is refused when there is none.
- Scanner jobs get their own limits: probe-egress `PROBE_MAX_SCANNER_REQUESTS` (5000) and
  `PROBE_MAX_SCANNER_TIMEOUT` (600 s) in probe-egress and probe-runner. The backend reserves
  `AGENT_SCANNER_SANDBOX_REQUESTS` (2000) per job from the run ceiling and refunds what is
  unused. A script job cannot claim scanner limits.
- The runner image now carries nuclei 3.7.0, httpx 1.8.1, katana 1.4.0 and naabu 2.4.0, each
  checksummed, plus nuclei-templates v10.5.4 at a fixed commit, beside ffuf, nmap and sqlmap.
- Not done:
  - The default is `off` until the runner image is built and a run is checked end to end.
    The sandbox here cannot reach the Debian mirror to build it.
  - Scanners that write output files the backend parses fall back (`prefer`) or are refused
    (`isolated`). Each needs its wrapper changed to read stdout.
  - `execute_deep_crawl` is not routed.
  - Recon tools that need public DNS or third-party APIs (subfinder, dnsx, amass, gau) stay
    in the backend by design.

### A4: exploration graph (`backend/app/services/agent/exploration_graph.py`)

- Nodes: goals, hunt tasks, facts, findings and assets. Edges: goal -spawns-> task, fact
  -spawns-> task, task -yields-> fact, task -yields-> finding, finding -proves-> goal, finding
  -touches-> asset.
- The planner now names the open run goal each task serves (`"goal"`). Unknown ids are
  dropped, not refused. Each task records the candidates its worker submitted. Routes carried
  into a later hunt keep their parent facts, goal and candidates.
- After each hunt its tasks and facts are merged into `engagement_brain["exploration"]`.
  Facts are keyed by content, so one fact carried across hunts stays one node. Goals and
  findings are read live from the brain when the graph is built, and edges whose ends are
  gone are dropped.
- The run export carries the graph and a summary (counts by node and edge type; for each
  goal, how many tasks it spawned and which finding proved it).
- Not done: a UI view, and links from fireteam (non-hunt) work into the graph.
