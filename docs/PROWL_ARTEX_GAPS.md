# Prowl vs ARTEX: remaining gaps

`PROWL_ARTEX_ALIGNMENT.md` brought most of ARTEX's design into Prowl: the planner/worker
loop, loop guards, compaction, layered budgets, fingerprints, replay vault and provider
rotation. This plan covers what is still different. Each item below was checked against the
current code, and the file references point to that code.

The rule ARTEX follows throughout: **the model proposes and code decides.** A negative result,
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
| 8 Context and cache telemetry | open | — |
| 9 Code-owned worker debrief | open | — |
| 10 Steer running work, wake on findings | open | — |
| 11 Route-level and direction-level stagnation | open | — |
| 12 Direction-level intent dedup | open | — |
| 13 Shared worker cache prefix | open | — |
| 14 Parse agent-run scanner output in code | open | — |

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

## Phase 2: dead ideas stay dead — done

**Problem.** Hypotheses were de-duplicated only by an id built from source, target and title.
A reworded variant of a killed idea got a new id and ran again. Any `update_hypothesis` call
could also move `killed` back to `open` or `in_progress`. `compare_requests` did this on
every call that named a killed hypothesis. ARTEX's `add_intent` refuses a variant of a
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
   `capability_primitives.affirmed`, after ARTEX's `nonConfirmedRCEPrefixRe` and its suffix
   counterpart. Examples that no longer count: "no API key exposed", "potential SSRF",
   "stack trace ruled out".
3. **Four single-step escalation patterns** from ARTEX's chain rules:
   - `read_to_secrets` (lfi_to_secret_or_rce)
   - `ssrf_to_internal` (ssrf_to_internal_pivot)
   - `sqli_to_auth` (sqli_to_auth_or_exec)
   - `upload_to_exec_or_xss`, with a new `upload` primitive from `file_upload`

   ARTEX's `xss_to_privileged_action` was already covered by `xss_to_admin_action`.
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
- **The generic kinds are already stricter than ARTEX's rule:**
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

**Not done.** ARTEX's declared proof-of-exploit level has a counterpart already: the
verifier's assessed severity is a ceiling on publication (`publication_severity`). The
decisions on the three shadow features (decision triage, risk scorer, finding lessons) need
the Phase 0 run logs, so they wait.

**Tests.** Three new tests in `tests/test_finding_evidence_retest.py`.

## Phase 5: passive traffic signals — done (identity diff already present)

**What the "confirm first" step showed.**
- **Object flow is already present.** `value_flow.py` (`ValueFlowTracker`) records id-like
  values that one response produces and a later request consumes, in the capability map,
  and `tester_loop` uses them. This is ARTEX's `traffic_object_flow`.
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

ARTEX's source-map and cookie-flag signals were already covered by `js_intelligence` and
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
   once. This follows ARTEX's `plannerGoalAnchor`.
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
   queued. This is ARTEX's `report_planning_wait` single recovery.

**Already present.** The hunter self-check (`SELF_CHALLENGE_FIELDS`, enforced by
`AGENT_SELF_CHALLENGE`) covers ARTEX's five axes plus a strongest objection and a disproof
test, and code rejects short answers.

**Not adopted.** ARTEX's "impact with a denominator". Prowl's typed proofs already require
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

## Phases 8–14: efficiency gaps found in the 2026-12-18 ARTEX main

These came from a second pass over ARTEX (`main` as of 2026-12-18). None of them is in
`PROWL_ARTEX_ALIGNMENT.md` or the phases above. They are about wasted turns, tokens and
requests rather than about what Prowl believes. Like everything else here, they wait on
Phase 0: a change stays only if the scorecard shows it cuts cost or requests without
losing verified findings.

## Phase 8: context and cache telemetry — open

**Problem.** `observability.py` records `cache_read_tokens` per call, but nothing breaks a
prompt down by part or reports the cache-read ratio per role. Without that, Phases 9–13
can't be measured, and neither can the existing compaction and projection work.
ARTEX records, for every LLM call, the bytes of static system prompt, dynamic system
prompt, tool schemas, messages and tool results, plus cache-read/input per role and model
(`docs/context-telemetry.md`, `GET /api/llm/context/summary`). It also exports one
OpenTelemetry GenAI span per call when an OTLP endpoint is set.

**Change.**
- Record those five byte sizes and cache read/write tokens per call, tagged with the role
  (commander, specialist lane, hunt planner, hunt worker, verifier) and the model.
- Add a per-run summary to `scripts/export_agent_run.py` and the scorecard: cache-read
  ratio per role, and the largest prompt part per role.
- Add target requests sent to the snapshot, so the card can show requests per finding
  (the gap left open in Phase 7).
- Optional: OTel spans behind an env var, off by default.

**Tests.** Unit tests for the size breakdown on a synthetic prompt, and that the export
carries the per-role summary.

## Phase 9: code-owned worker debrief — open

**Already present.** Specialists, hunt workers included (they run through
`fireteam_service._run_specialist`), can already read what their peers saw:
- `search_peer_traces` (`PeerTraceBoard` in `fireteam_service.py`) searches other
  specialists' tool results in the session. Limits: 4 searches per run, outside the tool
  budget; the board keeps 400 entries; summaries are 1500 characters; 6 hits per search.
- The specialist's opening includes the newest peer results (`board.recent`).
- `worker_projection.py` gives each specialist a directive-scoped brain slice.

This matches ARTEX's `search_all_worker_traces` and most of `task_brief`.

**Problem.** What a specialist ruled out reaches the planner only as prose in its
`ExecutorSummary`. ARTEX ends every worker run with a code-owned debrief
(`agent/debrief.go`): `FALSIFIED_CLAIMS`, `OBSERVED_DELTAS` and `ADJACENT_PIVOTS`, each
citing exchange ids. The planner sees it, and a falsified claim blocks re-dispatch only when
its exchange ids check out.

**Change.** Extend `ExecutorSummary` with falsified claims and observed deltas that must cite
ids present in the evidence store; drop entries whose ids don't resolve. Feed them to the
next hunt-planner round and the commander. Treat a falsified claim with valid ids like a
scoped kill (Phase 1), and count refusals with `count_gate_event`.

## Phase 10: steer running work, wake on findings — open

**Problem.** The hunt planner can only `cancel` a running intent (`hunt_engine.py`). A
worker that is close but off course is killed and restarted, losing its context. The
planner also hears about a worker's finding only when that worker finishes.
ARTEX has three mechanisms (`server/engine.go`, `agent/worker.go`):
- `steer_work` puts a message in a box that the worker's pre-tool hook reads before its
  next call.
- `report_finding` wakes the planner at once with "intent X found Y".
- A heartbeat round (600 s minimum) reviews running intents and steers or kills them,
  independent of graph-change wakeups.

**Change.**
1. Add `steer` to the hunt planner's output, next to `cancel`. Deliver it as a note the
   worker sees before its next tool call. Do the same for fireteam specialists.
2. Wake the hunt planner when a worker files a finding or a proven hypothesis, through the
   existing debounce.
3. A slow heartbeat round in long (live/auto) hunts that is told to review running work.

## Phase 11: route-level and direction-level stagnation — open

**Problem.** `loop_guard.py` looks at one specialist's last 5 calls. Workers that hit the
same route from different specialists, or the same direction across rounds, aren't seen.
ARTEX catches both:
- **Traffic stagnation** (`traffic/stagnation.go`, `server/stagnation.go`): per task, host,
  method and route template, count status class plus response shape and header
  fingerprint across all workers. Warn at R, 3R, 6R, 10R… (R = 25 by default), mark the
  coverage cell stalled, and tell the worker to change one input or approach.
- **Direction stagnation** (`agent/chain_perceptor.go`, `detectInfoGainStagnation`): a
  normalized direction that ran 3 times with no finding, verified capability or verified
  fact gets `pivot`. A host whose last 8 finished intents yielded nothing gets
  `pivot_surface` if leads remain, else `verify_or_close`. At most 5 entries.

**Change.**
1. A run-level counter over `traffic_index.py`, keyed by host, method and route template
   (reuse `finding_fingerprint`'s path collapsing). At the tier thresholds, mark the cell
   inconclusive with a `stalled` reason (never clean, per Phase 1) and add a note to the
   next prompt of every worker on that route.
2. Show a stagnation list to the hunt planner and the commander, built from intent
   outcomes, with the same 3-run and 8-run thresholds.

This also gives Phase 2's open item (sweep → kill) the evidence it lacked: the stalled
exchanges.

## Phase 12: direction-level intent dedup — open

**Problem.** The hunt engine refuses a duplicate only on exact `(path, parameter)`
(`hunt_engine.py`, `_input_key`). The same idea in other words, or one with no parameter,
runs again. ARTEX (`agent/duplicate_intent.go`, `normalizeDirection` in `agent/tools.go`)
lowercases the summary, collapses whitespace and turns digit runs into `#`. It refuses a new
intent whose result matches an open, running or paused intent that shares an asset or
parent fact, and tells the planner to extend the existing one with `steer_work` instead.

**Change.** Add the normalized-direction check alongside `_input_key`, against open and
running hunt intents only, and refuse with the matching intent's id. Once Phase 10 lands,
point the refusal at `steer`. Count refusals with `count_gate_event`
(`intent_duplicate_refused`) so Phase 7's card shows whether it drops real work.

## Phase 13: shared worker cache prefix — open

**Already present.** `prompt_cache.py` caches the first two blocks of the planner prompt,
and `conversation_breakpoints` gives specialists, hunt workers and the verifier a rolling
breakpoint: the system prompt plus the newest message, so each turn reads the earlier
conversation from cache. That covers most of a long worker's cost, on Anthropic models.

**Problem.** What's left is sharing across lanes and providers. Each specialist's system
prompt is one block with its lane's skill pack inline (`specialist_skills.py`), so
specialists in different lanes can't share a cached prefix, and nothing sets a cache key
for providers other than Anthropic.
ARTEX does two things:
- It splits worker system prompts at a fixed boundary (`agent/worker.go`, `agent/deferred.go`,
  `ARTEX_CACHE_PREFIX`). Everything shared goes first; the intent, skill index and deferred
  tools go after.
- It lists skills by name only and loads a skill's body through a `Skill` tool on demand.
  Their note: with the list only in the tool description, agents called it zero times
  across 36 skills, so the names must be in the prompt.

It also sends a stable `prompt_cache_key` and sticky-session headers to providers that
route across backends (OpenRouter, Fireworks and similar; `llmpolicy/policy.go`,
`docs/maas-cache-affinity.md`).

**Change.**
1. Reorder specialist system prompts: the shared body first with a cache breakpoint, then
   the lane protocol, directive and projection.
2. Try names-only lane skills with on-demand loading behind a flag, and compare
   specialist success per lane before switching.
3. Send a per-run or per-specialist cache key where the provider supports one.

Measure each step with Phase 8's per-role cache-read ratio.

## Phase 14: parse agent-run scanner output in code — open

**Problem.** `scoped_assessment/scanner_leads.py` turns ffuf and sqlmap output into
coverage cells, but the raw output still goes to the model (cut at
`AGENT_TOOL_OUTPUT_MAX_CHARS`). Output from nmap, nuclei and httpx run by the agent is not
parsed at all. The platform already has parsers outside the agent
(`port_scanner_service._parse_nmap_xml`, `data_normalizer_service`). ARTEX's
`ingest_scan_output` (`agent/scan_ingest.go`) parses nmap XML and nuclei, httpx and ffuf
JSON in Go and writes assets and facts directly. The model never reads the raw output.

**Change.**
1. Reuse the platform parsers for agent-run nmap, nuclei and httpx output, and write
   services, endpoints and leads into the brain and coverage cells.
2. When parsing succeeds, return a short structured summary to the model (counts plus the
   new rows) and keep the raw output in the evidence store behind `read_evidence`.

## Smaller items, not phased

- **Context-aware failover.** ARTEX's pool skips a profile whose context window can't hold
  the request, and lets equal-priority profiles take turns going first (`llmpool/pool.go`).
- **Per-host mutation leases.** Two writers can't change the same stateful host at once
  (`agent/task_brief.go`, `lease_status`, `wait_for_lease`). Prowl's leases are per cell.
- **Goal gate at creation.** A goal under 80 characters, or naming no URL, host, IP or path,
  is refused before any tokens are spent (`server/goal_gate.go`).
- **Side questions.** The operator can ask a running agent a question from an immutable
  snapshot without disturbing its loop or cache (`sidequestion/`).
- **Tool RAG.** BM25 over tool descriptions, top 12 plus core tools (`agent/toolrag.go`).
  Off by default in ARTEX; Prowl's index-mode tool docs already cover most of it.
- **One planner: already built, switched off.** ARTEX has one planner where Prowl has three
  that overlap (commander, task graph and fireteam, hunt engine). `AGENT_LEAN_RUN`
  (`core/config.py`, used in `orchestrator.py` and `tester_loop.py`) is Prowl's version of
  ARTEX's shape: code drives recon, then the hunt engine, then verification and the report,
  and the planner model runs only for operator steers. It is off "until benchmarked".
  Phase 0 should score it next to the default path; it may save more than any phase here.
- **Hunt planner sees a truncated list with no count — done.** `hunt_engine._facts_view`
  used to send the newest 40 facts (`MAX_FACTS_IN_PROMPT`) with no total, and older facts
  dropped out. ARTEX always sends totals with its capped lists. Now the view starts with the
  total and how many were left out, and folds the older facts per target with no model
  call: positive and negative counts plus their ids, so they can still be cited as lineage.
  At most `MAX_OMITTED_FACT_GROUPS` (12) targets and `MAX_OMITTED_IDS_PER_GROUP` (10) ids
  per target. Tests: `tests/test_hunt_engine.py` (`test_facts_view_*`).
- **Specialists are told what they have left — done.** ARTEX gives each worker a run-limits
  line so it writes back before the cutoff. Every specialist tool-result message, loop-guard
  refusals and peer-only replies included, now carries `limits`: turns left, tool calls
  left, seconds to the soft deadline and spend left, where each applies. With 2 turns or
  calls, 60 s, or 15% of spend left, it adds a note to record what has been evidenced and
  finish. The wrap-up phase still runs after a cutoff. Test:
  `tests/test_autonomy_specialist_limits.py`
  (`test_specialist_sees_remaining_limits_and_a_warning_near_the_end`).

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
| 8 Context and cache telemetry | S–M | — |
| 9 Code-owned worker debrief | S–M | 0 |
| 10 Steer and wake on findings | M | 0 |
| 11 Route and direction stagnation | M | 0, 1 |
| 12 Direction-level intent dedup | S | 0, 7 |
| 13 Shared worker cache prefix | S–M | 8 |
| 14 Parse agent-run scanner output | M | 0 |

Phases 1–3 change what Prowl believes. Re-run the scorecard after each one.
