# X2: engine health

Audit 6 gaps G3-G6, G8-G11 and security items 2-4. ARTEX was read for
behavior only; no code, prompts or text were copied.

## 1. Profile pricing per organization (security 2)

`observability.py` kept org LLM profile prices in one process-wide dict keyed
by `profile:<id>` and by the bare model name, last registration winning.
Callers that price by model name (`record_llm_usage`, the hunt meter) used
it, so one org's profile changed every tenant's metered cost and budgets.

- Registry key is now `(organization_id, profile_id)`. Registration needs
  both; the bare model name is never a key. The registry is bounded (4096).
- `estimate_cost_usd(..., prices=None, organization_id=None)`: explicit
  prices, else a `profile:<id>:...` label registered by that org, else the
  built-in table. Never another org's prices.
- `ResilientFallbackChatModel` stamps the serving member's prices on the
  response (`response_metadata["prowl_llm_pricing"]`).
  `record_llm_usage(..., prices=None, organization_id=None)` and
  `live_hunt.record_llm_spend` price each call from that stamp (a fallback
  member is priced as itself). `llm_usage.report_call` passes the org.
- Test: `test_x2_pricing_isolation.py` (two orgs).

## 2. Target outage detection (T80)

`services/agent/target_health.py`, flag `AGENT_TARGET_HEALTH` (in the ARTEX
profile, so on by default).

- Every assessment httpx client gets a response hook. The agent's own
  exchange (`_http_exchange`) also reports transport errors.
- Per run (org, session) and per origin: consecutive 502/503/504/520-524/530
  answers and transport failures. Any other answer resets the streak. That
  includes 500, because payloads often cause it.
- A host is suspected down when all three hold: it answered normally earlier
  in the run, the streak reaches `AGENT_TARGET_OUTAGE_THRESHOLD` (15), and the
  streak covers 2 or more routes. The planner block "Target health" appears
  in the hunt planner and in the commander's q2 blocks.
- The next request to that host runs one in-scope `GET /` liveness probe. It
  goes through the assessment client and pinning, and is never sent out of
  scope. If the probe gets a normal answer, the suspicion clears. Otherwise
  the host is `down`. Requests to a down host wait, re-probing every
  `AGENT_TARGET_OUTAGE_PROBE_SECONDS` (15), for at most
  `AGENT_TARGET_OUTAGE_WAIT_SECONDS` (60). Then they fail with
  `TargetUnavailable` ("target_unavailable: ..."). Only that host pauses;
  other hosts and the run continue. Any normal answer ends the outage and
  work resumes. Parallel waiters share one probe.
- Outcomes. Outage windows are kept (20 per host). The following paths now
  record `target_unavailable` instead of a negative:
  - **`record_surface_coverage tested_clean`.** If the cited response was a
    gateway answer (always, even with the flag off) or was recorded during an
    outage, the cell is stored as `inconclusive` with reason
    `target_unavailable: ...` and the tool returns `outcome`. Before this
    fix, a 503 exchange could close a cell as clean.
  - **`update_hypothesis killed`.** The kill is refused when its evidence was
    recorded during an outage.
  - **Fireteam/task-graph kills.** `apply_executor_summary` checks the
    hypothesis host against the specialist's tool window. A kill becomes a
    retry with `last_failure` set to `target_unavailable`.
  - **Hunt tasks.** A task whose host was down while it ran gets verdict
    `target_unavailable`. Its negative facts become non-negative, inferred
    facts marked `target_unavailable`. A later task on the same route is not
    treated as a retry. Stagnation and reassessment ignore these tasks.
  - **`record_fact` negatives.** For a host in an outage, these are stored as
    `neutral` with a warning.
- Bounded: 128 monitors, 256 hosts per monitor (a host in an outage is never
  evicted), 16 routes per streak, 20 notes. Purged with the session.
- Not covered: transport errors from clients other than `_http_exchange`
  (scanner CLIs, browser) are not counted. Their HTTP statuses are counted
  when they use the assessment httpx options. Recorder and cancel errors are
  excluded by design.

## 3. Worker debrief contract (E95)

`services/agent/worker_debrief.py`, flag `AGENT_WORKER_DEBRIEF` (ARTEX
profile). The budget is set by `AGENT_WORKER_MUTATION_BUDGET` (3).

- Every fireteam specialist outside a bounded pilot gets added guidance:
  - Try to disprove the hypothesis first, with a baseline and a
    one-variable change.
  - Use at most N state-changing requests per task.
  - Return a `debrief` object in the done JSON with:
    - `deltas`: field, baseline, observed, evidence_ids
    - `pivots`: lead, target, why, evidence_ids
    - `falsification`: claim, attempt, result (`held`, `falsified` or
      `inconclusive`), evidence_ids
    - `mutations_used`
- `SpecialistReport.debrief` is parsed in `_fill_summary_contract`. It is
  bounded (6 deltas, 5 pivots, 4 attempts, 4 ids each) and redacted. Evidence
  ids must come from the specialist's own successful tool calls. A
  `falsified` result without evidence becomes `inconclusive`. The code counts
  POST/PUT/PATCH/DELETE tool calls and uses the larger of that count and the
  claimed `mutations_used`, then adds `mutation_budget_left`.
- Hunt tasks keep `Intent.debrief`, and it persists in the hunt memory. The
  hunt planner gets the falsification-first and bounded-mutation rules, plus
  a "Worker debriefs" data block: unpursued pivots, deltas and falsified
  claims. The fireteam merge (`_merge_reports`) lists debrief lines for the
  commander. The next worker on the same route sees earlier debriefs (item 6).

## 4. Fixation and shallow switching (E90 extension)

`services/agent/reassessment.py`, flag `AGENT_PLANNER_REASSESSMENT`
(default on; it only gives advice).

The detector looks at the last 8 finished hunt tasks:

- **Fixation:** the same route (host + path + parameter) and vulnerability
  class tried 3 or more times since the last gain, across specialists.
- **Shallow switching:** 4 or more directions, each tried once without gain,
  while leads stay unpursued. Leads are debrief pivots, `Lead:` facts with no
  task, or inferred task negatives.

The "Reassessment" block in the hunt planner shows:

- the pattern
- the falsified claims
- up to 3 unpursued leads
- up to 3 open coverage cells on other routes

Each distinct trigger is shown at most twice. The block never cancels or
ends anything. The commander keeps the existing E90 host and direction
warnings; this block is hunt-planner only.

## 5. Universal negation audit (E96)

`services/agent/negation_audit.py`, flag `AGENT_NEGATION_AUDIT` (ARTEX
profile).

- **Detection.** It flags universal negatives: absence of a risk class, "not
  vulnerable", immune/safe/protected, every technique failed, cannot be
  exploited, no more routes, "nothing found". Statements that a protection is
  missing ("no CSRF token", "rate limiting not enforced", "no HttpOnly") are
  left alone.
- **Qualifiers.** It checks three: input, technique and identity. Structured
  target, parameter and actor values count.
- **Fix-up.** A claim with no input or technique qualifier is rewritten as
  `[scoped negative] (only for what was tried on <param> at <target>;
  untested: ...) ...` and stored as `inferred`. Inferred negatives stay
  re-checkable under the hunt retry rule.
- **Where it applies:**
  - hunt-worker facts (`HuntEngine.add_fact` for model-written facts)
  - `record_fact` negatives (with a `negation_scoped` warning)
  - `update_hypothesis killed` close reasons
  - debrief falsification claims
- **Reopening.** A hypothesis killed on a scoped negative can be reopened
  with `reopen_reason` alone (`check_reopen(scoped=True)`). Normal closes
  still need new evidence.

## 6. Worker projection (E27 extension)

`services/agent/worker_projection.py`, flag `AGENT_WORKER_STATE_PROJECTION`
(ARTEX profile).

`worker_mission(intent, facts, projection=...)` adds a framed "Run context"
block. It covers what the planner did not cite:

- **State facts.** Up to 6 verified (observed, with evidence), positive,
  state-bearing facts on the same host. State-bearing means auth, session,
  CSRF, rate limits, roles, prerequisites, WAF and similar. They come from the
  hunt and from the fact store, read off the event loop.
- **Route history.** Earlier finished tasks on the same route, with verdict
  and debrief lines, plus negative facts on that route marked as holding only
  for what was tried.

Output is capped at 2800 characters.

## 7. Retest negative control (G9)

- `finding_retest.run_replay`: a `reproduced` proof now also resends the
  bound baseline control. The result is `inconclusive` in any of these cases:
  - no replayable control is bound
  - the control fails
  - the control response shows the proof signal (the indicator, or a
    similarity to the reproduced response at or above the proof threshold)
- `record_finding_retest` on the original-request path needs a `baseline`
  ref from this run with all of these properties:
  - it is not the proof request
  - it got no 5xx
  - it does not show the indicator
  - if no indicator is bound, it does not look like the reproduced response

## 8. Small fixes

- **Probe titles (G10).** `Asset.http_title` and `live_url` drop NUL,
  control characters and lone surrogates on assignment (a `@validates`
  hook). The HTTP probe cleans titles and Server headers.
- **Admin log tail (G11).** `RingBufferHandler.query` with a cursor (or
  `oldest_first`) returns the oldest page after it, with `next_seq`, `more`
  and `missed`. The SSE tail sends each burst page by page from the ring.
  Every 30 s (`STREAM_RECHECK_SECONDS`) it re-checks that the user is still
  an active superuser (and that the bearer token's session is valid). It
  sends `event: end` and stops when that no longer holds, and fails closed
  on errors.

## Extra bugs fixed

- `backend/app/services/http_probe_service.py:231`: the Server header update
  changed `asset.http_headers` in place. It is a plain JSON column, so an
  existing asset's header never saved. The fix assigns a new dict.
- `backend/app/services/agent/tools.py` `record_surface_coverage`: an
  `http_exchange` with a 502/503/504 answer could close a cell as
  `tested_clean`.

## Flags

| Flag | Default | Notes |
|---|---|---|
| `AGENT_TARGET_HEALTH` | off, on via ARTEX profile | outage detection + pause |
| `AGENT_TARGET_OUTAGE_THRESHOLD` | 15 | min 3 |
| `AGENT_TARGET_OUTAGE_PROBE_SECONDS` | 15 | re-probe interval |
| `AGENT_TARGET_OUTAGE_WAIT_SECONDS` | 60 | max wait per request |
| `AGENT_WORKER_DEBRIEF` | off, on via ARTEX profile | debrief contract |
| `AGENT_WORKER_MUTATION_BUDGET` | 3 | per task |
| `AGENT_NEGATION_AUDIT` | off, on via ARTEX profile | |
| `AGENT_WORKER_STATE_PROJECTION` | off, on via ARTEX profile | |
| `AGENT_PLANNER_REASSESSMENT` | on | advisory |

The ARTEX profile now lists 26 flags.

## Left out

- Commander-level reassessment over the task graph. The existing E90
  warnings cover host and direction there.
- Outage counting for non-httpx transports (CLI scanners, the browser).
- A persisted (cross-process) outage state. It is process-local, like the
  egress governor.
