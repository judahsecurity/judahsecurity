# L1: the ARTEX assessment profile, on by default

The parity batches shipped most ARTEX-style assessment features behind flags
that were off by default. A run only worked the ARTEX way if someone turned on
the right twenty or so variables. `AGENT_ARTEX_PROFILE` turns them on together.
It is on by default, so every run gets them unless the profile or a single flag
is turned off.

ARTEX was read for behavior only. None of its code, prompts or text is used.

## How it works

`backend/app/core/config.py` defines:

- `AGENT_ARTEX_PROFILE: bool = True`
- `ARTEX_PROFILE_FLAGS`: the boolean settings the profile turns on (26 after x2; see docs/parity/x2-engine-health.md for the four engine-health flags)
- `ARTEX_PROFILE_VALUES`: the non-boolean settings it sets
  (`AGENT_FINDING_LESSONS="inject"`)
- `ARTEX_PROFILE_EXCLUDED`: the settings it never touches

A `model_validator(mode="after")` (`Settings._apply_artex_profile`) runs after
the environment is read. With the profile on, it sets each listed setting to
`True` (or to its listed value) **unless the setting was given explicitly**
(pydantic's `model_fields_set`: an environment variable, a `.env` entry or a
constructor argument). An explicit value always wins, `false` included.

Each setting keeps its own declared default (all `False`, and `"shadow"` for
the lessons mode). With `AGENT_ARTEX_PROFILE=false` the validator does nothing
and those defaults apply.

## What it turns on

### How work flows

| Flag | What it does |
|---|---|
| `AGENT_WORKER_POOL` | Attack waves use a continuous pool. When a specialist finishes, its slot claims the next ready task-graph node instead of idling until the slowest one ends. |
| `AGENT_INTENT_LEASES` | Holds a host's mutation lease for a specialist's whole directive, with heartbeat and TTL. Needs `AGENT_MUTATION_LEASES`, which is on by default. |
| `AGENT_EARLY_ATTACK_WAVE` | Starts one attack wave on recon-seeded hypotheses while the browser walk is still running. Agent mode only. |
| `AGENT_HUNT_ENGINE` | First-pass signals and map leads go to the event-driven hunt planner and its parallel specialists before enrichment and the broad specialist wave. |
| `AGENT_HUNT_DURING_CRAWL` | Starts the hunt while the crawl is still mapping, once the partial map holds a lead. |
| `AGENT_HUNT_LIVE_TRAFFIC` | Sends new endpoints, parameters and server errors from live traffic to a running hunt. |
| `AGENT_GOALS` | Splits the objective into 1 to 6 verifiable goals at run start. The run completes only when every goal is proven with evidence or waived by an operator. |
| `AGENT_HIERARCHICAL_BUDGET` | Clamps each specialist to what the run has left minus a wrap-up reserve. Refuses specialists the run cannot afford. The planner stops at the ceiling minus the reserve (`AGENT_BUDGET_WRAPUP_RESERVE`, default 10%), not at the ceiling. |
| `AGENT_PROVIDER_ROTATION` | Gives parallel specialists the org's keyed cloud providers in turn, so one provider's rate limit does not take every specialist. |

### How it reasons

| Flag | What it does |
|---|---|
| `AGENT_SPECIALIST_FACTS` | Specialists get `record_fact`, with the origin set by the server. |
| `AGENT_PLANNER_MEMORY_BLOCK` | Each turn, adds facts, open checkpoints, the capability ledger and the untested-asset frontier to the commander's context. |
| `AGENT_HUNT_DISCIPLINE_PROMPT` | Adds hunting discipline to Joshua and the specialists: exhaust bypasses before calling something killed, depth over breadth, re-examine negatives. |
| `AGENT_FIELD_DISCIPLINE_PACK` | Adds the field_discipline skill pack to every hunter's prompt. |
| `AGENT_HYPOTHESIS_REOPEN_GATE` | Closing a hypothesis needs a `close_reason`. Reopening one needs new evidence and a reason. |
| `AGENT_RECHECK_WEAK_NEGATIVES` | Sends a `killed` verdict back once for a different technique if it rests on one evidence receipt or one testing tool. |
| `AGENT_LESSONS_SPECIALISTS` | Gives specialists the finding lessons of their lane. |
| `AGENT_CRAWL_NOVELTY_STOP` | Stops crawling once successive rounds add nothing new (`AGENT_CRAWL_NOVELTY_PATIENCE`). |
| `AGENT_FINDING_LESSONS="inject"` | Required for `AGENT_LESSONS_SPECIALISTS` to change prompts (`shadow` only records usage). |

### How bugs are proven

| Flag | What it does |
|---|---|
| `AGENT_PROOF_PACKET` | `submit_finding_candidate` names what the verifier will need and refuses once if it is missing. A repeat submission is accepted and verified last. |
| `AGENT_CONSTANT_RESPONSE_GATE` | When N distinct inputs to one route all get the same normalized response, it blocks further probes of that route until a different response appears. |
| `AGENT_PROOF_INDICATOR_STRICT` | `create_finding` and `bind_finding_evidence` refuse a proof binding whose indicator text is not in the bound response. |
| `AGENT_PUBLISH_RECHECK` | A confirmed high or critical candidate needs a second fresh verifier session, run as it will be filed, before it can be published. |
| `AGENT_VERIFY_LOW_FINDINGS` | Low findings need a confirmed independent-verify receipt too. Version-only CVE leads capped at low stay exempt. |

## What it excludes, and why

The profile changes how the agent assesses. It does not change what the agent
is allowed to do to a target. These settings are never in it and keep their
own defaults (all off) whatever the profile says:

| Setting | Why it is excluded |
|---|---|
| `AGENT_ALLOW_WRITES` | State-changing requests against the target need an explicit operator decision. |
| `AGENT_ALLOW_OOB_CALLBACKS` | Makes the target call out to infrastructure we control. That is a separate authorization. |
| `AGENT_SANDBOX_SHELL`, `AGENT_SANDBOX_PTY` | Model-driven shell execution. Its risk is separate from assessment quality. |
| `AGENT_SCOPE_REQUEST_ALLOW_PRIVATE`, `AGENT_PROXY_CHECK_ALLOW_PRIVATE`, `AGENT_EGRESS_GUARD_ALLOW_PRIVATE` | Lets the agent reach private and internal addresses. |
| `AGENT_ADB_ACCESS` | Device access for Android work. |
| `AGENT_MCP_CONTAINERS` | Starts extra containers. |

`backend/tests/test_l1_artex_profile.py` checks that none of these turns on,
with the profile on or off.

## Turning it off

### One feature

Set that variable to `false`. The explicit value wins over the profile:

```bash
AGENT_WORKER_POOL=false
```

### The whole profile

```bash
AGENT_ARTEX_PROFILE=false
```

Every profiled setting goes back to its own declared default, except any you
set explicitly.

### Docker Compose

`docker-compose.yml` passes the backend and the autonomy worker an explicit
`environment:` list. A variable that is only in `.env` does not reach those
containers unless it is listed there. Both services list
`AGENT_ARTEX_PROFILE=${AGENT_ARTEX_PROFILE:-true}`, so setting it in `.env` or
the shell works. **To turn off a single feature under Compose, add that variable
to the service's `environment:` list too**, for example
`- AGENT_GOALS=${AGENT_GOALS:-true}`. Adding it to `.env` alone does nothing.

Compose already lists seven profiled flags explicitly with a default of `true`:
`AGENT_HUNT_DISCIPLINE_PROMPT`, `AGENT_RECHECK_WEAK_NEGATIVES`,
`AGENT_HUNT_ENGINE`, `AGENT_HUNT_DURING_CRAWL`, `AGENT_HUNT_LIVE_TRAFFIC`,
`AGENT_PROOF_PACKET` and `AGENT_CRAWL_NOVELTY_STOP`. Because these are set
explicitly, `AGENT_ARTEX_PROFILE=false` does **not** turn them off under Compose.
Set each one to `false` as well.

## Tests run with the profile on

The test suite now runs with the profile on, just like production. Tests that
check one flag's old off-by-default behavior pin that flag explicitly with
`monkeypatch`. Tests of another feature that a profiled flag reroutes do one of
two things. Some supply what the flag needs, such as two receipts from two
techniques for a negative, or the final re-check's confirmation. Others pin
the flag off, with a comment naming the flag they isolate from, and a
profile-on version covers the new path:

- `test_agent_spend_budget.py`: hierarchical stop at the ceiling minus the reserve.
- `test_tester_loop.py`: the hunt engine runs before the observed-input wave.
- `test_assessment_reliability.py`: a pilot low finding is blocked by the
  low-severity verify gate.
- `test_scoped_string_sqli.py`: an uncited claim is refused once by the proof
  packet and still borrows nothing; SQL proof receipts are issued only after
  the final re-check.

## Defects found when the flags combine

None. Each of the 25 suite failures with the profile on was either a test
asserting a flag's old default, or a test of another feature taking the path
the profiled flag defines. Specifically:

- Token and cost ceilings still stop the loop with `AGENT_HIERARCHICAL_BUDGET`.
  They stop at the ceiling minus the wrap-up reserve, by design.
- Leases are released on every summary path, including a weak-negative
  re-queue (`penetration_task_graph.apply_executor_summary` calls
  `_release_lease` after each branch).
- A summary closes only the hypotheses it reports on. An unreported running
  node goes to retry.
- Durable verify receipts still rehydrate after a restart. A high candidate
  without the final re-check's `recheck_run_id` is held by
  `AGENT_PUBLISH_RECHECK`, as intended.

No product code was changed.
