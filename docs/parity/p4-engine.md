# Parity phase P4: engine efficiency

Rows: E32, E19, E20, E29 (= T52), E50, E23, E36. Ideas from ARTEX
(`agent/gate_constant.go`, `agent/budget.go`, `server/engine_budget.go`,
`agent/task_brief.go`, `agent/terminalreason.go`, `agent/providerstop.go`,
`agent/triage.go`). The Python code here is an independent implementation.

## Flags

| Flag | Default | Row | Why this default |
| --- | --- | --- | --- |
| `AGENT_CONSTANT_RESPONSE_GATE` | off | E32 | Refuses tool calls: changes agent behavior |
| `AGENT_CONSTANT_RESPONSE_GATE_N` | 6 | E32 | Distinct inputs with identical responses before a gate trips |
| `AGENT_HIERARCHICAL_BUDGET` | off | E19/E20 | Clamps specialists and can skip one |
| `AGENT_BUDGET_WRAPUP_RESERVE` | 0.1 | E19/E20 | Share of each run ceiling kept for the final round (max 0.5) |
| `AGENT_MUTATION_LEASES` | off (on since f2) | E29 | Serializes calls, which can slow a wave |
| `AGENT_MUTATION_LEASE_WAIT_SECONDS` | 90 | E29 | How long a state-changing call waits for a host's lease |
| `AGENT_REFUSAL_FAILOVER` | **on** | E50 | Only acts on an explicit provider refusal signal, and only when another model is in the chain. Without it the call returns an empty refusal anyway |
| `AGENT_REFUSAL_TEXT_FAILOVER` | off | E50 | Text heuristic ("I can't help with that"); it can misfire |
| `AGENT_CONTEXT_GUARD` | **on** | E23 | Only changes a request that the provider would reject anyway. Unknown models are not guarded |
| `AGENT_CONTEXT_WINDOW_TOKENS` | 0 | E23 | Overrides the per-model window table |
| `AGENT_FINDING_TRIAGE` | off | E36 | Adds a model call per filed finding |
| `AGENT_FINDING_TRIAGE_TOP_N` / `_CONFIDENCE` | 5 / 0.8 | E36 | Candidates sent to the model, and the threshold for reporting a likely duplicate |

## E32: constant-response gate (`constant_gate.py`)

- **Input.** Every `http_exchange` recorded in the evidence store: scoped
  helpers, replay, sandbox shell and browser, custom probes, operator
  captures, and fireteam specialist tools. The store calls
  `observe_exchange`.
- **Route key.** Host (with any non-default port), method, and path with
  duplicate and trailing slashes collapsed. Path segments are not
  generalized, so a 404 for each of several distinct paths never adds up.
- **Inputs and responses.** An input is the sorted query plus the body.
  A response signature is the status, a length bucket of the normalized
  body (about 6% wide), and a hash of that body. Normalization removes the
  request's own values (also in HTML-escaped and URL-encoded forms), and
  replaces UUIDs, long hex and base64 strings, and runs of 4 or more digits.
- **Trip and reset.** The gate trips after N distinct inputs in a row with
  the same signature. Any different signature resets the counter and
  clears an active gate.
- **Trip.** A durable `gate_constants` entry is added to the engagement
  brain (`kind: gate_constant`, status, length, body hash, sample count,
  evidence ids). Open coverage cells on that route and method become
  `blocked` with a reason. Open or in-progress hypotheses whose target is
  that host and path become `blocked`. A `gate_constant` action ledger row
  is written, and the brain prompt lists the active gates.
- **Clear.** The cells and hypotheses that the gate blocked are restored.
- **Refusal.** `ASMToolsManager.execute` refuses probing tools that target an
  active gated route. These are the HTTP-sending tools, `execute_*` and
  `scoped_assessment_*`. The refusal is a short
  `error: constant_response_gate` result. It does not apply to:
  - calls that name a non-anonymous identity or carry their own auth or
    cookie header (a change of approach);
  - other methods;
  - independent-verifier runs.
- **Thread safety.** A record made on a worker thread is queued and applied
  to the brain on the next tool call on the event loop.

## E19/E20: hierarchical budgets (`run_budget.py`)

- `RunBudget` lives on the tools manager per session. The orchestrator
  syncs it in `think`: the cost cap is the smaller of
  `AGENT_RUN_COST_BUDGET_USD` and the session price limit, and the token
  cap is `AGENT_RUN_TOKEN_BUDGET`.
- **Clamp.** `_run_specialist` limits spend and tokens to
  `min(own, run remaining - reserve)`. Turns are capped at remaining cost
  divided by the run's average specialist model-call cost. A spend or
  token clamp also applies to specialists without a directive. Hitting it
  stops the run as `exhausted` with no extra model call.
- **Admission.** `run_fireteam` does not start a specialist when only the
  reserve is left, or when the spendable remainder is below the average
  cost of a finished specialist. The skipped specialist gets a report with
  `verdict=retry`, `stop_reason=exhausted` and
  `rewrite_hint=run_budget_admission_denied`. The auto-prompter does not
  schedule a rewrite wave for it.
- **Reserve.** With the flag on, `_spend_budget_reason` stops planning at
  the ceiling minus the reserve. The existing budget-stop path (candidate
  verification and settlement) then spends the reserve.
- **Resume.**
  - Specialist model calls are charged to the run as they happen.
  - Finished-specialist statistics are stored in `token_usage.specialist_runs`.
  - After a resume, spend and averages are restored from the persisted
    `token_usage`. Restoring never lowers a charge that is still in flight.

## E29: per-host mutation leases (`mutation_leases.py`)

- **Mutation.** A tool call is a mutation when:
  - it carries a method other than GET, HEAD or OPTIONS (`method`, a nested
    request `method`, `curl -X`, `requests.post(` in custom probes, or a
    browser click, fill or submit); or
  - it is an inherently state-changing tool (intruder, credential spray,
    hydra/brutus, `mutate_captured_request`), unless it gives an explicit
    safe method.
- **Lease.** Before a mutation runs, `ASMToolsManager.execute` takes the
  lease for each target host (scheme://host:port). Leases are kept in a
  registry keyed like the egress governor: organization, session and run.
- **Busy.** A call that cannot get the lease within the wait gets
  `error: mutation_lease_busy`, which names the holder, its tool and how
  long it has held the lease.
- **Re-entry.** Inside the task that holds a lease, a nested call does not
  wait for it again.
- **Status.** The `lease_status` tool (read-only, all phases) lists holders
  and waiters. Specialists that send HTTP get the tool when the flag is on.
- **Task brief (E28).** The opening turn and each tool-result turn include
  a "who holds what" block listing leases that teammates hold.

## E50: provider refusal failover (`model_router.py`)

- `ResilientFallbackChatModel` checks each completion with
  `content_refusal_reason`. These signals count as a refusal:
  - Anthropic `stop_reason: refusal`;
  - `finish_reason: content_filter` (OpenAI and OpenAI-compatible
    providers);
  - Gemini safety stops;
  - with the text flag on, a short completion with no tool calls that is
    only a refusal sentence, or an empty one.
- A content-filter error from the provider is also treated as a refusal.
- On a refusal the call moves to the next model in the chain, for that
  call only. The failover is logged and the credential breaker is not
  tripped.
- The last model's answer is returned as is.

## E23: context-window guard (`context_guard.py`)

- `_ledger_llm_call` runs `guard_messages` before every planner, analysis
  and specialist call.
- **Budget.** The context window (per-model table or the override) minus
  the model's max output and its bound tool schemas. Token counts are
  estimated as characters / 3.5.
- **Over budget.**
  - The oldest middle turns are dropped first. A tool call goes together
    with its tool results.
  - A note about the drop is folded into the next user turn.
  - If the protected part (system, tools and last user turn) alone is too
    large, the last user turn is cut in the middle, but only when at least
    1k tokens of room remain. Otherwise a `ContextWindowExceeded` error is
    raised with a clear message, and nothing is sent.

## E36: semantic duplicate triage (`duplicate_triage.py`)

- **When.** In `create_finding`, after the fingerprint check finds no
  match, or the fingerprint is empty. Variants and regressions are skipped.
- **Candidates.** The asset's open and in-progress agent findings, ranked
  by token similarity. The top N above a floor are kept.
- **Model check.** A cheap RECON-tier model gets one closed question and
  answers `{duplicate_of, confidence}`.
- **Result.** It is stored in `metadata_.triage`: candidates, verdict
  (`likely_duplicate` / `distinct` / `error`), confidence and model. A
  likely duplicate adds an advisory note to the tool output.
- **Fail-open.** Filing never waits on the outcome. Errors, timeouts
  (30 s) and unknown ids give an `error` record or none.
- The model's usage is counted in the session's token usage.

## Left out on purpose

- **Gate.** The gate does not generalize path ids (`/users/1` and
  `/users/2` are separate routes). It has no "strict vs shadow" mode and no
  CTF heuristics. It does not abort a whole specialist on a sweep loop:
  refusals are enough, and the loop guard already ends a run that only
  loops.
- **Leases.** Leases apply at the tool-call level, not per request in the
  transport. A shell script that issues writes without `-X` or a visible
  method is not seen as a mutation. A child task spawned by a tool that
  holds a lease waits like any other caller.
- **Budgets.**
  - There are no wall-clock budget (task clock / engine timeout) changes.
    The existing per-specialist time reserve stays.
  - There is no `noa_budget` equivalent.
  - The turn clamp needs at least one priced specialist call in the run.
- **Context guard.** Token estimation is character-based, with no provider
  tokenizer, and unknown model names are not guarded.
- **Triage.** It is advisory only. It does not auto-merge or block, and
  has no UI. The result is in finding metadata.
