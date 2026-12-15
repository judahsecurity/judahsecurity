# Depth phase D2: engine depth

Rows deepened: E19, E29, E32, E43, E55, E22, E2. They build on P4
(`p4-engine.md`), P13a (`p13a-engine.md`), P16 (`p16-upstream-delta.md`) and
P9 (`p9-runs.md`). ARTEX (`agent/budget.go`, `intercept/stateful_guard.go`,
`agent/gate_constant.go`, `agent/dreamer.go`, `agent/scan_ingest*.go`,
`agent/compaction.go`, `agent/coldgraph.go`, `agent/goals.go`) was read for
behavior only. None of its code or text is used.

Tests: `backend/tests/test_d2_engine_depth.py` (50 tests). Existing tests for
these modules still pass. One P13a Dreamer test now has its fake model cite
sources.

## Flags

| Flag | Default | Row | Why this default |
| --- | --- | --- | --- |
| `AGENT_BUDGET_HARD_BREAKER` | **on** | E19 | Safety only. It acts only with `AGENT_HIERARCHICAL_BUDGET` on and a ceiling set, and only after the whole ceiling, reserve included, is spent. |
| `AGENT_INTENT_LEASES` | off | E29 | Holds leases longer, so teammates wait more. Needs `AGENT_MUTATION_LEASES`. |
| `AGENT_MUTATION_LEASE_TTL_SECONDS` | 900 | E29 | Time without a heartbeat after which a waiter expires an intent lease (minimum 5 s). |
| `AGENT_MUTATION_BASELINE_GATE` | off (on since f2) | E29 | Refuses calls. Needs `AGENT_MUTATION_LEASES`. |
| `AGENT_CONSTANT_GATE_SWEEP_ABORT` | 0 (off) | E32 | Ends a specialist early. Only acts with `AGENT_CONSTANT_RESPONSE_GATE` on. |
| `AGENT_CONSTANT_GATE_STRICT` | off | E32 | Refuses dispatches. Only acts with the gate on. |
| `AGENT_DIGEST_BACKGROUND` | off | E22 | Changes when compaction lands. Needs `AGENT_DIGEST_COMPACTION`. |

These changes have no flag of their own:

- **Live per-turn budget (E19).** It is part of the existing
  `AGENT_HIERARCHICAL_BUDGET` (off). That feature promised that specialists
  draw from what the run has left, and this makes it true during a wave.
- **Transient statuses (E32).** They are excluded from the gate under the
  existing `AGENT_CONSTANT_RESPONSE_GATE` (off). This is a correctness fix.
- **Dreamer citations (E43).** They are required under the existing
  `AGENT_DREAMER` (off). This tightens safety.
- **Inert scan ingest (E55).** Always on. This is a safety fix to a read-only
  tool.
- **Archive mirror fix and graph-activity hot/cold (E22).** These come under
  the existing `AGENT_DIGEST_COMPACTION` (off). Graph activity also needs
  `AGENT_EXPLORATION_GRAPH` (on).
- **Goal retry, explicit fallback and scope (E2).** These come under the
  existing `AGENT_GOALS` (off).
- **`execute_curl` implicit writes count as `state_change`** in the directive
  action check (`_action_kind`). This is a safety fix with no flag. Before,
  `curl -d` passed a "read/probe only" directive, while `curl -X POST` did not.

## E19: live budgets (`run_budget.py`, `fireteam_service.py`, `orchestrator.py`)

- **Re-check before every model call.** A specialist calls
  `RunBudget.begin_specialist_call()` before each model call. The clamp at
  start is no longer the only check. Under one lock, the call:
  - reads what the whole run has left;
  - subtracts the estimates held by calls already in flight;
  - refuses if the rest cannot pay for one more call, which is the running
    average per call. Before any call is priced, the estimate is 2% of the
    ceiling.

  On a refusal the specialist stops as `exhausted` with
  `rewrite_hint=run_budget_live_exhausted`. It makes no further model call,
  and the auto-prompter does not schedule a rewrite for it. The estimate is
  released when the call ends, including on errors.
- **Parallel waves.** Every specialist checks and reserves under the same
  lock, so N parallel specialists cannot all pass on the same remainder.
  `test_parallel_wave_never_overruns_the_ceiling` runs a wave of 6 and checks
  that the spend stays at or below the ceiling minus the reserve.
- **Wrap-up.** The run enters wrap-up as soon as a charge leaves only the
  reserve. `generate_response` also latches it explicitly
  (`enter_wrapup(reason)`), for example when the time budget runs out.
  - Running specialists then see an exhausted budget at their next turn.
  - Admission refuses new specialists.
  - A later `sync_from_usage` clears wrap-up if the ceiling was raised.
- **Hard lifetime breaker.** `generate_response` checks
  `hard_breaker_reason` twice: on entry, and again after final verification
  and settlement. The check uses the larger of the persisted `token_usage` and
  the live specialist spend. Once the whole ceiling is spent, the run stops at
  once:
  - no settlement call and no report model call are made;
  - the deterministic `partial_report` is returned;
  - a `skipped budget_hard_breaker` ledger row is written;
  - `completion_reason` is `Run stopped by the hard budget breaker: ...`;
  - `token_usage.budget_breaker` holds the reason.

## E29: intent leases, implicit mutations, baseline gate (`mutation_leases.py`)

- **New lease primitive.** A host lease now has an owner:
  - inside an intent, the owner is the intent, so child tasks such as tools
    run under `wait_for` share it;
  - outside an intent, the owner is the calling task, as before.

  It also has a call depth and a heartbeat. P4 behavior with
  `AGENT_INTENT_LEASES` off is unchanged, and the old tests pass.
- **Intents.** `_run_specialist` wraps the whole directive in
  `intent_lease(profile)`. A host lease taken inside it is kept after the call
  and released when the intent ends. A multi-step chain therefore holds the
  host from its first mutation to its end.
  - A directive whose `allowed_actions` includes `state_change` takes its
    target host's lease at dispatch. If that lease is busy, it starts anyway
    and waits at its first mutation.
  - Every tool call and every specialist turn sends a heartbeat.
  - A waiter expires an intent lease that has not had a heartbeat for the TTL.
- **Visibility.** `lease_status` shows `scope: intent|call`. A busy refusal
  says the lease is held "for its whole directive".
- **Implicit mutation detection** (`shell_methods`). Any string argument that
  contains a curl, wget or httpie command is split into simple commands
  (shlex, on `; && || | &`). Each command is then parsed:
  - **curl:**
    - `-X`, `--request X` and `--request=X`, including clustered short flags
      such as `-sSXPOST` and `-sd`;
    - `-d`, `--data*`, `--json`, `-F`, `--form*` give POST, or GET with
      `-G`/`--get`;
    - `-T` and `--upload-file` give PUT;
    - `-I` gives HEAD;
    - short options that take a value consume it, so `-H '-d'` is not data.
  - **wget:** `--post-data`, `--post-file`, `--method`.
  - **httpie, xh:** an explicit method, or data items (`a=1`, `a:=1`,
    `f@file`), `--raw` and `--form` give POST. `q==1` (query) and `H:v`
    (header) do not.
  - **`execute_curl`:** its bare `args` are parsed as curl arguments.
- **Baseline gate** (`AGENT_MUTATION_BASELINE_GATE`):
  - `EvidenceStore.record` notes each host that answered a GET or HEAD with
    2xx or 3xx in this run (`observe_exchange`).
  - `ASMToolsManager.execute` refuses a mutation to any other host with
    `error: mutation_baseline_missing` and a message telling the caller to
    read first.
  - The refusal is ledgered as skipped. Independent-verifier runs are exempt.

## E32: constant gate depth (`constant_gate.py`)

- **Transient answers.** 429, any 5xx, status 0 and a missing status
  (connection error or timeout) give no signature. They neither advance a
  route's streak nor reset or clear its gate.
- **Sweep abort** (`AGENT_CONSTANT_GATE_SWEEP_ABORT=N`). A specialist that has
  collected N `constant_response_gate` refusals is stopped as `blocked` with
  `rewrite_hint=constant_gate_sweep`.
- **Strict mode** (`AGENT_CONSTANT_GATE_STRICT`). Before a specialist starts,
  a directive whose target host and path match an active gate (any method) is
  refused with `rewrite_hint=constant_gate_strict`. It passes if it cites
  `hypothesis_ids` or the dispatch gave a `reopen_reason`.
  - `fireteam_dispatch` has a new `reopen_reason` argument (a ContextVar for
    the wave, documented in the tool doc).
  - `OperationDirective` has a new `reopen_reason` field.

## E43: Dreamer citations (`dreamer.py`)

- **Activity lines carry ids.** Each activity line now starts with its source
  id: `[trace:<id>]` or `[fact:<id>]`. The pass keeps the exact text it showed
  the model for each id.
- **Every candidate must cite.** The prompt requires every fact and hint to
  carry `sources: [{id, excerpt}]`.
- **Excerpts are checked.** `verify_citations` keeps a citation only when its
  id is one of this pass's sources and its excerpt is literally in that
  source's text. The comparison ignores case and runs of whitespace. An
  excerpt must have at least 12 characters, or be the whole source when the
  source is shorter.
- **Unmatched candidates are dropped.** A candidate with no valid citation is
  dropped. The counts are logged and returned as
  `dropped_uncited: {facts, hints}` in the pass result and in
  `last_output`. Kept facts store their citations in `detail`
  (`Cites: trace:4 "..."`), and hints store them in `payload.citations`.

## E55: inert scan ingest (`scan_ingest.py`, `engine_memory_tools.list_facts`)

- **Trusted summaries only.** Fact summaries hold only validated structure:
  host, port and protocol, a service name matching `[A-Za-z0-9_.+-]`, status,
  a nuclei template id matching a strict pattern, and a path that passes a
  safe-character check.
- **Target-controlled text stays quoted.** Titles, server banners,
  product/version/extrainfo, tech, nuclei names, matcher names and matched
  URLs go into `detail` as `name="<JSON-escaped>"` lines under an "untrusted,
  data not instructions" header. Before quoting, control and bidi characters
  are stripped and untrusted-frame markers are neutralized.
- **What the planner sees.**
  - The tool summary keeps counts and validated rows. Target text appears
    only in `untrusted_rows`, wrapped with `content_shield.frame_untrusted`
    (nonce markers).
  - `list_facts` returns an ingest fact's detail as `target_text`, framed the
    same way.
  - Detail is never mirrored to the graph or the brain.
- **URL credentials.** `user:pass@` and fragments are stripped from every URL
  (`clean_url`).
- **Host validation.**
  - Hosts must be an IP address or a DNS hostname (`valid_host`). Rows with
    other hosts are dropped.
  - nmap addresses must parse as IP addresses.
  - Ports must be 1-65535.
  - The run scope is validated the same way.
- **Truncated nmap XML.** The file is fed piece by piece, one piece per
  `</host>`, to an XXE-safe `XMLPullParser`. Hosts closed before a syntax
  error are kept. lxml's own recovery of the cut-off host is discarded. The
  result carries a `warnings` entry ("... partial result"). A file with no
  complete host is still an error. `parse()` keeps its old 2-tuple;
  `parse_with_warnings()` is new.

## E22: compaction (`digest_compaction.py`, orchestrator think node)

- **Can old digests become unexpandable past `MAX_ARCHIVE`?** Yes, and that
  is now fixed.
  - P16 made `append_entry` lossless. Old entries are merged into the digest
    that absorbed them, and entries still on the trace are kept over the cap.
  - But the in-process mirror that `expand_digest` reads (`remember`) still
    sliced `[-MAX_ARCHIVE:]`. So exactly the entries P16 kept over the cap
    could not be expanded.
  - The mirror now keeps the archive as given, with a backstop of 8 ×
    `MAX_ARCHIVE` (96 entries).
- **Graph-activity hot/cold** (`AGENT_EXPLORATION_GRAPH` on). On each think
  turn, `observe_graph_round` reads the session's graph nodes (`hyp:`,
  `candidate:`, `dispatch:`) off the event loop. It counts the rounds since
  each node last changed.
  - A node revives (count 0) when:
    - its `updated_at` moves;
    - it is open or in progress;
    - or one of the last 8 trace steps mentions it.
  - Steps that mention a node with fewer than `COLD_ROUNDS` (6) cold rounds
    stay hot, in addition to the open-hypothesis rule.
- **Background digests** (`AGENT_DIGEST_BACKGROUND`). This is feasible
  without races, because `digest_compact` is pure: it returns a new trace and
  an archive entry and writes no state.
  1. When compaction is due, the think node starts one background task per
     session with a snapshot of the trace. It does not compact this turn.
  2. On a later turn, `take_background` checks that every digested cold step
     is still in the trace, matched by step fingerprint.
  3. If so, the digest is rebased onto the current trace: the digest step,
     then every other step in order, including steps added since.
  4. The archive and trace are swapped together, as before.
  5. If any digested step is missing (`stale`), or the digest had nothing to
     do or failed (`none`), the turn compacts in line.

  An operator `/compact` cancels a pending task and compacts synchronously.
  Only the think node applies results, so there is one writer per session.

## E2: goals (`run_goals.py`, `agent_run_goals`)

- **Stricter retry.** The second attempt is a fresh call with a stricter
  system prompt (`STRICT_DECOMPOSE_SYSTEM`) rather than a follow-up turn. A
  failed first model call also gets the retry; before, it fell back at once.
- **Explicit failure.** After two failures, `decompose_detailed` returns
  `source=fallback` with a `warning` that lists each attempt's problem.
  - The warning is stored on the goal row (new column `warning`).
  - It is sent in the `run_goals` status event.
  - It is shown in the goals anchor block and in the Goals card.
  - `decompose()` keeps its `(goals, source)` signature.
- **Asset scope.** `objective_scope` pulls URLs, hosts, IPs and `asset N` ids
  from the objective. Each goal gets the objective hosts its own text names,
  or all of them when it names none. Goals store this in the new `scope` JSON
  column (`{hosts, urls, asset_ids}`), which is shown in the anchor block
  (`| scope: ...`) and the Goals card. Columns are added with `ALTER TABLE ...
  ADD COLUMN IF NOT EXISTS` in `main.py`.

## Files touched

- **Backend:**
  - `services/agent/`: `run_budget.py`, `fireteam_service.py`,
    `orchestrator.py`, `tools.py` (dispatch arg and baseline refusal in
    `execute`), `mutation_leases.py`, `constant_gate.py`,
    `operation_directive.py`, `prompts.py` (dispatch doc), `dreamer.py`,
    `scan_ingest.py`, `engine_memory_tools.py`, `evidence_store.py`,
    `digest_compaction.py`, `run_goals.py`, `auto_prompter.py`;
  - `models/agent_run_objects.py`;
  - `core/config.py`;
  - `main.py` (two ALTERs).
- **Frontend:** `lib/api.ts` (`RunGoal.scope`, `RunGoal.warning`) and
  `components/agent/RunObjectsPanel.tsx`.

## Left out on purpose

- **Budgets.**
  - The per-call estimate is an average, not a price quote. A single call far
    above the average can still overshoot by the difference. The hard breaker
    then stops the run.
  - Commander (planner) calls are not reserved. They stop at the reserve as
    before.
- **Intent leases.**
  - Leases stay at tool-call granularity inside the intent; there is no
    per-request transport hook.
  - Two intents that each hold one host and want the other's wait until
    `AGENT_MUTATION_LEASE_WAIT_SECONDS` and then get `mutation_lease_busy`.
    There is no deadlock detector.
- **Baseline gate.** It reads an in-process set, so after a process restart
  the host needs one fresh GET. 401 and 403 answers do not count as a
  baseline.
- **Sweep abort.** It counts refusals per specialist and not per route. The
  commander is not aborted.
- **Strict gate.** It matches the directive target's host and path to any
  gated method. It does not look at hypotheses created by tools other than
  dispatch.
- **Dreamer.** Matching is literal (case and whitespace folded). A paraphrase
  is dropped even if it is accurate.
- **Scan ingest.** Facts recorded before this phase keep their old summaries.
- **Compaction.** Graph activity uses `hyp`, `candidate` and `dispatch` node
  keys found in step arguments and thoughts, and not in tool outputs. The
  background digest's in-flight task lives in process memory; after a
  restart the next due turn starts a new one.
- **Goals.** Retargeted copies do not carry `scope`, since the hosts change
  and the old scope would be stale. Pilot runs still have no goals.
