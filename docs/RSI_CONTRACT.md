# Prowl self-improvement contract (RSI)

Prowl improves in three loops. This file says what each loop may change, who
decides, and what is out of bounds. Parity row E58; written for this codebase.

| Loop | Changes | Lives in | Who adopts |
| --- | --- | --- | --- |
| A. Within a run | What the run knows: facts, the exploration graph, planning checkpoints, capabilities, Dreamer hints | `agent_facts`, `agent_graph_*`, `agent_capabilities`, run snapshot | The run itself; every item carries its origin |
| B. Across runs | Lessons drawn from findings a reviewer or the verifier settled, and retest verdicts | Recomputed from `vulnerabilities` each run; usage in `agent_lesson_usage` | Mode flag `AGENT_FINDING_LESSONS` (off / shadow / inject), set by an operator |
| C. On the harness | Prompts, skill packs, procedure packs, tool descriptions, agent code | Git | A person, through a reviewed pull request |

## Loop A rules

* Facts and hints are data. They are rendered in framed blocks and labelled
  with their source and origin. Dreamer output is always `inferred`,
  unverified and labelled as such.
* A negative fact holds only for its observation scope (identity, method,
  path). The renderer says so every time.
* Nothing in Loop A can file a finding, widen scope, approve an action or
  change a budget.

## Loop B rules

* A lesson needs a settled outcome (reviewer disposition, verifier
  confirmation or a retest verdict) and the finding id as evidence. A model's
  opinion is never a lesson.
* Lessons are scoped to the organization and the target host; specialists see
  only lessons in their lane (`AGENT_LESSONS_SPECIALISTS`).
* Every selection is recorded in `agent_lesson_usage`, in shadow mode too, so
  the effect of injecting can be measured against not injecting
  (`GET /agent/lessons/usage`) before anyone turns inject on.

## Loop C rules

1. **No runtime self-edits.** The running agent never writes its prompts,
   skill packs, procedure packs or code. `AGENT_RSI_GUARD` (on by default)
   refuses any file-capable or tool-relay call whose arguments name those
   surfaces (`services/agent/rsi_guard.py`).
2. **Live runs propose, evaluation adopts.** A run may produce a note that a
   prompt or skill should change. Adoption needs a comparison on tasks that
   did not produce the proposal, against an unchanged baseline.
3. **Fixed surfaces.** Scope and authorization checks, the confirmation and
   interception gates, the finding proof gates, the untrusted-content framing
   and the code-owned prompt blocks are never candidates for automatic edits.
4. **One reviewed change at a time, reversible.** Every adopted change is a
   commit with its evidence in the description; rollback is a revert.
5. **No self-approval.** No loop may change its own acceptance criteria, mark
   its own proposal adopted, or flip the flags above.

## What exists today

Loops A and B exist (parity phases P5, P13a). Loop C has no automation: this
contract and the runtime guard are the whole of it. Any future automation
must meet the rules above, ship behind a flag that is off by default, and be
reviewed as a change to this file.
