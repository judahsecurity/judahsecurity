# k1: Identity x operation authorization matrix (G3)

This phase closes gap G3 from the bug-finding depth audit.

**The gap.** Prowl created authorization coverage cells only for identities an
operation was observed with. Testing the same route as anonymous, or as a
second account, happened only when the model chose to build that matrix.

**What ARTEX does.** ARTEX creates authorization cells for anonymous plus every
account, and its coverage cannot complete until those cells are tested.

ARTEX was read for that behavior only. The code, the cell plan text and the
planner lines here are Prowl's own.

## What shipped

`backend/app/services/agent/identity_matrix.py` (new).

### Roster

The engagement brain has a new field, `identity_matrix`. Its `identities` list
holds name, host, role, tenant, `active`/`blocked` and a reason. It never holds
cookies, headers or passwords.

The roster is written only from the run's `IdentityRegistry`
(`sync_roster`). The registry is filled from two sources:

- operator-saved credentials for this organization and session
  (`session_credentials.active_identities` filters by both);
- `register_test_identity` in this run.

Pending identities, which are waiting for their origin to come into scope, are
not actors. They join when they register.

**What never becomes an actor:**

- identity names that merely appear on an operation (a capture label);
- the brain's generic `authenticated` label;
- anything from another run or organization.

Tests check each of these.

### When the roster syncs

- `IdentityRegistry.register`, including activation of operator-saved
  identities;
- `IdentityRegistry.mark_login`, which `check_test_identity` now calls with
  the check result;
- the start of every `fireteam_dispatch`.

A sync failure is logged and never blocks registration.

### Materialization

A final step of `migrate_coverage_cells` builds the matrix. That function runs
before every claim, every coverage report and every completion check, so the
matrix is always current. Two consequences:

- **Backfill.** An identity registered mid-run gets cells for every known
  operation. A newly ingested operation gets cells for every known identity.
- **No roster, no change.** With no registered identity, nothing is created,
  and runs without test accounts are byte-identical to before.

**Relevant operations.** An operation gets matrix cells when it is any of:

| Kind | Examples |
|---|---|
| Write | POST, PUT, PATCH, DELETE, or a GraphQL mutation |
| Object id | an id path segment: numeric, UUID, long hex, `{id}`, `:id` or `<id>`; or an object-like parameter (`authorization_leads._OBJECT_NAME`) |
| Tenant | `tenant`, `org`, `account`, `workspace` or `team` in the path or a parameter |
| Admin | `admin`, `manage`, `internal`, `settings`, `config`, `roles`, `permissions`, `billing`, `invite`, `members` and similar |

Static assets never get cells.

**Actors.** `anonymous` plus every active registered identity. An identity
registered for another origin is skipped on this host.

**Baseline.** Each cell names whose request the actor's replay is compared
with, in this order:

1. a named identity the operation was observed with;
2. another registered identity;
3. anonymous.

An actor that is the only named observer of an operation is its owner, so it
gets no cell there.

**Cell shape.** Each cell is an ordinary coverage cell with these values:

| Field | Value |
|---|---|
| `test_type` | `authz` |
| `source` | `identity_matrix` |
| `specialist` | `auth_logic` |
| `identity` | the actor |
| `hypothesis_id` | the existing `operation-<id>` hypothesis |
| `capture_id` | the first capture, when there is one |
| `matrix_baseline_identity` | the baseline |
| `matrix_reasons` | why the operation is relevant |
| `priority_rank` | 0 for writes and object-id routes, 1 for tenant-only or admin-only routes |

### Cap and truncation

- There are at most `AGENT_IDENTITY_MATRIX_MAX_CELLS` matrix cells (default
  400), and never more than the ledger's `MAX_COVERAGE_CELLS`.
- The matrix is built last, so it never displaces other cells.
- Planned cells are ordered by rank, then surface, then anonymous first. Writes
  and object-id routes are kept first.
- Dropped cells are counted in `identity_matrix.truncation`, which records the
  number dropped, how many of those were writes or object-id routes, and a
  note.
- The note is added to the planner's engagement-brain text through
  `planner_line`, and to `coverage_progress()["identity_matrix"]`.
- The note clears when a later migration has room.

### Completion and route exhaustion

- **Completion.** Matrix cells are ordinary non-terminal cells, so
  `coverage_progress().ready_to_complete_coverage` and
  `scoped_assessment_summary` treat them as open until the model does one of
  these:
  - records `tested_clean` with live evidence. The existing rule applies: the
    evidence identity must equal the cell's identity.
  - records a finding.
  - records `skipped` with a reason. `record_surface_coverage` refuses a
    `skipped` matrix cell that has no reason
    (`identity_matrix.skip_reason_error`). An example reason: "route requires
    the admin role and no identity has it".
- **Route exhaustion.** `discovery_gate.refusal_for_claim` now refuses a
  "route space exhausted" claim while matrix cells are open on the claimed
  hosts. The refusal names up to three of them. This runs only after the
  discovery checks themselves pass.

### Blocked identities

If `check_test_identity` fails, the identity is marked `blocked` on the roster,
with the URL path (no query) and the status as the reason. Then:

- It gets no new cells.
- Its untouched open matrix cells (no lease, evidence, candidate or finding)
  close as `skipped`, with one `identity_blocked: ...` reason.
- The planner sees a single line: "Identity X is blocked ...".
- Work already in flight stays open.

A later successful check reopens those cells and backfills any operation added
in the meantime. A run cannot be held open by an account that cannot log in.

### Dispatch

The matrix cells use Prowl's existing claim paths and differential tools.

- **`claim_coverage_cell_leases`** (fireteam dispatch, attack mode). The cells
  belong to `auth_logic` and match the operation hypothesis. Rank 0 sorts
  them ahead of ordinary rank-2 authz cells.
- **Worker pool refill (`AGENT_WORKER_POOL`).** A refilled slot used to get no
  coverage lease. It now claims one open matrix cell for its specialist, with
  `allowed_sources={"identity_matrix"}`. That lease is also written to the
  live brain, so the post-wave release finds it. It is released if the slot
  does not start.
- **Stall recovery (j1).** Matrix cells are stage 1 (authorization). Within a
  stage, `priority_rank` now breaks ties after status and attempts. The mission
  line says which identity to replay as, against whose request, with
  `compare_requests`.
- **Lead packet and directive.** `lead_packet_for_cell` adds an
  `identity_matrix` plan for matrix cells only. Other packets are unchanged.
  `OperationDirective.to_prompt_block` renders the plan as numbered steps:
  1. Send the request as the baseline.
  2. Run `compare_requests` with `identity=<actor>` (for anonymous,
     `use_auth_session=false`) and the `coverage_cell_id`.
  3. If the actor gets the owner's data, run `diff_identity` on the two
     evidence ids, then `run_authorization_proof` or
     `submit_finding_candidate`.
  4. Close a clean deny as `tested_clean` with the actor's exchange.
  5. Close a cell that does not apply as `skipped` with a reason.

## Flags

| Flag | Default | Why |
|---|---|---|
| `AGENT_IDENTITY_MATRIX` | **on** | It is bounded by the cap below and is a no-op without a registered identity. Blocked identities cannot hold a run open, and every cell can close with evidence or a reasoned skip. All of this is tested. It is what makes A-vs-B-vs-anonymous testing automatic, which is the point of G3. Off: no matrix cells, no planner line, no extra exhaustion refusal. Existing matrix cells stay in the ledger |
| `AGENT_IDENTITY_MATRIX_MAX_CELLS` | 400 | The most matrix cells per run. Example: 40 relevant routes with 3 identities plus anonymous is about 160 cells |

## Files

| Kind | Files |
|---|---|
| New | `identity_matrix.py`, `backend/tests/test_k1_identity_matrix.py` |
| Shared | `tools.py` (`check_test_identity` login marking, `record_surface_coverage` skip-reason check, roster sync at the start of `fireteam_dispatch`, pool-refill matrix claim), `engagement_brain.py` (new field, planner line, `coverage_progress` key), `coverage_cells.py`, `config.py` |
| Also changed | `assessment_sessions.py` (`mark_login`, `sync_matrix`), `operation_directive.py`, `stall_recovery.py`, `discovery_gate.py` |

## Tests

`backend/tests/test_k1_identity_matrix.py` has 19 tests:

| Area | What is tested |
|---|---|
| Materialization | anonymous plus every identity on relevant routes; owner, static and plain routes excluded; idempotent; discovered-only routes |
| Actors | roster-only actors; other-origin identities; no secrets in the roster; flag off |
| Cap | matrix cap priority and truncation note (including in the planner prompt); ledger cap |
| Backfill | mid-run registration and new operations, through the real `ASMToolsManager` |
| Completion | completion gate; reasonless skip refused in the tool; route-exhaustion refusal per host |
| Blocked identities | blocked identity closes untouched cells once, gets no new cells and reopens on recovery; a failed `check_test_identity` marks blocked without leaking the query |
| Dispatch | claim priority, lead packet and directive plan; stall recovery mission; pool-refill claim filter; brain round trip |

The full backend and harness suite passes: 5546 passed, 51 skipped.

## Left out

- **Seeded replay.** The audit's sketch has each cell send the capture as Y
  and run `diff_identity` without the model. Here, the plan is handed to
  `auth_logic` and the model runs the tools. Prowl's `compare_requests` needs
  the request built from the capture, and the scoped executor's
  `run_authorization_proof` needs an operator-approved plan. Running replays
  with no model step would bypass those plans.
- **Escalation on identical private fields.** Nothing escalates automatically
  when two principals see identical private fields. That stays with
  `diff_identity` and the existing proof path.
- **`claim_next` priority.** It still ranks graph nodes by hypothesis
  priority. Matrix cells ride on the existing `operation-<id>` nodes.
- **Inconclusive cells.** Matrix cells that stay inconclusive after two
  attempts remain open, as every cell does today. Stall recovery stops
  picking them, and the run can end through the existing partial-closure
  path. They are not auto-skipped.
- **Role-based not-applicable.** A role-aware rule ("this route needs role R
  and no identity has R") is not inferred. The model records it as a reasoned
  skip.
- **UI.** There is no UI. The roster and counts are in `get_coverage`,
  `scoped_assessment_summary` and `record_surface_coverage` results
  (`coverage_progress().identity_matrix`).
