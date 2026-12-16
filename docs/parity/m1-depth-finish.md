# m1: Bug-finding depth, finished (G3, G4, G10)

This phase finishes the parts of the bug-finding depth audit that k1 and j1
left open:

- automatic replay of identity-matrix cells;
- role-mismatch detection on the matrix;
- multipart transport variants and the synthetic XML cell;
- per-host target fingerprint warnings;
- four external-surface methodology cards.

ARTEX was read for ideas only. Its `server/target_fingerprint.go` and
`docs/external-surface-methodology.md` were the sources. All code, planner
lines and card text here are Prowl's own.

## 1. Identity matrix: automatic replay (`identity_matrix_replay.py`)

**When it runs.** At the start of every `fireteam_dispatch`, right after the
k1 roster sync, `replay_open_cells` takes open matrix cells and replays them.
A cell is eligible when:

- its status is `untested`;
- it is not leased;
- it has no candidate;
- it has not been replayed before;
- its baseline request was recorded in this run.

**Finding the baseline.** The baseline is the newest `http_exchange` for the
cell's `operation_id` whose identity is the cell's
`matrix_baseline_identity`. Records reloaded from disk and verifier replays do
not count. A successful response is preferred. Cells with no recorded
baseline are left alone and tried again in a later wave.

**Building the request.** The request is the recorded one: the
`replay_vault` raw request if there is one, otherwise the stored exchange. Two
kinds of header are removed:

- credential headers;
- every header name any registered identity's session sets, because the
  baseline's own session headers were merged into the recording.

**Sending it.** The send uses the existing machinery:

- **Baseline is anonymous or an active registered identity:**
  `compare_requests` sends the request as the baseline and as the actor, with
  `coverage_cell_id` on the actor's exchange.
- **Baseline is a label no registered identity holds** (a capture label):
  only the actor's request goes through `_http_exchange`. It is compared with
  the recorded baseline exchange.

In both cases, `identity_diff.diff_identity` then compares the two exchanges
offline. Scope, method policy, the DELETE rule, the request ceiling and the
write ledger all apply, because everything goes through `_http_exchange`.

**Method rules (`write_refusal`).**

| Method | Rule |
|---|---|
| GET, HEAD, OPTIONS | Replayed |
| POST, PUT, PATCH | Replayed only when `AGENT_ALLOW_WRITES` is on **and** `write_ledger.allow_writes(manager)` allows it **and** `assert_method_allowed` passes |
| DELETE | Never replayed automatically. Nobody is prompted for approval |

Refused cells get `matrix_replay.status = "needs_model"` with the reason. They
stay **open**, not skipped, and the lead packet tells the specialist why.

**What is recorded.** Every replay writes a `matrix_replay` record on the
cell, with the evidence ids, statuses, deny signature, `body_equal` and
changed fields. The outcome then decides what happens to the cell:

| Outcome | What happens |
|---|---|
| `denied` | The actor got a 401/403, a login redirect or a recognized deny body, and the baseline succeeded. The cell closes `tested_clean`, with the actor's exchange as evidence. That exchange carries the actor's identity, so the k1 evidence rule holds |
| `private_fields_exposed` | Values under private-looking keys in the baseline's JSON (email, phone, address, owner/user id, token and similar) appear in the actor's 2xx response and were not in the request. A proof escalation is queued (`queue_signal_escalation`, strategy `authorization_differential`), and a **pending** `authorization` candidate is submitted with `independent_verify.submit_candidate`. The cell goes `in_focus` |
| `write_accepted`, `both_denied`, `needs_interpretation` | The result is recorded and the cell stays open for the model |
| `error` | Scope, policy or ceiling refusals. The result is recorded and the cell stays open |

The authorization validator confirms a candidate only with receipts from
`run_authorization_proof`, which needs an operator-approved plan. So
auto-replay produces evidence and candidates only. It never publishes, and it
never runs or bypasses a proof plan.

`plan_for_cell` adds an `auto_replay` block and a first step: "Already
replayed …, start from diff_identity". For a refused cell, the first step
says why it was not replayed instead. `identity_matrix.summary()` gains the
keys `replayed`, `needs_model` and `role_mismatch`.

**Bounds.**

- `AGENT_IDENTITY_MATRIX_REPLAY_PER_WAVE` cells per dispatch (default 8).
- `AGENT_IDENTITY_MATRIX_REPLAY_MAX` cells per run (default 60, counted on the
  manager).
- Each cell is replayed at most once.
- A wave stops when the request ceiling is about to be hit.

## 2. Identity matrix: role-mismatch detection

`identity_matrix.required_role(brain, operation)` returns a role the operation
needs that no active registered identity holds. There are two cases:

- **Unregistered baseline.** Every baseline identity of the operation's matrix
  cells is something other than an active registered identity (a capture
  label, a blocked account). The role is that identity's roster role, or
  else its label. The baselines recorded on the cells are used, not the
  operation's live identity list, because later replays, denied ones
  included, add to that list.
- **Admin route.** The route is admin-like, and no active identity has an
  admin-like role or name. The role is `admin`.

`apply_role_mismatch` closes an operation's matrix cells when all of these
hold:

- a role is required;
- **every** one of the operation's matrix cells has a replay deny signature;
- all those signatures are equal (status plus the normalized deny body);
- no cell has a candidate or finding.

The cells close as `skipped` with reason `no_identity_with_role:<role>`. One
planner note per operation goes to `identity_matrix.role_notes` and is shown
in `planner_line`. While a role is required, a deny does not close the cell
as `tested_clean`. It waits for the other actors.

**Reopening.** `materialize` runs on every coverage migration. It reopens
role-skipped cells, clears their replay so they are replayed again, and drops
the note, once `required_role` no longer returns that role. This happens, for
example, when an identity with the role registers.

## 3. Multipart transport variant and the synthetic XML cell (`transport_variant.py`)

**Multipart.**

- `multipart` is a fourth format. JSON, form and XML bodies are re-sent as
  `multipart/form-data`, with a fresh boundary and one text part per
  top-level field. Multipart bodies with only text parts convert back to
  JSON, form or XML.
- Bodies with a file part are not converted. Re-encoding an upload would
  change what is being tested.
- The reject page is found the same way as for the other formats: a
  multipart body with one unknown part.
- The same scope rules and the same 2xx-and-not-the-reject-page acceptance
  check apply.
- `transport_variant_probe` defaults to `xml,form,json,multipart`.

**The synthetic XML cell.** When an XML **POST** variant is accepted,
`seed_xml_document_cell` does three things:

- packages the variant as an execution-owned capture
  (`browser_traffic.package_exchange` plus the private capture store, the same
  as a Caido ingest);
- seeds the ordinary `body_xml:document` `xxe` cell through
  `seed_parameter_coverage_cells`;
- tags the cell `synthetic_source = "transport_variant"`.

`scoped_xml_entity_assigned` leases and tests that cell with every one of its
own gates: the scoped origin, approved replay of the path, the technique list
and the OOB setting. Without a scoped origin for the URL, no cell is created
and the result says why.

## 4. Target fingerprint and vhost warnings (`target_fingerprint.py`)

Every `_http_exchange` response is checked by `observe`. The state is kept on
the manager. Warnings are copied to a new brain field, `target_fingerprint`,
only when they change.

**What is recognized** (`page_kind`):

- a default web-server or ingress page;
- a CDN or WAF block or challenge page (by body, or by edge `Server` header on
  a short 403/406);
- a parked or for-sale domain;
- a redirect to another host;
- a canonical link to another host. This one is a note and does not hold
  claims;
- a catch-all error page. This means the same normalized error body on 6 or
  more distinct paths, while nothing on the host has succeeded.

**Warning once per host.** The first time a host shows one of these shapes,
and only if it has not already reached the real app, one warning is created
with evidence ids. The planner view shows one "Target check" line per open
warning, at most 3. The line names the shapes, their evidence and a
suggestion. Suggestions name only hosts in the assessment scope:

- **Off-host redirect, target in scope:** test that host, or use it as the
  `Host` header.
- **Off-host redirect, target out of scope:** "do not follow".
- **Otherwise:** retry with a `Host` header naming an in-scope host.
  Wildcard entries and bare IP addresses from the scope are never suggested.

**Resolution.** The warning resolves on the first exchange that looks like
the real application. That means a 2xx or 3xx, or a 401 or 405, that matches
none of the shapes above and differs from the catch-all page. The line then
disappears.

**Route exhaustion.** `discovery_gate.refusal_for_claim` refuses a "route
space exhausted" claim while a claimed host has an open blocking warning. This
check runs after the discovery checks and the k1 matrix check pass.

No request is sent, and no host is added. Hosts that have already reached the
app never warn, so later WAF throttling is not "a different app".

## 5. External-surface methodology cards (`methodology_catalog.py`)

The new cards cover only what Prowl did not already have. Existing coverage
was checked first:

- `field_discipline` has one-line rules on diffing 404s, reading leaks and
  dashboards;
- the Grafana cards cover default credentials and a CVE;
- `http_protocol_review` covers desync.

Each new card is a `Methodology` in Prowl's catalog format, written for Prowl:

| id | Trigger | Priority |
|---|---|---|
| `error_layer_attribution` | pages and APIs mapped | low |
| `redirect_internal_host_leak` | an internal host name or private IP seen in the map or JS, or a login or SSO flow | medium when an internal host is seen, else low |
| `handler_file_existence_oracle` | file-like parameters or script-extension or raw-file handlers | medium |
| `monitoring_console_unauth_config` | Grafana, Kibana, Prometheus, Jaeger, Zabbix and similar | high (`coverage` specialist, so it does not block completion) |

The first card covers both 404-class layer attribution and error pages that
reflect rewritten paths. The third card stays inside the served directory;
traversal remains `file_path_traversal`. The fourth card stops at metadata:
names only, no reads, no writes.

## Flags

| Flag | Default | Why |
|---|---|---|
| `AGENT_IDENTITY_MATRIX_AUTO_REPLAY` | **on** | Bounded per wave and per run. Reads only, unless writes are explicitly allowed. DELETE is never replayed. It only records evidence and pending candidates. All of this is tested |
| `AGENT_IDENTITY_MATRIX_REPLAY_MAX` | 60 | Cells replayed per run |
| `AGENT_IDENTITY_MATRIX_REPLAY_PER_WAVE` | 8 | Cells replayed per fireteam dispatch |
| `AGENT_IDENTITY_MATRIX_ROLE_SKIP` | **on** | It acts only on recorded, identical denies from every actor. It skips with a stated reason, and it reopens when a matching identity registers |
| `AGENT_TARGET_FINGERPRINT` | **on** | Passive. It sends nothing. One line per host, and it only holds exhaustion claims |

None of these is in `ARTEX_PROFILE_FLAGS`. They default on by themselves.
`AGENT_ALLOW_WRITES` is unchanged and still off.

## Files

| Kind | Files |
|---|---|
| New | `identity_matrix_replay.py`, `target_fingerprint.py`; tests `test_m1_identity_matrix_replay.py` (9), `test_m1_transport_multipart.py` (6), `test_m1_target_fingerprint.py` (17), `test_m1_external_surface_cards.py` (4) |
| Shared | `tools.py` (auto-replay call at the start of `fireteam_dispatch`, fingerprint hook in `_http_exchange`, `transport_variant_probe` default formats), `engagement_brain.py` (`target_fingerprint` field, planner lines, empty-brain check), `config.py`, `prompts.py` (tool line) |
| Also changed | `identity_matrix.py`, `transport_variant.py`, `discovery_gate.py`, `methodology_catalog.py`, `backend/tests/test_penetration_task_graph.py` |

The change to `test_penetration_task_graph.py` is one test. It now picks a
specialist with a single card, because the new coverage cards can give the
first ready specialist a second card.

## Left out

- **Writes.** Auto-replay of writes needs `AGENT_ALLOW_WRITES`. Even then, a
  2xx write is recorded as `write_accepted` for the model to prove with a
  read-back. Nothing infers write impact automatically.
- **Role mismatch from manual tests.** Role-mismatch skipping uses the replay
  deny signatures only. Denies the model records by hand through
  `compare_requests` do not feed it.
- **Multipart files.** Multipart file parts are never synthesized or
  converted.
- **Other XML methods.** The XML cell is created for POST only. That is the
  only method the leased XML lane accepts.
- **Fingerprint inputs.** The fingerprint watches the agent's own
  `_http_exchange` traffic only. Browser, crawler and sandbox traffic are not
  fed in. It never sends its own probe requests. ARTEX can optionally send
  extra fingerprint probes.
- **API-only root.** No API-only-root rule ("the root returns JSON, so the app
  may be on another host"). It would warn on every API target.
- **Non-HTTP lessons.** ARTEX sections 6 to 10 that are not HTTP-application
  lessons (database greetings, SSH algorithm dating, scanner hygiene,
  verdict vocabulary) are not carded. Several are already in `field_discipline`.
