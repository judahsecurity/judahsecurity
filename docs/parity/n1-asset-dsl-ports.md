# Parity phase N1: asset query language, approved-target pins, upstream ports

Rows: P53 (asset query DSL), T60 (approved-target pins), E65 (rerun blocked
work). Upstream fixes ported: ARTEX #1470 (identity diff decodes raw deflate)
and #1376 (weak hashes). ARTEX was read for behavior only. None of its code or
text is used.

## P53: asset query language (done)

`backend/app/services/asset_dsl.py` has a tokenizer, a recursive-descent
parser and a compiler. The compiler turns the parse tree into SQLAlchemy
expressions.

- **No SQL text from users.** The parser never evaluates anything. Every value
  becomes a bound parameter. `LIKE` wildcards in values (`%`, `_`, `\`) are
  escaped.
- **Allow-listed fields.** Field names come only from the `FIELDS` table,
  plus aliases. They cannot name another column, so `organization_id`,
  `metadata` and `id` are refused.

### Syntax

- **Comparisons.** `field OP value`. A value is a bare word or a quoted string
  (`"…"` or `'…'`). Quoted strings accept the escapes `\" \' \\ \n \t`.
- **Bare values.** A value with no field searches name, value, IP address and
  page title.
- **Combining terms.** `&&`/`AND` and `||`/`OR` join terms, and AND binds
  tighter. Two terms next to each other are joined by AND. Parentheses group
  terms.

### Operators

| Operator | Meaning |
|---|---|
| `=` | Contains, case-insensitive. |
| `==` | Equals, case-insensitive. |
| `!=` | On text, list and related fields: the opposite of `=` (does not contain, and an empty field matches). On numbers: not equal. |
| `>` `>=` `<` `<=` | Numeric fields only. |

### Fields

| Kind | Fields |
|---|---|
| Text | `host` (value or name), `domain`, `value`, `name`, `root_domain`, `url` (live URL), `title`, `os`, `country`, `asn`, `isp`, `hosting`, `source`, `criticality` |
| Numeric | `status_code`, `risk`, `ars`, `acs` |
| Enum | `type`, `status` |
| Boolean | `live`, `in_scope`, `owned`, `public`, `login` |
| Related (`EXISTS` subqueries tied to the asset) | `port` and `service` (open ports only), `technology`/`tech`, `tag` (the `tags` JSON list or the org's labels), `ip` (primary address or any entry of the `ip_addresses` JSON list) |

JSON lists are matched as JSON text, which works on both PostgreSQL `json`
and SQLite. `==` matches a whole element: it searches for the quoted element.

### Limits and errors

- **Limits.** At most 1000 characters, 12 levels of parentheses, 24 terms,
  and 255 characters per value. Numbers must fit in an int32.
- **Errors.** `DSLError` carries a message and a 0-based position.

### Tenancy

The DSL never chooses the organization. The route keeps its own tenant filter
and adds the compiled expression to it with AND. An `||` at the top level
therefore cannot reach another organization's rows. This is tested.

### API

- **`GET /assets/?dsl=…`.** The query is ANDed with every existing filter and
  applied to the count query as well. An invalid query returns 400 with
  `detail = {"error": "invalid_dsl", "message", "position"}`.
- **`GET /asset-inventory/export?dsl=…`.** Export accepts the same filter.
- **Saved views.** A saved view may hold `filters.dsl`. It is validated on
  create and update (422 when invalid).

### Frontend

`components/assets/AssetDslInput.tsx` sits on the Live Assets page:

- the query box runs on Enter or with the button;
- a help panel lists the operators, the fields and clickable examples;
- an error shows the message and a caret under the bad position.

The query is stored in saved views (`AssetViewFilters.dsl`) and used by the
toolbar export.

### Tests

`backend/tests/test_asset_dsl.py`, 64 tests:

- tokenizer, precedence and aliases;
- 17 error cases, each with its exact position;
- the length, depth, term, value and number limits;
- injection payloads, which compile to bound parameters only;
- LIKE escaping and refused column names;
- 27 queries run against SQLite rows (ports, technologies, labels, JSON
  lists, enums, booleans, negation with NULLs);
- tenant scoping under OR;
- the route: ANDed with the existing filters, scoped to the organization, 400
  with a position;
- saved-view validation.

### Left out

- **Technology pivot view.** The "By technology" view does not apply the DSL,
  because it uses its own endpoint.
- **Client-side has-ports filters.** The `has_open_ports` and
  `has_risky_ports` filters still run after pagination, as before.
- **No full-text index.** Contains-matching uses `ILIKE`, so a very large
  inventory scans.

## T60: approved-target pins (done)

An approved `request_network_access` request adds a host to one session's
scope, pinned to the addresses it resolved to. An operator can now list those
grants and revoke one while the run is going.

### API

The routes are in the new router `backend/app/api/routes/agent_scope_pins.py`.

- **`GET /agent/scope-pins` (viewer).** Lists approved requests for the
  organization. `session_id` narrows the list to one session (session org
  checked). `include_revoked=true` adds revoked requests.
- **`POST /agent/scope-pins/{id}/revoke` (analyst, the role that approves).**
  Takes `{note}`.
  - Revocation changes the row from `approved` to `revoked` in one
    conditional UPDATE, so a second revoke returns 409. A pending or denied
    request also returns 409.
  - Another organization's row returns 404.
  - Audit events are `agent.scope.revoked` and `agent.scope.revoke_refused`.
  - The response includes `processes_notified`.
- **Columns.** New columns on `agent_scope_requests`: `revoked_by`,
  `revoked_at`, `revoke_note` (`ALTER TABLE … ADD COLUMN IF NOT EXISTS` in
  `main.py`). The existing `GET /agent/scope-requests` shows `revoked` rows.

### How it takes effect

This logic is in `scope_requests.py`, under the revocation section.

1. **The DNS pin is dropped.** The traffic shaping policy loads only approved
   rows. On revoke, the process clears its policy cache (`invalidate`).
2. **The host leaves the session's scope.** `request_network_access` now
   records which request put the host into the tool manager's scope
   (`note_grant`). `assessment_scope.allowed_hosts` calls `prune_revoked`
   before each scope decision, and it drops every host whose request is
   revoked. This affects `assert_url_in_scope`, the transport's live scope
   check and `request_network_access` itself. Hosts the operator put in scope
   (seed target, identities) are not affected.
3. **Other processes are told.**
   - **Coordination layer.** The revoke broadcasts `scope.pin_revoked` on the
     G1 coordination layer. The handler is registered in `scope_requests` and
     imported by `coordination._ensure_handlers`. The process running the
     session marks the request revoked and clears its policy cache.
   - **Fallback without the layer.** If Redis is down or the message is
     missed, a policy loaded after the grant that no longer pins the host also
     counts as revoked. This reads only the in-process policy cache, never the
     database. Such a process applies the revocation within the policy cache
     lifetime (5 s) of its next policy load.
4. **Asking again starts over.** A later `request_network_access` for the
   host files a new pending request. A revoked approval is never reused.

### Flags and UI

- **No flag.** This is an operator action. Nothing changes until someone
  revokes a grant.
- **UI.** The run control panel's Network tab (`ScopeRequestsTab`) has a
  toggle between "This session" and "All sessions (approved)".
  - Approved rows have a Revoke button. It opens a confirmation with an
    optional audited note.
  - Revoked rows show who revoked them, when, and the note.

### Tests

`backend/tests/test_scope_pin_revocation.py`, 9 tests:

- listing per session and per organization;
- cross-org rows are invisible and return 404;
- the revoke is audited, drops the pin from the policy, and works only once;
- a pending request cannot be revoked;
- the analyst role is required;
- **next-call effect**: `assert_url_in_scope` refuses the host right after the
  revoke, the operator's scope stays, and asking again files a new request
  that can be approved;
- the remote coordination handler;
- the fresh-policy fallback, including a stale policy that must not revoke;
- the broadcast payload.

## Upstream #1470: identity diff decodes compressed bodies (ported)

Prowl's `identity_diff` compared stored response bodies byte for byte. A
gzip or deflate body never compared equal to the same body stored decoded,
and raw deflate was not handled at all.

- **Shared decoder.** The decoder in `finding_evidence` is now public as
  `decode_stored_body(body, headers, max_bytes)`, which returns
  `(text, note, complete)`.
  - It handles gzip and deflate, both zlib-wrapped and raw, and gzip magic
    bytes.
  - It reads bodies stored as base64 or as latin-1 text.
  - Output is capped. `complete` is False when the output was cut at the cap.
  - `decoded_response_body` uses it, with unchanged results.
- **Identity diff uses it.** The cap is 2 MiB per side.
  - A body cut at the cap, or a binary body, yields no `body_equal` and gets
    a limitation instead.
  - `decoded_encodings` reports what was inflated.
- **Tests.** `backend/tests/test_identity_diff_encoding.py`:
  - gzip against plain;
  - zlib deflate against raw deflate (stored base64);
  - a raw deflate difference, with the changed field;
  - a gzip header on a body stored decoded;
  - the decompression-bomb cap;
  - binary bodies;
  - finding evidence still decodes the same way.

## Upstream #1376: weak hashes (ported)

Every `hashlib.md5` / `hashlib.sha1` call in `backend/` and `harness/` now
passes `usedforsecurity=False`, in 17 calls across 16 files. Each call is a
cache key, a short id, a hashing trick for an embedding, the RFC 6455 accept
key, a signing hook's Content-MD5 input, or an upstream-published index
checksum. None of them is a security property.

`backend/tests/test_weak_hash_lint.py` walks the AST and fails on any new
call without `usedforsecurity=False`. It catches:

- `hashlib.md5()` and `hashlib.sha1()`;
- `hashlib.new("md5"|"sha1")`;
- `import hashlib as h`;
- `from hashlib import md5`.

**Pending:** `backend/app/services/agent/digest_compaction.py:180` still has
a bare `sha1`. Another phase owns that file right now, so it is on the test's
`PENDING` list. Remove the entry once the keyword is added there.

## E65: rerun blocked work (done for scheduled-assessment work items)

### Where Prowl has blocked work

Prowl has two places with blocked work:

- **Live run intents.** These are the hunt engine's intents and the
  fireteam's members. They live in the memory of the running orchestrator, and
  no API or read model exposes them. Rerunning one mid-run would need changes
  to `fireteam_service` and the orchestrator, so per instructions this was
  **skipped**.
- **Durable scheduled-assessment work items** (`AgentAutonomyWork`). They
  stop as `blocked` with a `stop_reason`, for example: budget exhausted, agent
  error or operator input needed, a lease that expired mid-turn, or no durable
  snapshot. Until now, nothing could restart them. E65 is built here.

### API

`durable_hunt.rerun_blocked(db, row, acknowledge_reconciliation=False,
extra_turns=1)` puts a blocked item back in the queue.

- **What it keeps.** The item keeps its session, prompt and revision history.
- **Fresh allowance.** The item gets `extra_turns` more turns (at most 4). Its
  spend limit becomes the amount already spent plus the schedule's per-item
  price. Its time window becomes the time already elapsed plus the schedule's
  window (at most 7200 s). It is then claimed by the next worker, which
  checks authorization and RoE again, like any queued item.
- **What it clears.** `stop_reason`, the lease, `finished_at` and
  `notification_sent`.
- **Refusals.**
  - The item is not blocked.
  - Another item for the same schedule and target is queued or running.
  - The schedule no longer authorizes the item (`_authorized`).
  - The block needs ledger reconciliation (lease expired mid-turn, unknown
    spend, missing snapshot) and `acknowledge_reconciliation` was not given.
- **Race safety.** A conditional UPDATE (`status == 'blocked'`) means two
  operators cannot both rerun the same item.

### Routes and UI

- **Routes** (analyst, org-checked):
  - `POST /scan-schedules/{id}/autonomy-work/{work_id}/rerun`;
  - `POST /scan-schedules/{id}/autonomy-work/rerun-blocked`, which reruns
    every blocked item of the schedule and reports the skipped ones with
    reasons.
  - Both take `{acknowledge_reconciliation, extra_turns}`.
  - Audit events are `agent.autonomy.rerun`, `agent.autonomy.rerun_refused`
    and `agent.autonomy.rerun_blocked`.
- **UI.** The Schedules page's autonomy dialog has a Rerun button on a blocked
  item and a "Rerun all blocked" button.
  - When reconciliation is needed, the page asks the operator to confirm they
    checked the ledger first.

### Tests

`backend/tests/test_autonomy_rerun.py`, 8 tests:

- the fresh allowance, after which the item can be claimed;
- the extra-turns cap;
- only blocked work can be rerun;
- reconciliation needs the acknowledgement;
- refused while the same target is active, or when the schedule no longer
  authorizes it;
- the route and its audit;
- tenant scoping;
- batch rerun, including skipping reconciliation blocks.

## Flags

None added. P53 and E65 are operator-facing additions, and T60 acts only on
an explicit revoke. The weak-hash and decoder changes are bug fixes with no
behavior change for callers.

## Files touched

- **New:**
  - `backend/app/services/asset_dsl.py`;
  - `backend/app/api/routes/agent_scope_pins.py`;
  - `frontend/src/components/assets/AssetDslInput.tsx`;
  - five test files.
- **Changed (backend):**
  - `assets.py` (the `dsl` parameter);
  - `asset_inventory.py` (export `dsl`, saved-view validation);
  - `scan_schedules.py` (rerun routes, and two unused-name lint fixes);
  - `durable_hunt.py`;
  - `scope_requests.py`;
  - `assessment_scope.py` (`prune_revoked` hook);
  - `tools.py` (one line: `note_grant`);
  - `coordination.py` (handler module list);
  - `models/agent_traffic_shaping.py` (three columns);
  - `main.py` (router and ALTER statements);
  - `finding_evidence.py`;
  - `identity_diff.py`;
  - the 16 hash call sites.
- **Changed (frontend):**
  - `api.ts`;
  - `AssetInventoryToolbar.tsx`;
  - `assets/page.tsx`;
  - `NetworkControlTabs.tsx`;
  - `schedules/page.tsx`.
