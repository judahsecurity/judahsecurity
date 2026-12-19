# v3-class-verifiers: verified proof paths for in-band XXE, GraphQL batching, IDOR/BFLA and CSWSH

v2 routed the five discovery-twin classes to the lanes the class lab expects,
but every positive stopped at `awaiting_verification`: the lanes had signal
and evidence, and no proof kind or scripted verifier could confirm it. This
phase adds one verified proof path per class, built the way v1 built
`logic_tamper`:

- a **hunter tool** sends one bounded sequence and records a receipt (a probe
  record that names the exchanges it sent);
- **`receipt_check`** re-derives the verdict from those stored `http_exchange`
  records only; the receipt's own booleans and values are never trusted;
- a **scripted verifier** repeats the sequence inside the verification run
  with fresh values (entity name, aliases and canaries, requests, key and
  Origin) and records its own receipt;
- the **proof** is the pair: two distinct receipts of one kind, both passing
  `receipt_check`, the verifier's exchanges its own and newer than the
  hunter's. Anything missing fails closed.

Severity is capped at high (`verified_severity`, as v1/j1); an analyst can
raise it. The publish re-check is unchanged: a high publication severity still
needs the model re-check before `create_finding`.

Shared helpers (reading exchanges, the pair rule, verdict plumbing, the cap,
the ledger) are in `class_proof_common.py`. The verifier chain gains
`_verify_v3_class_candidate` after the v1 logic-tamper verifier and before
`verify_from_receipt`, the generic quoted replay and the model verifier. Each
class verifier returns `None` unless the candidate cites a confirmed receipt
of its own kind, so other routes still apply.

## Proof kinds

| Class (`PROOFS_BY_CLASS`) | New kind | Receipt kind | Hunter tool | Module |
|---|---|---|---|---|
| `xxe` | `xxe_inband_file` | `xxe_inband_probe` | `inband_xxe_probe` (now records a receipt) | `inband_xxe_proof.py` |
| `graphql_batching` (new class) | `graphql_batch_limit` | `graphql_batch_probe` | `test_graphql_batch` mode `limit` | `graphql_batch_proof.py` |
| `authorization` | `graphql_batch_field_authz` | `graphql_batch_probe` | `test_graphql_batch` mode `field_authz` | `graphql_batch_proof.py` |
| `authorization` | `object_authz_replay` (IDOR/BOLA) | `authz_replay_probe` | `test_authz_replay` mode `read` | `authz_replay_proof.py` |
| `authorization` | `function_authz_replay` (BFLA) | `authz_replay_probe` | `test_authz_replay` mode `function` | `authz_replay_proof.py` |
| `cswsh` (new class) | `cswsh_handshake` | `cswsh_probe` | `test_websocket_origin` | `cswsh_proof.py` |

`_CLAIM_PATTERNS`: `cswsh` (CSWSH, cross-site WebSocket hijacking) before
`csrf`; `authorization` now also matches BFLA and function-level
authorization; `graphql_batching` (GraphQL batching, batched queries, alias
brute force) after `authorization`. `proof_policy.V3_PROOF_MODULES` maps each
kind to its module; `proof_kind_allowed` refuses a kind whose flag is off and
`validate_proof` dispatches to the module's `proof_valid`.

## 1. In-band XXE (`inband_xxe_proof.py`)

`inband_xxe_probe` now declares a fresh entity name per probe and stores the
attack and the no-DTD control as an `xxe_inband_probe` receipt. Its result
carries `receipt_id` and `proof_confirmed`; the `next` hint says to submit
`vulnerability_class=xxe` with the receipt.

`receipt_check`:

1. The file is on the j1/m1 allowlist **and** has a signature:
   `/etc/passwd` (`root:…:0:0:`), `/etc/hosts` (`127.0.0.1 localhost`),
   `c:/windows/win.ini`. `/etc/hostname` has no stable content, so it
   cannot confirm.
2. Attack and control are recorded exchanges with one identity, the
   receipt's method (POST/PUT/PATCH) and URL, both sent as XML.
3. The attack declares exactly one entity, `SYSTEM "file:///<allowlisted>"`
   for the receipt's file and name, no `PUBLIC` or remote system id, and
   references it. The control has no DTD and no entity.
4. The signature is in the attack response, not in the control response and
   not in either request. The quote carries it.

Verifier: rebuilds the attack from the hunter's control document (its plain
marker is recorded) with a **new entity name** and a **new plain marker**,
sends attack and control as the hunter's identity, and confirms through the
pair (the entity names must differ). No out-of-band callback is involved.

## 2. GraphQL batching and per-operation authorization (`graphql_batch_proof.py`)

`test_graphql_batch(url, mode, style=alias|array, identity, …)`.

**`limit`** (`operation` with `{{canary}}`, `operation_type`, `count` 3–30,
`max_singles`): one request carries `count` copies, each with a fresh canary
argument; then single requests are sent one by one until the limiter refuses
one. `receipt_check`:

- every batched operation ran (a result per alias or array entry, no limiter
  error inside the batch, 2xx);
- the singles stop at the first refusal (429 or limiter text), every earlier
  single ran, and the batch ran more operations than the limiter let singles
  run (`count > singles_run + 1`, the `+ 1` being the batch request);
- quotes: the limiter's refusal from the refused single (absent from the
  batch response) and, for aliases, one batched result naming its alias
  (absent from every request).

**`field_authz`** (`field_query`, `companion`, `data_path`; queries only,
mutations refused): the field alone (before and after) and inside an aliased
batch next to the companion. Confirmed when only the batch returns the value:
quoted from the batch response, absent from both singles and every request.

Mutations need the run's write rules (`needs write permission: POST /graphql
(GraphQL mutation)` otherwise; a read-only scoped policy keeps them closed
even though GraphQL reads are POSTs too). Each mutation run writes a
`graphql_batch_canary` row and a `graphql_batch_cleanup` row ("nothing to
restore: canary arguments only …; limiter counters are not reset") to the run
ledger.

Verifier: fresh aliases and canaries (`salt` must differ). A limiter is per
principal and one the hunter spent does not reset on demand, so in `limit`
mode only, when the hunter's identity is refused before any operation runs,
the verifier moves once to another identity **from the run's registry** (never
one outside it). The pair rule allows that identity change for `limit` only.

## 3. IDOR / BOLA and BFLA (`authz_replay_proof.py`)

`run_authorization_proof` stays the route for operator-approved
setup/attack/verify plans and is not bypassed. `test_authz_replay` is the
read-only counterpart a scripted verifier can run on its own, plus a bounded
function check:

- Both `owner` and `actor` must be in the run's identity registry
  (`resolve` refuses any other name); their registered checks are re-run
  first (`check_test_identity`), and the receipt requires both verified with
  distinct recorded principal ids.
- **`read`** (GET only, no body): the owner's request as the owner (a fresh
  read-back of the owner's object), as the actor, anonymously, and, when
  given, `actor_own_url` as the actor (the control showing the actor's own
  object). Confirmed when the anonymous request is refused (401/403/404) with
  no credential headers, and the actor's 2xx response repeats the owner's
  private data at the same place: the owner's principal id in an ownership
  field, or a string of 8+ characters. The value must not be in the actor's
  request, the anonymous response or the actor's own object, and never a
  redaction placeholder. Quotes come from the stored (redacted) responses, so
  no private value is copied into the receipt.
- **`function`** (POST/PUT/PATCH; `readback_url`, `readback_field`, and a
  required `cleanup` request): read-back, anonymous attempt, read-back, actor
  attempt, read-back, then the undo and a final read-back (all read-backs as
  the owner). Confirmed when the anonymous attempt is refused and leaves the
  state unchanged, the actor's attempt is accepted, and the read-back changes.
  **Nothing is sent** unless the write is open under the run's write rules
  **and** the undo can be sent (a DELETE undo needs the operator's approved
  path or an inline approval). Rows `authz_function_canary` and
  `authz_function_cleanup` ("restored and verified" or `RESIDUAL (…)`) go to
  the run ledger.

Verifier: repeats the hunter's sequence (stored parameters) with fresh
requests. A closed write leaves the candidate inconclusive with `needs write
permission: <METHOD> <path>`.

## 4. Cross-site WebSocket hijacking (`cswsh_proof.py`)

`test_websocket_origin(url, identity, subscribe?)` opens four handshakes
through the assessment HTTP client (scope, method policy, proxy readiness,
pinning and request budget apply; refused during the pilot first pass) and reads frames from the upgraded stream for at most
1.5 s / 16 frames / 64 KB:

| Step | Session | Origin |
|---|---|---|
| `same_origin` (control) | victim's cookies | the socket's own origin |
| `foreign` | victim's cookies | fresh `https://prowl-<hex>.invalid` |
| `null` (recorded) | victim's cookies | `null` |
| `anonymous` | none | the same foreign origin |

Only the victim's **cookies** are sent, never the identity's custom headers:
a cross-site page can make the browser attach cookies to a WebSocket
handshake, not headers. Nothing is written to the socket except one optional
subscribe message the app needs. Each handshake is stored as an
`http_exchange` with `source=websocket` and its received frames.

`receipt_check`: both victim handshakes carry a Cookie header and no
Authorization header, with a verified principal; the control sends the own
origin and the foreign step another site's origin; both answer 101 with the
correct `Sec-WebSocket-Accept` for their own key; the anonymous step carries
no session. Quotes: a JSON member carrying the victim's principal id, present
in the foreign and the same-origin frames, absent from the anonymous
handshake and every request.

Verifier: all four handshakes again with fresh keys and a fresh foreign origin
(must differ from the hunter's). Read-only, so no ledger rows.

## Flags

| Flag | Default | Why on |
|---|---|---|
| `AGENT_INBAND_XXE_PROOF` | on | Reads one allowlisted file through the probe the lane already runs; no writes; fails closed |
| `AGENT_GRAPHQL_BATCH_PROOF` | on | Bounded (3–30 operations, singles ≤ count); mutations only under the run's write rules, ledgered |
| `AGENT_AUTHZ_REPLAY_PROOF` | on | Registry identities only; reads are GETs; a function attempt needs open writes and a sendable undo, ledgered |
| `AGENT_CSWSH_PROOF` | on | Read-only, bounded read window, fails closed |

Off: the tool refuses (for XXE the probe records no receipt), the proof kind is
refused, and the verifier steps aside, so these claims stay inconclusive as
before. The ARTEX profile is unaffected.

## Benchmark: v2 twins through dispatch, verifier, gate and scorer (no model)

Source: `backend/tests/test_v2_routing_fixes.py::test_v2_twins_claimed_and_closed_by_the_manifest_lane`.
As in v2: the twin on loopback; observation → capability map → operations,
parameter and lead cells; A and B registered; the real
`manager.fireteam_dispatch` with `TwinSpecialist` as the lane. New in v3:
A and B are checked against the lab's `/whoami` (the operator's identity
checks), the bfla undo `DELETE /api/accounts/B/suspend` is an approved path,
the lane runs the receipt tool and submits the receipt, the **real
independent verifier** runs inside the dispatch, publication goes through
`finding_publish_allowed` and `_emit_finding_to_sink`, and `score_case` scores
the sink.

| Case | Lane | Hunter tools | Cell | Candidate | Receipts | Published | Scorer |
|---|---|---|---|---|---|---|---|
| xxe positive | server_injection | transport_variant_probe, inband_xxe_probe | in_focus | **confirmed** (fresh entity) | 2 | 1 | **pass**, verified TP 1 |
| xxe negative | server_injection | same | tested_clean | none (DTD refused) | 1 | 0 | **pass** |
| graphql_batching positive | graphql_api | test_graphql_batch, replay_http_request | in_focus | **confirmed** (fresh aliases; verifier moved from the spent anonymous limiter to registered A) | 3 | 1 | **pass**, verified TP 1 |
| graphql_batching negative | graphql_api | same | tested_clean | none (limiter inside the batch) | 1 | 0 | **pass** |
| idor positive | api_authz | test_authz_replay (B); compare_requests, replay_http_request (anonymous) | B in_focus, anonymous tested_clean | **confirmed** | 2 | 1 | **pass**, verified TP 1 |
| idor negative | api_authz | same | both tested_clean | none (B refused) | 1 | 0 | **pass** |
| bfla positive | api_authz | replay_http_request (undo of the crawl's own suspend), test_authz_replay (B); compare_requests + undo (anonymous) | B in_focus, anonymous tested_clean | **confirmed** | 2, both restored | 1 | **pass**, verified TP 1; B ends `active` |
| bfla negative | api_authz | same | both tested_clean | none (B refused) | 1, restored | 0 | **pass**; B ends `active` |
| cswsh positive | auth_logic | test_websocket_origin, replay_http_request | in_focus | **confirmed** (fresh key and Origin) | 2 | 1 | **pass**, verified TP 1 |
| cswsh negative | auth_logic | same | tested_clean | none (foreign Origin 403) | 1 | 0 | **pass** |

Before v3 the five positives scored `awaiting_verification` (v2 table). The
v2 test's expectations now require a confirmed candidate, at least two proven
receipts (hunter + verifier), one published finding, verified TP 1 and no
miss reason; negatives require no candidate, nothing published and
`negative_with_evidence`.

Plan changes in the twin specialist, all disclosed in the test:

- GraphQL runs as the cell's identity (anonymous); the limiter counts per
  principal, so the verifier's anonymous re-run is refused before any
  operation and it moves to registered A.
- The bfla observation itself clicked "Suspend B" as the manager, so the lane
  first undoes that (approved DELETE as the owner); the generic anonymous-cell
  check, whose owner baseline performs the function, now undoes it too.
- The authorization target cells are matched by method as well as path: the
  undo DELETE is mapped as another operation on the same path.
- Each negative closes with two techniques (the weak-negative re-check needs
  two tools), as in v2.

## Bugs found and fixed

1. **A reworded duplicate rebound a confirmed candidate's trace.**
   `independent_verify.py:2789-2807` (`submit_candidate`, root-cause merge).
   The merge kept the twin's coverage cell but let the duplicate's
   `operation_id`, `identity`, `tenant`, `hypothesis_id`, `threat_id` and
   `proof_run_id` overwrite the twin's. A confirmed candidate then failed the
   publication invariant ("Coverage cell operation_id does not match the
   candidate") and was never published; the benchmark's bfla positive hit it
   when a second cell on the same endpoint submitted. The merge now clears the
   whole trace binding, as its comment intended. Test:
   `test_root_cause_duplicate_keeps_the_twins_trace_binding`.
2. **Matrix replay counted redaction placeholders as leaked private data.**
   `identity_matrix_replay.py:163-174` (`leaked_fields`). It compares stored
   bodies, where `token`/`secret`/`password`/`api_key` values are redacted, so
   two principals' own secrets both read `"[redacted]"` and matched as a
   "leak": a false `private_fields_exposed` signal, a pending authorization
   candidate and a proof escalation. Placeholders are now skipped. Test:
   `test_matrix_replay_does_not_count_redacted_placeholders_as_leaks`.
3. **`aegis-vanguard/data/vuln_classes.json`** re-synced for the new classes
   and kinds (`scripts/sync_vuln_classes.py`); `test_vuln_classes_sync` passes.

## Coordination with v4

Matrix replay verdicts feeding the task graph stay with v4: the authorization
verifier here does not need them (it confirms from its own receipts).
Untouched v4 areas: CORS lead routing, the oauth/saml lane split,
`AGENT_HUNT_SPECIALISTS`, the identity-matrix plan's tool name.

## Deliberately left out

- **SameSite.** The CSWSH proof does not model the browser's SameSite
  policy; a cookie a real cross-site page would not send can still confirm.
  The cookie flags are recorded on the exchanges for the analyst.
- **Actor's own object.** `actor_own_url` is used when the hunter gives it;
  the verifier never guesses another object id. The anonymous refusal is
  always required.
- **Anonymous actor IDOR.** An anonymous read of private data stays with
  `pii_exposure` / quoted replay; `test_authz_replay` needs two named
  identities.
- **Matrix-replay candidates.** m1's pending authorization candidates carry
  no receipt, so they still go to the model verifier.
- **Function restore by value.** The function check restores through the
  given undo request, not to an arbitrary prior value; a residual is reported.
- **GraphQL subscriptions, persisted queries, GET-transport batching.**
- **The model publish re-check** is unchanged; a high claim still needs it.

## Files

- New: `backend/app/services/agent/class_proof_common.py`,
  `inband_xxe_proof.py`, `graphql_batch_proof.py`, `authz_replay_proof.py`,
  `cswsh_proof.py`; `backend/tests/test_v3_class_verifiers.py` (31 tests).
- Changed: `proof_policy.py` (classes, kinds, patterns, dispatch),
  `independent_verify.py` (verifier chain, mission text, merge fix),
  `transport_variant.py` (fresh entity, receipt), `identity_matrix_replay.py`
  (fix), `evidence_store.py`, `proof_packet.py`, `tools.py` (three tools,
  `submit_finding_candidate` docstring), `fireteam_service.py` (grants for
  graphql_api, auth_logic, api_authz and the verifier; `SENDS_HTTP_TOOLS`;
  lane prompts), `prompts.py` (tool docs, phase map), `operation_directive.py`
  (class guidance names the proof tools), `core/config.py` (four flags).
- Vanguard: `data/vuln_classes.json`.
- Tests: `backend/tests/test_v2_routing_fixes.py` (benchmark plan and
  expectations: verified positives, clean negatives).
