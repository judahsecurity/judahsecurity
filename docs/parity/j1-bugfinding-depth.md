# j1: Bug-finding depth (G1, G4, G5, G6, G7)

This phase closes five gaps from the bug-finding depth audit. In each, ARTEX
would report a bug that Prowl missed or left inconclusive. ARTEX was read for
ideas only. All code, prompts and card text here are Prowl's own.

## G1: Generic quoted-replay proof (`generic_replay_proof.py`)

Before this phase, Prowl could confirm only the classes that had their own
validator. The new proof kind, `quoted_replay`, can now confirm these claims:

- Classes with no validator: `business_logic`, `request_smuggling`,
  `cache_poisoning`, `host_header`, `oauth`, `deserialization`,
  `llm_injection`, and `pii_exposure` (anonymous PII reads).
- In-band `ssrf` and `xxe`. Their own validators accept only callbacks.
- `account_enumeration`, which had no proof kind at all.

### What confirmation requires

The verifier checks every requirement below in code, from the stored
exchanges (`quoted_replay_valid`, called from `proof_policy.validate_proof`).
If any piece is missing, the candidate is not confirmed:

1. **Hunter's exchanges.** The hunter cites an attack exchange and a control
   exchange (`control_evidence_id`). Both must be `http_exchange` records
   from this run, with the same origin and method. Their requests must differ.
2. **Quotes.** The hunter gives 1–5 quotes (`proof_quotes`), each 8–300
   characters after whitespace is normalized. Each quote must:
   - appear in the hunter's attack response;
   - appear nowhere in the attack request (an echo of the request does not count);
   - not appear in the hunter's control response.
3. **Fresh replays.** The verifier sends the attack and the control again
   through the new `replay_verify.send_recorded`. Scope, method policy, the
   request ceiling and DELETE approval all apply. DELETE requests are never
   replayed. Each attack replay must:
   - repeat the hunter's request exactly, with the same identity;
   - get a response in the same status class as the hunter's;
   - contain every quote.

   No control replay may contain any quote.
4. **Constant-response checks.**
   - The attack and control replays must produce different constant-gate
     response signatures. Reflected input and volatile tokens are removed
     before the signatures are compared.
   - A route that already has an active constant-response gate is never
     confirmed this way.
5. **Class rules.**
   - `pii_exposure`: the attack must be anonymous, carry no credential
     headers, and get a 2xx response.
   - `ssrf` and `account_enumeration`: two attack replays and two control
     replays are required.
   - `ssrf` and `xxe`: every URL planted in the request must pass the SSRF
     target policy (see G4).
   - `xxe`: the attack body must declare an external entity.

### Scope and limits

- The generic route never applies to a class that has its own validator.
  Authorization, SQLi, XSS, command injection and the rest are unchanged.
- `pii_exposure` cannot be used to get around the two-identity authorization
  proof, because it requires an anonymous request.
- `response_match` still refuses exposure claims that say IDOR.
- Severity is capped at **high** (`verified_severity`), with the basis
  recorded as `generic_quoted_replay`. An analyst can raise it.
- The verifier order is: scoped verifiers → `verify_from_receipt` →
  `verify_generic` → the model verifier. The model verifier can also record
  a `quoted_replay` proof; the same code check then re-derives the verdict.

### Chaining

`capability_primitives.brain_primitives` now uses confirmed candidates as well
as proven hypotheses, so these confirmations feed `suggest_capability_chains`.
New class mappings:

| Class | Capability primitive |
| --- | --- |
| `pii_exposure` | `read_data` |
| `host_header` | `host_poison` |
| `oauth` | `redirect` |
| `cache_poisoning`, `request_smuggling` | `victim_browser` |

### API, flag and safety

- **API:** `submit_finding_candidate` and `submit_candidate` take
  `proof_quotes` and `control_evidence_id`. `FindingCandidate` has two new
  fields of the same names. The class patterns for the new classes are
  appended at the end of `_CLAIM_PATTERNS`, so claims that already inferred
  an older class still infer it.
- **Flag:** `AGENT_GENERIC_REPLAY_PROOF`, **default ON**. Every fail-closed
  test passes. While the flag is off, `proof_kind_allowed` refuses
  `quoted_replay`.
- **Safety addition:** the "reproduced" tier in `replay_verify` no longer
  resends a recorded request that plants a metadata or never-listed URL.

Tests: `backend/tests/test_generic_replay_proof.py` (29). They cover:

- positive cases for business logic, PII worded as IDOR, in-band SSRF,
  account enumeration, and chaining;
- refusal when the flag is off, the control or quotes are missing, a quote
  is too short, a quote is an echo of the request, or a quote is already in
  the control response;
- refusal when the replay does not reproduce, the control replay leaks a
  quote, the response is constant, or the route has an active gate;
- refusal for classes that have their own validator and for authorization
  claims;
- refusal for PII exposure sent with an identity or a credential header;
- six metadata and never-list SSRF targets;
- substituted quotes, reused hunter IDs, and too few replays for account
  enumeration;
- `response_match` unchanged.

## G4: Transport variants and in-band SSRF/XXE (`transport_variant.py`)

New tools, registered in `tools.py`, `prompts.py` and the `ssrf` and
`server_injection` specialists:

- **`transport_variant_probe(sample_ref, formats, identity)`**
  - Takes a recorded POST/PUT/PATCH and sends its body re-encoded as XML,
    form-urlencoded or JSON, using a mechanical mapping.
  - A variant counts as accepted only if it gets a 2xx response, in the same
    status class as the baseline, and the response differs from the
    reject-page body. The reject page is found by sending a body of the same
    type with no known fields.
- **`inband_xxe_probe(sample_ref, file_path, identity)`**
  - Maps the request's fields to an XML document with an external entity
    that reads one file from an allowlist: `/etc/passwd`, `/etc/hostname`,
    `/etc/hosts` or `win.ini`.
  - Sends two controls: a missing-file control (the distinct-error oracle)
    and a control with no DTD.
  - Returns `reflected_quotes` and `error_oracle`.
- **`inband_ssrf_probe(sample_ref, parameter, internal_url, location, identity)`**
  - Plants the operator's in-scope internal URL in one parameter. The
    control URL is a `.invalid` host (RFC 2606), so it never resolves.
  - Sends each request twice and returns text that only the internal fetch
    produced.

**SSRF target policy (`ssrf_target_refusal`).** A URL the server is made to
fetch must pass `assert_url_in_scope`. It must never be any of the following:

- a cloud-metadata name or address;
- anything on the never-list, loopback included (`never_reason(loopback=True)`);
- `localhost`;
- a decimal, hex or IPv4-mapped spelling of any of those;
- a non-HTTP scheme.

`tool_target_scope` also checks `internal_url`. Nothing in this phase widens
the RoE or the never-list.

Each result tells the hunter how to submit: `proof_quotes` plus
`control_evidence_id`. G1 then confirms the finding.

Tests: `backend/tests/test_transport_variant.py` (23).

## G5: Stall stop dispatches open work (`stall_recovery.py`)

**Old behavior.** When the stall stop fired, `_guarded_think_node` ended the
run.

**New behavior.** The run now continues when all of these hold:

- coverage cells are open (status untested, or inconclusive with fewer than
  2 attempts, and not tied to a device);
- the request ceiling has not been reached;
- at least 2 iterations remain.

In that case the empty decision is replaced with one `fireteam_dispatch`
call:

- It covers the top 6 open cells, ranked by stage: discovery, then
  authorization, then injection and logic.
- It sends at most 4 specialists.

There are at most `AGENT_STALL_RECOVERY_WAVES` (default 2) such waves per
run. After that, the run ends with the old "Planning stalled" reason. It also
ends that way when nothing is open or the budget is spent. Setting the value
to 0 restores the plain stop.

The change to `orchestrator.py` is limited to the stall branch plus two
helper methods. A new state field, `stall_recoveries`, was added to
`state.py`.

The block messages in `orchestrator.py` and `tester_loop.py` used to suggest
override phrases ("defer methodologies / force complete") that no longer
work. That text is removed.

Tests: 6 new tests in `backend/tests/test_agent_planning_stall.py`.

## G6: Per-host discovery gate and paged lazy chunks

### Strict discovery gate

`discovery_gate` has a new strict mode, `AGENT_DISCOVERY_GATE_STRICT`,
**default ON**. It only refuses route-exhaustion claims, and the refusal says
exactly what is missing for which host.

- The ledger is kept per host.
- A claim is checked against the host(s) it names. If it names none, it is
  checked against the run's primary host.
- Each claimed host needs all five of these:
  1. a wordlist run of at least 50 entries;
  2. a nested wordlist run under a discovered prefix;
  3. parameter discovery;
  4. a method probe;
  5. a JS or docs review whose lazy-chunk harvest is complete, meaning no
     `remaining` is left from `fetch_lazy_chunks`.

Turning strict mode off restores the old run-wide behavior: a wordlist run
OR the four other checks. The two f3 tests pin that legacy mode explicitly.

### Lazy-chunk paging

- `lazy_chunks` fetches in pages of 60 using `offset`.
- Each result includes `next_offset` and `remaining`.
- There is a hard cap of 600 chunk paths per bundle. A `truncation_note`
  appears when the bundle lists more.
- The `fetch_lazy_chunks` tool takes `offset`.

Tests: `backend/tests/test_discovery_gate_strict.py` (7).

## G7: Protocol checklist items

All text was written for Prowl.

| Pack | What was added |
| --- | --- |
| `graphql_authz` (rewritten) | Batched and aliased operations vs per-operation authz and rate limits; mutations sent as GET or as simple form bodies (CSRF); schema recovery from "Did you mean" suggestions; exposed GraphiQL. |
| `realtime_channel_auth` (new pack) | Cross-site WebSocket hijacking with a foreign or null Origin and the victim's cookie. |
| `oauth_sso_misconfig` (new pack) | `redirect_uri` variants, `state` removal or swap, PKCE downgrade, code or token leaking via Referer. |
| `api_authz_generic` | Rate-limit bypass with path variants, pagination over-fetch, API-vs-UI and v1-vs-v2 field diffs. |
| `skill_packs/api_test` | New Step 4, including switching the body format. |

The catalog card test text for `graphql_authz`, `realtime_channel_auth` and
`oauth_sso_misconfig` mentions the new checks.

Tests: `backend/tests/test_protocol_checklist_packs.py` (6).

## Deliberately left out

- **G2** (stubbed browser harvest), **G3** (identity cross-product: another
  batch is editing the coverage code), **G8** (upload execution: needs a
  policy decision), **G9** (benchmark) and **G10**.
- **G4:** no synthetic `body_xml:document` coverage cell feeds the existing
  leased XXE lane. In-band XXE runs through its own tool and G1 instead.
  Multipart variants are not generated.
- **G1:** the hunter's own PoE level is not recorded. The gate is the replay
  plus the control, not a self-declared number. `command_injection` did not
  get `quoted_replay`: its own validator remains the only route.
- **Error oracles:** an existence oracle where the attack response is silent
  is reported as a lead only. G1 needs quotes in the attack response.
