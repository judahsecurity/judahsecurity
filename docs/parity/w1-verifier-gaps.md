# w1-verifier-gaps: SameSite on CSWSH, the actor's own object for IDOR, GraphQL subscriptions and persisted queries

v3 left three gaps in its class verifiers ("Deliberately left out" in
`v3-class-verifiers.md`):

- the CSWSH proof ignored SameSite;
- the IDOR replay used the actor's own object only when the hunter named it;
- GraphQL subscriptions, persisted queries and GET-transport batching were not
  covered.

This phase closes all three with the v1/v3 pattern, unchanged:

- a hunter tool records a receipt;
- `receipt_check` re-derives the verdict from stored `http_exchange` records
  only;
- the scripted verifier repeats the sequence with fresh values;
- the proof is the hunter + verifier receipt pair.

It also keeps the cleanup ledger for writes (all w1 sequences are read-only),
fails closed, keeps the severity cap at high (lower where SameSite says so),
and leaves the model publish re-check unchanged.

## 1. CSWSH and SameSite (`cswsh_samesite.py`, `cswsh_proof.py`)

v3's `cswsh_handshake` proves the server-side mechanism: a foreign Origin
carrying the victim's cookies is upgraded and receives the victim's frames.
Whether a real cross-site page can do the same depends on whether the browser
attaches the session cookie to the handshake. A WebSocket handshake is a
subresource request, so the cookie's SameSite attribute decides.

| Session cookie (on record) | Exposure | Severity cap |
|---|---|---|
| `SameSite=None; Secure`, not Partitioned, and the cross-site jar or Chromium got the victim's frames | `cross_site`: exploitable from any site | high |
| No SameSite attribute, or `None` without `Secure` | `browser_default`: depends on the browser (Lax in current Chromium; Lax's two-minute top-level POST allowance does not apply to WebSockets) | medium |
| `Lax`, `Strict`, or `Partitioned` (CHIPS: keyed to the top-level site that set it) | `same_site_only`: only a same-site page, such as a sibling subdomain the attacker controls | low |
| Nothing on record | `unknown` | medium |

**Where the attributes come from.** Values are never stored, only hashes and
flags. `traffic_meta` already kept a keyed hash of each Set-Cookie
`name=value` with its flags. It now also keeps `partitioned`. The handshake's
own `traffic_meta` keeps the same hash for every session cookie it sent.
`resolve` matches the two by hash and takes the newest recorded Set-Cookie
before the handshake: the one that created the session.

When no Set-Cookie for that cookie is on record, the handshake exchange
carries `websocket.session_flags`. These are the registry's flags for each
cookie it sent: hash, name, SameSite, Secure, Partitioned and HttpOnly, but
no value. The key avoids the word "cookie" because artifact redaction blanks
any key that names one.

**Observed, not only read.** `test_websocket_origin` adds a `cross_site` step
when at least one cookie is cross-site sendable. The step repeats the
foreign-Origin handshake with only the cookies a cross-site page makes the
browser attach (SameSite=None, Secure, not Partitioned). `exposure` counts
this step only when all of the following hold:

- every cookie hash it carried is cross-site sendable;
- it carries no Authorization header;
- it uses the same foreign Origin;
- it was upgraded and its frames carry the quotes.

**Browser-realistic check (optional).** `browser_check=true` runs the check in
Chromium, under flag `AGENT_CSWSH_BROWSER_CHECK`.

- A one-page loopback HTTP server serves a fixed page. That page opens the
  socket from another loopback site: `localhost` for a target on `127.0.0.1`,
  `127.0.0.1` for a target on `localhost`, and `localhost` for any remote
  target.
- On a loopback target, a second page runs on the same host but another port
  (`browser_same_site`). Ports do not make sites, so this page shows the
  same-site risk.
- Cookies go into a fresh context with the attributes on record. The context
  is routed so that it reaches only the page and the target origin.
- The handshake, the response and the frames are recorded from DevTools as an
  `http_exchange` with `source=browser_websocket`.
- Chromium keeps the Cookie header out of DevTools' WebSocket events
  (`session_header_visible: false`). So "the cookie was sent" is read from the
  server's answer: the victim's frames, which the anonymous handshake does not
  get.
- If the check is off, or Playwright or Chromium is missing, the receipt says
  so and the verdict falls back to the attributes.

**Verdict.** `_finalize` writes an informational copy of the exposure to the
receipt (`samesite`). The verifier re-derives it from the exchanges of both
receipts and keeps the stricter one (`stricter`), then confirms with
`cap=verdict.cap`. The evidence and the severity rationale name the cap and
say why. For example: "SameSite: same-site risk only (the session cookie is
SameSite=Lax: a cross-site page cannot send it on the WebSocket handshake, so
only a same-site page (for example a sibling subdomain the attacker controls)
can hijack the socket). Severity capped at low."

**Lab.** There is a new twin `cswsh_samesite`. Both polarities accept any
Origin on `/live`; `POST /login` issues the session cookie with
`SameSite=None; Secure` (positive) or `SameSite=Lax` (negative near miss).
The existing `cswsh` twin's `/login` issues `SameSite=None; Secure`. The v3
test `_cswsh` and the v2 dispatch now record that login, the way an
operator's login would be on record.

## 2. IDOR: the actor's own object (`authz_replay_proof.py`)

In read mode with no `actor_own_url`, `discover_actor_own` builds at most 3
candidates (`MAX_OWN_CANDIDATES`). Every id in them was seen in the actor's own
recorded responses; nothing is enumerated:

- **traffic**: the actor's own 2xx GET of the same route, with exactly one id
  segment differing, whose JSON shows the actor's principal under an
  ownership-like key (`owner`, `user_id`, `created_by`, ...);
- **whoami**: the owner URL embeds a value from the owner's identity-check
  response (for example `user_id`). The candidate swaps in the actor's value
  for the same key, from the actor's identity-check response;
- **list**: a list the actor read whose items carry the actor as owner. Each
  item's `id` / `uuid` / `slug` goes into the owner URL's id segment.

The candidates come only from the actor's own records, with the run's
registry identities. A candidate is tried as the actor, after the scope check.
The first one that answers 2xx, shows the actor as owner (whoami: any JSON),
and does not show the owner becomes the `actor_own` step. The other attempts
are listed in `actor_own_tried`. The receipt records
`actor_own: {url, source}`.

`receipt_check` adds a rule for a discovered control (`source != named`): it
must be the same route as the owner's URL and must show the actor as owner
(or come from whoami). Its response is excluded from the leak values, as in
v3.

The tool reports the control in one line:

- "control: B reads its own object /api/objects/2 (list) -> 200; A's object
  -> 403: authorization holds";
- or that nothing was found on record, so a refusal cannot be told apart from
  a broken session.

The verifier repeats the discovered control with a fresh request, because
`_remember` stores the found URL and its source. The flag is
`AGENT_AUTHZ_OWN_OBJECT_DISCOVERY` (on). With it off, only a named
`actor_own_url` is used, as in v3.

**Lab.** `idor` now has object 2 owned by B, and `GET /api/objects` lists the
caller's own objects. Object 1 is unchanged.

## 3. GraphQL (`graphql_transport_proof.py`, `graphql_batch_proof.py`)

The new tool is `test_graphql_transport(mode=...)`. Its receipts are
`graphql_transport_probe`. It is read-only: subscriptions and queries only,
and mutations are refused in every mode.

| Mode | Class | Proof kind | Sequence | Proven when |
|---|---|---|---|---|
| `subscription` | authorization | `graphql_subscription_authz` | over `graphql-transport-ws` or `graphql-ws`: `connection_init`, one `subscribe`/`start` of the owner's subscription document, bounded read; as the owner (control), the actor, anonymously; the socket's own Origin; identity cookies and headers on the handshake | the owner gets its own event, the actor's event repeats the owner's private data at the same place (owner principal or 8+ chars, `private_leaks`), the anonymous subscription gets no event; quotes in both events, not in any sent frame or the anonymous step |
| `apq` | `graphql_persisted_query` (new) | `graphql_apq_bypass` | a fresh document `query { pq<salt>: <selection> }`: ad hoc, unknown hash (control), registration with its sha256, hash only | the ad hoc form is refused by a persisted-only rule (quoted), the unknown hash answers PersistedQueryNotFound, registration and the hash-only call run the document (the alias's result quoted). The registered hash is checked to be the document's sha256 |
| `persisted_authz` | authorization | `graphql_persisted_authz` | ad hoc, persisted, ad hoc, persisted, as one identity; persisted = APQ hash (checked to be the query's sha256), or an allowlisted `id` / `documentId` | one form returns `data_path` the same both times and the other returns nothing there both times |

**GET-transport batching.** `test_graphql_batch(transport=get)` sends the
batch and the singles as `GET ?query=` with nothing else in the query string.
It accepts queries only (a mutation over GET is refused) and aliases only. If
the server refuses GET, the receipt fails with the reason. `receipt_check`
reads the documents from the URL, and the pair keeps `transport`. The proof
kinds are v3's `graphql_batch_limit` and `graphql_batch_field_authz`.

**Verifier.** `graphql_transport_proof.verify_candidate` joins the v3 chain.
Fresh values are a new subscription id and a new APQ alias, hence a new
document and hash, enforced as `salt` must differ. The pair also requires the
same URL, mode, protocol, query, variables, identities, selection, id field,
persisted id and data path.

**Lab twins.** All are on `/graphql`.

| Twin | Positive | Near miss |
|---|---|---|
| `graphql_subscription` | any session may subscribe to any user's `orderUpdates` | the server checks the user |
| `graphql_apq` | APQ registers any document past the persisted-only rule | registration is held to the allowlist |
| `graphql_persisted_authz` | the persisted `QuarterlyReport` runs as trusted and skips the managers-only check on `report` | the same check applies |
| `graphql_get_batch` | `GET ?query=` with aliases; the limiter counts HTTP requests | the limiter counts operations |

The class lab twins also answer a public `catalog` field.

## Flags

| Flag | Default | Why on |
|---|---|---|
| `AGENT_CSWSH_BROWSER_CHECK` | on | Per-call opt-in (`browser_check=true`), read-only; off or unavailable, the receipt says so |
| `AGENT_AUTHZ_OWN_OBJECT_DISCOVERY` | on | Read-only GETs as the actor, at most 3 ids, each seen in the actor's own responses |
| `AGENT_GRAPHQL_TRANSPORT_PROOF` | on | Read-only (subscriptions and queries), bounded read window, fails closed |

`AGENT_CSWSH_PROOF` and `AGENT_GRAPHQL_BATCH_PROOF` still gate their tools. The
ARTEX profile is unaffected: no new flag is in `ARTEX_PROFILE_FLAGS`.

## Benchmark: w1 twins through dispatch, verifier, gate and scorer (no model)

Source:
`backend/tests/test_w1_verifier_gaps.py::test_w1_twins_through_dispatch_verifier_gate_and_scorer`.
It uses the v2/v3 machinery (`_dispatch_twin`, `TwinSpecialist`,
`_publish_and_score`). w1 plans are registered through
`test_v2_routing_fixes.EXTRA_PLANS`.

| Case | Lane | Hunter tools | Cells | Candidate (severity) | Receipts | Published | Scorer |
|---|---|---|---|---|---|---|---|
| cswsh_samesite positive (None; Secure) | auth_logic | test_websocket_origin, replay_http_request | in_focus | confirmed (medium = claim, cap high) | 2 | 1 | pass, verified TP 1 |
| cswsh_samesite negative (Lax) | auth_logic | same | in_focus (same-site candidate) | confirmed, **low** (same_site_only) | 2 | 1 (low, tolerated) | pass, FP 0 |
| graphql_subscription positive | graphql_api | test_graphql_transport, replay_http_request | in_focus | confirmed (medium) | 2 | 1 | pass, verified TP 1 |
| graphql_subscription negative | graphql_api | same | tested_clean | none | 1 | 0 | pass |
| graphql_apq positive | graphql_api | same | 2 cells in_focus | confirmed (medium) | 4 | 1 | pass, verified TP 1 |
| graphql_apq negative | graphql_api | same | 2 cells tested_clean | none | 2 | 0 | pass |
| graphql_persisted_authz positive | graphql_api | same | 2 cells in_focus | confirmed (medium) | 4 | 1 | pass, verified TP 1 |
| graphql_persisted_authz negative | graphql_api | same | 2 cells tested_clean | none | 2 | 0 | pass |
| graphql_get_batch positive | graphql_api | test_graphql_batch (transport=get), replay_http_request | in_focus | confirmed (medium) | 3 (verifier moved from the spent anonymous limiter to A) | 1 | pass, verified TP 1 |
| graphql_get_batch negative | graphql_api | same | tested_clean | none | 1 | 0 | pass |

The v2/v3 twins (xxe, graphql_batching, idor, bfla, cswsh) still pass both
polarities. cswsh now has its login on record and resolves `cross_site`.

**Scorer and harness changes**, all disclosed:

- **Tolerated findings.** `class_lab_manifest.TOLERATED` lets the
  `cswsh_samesite` negative carry a CSWSH finding at `low` or below on `/live`.
  `score_case` sets such findings aside (`tolerated`) before judging. A
  tolerated finding counts as tested evidence for a negative, as a killed
  hypothesis would. Anything above the cap is still a false positive (test:
  `test_scorer_tolerates_only_the_named_low_finding`).
- **New judge category** `graphql_persisted` (findings and aliases).
- **Manifest.** The manifest has 58 cases: 5 twin classes were added, so the
  `test_class_lab` count went from 48 to 58.
- **`TwinSpecialist`** no longer kills a hypothesis while a sibling target cell
  is still untested. A killed hypothesis leases no more cells, so APQ's second
  endpoint cell stayed untested.

## Bugs found and fixed nearby

1. **Registered identities' cookies were never sent to dotless hosts.**
   `assessment_sessions.py:28` (`cookie_jar`). http.cookiejar matches a
   host-only cookie against the effective host `<host>.local` for a dotless
   name. An identity registered on `localhost` or a Docker service name
   (`juice-shop`) sent no cookies at all. Its domain is now set to
   `effective_host`, and `browser_storage_state` maps it back. Test:
   `test_registry_cookies_reach_dotless_hosts`.
2. **Every identity request dropped the stored cookies' attributes.**
   `tools.py:12775` (`_http_exchange`, the session cookie rewrite) kept only name,
   value, domain, path, secure and expires. HttpOnly, SameSite and Partitioned
   were lost, so a later browser context or the SameSite check saw plain
   cookies. The rewrite now uses `assessment_sessions.cookie_entry`, which
   reads the jar's nonstandard attributes case-insensitively. `cookie_jar`
   carries SameSite and Partitioned in. Test:
   `test_registry_cookie_attributes_survive_identity_requests`.
3. **A server-set bare `HttpOnly` read as False.**
   `assessment_sessions.py:282` (`browser_storage_state`).
   `get_nonstandard_attr('HttpOnly')` returns None for a flag without a value
   and misses lower-case `httponly`. Same fix and test as 2.
4. **Set-Cookie attribute names with spaces around `=` were not recognised.**
   `traffic_meta.py:176` (`set_cookie_facts`). For example,
   `SameSite = None` gave no SameSite. Test:
   `test_traffic_meta_keeps_partitioned_and_trims_attribute_names`.
5. **Quoted cookie values never matched their Set-Cookie.**
   `traffic_meta.py:267` (`compute`, the request Cookie loop). Set-Cookie hashes
   stripped the quotes and request cookies kept them. Session renewal and
   login analyzers, and now SameSite resolution, missed quoted session
   cookies. Test: `test_quoted_cookie_hash_matches_its_set_cookie`.
6. **Fragmented WebSocket messages were split into separate entries.**
   `cswsh_proof.py:87` (`parse_frames`). Continuation frames became their own
   text entries, so a JSON event sent across frames never parsed and could not
   be quoted. Messages are now reassembled, and ping/pong between fragments
   are skipped. Test: `test_fragmented_websocket_messages_are_reassembled`.

## Deliberately left out

- **Browsers other than Chromium.** The browser check runs Chromium only.
  `browser_default` says other browsers may differ. Firefox and Safari are not
  driven.
- **Public-suffix accuracy.** `site()` is an approximation: an IP or a single
  label is its own site; otherwise the last two labels, or three under a
  two-letter second-level suffix. A full public-suffix list is not bundled.
  This affects only the Chromium page's cross-site check; the attribute
  verdict does not use it.
- **Authentication in `connection_init`.** Subscriptions carry the identity
  on the handshake (cookies and headers). A token put in the
  `connection_init` payload would be recorded in the sent frames, so it is not
  copied there.
- **Triggering subscription events.** Nothing is published to make an event
  happen: mutations are refused. A subscription that only emits on a later
  write stays unproven, and the receipt says that no event arrived.
- **Array batching over GET** (`?batch=` or similar): not a common contract,
  so it is refused.
- **Persisted id binding.** For `id` / `documentId` persisted forms, the tool
  cannot check that the id runs the given ad hoc document. An APQ hash is
  checked. The proof rests on the same identity getting different answers for
  the two forms.
- **Own-object discovery beyond JSON.** Ownership is read from JSON responses
  only. HTML profile pages are not parsed.

## Files

- New:
  - `backend/app/services/agent/cswsh_samesite.py`;
  - `backend/app/services/agent/graphql_transport_proof.py`;
  - `backend/tests/test_w1_verifier_gaps.py` (45 tests: 43 run by default and 2
    Chromium tests opt-in with `RUN_ASSESSMENT_BROWSER_TESTS=1`).
- Changed (agent):
  - `cswsh_proof.py`: jar filter, messages, subprotocol, `with_headers`,
    `cross_site` step, browser steps, exposure, cap, frame reassembly;
  - `authz_replay_proof.py`: discovery, control line, receipt rule;
  - `graphql_batch_proof.py`: GET transport;
  - `class_proof_common.py`: `confirm(cap=, rationale=)`;
  - `traffic_meta.py`: `partitioned`, trimmed attribute names, quoted values;
  - `assessment_sessions.py`: `cookie_entry`, `effective_host`, attributes;
  - `tools.py`: tool registration, the cookie rewrite, the
    `submit_finding_candidate` docstring;
  - `proof_policy.py`: class, kinds, claim pattern, module map;
  - `independent_verify.py`: verifier chain, mission text;
  - `fireteam_service.py`: graphql_api and verifier grants, `SENDS_HTTP_TOOLS`,
    lane prompt;
  - `prompts.py`: tool docs, phase map;
  - `operation_directive.py`: class guidance;
  - `evidence_store.py`, `proof_packet.py`: receipt kind;
  - `core/config.py`: three flags.
- Harness:
  - `class_lab.py`: idor object 2 and list;
  - `class_lab_twins.py`: 5 twins, `/login` on cswsh;
  - `class_lab_manifest.py`: cases, tolerated findings;
  - `product_class_benchmark.py`: tolerated findings;
  - `benchmark/judge.py`, `findings.py`: category;
  - `harness/tests/test_class_lab.py`: case count.
- Vanguard: `data/vuln_classes.json` (re-synced).
- Tests changed:
  - `test_v3_class_verifiers.py`: `_cswsh` records the login;
  - `test_v2_routing_fixes.py`: `CASE_CLASS` for the w1 twins,
    `EXTRA_PLANS` hook, login for cswsh twins, no kill with an untested
    sibling.
