# s8-evidence-hints: endpoint classes and planner hints from evidence

s7 made the server-side injection classes independent of parameter names.
It left a list of places where a route word or field name was still the only
way a class could open (`s7-param-classes.md`, items 6-12). This phase fixes
them. A class now opens from what was observed:

- the value a request carried (as a label, never the value);
- the shape of the request as a whole;
- what the response showed.

Names and route words still count, but now they only change the rank.

## What shipped

### Value traits (`vulnerability_catalog.value_traits`)

This is a second label set next to s7's `value_shape`. It records what a
sample value looks like it does in a workflow:

| Trait | Example values |
|---|---|
| `money` | a JSON float, or a two-decimal number like `19.99` |
| `count` | a whole number from 0 to 1000 |
| `negative_number` | any number below zero |
| `one_use_code` | `SAVE10`, `ABCD-1234`, a zero-led `0427` |
| `reference` | a one-token key with letters and digits, like `p-100` or `sku_42` |
| `chat_role` | `user`, `assistant`, `system`, ... |
| `model_name` | `gpt-…`, `claude…`, `llama…`, ... |
| `jwt` | a signed token |
| `saml_message` | a base64 SAML message, plain or raw-deflated |

`collect_parameter_inventory` stores the sorted labels in `value_traits` on
query, form, form-body and JSON-leaf rows, and merges them across samples.
The inventory stays value-free; a test checks this.
`observation_followups._normalize_parameters` now carries `value_shape`,
`value_traits` and `testable`, so model-proposed follow-ups see the same
evidence.

### Item 1: business logic and race conditions

`endpoint_class_evidence(row, siblings)` judges all inputs of one request
together and returns `class -> "evidence" | "name"`. `endpoint_test_classes`
is now a thin wrapper around it. A state-changing request (POST, PUT, PATCH or
DELETE) opens both `business_logic` and `race_condition` when any of these
holds:

- an input has the `money` trait;
- an input has a `one_use_code` or a `negative_number`;
- the request is a line item: a `count` input next to another count or a
  reference (`{item, count}`, `{sku, qty}`).

Credential and anti-forgery fields are ignored for this check.

A PUT or PATCH with a JSON body (an object update) opens `business_logic` as
a mass-assignment check.

Route words (`cart|checkout|order|...`) still open both classes, marked
`name`.

On the response side there are three passive leads (q2), all recorded by
`passive_signals.evidence_signals` and `LeadBook`:

1. **`ledger_response`.** A state-changing 2xx JSON answer with running
   figures (total, balance, charged, credits, stock...), or with the request's
   own numbers echoed next to a computed amount. It opens `business_logic` and
   `race_condition`.
2. **`write_echoes_object`.** A write whose JSON answer holds every field
   sent plus at least two that were not. It is a mass-assignment lead. It is
   medium when the extra fields include role, admin, permission, credit,
   balance, plan, owner and the like. Its hypothesis goes to `api_authz`.
3. **`state_transition`.** The same object, matched by a digest of its id,
   seen in a new `status`/`state`/`stage`/`phase` after a state-changing
   request. `LeadBook` keeps at most `MAX_STATES = 2000` entries.

### Item 2: OAuth, SAML/SSO and AI/LLM

**From the request**, through `endpoint_class_evidence`:

- **OAuth** opens on protocol parameters:
  - `redirect_uri`, `grant_type`, `code_challenge`, `code_verifier`,
    `id_token_hint`, `response_mode` or `client_assertion`;
  - `response_type` together with `client_id`;
  - `client_id` together with `code`, `state`, `scope` or `nonce`;
  - or any input whose value is a JWT.
- **SAML** opens on `SAMLRequest`, `SAMLResponse`, `RelayState` or `SigAlg`,
  or on a `saml_message` value under any name.
- **LLM** opens on a message list (`…/N/role` holding a chat role next to
  `…/N/content`, `parts` or `text`) or on a model-name value.

Credential-like inputs are untestable for injection. Even so, inputs such as
`id_token=<jwt>` or `SAMLResponse` still open `oauth` and `saml_sso` endpoint
cells: the endpoint cell does not inject into them.

**From traffic**, as passive leads:

- `oauth_protocol`: protocol parameters in a request.
- `oauth_grant_redirect`: a 3xx whose `Location` carries `code` and `state`,
  or a token. The lead names the input that chose the destination, whatever
  it is called, for example `cb` or `ret`.
- `oauth_token_response`: `access_token` or `id_token` together with
  `token_type` or `expires_in`.
- `oidc_discovery`: an OAuth/OIDC discovery document.
- `saml_message`: SAML parameters in a request, a `SAMLResponse` or
  `SAMLRequest` form, or a signed SAML document.
- `ai_surface`: g1's `ai_surface._classify` on strong signals only. That means
  message lists, model names, `choices` and `candidates` objects, token
  streams, MCP JSON-RPC and tool lists.

Route words still open these classes, marked `name`.

### Cells and budget (`coverage_cells.py`)

- `seed_parameter_coverage_cells` groups inventory rows by method, path, host
  and identity, then seeds endpoint cells for each group
  (`_seed_endpoint_cells`).
- New cells record `opened_by`. Ranks:
  - 0 when a passive lead names the endpoint;
  - 1 for evidence (in the five classes);
  - 2 for a route word alone.
- Other endpoint classes keep rank 2.
- `seed_lead_endpoint_cells(brain, leads)` opens endpoint cells from leads of
  the five classes, at rank 0 with `source=passive_lead` and
  `lead_evidence_id`. It never copies the lead's exchange into
  `evidence_ids`: an observation is not a test receipt.
  `passive_signals.seed_for_manager` calls it, with leads filtered to the
  run's scope.
- **Bound.** At most `MAX_EVIDENCE_ENDPOINT_CELLS = 48` evidence-opened cells
  across `business_logic`, `race_condition`, `oauth`, `saml_sso` and `llm_ai`
  per brain. Seeding again is idempotent.
- No new requests. Cells are work items. Probes still go through the
  existing lanes, screens, ceilings and approvals.

### Item 3: planner hints (`capability_map.py`)

**XSS hint.** `_hint_evidence` opens it on any of these, in order:

1. a q2 reflected-XSS lead in this run's book (read without a refresh or
   traffic);
2. a crawl reflection observation with `reflected: true`;
3. a free-text sample value on a query, form or body input.

The old name and `has_search` triggers remain. The example input is the
evidence.

**SSRF hint.** It opens on a q2 SSRF lead, or on any input whose value is
URL-, host- or IP-shaped. The path-word trigger remains.

**Evidence classes on the map.** `CapabilityMap.evidence_classes`
(`class -> "METHOD path"`) collects the five classes from the inventory and
the current leads. It feeds:

- `has_oauth_sso` and `has_ai_agent`;
- the `business_logic` hunt card in `capability_map` and in
  `engagement_brain`;
- the `business_logic_workflow` methodology, which no longer needs
  `checkout|cart|price` words;
- the `agent_tools` card's example endpoint.

**Two more name gates fixed in the sweep:**

- The `open_redirect` methodology now also opens on URL-valued inputs, such
  as `to=https://…`.
- `reflection_probe.reflection_candidates` used to sort by a name regex and
  then cut at the limit. Free-text values now rank equal to search-like
  names.

### Item 4: specialist prompts (`fireteam_service.py`)

- The `injection` role and suffix pick SSRF inputs by `value_shape`
  `url`/`hostname`/`ip_address` and by responses that show fetched content.
  A name only moves an input up the list.
- The `ssrf` role says the same.
- The `business_logic` suffix starts from the trait- and lead-opened cells.

### Item 5: Android (`android_depth.py`, `android/endpoints.py`, `android/dex_code.py`)

APK endpoint extraction records two things.

**`url_params`.** These are query names whose value in an APK URL string is
URL-, host- or IP-shaped. The value is still dropped. Route parameters are
also included when their Retrofit `@Query`, `@Field` or `@Path` argument is
typed as one of:

- `java.net.URL`
- `java.net.URI`
- `android.net.Uri`
- `okhttp3.HttpUrl`

This uses `DexFile.proto_params`.

**`dynamic_url`.** This is set when a Retrofit `@Url` argument is present.

How SSRF cells open:

- An input in `url_params` gets an SSRF cell at rank 0, and URL-typed inputs
  are never cut by the 6-per-endpoint cap.
- `@Url` gets an endpoint SSRF cell at rank 0.
- `_SSRF_NAME` alone still opens a cell, at rank 2.

### Item 6: ordering hints

`_XSS_HINT` and `_SQL_HINT` are unchanged and remain ordering only. A test
covers two things:

- `parameters_for_specialist` returns the same set as the testable inventory
  for every specialist;
- two inputs with the same value shape get the same classes whether or not
  the name matches a hint. Only `parameter_priority` differs.

## Flags

No new flags. Everything adds coverage, is bounded (a cell cap, the lead book
caps, the state map cap) and sends no traffic. The existing flags still apply:

- `AGENT_PASSIVE_LEADS` turns off every traffic-side part;
- `AGENT_PARAM_CLASS_BASELINE` is unchanged.

## Before and after on generic names

Endpoint classes for one observed request. "Before" is route words only, which
is what the pre-s8 code did.

| Request | Before | After |
|---|---|---|
| checkout `POST /api/v1/x {sku, qty, amt:"19.99"}` | none | business_logic, race_condition (evidence) |
| voucher `POST /api/v1/apply {c:"SAVE10"}` | none | business_logic, race_condition (evidence) |
| OAuth `GET /a/go?response_type&client_id&ret=https://…&state` | none | oauth (evidence) |
| SAML `POST /x/acs SAMLResponse=…&RelayState=…` | none | saml_sso (evidence) |
| LLM `POST /api/v1/run {msgs:[{role:"user",content}]}` | none | llm_ai (evidence) |
| comment `POST {post_id:5, text}` (negative) | none | none |
| mail `POST {to, subject, body}` (negative) | none | none |
| plain login `POST username/password` (negative) | none | none |

Traffic leads:

- A `GET /a/go?cb=https://c.test/back` answered 302 with `code` and `state`
  gives `oauth_grant_redirect` with `param=cb`.
- A `{msgs:[…]}` request answered with `choices` gives an `ai_surface` lead,
  class `llm_ai`.
- A plain login 302 to `/home` gives no OAuth lead.

Planner hints:

| Case | Before | After |
|---|---|---|
| `k=summer shoes` | no XSS hint | XSS hint naming `k` |
| `{src:"https://…"}` | no SSRF hint | SSRF hint naming `/src` |
| `i=42` only | no hint | still no hint |

Android:

| Case | Before | After |
|---|---|---|
| `s=https://cdn…` in an APK URL | no SSRF cell | SSRF cell, rank 0 |
| `@Query("s") Uri s` | no SSRF cell | SSRF cell, rank 0 |
| `@Url` argument | no SSRF cell | endpoint SSRF cell, rank 0 |
| `callback_url=x` | SSRF cell | SSRF cell, rank 2 |

## s6 class lab, scored offline (no model)

Source: `backend/tests/test_s8_evidence_hints.py`.

**Method.** The test runs the s6 twin on loopback and makes the requests its
landing page makes, as identity A. It turns them into `api_samples` and
`http_exchange` records and runs the map, cells, passive leads and hypotheses
over them. It then scores the result with
`product_class_benchmark.score_case`. "Before" disables value traits and
evidence classes and keeps only route-word endpoint classes. "Generic" keeps
the lab's real exchanges but relabels `/api/cart*` as `/api/v1/basket`,
`/api/v1/lines` and `/api/v1/done`, so route words cannot help.

| Twin | Before | After |
|---|---|---|
| business_logic, lab routes (`/api/cart/lines`) | business_logic and race cells opened by route word (`name`) | the same cells, now `evidence` (line item `{item:"p-100", count:1}`) |
| business_logic, generic routes | no cells, no hypothesis → **`surface_not_reached`** | `business_logic` + `race_condition` on `POST /api/v1/lines` (line item, plus a `ledger_response` lead for the echoed count next to `unit_price`); `POST /api/v1/done` from the `charged`/`balance` lead; `business_logic_workflow` methodology from `evidence_classes` → **`not_attempted`** (reached; no deterministic prober) |
| mass_assignment (`PATCH /api/me {display_name}`) | no business-logic cell, no mass-assignment lead; scorer `not_attempted` only because the generic object-authz threat card is an `api_authz` hypothesis | `business_logic` cell on `PATCH /api/me` (object update); `write_echoes_object` lead, medium (`role`, `credits` returned but not sent); hypothesis to `api_authz`; scorer still `not_attempted` |

Neither class has a deterministic validator in Prowl, so a run without a
model stops at "reached, not attempted". The negative-quantity and
client-price proofs, and the role write, stay with the `business_logic`,
`auth_logic` and `api_authz` specialists.

## Remaining name or route-word dependencies (file:line)

Each of these is now a boost or a fallback next to an evidence path, unless
noted.

- `vulnerability_catalog.py:45` `_WORKFLOW`; `capability_map.py:111`
  `_OAUTH_RE`; `capability_map.py:117` `_AI_AGENT_RE`;
  `methodology_catalog.py:44` `_CHECKOUT_RE`; `methodology_catalog.py:1192`
  oauth words. These still open their class, card or flag, as `name` (rank 2)
  next to evidence.
- `capability_map.py:108` `_SEARCH_INPUTS` and `page_assessment.py:22`
  `_SEARCH_RE` (the `has_search` flag and page assessment). The XSS card no
  longer needs them.
- `capability_map.py:93` `_UPLOAD_INPUTS`: the weakest fallback after s7's
  control-type check.
- `methodology_catalog.py:473` `_REDIRECT_RE`: kept, plus the URL-value path.
- `android_depth.py:51` `_SSRF_NAME`: kept at rank 2.
- `intruder_automation.py:24-27` `URL_FIELDS`, `SEARCH_FIELDS` and
  `BOOL_FIELDS`: s7 added the value-shape fallback, so no field goes without
  a mutation.
- `parameter_inventory.py:26-27` `_XSS_HINT` and `_SQL_HINT`: ordering only,
  now tested.
- **Not changed:** `threat_model.py:764`. `has_oauth_sso` for an
  operation-level threat model comes from path words only. The capability
  map flag that feeds the planner is fixed. This one builds per-operation
  threats and needs operation parameters, which it does not get.
- **Not changed:** `value_flow.py:40` `_ID_KEY`. Response producers for
  object-reference flows (IDOR) are picked by key name (`id`, `uuid`, `ref`,
  `…Id`). A reference under a generic key, such as `{"x": 1234}`, is not
  tracked. Fixing this needs value-type producers with a noise budget. It is
  an authz-lane change and out of this phase's scope.

## Extra issues found

- **Benchmark specialist names do not match the cell lanes.** The class-lab
  manifest expects `business_logic` hypotheses under specialist
  `business_logic` and mass assignment under `api_authz`. Coverage cells for
  `business_logic` and `race_condition` go to `auth_logic`
  (`specialist_for_class`), and a dedicated `business_logic` fireteam
  profile exists without `record_surface_coverage` or `scoped_race_assigned`.
  Scored runs therefore count only methodology or lead hypotheses for these
  classes, never cells. I left the routing alone because the tool sets would
  have to move too.
- **A new AST scan rule.** `external_candidates.coverage_classes` reads
  coverage classes from string literals in `.add(...)` calls and in returned
  tuples in `vulnerability_catalog.py`. A first draft of `value_traits`
  returned string tuples (`("chat_role",)`) and leaked trait labels into the
  proof-class catalog, which `test_proof_classes_catalog` caught. Traits now
  build a list. Endpoint classes go through `_Opened.add(...)` so the scan
  still sees them.
- `engagement_brain.py:2478` has two unused imports from before this phase
  (ruff F401). They are not touched here.

## Deliberately left out

- **SSRF hint from a response that fetched a URL.** No passive detector
  says "this response contains content fetched from the URL you sent". The
  hint uses the SSRF leads that exist plus value shapes.
- **Numeric OTPs without a leading zero.** A string such as `123456` reads as
  a count or an id. Only zero-led codes and letter-digit codes count as
  one-use codes.
- **Re-routing business-logic cells** to the `business_logic` lane. See extra
  issues.
- **`docs/PROWL_ARTEX_PARITY.md`** is left to the coordinator.
