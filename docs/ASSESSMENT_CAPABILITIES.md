# Application assessment capabilities

For execution-owned REST capture, typed mutation/delete recipes, and their
vulnerable/patched fixtures, see [Capture-to-proof testing](CAPTURE_TO_PROOF.md).

## PROWL migration into `/agent`

The Aegis agent now owns the assessment loop. The scoped browser and HTTP
primitives in `backend/app/services/agent/scoped_assessment/` were adapted from
the local PROWL assessment service (MIT license retained in that directory).
They run in Aegis's existing session-scoped tool manager and evidence ledger;
the PROWL service and Claude SDK are not needed to execute these tools. Aegis's
model provider remains configurable through its existing agent settings.

For scheduled autonomous assessments, the early recon pack also runs passive
Subfinder discovery when the saved `allowed_hosts` contract explicitly includes
a matching `*.domain` wildcard. Exact-host schedules skip this worker. Only
discovered hosts covered by that saved scope become `discovered_host` observations
and ready `web_recon` hypotheses. Discovery alone does not mark a host live or
publish a finding. HTTPX live-host leads preserve the observed scheme
and port so subsequent specialist work targets the service actually seen. The
observation, hypothesis, and specialist outcome appear in the run timeline.
Completed Subfinder work is eligible for the existing costed-snapshot recovery
path; an interrupted or unreceipted action still requires reconciliation.

| PROWL MCP tool | Aegis `/agent` capability |
|---|---|
| `recall_assessment_memory` | `search_memory` plus target-specific Palace wakeup |
| `browser_map`, `browser_crawl`, `browser_inspect_js`, `browser_check_xss` | `scoped_browser_assessment` with `operation=map`, `crawl`, `inspect_js`, `check_xss` |
| `http_get`, `http_compare` | `scoped_http_get`, `scoped_http_compare` |
| `http_query_probe`, `http_body_probe`, `http_sqli_boolean`, `http_authz_owner_only` | `scoped_query_probe`, `scoped_body_probe`, `scoped_numeric_sqli`, `scoped_owner_only` |
| `submit_candidate`, `get_candidate` | `submit_finding_candidate`, `get_finding_candidate` |
| `save_threat_model`, `get_threat_model` | `build_threat_model` / `update_threat_model`, `get_threat_model` |
| `list_coverage`, `record_coverage`, `update_coverage` | `get_coverage`, `record_surface_coverage` (updates existing rows and cells) |
| `assessment_summary`, `complete_assessment` | `scoped_assessment_summary`, `complete_scoped_assessment`; the orchestrator also blocks full completion while scoped coverage is open |
| `verify_candidate`, `publish_finding` | `independent_verify` / `record_verify_verdict`, then `create_finding` after proof validation |

The browser returns action-linked paths, parameter names, response hashes, and
evidence IDs. Request values and response bodies from captured XHR/fetch calls
remain in session-private state for bounded replay. A verifier must capture a
fresh exchange; it cannot reuse the hunter's private exchange. Browser map,
crawl, and JS inspection also return observed directory candidates, offline
technology signals, specialist suggestions, and suggested coverage checks.
Set `AEGIS_WAPPALYZER_ROOT` to a separately installed Wappalyzer engine for
offline technology matches; the tool reports `unavailable` otherwise. Chromium
uses Aegis's `CHROME_BIN` fallback and sandbox setting.

The assessment request can supply up to eight approved POST replay paths and
eight exact owner-only resources with two named identities. These rules are
operator input, not agent tools. A session permits at most 40 scoped GETs and
10 scoped POST probes. Exploratory differences remain leads. A confirmed SQLi,
owner-only access, public directory index, or browser XSS candidate requires a
fresh independent verifier record before Aegis permits publication. Coverage
cannot be marked clean with an unrelated scoped receipt.

This phase extends Judah's in-product tool manager, engagement brain, task graph,
identity registry and execution evidence store. It does not launch Hadrian,
Vespasian or Titus as external scanners. Their design concepts informed the
identity matrix, passive operation inventory and candidate-first JS pipeline.

## Architecture and guarantees

| Component | Responsibility |
|---|---|
| `assessment_sessions.py` | Sessions keyed by identity name and exact origin; role/tenant metadata, explicit anonymous context, URL-aware cookies and isolated browser state |
| `authorization_engine.py` | Explicit allow/deny/unknown expectations, matrix expansion, per-cell verdict/evidence and coverage |
| `runtime_mapper.py` | Bounded request normalization, stable operation IDs, protocol fidelity, provenance and graph hypotheses |
| `js_intelligence.py` | Same-origin bounded script/import/map collection, static leads and redacted provider candidates |
| `proof_engine.py` | Trusted `ProofStrategy` evaluators, fresh canaries, ordered execution artifacts and immutable workflow receipts |
| `assessment_capabilities.py` | Thin agent-tool adapters that reuse `_http_exchange`, the browser service and engagement state |

All mutable engines, credentials, plans and receipts are scoped by organization
and assessment session through `SessionValue`. Registering `user_a` on host B
does not replace its session on host A. Registry inputs are copied, and named
requests cannot override registered credential headers, Cookie, Authorization
or Host. Cookie rotation is retained per entry. An HTTP 403 does not imply the
whole identity session has expired; an explicit identity check establishes the
principal, and proof runs recheck accounts before testing.

Browser identity contexts start fresh, receive only the selected origin's
storage/cookies, block cross-origin HTTP and WebSocket requests, and disable
service workers. This requires Playwright >=1.48. Browser state export alone
never marks an identity authenticated. Cross-origin SSO/application dependencies
require separately configured contexts; they are not silently credentialed.

Evidence records expose read-only snapshots of execution-owned data, retain
redacted bodies beyond the agent preview, and optionally persist through the
existing `AEGIS_EVIDENCE_DIR`. Proof receipts are frozen and bind ordered artifact
IDs to hypothesis, operation, parameter, attacker identity, candidate revision and
verifier run. The receipt binds the claimed operation URL to the actual controlled
object URL used by that run, so fresh fixtures can have new IDs without accepting
evidence from unrelated endpoints. A hunter proof cannot issue a publication receipt. Matrix candidates
require a fresh workflow receipt in the independent verifier. Later inconclusive
or refuted verification revokes publication and reopens the cell.

## Operator workflow

1. Register the supplied user A, user B, admin and tenant sessions with
   `register_test_identity(name, target, cookies, headers, storage_state, role, tenant)`.
   Use `check_test_identity(identity, url, field, expected)` against a known
   identity endpoint. Account principals must be distinct for cross-user proofs.
2. Use `browse_as_identity(identity, url, actions)` to observe legitimate actions.
   Existing HTTP replay and crawl samples also feed the mapper. For externally
   captured request dictionaries, call `map_application_traffic(requests, identity)`.
3. Read operation IDs from the returned `engagement_brain.application_operations`.
   Call `generate_authorization_matrix` with explicit expectations, for example:

   ```json
   {
     "operation_ids": ["<observed PATCH operation ID>"],
     "identity_names": ["user_b", "anonymous"],
     "expectations": [
       {"operation_id": "<observed PATCH operation ID>", "identity": "user_b", "expected": "deny"}
     ]
   }
   ```

   Roles and tenant labels do not invent an access policy. Unspecified expectations
   are blocked. There is one operation-level cell and one for each observed input
   (`query:name`, `body:name`, `variable:name`). Input expectations are independent.
4. Run a controlled REST JSON proof with the returned hypothesis ID. Example:

   ```json
   {
     "hypothesis_id": "<matrix hypothesis ID>",
     "plan": {
       "strategy": "authorization_mutation",
       "controlled_resource": true,
       "target": "https://app.example.test/objects/1",
       "owner_identity": "user_a",
       "object_path": "/id",
       "value_path": "/marker",
       "setup": {
         "method": "POST", "url": "https://app.example.test/objects",
         "body": {"marker": "before"}
       },
       "attack": {
         "method": "PATCH", "url": "https://app.example.test/objects/{{object_id}}",
         "body": {"marker": "{{nonce}}"}
       },
       "verify": {"method": "GET", "url": "https://app.example.test/objects/{{object_id}}"}
     }
   }
   ```

   The engine generates the nonce. Confirmation requires that the distinct owner's
   later read of the same object contains the fresh attacker-written value. An
   unchanged value refutes that mutation attempt. Unexpected state or failed
   controls remain inconclusive. Numeric role changes need a dedicated strategy;
   this string-canary recipe must not be used to claim privilege escalation merely
   because a marker field was writable.

   `authorization_read` instead requires setup to persist and return `{{nonce}}`,
   a GET attack, a distinct attacker-owned GET `control`, and owner GET `verify`.
   The canary cannot be supplied in the attack/control/readback requests, preventing
   reflection from masquerading as disclosure. Both object ID and fresh canary
   must be observed in the attacker response. An absent canary is inconclusive.

   Use disposable, operator-owned fixtures. This proof tool does not delete setup
   objects automatically; the existing `run_assessment_workflow` supports explicit
   cleanup requests and resumable sequences. Scope cleanup to the created fixture.
5. Submit a finding candidate referencing this hypothesis and its actual impact.
   An independent verifier can call `run_authorization_proof(hypothesis_id)` without
   resupplying the registered plan. It must submit the new receipt's exact
   `evidence_ids` and `proof={"kind":"workflow","run_id":"<fresh receipt run_id>"}`
   to `record_verify_verdict`. Normal publication gates still apply.
6. `get_assessment_coverage` returns counts and rows by hypothesis, identity,
   tenant, input and operation. `get_coverage` includes it alongside legacy
   inventory coverage. Tested describes an executed proof, not completeness of
   the whole application. Omitted cells remain untested or blocked.

## Runtime and JS discovery

The runtime mapper distinguishes REST, GraphQL queries/batches, WebSocket
handshakes, gRPC-Web method paths and SOAP envelope/actions. It preserves exact
paths rather than guessing that numeric segments are interchangeable. GraphQL
operation identity includes the query fingerprint, avoiding collapse of distinct
operations at `/graphql`. Query values, body values and credentials are excluded
from the inventory. Recorded parameter names are retained.

Browser request hooks run before login and application actions. Capture is bounded
at 200 HTTP requests per browser call; the merged inventory is bounded at 1000
operations. Each operation seeds a task-graph hypothesis. Source JS hints are
explicitly marked as discovery; they do not establish a request method or runtime
reachability even when a provisional GET operation is used for scheduling.

`collect_js_intelligence(url, identity, max_files=20)` uses the existing HTTP
transport, disables redirects and permits only the initial origin. It collects
inline/external scripts, literal JS imports/chunks and linked source maps with
`sourcesContent`. Each response is capped at 1 MiB during streaming and the file
budget is capped at 50. It extracts endpoint hints, GraphQL operation names,
WebSocket URLs, feature flags, internal hostnames, local/session storage names,
cloud storage references and secret candidates. Missing maps, blocked dependencies
and exhausted budgets appear in `gaps`.

Secret values stay in the session's JS engine, are excluded from candidate output,
and are redacted in execution artifacts. Current provider recognizers cover
GitHub, Stripe and AWS access-key identifiers, plus generic assignment candidates.
An AWS access-key ID is not sufficient to authenticate and is never a finding.

Provider validation is disabled by default. Trusted application code can configure
`manager._secret_validation_policy = {"enabled": True, "providers": [...]}` and
register an async callback in `manager._js_intelligence.validators[provider]` after
initializing the engines. Callbacks must use fixed provider endpoints, a read-only
identity/metadata action, and execution evidence; never construct a destination
from untrusted JavaScript. The wrapper enforces a 10-second timeout and requires
an evidence ID for valid/invalid results. The agent's
`validate_js_secret_candidate(candidate_id)` cannot enable this policy. Even a
valid credential result remains a candidate requiring impact assessment and
independent confirmation. No bundled live provider calls are enabled here.

## Operator artifacts: HAR, Android APK, Ghidra, bbot

Upload a file for a conversation with `POST /api/v1/agent/sessions/{id}/artifacts`
(multipart `file`, optional `kind=har|apk|binary`); `GET` lists, `GET .../{artifact_id}`
downloads, `DELETE` removes. Files are stored per organization and session under
`AGENT_ARTIFACT_DIR` (default `$AEGIS_EVIDENCE_DIR/agent_artifacts`), mode 0600, and the
agent refers to them only by `artifact_id` (`list_session_artifacts`). Tool code lives in
`artifact_tools.py`, `har_traffic.py`, `android_surface.py`, `ghidra_headless.py` and
`bbot_recon.py`; the capabilities are modelled on ARTEX (independent Python code).

* **HAR.** `import_har(artifact_id, identity, register_session)` records in-scope
  entries as redacted `http_exchange` evidence (`source=har_import`, searchable),
  keeps their non-credential request in the replay vault, maps operations and adds
  API-shaped requests to the capability map's `api_samples`, so
  `list_captured_requests`/`mutate_captured_request` (or `sample_ref=<evidence_id>`)
  work on them. Out-of-scope entries are not recorded as traffic; one `har_import`
  evidence record lists them (method, host, path) as skipped. Imported traffic does
  not enter the execution-owned capture store directly:
  `replay_har_entry(evidence_id, identity)` resends it through `_http_exchange`
  (scope, write rules, request budget, identity registry; credential and routing
  headers dropped, GET/HEAD/OPTIONS unless `allow_state_change`), and a 2xx replay as
  a named identity becomes an ordinary capture. `export_har(host, limit)` writes the
  run's redacted traffic as HAR 1.2 into a session artifact;
  `GET /agent/sessions/{id}/traffic.har` does the same from persisted evidence. The
  existing `POST /agent/sessions/{id}/har` (identity capture inbox) is unchanged.
* **Android APK.** `analyze_apk_surface(artifact_id)` is offline: a pure-Python AXML
  reader (manifest and `res/xml`), DEX `string_ids`, the `resources.arsc` string pool
  and bounded text scans. It reports exported components (explicit and effective),
  deep links, permissions, debuggable/allowBackup/cleartext, network security config
  (cleartext, pins, user-CA trust), hosts (third-party tagged), URLs, API paths,
  redacted secrets and native libraries. Only hosts inside the run scope (and URLs on
  them) become observations and cards; everything else is intel. Device-only checks
  are listed as `requires_device` leads. `register_assets=true` adds in-scope hosts to
  the asset inventory. androguard/apktool/jadx are not required. Skill pack:
  `android_surface`.
* **Ghidra.** `analyze_binary_ghidra(artifact_id, member)` (member = a path inside an
  uploaded APK such as `lib/arm64-v8a/libx.so`) runs `analyzeHeadless` with the
  read-only `ghidra_scripts/ProwlExport.java` post-script and returns a review prior:
  dangerous imports, ranked functions (JNI entry points, parsers, sinks), URLs and
  redacted secrets in strings. Ghidra is not in the main image. Enable the isolated
  runner (internal network, no egress, read-only root, caps dropped):
  `GHIDRA_RUNNER_TOKEN=... GHIDRA_SHA256=<release sha256> docker compose -f
  docker-compose.yml -f docker-compose.ghidra.yml up -d --build`. With both values in
  `.env`, `scripts/push-to-ec2.sh` (and the production deploy workflow) adds the
  overlay automatically and builds `ghidra-runner`. Or set
  `AGENT_GHIDRA_HEADLESS` to a local `analyzeHeadless` (JDK 21). Unconfigured, the
  tool returns `installed: false` with these steps. Skill pack: `ghidra`.
  Analysed projects are kept for a day so David can search and decompile them
  (`AGENT_GHIDRA_CACHE_DIR`, `AGENT_GHIDRA_CACHE_HOURS`; the runner keeps them on its
  `ghidra-projects` volume). Update the runner together with the backend.
* **Default-credential checks (opt-in).** bbot's `default-passwords` preset (portscan +
  fingerprintx + legba + medusa) tries only well-known default and weak credentials against
  services it finds, never a real user's password. It is off unless an organization admin sets
  `allow_password_checks` in Rules of Engagement **and** the operator ticks the box when starting
  the David run; the backend re-checks the org setting on every call, so David cannot enable it
  alone. It needs the aggressive noise profile and writes allowed. On an offline runner, point
  `AGENT_BBOT_CRED_WORDLIST` (combined `user:pass`) and `AGENT_BBOT_SNMP_WORDLIST` at local files;
  otherwise legba/medusa fetch their default lists over the network.
* **bbot.** `run_bbot(targets, preset)` runs bbot only with `subdomain-enum`
  (`-rf passive`, third-party sources only) or `web-basic` (`--strict-scope`), only on
  targets inside the run scope (the apex of a `*.domain` entry only for passive), with
  a private `HOME`, a timeout and `--no-deps`. NDJSON events are reduced to typed
  fields; only `scope_distance == 0` events whose host also passes the run scope feed
  observations; FINDING text stays an inert quoted string. The backend image ships bbot
  (AGPL-3.0, run unmodified as a subprocess) pinned by `BBOT_VERSION` in its own venv
  (`/opt/bbot-venv`). A build-time dry run of both presets installs their module
  dependencies into `AGENT_BBOT_HOME` (`/opt/bbot-home`, passed as `-c home=`), so scans
  run with `--no-deps` as appuser. Elsewhere, install bbot yourself or set
  `AGENT_BBOT_PATH`; missing, the tool returns `installed: false`. Skill pack: `bbot`
  (also given to the `web_recon` specialist).

## Protocol testing: GraphQL, WebSocket and gRPC

`backend/app/services/agent/graphql_assessment.py`, `graphql_subscriptions.py`,
`websocket_assessment.py` and `grpc_assessment.py` add protocol-aware agent tools (catalog, phases, planner docs
and specialist grants in `protocol_common.py`; mixed into `ASMToolsManager` through
`protocol_assessment.py`). Every request follows the same controls as the HTTP
probes:

- **Scope**: `assert_url_in_scope` on the HTTP(S) equivalent (`ws://` -> `http://`,
  `wss://` -> `https://`, gRPC targets as `http(s)://host:port`). State-changing sends
  follow the operator write rules (`assert_method_allowed`): GraphQL mutations and
  array batches need POST, WebSocket message sends count as POST on the socket path
  (a handshake with passive receive is a GET; GraphQL subscriptions always send
  `connection_init` and `subscribe`, so they need POST), and every gRPC call,
  reflection and streams included, is a POST. GraphQL queries fall back to GET (`?query=`, with
  `Apollo-Require-Preflight`) when POST is not allowed.
- **Metering and proxy**: GraphQL and gRPC-Web go through `_http_exchange` (budget
  hooks, `assessment_httpx_options()`, egress governor). WebSocket handshakes and
  messages (GraphQL subscription frames included: `connection_init`, `subscribe`,
  `pong`, `complete`/`stop`) and native gRPC calls take one request-budget unit and
  one governor slot each (`protocol_common.metered`); each further request message
  on a gRPC client/bidi stream takes one more budget unit; they use `AEGIS_ASSESSMENT_PROXY_URL` and the
  assessment CA bundle (`websockets` `proxy=`/`ssl=`, gRPC `grpc.http_proxy` and
  root certificates) and never the process proxy environment.
- **Evidence**: each exchange is an `http_exchange` record with a `protocol` field
  (WebSocket: handshake status, headers, sent and received frames; GraphQL
  subscriptions: `protocol: graphql_subscription`, negotiated sub-protocol, sent frames
  with connection_init credentials redacted, events and the stop reason; native gRPC:
  `POST /pkg.Service/Method`, JSON request/response (lists for streams), call type,
  message counts, `status` = HTTP equivalent of the gRPC code with `grpc_status` kept). Comparison tools add a `scoped_protocol_proof`
  record whose `proof_confirmed` the verifier gate (`EvidenceStore.validate`) accepts
  like the other scoped proofs. Tool outputs are fenced by the content shield.

| Tool | What it does |
| --- | --- |
| `graphql_introspect` | Introspection; when disabled, bounded field-suggestion probing ("Did you mean", selection-set and required-argument errors, 12 requests max) recovers root fields, object types and arguments. |
| `graphql_operations` | Schema-aware query/mutation/subscription documents with typed variable templates; ID-bearing operations first; subscription rows name `graphql_subscribe`. No traffic. |
| `graphql_request` | One operation as an identity. |
| `graphql_authz_compare` | Same query or mutation as the owner, other identities and anonymous. Reads: proof when a non-owner receives the owner's distinctive values (supplied variables, envelope fields and values anonymous also sees are excluded). Mutations: proof only through `readback={query, marker}`: the marker is absent from the owner's readback before, present after another identity's mutation. |
| `graphql_idor_probe` | Swaps an ID variable (or JSON pointer) through up to 10 values; with `owner_identity` each value is read as the owner first and compared. |
| `graphql_injection_probe` | Baseline plus 8 payloads in one string variable: SQL error families and boolean differentials are leads; a computed product of fresh random factors (`{{a*b}}`, `${a*b}`) is proof. |
| `graphql_subscribe` | One subscription over WebSocket as an identity. Offers `graphql-transport-ws` and legacy `subscriptions-transport-ws` (`graphql-ws`) and follows the server's choice (`protocol=` forces one): `connection_init`/`connection_ack`, `subscribe`/`next`/`error`/`complete` with `ping` answered by `pong` (legacy: `start`/`data`/`stop`, `ka` ignored, `connection_terminate`). An identity's `Authorization` header is also sent in `connection_init` (redacted in evidence); `connection_params` takes non-credential extras. Caps: `max_messages` <= 50 events, `max_seconds` <= 30, 10 pongs, 2 MiB received. `field=` builds the document from the stored schema. |
| `graphql_subscription_authz_compare` | Subscribes as the owner, other identities and anonymous concurrently; once all are acknowledged an optional `trigger` operation (query or mutation over HTTP through `graphql_request`'s path, as the owner by default) makes the server publish. Events are compared like reads (subscription variables and anonymous-visible values excluded); `graphql_authz_compare` hands subscription documents to it. |
| `graphql_abuse_probe` | One request each: array batching (<=25), alias amplification (<=100), depth along a schema cycle (<=10). Hardening observations, never `proof_confirmed`. |
| `websocket_session` | Connects with an identity's cookies/headers and same-origin `Origin`, captures the handshake, sends messages, collects replies; returns a `capture_id`. |
| `websocket_replay` | Replays a capture, optionally as another identity, with `message`/`replace`/`set` (JSON pointer) mutations, and diffs the replies. |
| `websocket_authz_compare` | Same messages per identity on separate connections; greeting banners are excluded from the comparison. |
| `websocket_origin_check` | CSWSH: own origin, foreign origin and anonymous. `proof_confirmed` needs a cookie-authenticated verified identity, an accepted foreign-origin handshake that returns that identity's data, and a `SameSite=None` session cookie. |
| `grpc_list_services` | Server reflection (`grpc.reflection.v1`, then `v1alpha`), dependency resolution, services/methods (with `call_type`) and JSON request templates. `transport=auto` tries native gRPC, then gRPC-Web. With `descriptor_artifact_id` the descriptors come from an operator-uploaded `proto` artifact and no traffic is sent. |
| `grpc_invoke` | One call with JSON-mapped messages (`protobuf` `json_format`). Unary and server-streaming take `message`; client-streaming and bidi take `messages` (<= 25, native gRPC only). Stream responses are collected up to `max_responses` (<= 50) within `max_seconds` (<= 30) and 4 MiB, then the call is cancelled (`truncated`, `stop_reason`). gRPC-Web carries unary and server-streaming calls (all frames of the response body). |
| `grpc_authz_compare` | Same call per identity (unary or streaming; all collected stream messages are compared), compared like the GraphQL reads. |

gRPC without reflection: the operator uploads a `proto` session artifact (Agent page,
"Files for Prowl", or `POST /agent/sessions/{id}/artifacts` with `kind=proto`): a
compiled FileDescriptorSet (`protoc --include_imports --descriptor_set_out=x.pb
api.proto`; `.pb`, `.protoset`, `.desc`, `.binpb`), a `.proto` file, or a ZIP of
either (<= 200 members, 16 MiB expanded, path traversal skipped). FileDescriptorSets
need only `protobuf`. `.proto` source is compiled with `grpc_tools.protoc`
(`grpcio-tools` is in the backend requirements; `google/protobuf/*` well-known imports
resolve). Where it is not importable, the tool returns an error asking for a
FileDescriptorSet. `grpc_list_services` /
`grpc_invoke` / `grpc_authz_compare` take `descriptor_artifact_id`; the descriptors
are then reused for that target in the session.

Grants: `graphql_api` gets all of them; `api_authz`, `auth_logic` and
`business_logic` the request and comparison tools (`auth_logic` also the CSWSH
check); `injection`, `sqli` and `server_injection` the request and injection tools;
`app_mapper` the discovery tools; `independent_verifier` the request, comparison and
injection tools so proofs can be re-derived. A `proof_confirmed` result is still a
candidate: the independent verifier decides. Authorization proofs require identities
verified with `check_test_identity`, and the hunter must still show that the object
is private to its owner.

Dependencies: `websockets>=15` (proxy support), `grpcio`, `grpcio-reflection` and
`protobuf` (`backend/requirements.in`, `requirements.txt`,
`requirements-assessment-tests.txt`). All are imported lazily: without `grpcio`,
gRPC uses the gRPC-Web transport (`application/grpc-web-text`, needs only
`protobuf` and the `grpcio-reflection` message definitions); without `websockets`,
only the WebSocket tools fail. A `grpcurl` fallback was not added because its
traffic could not be metered or proxied like the native path.

Limits: GraphQL subscriptions run one subscription per connection (no multiplexing
of several operations) and only over WebSocket (no SSE / `multipart/mixed`
incremental delivery); a mutation compare across a subscription needs the server to
publish after the `trigger`, and events published before every connection is
acknowledged are missed. gRPC client-streaming and bidi run only on native gRPC
(gRPC-Web cannot stream requests), bidi requests are sent up front (no
response-driven interleaving), and gRPC-Web is `application/grpc-web-text` only
(binary `application/grpc-web+proto` is not covered). WebSocket frames are
JSON or text (binary is recorded base64) with no Socket.IO/STOMP framing helpers
beyond `socketio_idor.py`.

## Validation and remaining slices

Regression tests cover the pure engines and the real product tool manager through
HTTP fixtures, including stale verifier runs, account aliases, reflected canaries,
HTTP-200 patched controls, matrix isolation, immutable evidence and secret
redaction. An opt-in Chromium test checks real browser requests, distinct identity
cookies, GraphQL discovery and cross-origin blocking:

```sh
export PYTHONPATH=backend:harness:backend/packages/aegis_praetorium:backend/packages/asm_scanner_core
pytest backend/tests/test_assessment_*.py
pytest backend/tests/test_protocol_assessment.py
RUN_ASSESSMENT_BROWSER_TESTS=1 pytest backend/tests/test_assessment_browser_capture.py
pytest harness/tests
```

Remaining work is explicit: AST-based and computed webpack-chunk discovery;
multiplexed GraphQL subscriptions and SSE delivery, binary gRPC-Web, and WebSocket
sub-protocol framing (see the Protocol testing Limits above); SOAP mutation proofs;
business-workflow strategies; preconfigured provider validation adapters; durable
workflow-plan restoration and a frontend matrix view. REST JSON now supports captured
read, string, numeric, boolean and deletion proofs. Persistent snapshots retain the
task graph, bounded hypothesis leases and historical evidence references, but omit
credentials and executable receipt authority. Old receipts therefore cannot authorize
publication, and expired leases require reconciliation before another action.

The recommended next slice is a held-out two-tenant CRUD fixture pack with read,
update, delete and property-authorization variants, plus patched counterparts.
Use it to add typed property/delete strategies, cleanup and durable workflow
resumption, and measure verified recall and per-identity coverage through the
product-agent harness before expanding protocol breadth.

Design references: [Hadrian](https://github.com/praetorian-inc/hadrian),
[Vespasian](https://github.com/praetorian-inc/vespasian),
[Titus](https://github.com/praetorian-inc/titus), and
[Playwright WebSocket routing](https://playwright.dev/python/docs/api/class-websocketroute).
No source code from these Praetorian tools was copied.
