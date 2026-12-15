# Phase g1: traffic analyzers and engine items

Rows: T18, T70 (new), T71 (new), T72 (new), E75 (new), E46, E54, E60, E61,
E62.

ARTEX (`traffic/ai_surface.go`, `traffic/producer_consumer.go`,
`traffic/blind_diff.go`, `traffic/surface.go`, `db/coverage_frontier.go`,
commit `f90fb235` for the Android classes and device gating,
`agent/noise_profile.go`, `skills/ai-app-security`) was read for behaviour
only. No code, prompt text, skill text or word list was copied; the skill
pack is our own text.

Tests: `backend/tests/test_g1_traffic_analyzers.py`,
`backend/tests/test_g1_android_device.py`,
`backend/tests/test_g1_noise_profile.py` (plus one updated assertion in
`test_android_ingest.py` for the new Android cells).

## Read-only traffic analyzers

Four agent tools read traffic the session already recorded. That covers
backend requests and sandbox-relay exchanges, both of which are stored as
`http_exchange` evidence and indexed in `traffic_index.py`.

The tools:

- send no traffic;
- run in a worker thread;
- are scoped to the run's organization and session (they use the
  namespaced evidence store and refuse without an agent session);
- read at most 2000 exchanges per call and bodies up to 128 KB;
- cap their output.

Every output is framed as untrusted data by `content_shield`. The four
tools are also in `TARGET_CONTENT_TOOLS`, so their output is redacted and
injection-fenced too. Snippets pass `redact_sensitive` again.

The shared plumbing is in `traffic_analyzers.py`; the tool adapters are in
`traffic_analyzer_tools.py`, a mixin on `ASMToolsManager`.

| Tool | Module | What it returns |
|---|---|---|
| `traffic_surface(host, limit)` | `traffic_surface.py` | Per host, routes grouped by method and route template (id-like segments collapsed). Each route has a count, statuses, content types, query/body parameter names, credential header names, actors, sources and a sample id. Names only, never values. |
| `ai_surface(host, limit)` | `ai_surface.py` | Routes classified as `llm_chat`, `mcp_server`, `rag_ingest` or `agent_tools`. Also: indicators, observed model and tool names, credential header names, streaming, test vectors per category, and ready `execute_llm_red_team` / `execute_garak` calls (the `recommended_tools` field). |
| `object_flow(host, limit)` | `object_flow.py` | Producer-consumer leads across actors (`cross_actor_2xx_overlap`, `cross_actor_untested`, `same_actor`) with `state_changing` consumers flagged. |
| `blind_diff(baseline_ids, probe_ids, false_ids?, canary?)` | `blind_diff.py` | Boolean, timing and reflection oracles over recorded evidence ids. |

### AI surface details

Strong signals:

- JSON-RPC 2.0 bodies whose method is an MCP method;
- an `Mcp-Session-Id` header;
- a `messages` list of role objects, or `contents` parts;
- `prompt` together with `model`;
- `choices` or `candidates` objects in the response;
- known model-name prefixes;
- citations in a chat answer;
- embeddings responses;
- MCP `tools`, `resources`, `prompts` or `initialize` results;
- SSE token and tool-call streams.

Generic paths are weak signals: `/api/chat`, `/v1/messages`, `/documents`,
`/collections` and similar. A weak path counts only on a host that has
another strong signal, and is reported with a `weak_path:` indicator.

How the output feeds the LLM tools:

- When a route takes a single string field, the `execute_llm_red_team`
  call carries `message_field`.
- When it takes a messages list, the call carries a note that
  `llm_red_team` sends a single string, and `execute_garak` with an
  OpenAI-compatible or REST generator is suggested instead.
- Agent-tool surfaces get `tool_enumeration`, `ssrf_tool_abuse` and
  `excessive_agency` categories.
- MCP surfaces get a note that neither `llm_red_team` nor garak speaks MCP.

### Object flow details

Producers are ids in 2xx responses: JSON id fields, `Location` headers, and
UUID or hex values under any non-secret key. A response that only echoes
an id its own request carried is not a producer.

Consumers are path segments, query parameters and body fields.

Id typing and the JSON walk are reused from `value_flow.py`. Keys that look
like secrets (token, password, session, api key, csrf, signature, hash and
so on) are never followed.

Values are compared as HMAC digests under a random per-call key and are
never returned.

### Blind diff details

**Boolean oracle.** Two responses are alike when status and structure hash
match and token Jaccard similarity is at least 0.85. The structure hash is
built from JSON key paths, the HTML tag sequence, or line and word counts.
An anomaly needs at least two alike baselines, and every true probe and
every false probe on opposite sides. A plain divergence is never reported
as an anomaly.

**Timing oracle.** It uses the recorded duration and needs at least 2
baselines and 2 probes. A delay counts as consistent when all of these
hold:

- the median delta is at least 1.5 s;
- the median delta is at least 3x the baseline median;
- the fastest probe is at least 1 s slower than the slowest baseline.

An untimed exchange gives no verdict.

**Reflection.** The canary should start with letters or digits. Each hit
reports its context: `response_header`, `html_text`,
`html_attr_double/single/unquoted`, `script`, `html_comment` or `json`.

- For a verbatim hit, the tool lists the canary's meta characters that came
  back unescaped.
- For a hit where only the leading letters and digits came back, it walks
  the escapes (entities, `\uXXXX`, `%XX`, backslash) and lists only the
  meta characters that came back raw.
- A stem the baselines already contain is ignored.

### Supporting changes

**Traffic index: new `elapsed_ms` column.** The column is added with
`ALTER TABLE ... ADD COLUMN` on open and filled from the recorded
`response.elapsed_s`. That value is set by the backend `_http_exchange` and
by the probe-egress relay, after the governor's pacing wait. Streams
(websocket, socks_tcp, raw TCP/UDP) and legacy rows are NULL.

**Traffic index: new readers.** `scan(host, subdomains, oldest_first,
limit)` and `elapsed_ms(ids)`.

**Evidence store: actor fingerprint.** `record()` now stores `actor_fp` on
`http_exchange` records. It is `cred:<10 hex>`, an HMAC over the
Authorization, Cookie and API-key header values, taken before redaction
blanks them. The key is derived from `SECRET_KEY` and the session
namespace, so the fingerprint does not link across sessions and cannot be
reversed.

How an actor is resolved:

1. identity label (`id:<label>`);
2. `actor_fp`;
3. `credentialed`, for records from before g1 that sent credential headers;
4. `anonymous`.

**Evidence store: `peek_record(id)`.** It reads a record without adding it
to the in-memory cache, so a 2000-row scan does not evict the run's working
set.

## ai_app_security skill pack (E75)

`skill_packs/ai_app_security/SKILL.md` is our own text. It covers:

- mapping with `ai_surface` and `traffic_surface`;
- what counts as proof: a crossed boundary, never the model saying
  something;
- the out-of-band canary: plant it in the untrusted channel, trigger from
  another actor, and get a callback with the token;
- direct and indirect prompt injection;
- RAG ingestion and tenancy;
- agent tools and MCP (unauthenticated listing, server-side argument
  checks, `resources/read` traversal, session binding);
- output handling;
- "a refusal is a result" (a scoped negative `record_fact`);
- reporting.

The `agent_tools` specialist may now use `ai_surface`, `load_skill` and
`record_fact`, and its lane pack points to both.

## Android risk classes (E60, E61)

`ANDROID_TEST_TYPES` gains five classes: `insecure_logging`,
`insecure_storage`, `weak_crypto`, `webview` and `native_code`.

### New signals from the surface extractor

- **`code_signals`.** Dex string-table markers per risk class, for
  example:
  - `android.util.Log` and `printStackTrace`;
  - external storage, SharedPreferences and SQLite (mitigations such as
    EncryptedSharedPreferences and SQLCipher are listed as markers too);
  - DES, 3DES, RC4, AES/ECB, bare "AES", MD5, SHA-1, `java.util.Random`,
    allow-all hostname verifiers;
  - WebView, `addJavascriptInterface`, file-access settings and
    `onReceivedSslError`;
  - `loadLibrary` and dex class loaders.
- **Native-library strings.** Printable strings of the native libraries are
  scanned for URLs and secrets: at most 24 libraries, 16 MB each and 48 MB
  in total, one ABI per library name.
- **`debug_user_ca_trusted`.** Set when the network security config's
  debug-overrides trust user CAs.

### Cells seeded for every APK

Every APK gets app-level review cells:

| Class | Cells |
|---|---|
| logging, storage, WebView | A device cell always, plus a static cell when markers were found |
| weak crypto | A static cell |
| DEX/native secret review | A static `hardcoded_secret` cell |
| native code | A static cell, only when the APK bundles native libraries or loads code dynamically |
| debuggable build with debug user-CA trust | An `insecure_config` cell |

Re-ingesting an APK adds the new cells. Existing cells keep their status.

## Device-aware frontier gating (E62)

`device_gate.py` decides whether a device is configured for an
organization. A device counts as configured when ADB access is enabled
(`AGENT_ADB_ACCESS`, isolated sandbox) and the organization has at least
one enabled ADB endpoint.

When a device is configured:

- open `requires_device` cells block `ready_to_complete_coverage`
  (`coverage_progress`);
- they also block the scoped-assessment completion check;
- the exception is an app an operator waived, using the existing coverage
  waiver (`POST /agent/sessions/{id}/coverage-waivers`) on the app asset
  `android:<package>`.

New fields in `coverage_progress`:

- `device_configured`
- `device_blocking_open_cell_count`
- `device_waived_open_cell_count`
- `blocking_open_cell_count`

The summary says whether device cells block.

How the state is cached and kept fresh:

- It is cached per (organization, session) for 60 s.
- On the event loop, a stale entry is refreshed on a thread, the same
  pattern as the egress org profile.
- `ingest_android_surface` and `get_methodology_progress` prime the cache
  off the loop.
- Waiver and endpoint changes invalidate it.

The `ingest_android_surface` tool doc and its result note now state the
gating instead of "device cells never block".

## Noise profile prompt (E54)

E54 was marked HAVE because the egress governor paces traffic, but no
prompt told the agent the profile.

`noise_profile.py` renders the organization's active egress profile (the
runtime setting, else `AGENT_EGRESS_PROFILE`) as a code-owned block. The
block is appended to `commander_extras` (commander) and to every specialist
system prompt, before the untrusted-data rule.

What the block contains:

- per-scanner rate flags derived from the profile's rate and concurrency:
  nmap/masscan, nuclei, httpx, katana, ffuf, feroxbuster, gobuster, sqlmap,
  dalfox and wpscan;
- a rule for any other tool;
- a note that Prowl's governor paces its own HTTP tools, and probe-egress
  paces proxied sandbox HTTP(S);
- a note that raw scanners in the sandbox (nmap, masscan, raw TCP/UDP) are
  not paced by Prowl's governor, so the flags are the brake.

`passthrough` renders nothing, so prompts are unchanged by default.

## Flags

| Flag | Default | Effect |
|---|---|---|
| `AGENT_DEVICE_AWARE_COVERAGE` | on | Device cells block completion when a device is configured. Inert while `AGENT_ADB_ACCESS` is off (its default) or the org has no enabled endpoint. Turn off to keep the old "device cells never block" rule. |
| `AGENT_NOISE_PROFILE_PROMPT` | on | Noise profile block in commander and specialist prompts. Renders nothing for `passthrough` (the default profile). |

The four analyzer tools, the skill pack, the Android cells and the
`elapsed_ms` column are additive and have no flag.

## Behaviour changes

- **Android ingest seeds more cells.** Static runs now get review cells for
  weak crypto, the secret review and native code (when present), and these
  block completion like other static cells. Runtime review cells are device
  cells.
- **Device cells can block completion.** This happens only with a
  configured device; see Flags.
- **New fields on HTTP exchange records.** They carry `actor_fp` (a keyed
  hash, not a secret), and the index has a new column.

## Shared files touched

- `tools.py`: import, the `TrafficAnalyzerTools` mixin, tool registration,
  and a device-gate prime in `get_methodology_progress`.
- `prompts.py`: tool docs and the phase map.
- `content_shield.py`: the analyzers added to `TARGET_CONTENT_TOOLS`.
- `fireteam_service.py`: the `agent_tools` allowed tools and the noise
  block.
- `config.py`: two flags.
- `evidence_store.py`: `actor_fp` and `peek_record`.
- `traffic_index.py`: the `elapsed_ms` column and readers.
- Others: `engagement_brain.py` (`coverage_progress`), `coverage_cells.py`,
  `android/surface.py`, `android_tools.py`, `adb_access.py`,
  `asset_frontier.py`, `api/routes/agent_adb.py`,
  `scoped_assessment_tools.py`, `prompt_overrides.py`,
  `specialist_skills.py`.

No frontend or i18n changes. No `main.py` change (no new table or router).

## Left out

- **No UI for the analyzers.** They are agent tools only. The traffic
  workbench does not show `elapsed_ms` yet.
- **No surface hypotheses in the engagement brain.** `ai_surface` does not
  add hypothesis cards to the brain by itself. It returns ready tool calls,
  and the commander or the `agent_tools` specialist acts on them.
- **No pacing work.** The sandbox relay's recorded duration is used as
  recorded. `probe_sandbox/egress.py` is owned by another batch and was not
  touched.
- **Device waivers are per app asset.** They are not per cell, and there
  is no new waiver UI; the existing frontier waiver UI and API are used.
- **Actor fingerprints are not back-filled.** Records from before g1 fall
  back to the identity label, or to `credentialed` when they carried
  credential headers.
