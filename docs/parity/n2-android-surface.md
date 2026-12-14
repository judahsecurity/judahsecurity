# N2: Android static surface, app assets, coverage entry vector

| # | Item | Row | Status |
|---|------|-----|--------|
| 1 | APK static surface extractor + `android_surface` tool | E60 | DONE |
| 2 | `ingest_android_surface` tool | E61 | DONE |
| 3 | `APP` (mobile application) asset type | T56 | DONE |
| 4 | Coverage cell entry vector, device-only cells | E62 | DONE |
| 5 | REA-style multi-format RE (jadx sidecar) | P52 | Design note only (see below) |

Idea source: ARTEX `android/surface.go`, `android/axml.go`,
`agent/android_ingest_tool.go`, `db/android_frontier.go`, migrations 0037/0038,
`skills/rea`. Independent Python implementation; no code, prompts or text copied.

## What shipped

### 1. Static surface extractor (E60)

`backend/app/services/android/axml.py`, `backend/app/services/android/surface.py`

Pure Python, standard library only. It never runs package code and opens no
network connection, so it can run in the backend or in a sandbox.

* **Binary XML decoder** (`axml.py`): string pool (UTF-8 and UTF-16),
  resource-id map (attribute names stripped by shrinkers are recovered from
  the android attribute ids), namespace / start / end element and CDATA chunks,
  typed attribute values (string, int, bool, float, reference). Every offset is
  bounds-checked, and string count, element count, depth and attribute count are
  capped. Malformed input raises `AXMLError`.
* **Light `resources.arsc` reader** (`ResourceTable`): global string pool plus
  the default value of each simple entry (normal, sparse, 16-bit offset and
  compact entries). Used to resolve `@string/app_name` and
  `@xml/network_security_config` to `res/xml/...xml`.
* **Manifest:** package, version code/name, min/target/compile SDK, requested
  and declared permissions, application flags (`debuggable`, `allowBackup`,
  `usesCleartextTraffic`, `testOnly`, `networkSecurityConfig`) with their
  effective defaults (`allowBackup` on by default; cleartext on below API 28),
  and every activity / activity-alias / service / receiver / provider with
  `exported`, `exported_effective` and `exported_reason`:
  * explicit `android:exported` wins (`explicit`);
  * an intent filter exports the component when targetSdk < 31
    (`intent_filter_default`); from 31 a missing explicit value makes the
    install fail, reported as `missing_explicit_exported` (not exported);
  * a provider without filters is exported when targetSdk < 17
    (`provider_legacy_default`).
* **Deep links:** every scheme x host x path combination of each filter's
  `<data>` elements as a URI pattern, with `browsable`, `auto_verify` (App
  Links) and the handling component.
* **Providers:** authorities, `grantUriPermissions`, read/write permissions,
  path-permission count, grant-uri paths.
* **Network security config:** found through the manifest reference (resolved
  with `resources.arsc`) or, failing that, by scanning `res/xml/*.xml` for a
  `network-security-config` root. Reports base and per-domain cleartext
  (nested domain-configs inherit), pin sets with expiry, trust anchors, and
  whether user CAs are trusted.
* **Endpoints:** URLs (http, https, ws, wss) from dex string tables (parsed,
  not grepped), the resource string pool and text-like files under `assets/`
  and `res/raw/`. Hosts are validated, namespace / documentation hosts are
  dropped, deep-link hosts are added, and about 80 third-party SDK host suffixes
  are tagged (`third_party`, `sdk`).
* **Secrets:** the platform's existing detectors (`content_shield` typed
  secrets and private keys, the `js_intelligence` generic credential pattern).
  Output carries only `secret_safety.secret_descriptor` values (fingerprint,
  redacted marker, length) and the source files, never the value.
* **Native libraries:** `lib/<abi>/*.so` with sizes and the ABI list.
* **Hostile-input limits:** max APK size (256 MiB), max members (20 000),
  declared total uncompressed size (2 GiB), per-member caps (manifest 8 MiB,
  arsc 32 MiB, dex 64 MiB x 16, res/xml 1 MiB x 300, assets 4 MiB x 500 and
  32 MiB total), a compression-ratio cap of 200:1 above 1 MiB (zip bombs), a
  192 MiB total read budget, reads capped at the declared size + 1 (a lying
  header is detected), encrypted members skipped. Each skip is listed in
  `limits.notes`.

Output: `extract_surface(path | bytes | file) -> dict` with schema
`android_surface.v1`:
`schema, apk{name, sha256, size, members, declared_uncompressed}, app{...,
effective{}}, permissions{requested, declared}, components[], deep_links[],
providers[], network_security_config, urls[], hosts[{host, third_party, sdk,
sources}], secrets[{kind, fingerprint, redacted, length, sources}],
native_libs{abis, libraries}, assets[], limits{notes, read_bytes}, errors[]`.
`summarize()` gives the compact model view.

Agent tool **`android_surface(path)`** (`backend/app/services/agent/android_tools.py`,
mixin on `ASMToolsManager`): reads an APK from the run's session workspace
with `session_workspace.read_file` (same path rules as the workspace browser:
uploads or `sandbox/`, `scripts/`, `artifacts/`; no `..`, absolute paths or
symlinks), extracts in a worker thread, saves the full document to
`artifacts/android/<package>-<sha12>.surface.json` and returns the summary.
Read-only for the platform; default confirmation policy `auto`.

### 2. `ingest_android_surface(path)` (E61)

`backend/app/services/agent/android_ingest.py`, tool in `android_tools.py`

Re-extracts the same workspace APK (a model-written JSON document is never
trusted) and then:

* registers or refreshes the org's `APP` asset `android:<package>` (T56), with
  version / SDK / sha256 / session in `metadata_.android_surface`;
* adds a host as a DOMAIN / SUBDOMAIN / IP asset only when it is in scope:
  the P13b import scope (`ImportScope`: in-scope org domains and IPs, netblocks,
  RoE `scope_in`, every RoE `scope_out` exclusion honoured, enforced RoE is
  authoritative) extended with this session's assessment scope hosts, and not
  a third-party SDK host. New assets get `discovery_source=android_surface` and
  `metadata_.seen_in_apps=[app asset id]`. Capped at 200 new assets per ingest;
* records each other host (out of scope or third-party, capped at 150) as a
  fact (`source=tool_output`, `origin=ingest`, `asset_ids=[app asset]`,
  observation scope host). With `AGENT_ANDROID_INGEST_FACTS=false`, or if the
  fact store refuses, the host is stored as an agent note
  (`category=android_host`) instead;
* seeds coverage cells on the run's engagement brain (item 4);
* audits `asset.ingest_android_surface`.

Re-ingest is idempotent (no duplicate assets, facts, notes or cells). The tool
writes platform data, so `tool_confirmation_policy` defaults to `confirm` for
it (`models/project_settings.py`). Orgs that saved their own policy map keep
it; add `"ingest_android_surface": "confirm"` there if wanted.

### 3. `APP` asset type (T56)

* `AssetType.APP` plus columns `bundle_id`, `app_name`, `platform`
  (`models/asset.py`); `main.py` migration list adds
  `ALTER TYPE assettype ADD VALUE IF NOT EXISTS 'APP'`, the three columns and
  an index on `bundle_id`.
* `services/app_assets.py`: value is always `<platform>:<bundle id>`
  (`android:com.example.shop`, `ios:...`). That form is never a hostname, so
  host-based scope (`in_scope_host`, `ImportScope`, asset frontier, session
  scope, egress allowlist) can not treat a bundle id like `com.example.shop`
  as a domain: the app asset is a **coverage-only scope root and grants no
  egress** (tested). `AssetCreate` normalizes APP assets the same way (value
  from `bundle_id` or `value`, platform default `android`) and rejects a value
  that is not a bundle id. `AssetResponse` has the three optional fields.
* Frontend: `components/assets/AppAssetCard.tsx` (name, bundle id, platform,
  version, SDK levels, package hash, "coverage only" badge) on the asset
  detail page and the asset drawer; the assets list has an `app` icon, color
  and a "Mobile App" type filter. The card reads the columns and falls back to
  `metadata_.app`, so it works without changing the assets list/detail route
  serializer (that route is owned by another phase; adding `bundle_id`,
  `app_name`, `platform` to its explicit dict is a one-line follow-up).

### 4. Coverage entry vector (E62)

`backend/app/services/agent/coverage_cells.py`, `engagement_brain.coverage_progress`

* Cells carry `vector` (`web` | `android_static` | `device`) and
  `requires_device`. `web` is the default and is **not** part of the cell id,
  so every existing id is unchanged; other vectors extend the id key. Old
  cells migrate to `vector=web, requires_device=false`; closing a cell by id
  keeps its vector.
* `seed_android_coverage_cells(brain, surface)`: host `android:<package>`,
  method = kind (`ACTIVITY`, `DEEPLINK`, `PROVIDER`, `MANIFEST`, `SECRET`...),
  test types `exported_component`, `deeplink`, `provider_access`,
  `insecure_config`, `hardcoded_secret`. Exported components, deep links and
  exported / grant-uri providers get an `android_static` review cell and a
  `device` runtime cell (`requires_device`); risky manifest / NSC flags and
  secrets get static cells. Specialist is `mobile_static` / `mobile_device`.
* Web specialists never lease non-web cells (`claim_coverage_cell_leases`).
* `coverage_progress` adds `static_open_cell_count`, `device_open_cell_count`
  and `coverage_by_vector`; `ready_to_complete_coverage` and the scoped
  assessment `complete` check ignore device-only cells. The summary line
  appends `device-only open=N` when there are any.
* Static cells are closed by the agent with
  `record_surface_coverage(coverage_cell_id=..., status=...)`.

## Flags

| Flag | Default | Effect |
|------|---------|--------|
| `AGENT_ANDROID_SURFACE_TOOLS` | `true` | Offer `android_surface` / `ingest_android_surface` (additive; ingest is confirm-gated). |
| `AGENT_ANDROID_INGEST_FACTS` | `true` | Out-of-scope / third-party hosts as facts; off: agent notes. |

The vector dimension has no flag: it is backward compatible (web ids
unchanged) and only changes completion for runs that ingested an APK.

## API

No new routes. Tools: `android_surface(path)`, `ingest_android_surface(path)`
(TOOL_PHASE_MAP: all phases; docs in the informational tools block). Service:
`app.services.android.surface.extract_surface / summarize`,
`app.services.agent.android_ingest.ingest_surface`,
`app.services.app_assets.upsert_app_asset`.

## 5. P52: REA-style multi-format reverse engineering (design note only)

Not built. The repository has no jadx / apktool image and this phase may not
pull one. The existing pieces it would use:

* **P22 MCP container profiles** (`mcp_containers.py`): an admin can register
  a profile whose image runs a stdio MCP server; it appears as `ctr-<profile>`
  for the session with no network, read-only rootfs, dropped caps and a
  memory limit. A jadx (or apktool / rea-style) MCP image registered there
  would need **no code change**, only an image the operator provides.
* **Input path:** the sidecar needs the APK. The cleanest route is the probe
  runner's per-task workspace (already mirrored to `sandbox/` in the session
  workspace): copy the uploaded APK into the task workspace, mount it
  read-only into the container, and pass the container path.
* **Suggested tool surface for such an image:** `open(path)` -> job id;
  `classes(job, filter)`; `decompile(job, class)`; `search(job, pattern)`;
  `manifest(job)`; `close(job)`. Output untrusted, clipped like the Ghidra
  tools, results recorded as facts with evidence ids.
* **Scheduling:** decompilation is minutes on large APKs; follow the
  `ghidra_analyze` pattern (bounded wait, then poll by job id; job ownership
  recorded per organization).
* **What stays here:** the pure-Python extractor remains the first pass and
  the coverage seeder; a decompiler only deepens a cell (e.g. reading the
  exported activity's `onCreate` intent handling) and closes static cells.

## Left out on purpose

* **iOS (.ipa) extraction.** The `APP` type accepts `platform=ios`, but there
  is no IPA parser (Info.plist / entitlements / ATS) yet.
* **Full `resources.arsc` semantics.** Only default-config simple values are
  read; configuration qualifiers, bags/styles and overlays are ignored (best
  effort, enough for labels and the NSC file path).
* **Device execution.** `device` cells are seeded and tracked but nothing
  runs them; they wait for a device/emulator lane (not in this repo).
* **Bare hostnames** without a URL scheme in dex strings are not reported
  (Java package names make them too noisy).
* **Outcome API split.** `run_outcome.build_outcome` reads the database, not
  the engagement brain, so the static/device split lives in
  `coverage_progress` (`get_coverage`, scoped assessment summary, run closure)
  rather than the outcome card.
* **Assets route serializer and list DSL** (owned by a concurrent phase) were
  not edited; see item 3.
