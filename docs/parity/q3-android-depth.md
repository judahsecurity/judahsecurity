# Q3: Android depth (API endpoints, DEX code anchors, static facts, device playbook)

Rows: E60, E61 (depth beyond N2/g1), E93 (new: Android device playbook).
ARTEX (`agent/android_ingest_tool.go`, `android/dex.go`, `android/staticfacts.go`,
`android/signing.go`, `android/split.go`, `skills/android-device/SKILL.md`,
commits 42b20e8d, f51cd1b1, 786b6af0, d25ae584, 4a7d04d1) was read for
behaviour only. The API list, heuristics, pack text and code are Prowl's own.

| # | Item | Row | Status |
|---|------|-----|--------|
| 1 | Backend API endpoints from the APK, scope-checked, web coverage cells | E61 | DONE |
| 2 | DEX code anchors for risky platform APIs | E60 | DONE |
| 3 | Static facts: signing, frameworks, APK sets, meta-data, backup rules, task affinity, FileProvider paths | E60/E61 | DONE |
| 4 | `android_device` playbook, pushed when ADB access is on | E93 | DONE |

## 1. API endpoints (E61)

`backend/app/services/android/endpoints.py` builds `surface["api_endpoints"]`
from three sources:

* absolute URLs found by the extractor (dex strings, resources, assets,
  native strings): userinfo, query values and fragments dropped, query names
  kept; static files and bare origins skipped;
* Retrofit 1/2 route annotations read from the DEX (`@GET("...")`,
  `@HTTP(method, path)`, with `@Path` / `@Query` / `@Field` / `@Body`
  names), joined to the base URLs the way Retrofit resolves them;
* dex strings that look like relative API paths (an `api`, `vN`, `rest`,
  `graphql`, `rpc` segment or a `{template}`; MIME types, class paths and
  file paths rejected), joined the same way.

Base URLs are the constant arguments of `Retrofit.Builder.baseUrl` /
`RestAdapter.Builder.setEndpoint` when present, else first-party URLs whose
path looks like an API root (at most 4). Without a base, relative routes are
listed in `api_paths_unresolved`. `:id`, `%s`, `%d` become `{id}` /
`{param}`. At most 400 endpoints; the rest are counted (`api_endpoints_dropped`,
plus a `limits.notes` line).

`ingest_android_surface` (`android_ingest.py` + `agent/android_depth.py`):

* every endpoint host goes through the **organization target scope**
  (`target_scope.OrgTargetScope`: never-list, asset block/allow rules, RoE
  `scope_in`/`scope_out`, RoE-without-document refusal, hosts the inventory
  marks out of scope, in-scope assets and exemptions), extended with this
  run's scope hosts. Unreadable scope fails closed;
* in scope and admitted by the **organization** scope: an `API_ENDPOINT`
  asset (value = URL template, `discovery_source=android_surface`,
  `metadata_.android_endpoint`, `seen_in_apps`; at most 200 new per ingest);
* in scope only through the run's hosts: cells, but no organization asset
  (`api_endpoints_run_scope_only`), see bug 7;
* third-party SDK hosts and refused hosts: **discovered, not tested**, on the
  app asset (`metadata_.android_surface.discovered_not_tested`, first 150,
  plus the total) and in the tool result; never assets or cells;
* web coverage cells per in-scope endpoint (`source=android_static`,
  identity `anonymous`, method from the annotation, else `GET` with "HTTP
  method not known from the APK" in the reason): `surface_review` (route),
  `authz` on the endpoint, `authz` per path placeholder (IDOR),
  `input_boundary` per path / query / body name (injection, at most 6 per
  endpoint) and `ssrf` per URL-like name (`url`, `callback`, `redirect`,
  `webhook`, `image`, `host`, `path`...). At most 800 endpoint cells per
  ingest; the number left out is returned (`depth_cells_omitted`) and said in
  the tool note.

These are ordinary web cells: web specialists lease them and they count for
completion like any other web cell.

## 2. DEX code anchors (E60)

`backend/app/services/android/dex_code.py`, a bounded bytecode reader on top of
the existing string-table pass. It walks `class_defs` -> `class_data` ->
`code_item`, sizes every Dalvik instruction (payload pseudo-ops included) and
records each `invoke-*` of a listed API with the caller class / method /
source file, app vs library (`androidx`, `okhttp3`, `com/google`, ...), and
the constant argument when a `const-string` / `const*` loaded the argument
register within 12 straight-line instructions with no write or branch in
between (a lead, not data flow). Constants matching the platform secret
detectors are withheld.

The list (`RISKY_CALLS`, written for Prowl): WebView (JS bridge, JavaScript,
file / content / universal file-URL access, mixed content, remote debugging,
`loadUrl`, `evaluateJavascript`, `SslErrorHandler.proceed`); TLS trust
(custom hostname verifiers / socket factories, `SSLContext.init`); process
execution (`Runtime.exec`, `ProcessBuilder`); dynamic code (`DexClassLoader`,
`PathClassLoader`, `InMemoryDexClassLoader`, `System.load*`,
`createPackageContext`); crypto (`Cipher`/`MessageDigest`/`Mac`/
`KeyGenerator`/`SecretKeyFactory.getInstance`, `SecretKeySpec`,
`IvParameterSpec`, `PBEKeySpec`, `SecureRandom.setSeed`, `java.util.Random`);
storage (`getSharedPreferences`/`openFileOutput`/`openOrCreateDatabase` with
their mode, external storage, `File.setReadable/Writable`, clipboard);
intents (action intents, broadcasts, `PendingIntent.get*` with flags,
`setResult`); SMS / telephony (send SMS, device / subscriber identifiers);
`android.util.Log`.

Concrete **issues** come from the constant alone: `ecb_mode`,
`weak_cipher`, `weak_digest`, `static_key` / `static_iv` (bytes from an array
literal, `String.getBytes` on a constant, or `Base64`/`Hex.decode` of a
constant), `world_readable_mode` / `world_writeable_mode`,
`world_readable_file`, universal / file-URL access and debugging set to
true, `mixed_content_always_allow`, `pending_intent_without_mutability_flag`
/ `mutable_pending_intent`, `code_from_external_storage`, `su_invocation`,
and from method bodies: `trust_all_certificates` (an `X509TrustManager`
whose `checkServerTrusted` only returns) and `accept_all_hostnames` (a
`HostnameVerifier.verify` that returns constant true).

Limits: id tables capped at 65 536 (string ids 1M), 60 000 classes per dex,
65 536 code units per method, 24M code units per package, per-string read
1 KiB with a scan budget; damaged classes / methods are counted
(`classes_unread`, `methods_unread`) and every stop sets `truncated` or a note.

Ingest uses the anchors two ways (`android_depth.seed_depth_cells`):
existing app-level review cells (`webview`, `insecure_storage`,
`weak_crypto`, `insecure_logging`, `native_code`) get `code_anchors` and a
"code: ..." reason suffix; `insecure_tls` (static + device when an issue
exists), `runtime_exec`, `implicit_intent` and `sms_telephony` get their own
`android_static` cells when app code calls them.

## 3. Static facts (E60/E61)

`backend/app/services/android/static_facts.py`, in `surface["static_facts"]`:

* **signing**: v1 (`META-INF/*.SF` + PKCS#7 `.RSA/.DSA/.EC`), v2, v3, v3.1
  (APK Signing Block pairs); per certificate subject, issuer and SHA-256 (a
  small DER reader, no validation); `debug_certificate` when the subject CN
  is the SDK's "Android Debug"; risks `debug_certificate`,
  `v1_only_signature` (v1 only and minSdk < 24), `unsigned`;
* **frameworks**: Flutter, React Native (Hermes), Xamarin/.NET, Cordova,
  Capacitor, Unity, NativeScript by file markers, with a note on where the
  logic lives (added to anchor cell reasons);
* **APK sets** (`.apks`, `.xapk`, `.apkm`): the base APK and up to 16 splits
  are read under one shared read budget and merged (components, deep links,
  providers, hosts, URLs, secrets, native libraries, code anchors,
  endpoints); `splits` lists them. An `.aab` is refused with a bundletool
  hint (its manifest is protobuf);
* **meta-data**: application and component `<meta-data>`; values matching a
  secret detector or under a key-like name are fingerprints only;
* **backup**: `fullBackupContent` and `dataExtractionRules` files resolved
  through `resources.arsc`, rules per section, risks (everything backed up,
  whole `root`/`sharedpref`/`database`/`file` domain included, cloud backup
  without the encryption requirement);
* **task affinity**: `taskAffinity`, `launchMode`, `allowTaskReparenting`
  rows and risks (`allow_task_reparenting`, `foreign_task_affinity`,
  `single_task_with_affinity` on exported activities);
* **FileProvider paths**: the `android.support.FILE_PROVIDER_PATHS` file of
  each provider, entries typed, `root-path` or a `""`/`.`/`/` path marked broad.

Cells: `insecure_config` (`/signing/<risk>`), `backup_rules` (static +
device), `provider_access` (`/fileprovider/<authority>`, static + device),
`task_hijacking` (static + device, at most 10), `hardcoded_secret`
(`/metadata/<name>/<fingerprint>`). At most 300 depth cells per ingest,
omitted count returned. `summarize()` shows anchors, endpoints, signing,
frameworks, backup / task risks, FileProviders and splits.

## 4. Device playbook (E93)

`backend/app/services/agent/skill_packs/android_device/SKILL.md` (own text):
what to ask the operator when device access is off; same-build check
(`pm path`, `dumpsys package`, `sha256sum` vs `apk.sha256`); procedures and
closing evidence for exported components, deep links, providers /
FileProviders, storage, backup, WebView, logcat, TLS (observe, never bypass
without approval) and task hijacking; evidence and status rules; cleanup
owed before the run ends. Everything goes through the existing gated `adb`
tool.

Visibility (`agent/android_playbook.py`): pushed only when
`adb_access.enabled()` (`AGENT_ADB_ACCESS` + isolated sandbox) and
`AGENT_ANDROID_DEVICE_PLAYBOOK`: the full pack is appended to the
`mobile_device` / `mobile_static` specialist skill prompt
(`specialist_skills.skill_pack_for`) and a digest with
`load_skill('android_device')` goes into the main agent's tool documentation
(`prompts.get_phase_tools`). Off: nothing is pushed; the pack stays loadable.

## Flags

| Flag | Default | Effect |
|---|---|---|
| `AGENT_ANDROID_API_ENDPOINTS` | `true` | Endpoint assets and web cells on ingest (additive; ingest stays confirm-gated). |
| `AGENT_ANDROID_DEVICE_PLAYBOOK` | `true` | Push the device playbook when ADB access is on (inert while `AGENT_ADB_ACCESS` is off, its default). |

Code anchors and static facts have no flag: pure static analysis of the
uploaded file. The ARTEX profile does not touch these flags.

## API

No new routes or tables. Surface keys (schema still `android_surface.v1`,
additive): `code_anchors`, `api_endpoints`, `api_bases`,
`api_paths_unresolved`, `api_endpoints_dropped`, `static_facts`, `splits`,
`app.split`. Ingest result adds `run_scope_only_hosts`,
`host_assets_capped`, `host_records_omitted`, `api_endpoints_in_scope`,
`endpoint_assets_created`, `endpoint_assets_capped`,
`api_endpoints_run_scope_only`, `api_endpoints_discovered_not_tested[_total]`,
`depth_cells_omitted`, `review_cells_with_code_anchors`.

## Bugs found and fixed

1. `services/android/surface.py` `_Reader.read`: a corrupt deflate member
   raised `zlib.error`, which escaped and failed the whole extraction (and
   the tool). Now a `limits.notes` line.
2. `services/reverse/archive.py` `_read_member`: no exception handling at
   all (`BadZipFile`, `zlib.error`, `NotImplementedError` escaped `re_archive`).
3. `services/reverse/archive.py` `parse_dex`: each string searched for its
   NUL to the end of the file; ids sharing one long run made it quadratic
   (2 000 ids over a 2 MiB run: 4 s; the cap of 400 000 ids: minutes).
   Bounded by the declared length, cached by offset, work-budgeted.
4. `services/reverse/ipa.py` `_read`: `zlib.error` escaped.
5. `deploy/mcp-rea/server.py`: `_dex_classes` raised `IndexError` /
   `struct.error` on hostile offsets, which `handle` did not catch, ending
   the sidecar's server loop; unbounded NUL search per class; `_class_names`
   read dex members with no total cap or ratio check. Bounded, and any
   exception now fails the call, not the server.
6. `agent/android_ingest.py` `_scope` used the bulk-import scope only: an
   APK naming a cloud-metadata / loopback / `*.internal` host under an
   in-scope rule, a host the inventory marks out of scope, or any host while
   RoE is enabled without an accepted document, became an in-scope asset.
   Now `OrgTargetScope`.
7. Same file: a host admitted only through the run's scope hosts was
   created as an in-scope **organization** asset, widening every later run
   (including subdomains). Now it gets cells but no asset.
8. `surface.py` `_URL_RE`: `https://a.example@b.example/x` was recorded as
   `https://a.example` (wrong host, real host lost). Userinfo is now matched,
   dropped and the real host kept.
9. `surface.py` `_Collector`: URLs, hosts and secrets past their caps were
   dropped silently; now counted in `limits.notes`.
10. `surface.py` `dex_strings`: overlapping string offsets were rescanned per
    id (8 KiB each); now cached and budgeted. Duplicate zip entries (first
    wins) are now noted.

Not fixed here (owned by q1): `coverage_cells.seed_android_coverage_cells`
drops cells past `MAX_ANDROID_CELLS` / `MAX_COVERAGE_CELLS` without a count.
No code unpacks APK members to disk (the extractors read in memory; the
jadx sidecar writes only its own per-class output under a temp dir), so
there was no path-traversal surface to fix.

## Left out on purpose

* **Data flow.** Argument resolution is a short straight-line window; values
  built at runtime, passed through fields or across methods are not followed.
  Wide (long/double) parameters before a resolved argument shift registers
  and are not modelled.
* **Kotlin / Dart / JS logic.** Flutter, React Native and Xamarin apps are
  only flagged; their logic is not analysed.
* **Ktor / Volley / raw OkHttp route discovery** beyond the base-URL and
  `Request.Builder.url` constants.
* **`.aab` manifests** (protobuf) and **v4 signatures** (separate `.idsig`).
* **Certificate validation.** Certificates are parsed for subject and hash
  only; signatures are not verified.
* **No new UI.** The data is in the surface artifact, the tool result, the
  app asset metadata and the cells.
