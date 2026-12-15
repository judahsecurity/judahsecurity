# Phase b1 "REA sidecar live + IPA / WASM fallback"

Row: P52 (multi-format reverse engineering), PARTIAL -> **DONE**. Builds on
N7 (`docs/parity/n7-android-device.md`: sidecar, `re_decompile`, `re_archive`,
`re_sourcemap`), N2 (Android surface, secret detectors), P14a (MCP container
profiles, docker backend). ARTEX (`Dockerfile.mcp-rea`, `sandbox/rea`,
`skills/rea`) was read for behaviour only; nothing was copied.

| Item | State | Notes |
|---|---|---|
| 1. Live image build | Done | `prowl-mcp-rea:1` built here from `deploy/mcp-rea` on `eclipse-temurin:21-jre` (Ubuntu 26.04), jadx 1.5.7 pinned by SHA-256 |
| 2. Run through Prowl's MCP container path | Done | `re_decompile` -> P22 registry -> "rea" template profile -> probe-egress relay -> docker-backend dispatcher -> container. Decompiled source, evidence ids, org scoping and hardening verified; opt-in test |
| 3. IPA and WASM fallbacks | Done | `re_ipa`, `re_wasm` (pure Python), `re_archive` routes those inputs to them |
| 4. Parity doc | Done | P52 DONE, scorecard Platform 54 DONE / 1 PARTIAL, Total 155 / 1 |

## 1. Live build

Pinned release (now the Dockerfile defaults, so a plain build reproduces it):

| | |
|---|---|
| `JADX_VERSION` | `1.5.7` (latest release on github.com/skylot/jadx at build time) |
| `JADX_SHA256` | `1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3` (of `jadx-1.5.7.zip`, 74 766 896 bytes, downloaded once from the GitHub release and hashed here) |
| Base | `eclipse-temurin:21-jre` (one Docker Hub pull), Python 3.14.4 from the Ubuntu archive |
| Result | `prowl-mcp-rea:1`, 665 MB on disk; `id` -> `uid=65534(nobody)`; `jadx --version` -> `1.5.7` |

```bash
docker build -t prowl-mcp-rea:1 deploy/mcp-rea
# behind a TLS-intercepting build proxy (what this environment needed):
docker build --network host --secret id=build_ca,src=<proxy CA bundle> \
  --build-arg HTTPS_PROXY=http://127.0.0.1:<port> -t prowl-mcp-rea:1 deploy/mcp-rea
```

Build log: the archive check printed `/tmp/jadx.zip: OK`; the whole build took 19 s
after the base pull.

Dockerfile changes (all found by building it here):

- **Pinned defaults** for `JADX_VERSION` / `JADX_SHA256` (was 1.5.1 with an
  empty hash that failed the build). Changing the version still needs both args.
- **Apt over HTTPS**: Ubuntu sources are rewritten from `http://*.ubuntu.com`
  to `https://` before `apt-get update` (works everywhere; required behind
  HTTPS-only proxies).
- **Optional build CA as a BuildKit secret** (`--secret id=build_ca`): it is
  appended to a temporary bundle used only by apt and curl inside the one RUN
  step and deleted; it is never copied into a layer (verified: the image's CA
  bundle has the stock 112 certificates, `docker history` has no proxy).
- `curl` is no longer installed or purged (the Temurin image already ships it);
  only `python3` and `unzip` are added, `unzip` is purged afterwards.
- **Bug fixed: jadx did not start on a read-only root.** jadx resolves its
  config/cache dirs from the JVM's `user.home`, which comes from the passwd
  entry (`/nonexistent` for uid 65534), not `$HOME`, so every call failed with
  `FileSystemException: /nonexistent: Read-only file system` and `decompile`
  returned "jadx produced no output". The image now sets
  `JAVA_OPTS=... -Duser.home=/tmp`, `JADX_CONFIG_DIR=/tmp/.jadx/config` and
  `JADX_CACHE_DIR=/tmp/.jadx/cache` (inside the 64 MiB tmpfs). The N7 tests
  could not catch this: they ran the server against a fake jadx.
- `server.py`: a failed decompile now reports jadx's ERROR/exception lines
  (jadx logs them to stdout, so the old stderr-only message was empty).

The jadx zip and the image are not committed.

## 2. Live run through the MCP container path

`backend/tests/test_live_rea_sidecar.py`, skipped unless `PROWL_LIVE_DOCKER=1`
(needs the sandbox images from `test_live_docker_sandbox.py` and
`prowl-mcp-rea:1`, override with `PROWL_LIVE_REA_IMAGE`). It brings up its own
compose project (`prowlliverea`: `docker-compose.yml` +
`docker-compose.sandbox-docker.yml` + the lab overlay), creates org 1's
profile from `mcp_containers.template("rea")` in a sqlite registry, turns on
`AGENT_MCP_CONTAINERS`, writes the inputs into the real session workspace and
calls the real `ASMToolsManager.re_decompile`. Inputs are built in-test:

- **APK**: binary `AndroidManifest.xml` (`android_apk_builder.axml`) plus a
  real, loadable `classes.dex` from the new `android_apk_builder.dex_class`
  (header, string/type/field ids, class def, class data, static values, map
  list, adler32 checksum and SHA-1 signature; `public static final String`
  constants, no code items).
- **JAR**: `Api.java` compiled with `javac --release 8` when a JDK is on PATH
  (it was here), else `android_apk_builder.class_file` (hand-written class file).

Checks: APK and JAR decompile to Java source; `classes`, `search` and jadx's
`manifest` pass work; each call returns an `evidence_id` (read back from the
evidence store, kind `re_decompile`) and the fact cites it; the source is
saved under `artifacts/re/<sha>/jadx/`; one container served the session
(`HostConfig`: `NetworkMode=none`, `ReadonlyRootfs`, `CapDrop=[ALL]`,
`no-new-privileges`, no mounts, user `65534:65534`) and, probed from inside,
has uid 65534, `CapEff` 0, a read-only root, only `lo`, and no route out; org 2
(no profile) gets the pure-Python fallback, and org 2 naming `ctr-rea`
directly is refused; ending the session removes the container.

Live output (`PROWL_LIVE_DOCKER=1 pytest backend/tests/test_live_rea_sidecar.py -s`):

```
[live rea] jar built with: javac
[live rea] apk: {"server": "ctr-rea", "evidence_id": "fcf23aa1c6bb43418e5188f98ec14e3e", "opened": {"job": "bbb05635c5acc2ec", "kind": "apk", "sha256": "131e26ec…", "size": 1971}}
[live rea] apk classes: {'count': 1, 'classes': ['com.example.shop.net.Config']}
[live rea] apk search hits: [{'class': 'com.example.shop.net.Config', 'line': 5, 'text': 'public static final String API_BASE = "https://api.shop.example/v1";'}]
[live rea] apk source:
package com.example.shop.net;

/* JADX INFO: loaded from: classes.dex */
public class Config {
    public static final String API_BASE = "https://api.shop.example/v1";
    public static final String TOKEN_HEADER = "X-Shop-Token";
}

[live rea] jar source:
package com.example.shop;

/* JADX INFO: loaded from: input.bin:com/example/shop/Api.class */
public class Api {
    public static final String BASE = "https://api.shop.example/v1";

    public String login(String str) {
        return "https://api.shop.example/v1/login?u=" + str;
    }
}

[live rea] container: 28145dd27165 uid 65534; caps 0000000000000000; rootfs Read-only file system; net Network is unreachable; ifaces ['lo']
[live rea] org 2: not available: no 'rea' MCP container profile (needs AGENT_MCP_CONTAINERS, the docker/kubernetes sandbox backend and the deploy/mcp-rea image); showing re_archive instead
[live rea] org 2 direct registry call: refused: no enabled registered MCP server named 'ctr-rea'
[live rea] manifest (head): <?xml version="1.0" encoding="utf-8"?> <manifest xmlns:android="http://schemas.android.com/apk/res/android" android:versionCode="42" android:versionName="4.2.0" package="com.example.shop"> <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="30"/> …
.
1 passed in 14.62s
```

A single decompile takes about 1.5 s (JVM start) inside the 1-CPU, 2 GiB,
128-pid container.

## 3. IPA and WASM fallbacks (`services/reverse/`)

Pure Python, standard library plus the platform's existing secret detectors;
no network, nothing executed. Secrets are only ever returned as
`secret_descriptor` (redacted preview, fingerprint, length) using the same
typed detectors as the Android surface (`textscan.Collector`).

**`re_ipa(path)`** -> `ipa.analyze` (schema `re_ipa.v1`):

- `Payload/<Name>.app/` located; `Info.plist` binary or XML (`plistlib`):
  bundle id, name, version/build, minimum OS, executable, device families,
  URL schemes, `LSApplicationQueriesSchemes`, background modes, privacy usage
  keys, file sharing.
- App Transport Security: global flags and each exception domain
  (insecure HTTP, minimum TLS, forward secrecy, subdomains), with risk lines.
- `embedded.mobileprovision`: the XML plist inside the CMS blob (signature not
  verified): team, profile kind (development / ad hoc / enterprise / app
  store), expiry, entitlements (`get-task-allow`, associated domains, keychain
  and app groups, push environment).
- Mach-O headers only: thin and fat (32/64-bit fat headers; 0xCAFEBABE Java
  class files are told apart by the slice count), arch (arm64e, armv7, ...),
  file type, PIE, and from the load commands within a 256 KiB window: linked
  and weak dylibs, rpaths, `LC_ENCRYPTION_INFO` cryptid, minimum OS. Every
  binary in the bundle is listed (main, frameworks, dylibs, extensions).
- Embedded frameworks (with their bundle versions), dylibs, `PlugIns/*.appex`,
  watch apps.
- URLs, hosts (from URLs, ATS domains and associated domains; free text is not
  guessed at, reverse-DNS ids look like hosts) and redacted secrets from the
  main executable's printable strings and text resources.
- Caps: input 512 MiB, 30 000 members, per-member caps (plist 4 MiB,
  executable 128 MiB, text 2 MiB), 384 MiB total read, compression ratio 200:1
  above 1 MiB (zip bombs), encrypted members skipped, 64 Mach-O files, 512 load
  commands, plist flattening capped at 20 000 items iteratively (binary plists
  can share one object many times). Every cap that triggers is in
  `limits.notes`.

**`re_wasm(path)`** -> `wasm.analyze` (schema `re_wasm.v1`): magic/version 1
(component-model binaries are refused by version); every section id, size and
offset; types; imports (function signatures, table/memory limits incl.
memory64/shared, globals, tags); exports with signatures and debug names;
start function; imported + defined function counts vs code bodies; memories,
tables, globals with init expressions; element segment count; data segments
(active/passive, offset expression, size) and their printable strings ->
URLs, hosts, redacted secrets (the strings sample is redacted too); custom
sections: `name` (module and function names), `producers`, `sourceMappingURL`,
`external_debug_info`, DWARF `.debug_*`. Bounds: every read is checked
against its section, LEB128 length-limited, vector counts above the section
size refused, constant expressions capped at 64 ops; a malformed section is
reported in `errors` and parsing continues with the next one; 32 MiB of data
segments scanned; 128 MiB input cap.

Both tools save the full JSON under `artifacts/re/<sha12>.{ipa,wasm}.json`,
record evidence (`re_ipa` / `re_wasm`) and a fact citing it. `re_archive`
routes `.wasm` and IPA inputs to them. TOOL_PHASE_MAP: all phases.

## Flags

| Flag | Default | Notes |
|---|---|---|
| `AGENT_RE_TOOLS` | on (existing) | Now also gates `re_ipa`, `re_wasm`. Read-only workspace parsing, additive |
| `AGENT_MCP_CONTAINERS` + docker/kubernetes backend + "rea" profile | off (existing) | Needed for `re_decompile` |
| `PROWL_LIVE_DOCKER=1`, `PROWL_LIVE_REA_IMAGE` (tests only) | unset / `prowl-mcp-rea:1` | Opt-in live test |

No new API routes or settings.

## Files

- `deploy/mcp-rea/Dockerfile`, `deploy/mcp-rea/server.py`
- `backend/app/services/reverse/ipa.py`, `wasm.py`, `textscan.py` (new)
- `backend/app/services/agent/device_re_tools.py` (tools, docs, routing),
  `backend/app/services/agent/prompts.py` (TOOL_PHASE_MAP: two lines)
- `backend/tests/android_apk_builder.py` (`dex_class`, `class_file`),
  `backend/tests/test_b1_reverse_formats.py`, `backend/tests/test_live_rea_sidecar.py` (new)
- `docs/PROWL_ARTEX_PARITY.md` (P52 row, scorecard, open-items text)

## Deliberately left out

- The fallback still does not decompile; decompilation is the sidecar's job.
- IPA: no Mach-O disassembly, symbol tables, Objective-C/Swift class dumps,
  code-signature (CMS) verification, or decryption of App Store (FairPlay)
  binaries; encrypted binaries are flagged so the analyst knows strings will
  be sparse. Fat slices whose header lies beyond the 256 KiB window are listed
  by architecture from the fat header only.
- WASM: no code disassembly; element segments are counted, not decoded; GC
  proposal (rec/struct/array) types are reported as an error for the type
  section, not decoded; component-model binaries are refused.
- The sidecar still handles APK/JAR/AAR/DEX only (jadx's formats); IPA/WASM go
  through the pure-Python tools.
- Kubernetes backend: the sidecar was run live on the docker backend only.

## Tests

- `test_b1_reverse_formats.py` (19): IPA with binary and XML plists, fat and
  thin Mach-O, provisioning entitlements, ATS risks, frameworks/extensions,
  URLs/hosts, redaction (no raw key in output, facts or saved artifacts),
  zip bomb, plist size cap, broken plist/provisioning, bounded flatten,
  Java-class vs fat disambiguation, truncated load commands; WASM inventory
  (signatures, debug names, producers, sourceMappingURL, DWARF, data
  segments), header rejections, truncated section, oversized vector count,
  out-of-range export, unknown section, overlong LEB128; agent tools with
  evidence/fact, `re_archive` routing, flag gating and phase map; Dockerfile
  pin; the new dex/class builders parse with `archive`.
- `test_live_rea_sidecar.py` (1, opt-in): above; passes here in ~15 s.
- `test_n7_reverse.py` unchanged and passing.

Full suite: 4546 passed, 47 skipped, 1 failed (the timing-flaky
`harness/tests/test_signal_escalation.py::test_compare_requests_automatically_queues_proof`,
unrelated and already noted in n7; `backend/tests/test_write_rules.py` failed
once under `-n 8` in an earlier run and passes alone and in the final run).
