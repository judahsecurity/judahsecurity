---
name: android_surface
description: Static Android APK attack-surface review from an operator-uploaded APK. Manifest components and exported flags, deep links, network security config, cleartext, debuggable, embedded hosts/endpoints/secrets, native libraries. Offline; in-scope hosts only become leads.
---

# /android_surface (Judah)

Use when the operator uploaded an APK of an in-scope app (`list_session_artifacts`
shows `kind: apk`). The analysis never runs app code and never touches the network.

## Not in this pack

- Installing or running the APK, emulators, Frida, or pinning bypass (device work)
- Adding scope: a host in the APK is a lead, not authorization
- Probing third-party SDK hosts (analytics, crash reporting, ad networks)
- Pasting secret values anywhere: use the redacted preview and sha256

## Loop

1. `analyze_apk_surface(artifact_id=...)`. Read `surface.app`, `exported_components`,
   `deeplinks`, `network_security_config`, `hosts`, `endpoints`, `secrets`, `risks`.
2. In-scope first-party hosts and endpoints are already observations and cards
   (`ingest.in_scope_hosts`). Test them with the normal HTTP tools as for any API:
   mobile backends often skip the checks the web client gets (authorization on
   object ids, rate limits, verbose errors, old API versions such as `/v1/`).
3. `ingest.intel_hosts` are third-party or out of scope: note them, never send to them.
4. Manifest risks (`risks[].requires_device: false`) are reportable only when the
   build is the production release the operator supplied:
   - `debuggable=true` in a release build;
   - cleartext permitted app-wide or for an in-scope API host (show the config file);
   - network security config trusting user CAs in release;
   - an embedded secret that is live (validate only with the operator-enabled
     validator, `validate_js_secret_candidate`; a Google Maps/Firebase client key
     alone is not a finding unless unrestricted and abusable).
5. Device-required leads (exported activity/service/receiver/provider without a
   permission, custom-scheme deep links, non-verified app links, `allowBackup`)
   are a test plan for a device lane. Record them; do not mark them tested and do
   not file them without device evidence.
6. Native code: `analyze_binary_ghidra(artifact_id=..., member="lib/arm64-v8a/libX.so")`
   when Ghidra is configured (skill pack `ghidra`).

## Evidence

- Cite the `evidence_id` of the `android_surface` record and the file the
  item came from (`sources`). The APK sha256 identifies the build.
- A secret needs: kind, redacted preview, file, and proof it is live and
  impactful. Never include the value.

Adapted from ARTEX `skills/android-surface` (rewritten for Prowl's tools).
