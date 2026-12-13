# Parity phase P14b: remaining small gaps

Rows: P38 (archive signing, scheduled archiving, S3 tests), P49 (LLM egress
proxy), E51 (WSTG and ATT&CK data), and a check of E52, E58 and E59.
This is an independent Python/TS implementation. ARTEX was not needed for
these rows.

## What shipped

### P38: signed archive manifests

- Every new package has a `manifest.sig.json` member next to
  `manifest.json`. It signs the exact manifest bytes and holds:
  - an HMAC-SHA256 signature. The key comes from `SECRET_KEY` through
    HKDF-SHA256 with the fixed label `prowl-run-archive/manifest-hmac/v1`;
  - an Ed25519 signature. The 32-byte seed comes from `SECRET_KEY` through
    HKDF with the label `prowl-run-archive/manifest-ed25519/v1`. This needs
    `cryptography`, which is already a platform dependency. No key is stored.
- The signature document names the SHA-256 of the manifest it signs, plus the
  key ids. A key id is a hash of the key; neither key appears in the package.
- Verification checks a signature only against a key that the verifier
  supplies. The public key embedded in the package is never trusted.
- `GET /api/v1/agent/archives/signing-key` (admin) returns:
  - the Ed25519 public key, as raw base64 and as PEM;
  - both key ids;
  - the verify command.
  The Archives card on `/agent/automation` has a "Download public key"
  button, which saves `prowl-archive.pub`.
- Offline CLI `backend/scripts/verify_run_archive.py`. It is still stdlib
  only, except that the Ed25519 check imports `cryptography`. New options:
  - `--public-key FILE_OR_BASE64`: the package must carry a valid Ed25519
    signature made by exactly this key;
  - `--hmac-secret-env VAR`: checks the HMAC signature with a key derived
    from `$VAR`;
  - `--require-signature`: fails unless one of the two keys above checked a
    valid signature.

  With a key, the CLI fails a re-built forgery whose manifest is internally
  consistent. It fails whether the forger keeps the old signature, re-points
  it at the new manifest, strips it, or signs with their own Ed25519 key.
  Without a key or recorded digests, the CLI reports
  `"authenticated": false` and prints a warning.
- The server verifies with its own keys. A signature made with an older
  `SECRET_KEY` is reported as `unknown_key` and does not fail the check,
  because the recorded package and manifest digests already bind the stored
  bytes to the row. An `invalid` signature always fails.
- Archive rows record the key ids (`signed`, `signature_key_ids` in the API).

### P38: scheduled archiving

- New table `agent_run_archive_schedules`, one row per org. Columns:
  `enabled` (default false), `older_than_days` (30), `trim` (false),
  `interval_hours` (24), `max_per_pass` (25), `next_run_at`, `last_run_at`,
  `last_result`, `lease_owner` and `lease_until`.
- Service `run_archive_schedule.py`. Each pass does this for each due org:
  1. It takes a lease with a conditional UPDATE: the org must be enabled and
     due, and the lease must be free or expired. Only the worker whose UPDATE
     changed the row goes on.
  2. It runs the existing `batch_archive`. Each package is written, read
     back and verified before any trim, and live runs are skipped.
  3. It stores a summary, sets `next_run_at`, and releases the lease, but
     only if this worker still owns it.
  4. It audits `agent.run.archive_scheduled`, with actor
     `system:archive-scheduler`.
- The worker loop starts only when `AGENT_RUN_ARCHIVE_SCHEDULER` is set
  (default off). The lease lasts one hour.
- API:
  - `GET /agent/archives/schedule` (viewer);
  - `PUT /agent/archives/schedule` (admin, audited as
    `agent.run.archive_schedule`). Enabling sets the first run to the next
    worker tick.
- UI: a schedule block in the Archives card shows the switch, idle days,
  interval, trim and the last pass. It shows a badge when the worker flag is
  off.

### P38: S3 tests

`tests/test_run_archive_signing.py` runs the real `S3Store` against a
hand-written fake client. The fake has the four calls the store uses:
`put_object`, `head_object`, `download_file` and `delete_object`. moto is
not installed, and boto3 is not required: the test stubs the module if it is
missing. The tests cover:
- archive (SSE `aws:kms`, read back before trim), verify and restore;
- a tampered object, which verify and restore refuse;
- an unconfirmed SSE, which refuses the archive and leaves the run untrimmed;
- a foreign bucket, a bad SSE value and a missing bucket.

### P49: LLM egress proxy

- New org setting `llm_egress_proxy_id` on `agent_traffic_settings`, added
  through the `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` list. Pick it in
  Settings → Traffic → Upstream proxies → "LLM provider egress". The
  existing `llm_proxy_id` stays the web-search egress, which is what the UI
  already labelled it. Deleting a proxy clears both settings.
- `LLM_EGRESS_PROXY_URL` (operator, default empty) is the default when the
  org has no proxy set. It is also what the process-default model in
  `AgentOrchestrator._setup_llm` uses.
- `traffic_shaping_store.llm_egress_proxy(org)` returns the URL with
  credentials, or `""`. Only an enabled proxy of the same org counts. The
  value is cached for 5 s, and the cache is cleared when settings are saved.
- Wiring:
  - `llm_factory.build_chat_model` / `_construct` / `build_profile_model`
    take `proxy=`. OpenAI-wire and Anthropic models get explicit SDK httpx
    clients (`DefaultHttpxClient` / `DefaultAsyncHttpxClient` with `proxy=`,
    or `proxies=` on older httpx flavours), so environment proxy variables
    are not used for them. The cache key includes a proxy fingerprint.
  - The Bedrock model (`bedrock_gateway.py`) gets the proxy on its httpx
    transport, kept as a `SecretStr`. botocore only signs requests, so it
    needs no proxy of its own.
  - `model_router.get_llm_for_task` passes the org's proxy to the primary
    model and the cloud fallbacks. `llm_profiles.build_profile_chat_model`
    and the profile model list pass it too.
  - The platform Ollama and `ollama`-format profiles never use it, because
    they are local daemons.
- The SSRF guard is unchanged. A profile base URL is still checked before
  construction, with or without a proxy.

### E51: WSTG and ATT&CK data

- `backend/scripts/build_knowledge_data.py` (run with `python -I`) reads
  three sources:
  - the MITRE CTI Enterprise STIX bundle;
  - the WSTG checklist (`checklists/checklist.json` on master, current ids
    such as `WSTG-INJT-*`);
  - the WSTG v4.2 stable test pages (ids such as `WSTG-INPV-05`). The table
    of contents is read first. Only links that match a strict path pattern
    are fetched, and only from the fixed raw.githubusercontent.com base.

  Downloads go to a fresh temporary directory, which is removed afterwards.
  Content is parsed as JSON or text only. Ids are validated with regexes,
  markup and citations are stripped, descriptions are cut to 300 characters,
  and URLs are kept only for attack.mitre.org or owasp.org hosts.
- Generated files in `backend/app/services/agent/knowledge_data/`:
  - `attack_enterprise.json` (706 techniques and sub-techniques, 15 tactics,
    about 350 KB);
  - `wstg.json` (97 v4.2 tests and 134 latest tests, about 96 KB).

  `LICENSE.md` there gives the ATT&CK attribution and terms of use. It also
  states that the WSTG data file is under CC BY-SA 4.0.
- `knowledge_lookup` changes:
  - the full ATT&CK data replaces the platform subset, keeping the
    platform's tactic label;
  - new kinds `attack_tactic` and `wstg`;
  - ids are normalised (`t1059/001` → `T1059.001`, `wstg inpv 5` →
    `WSTG-INPV-05`). A WSTG id that exists in both versions returns both
    entries, stable first;
  - keyword search covers both new sources;
  - a missing data file falls back to the old sources.

  The tool docs in `prompts.py` list the new ids and kinds.

### E52 / E58 / E59 check

- **E52 (template digests): wired.** `materialize_org_templates` is called
  by the scanner worker before each Nuclei scan. It writes `MANIFEST.json`,
  and with a pin mismatch it prunes the directory and runs without custom
  templates. `GET /nuclei-templates/manifest` re-hashes the files. No change.
- **E58 (RSI guard): fixed one gap.** The guard runs first in
  `ASMToolsManager.execute`, which the commander, the fireteam specialists,
  the verifier and the recon workers all call. Its list of write-capable
  tools did not include `custom_tool_call`, which relays arguments to an
  admin-registered HTTP or command tool. That tool is now checked.
  `workspace_write_file` stays unchecked on purpose: it can only write
  under the session workspace's `artifacts/`.
- **E59 (field discipline pack): wired.** The pack resolves both bundled
  and per org. `AGENT_FIELD_DISCIPLINE_PACK` appends it in
  `specialist_skills`. No change.

## Flags

| Flag | Default | Why |
| --- | --- | --- |
| `AGENT_RUN_ARCHIVE_SIGNING` | on | Additive: one extra member per package. Older CLIs from before this phase reject the extra member. |
| `AGENT_RUN_ARCHIVE_SCHEDULER` | off | Background archiving; each org must also opt in |
| `AGENT_RUN_ARCHIVE_SCHEDULER_INTERVAL_SECONDS` | 300 | Worker tick (minimum 30) |
| `LLM_EGRESS_PROXY_URL` | `""` | Operator default for LLM egress; empty means direct |

The per-org LLM proxy is opt-in: `llm_egress_proxy_id` is NULL by default.

## API

| Method | Path | Role |
| --- | --- | --- |
| GET | `/api/v1/agent/archives/signing-key` | admin |
| GET | `/api/v1/agent/archives/schedule` | viewer |
| PUT | `/api/v1/agent/archives/schedule` | admin (audited) |
| PUT | `/api/v1/agent/traffic-settings` (existing) | admin; new field `llm_egress_proxy_id` |

Frontend: `api.getRunArchiveSchedule`, `updateRunArchiveSchedule`,
`getRunArchiveSigningKey`. The `RunArchive` type gains `signed` and
`signature_key_ids`, and `AgentTrafficSettings` gains `llm_egress_proxy_id`.

## Tests

- `tests/test_run_archive_signing.py` (14): the HKDF RFC 5869 vector,
  signing, the key endpoint, the CLI with a public key or HMAC secret
  against forged, stripped and foreign-signed packages, rotation, signing
  off, schedule lease, audit, verify-before-trim, live-run skip and the S3
  fake.
- `tests/test_llm_egress_proxy.py` (16): SDK clients get the proxy, no proxy
  when unset, Ollama stays direct, cache separation, profile formats, the
  Bedrock transport, profile resolution with the SSRF guard, the model list,
  the org setting with operator fallback, and task routing.
- `tests/test_knowledge_data.py` (6): fixtures for ids, versions, keywords
  and fallback, the shipped data (size, licence, lookups), and the generator
  on hostile fixtures.
- `tests/test_rsi_guard_relays.py` (1).
- `tests/test_run_objects.py`: the digest-only tamper test now turns signing
  off, because a signed package with a forged manifest fails earlier.

## Left out

- **Key rotation.** Rotating `SECRET_KEY` rotates both archive keys. Old
  archives then verify on the server through their recorded digests
  (`unknown_key`). Offline checks of old packages need the old public key,
  and there is no key history table.
- **No "run now" button** for the schedule. Disable and re-enable the
  schedule to make it due at the next tick.
- **S3 is tested against a fake.** There is no live-bucket test and moto is
  not used.
- **Gemini** (gRPC client) does not use the LLM egress proxy. The SSRF
  check still resolves DNS locally, so with a proxy the proxy resolves the
  host again (the same rebinding note as in P6).
- **WSTG descriptions** are the test objectives only, not the full "How to
  Test" text. ATT&CK has no mitigations, detections or groups, only
  tactics, techniques and sub-techniques.
