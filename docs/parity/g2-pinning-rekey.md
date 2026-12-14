# g2-pinning-rekey: connect-time DNS pinning and SECRET_KEY rotation

Two gaps from p6/p7/p11/p14b/sec1. Before this phase, outbound checks resolved
a host, checked the addresses, and then let the HTTP client resolve the host a
second time. A DNS-rebinding host could pass the check with a public address
and then connect to 127.0.0.1 or the metadata service. Separately,
`SECRET_KEY` could not be rotated without losing every encrypted column,
sealed evidence blob and archive signature.

## 1. Connect-time DNS pinning

### What shipped

`backend/app/services/pinned_transport.py` is one shared module:

- **`Pinner`**. It resolves a host once (or is seeded with the addresses the
  pre-check already resolved). It validates every address and remembers the
  approved set for 60 s. A connect only goes to an address in that set. A
  host that was not seeded is resolved and validated at connect time. A
  redirect to a new host is resolved and validated at that hop.
- **Validator `public_only(...)`**. It looks at the embedded IPv4 of
  IPv4-mapped (`::ffff:a.b.c.d`), NAT64 (`64:ff9b::/96`) and 6to4 addresses
  before the IPv6 form. Metadata addresses (`169.254.169.254`,
  `169.254.170.2`, `fd00:ec2::254`, `100.100.100.200`) are refused even when
  `allow_private=True`.
- **httpx**. `pinned_transport()` / `pinned_client()` / `pinned_sdk_clients()`
  replace the httpcore network backend (`PinnedBackend`,
  `AsyncPinnedBackend`). httpcore still does TLS with the original host name,
  so SNI, certificate checks and `Host` are unchanged. Only the TCP connect
  goes to the validated IP.
- **urllib**. `pinned_urllib_handlers()` / `pinned_connection_class()`
  override `_create_connection`. `HTTPSConnection` still wraps with
  `server_hostname=<host>`.
- **SMTP**. `pinned_smtp()` handles both implicit TLS and STARTTLS.
- Refusals raise `EgressRefused`, which is an `httpx.ConnectError` and an
  `OSError`, so existing error handling catches it.

### Where it is applied

| Area | Site | How |
| --- | --- | --- |
| P7 notifications | `net_guard.pinner_for`, `notification_service._http_send/_post_json/_send_email` | pre-check seeds the pinner; webhook via pinned httpx; e-mail via pinned SMTP |
| P6 LLM profile base URL | `llm_profiles.base_url_pinner/check_base_url_pinned`, `llm_factory.build_profile_model(pinner=)`, `bedrock_gateway` | Anthropic/OpenAI SDK clients get a pinned `DefaultHttpxClient`; Bedrock gets a pinned transport; model list does a single pinned lookup |
| MCP | `mcp_client._pinned_http_client` | streamable HTTP and SSE handshake; private allowed, metadata refused |
| ScopeSentry | `scopesentry_service._default_transport` | single pinned lookup |
| Proxy health check | `agent_traffic_shaping.check_proxy/proxy_pinner` | connection to the proxy is pinned (`pin_proxy=True`) |
| P8 custom HTTP tools | `custom_tools.py` | `pin_assessment_options` |
| Web search | `web_search._client` | public-only pin when no proxy is set |
| P11 traffic-shaping pins | `agent/assessment_pinning.py` | the connected address must match the session's host pins (`peek_policy(...).pins`) |
| Assessment transport | `assessment_proxy` governed inner transport, `pin_assessment_options`, `assessment_urllib_handlers`; call sites in `tools.py`, `traffic_workbench.py`, `assessment_proxy_bootstrap.py`, `scoped_assessment/{race_probe,csrf_probe,http_observe}.py` | `AssessmentPinner`: metadata and link-local refused unless the target is that literal IP; RoE `scope_out` checked against the connected address (cached 60 s, loaded off the event loop) |

The assessment validator does **not** refuse private addresses, because
internal targets are in scope for pentests. It refuses metadata, out-of-scope
addresses and addresses that differ from the P11 pins. It can also refuse
loopback reached by name (see flags).

### Flags

- `EGRESS_PINNING` (default **on**). Emergency switch. When off, the
  pre-checks still run but connects are not pinned. On by default because the
  change is purely protective: it only refuses connects that the pre-check
  would already have refused.
- `AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES` (default **off**). When on, an
  assessment request to a host name that resolves to loopback is refused. It
  is off because local lab targets (for example `*.localhost`) are used
  today.

### Not pinned (deliberately or left for later)

- **Any request through a proxy.** This covers an explicit proxy, an env
  proxy (`trust_env`), Caido/upstream assessment routes and the LLM egress
  proxy. The proxy resolves the host, so a client-side pin means nothing. The
  connect to the proxy itself is pinned only in the health check.
- **Fixed vendor hosts.** This covers the Telegram/chat bridge, Langfuse,
  captcha, threat-intel feeds (CWE, URLhaus, KEV/EPSS, ripestat, Censys,
  SecurityTrails, WhoisXML, Whoxy, Tracxn, HackerOne ...) and Common Crawl /
  S3. The host is not supplied by a user or agent.
- **Connectors with an admin-configured base URL that are not yet pinned:**
  `tenable_vm_service`, `wiz_service`, `servicenow_service`,
  `crowdstrike_service`, `f5_service`, `panorama_service`,
  `netbrain_service`, `akamai_waf_service`, `cloudflare_waf_service`,
  `jira_service`, `ghidra_client`, `business_app_sync`,
  `rest_inventory_service`, `oracle_enrichment_service`/`routes/oracle.py`,
  `shadowserver_reports`, `services/mcp/server.py`. They are reachable only
  by an org admin, and most must reach internal hosts. They can adopt
  `pinned_client(Pinner(public_only(allow_private=True)))` with a one-line
  change.
- **ASM scanners that contact discovered assets by design:**
  `http_probe_service`, `http_service`, `wappalyzer_service`,
  `whatruns_service`, `sni_scanner_service`, `takeover_scanner_service`,
  `graphql_scanner_service`, `chatbot_detection_service`,
  `js_recon_service`, `js_url_secrets_service`, `jsluice_service`,
  `retirejs_service`, `subdomain_service`, `dns_enrichment_service`,
  `domain_validation_service`, `finding_revalidation_service`,
  `interceptor_recon/worker`, `llm_red_team/scanner`,
  `pentest/exploit_agents`, routes `assets.py`, `custom_templates.py`,
  `threat_intel.py`. Their targets come from the asset inventory, not from a
  free-form URL. Agent-side helpers outside the assessment transport
  (`js_endpoints`, `js_sinks`, `lazy_chunks`, `registry_surface`,
  `threat_model`, `custom_probe`, `assessment_kickoff`) go through the
  assessment proxy route when one is configured. They are not separately
  pinned.
- Sandbox / container helpers (`sandbox_jobs`, `sandbox_selftest`,
  `mcp_containers`, `prowl_service_bridge`, `observability`) talk to
  platform-internal services.
- A host name in RoE `scope_out` is checked by the existing pre-checks, not
  again at connect time. Only IP and CIDR rules are checked against the
  connected address.

## 2. SECRET_KEY rotation

### What shipped

- **Key ring** (`backend/app/core/key_ring.py`). `SECRET_KEY_PREVIOUS` (comma
  list). Decrypt and verify try the current key, then each previous key.
  Encrypt and sign always use the current key. `API_KEY_ENCRYPTION_KEY_PREVIOUS`
  does the same for the dedicated Fernet key.
- Multi-key read in: `api_config.get_cipher` (MultiFernet, used for all
  `*_encrypted` columns), `session_credentials`, `private_capture_store`,
  `replay_vault`, `operator_capture` (tokens and inbox), `probe_provenance`
  receipts, `evidence_crypto` (per-org HKDF keys, records and the
  `_traffic.sqlite` field cipher).
- **JWT.** Tokens signed with a previous key are accepted only when
  `SECRET_KEY_PREVIOUS_ACCEPT_TOKENS=true` (default off, so rotating the key
  logs everyone out unless you opt in).
- **Rekey service** (`backend/app/services/rekey_service.py`). Targets are
  `fernet_columns` (every `*_encrypted` column),
  `pentest_auth`, `session_credentials`, `finding_replay`, `evidence` (files
  under `AEGIS_EVIDENCE_DIR`) and `archives` (opt-in re-sign). It works in
  batches and resumes through a cursor state, so a killed run picks up where
  it stopped. Dry run is supported. The report gives scanned, current,
  rekeyed, unreadable and skipped counts, plus examples and
  `remaining_on_previous_keys`.
- **CLI.** `backend/scripts/rekey.py`. Flags: `--dry-run`, `--targets`,
  `--batch-size`, `--state rekey-state.json`, `--reset`,
  `--resign-archives`, `--evidence-dir`, `--export-key-history FILE`,
  `--report`, `--json`. Exit code 0 means done, 1 means some values are
  unreadable or a target raised an error, and 2 means an unknown target.
- **API** (superuser only, audited as `platform.rekey`):
  `GET /api/v1/admin/key-rotation/status` and
  `POST /api/v1/admin/key-rotation/rekey`
  (`{dry_run: true, targets?, batch_size?, resign_archives?}`; dry run is the
  default).
- **Archive key history.** `run_archive.public_key_history()` and
  `public_key_info()["history"]` list the public keys of previous keys.
  `verify_run_archive.py` accepts a repeated `--public-key`,
  `--key-history FILE` and a comma list in `--hmac-secret-env`, so an archive
  signed with an old key still verifies offline. With `--resign-archives`,
  each archive is re-signed under a new name, the old name is recorded as
  `resigned_from`, and the old object is deleted only after the re-signed one
  verifies.
- **Docs and deploy.** `DEPLOYMENT.md` has a new "Key rotation (SECRET_KEY)"
  section (7 steps). `docker-compose.yml` passes `SECRET_KEY_PREVIOUS` and
  `SECRET_KEY_PREVIOUS_ACCEPT_TOKENS` to every service that takes
  `SECRET_KEY`. Helm `optionalKeys` lists `SECRET_KEY_PREVIOUS`.

### Left out

- `action_fingerprint` and other short-lived HMACs (approval nonces, cache
  keys) use the current key only. They are recomputed, not stored for a long
  time.
- No automatic re-sign of archives on rotation. It is opt-in, because
  re-signing changes the stored object name and hash.
- No KMS/HSM integration. Keys are still read from the environment.

## Tests

- `backend/tests/test_pinned_transport.py` (31): a rebinding resolver (public
  first, then 127.0.0.1) connects to the first address or is refused;
  redirects to private or literal-loopback addresses are refused; SNI and Host
  are kept (fake backend); mapped/NAT64/6to4; metadata with `allow_private`;
  urllib (HTTP and HTTPS `server_hostname`); SMTP; notifications; LLM SDK
  clients and model list; MCP; proxy check; assessment pins, RoE and the
  loopback flag; ScopeSentry; Bedrock.
- `backend/tests/test_key_rotation.py` (10): data encrypted with the old key
  is read through the previous key, rekeyed, and then read with the new key
  only. This covers LLM profile, notification channel, session credential,
  replay, evidence, capture, inbox, tokens, receipts and JWT opt-in. Also: an
  archive signed with the old key verifies through key history (server and
  CLI); re-signing; the CLI export; the admin route is superuser-only.
