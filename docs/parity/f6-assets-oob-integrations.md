# Parity phase F6: assets, OOB and integrations

Rows: **P41, P63, T47, E46** (HAVE to DONE), **P68** (new, DONE), and notes on
**P1, P43, P54**. ARTEX was read for behaviour only. No code, prompts, wordlists or
skill text were copied. The wordlists and skill packs here are written for Prowl.

## Flags

| Setting | Default | Effect |
|---|---|---|
| `AGENT_ADD_ASSET_SCOPE_CHECK` | `True` | `add_asset` scope check (a security fix, so on by default). `False` restores the old insert-anything behaviour |
| `AGENT_ASSET_ENRICHMENT` | `False` | Global switch for P41 enrichment. Each org can also turn it off (`asset_enrichment` setting, default `on`) |
| `AGENT_ASSET_ENRICHMENT_PER_HOUR` | `30` | Per-org cap on hosts enriched per hour (each host is up to 2 scan jobs) |
| `AGENT_ASSET_ENRICHMENT_DEDUPE_HOURS` | `24` | A host is enriched again only after this many hours |
| `LLM_PROFILE_RATE_LIMIT_MAX_WAIT_SECONDS` | `10` | Longest wait for a rate-limited profile slot before the router fails over |

Additive features with no flag:
- asset rules (no rules means no change);
- OOB pin (no pin means no change);
- DuckDuckGo search (only used when an org selects it);
- profile limits (only apply when set);
- wordlists and skill packs.

## 1. `add_asset` scope check

`agent_assets.classify` sorts each host into one of five decisions:

- **blocked**: an asset rule matched. Nothing is inserted, and the refusal is recorded.
- **out_of_scope**: outside the org scope, or excluded by the RoE. Nothing is inserted. The host is recorded as a fact (`origin_detail=add_asset:refused`), or as an `asset_refused` agent note when no fact store or session exists. The run can still use the information.
- **org_scope**: inside the org scope but outside the run's declared hosts. The call goes through the confirmation gate as `add_asset_out_of_run_scope`:
  - `CONFIRM_BY_DEFAULT_TOOLS`;
  - project policy default `confirm`;
  - interception rules see that gate name.
  
  Once confirmed, the asset is inserted with `is_monitored=False`.
- **run_scope**: inserted with `is_monitored=True`.
- **rules_unavailable**: nothing is inserted (fail closed).

Every insert sets `in_scope=True` and records an `association_reason`. `is_monitored` is set to true only for hosts in the run's scope, and this now also applies to `_get_or_create_asset`.

## 2. Asset block/allow rules (P68)

- Model: `asset_scope_rules` with `organization_id`, nullable `session_id` (run level), `action` (`block`/`allow`), `kind`, `pattern`, `note`, `enabled`.
- Kinds:
  - `domain_suffix`: `*.`/leading dot stripped; must contain a dot;
  - `exact_host`;
  - `cidr`;
  - `regex`: compiled and searched through `safe_regex` with a timeout. A timeout counts as a match for block and as no match for allow.
- Semantics:
  - block rules win;
  - if any allow rule exists, a host must match one;
  - rules only restrict and never widen scope;
  - run rules add to org rules;
  - limit of 500 rules per org.
- Applied in:
  - `add_asset`;
  - `scan_ingest.ensure_assets` (summary `blocked_by_asset_rules`);
  - Android ingest (`_scope` with the run id);
  - bbot import (route, ScopeSentry and the workspace import tool).
  
  These all go through `ImportScope.load`, which loads the rules first.
- Fail closed: if a rule row cannot be read or is invalid, these paths raise `AssetRulesUnavailable`:
  - routes return 503;
  - scan ingest returns an `IngestError`;
  - `add_asset` refuses.
- API (`/api/v1/asset-rules`):
  - `GET` (viewer; `?session_id=` adds that run's rules);
  - `POST` / `PUT /{id}` / `DELETE /{id}` (admin, audited `asset.rule.create|update|delete`);
  - `POST /test` (viewer; host to verdict, plus the org-scope check).
  
  Tenancy is checked by org, and run ownership by `tenant_guard`.
- UI: `AssetScopeRulesCard` on Settings > Traffic & network.

## 3. Enrichment of agent-added assets (P41)

After an in-scope insert, `asset_enrichment.enqueue` creates `DNS_RESOLUTION` and `HTTP_PROBE` scan rows (`HTTP_PROBE` only for an IP), `started_by=agent:enrichment`, and sends them to the existing scanner queue as best effort.

Gates, in order:
1. The global flag and the org setting must both be on.
2. The asset must exist in the org and be `in_scope`.
3. Rules must allow the host. If the rules cannot be read, there is no enrichment.
4. Dedupe uses the `metadata.enrichment.queued_at` marker.
5. Per-org hourly cap.

`enqueue` never raises. A setting that cannot be read counts as off. The `add_asset` result reports the enrichment outcome.

## 4. OOB pin and SSRF URL (T47)

- `agent_integration_settings` (one row per org) stores:
  - `oob_server`: `host[:port]` or `http(s)://host[:port]`; no path, credentials or lists;
  - `oob_token`: encrypted with `secret_box` and masked in reads;
  - `ssrf_verification_url`: absolute http(s); no credentials or fragment; at most 2048 characters; never resolved;
  - `asset_enrichment`.
- With a pinned server, `interactsh_service.register`/`ensure_session`:
  - use the pinned server and token;
  - refuse any different `--server`/`--token` from the agent (`OobPinViolation`);
  - refuse when the setting cannot be read (`OobPinUnavailable`).
  
  Scanner workers with no org context are unaffected. A session on the default server is no longer reused when a specific server is requested.
- The agent sees the pinned server and the SSRF URL (never the token) in the interactsh health output.
- API (`/api/v1/agent/integrations`):
  - `GET` (viewer);
  - `PUT` (admin, audited `agent.integrations.update`; the token is reported only as changed or kept);
  - `POST /oob/test` (admin): registers with the pinned server, polls once and stops. Audited.
- UI: `OobIntegrationCard`.

## 5. Wordlists (P63)

New lists in `backend/wordlists/` (shipped as `/opt/wordlists/` by the Dockerfile), all written for Prowl:
- `api-paths.txt`
- `params-common.txt`
- `vhost-prefixes.txt`
- `dirs-extended.txt` (no overlap with `app-dirs-common.txt`)
- `jwt-secrets-common.txt`

Prompt and MCP references to `rockyou` now point to `jwt-secrets-common.txt`. The ffuf default paths include `app-dirs-common.txt`.

## 6. DuckDuckGo search (P43)

- `DuckDuckGoBackend` POSTs to the public HTML endpoint through the org's search proxy, or the pinned public-only client.
- The parser is a defensive `HTMLParser`:
  - it drops ads (`result--ad`, `y.js`) and decodes `uddg` redirects;
  - it keeps only http(s) links and dedupes them;
  - it caps titles, snippets and page size;
  - it never raises.
- HTTP 202 or ≥ 400, and empty challenge pages ("anomaly"), raise `SearchError`.
- The backend is keyless. It is used only when an org selects it, never as a fallback. Tavily and Brave are unchanged.
- The `web_search` tool is still registered only when a key is set in the environment or `AGENT_WEB_SEARCH_ORG_BACKENDS` is on.

## 7. LLM profile limits (P1 / P54)

- New columns: `rate_per_second` (float, may be fractional), `rate_per_minute`, `thinking_budget_tokens`, `reasoning_effort`.
- Validation (`validate_reasoning_fields`, API 400):
  - rps in (0, 1000];
  - rpm in 1..100000;
  - thinking budget 1024..128000, Anthropic only, and `max_output_tokens` must be larger than the budget;
  - effort is one of minimal/low/medium/high, OpenAI or OpenAI-compatible only.
  
  A change of format or output cap is re-validated.
- Rate limits (`llm_rate_limit.py`):
  - fixed-window counters, shared through G1 `coordination.incr` (Redis INCR) when distributed, otherwise per process;
  - `model_router` takes a slot before each attempt and waits at most `LLM_PROFILE_RATE_LIMIT_MAX_WAIT_SECONDS`;
  - when no slot is free, it fails over to the next chain member without tripping the breaker; on the last member the error reaches the caller.
- Thinking or effort is sent through `build_profile_model`. Both drop `temperature`. Thinking raises `max_tokens` to at least budget + 1024. Both are part of the model cache key.
- UI: `LlmProfileLimitsFields` in the profile dialog.

## 8. Skill packs (E46)

The new packs are `patch_diff_review` (reviewing a fix or diff for incomplete patches and variants) and `sast_triage` (triaging static-analysis output into reachable, proven findings). Both are written for Prowl's proof rules.

## Behaviour changes

- `add_asset` no longer inserts hosts outside the org scope. Hosts in the org scope but outside the run need confirmation and are not monitored. To revert, set `AGENT_ADD_ASSET_SCOPE_CHECK=False`.
- If asset rules cannot be read, scan ingest, Android ingest, bbot import and `add_asset` now fail closed.
- With a pinned OOB server, interactsh calls from the agent cannot pick another server or token.
- interactsh `ensure_session` no longer reuses a default-server session when a server is named.

## Left out

- The SSRF verification URL is advertised to the agent, not enforced as the only SSRF callback.
- Enrichment runs only DNS and HTTP probe. It does not do port scans or screenshots.
- Rate windows are fixed, not sliding, so a burst at a window edge can reach twice the limit.
- Thinking and effort are not exposed for Bedrock or Ollama.
- DuckDuckGo may rate-limit or challenge automated clients. Errors are surfaced and there is no retry.
- New UI strings exist in English only. The other locales fall back to English (B2 owns translation).
