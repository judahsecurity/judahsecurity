# Parity phase P6 — LLM platform

Rows: P1, P2, P3, P5, P6, P7, P8, P9, P10, P11, P12, P13, E24.

## What shipped

### LLM profiles (P1, P2, P11)
- Table `llm_profiles` (`backend/app/models/llm_profile.py`): per org, name, provider
  format (`anthropic | openai | openai_compatible | ollama | bedrock_gateway`), base URL,
  model, Fernet-encrypted API key and extra headers (same cipher as the org API-key store,
  `api_config.get_cipher`), context window, max output tokens, input / output / cache read /
  cache write prices (USD per Mtok), enabled, priority, cache-affinity options.
- Reads never return the key or header values: `api_key_masked` (`••••1234`) and masked
  header values. On update, an omitted `api_key` keeps the stored key, `""` removes it, and a
  header whose value is still the masked form keeps its stored value.
- SSRF guard (`services/agent/llm_profiles.check_base_url`): http(s) only, no userinfo /
  query / fragment; every resolved address must be public (`is_global`, IPv4-mapped and 6to4
  unwrapped). Private, loopback, link-local, CGNAT and ULA addresses are refused unless the
  host or a CIDR is on `LLM_PRIVATE_BASE_URL_ALLOWLIST` (operator setting, not org-editable).
  Plain http only for allowlisted LAN hosts. Runs on save, model list, preview and connection
  test, and on runtime model build (5-minute per-URL cache). Helper HTTP requests never
  follow redirects. An empty base URL uses the vendor default or the platform
  `OLLAMA_BASE_URL` (operator-configured, trusted).
- Model list: `GET {base}/models` (OpenAI wire), `/v1/models` (Anthropic), `/api/tags`
  (Ollama), `/foundation-models` (Bedrock gateway); also a draft preview before saving.
- Prices: `estimate_cost_usd(..., prices=)` uses profile prices (absolute cache prices when
  set, else the usual cache ratios). Building a profile model registers its prices so
  per-run accounting that only knows the model name (`record_llm_usage`) uses them too.

### Router integration
- `llm_factory.build_profile_model` builds Anthropic / ChatOpenAI (OpenAI, compatible,
  Ollama) / Bedrock-gateway models from a profile.
- `task_models[<task>] = "profile:<id>"` resolves to that org profile (another org's id is
  ignored; a missing or disabled profile falls back to normal routing with a warning).
- Profile chains are wrapped in `ResilientFallbackChatModel` with per-member metadata
  (profile id, prices, affinity) so fallbacks, breakers and usage work per profile.

### Per-run model chain (P6)
- `POST /agent/query` and the WebSocket `query` message accept `llm_profile_ids` (ordered,
  max 8, all must be enabled profiles of the caller's org) and `llm_rotate`. Stored on
  `agent_conversations.llm_chain` (new JSONB column) and cached in-process
  (`services/agent/llm_chain.py`).
- The chain applies to every task except vision. Without rotate each run starts on the first
  healthy profile and later profiles are fallbacks; with rotate each worker run that passes a
  `rotation_scope` (fireteam specialists) starts on the next profile (A, B, A, B).
- Launch dialog: tick and order profiles, optional rotate switch; passed to `/agent` as
  `?llm=1,2&llm_rotate=1` and sent with the next new run.
- `GET /agent/sessions/{id}/llm/resolution`: per task, the source (`session_chain`,
  `profile`, `spec`), the ordered chain with breaker state, and the models actually called so
  far (from `llm_usage`). Shown from the Runs tab of the usage page.

### Pool health and retry policy (P7, P8)
- `services/agent/llm_errors.classify_llm_error`: quota, billing, auth, rate_limit,
  overloaded, server, timeout, network, context_length, bad_request, unknown.
  quota/billing/auth (the "hard" classes) advance the chain at once and open the breaker
  (existing 1 / 5 / 30 minute ladder). `is_llm_credit_or_quota_error` now also returns true
  for any hard class.
- Breakers keep health metadata per credential: label, org, consecutive failures, totals,
  last error class and time, last success. `LLM_SOFT_FAIL_TRIP_AFTER` (default 0 = off)
  opens a breaker after N consecutive transient failures and then advances the chain.
- `GET /llm/health` (breakers of the caller's org, per-profile rollup, retry policy, usage
  writer stats), `POST /llm/health/reset` (all or by id; admin, audited).
- Retry policy per org in agent config `llm_retry`: `max_retries` (SDK retries; replaces the
  hard-coded 2 in the orchestrator and specialist resolution; default `LLM_MAX_RETRIES`),
  `transient_retries` (re-send to the same model on transient errors, default 0) and
  `backoff_seconds` (exponential). `GET/PUT /llm/policy`.

### Usage, records and context telemetry (P9, P10, P12, E24)
- `llm_usage`: one row per model attempt from the fallback wrapper (org, session, task,
  agent/specialist, profile, provider, model, input, output, cache read, cache write, cost,
  latency, status, error class, context sizes). Rows are queued and inserted in batches by a
  daemon thread (`services/agent/llm_usage.py`); a full queue drops rows instead of blocking.
- Context telemetry per call (`context` JSON): system static (cache-marked blocks) and
  dynamic bytes, tools bytes and count, message count, user / assistant / tool / other
  message bytes, last message bytes. No content.
- `llm_records` (opt-in per org, agent config `llm_records`: `enabled` false by default,
  `max_bytes`, `retention_days`, clamped by `LLM_RECORDS_MAX_BYTES` and
  `LLM_RECORDS_MAX_RETENTION_DAYS`): request/response bodies after
  `observability.redact_value` plus inline `name=value` secret redaction, capped per side.
  Pruned hourly by the writer thread; usage rows pruned after `LLM_USAGE_RETENTION_DAYS`.
- API: `GET /llm/usage/summary` (totals, daily, per model, per task, per run, errors, cache
  hit ratio), `GET /llm/usage`, `GET /llm/context/summary` (per model averages, input
  percentiles, pro-rata token share per section), `GET /llm/records`,
  `GET /llm/records/{id}` (admin only).
- Frontend `TokenUsage` now has `cache_read_tokens`, `cache_write_tokens`, `call_count`,
  `calls`; the replay card shows cache reads / hit ratio. `record_llm_usage` and
  `add_usage_records` now also total `cache_write_tokens`.

### Cache affinity (P13)
- Per profile (OpenAI-wire formats only): `prompt_cache_key_mode` `off | session` sends
  `prompt_cache_key` = SHA-256 of org and session id; `session_header_mode`
  `off | auto | custom` sends a sticky header with a shorter digest of the same value
  (`auto` knows `openrouter.ai` → `x-session-id`, `api.fireworks.ai` →
  `x-session-affinity`; anything else needs `custom` + a header name). Both default off.
  Added per call via `extra_body` / `extra_headers`, so the model cache is shared.

### Bedrock (P3)
- `bedrock_gateway` format (`services/agent/bedrock_gateway.py`): Converse-style JSON at
  `POST {base_url}/model/{model}/converse` with `Authorization: Bearer`. Works with an
  internal gateway or Bedrock Runtime with a Bedrock API key. System prompts, tool binding
  (forced/any/auto choice), tool calls and results, cache read/write usage. No SigV4.

### UI
- `/settings/llm`: profiles table (test, edit, delete, enable), add/edit dialog with model
  fetch, cache-affinity and headers, pool health panel with per-breaker and global reset,
  retry and records policy.
- `/settings/llm/usage`: totals, daily, models, runs (with resolution dialog), context
  composition, recent calls, records viewer.
- Settings page links to both.

## Flags (`backend/app/core/config.py`)

| Setting | Default | Effect |
|---|---|---|
| `LLM_PRIVATE_BASE_URL_ALLOWLIST` | `""` | Hosts / CIDRs a profile may use although private (LAN Ollama / vLLM). |
| `LLM_MAX_RETRIES` | `2` | SDK retries when the org has no `llm_retry.max_retries` (same as before). |
| `LLM_SOFT_FAIL_TRIP_AFTER` | `0` (off) | Consecutive transient failures that open a breaker. Behavior change, so off. |
| `LLM_USAGE_LOG_ENABLED` | `true` | Per-call usage rows. Additive and off the event loop, so on. Tests default it off in `conftest.py`. |
| `LLM_USAGE_RETENTION_DAYS` | `180` | Usage row retention. |
| `LLM_CONTEXT_TELEMETRY` | `true` | Section byte sizes on usage rows (no content). |
| `LLM_RECORDS_MAX_BYTES` | `262144` | Ceiling for the per-org records body cap. |
| `LLM_RECORDS_MAX_RETENTION_DAYS` | `30` | Ceiling for the per-org records retention. |

Org settings (agent project settings): `llm_retry`, `llm_records` (records off by default).
Mutating `/llm/*` routes are admin-only and map to the `settings.edit` custom-role permission.

## Deliberately left out / remaining
- Native Bedrock (SigV4, `langchain-aws`): the dependency is not installed, so only the
  bearer gateway format exists.
- Breaker / health state is per backend process and is not persisted or shared between
  workers (ARTEX persists it). Reset applies to the process that serves the request.
- The SSRF check resolves DNS separately from the SDK's own connection, so a host that
  changes its DNS answer between check and connect (rebinding) is not fully covered; the
  runtime check is repeated every 5 minutes.
- A global route whose primary is Ollama is not wrapped (unchanged behavior), so it writes no
  usage rows; Ollama through a profile does.
- `rotation` lists in `task_models` do not accept `profile:<id>` entries; use a per-run chain.
- No expired-binding recovery for TokenHub-style gateways; no automatic affinity defaults
  beyond OpenRouter and Fireworks.
- The pentest orchestrator and non-agent callers (severity agent, workflow planner) write
  usage rows when they go through `get_llm_for_task`, but without a session id.
