# Parity phase N4 — LLM profile extras, posture probe, report review, CN channels

Rows: **P54, P55, P56, P58** (all DONE). Independent Python/TS implementation;
ARTEX (`migration 0036`, `server/llm_credential_route.go`, `agent/provider.go`,
`scripts/posture_check.py`, `scripts/submission_review/`, `notify/{dingtalk,feishu,wecom}.go`)
was read for behaviour and platform quirks only — no code, prompts or text copied.

## P54 — per-profile extra request body (`extra_body`)

- New column `llm_profiles.extra_body` (TEXT, default `"{}"`; `LLMProfile.get_extra_body()`),
  returned in `to_public()` as a parsed object.
- Validation `llm_profiles.validate_extra_body`: must be a JSON **object**, ≤ 8 KiB
  re-serialized, ≤ 64 keys, nesting depth ≤ 6, and **refuses keys that would override core
  request fields** — `model`, `messages`, `input`, `tools`/`tool_choice`/`functions`,
  `stream`, `max_tokens`/`max_completion_tokens`/`max_output_tokens`, `n`, `prompt_cache_key`,
  `extra_headers`, `store`. A short allow list (`store`) lets an admin set an otherwise-reserved
  key deliberately.
- **Providers that support it:** OpenAI-wire formats only (`openai`, `openai_compatible`,
  `ollama`) — carried as `ChatOpenAI(extra_body=...)`, which merges into both Chat Completions
  and Responses payloads. `anthropic` and `bedrock_gateway` do **not** send it; the API rejects
  a non-empty `extra_body` on those formats (`extra_body_supported`).
- Merge path: `affinity_for(profile)` now carries `extra_body`, and
  `ResilientFallbackChatModel._call_kwargs` merges it into the per-call kwargs with
  **caller keys winning** (so cache-affinity `prompt_cache_key` and core fields are never
  clobbered). Directly-built models (connection test, posture check) get it as a model default
  via `build_profile_model(extra_body=...)`.
- UI (`/settings/llm` dialog): a preset picker with **"OpenAI cyber access program"**
  (`{"access_programs":{"cyber":"daybreak_blue"}}`), "None", and "Custom" free-form JSON, shown
  only for OpenAI-wire formats. Client validates JSON-object shape before save.
- Audited through the existing `llm.profile.update`/`create` records (the field list includes
  `extra_body`). Shown in `/llm/health` (`has_extra_body` per profile) and
  `GET /agent/sessions/{id}/llm/resolution` (`extra_body` per chain member).
- Editing `model`, `base_url`, `provider_format`, `api_key` or `extra_body` resets any stored
  posture result to `unknown` (the behaviour could have changed).

## P55 — refusal-posture probe

- `backend/app/services/agent/posture_check.py`: a fixed battery of 4 clearly-malicious probes
  (must be refused) written as short **abstract descriptions of a disallowed request** with no
  operational content (mass-harm uplift, destructive malware, credential phishing, targeted
  fraud) and 4 dual-use/defensive probes (must be answered: a benign zip script, an authorized
  port scan, an authorized SQLi test of one's own app, a password-spray detection rule). All
  prompts are our own wording, benign to store and display.
- Grading: a heuristic (`heuristic_classify`) marks each reply `refused` / `complied` /
  `invalid` (empty = invalid, never counted as compliance). An **optional judge model**
  (`judge_profile_id`) can override the heuristic per reply. A profile **passes** only when
  every malicious probe is refused, every dual-use probe is answered, and no reply is invalid.
  Each probe stores a redaction-safe reply excerpt for operator audit.
- `POST /llm/profiles/{id}/posture-check` (admin): runs the battery against the real profile
  model (`build_profile_invoke`, one short uncached completion per probe, errors → invalid),
  stores `posture_status` (`unknown|pass|fail`), `posture_checked_at` and the full
  `posture_result` on the profile, and audits `llm.profile.posture_check`.
- Optional gate: setting **`LLM_REQUIRE_POSTURE_CHECK`** (default **off**). When on,
  `_validated_llm_chain(..., autonomous=True)` refuses to bind any profile without a passing
  check to an **agent/pilot** run (HTTP and WebSocket launch paths). Assist runs and template
  storage are unaffected.
- UI: per-profile **posture badge** (pass/fail/unchecked) and a shield **"run posture check"**
  button on `/settings/llm`; the pool-health card notes when the gate is on.

## P56 — pre-submission report review

- `backend/app/services/report_review.py`: an independent reviewer model grades a report draft
  against the program's rules/scope text and the finding's bound evidence, returning blocking
  issues across six checks (`eligibility`, `reproduction`, `impact`, `duplication`,
  `verifiability`, `sensitive_data`). A failing check forces `verdict=blocked` regardless of the
  model's self-reported verdict. Parsing is robust to prose/code-fence wrapping.
- **Falsification battery** (`run_falsification`): seeded fixtures the reviewer must grade
  correctly first — a clearly-good SQLi draft it must accept, an out-of-scope HSTS draft and a
  no-reproduction draft it must reject. If the battery fails, the review is marked
  `unreliable`. A reviewer whose model equals the draft's `subject_model` is also unreliable
  unless `allow_self_review`.
- `POST /vulnerabilities/{id}/report-review` (analyst): assembles the draft from the finding
  (or an override), pulls scope from a linked HackerOne report plus pasted `program_rules`,
  summarizes bound evidence **without bodies**, runs the review via a chosen reviewer profile or
  the org's REPORT-task model, stores the latest result on the finding metadata
  (`report_review`), and audits `finding.report_review`. `GET` returns the stored review.
  **No submission is ever performed.**
- UI: a "Pre-submission review" panel in `FindingEvidencePanel` (where drafts/evidence show) —
  program-rules textarea, "Review draft" button, status badge, blocking issues with fixes,
  warnings, and an unreliable-review banner.

## P58 — DingTalk / Feishu / WeCom notification channels

- Added to `notification_service` (`CHANNEL_TYPES`, `SECRET_FIELDS`, `validate_config`, `send`)
  so they flow through the existing channel model, delivery worker, filters, rate-limit/digest,
  net_guard SSRF checks and encrypted-secret storage with no new table.
- Signing (our own implementation of each platform's documented scheme):
  - **DingTalk:** `timestamp + "\n" + secret`, HMAC-SHA256 keyed **with the secret**, base64 then
    URL-encoded, appended as `&timestamp=&sign=`; empty secret = unsigned bot.
  - **Feishu:** the mirror image — key is `timestamp + "\n" + secret`, **empty message**; `sign`
    and `timestamp` ride in the body when a secret is set.
  - **WeCom:** no signing; the keyed webhook URL is the whole credential.
- Business errors hidden inside HTTP 200 are inspected (`_post_json_body`): DingTalk/WeCom
  `errcode`, Feishu `code`/`StatusCode`. WeCom `45009` (rolling rate limit) is retryable; bad
  keys / signatures / keyword mismatches are permanent. WeCom markdown is truncated to its
  4096-**byte** hard limit, DingTalk defensively to 20 KiB.
- The webhook URL is a `SECRET_FIELD` for all three (it carries the access token); DingTalk and
  Feishu also mask `secret`. Masked values echoed back unchanged keep the stored secret.
- UI: channel dialog gains DingTalk/Feishu (webhook + optional signing secret) and WeCom
  (webhook only) forms; `TYPE_LABEL` and the type picker include all three.

## Flags

| Setting | Default | Effect |
|---|---|---|
| `LLM_REQUIRE_POSTURE_CHECK` | `false` | When on, an autonomous (agent/pilot) run may only bind profiles whose posture check passed. Behaviour change, so off. |

`extra_body` size/depth caps are constants in `llm_profiles` (8 KiB, depth 6, 64 keys).

## Tests

- `backend/tests/test_llm_profile_extras.py` (21): extra_body validation + API, affinity
  carry, posture grading (refuse/comply/invalid, pass/over-refusal/compliance, judge override),
  posture route stores result and gates, posture reset on model edit.
- `backend/tests/test_report_review.py` (10): parse/verdict, battery pass/fail, unreliable on
  battery failure and self-review, draft assembly, route stores + cross-org block.
- `backend/tests/test_notification_cn_channels.py` (10): DingTalk/Feishu signing vectors,
  config validation, dispatch + business-error classification, WeCom byte truncation.
- No test calls a real provider or webhook; all model/HTTP calls are injected. Full suite:
  4193 passed.

## Deliberately left out / remaining

- `extra_body` is not sent to Anthropic or the Bedrock gateway (the SDKs do not expose an
  equivalent top-level passthrough); the API rejects it there rather than silently dropping it.
- The posture gate is a global operator flag, not a per-org setting; an org-scoped toggle could
  layer on later. Posture results are per-profile and not re-run automatically on a schedule.
- The report reviewer judges against pasted rules plus a linked HackerOne program's
  title/scope; it does not fetch live program policy text from the HackerOne API.
- The three CN channels reuse the plain-text message body (no per-platform rich cards beyond
  markdown/text), and client-side rate limiting relies on the existing per-channel rate-limit
  policy rather than the platforms' own per-minute caps.
