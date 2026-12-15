# Phase F5: agent definitions, wrap-up, tool catalog, reporter, assistants

Rows: P33 and P24 (extended), E21 (HAVE to DONE), and two new rows: E74
(reporter agent) and P69 (user-created chat assistants). This is an
independent Python/TS implementation. These ARTEX files were read for
behavior only:

- `server/server_mgmt.go`
- `agent/wrapup.go`
- `agent/toolcatalog.go`
- `agent/promptcatalog.go`
- `agent/finding_workflow.go`
- `agent/chat.go`

No ARTEX code or prompt text was copied.

Tests:

- `backend/tests/test_f5_agent_definitions.py` (30 tests)
- `backend/tests/test_f5_agent_routes.py` (11 tests)

## What can never be overridden

These rules apply to every item below:

- **The untrusted-data rule.** The F3 rule (`UNTRUSTED_DATA_RULE`) is
  appended last to every specialist, custom-agent and assistant system
  prompt.
  - `with_untrusted_rule` used to skip a prompt that merely *contained*
    the rule. It now appends unless the prompt already *ends* with it, so
    no editable text can follow the rule.
  - A definition prompt, wrap-up prompt or assistant prompt that quotes the
    rule is refused at save time.
- **Execution gates.** Definitions and tool overrides only choose which
  tools are *offered* and fill missing arguments. Every call still goes
  through `ASMToolsManager.execute` and its gates: scope, approvals,
  never-auto tools, interception rules, tool guard, RSI guard and pilot
  policy.
- **Protected roles.** `finding_judge`, `independent_verifier`,
  `risk_assessor` and the commander can be edited but not disabled.
- **Code-owned wrap-up parts.** The wrap-up write-back tool allowlist
  (`submit_finding_candidate`, `record_surface_coverage`, `save_note`,
  `store_memory`) and the reply contract stay in code.

## 1. Agent definitions (P33)

### Storage

Table `agent_definitions` holds one row per org and key. Its fields:

- `kind`: `builtin` or `custom`;
- `display_name`;
- `description`: the commander reads it to pick the agent;
- `prompt_mode` and `prompt_text`:
  - built-in roles use `default`, `append` or `replace`, with the same
    rules as the P8 prompt editor;
  - custom agents use `full`;
- `allowed_tools`: a subset of the catalog, or null for the role default;
- `max_turns`;
- `run_seconds`: a soft limit that triggers the wrap-up;
- `web_search` and `interactive_shell`: tri-state, where null means the
  role default;
- `llm_profile_id`;
- `wrapup_prompt` and `wrapup_turns`;
- `enabled`;
- `version`.

A built-in role gets a row only once an admin saves a change.

### Custom agents

Custom agents default to read-only recon tools (`CUSTOM_DEFAULT_TOOLS`):

- `query_assets`, `query_ports`, `query_technologies`,
  `query_vulnerabilities`;
- `get_asset_details`, `analyze_attack_surface`;
- `search_memory`, `search_knowledge_base`, `get_notes`;
- `search_evidence`, `read_evidence`.

A custom agent whose tools are all read-only uses the recon model tier.

### Skills and MCP servers

The existing per-specialist visibility is reused. Saving `skills` or
`mcp_servers` adds or removes the agent key in each org skill's
`visibility` list and each MCP registration's `allowed_specialists` list.
So the P8 skill code and the P7 registry code serve custom agents
unchanged.

### Version history

Every save writes an `agent_definition_versions` row with a full snapshot,
including the skill and MCP lists. The API can list versions, diff any two
(a unified diff over a stable text rendering) and restore a version, which
saves a new version.

- A built-in reset restores the defaults and keeps the history.
- Deleting a custom agent removes its rows and its visibility entries.

### Fireteam resolution

- `get_specialist(name)` resolves through `agent_definitions.resolve`
  against the current tenant. It reads a cache and never queries the
  database on the event loop.
  - A built-in role gets its overrides applied to a copy.
  - A custom key builds a `SpecialistProfile` with `custom=True`.
  - A disabled role resolves to None, so dispatch skips it.
- The cache is refreshed off the loop by `warm()`. This happens at
  `fireteam_dispatch`, before each specialist run (`_run_specialist`), in
  `commander_extras`, and on save in this process.
- `SpecialistProfile` gained fields that default to today's behaviour:
  - `run_seconds`, `web_search`, `interactive_shell`;
  - `llm_profile_id`;
  - `wrapup_prompt`, `wrapup_turns`;
  - `description`, `custom`.
- `_run_specialist_body` applies these after its own tool additions:
  - `run_seconds` sets the soft deadline;
  - the web-search and interactive-shell switches (PTY tools) add or
    remove tools;
  - tool overrides filter the list (item 3).
- `llm_profile_id` binds the agent's task to that profile in
  `fireteam_dispatch`'s per-profile LLM resolver. A run's launch-time
  profile chain still wins.

### Commander

The commander has its own definition fields:

- **Prompt.** The append or replace prompt is merged into
  `prompt_overrides.load_overrides`. A definition prompt wins over the
  older settings-stored override for the same role.
- **Wrap-up.** See item 2.
- **Other fields.** Run limits and tools are refused (422). Commander tool
  visibility comes from tool overrides.

`commander_extras` lists three things for the commander:

- enabled custom agents, as `key (name): description`, with how to dispatch
  them (`fireteam_dispatch(specialists=[key])`);
- built-in roles whose description the org changed;
- disabled roles.

### API

All routes are admin only and org scoped. A superuser may pass
`?organization_id=`. Every change is audited (`agent.definition.*`).

```
GET    /agent/definitions                 GET /agent/definitions/meta
POST   /agent/definitions                 (custom agent)
GET    /agent/definitions/{key}           PUT/DELETE /agent/definitions/{key}
GET    /agent/definitions/{key}/versions  GET /agent/definitions/{key}/versions/{n}
GET    /agent/definitions/{key}/diff?from_version=&to_version=
POST   /agent/definitions/{key}/versions/{n}/restore
```

### UI

`/settings/agents` (new page) holds `AgentDefinitionsPanel`:

- the agent list;
- the editor: tools, limits, model, skills/MCP chips, wrap-up;
- versions with diff and restore.

## 2. Wrap-up (E21)

### Specialists

`_WRAPUP_PROMPT` is now `_WRAPUP_HEAD` + `_WRAPUP_CONTRACT`, and the
default text is byte-identical to the original.

- A definition's `wrapup_prompt` replaces the head. `{reason}`, `{tools}`
  and `{specialist}` are substituted; other braces are left alone.
- "Allowed now: …" is added when the override omits `{tools}`.
- `wrapup_turns` (1-5, default 2) bounds the loop. The tool-call cap grows
  with extra turns.

### Commander (budget settlement)

`SETTLEMENT_PROMPT` is now `SETTLEMENT_INSTRUCTIONS` + the code-owned
format and data, and the default text is byte-identical.

- The commander definition's `wrapup_prompt` replaces the instructions,
  inserted literally.
- `wrapup_turns` (default 1) lets the orchestrator re-ask, once per extra
  turn, when a reply holds no JSON array.
- Settlement is still gated by `AGENT_SETTLEMENT_BACKFILL`.

## 3. Tool catalog overrides (P24)

### Storage

Table `agent_tool_overrides` holds one row per org and tool:

- **`description`**: at most 600 characters.
- **`defaults`**: validated against the tool's method signature on
  `ASMToolsManager`, at most 2 KB.
  - Each key must be a parameter of the tool.
  - Each value must match the parameter's type.
  - Parameters matching approval, confirm, force, bypass, skip, allow,
    authorization, identity, token, secret, password, cookie, header,
    credential or `*key` can never have defaults.
  - Tools without a known signature accept no defaults.
- **`disabled`**: the tool is hidden from every agent.
- **`agents`**: which agents see the tool. Null means all.

### Where overrides apply

- **Commander tool docs.** `apply_to_docs` replaces description lines (the
  signature is kept), removes hidden tools and adds a "disabled for you"
  line. It is called in the orchestrator next to `commander_extras`.
- **Specialist tool contracts.** `decorate_contract` appends the
  description and defaults. `filter_for_agent` removes disabled and unbound
  tools.
- **Execution.** At the top of `ASMToolsManager.execute`, a disabled tool,
  or a tool not bound to the calling agent, is refused
  (`tool_disabled_by_org` / `tool_not_bound_to_agent`) and recorded as a
  skipped action. The calling agent is `custom_tools.current_specialist`,
  or `commander`. Defaults fill missing keys before every other gate.
- **Cache freshness.** The cache is refreshed off the loop whenever it is
  older than 15 s, so a disable takes effect within 15 s in other
  processes (immediately in the API process).

### API

```
GET    /agent/tool-overrides              GET /agent/tool-overrides/{tool}
PUT    /agent/tool-overrides/{tool}       DELETE /agent/tool-overrides/{tool}  (reset)
```

All routes are admin only and audited (`agent.tool_override.*`). The
existing `/agent/tool-catalog` routes and policies are unchanged.

### UI

`ToolOverridesPanel` is on `/settings/agents`: a tool picker, the
signature, the description, a JSON defaults editor, the disable switch and
agent binding chips.

## 4. Reporter agent (E74)

`services/agent/reporter_agent.py`.

### Trigger

The org setting `agent.reporter_agent_enabled` defaults to **off**.

1. After `create_finding` (Prowl's report_finding) commits, a background
   task checks the setting.
2. When the setting is on, the task writes a Markdown draft.
3. The draft is stored on the finding's metadata as `report_draft`:
   `{status: draft, markdown, model, created_by, created_at, tool_calls}`.

### Enforced in code, not in the prompt

The reporter gets **no tools manager**. Its tools are a fixed dict of three
readers, `get_finding`, `list_evidence` and `read_evidence`, over data that
was already loaded from the database for that finding.

- `call_reporter_tool` refuses any other name.
- `assert_read_only` checks the table at import time and before each call.
  It rejects shell, HTTP, MCP, probe, write and similar names, and any
  function not defined in the module.
- The loop is bounded to 4 turns.
- Evidence reads go through `shield_tool_output` (redacted and framed).
- The prompt ends with the untrusted-data rule.
- Loading the finding is org scoped.

### API

- `GET/PUT /agent/reporter/settings`: GET needs analyst, PUT needs admin,
  and changes are audited.
- `GET/POST/PUT /vulnerabilities/{id}/report-draft` (analyst):
  - GET reads the draft;
  - POST writes a draft now;
  - PUT edits the Markdown or sets `draft | accepted | discarded`.
  - Changes are audited (`finding.report_draft*`).

### Integration with the P56 review

`POST /vulnerabilities/{id}/report-review` reviews the stored draft when
the analyst sends none and the draft is not discarded. The drafting model
then becomes the `subject_model`, so self-review is refused unless allowed.

### UI

- `ReportDraftPanel`, placed above the P56 review in
  `FindingEvidencePanel`, can write, edit, accept or discard a draft.
- A toggle card on `/settings/agents` turns the reporter on or off.

## 5. Custom assistants (P69)

`AGENT_CUSTOM_ASSISTANTS` defaults to **off**. When it is off, every route
answers 404.

### Tables

- `agent_assistants`: owner, name, description, prompt, tools, skills and
  `start_run_granted`;
- `agent_assistant_chats`: chats per assistant and user, separate from
  runs.

### Policy

Admins choose what assistants may use. These are the `agent` settings keys
`assistant_allowed_tools` and `assistant_allowed_skills`:

- **Tools.** The default is `list_runs`, `run_status` and
  `search_run_traces`. The full catalog is those three plus
  `list_llm_profiles` and `load_skill`.
- **Skills.** The default is none.

### Who can do what

- An analyst creates assistants and picks from the allowed lists.
- Only the owner chats with an assistant. An admin can edit or delete any
  assistant in the org.

### Chat

The chat uses the orchestrator-chat JSON protocol. It has the user's
prompt, then a code-owned frame (protocol and tool list), then the
untrusted-data rule.

- **Allowed tools.** A call outside the assistant's allowed tools is
  refused and audited (`agent.assistant.tool`). Tools the admin later
  removes from the policy are dropped at chat time.
- **Run tools.** Run tools delegate to `orchestrator_chat.call_tool`, which
  checks the user's role and org and audits `agent.main.tool`.
- **`start_run`.**
  - It is offered only when an admin granted it (`PUT /{id}/grant`) and
    the user is an analyst.
  - A run goes through `POST /agent/query`: scope, RoE and approvals
    apply.
- **Tool results.** Results are framed before the model sees them.

### Routes

```
GET/PUT /agent/assistants/policy        GET/POST /agent/assistants
PUT/DELETE /agent/assistants/{id}       PUT /agent/assistants/{id}/grant  (admin)
GET /agent/assistants/{id}/chats        GET /agent/assistants/{id}/chats/{chat_id}
POST /agent/assistants/{id}/chat
```

### UI

`/agent/assistants` (`CustomAssistantsPanel`) has the admin policy card,
the assistant list and editor, the grant switch and the chat.

## Flags and defaults

| Flag / setting | Default | Notes |
|---|---|---|
| `AGENT_DEFINITIONS_ENABLED` | on | Additive: no effect until an admin saves a definition |
| `AGENT_TOOL_OVERRIDES_ENABLED` | on | Additive: no effect until an admin saves an override |
| `AGENT_CUSTOM_ASSISTANTS` | **off** | Routes 404 when off |
| org `agent.reporter_agent_enabled` | **off** | Admin toggle |
| org `agent.assistant_allowed_tools` / `_skills` | 3 run read tools / none | Admin policy |

## Behaviour changes with no flag

- **`with_untrusted_rule`.** It appends the rule unless the prompt already
  ends with it. This is a safety fix.
- **Default prompts.** The wrap-up and settlement prompts are split into an
  editable part and a code-owned part. The default text is unchanged, and a
  test checks it.

## Shared files touched

- **`services/agent/fireteam_service.py`.** Role construction only:
  - profile fields;
  - `get_specialist` resolution;
  - `_definition_profile` before a run;
  - tool switches and filters after the pilot filter;
  - contract decoration;
  - the run-seconds soft deadline;
  - the wrap-up head and turns.
- **`services/agent/tools.py`.**
  - The tool-override check at the top of `execute`.
  - The definitions warm at the start of `fireteam_dispatch`.
  - The bound LLM profile in the per-specialist resolver.
  - Reporter scheduling after `create_finding`.
- **`services/agent/orchestrator.py`.**
  - Tool docs overrides next to `commander_extras`.
  - Commander wrap-up instructions and turns in
    `_settle_unsubmitted_leads`.
- **Smaller backend edits.**
  - `services/agent/settlement.py`;
  - `services/agent/prompt_overrides.py`;
  - `services/agent/content_shield.py`;
  - `api/routes/report_review.py`;
  - `core/config.py`;
  - `main.py`: 3 routers and 1 model import.
- **`frontend/src/lib/api.ts`.** Additive types and methods.
- **Existing frontend pages.**
  - `app/settings/page.tsx`: two links.
  - `components/findings/FindingEvidencePanel.tsx`: one panel.
  - `i18n/messages/en.json`: new keys. The other locales fall back to
    English.
- **New frontend files.**
  - Components: `AgentDefinitionsPanel.tsx`, `ToolOverridesPanel.tsx`,
    `CustomAssistantsPanel.tsx`, `findings/ReportDraftPanel.tsx`.
  - Pages: `app/settings/agents/page.tsx`, `app/agent/assistants/page.tsx`.

## Left out

- **Two places to edit prompts.** The P8 `/settings/prompts` editor still
  exists. A definition prompt wins over it for the same role; the two
  sources are not merged into one UI.
- **Commander limits.** The commander's turn and time limits stay per run
  (launch settings and run templates), not in its definition.
- **Bound LLM profile.** It applies through task routing. A run launched
  with an explicit model chain keeps that chain.
- **Tool docs.** Description overrides on commander docs replace only
  single-tool lines. Grouped doc lines such as `**a** / **b**` keep their
  text, but hidden tools are still listed as refused and refused at
  execution.
- **Cache staleness.** Up to 15 s in other worker processes.
- **Reporter.** No automatic re-draft when evidence changes. An analyst
  can write a new draft.
- **Assistants.**
  - No streaming.
  - No sharing between users.
  - The tool catalog is the read-only orchestrator-chat tools plus skills.
    No custom tools or MCP.
- **Translations.** New UI strings are English only.
