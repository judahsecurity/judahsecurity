# Parity phase P8 "workspace": skills, tools, prompts, workspace, uploads, mentions

Rows: P23, P24, P25, P26, E47, P28, P29, P30, P33. An independent Python/TS
implementation. ARTEX (skill_zip.go, skill_usage.go, skill_gaps.go, customtool.go,
workspace.go, chatupload.go, chat_mentions.go, web system/{skills,tools,agents}) was read
for behavior only.

## What shipped

### Org skills (P25)

- Table `agent_org_skills` (per org: `name`, `description`, `body`, `files` map of
  relative path to text, `enabled`, `override_bundled`, `visibility` = list of
  `commander` / specialist names / `*`).
- Merge with the bundled packs (`services/agent/org_skills.py`): a bundled pack of the
  same name wins unless the org skill has `override_bundled`. An org skill is offered
  only to the agents in its visibility.
  - Commander: an "Organization skills" index (name + description) is appended to the
    tool docs; it loads one with the new read-only tool `load_skill(name)` (no name
    lists the catalog).
  - Specialists: `specialist_skills.skill_pack_for(specialist, org, session)` resolves
    each bundled pack through the merge (so an override replaces it), and appends the
    bodies of org skills that list the specialist by name (max 3, 12k chars; `*` skills
    are reachable via `load_skill`, which is added to that specialist's tools). The
    function now runs in a thread when an org is set (DB access).
- Zip import validation (never extracts to disk): 2 MB zip, 4 MB expanded, 64 files,
  512 KB per file; refuses absolute paths, `..`, backslashes, drive letters, hidden
  files, symlink entries, encrypted entries, compression other than stored/deflate,
  entries that inflate past their declared size, non-UTF-8 or NUL-containing files, and
  extensions outside a text allowlist. `SKILL.md` must sit at the root or in one
  top-level folder and start with frontmatter carrying `name` and `description`.
- Export: `<name>/SKILL.md` (frontmatter + body) plus the companion files; bundled packs
  can be exported too as a starting point.
- UI `/settings/skills`: org skill table (enable toggle, export, edit, delete), editor
  dialog (body, companion files, visibility chips, override switch), zip import (with a
  "replace on import" switch), bundled list (view, export).

### Skill usage and gaps (P26, E47)

- Table `agent_skill_events` (org, session, agent, skill name, category
  `skill | methodology | chat_skill`, kind `load | miss`, source).
- Recorded: specialist pack loads (bundled or org), `load_skill` loads and misses,
  `lookup_methodology_procedure` loads and misses (unknown `methodology_id`), and an
  explicit `/skill <name>` in chat (`POST /agent/skills/resolve`): load when it
  resolves, miss when not (agent `operator`). Writes run off the event loop and never
  raise.
- Reports grouped by name: most-loaded skills and most-requested missing skills (count,
  distinct runs, last seen, which agents asked), window 1-365 days. The gaps table on
  `/settings/skills` has a "write this skill" shortcut that opens the editor prefilled.

### Custom tools (P23) and tool catalog (P24)

- Table `agent_custom_tools` (name, description, kind `http | sandbox_script`, JSON
  parameter schema, non-secret config, encrypted secrets, enabled, allowed specialists,
  last test status).
- Agent tools `custom_tool_list` (read-only) and `custom_tool_call(tool, params)`; the
  enabled tools and their parameter signatures are listed in the commander's tool docs.
  Specialists get the two tools only when a tool lists them (or `*`), as with the MCP
  registry (`custom_tools.current_specialist` is set per specialist run).
- Gate: `confirmation_service.gate` evaluates `custom_tool_call` under the policy key
  `custom:<name>`. Only a policy key that matches that name (exact or pattern such as
  `custom:*`) applies; otherwise the decision is `confirm`, even when the org turned
  `tool_confirmation_enabled` off. Interception rules, RoE and pilot escalation apply as
  for any tool.
- `http`: URL / header / body templates with `{{param}}`, `{{target}}` (scheme+host of
  the run's primary target) and `{{secret.NAME}}` (headers and body only, never the
  URL). The URL host must be fixed or `{{target}}`; parameters fill path and query only
  (URL-encoded). JSON bodies keep parameter types (`"{{n}}"` becomes the typed value).
  Before sending: `assert_url_in_scope` (the run's assessment scope) and
  `assert_method_allowed` (write policy; DELETE needs an approved path), then the tool
  guard. Sent through `assessment_httpx_options()` (assessment proxy, egress governor,
  request-budget hooks, write recording), redirects not followed, 8k output, secret
  values redacted from output, `set-cookie` dropped.
- `sandbox_script`: Python checked by `custom_probe.validate_probe_source` at save time;
  runs only through `run_custom_probe_isolated` (probe runner behind probe-egress) with
  the run's assessment scope and method policy. `PARAMS` / `SECRETS` are injected as
  dicts. Any probe mode other than `isolated` refuses with `isolation_unavailable`.
- Parameter schema: a JSON Schema subset (object of `string | integer | number |
  boolean | array` of scalars, `enum`, `pattern`, `maxLength`, `minimum`, `maximum`,
  `maxItems`, `default`, `required`) validated without the jsonschema package; unknown
  parameters are refused.
- Test endpoint (admin, audited): runs once with a scope of exactly the chosen target,
  which must be an in-scope asset of the org (or a subdomain of one).
- Every agent call is audited (`agent.custom_tool.call`).
- Tool catalog: every built-in tool (from the tool docs and phase map) with description,
  phases and class: `read_only` (READONLY_TOOLS), `safe_recon` (SAFE_RECON_TOOLS), or
  the policy decision (`auto | confirm | deny`); custom tools listed as `custom:<name>`.
  Admins set or clear one `tool_confirmation_policy` entry per tool (known tool names,
  `custom:<existing>`, or `*` patterns only; audited `agent.tool_policy.update`).
- UI `/settings/tools`: custom tool CRUD (HTTP and script forms, masked secrets), test
  dialog, catalog with filter and per-tool policy select.

### Prompt editor (P33)

- Overrides stored in the `agent` settings module under `custom_system_prompts`
  (`{role: {mode, text, updated_by, updated_at}}`; a legacy plain string means
  replace).
- Commander: `replace` swaps the static instruction block of the planner prompt (the
  part before the per-step state); `append` adds an "Organization instructions"
  section. Proof guidance, assessment guidance, tool docs and per-step state are always
  added by code. Bounded pilot prompts are never overridden.
- Specialists: `replace` swaps the role prompt (`system_prompt_suffix`); `append` adds
  after it. Skill packs, proof guidance and authorization notes are still appended.
- Variables `{current_phase} {iteration} {max_iterations} {objective} {target}
  {specialist} {organization_id}` are substituted; any other brace text is left as
  written (no `str.format`), so JSON examples need no escaping.
- API: list roles, get (default, override, effective preview), put, delete (reset),
  preview with variables. Admin only; `agent.prompt.override` / `agent.prompt.reset`
  audited. Overrides are cached 15 s per org and invalidated on save.
- UI `/settings/prompts`: role picker, mode, editor, preview with editable sample
  variables, reset, collapsible default.

### Workspace browser (P28): where the files live

One workspace per session, shared with P13b. P13b (merged into the base branch while
P8 was in progress) added `services/agent/workspace.py`: a per-session directory
`AGENT_WORKSPACE_DIR/<org_id>/<session_id>/` with confined paths, the upload API
`POST/GET /agent/sessions/{id}/files` and `DELETE /agent/sessions/{id}/files/{name}`,
used by the Ghidra tools. P8 reuses that directory and those routes. It does not add a
second root or a second upload route. The overlap was resolved like this:

- Operator uploads stay where P13b puts them: top-level files of the session directory.
  Their workspace path is the bare file name (`report.har`), which is also the path
  `ghidra_analyze` takes.
- P8 adds three agent-written sections under the same directory: `sandbox/`,
  `scripts/` and `artifacts/` (`services/agent/session_workspace.py`, which calls
  `workspace.session_dir`). `workspace.save` refuses uploads named after a section
  (`sandbox`, `scripts`, `artifacts`, `uploads`). It also enforces the new per-session
  quota.
- The P13b `/files` routes are unchanged (an analyst lists, uploads and deletes uploads).
  The upload response also gains `path` and `preview` for chat attachments. The P8
  browser routes (`/workspace`, `/workspace/file`, `/workspace/download`, `DELETE
  /workspace/file?path=`) are new paths that cover every section.
- An earlier P8 draft had its own root (`AGENT_WORKSPACE_ROOT`), its own
  `POST /uploads` route, a 5 MB upload cap and an extension allowlist. All of these were
  dropped. Uploads now use P13b's cap (`AGENT_WORKSPACE_MAX_FILE_BYTES`, 100 MiB) and
  accept any file type, because Ghidra needs binaries.

Investigation of the runner side: the sandbox workspace (`current_sandbox_workspace`)
lives in the probe-runner container. There is one directory per hunt task, owned by a
per-task uid that root in the runner cannot read (no DAC_OVERRIDE), and it is deleted
after 30 min idle. The backend can reach only the probe-egress relay, and only to run
scope-checked jobs. A file-read path through the relay would widen the one component
that enforces network scope. So the existing job channel feeds the backend workspace:

- `sandbox/<workspace id>/...`: after each job that uses a task workspace, the runner
  returns a bounded snapshot of the workspace's text files (`snapshot_workspace`). It
  reads them as the workspace uid, with limits of 40 files, 64 KB each and 512 KB in
  total, and it skips hidden files, symlinks and anything deeper than 4 levels. The relay
  passes the snapshot through. `custom_probe` exposes it as `workspace_files`, and the
  tool manager mirrors it into the backend workspace and drops it from the model's copy.
- `scripts/`: every custom probe, sandbox_shell command and sandbox_browser script the
  agent ran, with its stdout (`.out`).
- `artifacts/`: files the agent saves with the new tool `workspace_write_file` (PoCs,
  notes), up to 1 MB per call.

Safety:

- The org id is part of the path, and P13b validates the session id.
- Every relative path is checked part by part. `..`, absolute paths, backslashes, NUL
  and hidden parts are refused. A bare name must be an upload; any other path must start
  with a section.
- No path component may be a symlink. The resolved path is checked again under the base
  directory, and writes use `O_NOFOLLOW`.
- Agent writes are capped per call (1 MB, or 64 KB per mirrored file), and the whole
  workspace is capped by `AGENT_WORKSPACE_MAX_SESSION_BYTES` (1 GiB).
- The session must not belong to another org (`_require_session_org`).
- Previews of text, markdown and JSON are capped at 256 KB, and binaries are never
  previewed. Downloads are always `attachment`, with `nosniff` and a sandboxing CSP.
- Delete is analyst-only and audited.

`docker-compose.yml` sets `AGENT_WORKSPACE_DIR=/app/data/agent_workspaces` on the
backend and the autonomy worker and mounts a named volume (`agent_workspaces`) there.
The entrypoint chowns it. P13b's code default (`/tmp/prowl-workspace`) still applies
outside compose.

UI: a "Files" tab in the agent run panel (`WorkspacePanel`). It lists files grouped by
section and supports preview, download and delete.

### Chat uploads (P29)

- Files go up through P13b's `POST /agent/sessions/{id}/files` (analyst, multipart).
  The cap is `AGENT_WORKSPACE_MAX_FILE_BYTES`, with at most 200 entries and the session
  quota. The name is reduced to `[A-Za-z0-9._-]`; a second upload with the same name
  replaces the first (P13b behavior). Uploads are audited (`agent.workspace_upload`).
- A message carries `attachments: ["<file name>", ...]` in REST `POST /agent/query` and
  in the WebSocket `query`. The server checks that each one is an existing top-level
  upload of this session (not an agent-written file and not a symlink). It then appends
  an `<attachments>` manifest (path, size, kind, sha256 prefix) labelled as data.
- The agent reads the files with the new read-only tools `workspace_list_files` and
  `workspace_read_file`. Binary files are reported but not shown; they can go to
  `ghidra_analyze` when Ghidra is configured.
- UI: a paperclip button and chips in the chat composer. Uploading before the first
  message creates the session id.

### @mentions (P30)

- `GET /agent/mentions?q=`: up to 8 findings (title or id), assets (value/name or id)
  and agent sessions (title or id) of the caller's org.
- A message carries `mentions: [{type, id}]` (max 10). The server validates type
  (`finding | asset | session`), id shape (integer ids for findings and assets), and
  tenant (a finding through its asset's org); a mention of another org's object is
  refused (404), not silently dropped. Valid mentions expand into a
  `<mentioned_context>` block labelled as platform data, not instructions.
- UI: typing `@` in the composer opens suggestions; picking one inserts `@label` and a
  chip. Pilot mode accepts neither attachments nor mentions.

## Flags (`backend/app/core/config.py`)

| Flag | Default | Why |
|---|---|---|
| `AGENT_ORG_SKILLS_ENABLED` | true | Additive: nothing changes until an admin adds an org skill |
| `AGENT_SKILL_USAGE_ENABLED` | true | Bookkeeping only (one row per load/miss) |
| `AGENT_CUSTOM_TOOLS_ENABLED` | true | Additive: needs an admin-registered tool; calls default to confirm |
| `AGENT_CUSTOM_PROMPTS_ENABLED` | true | Additive: no effect without an admin override |
| `AGENT_WORKSPACE_ENABLED` | true | Browser routes, script capture, sandbox mirroring, workspace tools (P13b `/files` uploads are not gated by it) |
| `AGENT_WORKSPACE_MAX_SESSION_BYTES` | 1 GiB | Per-session total, also enforced on P13b uploads |

Reused from P13b, not added here: `AGENT_WORKSPACE_DIR` (`/tmp/prowl-workspace`;
compose sets `/app/data/agent_workspaces`) and `AGENT_WORKSPACE_MAX_FILE_BYTES`
(100 MiB per upload; also the download cap).

Probe runner env: `PROBE_SNAPSHOT_MAX_FILES` (40), `PROBE_SNAPSHOT_MAX_FILE_BYTES`
(64 KB), `PROBE_SNAPSHOT_MAX_TOTAL_BYTES` (512 KB).

Agent-loop changes are all additive (new tools, extra prompt sections only when an org
has skills/tools/overrides, skill events), so they default on.

## API

```
GET    /agent/skill-library                      POST /agent/skill-library
GET    /agent/skill-library/agents
GET    /agent/skill-library/usage?days&limit     GET  /agent/skill-library/gaps?days&limit
GET    /agent/skill-library/bundled/{name}       GET  /agent/skill-library/bundled/{name}/export
POST   /agent/skill-library/import?replace       (multipart zip)
GET    /agent/skill-library/{id}                 PUT/DELETE /agent/skill-library/{id}
GET    /agent/skill-library/{id}/export
GET    /agent/custom-tools                       POST /agent/custom-tools
PUT    /agent/custom-tools/{id}                  DELETE /agent/custom-tools/{id}
POST   /agent/custom-tools/{id}/test             {target, params}
GET    /agent/tool-catalog                       PUT  /agent/tool-catalog/policy {tool, decision|null}
GET    /agent/prompts                            POST /agent/prompts/preview
GET    /agent/prompts/{role}                     PUT/DELETE /agent/prompts/{role}
GET    /agent/sessions/{id}/files                (P13b: uploads)
POST   /agent/sessions/{id}/files                (P13b: multipart upload; now returns path, preview)
DELETE /agent/sessions/{id}/files/{name}         (P13b)
GET    /agent/sessions/{id}/workspace
GET    /agent/sessions/{id}/workspace/file?path=     (preview JSON)
GET    /agent/sessions/{id}/workspace/download?path=
DELETE /agent/sessions/{id}/workspace/file?path=
GET    /agent/mentions?q=
POST   /agent/query   + attachments[], mentions[]   (WebSocket query: same fields)
```

Roles: reads need analyst (workspace browser reads and mentions need viewer); writes
need admin (uploads and workspace deletes need analyst). Superusers may pass `?organization_id=` on the skill, tool
and prompt routes.

New agent tools: `load_skill`, `custom_tool_list`, `custom_tool_call`,
`workspace_list_files`, `workspace_read_file`, `workspace_write_file` (all but
`custom_tool_call` are in READONLY_TOOLS: no target traffic).

## Left out / known limits

- Workspace files the agent writes in the runner are visible only through the
  post-job snapshot (text files within the caps); binaries and files over the caps stay
  in the runner and expire with it. Outside a hunt task sandbox jobs have no
  persistent workspace, so only the script and its stdout are kept.
- Custom HTTP tool exchanges are metered and write-recorded by the assessment
  transport but are not stored as `http_exchange` evidence records (sandbox script
  tools are, via the probe recorder).
- Org skills have no version history; each save replaces the previous content (audited).
- Mentions cover findings (vulnerabilities), assets and agent sessions; not users,
  scans or reports.
- Upload content is not scanned; files are only offered back as downloads, never
  rendered as HTML. Uploads accept any type (P13b, for Ghidra). The earlier P8 text-only
  allowlist and image/PDF magic checks were dropped when the workspaces merged.
- Downloads read the file into memory, up to `AGENT_WORKSPACE_MAX_FILE_BYTES`.
- Prompt overrides do not apply to the bounded pilot, the finding judge's code-owned
  review rules, or report-generation prompts.
