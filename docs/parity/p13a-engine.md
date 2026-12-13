# P13a: engine long tail (graph, memory, lessons)

Rows: E11, E12, E13, E15, E17, E22, E26, E30, E31, E42, E43, E51, E52, E53,
E55, E58, E59.

The goal is durable run memory that the commander, the specialists and the
operator can all read back. It lives in eight new tables (models in
`backend/app/models/agent_engine_memory.py`). Each table is scoped by
organization and session. Reads and writes go through small service modules
in `backend/app/services/agent/`, and `engine_store.py` is their single
session helper and test seam. Nothing in this phase sends traffic to a target.

## What shipped

### Facts with provenance (E13): DONE

- Table `agent_facts`, service `fact_store.py`.
- Each fact carries a structured scope: `host`, `path`, `method`, `actor`,
  `status_code`, and `untested_dimensions`. `clean_scope` refuses unknown
  keys.
- Each fact also records:
  - its source: `target_response`, `tool_output`, `third_party_intel`,
    `operator_input`, `inference`;
  - its origin: `agent`, `specialist`, `dreamer`, `ingest`, `human`;
  - its confidence, `verified`, evidence ids, asset ids and an intent ref.
- Identical facts (same dedupe key) merge their evidence instead of adding a
  row.
- A negative fact returns a warning not to generalise it beyond its scope. If
  the scope is incomplete, a second warning names the missing fields.
- Facts from the Dreamer are always stored as unverified `inference`. Prompts
  label them `dreamer-unverified`.
- Every fact is mirrored as a `fact:<id>` graph node. Facts are also kept in
  the engagement brain (last 60) and rendered in its prompt section.
- Specialist reports' facts are ingested by `_record_specialist_memory` in
  `fireteam_service.py`.
- Commander tools: `record_fact`, `list_facts`.

### Exploration graph with asset anchors (E11, E12): DONE

- Tables `agent_graph_nodes` and `agent_graph_edges`, service
  `exploration_graph.py`.
- Node kinds: goal, intent, fact, finding, hint, capability, wait.
- Edge kinds: spawns, derived_from, yields, proves, supersedes.
- Nodes are upserted by a stable `ref`. Asset anchors merge and are never
  dropped. Edges never cross sessions.
- `sync_from_brain` runs on each think turn and writes the following, with a
  change hash so unchanged items are not rewritten:
  - the goal;
  - attack-surface candidates;
  - hypotheses, linked `derived_from` to their candidate;
  - operator hints;
  - follow-up proposals;
  - gate facts.
- Fireteam dispatches are recorded as intents (`record_dispatch`).
  `create_finding` records a finding node linked to the intent that produced
  it, plus `tested_asset_ids` in the finding metadata.
- Commander tools: `graph_overview`, `get_node`.
- UI: a new **Engine memory** card on the run panel's Control tab. Its Graph
  view shows nodes in one column per kind with their edges. Clicking a node
  shows its payload and its neighbours, and neighbours are clickable.

### Persisted worker traces (E30): DONE

- Table `agent_specialist_traces`, service `specialist_traces.py`.
- Each specialist tool result and each final report is stored under the
  run's `run_key` (now on `SpecialistReport`). This happens off the event
  loop, via `asyncio.to_thread`.
- Commander tools:
  - `list_specialist_traces` returns runs with tool and failure counts,
    verdict and summary;
  - `search_specialist_traces` is a keyword search where all terms must match;
  - `get_specialist_output` returns a paged full output.
- UI: the Traces tab lists runs, searches traces and pages through one
  output.

### Planning waits (E31): DONE

- Waits are `wait` graph nodes with `reason`, `revisit_condition`,
  `checkpoint` and an optional intent link.
- Commander tools: `record_planning_wait`, `list_planning_waits`,
  `resolve_planning_wait`.
- With `AGENT_PLANNER_MEMORY_BLOCK` on, open waits are injected into the
  think prompt.

### Capability ledger with strict mode (E15): DONE

- Table `agent_capabilities`, service `capability_ledger.py`.
- The status is held, required or closed:
  - `held` requires proving ids, either evidence or findings;
  - `closed` requires a `close_reason`.
- Every change is appended to `history`. Each capability is mirrored as a
  `capability:<id>` node.
- Before a specialist is dispatched, `check_directive` matches the directive
  against closed capabilities (verb, object, and holder / allowed
  identities):
  - shadow mode (default): the conflict is logged;
  - with `AGENT_CAPABILITY_STRICT`: the dispatch is refused with a blocked
    report (`rewrite_hint=capability_closed`).
- Commander tools: `record_capability`, `list_capabilities`.

### Coverage frontier and audited waiver (E17): DONE

- Table `agent_coverage_waivers`, service `asset_frontier.py`.
- In-scope assets are the org's active host-type assets that match the run's
  scope hosts, including subdomains. Each is split into tested, waived or
  untested. An asset counts as tested when it has evidence-index hosts,
  facts, findings, or closed intents.
- Waivers:
  - apply to one session, or to the whole organization;
  - need a reason of at least 8 characters;
  - are analyst-only and audited (`agent.coverage_waiver_added` and
    `agent.coverage_waiver_revoked`);
  - are revoked, never deleted.
- The commander tool `list_untested_assets` reads the frontier. With
  `AGENT_PLANNER_MEMORY_BLOCK` on, a frontier block is injected when there
  are at least two in-scope assets.
- UI: the Coverage tab lists untested assets, each with a waive field, and
  shows active waivers with a revoke button.

### Lessons (E42): DONE

`finding_lessons.py` changes:

- **Retest caution.** A finding retested as `fixed` or `inconclusive` becomes
  a caution lesson. One retested as `reproduced` becomes a positive lesson.
- **Org and category scoping.** Each lesson has a category from keyword
  classes (xss, sqli, ssti, ssrf, idor, auth, …), with a fallback to the
  brain's classifier. Lessons remain organization-scoped.
- **`agent_lesson_usage` ledger.** One row is written for each lesson shown to
  the commander or a specialist, with the mode (shadow or inject), audience,
  category and cue.
- **Measurement.** `GET /agent/lessons/usage` compares the modes, including
  how often a finding class from a negative lesson is reported again in the
  same session.
- **Specialist inject** (`AGENT_LESSONS_SPECIALISTS`). A specialist gets the
  lessons whose category matches its lane (cached for 120 s) after its
  constraints block.

### Dreamer (E43): DONE (flag off)

- Table `agent_dreamer_state`, service `dreamer.py`.
- A background loop starts only when `AGENT_DREAMER` is on. It also needs the
  per-session switch: `PUT /agent/sessions/{id}/dreamer`, analyst-only and
  audited as `agent.dreamer_toggled`.
- Each pass:
  1. takes a lease with a conditional UPDATE, so only one worker processes a
     session at a time;
  2. checks the daily cap (`AGENT_DREAMER_DAILY_CAP`) and the minimum
     interval;
  3. reads new specialist traces and facts since its cursor, with
     credentials redacted and the Dreamer's own facts excluded;
  4. makes one tool-free model call for a few conclusions and next-step
     hints. Conclusions become facts; hints become graph `hint` nodes.
- Everything a pass publishes is stored as unverified `dreamer` origin, so it
  is never treated as proof.
- Turning the switch off bumps a generation counter, which makes a pass
  already in flight discard its output.
- UI: a switch on the Ledger tab.

### Digest compaction (E22): DONE (flag off)

- Service `digest_compaction.py`. With `AGENT_DIGEST_COMPACTION` on, the
  think node splits the execution trace into hot and cold steps. Hot steps
  are recent, or mention an open hypothesis id. The split only happens when
  there are at least 5 cold steps.
- The cold steps are summarised by the model, then compacted with the
  existing deterministic compactor. The full cold steps go to
  `compaction_archive` (new LangGraph state key, and a per-session in-process
  cache).
- If the model is unavailable, the deterministic path is used unchanged.
- Commander tool `expand_digest(digest_id, offset)` pages the archived steps
  back.

### Tool RAG (E26): DONE (flag off)

- Service `tool_rag.py`. With `AGENT_TOOL_RAG` on, the phase tool docs are
  BM25-ranked against the current turn (objective, last thought and recent
  observations). The docs keep:
  - the core tools;
  - always-keep tools;
  - recently used tools;
  - the top `AGENT_TOOL_RAG_TOP_K` (default 30).
- A note lists the tools that were hidden. Execution is never restricted;
  only the docs are projected.

### knowledge_lookup (E51): DONE

- Service `knowledge_lookup.py`, offline only. It looks up CWE entries (the
  cached catalog if already loaded, otherwise the built-in fallback set),
  CAPEC through the CWE→CAPEC map, ATT&CK techniques, web security topics and
  methodology procedure packs.
- Lookup is by id (`CWE-79`, `CAPEC-66`, `T1190`, `web_sqli`) or by keyword
  ranking.

### diff_identity (E53): DONE

- Service `identity_diff.py`. It compares two HTTP exchanges the run already
  recorded, typically the same request sent as two identities. It sends no
  traffic. It reports:
  - status and length;
  - whether the requests match, ignoring credential headers;
  - whether the credentials are the same, different or not observed;
  - whether the bodies are equal after JSON normalisation;
  - the names of changed JSON fields.
- It never assigns a verdict, and never compares or returns credential
  values.

### ingest_scan_output (E55): DONE

- Service `scan_ingest.py`. Supported formats, with auto-detection:
  - nmap XML, parsed by lxml with entities and network access off (XXE-safe);
  - nuclei JSONL;
  - httpx JSONL;
  - ffuf JSON.
- Rows become `ingest`-origin facts. New in-scope hosts can become assets
  (at most 100 per call, and only hosts inside the run's scope).
- Input comes as inline text, or as a file path. Paths are confined to
  `AGENT_SCAN_INGEST_DIR`; an empty value disables path reads.

### RSI contract and guard (E58): DONE

- `docs/RSI_CONTRACT.md` states what a run may not rewrite about itself:
  - skill packs;
  - methodology procedures;
  - agent service code and prompts;
  - Vanguard and Claude skills.
- `rsi_guard.py` runs first in `ASMToolsManager.execute` (`AGENT_RSI_GUARD`,
  on). Write-capable tools whose arguments name a protected path are refused
  with `error: rsi_guard`, and a skipped action is logged.

### Skill pack (E59): DONE (flag off)

- `skill_packs/field_discipline/SKILL.md` is our own text. It tells the
  specialist to:
  - prove ownership before sending the first packet;
  - treat an empty scan as a tool failure until shown otherwise;
  - keep negatives scoped;
  - re-probe before publishing.
- With `AGENT_FIELD_DISCIPLINE_PACK` on, it is appended to every specialist
  except `risk_assessor` and `independent_verifier`.

### Template digests (E52): DONE

- `custom_template_store.py` builds a SHA-256 manifest of the org's nuclei
  templates (`MANIFEST.json`, written when the templates are materialised)
  and a catalog revision digest. `GET /nuclei-templates/manifest` returns it.
- If `NUCLEI_TEMPLATE_PINNED_REVISION` is set and does not match, no
  templates are materialised: the files are pruned and the scan runs without
  custom templates.

## Flags (`core/config.py`)

| Flag | Default | Why |
| --- | --- | --- |
| `AGENT_EXPLORATION_GRAPH` | on | Additive writes only; nothing reads the graph into prompts unless the commander calls a tool |
| `AGENT_PERSIST_SPECIALIST_TRACES` | on | Additive storage, off the event loop |
| `AGENT_PLANNER_MEMORY_BLOCK` | off | Changes the think prompt (waits, capabilities, frontier) |
| `AGENT_CAPABILITY_STRICT` | off | Refuses dispatches; shadow logging until tuned |
| `AGENT_LESSONS_SPECIALISTS` | off | Changes specialist prompts |
| `AGENT_DREAMER` | off | Background model spend |
| `AGENT_DREAMER_DAILY_CAP` | 24 | Passes per session per day |
| `AGENT_DREAMER_INTERVAL_SECONDS` | 600 | Minimum gap between passes |
| `AGENT_DIGEST_COMPACTION` | off | Extra model call; changes the trace the commander sees |
| `AGENT_TOOL_RAG` | off | Hides tool docs from the prompt |
| `AGENT_TOOL_RAG_TOP_K` | 30 | Ranked tools kept besides core/recent |
| `AGENT_RSI_GUARD` | on | Refusal-only safety check |
| `AGENT_FIELD_DISCIPLINE_PACK` | off | Changes specialist prompts |
| `AGENT_SCAN_INGEST_DIR` | "" | Empty disables path reads for `ingest_scan_output` |
| `NUCLEI_TEMPLATE_PINNED_REVISION` | "" | Empty means no pin |

## API

Router: `api/routes/agent_engine_memory.py`, prefix `/agent`.

- Reads need viewer, and access is checked against the session's
  organization.
- Writes need analyst and are audited with `platform_audit.record`.

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/sessions/{id}/graph` | `kind`, `asset_id`, `status`, `limit`; nodes, edges, counts |
| GET | `/sessions/{id}/graph/nodes/{id or ref}` | payload, incoming and outgoing neighbours |
| GET | `/sessions/{id}/facts` | `outcome`, `origin`, `q` |
| GET | `/sessions/{id}/capabilities` | plus `strict` |
| GET | `/sessions/{id}/planning-waits` | open waits |
| GET | `/sessions/{id}/specialist-traces` | runs |
| GET | `/sessions/{id}/specialist-traces/search` | `q`, `specialist` |
| GET | `/sessions/{id}/specialist-traces/{trace_id}` | paged with `offset` |
| GET | `/sessions/{id}/frontier` | `scope=host,host`; default scope comes from the graph |
| GET / POST / DELETE | `/sessions/{id}/coverage-waivers[/{waiver_id}]` | POST and DELETE: analyst, audited |
| GET / PUT | `/sessions/{id}/dreamer` | PUT: analyst, audited |
| GET | `/lessons/usage` | `session_id` optional |
| GET | `/nuclei-templates/manifest` | template digests and revision |

Frontend:

- `lib/api.ts`: `getAgentEngineGraph`, `getAgentEngineGraphNode`,
  `getAgentEngineFacts`, `getAgentCapabilities`, `getAgentPlanningWaits`,
  `getAgentSpecialistRuns`, `searchAgentSpecialistTraces`,
  `getAgentSpecialistTrace`, `getAgentCoverageFrontier`,
  `get/add/revokeAgentCoverageWaiver(s)`, `get/setAgentDreamer`,
  `getAgentLessonUsage`.
- UI: `components/agent/EngineMemoryPanel.tsx`, shown on the Control tab.

## Deliberately left out or limited

- **No WSTG data** in `knowledge_lookup`. The repository has no WSTG
  catalogue, and lookups never download one.
- **CWE** comes from the fallback set unless the CWE cache has already been
  loaded by another feature. `knowledge_lookup` never triggers a download.
- **Specialists do not get `record_fact` as a tool.** Facts in their reports
  are ingested after the run, with specialist origin.
- **Frontier scope.** The API endpoint derives scope hosts from the graph
  unless `scope=` is passed. The commander tool uses the run's live evidence
  index and brain instead.
- **Dreamer scope.** The Dreamer only processes sessions that have a live run
  in the same process (`has_running_task`). It does not wake idle sessions
  and does not coordinate across workers beyond the database lease.
- **Tool RAG** only changes which docs appear in the prompt. Any tool can
  still be called by name.
- **RSI guard** checks tool arguments for protected path markers. It is not a
  filesystem sandbox. The contract doc describes the intent.
- **Field discipline pack** is behind a flag. It is not yet on by default for
  specialists.
- **Template pin** comes from a setting. There is no per-org pin UI.
- **Lesson usage** has no frontend view yet. The usage API and api.ts method
  exist.
- **Digest archive** is kept in LangGraph state and an in-process cache, not
  in its own table. A restart keeps what the checkpointer kept.
