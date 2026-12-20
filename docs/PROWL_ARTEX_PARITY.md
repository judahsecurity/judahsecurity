# Prowl ↔ ARTEX feature parity

Goal: Prowl does everything ARTEX does. This is the full inventory and the
plan to get there. `PROWL_ARTEX_ALIGNMENT.md` covers the planner/worker
shape and the guards already borrowed; this doc covers everything else.

Audited against [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) at `fcfeb8a`
(2026-12-13), re-synced to `e7c8874` (2026-12-14, see `docs/parity/p16-upstream-delta.md`), re-audited at `e24929d` (2026-12-14: 36 new rows, mostly the Android/mobile group added upstream), re-audited at `f30b1c27` (2026-12-16: 13 commits, batch h1, `docs/parity/h1-planner-blindspots.md`; a bug-finding depth audit added E81-E85, T73 and T74, batches j1, k1, k2, m1, m2, n1, q1, q2, q3 and q4, `docs/parity/j1-bugfinding-depth.md`, `k1-identity-matrix.md`, `k2-stubbed-harvest.md`, `m1-depth-finish.md`, `m2-browser-harvest.md`, `n1-upload-exec.md`, `q1-security-fixes.md`, `q2-passive-leads.md`, `q3-android-depth.md`, `q4-platform.md`; the `95c5cea7` re-audit of 36 commits added E95-E99 and T78-T80 (batches w1, x1, x2, x3); q-batches follow the `9c5069c6` re-audit of 49 upstream commits), and independently re-audited at `f870da0a` (2026-12-15: three read-only audits, engine / traffic and sandbox / platform, plus the 19 upstream commits since `62841c2`; their findings were closed by batches g1, g2, s1 and s2, see `docs/parity/`). Prowl is multi-tenant and ARTEX is not, so org scoping (s1) has no ARTEX baseline and is checked by a route-level guard test. ARTEX is AGPL-3.0: we borrow ideas only, and every Prowl module
is an independent Python implementation.

Status: **HAVE** (matched or ahead), **PARTIAL**, **MISSING**, **DONE**
(closed by the parity work tracked here), **SKIP** (deliberately not copied).

## Scorecard

| Area | Features | HAVE | DONE | PARTIAL | MISSING | SKIP |
|---|---|---|---|---|---|---|
| Agent engine | 99 | 14 | 82 | 0 | 0 | 3 |
| Traffic, evidence, control | 80 | 12 | 68 | 0 | 0 | 0 |
| Platform, integrations | 79 | 9 | 70 | 0 | 0 | 0 |
| **Total** | **258** | **35** | **220** | **0** | **0** | **3** |

Per-phase write-ups (what shipped, flags, API, what was left out) are in
`docs/parity/`.

### What is still open

No rows are PARTIAL: T74 (stubbed harvest) was finished by s5 (`docs/parity/s5-harvest-ui-finish.md`). P77 and P78 (sandbox host mappings and Landlock, from the `f30b1c27` re-audit) were closed by batch n2 (`docs/parity/n2-sandbox-hardening.md`). P57 (UI localisation) was closed in B2
(`docs/parity/b2-i18n-pages.md`): every page is localised in 7 locales; the
six non-English catalogues are machine-drafted and not yet reviewed by native
speakers.

Features not verified against real hardware or services: T57 (ADB, tested
against a fake adb server/device), T58 (KVM, not run on a cluster with a KVM
device plugin), and the Cloudflare/Akamai WAF connectors in
T62 (mocked HTTP only). The jadx sidecar (P52) was built and run live in
B1 (`docs/parity/b1-rea-sidecar-live.md`).

The `e24929d` re-audit added 36 rows; a depth check of DONE rows found
narrower or fail-open behaviour in about 20 of them, fixed in
`docs/parity/d1-*.md` to `d4-*.md`.

`docs/parity/f2-approval-depth.md` deepens approvals: built-in destructive
deny rules (T66), the model judge (T31), the stateful guard on by default
(T52/E29) and an opt-in government/education scope-out preset (T67).

Container features were verified against a live Docker daemon (P14a) and the
Kubernetes backend on k3s (P15).

A security review of the parity work (`docs/parity/sec1-review-fixes.md`) fixed nine
findings, including a viewer-writable settings route and allow rules that could
auto-approve never-auto tools.

An injection-hardening pass (`docs/parity/f3-injection-hardening.md`) closed
audit gaps in E34 (only an allowlist of tools was framed, JSON never), E13
(unchecked `observed`/`operator_input` facts), E22, E18 (was SKIP), E28, E32
(now shadow by default) and E46, and added two SKIP rows (E71, E72).

Agent definitions (`docs/parity/f5-agent-definitions.md`) extended P33 and P24, closed
E21 (was HAVE) and added two rows: the reporter agent (E73) and user-created chat
assistants (P67).

Several DONE rows have narrower behaviour than ARTEX's; see the "left out"
section of each `docs/parity/*.md`.

## Phase plan

Each phase ships behind its own flags with tests, and updates this table.

| Phase | Scope | Rows | Size |
|---|---|---|---|
| **P1 Interception** (done) | Argument rules (string/regex/argv), turbo per run, `decided_by` + durable history, always-allow, batch decide, risk score, pending summary | T26–T33, T53 | M |
| **P2 Traffic workbench** (done) | Run traffic list/detail/search API + Traffic tab, Repeater-style replay, SSE tail, HAR export | T2, T3, T5, T8 | L |
| **P3 Evidence on findings** (done) | Evidence panel (pairs, roles, hash status, retests), human bind/unbind, indicator check at bind, POE level, batch evidence ZIP, proof strength in exports, stale-evidence warning | T19–T22, E38–E40 | M |
| **P4 Engine efficiency** (done) | Constant-response gate, hierarchical budgets with admission + final-round reserve, per-host mutation leases, provider refusal failover | E19, E20, E29, E32, E50 | M |
| **P5 Operator control of a live run** (done) | Durable constraints/hints passed to specialists, per-specialist steer/kill, ask_operator from specialists, side questions | E6–E9, E44, T36, T43 | M |
| **P6 LLM platform** (done) | LLM profiles (custom base URL, prices, context window), per-run model chain UI, pool health + breaker reset, quota escalation, call records, usage table + dashboard, context telemetry, OpenAI cache keys | P1–P13, E24 | L |
| **P7 Reach** (done) | Notification channels (Slack/Teams/Discord/webhook/SMTP, filters, delivery log), inbound chat bridge with remote approvals, MCP server exposing Prowl, persisted MCP client registry | P14–P22 | L |
| **P8 Workspace and skills** (done) | Workspace browser, chat uploads, @mentions, org skills (zip import, editor), skill usage + gaps | P25–P30, E47 | M |
| **P9 Runs as objects** (done) | Goals with per-goal proof + ambiguity gate, run templates, categories, relations, event triggers, archives (+ S3), outcome card, conversation pin/rename/batch | E2–E5, E48, P31, P34–P38, T45 | L |
| **P10 Shared browser** (done) | Live view of the agent's browser, take-over/hand-back, operator lock | T42, P50 | L |
| **P11 Traffic shaping** (done) | Rewrite rules, tamper hooks, target-gate approval flow, scanner UA per engagement, retention/encryption controls | T9, T10, T15, T16, T34, T46 | L |
| **P12 Sandbox hardening** (done) | Per-run containers, egress card, global kill switch, isolation self-test, egress-guard overlay | T37–T41 | L |
| **P13 Long tail** (done: P13a engine, P13b integrations, P14a/P14b follow-ups) | Graph-aware compaction, dreamer, capability ledger, tool RAG, knowledge lookup, bbot ingest, Ghidra, search backends, proxy pool, logs view, tool stats, ScopeSentry, SOCKS5 UDP, transparent proxy, WebSocket recording, retarget, VEDAS | remaining | L |
| **P15 Kubernetes** (done) | Helm chart, pod-per-session sandbox, admission policy, k3s e2e | T54, T55 | L |
| **P16 Upstream delta** (done) | Fixes ARTEX merged after the audit, ported where Prowl had the same weakness | — | S |

## P1 Interception (done)

What shipped:

- **Rules** (`services/agent/interception_rules.py`): `tool`, `string`, `regex`
  and `argv` matchers, actions `allow` / `confirm` / `deny`, priority, enable
  switch. Any deny wins; otherwise highest priority, confirm beats allow on a
  tie. Org rules are `interception_rules` in the agent settings (admin);
  session rules sit on `agent_session_controls` (analyst).
- **argv matcher**: exact prefix of one simple command; pipes, lists,
  redirects, `VAR=` prefixes, subshells, background jobs, substitutions and
  wrapper programs (`env`, `sudo`, `sh -c`, interpreters ...) never match.
  Flags are not skipped (`["git","push"]` covers `git push --force`, not
  `git -C r push`). Applies to `sandbox_shell` and `execute_<binary>`.
- **Gate order** (`confirmation_service.gate`): deny rule → read-only fast
  path (skipped if a confirm rule matches) → tool policy → safe recon → allow
  rule (lifts a policy confirm, never a policy deny) → confirm rule → RoE /
  login crawl / pilot / DELETE (an allow rule never lifts these) → turbo →
  autonomous auto-approve → operator.
- **Turbo** (`PUT /agent/sessions/{id}/turbo`): accepts the session's
  approval requests, each recorded as `decided_by_kind: turbo`. Never for
  RoE (when the org requires agent confirmation), pilot, login crawl, DELETE,
  deny rules, or `NEVER_AUTO_TOOLS` (MCP, credentials, custom code,
  masscan, intruder, Metasploit). Every flip is kept in the row's history
  with user and client address, and in the audit log.
- **decided_by**: `human`, `rule`, `model` (AI reviewer), `system`
  (autonomous auto-approve, expiry) or `turbo`, on every request, in the
  `agent_approval_decisions` table (`GET /agent/confirmations/history`).
  Rule, turbo and system approvals get a row even though nobody clicked.
- **Always allow** (`POST /agent/confirmations/{token}/always-allow`):
  approves and adds a narrow allow rule (program + up to two leading
  non-flag words, or the tool), for the run (analyst) or org (admin).
  Refused for protected tools and compound commands.
- **Batch decide** and **pending summary** per session.
- **Risk score** (0–100, level, reasons) on every pending request and in
  the approval card.
- UI: turbo button and risk badge, "Always allow in this run", approve/deny
  all in the agent page; Interception Rules card with a rule tester in
  Settings.

Deliberate difference from ARTEX: an RoE that requires agent confirmation
is a compliance control, so turbo never answers for it (ARTEX's turbo
accepts target approvals).

## Inventory: agent engine (E)

| # | ARTEX feature | Status | Prowl today / gap |
|---|---|---|---|
| E1 | Planner/worker loop, claim queue, quiet wake | HAVE | `penetration_task_graph.claim_next`, `AGENT_WORKER_POOL` (off by default, attack waves only) |
| E2 | Goal decomposition (`set_goals`) | DONE | P9: `run_goals.py`, 1-6 goals per run (`AGENT_GOALS`) |
| E3 | `prove_goal` per-goal proof | DONE | P9: `prove_goal` needs evidence/finding from this run; audited operator waiver |
| E4 | Goal ambiguity gate | DONE | P9: objective gate on autonomous launches, `targetless` opt-out |
| E5 | Planner goal anchor | DONE | P9: goals anchor in commander + specialist prompts, directives cite `goal_id` |
| E6 | Operation constraints (allow/deny, CRUD) | DONE | P5: `agent_operator_constraints`, prompt block for commander + specialists |
| E7 | Human hints with origin | DONE | P5: steers persisted as hints with origin |
| E8 | Per-worker steer/kill | DONE | P5: per-specialist list/steer/kill |
| E9 | Intent intervention (message a paused worker) | DONE | P5: message a waiting specialist |
| E10 | Deepen finding (operator queues follow-up) | DONE | P5: deepen finding → critical cards |
| E11 | Dual graph with fact/hint nodes | DONE | P13a: `exploration_graph.py` node/edge store, `graph_overview`/`get_node` |
| E12 | Finding ↔ several tested assets | DONE | P13a: several asset anchors per finding/fact (`tested_asset_ids`) |
| E13 | Facts with provenance and observation scope | DONE | P13a: `record_fact` with source enum and observation scope. F3: observed `tool_output`/`target_response` facts must cite this session's evidence and quote it, else stored as inferred; `operator_input` refused unless it quotes the operator; hunt negatives need observed provenance |
| E14 | Hypothesis close reason / reopen gate | DONE | P5: close reason, reopen gate (flag) |
| E15 | Capability ledger | DONE | P13a: `capability_ledger.py`; refusal with `AGENT_CAPABILITY_STRICT` |
| E16 | Coverage ledger | HAVE | `coverage_cells.py` |
| E17 | Coverage frontier across assets + waiver | DONE | P13a: `list_untested_assets` + audited coverage waivers; f7: per-run asset set (`agent_run_assets`: scope, `add_asset`, traffic hosts, operator attach/detach, audited) widens the run's frontier (`AGENT_RUN_ASSET_SET`, on), Run assets tab |
| E18 | Discovery gate | DONE | F3: `discovery_gate.py`: "route space exhausted" / "no more routes" / coverage-complete claims refused (record_fact), dropped (specialist reports) or inferred (hunt) until the run has a 50+ entry wordlist run or crawl + param discovery + method probe + JS/docs review (`AGENT_DISCOVERY_GATE`, on) |
| E19 | Hierarchical budgets + admission | DONE | P4: `run_budget.py` clamp + admission (flag `AGENT_HIERARCHICAL_BUDGET`) |
| E20 | Task clock and settle sequence | DONE | P4: final-round reserve; no wall-clock task clock |
| E21 | Wrap-up prompts | DONE | F5: editable wrap-up prompt and turns per role (specialists and the commander budget settlement) in agent definitions; defaults are the original text; write-back tools and reply contract stay code-owned |
| E22 | Cold-graph digest compaction | DONE | P13a: digest compaction + `expand_digest` (`AGENT_DIGEST_COMPACTION`, off). F3: code-owned data rule in the digest prompt, each step framed, digest reply shielded (injected reply falls back to the deterministic brief) and framed for the planner |
| E23 | Context-window refusal guard | DONE | P4: `context_guard.py` (on) |
| E24 | Context-size telemetry | DONE | P6: see P12 |
| E25 | Prompt-cache prefix split, deferred tools | HAVE | `prompt_cache.py`, `describe_tools` |
| E26 | Tool RAG | DONE | P13a: BM25 tool-doc projection (`AGENT_TOOL_RAG`); all tools still callable |
| E27 | Worker projection | HAVE | Lead packets, brain slice |
| E28 | Task brief (who holds what) | DONE | P4: lease holders. F3: `task_brief.py` adds goals, running teammates and their directive goals, open hypotheses, newest facts/findings to every specialist's opening, framed and capped, independent of the lease flag (`AGENT_TASK_BRIEF`, on) |
| E29 | Per-host mutation leases | DONE | P4: per-host mutation leases at tool level (flag `AGENT_MUTATION_LEASES`). F2: leases and the baseline-GET-before-mutation gate on by default as in ARTEX; login/token POSTs, URLs the auth tooling used and an audited per-org exemption list need no baseline. See `docs/parity/f2-approval-depth.md` |
| E30 | Worker trace tools (persisted) | DONE | P13a: persisted specialist traces + search/get/list tools |
| E31 | Planning continuations / waits | DONE | P13a: `record_planning_wait` + open checkpoints in planner block |
| E32 | Constant-response gate | DONE | P4/D2: `constant_gate.py`. F3: `AGENT_CONSTANT_GATE_MODE` defaults to `shadow` (gates recorded and shown as warnings, never refused); `enforce` (or `AGENT_CONSTANT_RESPONSE_GATE`) refuses |
| E33 | Fail-loop / poll-loop guards | HAVE | `loop_guard.py` |
| E34 | Untrusted boundary | DONE | F3: every tool result framed with a nonce (denylist of internal-state tools, JSON included); code-owned untrusted-data rule appended to commander, specialist, hunt planner and digest prompts; planner facts and worker missions framed. The frame is advisory |
| E35 | Finding fingerprint | HAVE | `finding_fingerprint.py` |
| E36 | Semantic duplicate triage | DONE | P4: `duplicate_triage.py` (flag `AGENT_FINDING_TRIAGE`) |
| E37 | Adversarial gate | HAVE | `AGENT_SELF_CHALLENGE` |
| E38 | Finding verification, POE level | DONE | P3: `poe_level` 0-4 in table, detail and exports |
| E39 | Counterevidence / confidence rationale | DONE | P3: `confidence_rationale`, `counterevidence` on create_finding |
| E40 | Finding `report_state` (bounty) | DONE | P3: `report_state` column + API |
| E41 | Evidence snapshots, replay retests | HAVE | Deliberate replay-only divergence |
| E42 | RSI lessons | DONE | P13a: retest caution lessons, `lesson_usage`, specialist injection (flagged) |
| E43 | Dreamer | DONE | P13a: `dreamer.py` (`AGENT_DREAMER`, per-session switch, daily cap) |
| E44 | Side questions | DONE | P5: side questions from read-only snapshot. F4b: async with request id, SSE answer stream, cancel, clear (DELETE); context is the run's recent trace window (or the pause checkpoint's) framed as untrusted, plus brain digest; per-run side memory with cursor and overflow summary; can target one running specialist; no save after clear/delete |
| E45 | `ask_operator` | HAVE | Commander `ask_user` |
| E46 | Skills (SKILL.md) | DONE | `skill_md.py`, packs. F3: skill index block (org-enabled skills, names + one line, capped) in commander and specialist system prompts; F6 added `patch_diff_review` and `sast_triage` packs (own text); g1 added `ai_app_security` (own text, E75) |
| E47 | Skill usage + gaps | DONE | P8: `skill_usage.py` loads/misses, gaps report on `/settings/skills` |
| E48 | Task outcome card | DONE | P9: outcome card endpoint + run details tab |
| E49 | LLM resolution chain, rotation | HAVE | `model_router.py` |
| E50 | Provider refusal → failover | DONE | P4: refusal failover in `model_router.py` (on) |
| E51 | Knowledge pack (ATT&CK/WSTG/CWE lookup) | DONE | P13a + P14b: CWE, ATT&CK Enterprise and WSTG lookup (generated data, attribution in `knowledge_data/LICENSE.md`) |
| E52 | VEDAS signature catalog | DONE | P13a: Nuclei template catalog SHA-256 manifest + pinned revision |
| E53 | Offline identity diff | DONE | P13a: `diff_identity` over two recorded exchanges |
| E54 | Noise profile prompt | DONE | g1: was wrongly HAVE (the governor paces traffic but no prompt told the agent). `noise_profile.py` renders the org's active egress profile (Settings > Traffic, else `AGENT_EGRESS_PROFILE`) as a code-owned block in the commander and every specialist prompt: per-scanner rate flags (nmap/masscan, nuclei, httpx, katana, ffuf, feroxbuster, gobuster, sqlmap, dalfox, wpscan) and the note that raw sandbox scanners are not paced by Prowl's governor; empty for passthrough; `AGENT_NOISE_PROFILE_PROMPT` (on) |
| E55 | Deterministic scanner ingest | DONE | P13a: `ingest_scan_output` for nmap XML, nuclei/httpx JSONL, ffuf JSON |
| E56 | Output spill to file | HAVE | `compact_results.py` |
| E57 | Durable state, lease recovery | HAVE | Postgres checkpointer, snapshots |
| E58 | RSI Loop C contract | DONE | P13a: `docs/RSI_CONTRACT.md` + `AGENT_RSI_GUARD` |
| E59 | Field methodology lessons | DONE | P13a: `field_discipline` skill pack (`AGENT_FIELD_DISCIPLINE_PACK`) |
| E60 | APK static surface extractor (`android_surface.v1`) | DONE | N2: pure-Python AXML/ARSC/manifest/deep-link/NSC/host/secret extractor, zip-bomb caps; tool `android_surface`; g1: code signals per risk class (logging, storage, weak crypto, WebView, native/dynamic code) from dex string tables, native-library strings scanned for secrets, debug-overrides user-CA trust; q3: DEX code anchors for risky platform APIs (`dex_code.py`: caller class/method, constant args, concrete crypto/TLS/storage/PendingIntent issues, budgeted) and static facts (`static_facts.py`: v1-v3.1 signing and debug cert, frameworks, `.apks`/`.xapk` merge, meta-data, backup rules, task risks, FileProvider paths) |
| E61 | `ingest_android_surface` tool | DONE | N2: re-extracts from the APK; in-scope hosts → assets, others → facts; coverage seeds; confirm-gated; g1: seeds the five new risk classes (`insecure_logging`, `insecure_storage`, `weak_crypto`, `webview`, `native_code`) as app-level review cells for every APK; q3: backend API endpoints from URLs, Retrofit annotations and joined relative paths (`endpoints.py`), scope-checked with `OrgTargetScope`, in-scope → `API_ENDPOINT` assets plus web cells (routes, authz/IDOR, input, SSRF), others discovered-not-tested; run-only hosts get cells but no org asset |
| E62 | Coverage entry vector + `requires_device` cells | DONE | N2: web/android_static/device vectors; device cells don't block completion when no device is configured; g1: device-aware gating (`device_gate.py`, `AGENT_DEVICE_AWARE_COVERAGE`, on): with ADB access on and an enabled endpoint for the org, open device cells block `ready_to_complete_coverage` and the scoped completion check unless an operator waives the app asset (existing coverage waiver on `android:<package>`); prompt text and ingest note follow the state |
| E63 | Chat-driven orchestration (spawn/pause/list tasks, author tools/skills from chat) | DONE | N6: orchestrator chat (`AGENT_MAIN_AGENT`, off): start/list/status/stop/steer runs, trace search, LLM profile names, disabled tool/skill/MCP drafts for admin approval; role+org checked, audited per call. F4b: `pause_run`/`resume_run` hold and continue a run (real pause) |
| E64 | Interactive PTY shell sessions in the sandbox | DONE | N5: `shell_open/send/read/close/list` on a pty under a per-job uid, every line through the interception gate (`AGENT_SANDBOX_PTY`, off) |
| E65 | Re-run blocked/exhausted work items | DONE | N1 scheduled work; N6: live fireteam work items (task graph) as a G1 read model, rerun / rerun-blocked inside the live budget, revives an ended run. Hunt-engine intents stay planner-owned |
| E66 | Delayed intents (`not_before`) | DONE | N6: `not_before` on task-graph items (dispatch arg + operator API), filtered before the wave cut, planner sees "waiting until", bounded by `AGENT_MAX_WORK_DELAY_SECONDS` |
| E67 | Bot-checkpoint detection in HTTP tools | DONE | D4: `bot_checkpoint.py` (Cloudflare/Akamai/PerimeterX/DataDome/Imperva markers) in HTTP tools and probe egress; host cool-down + halved rate |
| E68 | Task deadline extension | DONE | N6: run deadline (`AGENT_RUN_MAX_SECONDS`, per run/template) with wrap-up at turn boundaries; `POST /agent/sessions/{id}/extend`, capped total |
| E69 | White-box code audit | HAVE | `services/pentest/source_analysis.py` |
| E70 | API recon / API security skills | HAVE | js_recon, jsluice, katana, rest_inventory; api_test, idor, jwt packs |
| E71 | Experimental `noa` context compression | SKIP | Experimental upstream; Prowl uses digest compaction (E22) |
| E72 | `edr-bypass-re` skill | SKIP | EDR evasion is out of product scope |
| E73 | Operator goal CRUD (add/edit/withdraw goals of a run) | DONE | F4a: `POST/PATCH/DELETE /agent/sessions/{id}/goals`, in-scope goal scope, each change steers the planner; optional revive of an ended run (through the run queue); withdrawn goals never block completion |
| E74 | Reporter agent: report draft per filed finding | DONE | F5: org setting (off); background Markdown draft on `create_finding` with three in-code read-only tools (no shell/HTTP/MCP), stored as `report_draft` for analyst review, read by the P56 review; q4: 11 sections and editorial rules in own words, evidence digest marks drafts out of date, accepted drafts included in findings export, findings report and run report (fences closed, links limited to http(s)), safe Markdown panel with edit mode |
| E75 | `ai-app-security` skill (RAG, MCP, indirect prompt injection) | DONE | g1: own-text pack `skill_packs/ai_app_security/SKILL.md`: map with `ai_surface`/`traffic_surface`, proof is a crossed boundary or an out-of-band canary callback, RAG tenancy, MCP and agent-tool authorization, output handling, a refusal is a result (scoped negative fact); `agent_tools` specialist gets `ai_surface`, `load_skill`, `record_fact` and a pointer in its lane pack; q2: refusal stance rewritten: test server-side enforcement on variant routes, direct API/MCP, other actors and indirect channels before recording a scoped negative |
| E76 | Observation blind spots in the planner input | DONE | h1: `observation_blindspots.py`; deduped by host+path+method+actor, closed only by a newer verified/observed positive with no untested dimensions, redacted, capped (12 items, 1600 B), untrusted-data envelope; `AGENT_PLANNER_BLINDSPOTS` on |
| E77 | Canonical coverage risk classes | DONE | h1: `coverage_classes.py` reviewed alias table in Prowl's own class names; applied at cell ids, seeding, writes and traffic matching; compound labels expand all-or-nothing within the cell cap |
| E78 | Worker time floor; run deadline vs runner timeout | DONE | h1: already per-worker `AGENT_HUNT_WORKER_SECONDS` with a 60 s floor (`hunt_engine.worker_time_budget`); runner timeouts already reported as runner outages; a deadline cut-off now says so (`orchestrator.tool_timeout_error`) |
| E79 | Compact planner control-state view | DONE | h1: `planner_view.py`, `AGENT_PLANNER_COMPACT_VIEW` (off); history lists become counts, failed checkpoint reads stay visible, tool doc and turn note built from the same constants |
| E80 | Tool results ordered before text in a merged turn | DONE | h1: `bedrock_gateway.to_converse_messages` (latent: no tool-result messages produced today) |
| E81 | Generic proof by quoted replay for classes without a validator | DONE | j1 (depth audit G1): `generic_replay_proof.py` `quoted_replay`; recorded attack and control exchanges, fresh replays, quotes in every attack replay and no control, differing constant-gate signatures; capped at high, feeds chaining; `AGENT_GENERIC_REPLAY_PROOF` on |
| E82 | Stall stop dispatches open coverage cells | DONE | j1 (G5): `stall_recovery.py`, up to `AGENT_STALL_RECOVERY_WAVES` (2) waves of the top 6 open cells before the run ends |
| E83 | Per-host discovery gate (five checks) | DONE | j1 (G6): `AGENT_DISCOVERY_GATE_STRICT` on; lazy chunks paged 60 at a time up to 600 per bundle |
| E84 | Protocol checklist depth (GraphQL, WebSocket, OAuth, API limits/exposure) | DONE | j1 (G7): `graphql_authz` rewritten, new `realtime_channel_auth` and `oauth_sso_misconfig` packs, `api_authz_generic` and `api_test` additions, own text |
| E86 | Target fingerprint and vhost warnings | DONE | m1: `target_fingerprint.py`, `AGENT_TARGET_FINGERPRINT` on; default vhost, CDN/WAF block, parking, shared error page, off-host redirect; one planner warning per host, route-exhaustion refused until the real app answers; agent HTTP traffic only |
| E87 | External-surface methodology cards | DONE | m1: four own-text cards (error-layer attribution, redirect internal-host leak, handler file-existence oracle, unauthenticated monitoring console config) |
| E88 | Upload-to-execution test (operator grant) | DONE | n1 (depth audit G8): `upload_exec.py` `test_upload_execution`, off unless the run's `assessment_policy.upload_exec_allowed` grant is set (audited; not in the ARTEX profile); fixed arithmetic-only canaries for PHP/JSP/ASP/ASPX/SSI, result never in the uploaded bytes, proof needs the computed value plus a `.txt` source control, verifier repeats with fresh numbers; every canary in the cleanup ledger, residuals reported. Left: multipart POST only, DELETE-route cleanup only |
| E89 | Chain perceptor in the planner input | DONE | q2: `chain_perceptor.py`, `AGENT_PLANNER_CHAIN_LEADS` on; host-scoped complete and one-step-away chains from proven hypotheses and confirmed candidates, skips queued ones, up to 6 of each per turn |
| E90 | Information-gain stagnation warning | DONE | q2: `stagnation.py`, `AGENT_STAGNATION_WARNING` on; planner-only pivot advice at 6 host attempts or 3 repeats of one specialist without gain; never ends a run |
| E91 | Agent finding-status tool (person approval only) | DONE | q4: `set_finding_status` (`finding_status_tool.py`): this run's own findings in the org, at most 50, reason required, `duplicate_of` for duplicates; never auto-approved (allow rules, turbo, autonomous, judge, AI reviewer all excluded; `NEVER_AUTO_TOOLS`), applied in one locked transaction, status history, audited, notifications |
| E92 | Platform-refusal claims checked against refusals actually issued | DONE | q1: `refusal_ledger.py`, `AGENT_PLATFORM_CLAIM_CHECK` on; dispatcher codes, scope/egress denials and the request ceiling are recorded; a fact claiming a refusal with no ledger match is downgraded to unverified target text (homoglyph/markdown folding), and `record_planning_wait` refuses waits citing such claims |
| E93 | Android device playbook | DONE | q3: own-text `skill_packs/android_device/SKILL.md`, shown to the mobile specialists and summarised for the main agent only when `AGENT_ADB_ACCESS` and `AGENT_ANDROID_DEVICE_PLAYBOOK` are on |
| E94 | Learned world-model sidecar scoring recorded exchanges | SKIP | ARTEX `6d23ef6b`/`9c5069c6`: ships untrained, no published gain over simple baselines, PyTorch sidecar and cross-org training archive conflict with tenant isolation; Prowl's deterministic `blind_diff`, `identity_diff`, `constant_gate`, passive leads and blind spots cover the same signal |
| E95 | Worker debrief contract and falsification-first guidance | DONE | x2: `worker_debrief.py`, observed deltas, unpursued pivots, falsification attempts and a code-counted mutation budget; feeds the planner, hunt memory and the next worker on the route (ARTEX profile) |
| E96 | Universal negation audit on state writes | DONE | x2: `negation_audit.py`, unqualified universal negatives from hunt facts, `record_fact`, kills and debriefs rewritten as scoped inferred negatives, reopenable with a reason (ARTEX profile) |
| E97 | Grey-box route surface from source | DONE | x3: `source_routes.py`/`source_surface.py`, routes from 11 framework families with auth/role detection, unobserved/unauthenticated/BFLA/IDOR/injection cells seeded in scope, semgrep sinks tied to routes, `source_routes` tool, symlink-safe bounded reads, `AGENT_SOURCE_SURFACE` on |
| E98 | Planner fixation and shallow-switching reassessment | DONE | x2: `reassessment.py`, route+class fixation and one-shot directions past unpursued leads trigger a bounded advisory; extends E90 |
| E99 | Same-host verified state facts in worker missions | DONE | x2: `worker_projection.py`, up to 6 verified state facts plus earlier tasks, debriefs and negatives for the route, framed as data (ARTEX profile); extends E27 |
| E85 | Automatic identity authorization matrix | DONE | k1 (depth audit G3): `identity_matrix.py`, `AGENT_IDENTITY_MATRIX` on (inert without registered identities), cap `AGENT_IDENTITY_MATRIX_MAX_CELLS`=400; anonymous plus every registered identity on writes, object-id, tenant and admin-like operations; backfills both ways; keeps completion and route-exhaustion open; failed logins close cells with one reason. m1: auto replay of recorded baselines as each actor (`identity_matrix_replay.py`, 60 per run, 8 per wave; writes only where `AGENT_ALLOW_WRITES` and write rules allow, never DELETE; differentials become pending candidates, never published) and automatic `no_identity_with_role:<role>` skips. No UI |

## Inventory: traffic, evidence, control (T)

| # | ARTEX feature | Status | Prowl today / gap |
|---|---|---|---|
| T1 | Recording MITM proxy + CA | DONE | P11 + P14a: CA download; transparent capture + scope-checked DNS for tools that ignore proxy env (shared runner, opt-in) |
| T2 | Traffic list/search API + page | DONE | P2: traffic API + Traffic tab (`agent_traffic.py`) |
| T3 | Live traffic stream | DONE | P2: SSE live tail |
| T4 | HAR import | HAVE | Per session/identity |
| T5 | HAR export | DONE | P2: HAR 1.2 export, round-trips with import |
| T6 | Capture extension → ingest | HAVE | Stronger (HMAC, encrypted queue) |
| T7 | DevTools send-request panel | HAVE | Prowl extra |
| T8 | Traffic replay from UI | DONE | P2: analyst replay through scope/RoE + assessment transport |
| T9 | Rewrite rules | DONE | P11: `rewrite_rules.py`, `rewritten_by` provenance + traffic filter; f8: the full rule set (both phases, every action) also applies to sandboxed tools' HTTP in the egress relay (plain, CONNECT/TLS-intercepted, WebSocket upgrade request), same evaluator (`traffic_rules_core.py`, byte copy + drift test), scope/never-list/method policy re-checked on the rewritten request, bounded regex, relay exchanges carry `rewritten_by` + trace (`AGENT_SANDBOX_TRAFFIC_RULES`, on) |
| T10 | Tamper hooks | DONE | P11: declarative signing DSL (HMAC/JWT/nonce), versions, dry run; no script VM; f8: hooks also sign sandboxed tools' requests in the egress relay (secrets sealed to the relay token and job, dropped at job end, never logged; signature headers recorded as `[redacted]`; `signed_by` on relay exchanges; fail-closed refuses the request); dry run says whether the sandbox applies a rule/hook |
| T11 | SOCKS5 inbound | DONE | P12: per-connection byte counts + capped first bytes; f7: optional raw TCP capture per stream (org `tcp_capture_bytes`, off unless set; ceiling `AGENT_TCP_CAPTURE_MAX_BYTES`), stored as a sealed evidence blob and listed as a `TCP` traffic row with up/down preview and download |
| T12 | SOCKS5 UDP | DONE | P12: scope-checked UDP ASSOCIATE (`PROBE_SOCKS_UDP`); s2: optional redacted datagram previews per flow (org `udp_capture_bytes`, off unless set; ceiling `AGENT_UDP_CAPTURE_MAX_BYTES`), listed as `UDP` traffic rows (source `socks_udp`) with a UDP tab; previews only, no full blobs. See `docs/parity/s2-sandbox-control.md` |
| T13 | Transparent proxy | DONE | P14a: verified live; iptables REDIRECT + DNS resolver (`PROBE_TRANSPARENT`, `PROBE_DNS_RESOLVER`); no IPv6/DNS-over-TCP |
| T14 | WebSocket/SSE recording | DONE | P11: WebSocket/SSE capture from the Playwright browser; f7: sandbox WebSockets tunnelled through the egress relay (plain and CONNECT/TLS), frames recorded with caps and redaction (`AGENT_SANDBOX_WEBSOCKET`, on; refused under a read-only method policy); s2: SSE and chunked/length-less responses stream through the egress relay instead of being buffered (idle/duration limits, ends with the job), events recorded with timing, caps and redaction (`AGENT_SANDBOX_HTTP_STREAMING`, on); body rewrite rules are not applied to streamed bodies |
| T15 | Traffic retention controls | DONE | P11: per-org retention setting, bound evidence kept |
| T16 | Traffic encrypted at rest | DONE | P11: AES-GCM evidence/index at rest, legacy plaintext readable |
| T17 | Identity diff | HAVE | Agent-only |
| T18 | Surface inventory from traffic | DONE | g1: `traffic_surface` tool (`traffic_surface.py`): per host, method + route template, count, statuses, content types, query/body parameter names, credential header names, actors, sample id; names only, capped (2000 rows scanned, 200 routes). `coverage_from_traffic.py` only settles coverage cells, it is not an inventory |
| T19 | Human bind/unbind evidence | DONE | P3: evidence panel, bind/unbind/edit/reorder API |
| T20 | Batch evidence ZIP, proof strength in exports | DONE | P3: batch evidence ZIP, proof fields in CSV/PDF/DOCX |
| T21 | POE level + quote check in bound body | DONE | P3: indicator check at bind, POE 0-4 |
| T22 | Stale-evidence and coverage gaps in report | DONE | P3: stale-evidence warning + evidence coverage section |
| T23 | Findings bulk status | HAVE | `/bulk-update` |
| T24 | Findings groups | DONE | P9: findings grouped by run or asset tree |
| T25 | Retest loop | HAVE | Replay retests |
| T26 | Interception rules by string/regex | DONE | P1 |
| T27 | argv-prefix rules | DONE | P1 |
| T28 | Always allow | DONE | P1 |
| T29 | Batch decide + pending summary | DONE | P1 |
| T30 | `decided_by` + durable history | DONE | P1 |
| T31 | Model judge for approvals | DONE | AI reviewer (never reviews truncated args: over its cap goes to a person) + f2 opt-in model judge for calls no rule matched (`AGENT_INTERCEPT_JUDGE`, off; org mode off/freeform/closed): closed mode asks fixed yes/no questions and code decides, failure/timeout/>256 KiB asks, never allows never-auto/custom/untrusted-code/built-in-deny calls, admin policy text, per-org usage, `decided_by_kind=model_judge` |
| T32 | Deterministic risk score | DONE | P1 |
| T33 | Turbo mode per run | DONE | P1 (RoE stays human) |
| T34 | Target gate approval flow | DONE | P11: `request_network_access` + approval queue; RoE exclusions never approvable; S3: run scope held to the organization's approved scope, approvals are the only way out (`docs/parity/s3-scan-target-scope.md`) |
| T35 | Scope rows, block lists | HAVE | RoE service, tool guard |
| T36 | Constraints CRUD | DONE | P5: see E6 |
| T37 | Per-task sandbox containers | DONE | P12 + P14a: docker backend verified live (hardening, isolation, cancel, reaping); Kubernetes backend in T55. f1: one never-list (cloud metadata incl. Alibaba/Azure/OCI, link-local, multicast, unspecified, loopback, IPv4 embedded in mapped/NAT64/6to4/Teredo) on every probe-egress resolve/connect path whatever the scope or ALLOW_PRIVATE; runner-side MCP image allowlist (`PROBE_MCP_ALLOWED_IMAGES`, empty refuses all). See `docs/parity/f1-sandbox-network-hardening.md`. s2: docker workers refuse a missing or non-internal network; the isolation self-test also checks direct public egress and is required by default (`AGENT_SANDBOX_REQUIRE_SELFTEST`, now on); runner reap fails closed on /proc errors and keeps the uid reserved; S3 archive keys confined to the prefix; no per-session networks. See `docs/parity/s2-sandbox-control.md` |
| T38 | Egress denials surfaced | DONE | P12: `egress_ledger.py`, egress card, denial note to the agent |
| T39 | Host egress-guard overlay | DONE | P12: nftables/ipset allowlist export + compose overlay. f1: refresh sidecar (`guard.sh`) long-polls a token-gated feed and swaps nft sets atomically on scope or DNS change, enforce mode fails closed, never-list dropped in both modes, `selftest.sh`, `report.sh`; fixed export rules nft rejected (mixed ip/ip6) |
| T40 | Kill switch | DONE | P12: `/stop` cancels jobs/workers; org emergency stop + banner; s2: an unreadable emergency-stop state fails closed (last good read used for up to 60 s, then new runs/jobs refused, HTTP 503). See `docs/parity/s2-sandbox-control.md` |
| T41 | Isolation self-test | DONE | P12: runner isolation self-test at startup and on demand |
| T42 | Shared browser live view / take-over | DONE | P10: shared Playwright context, screencast, take-over/hand-back (`AGENT_SHARED_BROWSER`) |
| T43 | `ask_operator` from any worker | DONE | P5: specialist ask_operator (flag) |
| T44 | Task credentials tab | DONE | P5: encrypted per-session test identities, approval for agent-proposed ones |
| T45 | Task archives (+ S3) | DONE | P9: run archive packages, local or S3, restore, verify CLI. F4a: restore refuses live runs and merges (never drops newer messages or lowers cost/token totals); get/delete/batch delete (package + row), legal hold, archive by run ids, opt-in retention purge |
| T46 | Scanner UA per engagement | DONE | P11: per-engagement identification UA/header, in scope only |
| T47 | OOB / SSRF verification | DONE | Interactsh; F6: per-org pinned OOB server + encrypted token (agent cannot override), admin test route, optional fixed SSRF verification URL advertised to the agent (not enforced) |
| T48 | Noise status endpoint | DONE | P11: noise status endpoint + card |
| T49 | Retarget | DONE | P9: retarget with host mapping and RoE re-check |
| T50 | Native HTTP receipt | HAVE | `proof_receipt.py` |
| T51 | Target fingerprint | HAVE | Kickoff |
| T52 | Stateful guard (mutation lease) | DONE | P4: see E29. F2: on by default (`AGENT_MUTATION_LEASES`, `AGENT_MUTATION_BASELINE_GATE`), auth endpoints and org exemptions skip the baseline read, clearer refusal |
| T53 | Persistence-tool approvals always human | DONE | P1: never turbo/always-allow; autonomous auto-approve still applies, see note |
| T54 | Kubernetes deployment (Helm chart, NetworkPolicies, admission policy) | DONE | P15: `deploy/helm/prowl`, value profiles, `check.sh`, k3s e2e. f1: admission policy also pins placement, seccomp, procMount, sysctls, hostAliases/hostUsers/imagePullSecrets, DNS, resource caps, worker command/args, MCP image list; `admission-live.sh` dry-runs 92 allow/deny cases on k3s |
| T55 | Kubernetes sandbox backend (pod per session) | DONE | P15: `kube_backend.py`, verified live on k3s; MCP via attach. f1: refuses a plain-http API server unless `PROBE_KUBE_ALLOW_PLAIN_HTTP=1` and a missing CA file; MCP image allowlist |
| T56 | App scope kind + mobile app asset type | DONE | N2: `AssetType.APP` (bundle_id/app_name/platform); value never parses as a host, grants no egress |
| T57 | Controlled ADB device access (broker, protocol filter) | DONE | N7 (`AGENT_ADB_ACCESS`, off): admin endpoint registry (audited; loopback only as a lab endpoint), ADB smart-socket + transport protocol broker in probe-egress on the SOCKS path, every device command gated and pinned per job, allow_adb/deny_adb in the egress ledger. Tested with fake adb server/device; not run against a real device or the real adb binary. s2: serial-pinned `wait-for-*-device` (bounded, 90 s); shim `adb forward tcp:L tcp:R` opens forward_ports through the broker; hash-pinned Frida in the full runner toolbox (`PROBE_WITH_FRIDA`). See `docs/parity/s2-sandbox-control.md` |
| T58 | KVM passthrough for workers (emulators) | DONE | N7: `PROBE_WORKER_KVM`/`_GID` map /dev/kvm (+ group) into docker workers (refused without the device) and kube Pods (device-plugin resource or CharDevice hostPath); Helm `sandbox.worker.kvm` with guard rails |
| T59 | Gate on target-supplied code (clone/install/deserialize asks the operator) | DONE | n3: built-in person-only class in the gate (clone/fetch, installs, npx, curl\|sh, running downloads, loaders, images, archive extraction), session ledger of downloads, org trusted list, `third_party_code_review` pack. See `docs/parity/n3-untrusted-code-gate.md` |
| T60 | Approved-target pins: list and revoke | DONE | N1: `/agent/scope-pins` + revoke (analyst, audited); refused on the next call, broadcast via coordination |
| T61 | Target-gate exemptions + posture | DONE | N5: audited per-org exemptions with history and refusal rules, posture endpoint, Settings > Traffic card |
| T62 | WAF-event corroboration of a run | DONE | N5: labels run requests vs Cloudflare/Akamai/uploaded events, per-rule summary, run panel, CSV |
| T63 | Global asset blocklist | HAVE | RoE exclusions |
| T64 | CORS proof validation | HAVE | `response_probe.probe_cors`, `independent_verify` |
| T65 | Cross-run finding dedup | HAVE | `finding_deduplication_service` |
| T66 | Built-in destructive deny rules | DONE | F2: 13 built-in deny rules (rm -rf of broad paths, mkfs/dd/shred of devices, fork bomb, power, kill -1, firewall flush, SQL DROP/TRUNCATE, Mongo drop, Redis FLUSHALL/CONFIG SET dir, bulk HTTP DELETE, archive of / or home to the network) read through `shell_split` on sandbox_shell, PTY lines, execute_* and custom tools; nothing overrides a match; admins may disable one per org with a reason (audited); sandbox_shell/shell_send default policy `risk` (high score asks) |
| T67 | Government/education asset blocklist | DONE | F2: one-click RoE scope-out preset (.gov, .gov.cc, .mil, .edu, .edu.cc, .ac.cc), admin, audited, off by default (ARTEX blocks by default; not turned on for existing orgs). The agent tool guard already blocks .gov/.mil by default |
| T68 | Read-only host mounts for workers (tool data, wordlists) | DONE | f1: `PROBE_WORKER_EXTRA_BINDS` under `PROBE_WORKER_EXTRA_BIND_ROOTS`, always read-only at `/mnt/extra/...`; refuses /proc, /sys, /dev, runtime sockets and symlink escapes (docker); kube hostPath readOnly, needs privileged PSS; Helm `sandbox.worker.extraBinds` |
| T69 | Organization-wide traffic list across runs | DONE | f7: `GET /agent/traffic` (analyst, own organization only, 300 most recent sessions, 5000-row window) and the Traffic page under Agent |
| T70 | AI surface detector over recorded traffic (LLM chat, MCP, RAG, agent tools) | DONE | g1: `ai_surface` tool (`ai_surface.py`): JSON-RPC 2.0 MCP methods, Mcp-Session-Id, messages/prompt/model, choices/candidates, citations, tools/functions, SSE token and tool-call streams; weak generic paths count only on a host with a strong signal; observed model/tool names, credential header names, test vectors per category and ready `execute_llm_red_team` / `execute_garak` calls; no prompt or body text returned |
| T71 | Producer-consumer object flow across actors (BOLA leads) | DONE | g1: `object_flow` tool (`object_flow.py`, id typing and JSON walk from `value_flow.py`): ids produced in 2xx responses (JSON id fields, Location) and consumed in path/query/body, grouped by actor (identity label or keyed credential-header fingerprint recorded before redaction); leads `cross_actor_2xx_overlap`, `cross_actor_untested`, `same_actor`; state-changing consumers flagged; echoed ids are not producers; id values never returned |
| T72 | Blind diff oracle (boolean, timing, canary reflection) over recorded exchanges | DONE | g1: `blind_diff(baseline_ids, probe_ids, false_ids?, canary?)` (`blind_diff.py`): boolean anomaly only with >=2 alike baselines (status + structure hash + token Jaccard >= 0.85) and false_ids on the other side; timing from the recorded duration (traffic index `elapsed_ms`, after pacing, none for streams): >=2+2 samples, median delta >= 1.5 s and >= 3x baseline median, every probe >= 1 s over the slowest baseline; canary reflection with context (header, HTML text/attr, script, comment, JSON) and the meta characters that came back unescaped |
| T73 | Transport variants and in-band SSRF/XXE | DONE | j1 (G4): `transport_variant.py`, `transport_variant_probe`, `inband_xxe_probe` (fixed file allowlist, missing-file and no-DTD controls), `inband_ssrf_probe` (scope-checked, never-list refused); m1: multipart variants and a synthetic `body_xml:document` cell for the leased XXE lane; error oracles with a silent attack response stay leads by design |
| T74 | Stubbed browser harvest of write requests and logged-in SPA calls | DONE | k2 (depth audit G2): `stubbed_harvest.py`, `AGENT_STUBBED_HARVEST` on; deep crawl fills/submits forms and clicks write controls, every in-scope write answered locally and recorded (never sent; off-origin and over-cap writes aborted; real-Chromium no-write tests), optional synthetic logged-in rendering, parameters inferred from real 400/422 bodies, seeds mass-assignment/write-IDOR/stored-XSS cells; not evidence-eligible until observed for real. m2: also in `execute_browser` and scoped discovery when the run's write rules refuse a write, client-route forcing (`client_routes.py`, `AGENT_ROUTE_FORCING`, 15 routes, 6 s each), stub login shaped from bundle auth gates, client WebSocket frames recorded as operations. n1: opt-in hold for unscoped runs; s5: observe-only recording in `check_*` operations, `stub_login` in `execute_browser`, server-sent and binary frame shapes, route forcing through the app's router then pushState then a full load |
| T75 | Passive signal analyzer feeding the planner | DONE | q2: `passive_signals.py`, `AGENT_PASSIVE_LEADS` on; reflected parameters, SQL/template/stack errors, source maps, credentialed CORS reflection, unsigned/placeholder JWTs, session cookie flags, secret-shaped leaks (kind only); deduped, capped, data-enveloped block of up to 10 new leads per round, seeds hypotheses, never evidence; in-scope hosts only |
| T76 | Passive access gaps from recorded traffic | DONE | q2: `access_gaps.py`, `AGENT_PASSIVE_ACCESS_GAPS` on; actor model follows logins, renewed cookies and JWT subjects; refused-only and single-actor route leads; prioritises matching identity-matrix cells |
| T77 | Late OOB callbacks with planner wake-up | DONE | q2: `oob_late.py`, `AGENT_OOB_LATE_CALLBACKS` on (only with the run's OOB grant); one org- and session-bound Interactsh session per run, per-probe tokens, background poll up to 4 h, late callbacks recorded as evidence and wake the hunt planner; Interactsh sessions now owned per org with a per-owner slot cap |
| T78 | Raw wire HTTP tool and recorded smuggling probes | DONE | x1: `raw_wire.py` `send_raw_http` (exact bytes, CL/TE, malformed chunks, pipelining, tolerant parsing, pinned and proxied, recorded); `smuggling_probe.py` detection-only on Prowl's own connection |
| T79 | Synchronized race sending | DONE | x1: `race_sync.py`, HTTP/1.1 last-byte sync and HTTP/2 single packet (`h2`), mixed read/write bursts, ledger and receipts; race cells need a synced receipt to close clean |
| T80 | Target outage detection | DONE | x2: `target_health.py`, gateway/transport failure streaks per origin pause that host, a liveness probe, results recorded as `target_unavailable` never as negatives (ARTEX profile) |

## Inventory: platform and integrations (P)

| # | ARTEX feature | Status | Prowl today / gap |
|---|---|---|---|
| P1 | LLM profiles (stored, priced, named) | DONE | P6: `llm_profiles` (encrypted keys, prices, limits); F6: per-profile `rate_per_second`/`rate_per_minute` (shared via G1 Redis, else per process; bounded wait then failover) and `thinking_budget_tokens` (Anthropic) / `reasoning_effort` (OpenAI). g2: profile dialog picks a preset model (own catalog) before credentials, pre-fills context window/max output and the official base URL; cache, rate limits, reasoning, session headers and extra_body in a collapsible "Advanced settings" |
| P2 | Custom OpenAI-compatible base URL + model list | DONE | P6: custom base URL with SSRF guard, model list. g2: model list keeps per-model limits the provider reports (`context_window`/`context_length`/`max_input_tokens`, `max_output_tokens`/`max_completion_tokens`/`max_tokens`, OpenRouter `top_provider`) and returns them as `limits`; empty limit fields fill from them |
| P3 | Bedrock gateway | DONE | P13b: SigV4 Converse via botocore; no STS chain or streaming |
| P4 | Ollama | HAVE | — |
| P5 | LLM connection test | DONE | P6: one-completion connection test |
| P6 | Per-run model chain UI | DONE | P6: chain + rotate in launch dialog, resolution endpoint. g2: `PUT /agent/sessions/{id}/llm` changes a run's chain after launch (analyst, org-scoped, launch validation incl. posture gate, audited); a running run uses it from its next model call (chain revision in the resolved-model cache, owner process told over G1); Model chain card in the run Control tab |
| P7 | Quota/fail-streak escalation, reset | DONE | P6: error classifier, fail-streak trip, admin reset |
| P8 | Pool health view, retry policy | DONE | P6: `/llm/health`, org retry policy |
| P9 | LLM call records | DONE | P6: opt-in `llm_records` (redacted, capped). g2: `DELETE /llm/records` purges the org's records, optionally older than N days (admin, audited; usage rows kept); button with confirmation on the usage page |
| P10 | Usage table + rollups with cache | DONE | P6: `llm_usage` per call + usage dashboard |
| P11 | Per-profile prices | DONE | P6: profile prices feed cost |
| P12 | Context telemetry | DONE | P6: per-section byte telemetry |
| P13 | Cache affinity (OpenAI keys, sticky) | DONE | P6: OpenAI `prompt_cache_key`, sticky header |
| P14 | Inbound chat bridge | DONE | P7: Telegram chat bridge (flag `CHAT_BRIDGE_ENABLED`); Slack inbound not built. F4b: real `/pause` `/resume`; questions (heuristic or `/ask`) answered via side questions, filtered; `/steer` forces a steer |
| P15 | Remote approvals from chat | DONE | P7: one-time-nonce approval buttons. F4b: pending approvals and questions stay pending while a run is paused |
| P16 | Chat excerpt filter | DONE | P7: outbound filter |
| P17 | Notification channels | DONE | P7: slack/teams/discord/webhook/email/telegram channels |
| P18 | Notification filters, delivery log, retry | DONE | P7: filters, delivery log, retry |
| P19 | Notification page | DONE | P7: `/settings/notifications` |
| P20 | MCP server exposing the platform | DONE | P7: `/api/v1/mcp/platform` JSON-RPC MCP server |
| P21 | MCP client registry + UI | DONE | P7: `mcp_server_registrations` + registry tools |
| P22 | Task-scoped stdio MCP containers | DONE | P12 + P14a: verified live through the MCP registry; containers have no network by design |
| P23 | Custom tools | DONE | P8: `http` and `sandbox_script` custom tools, gated |
| P24 | Tool catalog page | DONE | P8: tool catalog with per-tool policy editing. F5: per-tool description override, default inputs validated against the tool signature, global disable (refused at execution), per-agent binding, reset |
| P25 | Skills management (zip, editor) | DONE | P8: DB org skills, zip import/export, editor |
| P26 | Skill usage + gaps | DONE | P8: see E47 |
| P27 | Memory / knowledge | HAVE | Palace memory, knowledge API |
| P28 | Workspace browser | DONE | P8: session workspace browser (Files tab) |
| P29 | Chat file uploads | DONE | P8 + P13b: uploads into the session workspace, attachment block |
| P30 | Chat @mentions | DONE | P8: `@` autocomplete, tenant-checked context block |
| P31 | Conversation pin/rename/batch delete | DONE | P9: pin, rename, batch delete/stop |
| P32 | Side questions | DONE | P5: see E44 |
| P33 | Agents / prompt editor | DONE | P8: per-role prompt overrides, preview, reset. F5: `agent_definitions` per org (built-in roles + custom specialists dispatched by key: prompt, description, tools, turns, run time, web search, shell, LLM profile, skills/MCP, enabled), version history with diff and restore, Settings > Agents |
| P34 | Event triggers | DONE | P9: event triggers with cooldown, created disabled |
| P35 | Task templates | DONE | P9: run templates in the launch dialog |
| P36 | Task categories, batch control | DONE | P9: categories + batch control. F4a: batch set category and batch archive by run ids from the sidebar batch bar; bulk `report_state` on findings. F4b: real pause/resume (`POST /agent/sessions/{id}/pause`, `/resume`): turn-boundary hold, checkpoint, clocks stop, rebuild from checkpoint, `paused_timeout` (`docs/parity/f4b-pause-resume.md`). g2: `POST /agent/sessions/batch-pause` and `/batch-resume` (each run through the single-run org check, refusals and audit; batch audited) and Pause/Resume in the sidebar batch bar |
| P37 | Task relations | DONE | P9: parent/child run relations |
| P38 | Task archives | DONE | P9 + P14b: HMAC + Ed25519 signed manifests, offline verify, opt-in scheduled archiving. F4a: safe restore (409 while live, merge on refill), delete + batch delete with legal `hold`, per-org retention (`retention_days`, off) in the scheduled pass; see `docs/parity/f4a-runs-archives-queue.md` |
| P39 | ScopeSentry sync | DONE | P13b: ScopeSentry connector; API shape not verified against a live server |
| P40 | bbot ingest | DONE | P13b: bbot NDJSON import, scope-filtered |
| P41 | Async enrichment | DONE | F6: in-scope assets the agent adds get DNS + HTTP probe scan jobs; scope- and rule-gated, deduped, per-org hourly cap; `AGENT_ASSET_ENRICHMENT` off by default |
| P42 | Ghidra | DONE | P13b: Ghidra sidecar + 5 tools (`GHIDRA_URL`) |
| P43 | Web search backends | DONE | P11: Brave/Tavily, org-scoped keys; F6: keyless DuckDuckGo HTML backend, chosen per org, through the org proxy |
| P44 | Auth, setup token, login limits | HAVE | S1: session revocation: per-user `token_version` in access/refresh tokens (bumped on password change, admin reset, deactivation, `POST /auth/logout-all`); logout revokes its own login session (`sid`); inactive and must-change-password users refused on every route (`docs/parity/s1-tenancy-auth.md`) |
| P45 | RBAC | HAVE | Ahead (multi-tenant, custom roles) |
| P46 | Backend logs view | DONE | P13b: `/admin/logs` (superuser), masked ring buffer + SSE. g2: the `/admin/logs` page was missing (root `.gitignore` `logs/` swallowed the route; re-included): stored/in-memory history, level and source filters, live SSE tail resuming with Last-Event-ID and de-duplicating replayed lines; a cursor ahead of the buffer (restart) replays it with `reset` (`docs/parity/g2-platform-gaps.md`) |
| P47 | Update check | DONE | P13b: opt-in GitHub release check |
| P48 | Command history / tool stats | DONE | P13b: `/agent/analytics` tool stats + command history |
| P49 | Proxy pool | DONE | P11 + P14b: proxy pool for assessment egress, web search and LLM providers (not Gemini/Ollama) |
| P50 | Shared browser | DONE | P10: see T42 |
| P51 | Turbo mode | DONE | P1 |
| P52 | Multi-format reverse engineering MCP (APK/JAR/IPA/WASM/JS) | DONE | N7 + B1: jadx MCP sidecar (`deploy/mcp-rea`, jadx 1.5.7 pinned by SHA-256) built and run live through the P22 registry, the "rea" profile and the docker sandbox backend (`re_decompile` on in-test APK and JAR: source, evidence ids, org scoping, no network / read-only root / caps dropped / uid 65534; opt-in test `test_live_rea_sidecar.py`). Pure-Python fallback: `re_archive` (APK/JAR/AAR/DEX/class), `re_ipa` (Info.plist, ATS, URL schemes, provisioning entitlements, Mach-O headers, frameworks, hosts, redacted secrets), `re_wasm` (sections, imports/exports, data strings, name/producers sections), `re_sourcemap` (JS) |
| P53 | Asset query DSL | DONE | N1: `asset_dsl.py` (bound params, limits, error positions), `?dsl=` on assets + export, saved views, UI input |
| P54 | Per-profile extra request arguments (`extra_body`) | DONE | N4: validated `extra_body` on OpenAI-wire profiles, preset picker, merged in model_router; `docs/parity/n4-llm-profile-extras.md`. Thinking budget and reasoning effort are first-class fields since F6, not `extra_body` |
| P55 | LLM refusal-posture probe before binding a profile | DONE | N4: `POST /llm/profiles/{id}/posture-check`, heuristic + optional judge, `LLM_REQUIRE_POSTURE_CHECK` gate. Re-audit fix: the refusal heuristic needs a negated verb ("I can help" is compliance), matching ARTEX head3 |
| P56 | Pre-submission bounty report review | DONE | N4: `POST /vulnerabilities/{id}/report-review` with falsification battery; no auto-submission. Re-audit fix: parsing fails closed (all checks exactly once, known statuses only, a stated "blocked" is kept), and a review without the falsification battery is always "unreliable" |
| P57 | UI localisation | DONE | N8 + B2: typed i18n framework with ICU-style plurals, switcher, Intl formatting, catalogue and JSX-literal lint; every page and the components it renders use message keys (6338 keys; en source, es, fr, de, pt-BR, ja, zh-CN machine-drafted, 0 untranslated). Server-provided text is not translated by design. See `docs/parity/n8-i18n.md`, `docs/parity/b2-i18n-pages.md` |
| P58 | DingTalk / Feishu / WeCom channels | DONE | N4: three channel types with DingTalk HMAC-SHA256 and Feishu signed-timestamp signing, net_guard-checked, secrets encrypted |
| P59 | Notification rate limit + digest mode | DONE | D3: per-channel N-per-window limit, hourly/daily digests, held/digested delivery log |
| P60 | Target-org registry with scope | HAVE | Organizations, RoE, netblocks, discovery seeds |
| P61 | Asset inventory + agent asset tools | HAVE | `asset_inventory`, `assets.py` |
| P62 | Benchmark harness | HAVE | `harness/` |
| P63 | nuclei / ffuf with bundled wordlists | DONE | `nuclei_service`, `ffuf_service`, `discovery_service`; F6: Prowl's own lists in `backend/wordlists` (API paths, parameters, vhost prefixes, extended dirs, JWT secrets), prompts no longer cite rockyou |
| P64 | Audit log | HAVE | `api/routes/audit.py` |
| P65 | Advisory review | HAVE | `cve_impact`, vuln-intel feeds |
| P66 | Secret rotation | DONE | G2: key ring + `/admin/key-rotation` |
| P67 | Run concurrency cap + FIFO queue | DONE | F4a: org `max_running_runs` + global `AGENT_MAX_RUNNING_RUNS` (both off); DB-backed FIFO queue (advisory lock + `SKIP LOCKED` on Postgres) for REST/WS/trigger/schedule/retarget/chat/MCP launches and reruns/revives; admitted on run end; visible and cancellable; emergency stop clears it |
| P68 | Asset block/allow rules; agent asset inserts scope-checked | DONE | F6: org- and run-level rules (domain suffix, exact host, CIDR, safe regex), applied in `add_asset`, scan ingest, Android ingest and bbot import, fail closed, audited admin UI; `add_asset` outside the run's scope needs confirmation, out-of-scope hosts become facts; `docs/parity/f6-assets-oob-integrations.md` |
| P69 | User-created chat assistants | DONE | F5: `AGENT_CUSTOM_ASSISTANTS` (off): analyst-owned assistants with own prompt, read-only tools/skills from an admin allowlist, chats separate from runs; `start_run` only by admin grant and for analysts; audited |
| P70 | Workspace file write (operator and agent) | DONE | f7: `PUT /agent/sessions/{id}/workspace/file` (analyst; uploads/ and artifacts/) and `workspace_write_file` (artifacts/ only): no-follow, exclusive create, hard-link refusal, optional sha256 precondition, `AGENT_WORKSPACE_WRITE_MAX_BYTES` cap, audited |
| P71 | Per-run report | DONE | g2: `GET /agent/sessions/{id}/report` (viewer, org-scoped; `?download=1`): Markdown of the outcome, findings with proof fields (verification, PoE, proof packet, evidence hash/indicator checks, retests) and coverage frontier/open cells/gaps; 503 instead of a partial report when proof or coverage data cannot be read; Report button on the run Outcome card |
| P72 | Server-side findings export | DONE | g2: `GET /vulnerabilities/export?format=csv\|json` with the list filters plus search, KEV and needs-triage; one organization, streamed in batches, capped at 50,000 rows (`X-Export-Truncated`), formula cells quoted, audited; findings page Export uses it |
| P73 | Backup tooling | DONE | g2: `scripts/backup.sh` (POSIX sh): rotating `pg_dump` sets plus evidence, run-archive and workspace tarballs, checksums, refuses without DB config, `--dry-run`; documented in `DEPLOYMENT.md` |
| P74 | Finding ids in the findings list | DONE | g2: `#id` beside each title, click to copy; `#id` in the search matches it |
| P75 | Refuse an unexpanded runner token | DONE | h1: `$(`, `${` or a backtick refused in settings (`AGENT_PROBE_RUNNER_TOKEN`, `AGENT_EGRESS_GUARD_FEED_TOKEN`, `SECRET_KEY`), `probe_sandbox/runner.py` and `egress.py`; secrets never echoed in errors |
| P76 | Remove a run's time limit | DONE | h1: `DELETE /agent/sessions/{id}/deadline` (analyst, org-checked, audited, idempotent, refused after expiry); API only, no UI button |
| P77 | Extra host mappings for sandbox containers | DONE | n2: `sandbox_host_mappings` table and admin API (`/agent/sandbox/host-mappings`, audited, org or session scope); host must be in the org scope, every address passes the never-list, private only where the org scope covers it; re-checked per job and in probe-egress's resolver. API only, no settings card |
| P78 | Landlock filesystem policy for workers | DONE | n2: `probe_sandbox/landlock.py` (ctypes) on one-shot jobs and PTY shells: read/execute system paths, write only the job workspace and standard devices; `PROBE_LANDLOCK` best_effort (default) / required / off; mode, ABI and rights in `/identity` and each job result. Verified with real syscalls on the host kernel; not verified inside Docker's seccomp profile |
| P79 | Build fails on CPU architecture mismatch | DONE | q4: oracle builds for `TARGETOS`/`TARGETARCH`, backend/scanner/probe Dockerfiles refuse unsupported architectures, `check-binary-arch.sh` verifies ELF headers of copied binaries in all four images (not build-tested here: no Docker daemon) |

Note on T53: the org-level `agent_autonomous_auto_approve` switch (admin,
off by default) still approves policy confirmations of persistent tools in
autonomous runs, as before; it is now recorded as `decided_by_kind:
system`. Narrowing it to exclude `NEVER_AUTO_TOOLS` would change existing
unattended deployments, so it is left for an explicit decision.

## Where Prowl is ahead

Multi-tenant RBAC, the capture extension (HMAC-bound, encrypted queue),
the DevTools panel, replay-only retests with a sealed original request,
evidence bundles with an offline verifier, Interactsh proofs, palace
memory, the AI approval reviewer, OTLP tracing, and the many ASM
integrations (Censys, Tenable, Wiz, CrowdStrike ...).
