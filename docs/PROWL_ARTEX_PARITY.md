# Prowl ↔ ARTEX feature parity

Goal: Prowl does everything ARTEX does. This is the full inventory and the
plan to get there. `PROWL_ARTEX_ALIGNMENT.md` covers the planner/worker
shape and the guards already borrowed; this doc covers everything else.

Audited against [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) at `fcfeb8a`
(2026-12-13). ARTEX is AGPL-3.0: we borrow ideas only, and every Prowl module
is an independent Python implementation.

Status: **HAVE** (matched or ahead), **PARTIAL**, **MISSING**, **DONE**
(closed by the parity work tracked here), **SKIP** (deliberately not copied).

## Scorecard

| Area | Features | HAVE | DONE | PARTIAL | MISSING | SKIP |
|---|---|---|---|---|---|---|
| Agent engine | 59 | 16 | 19 | 20 | 3 | 1 |
| Traffic, evidence, control | 53 | 12 | 20 | 11 | 10 | 0 |
| Platform, integrations | 51 | 5 | 21 | 13 | 12 | 0 |
| **Total** | **163** | **33** | **60** | **44** | **25** | **1** |

Per-phase write-ups (what shipped, flags, API, what was left out) are in
`docs/parity/`.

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
| **P8 Workspace and skills** | Workspace browser, chat uploads, @mentions, org skills (zip import, editor), skill usage + gaps | P25–P30, E47 | M |
| **P9 Runs as objects** | Goals with per-goal proof + ambiguity gate, run templates, categories, relations, event triggers, archives (+ S3), outcome card, conversation pin/rename/batch | E2–E5, E48, P31, P34–P38, T45 | L |
| **P10 Shared browser** | Live view of the agent's browser, take-over/hand-back, operator lock | T42, P50 | L |
| **P11 Traffic shaping** | Rewrite rules, tamper hooks, target-gate approval flow, scanner UA per engagement, retention/encryption controls | T9, T10, T15, T16, T34, T46 | L |
| **P12 Sandbox hardening** | Per-run containers, egress card, global kill switch, isolation self-test, egress-guard overlay | T37–T41 | L |
| **P13 Long tail** | Graph-aware compaction, dreamer, capability ledger, tool RAG, knowledge lookup, bbot ingest, Ghidra, search backends, proxy pool, logs view, tool stats, ScopeSentry, SOCKS5 UDP, transparent proxy, WebSocket recording, retarget, VEDAS | remaining | L |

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
| E2 | Goal decomposition (`set_goals`) | MISSING | One free-text objective per message |
| E3 | `prove_goal` per-goal proof | PARTIAL | Global completion gate; free-text force-complete override |
| E4 | Goal ambiguity gate | PARTIAL | Pilot-only target check |
| E5 | Planner goal anchor | PARTIAL | Objective in prompt; directives don't cite a goal |
| E6 | Operation constraints (allow/deny, CRUD) | DONE | P5: `agent_operator_constraints`, prompt block for commander + specialists |
| E7 | Human hints with origin | DONE | P5: steers persisted as hints with origin |
| E8 | Per-worker steer/kill | DONE | P5: per-specialist list/steer/kill |
| E9 | Intent intervention (message a paused worker) | DONE | P5: message a waiting specialist |
| E10 | Deepen finding (operator queues follow-up) | DONE | P5: deepen finding → critical cards |
| E11 | Dual graph with fact/hint nodes | PARTIAL | Brain JSON, task graph, app graph; no unified node/edge store |
| E12 | Finding ↔ several tested assets | PARTIAL | Single `asset_id` |
| E13 | Facts with provenance and observation scope | PARTIAL | Observation events; no scoped negatives |
| E14 | Hypothesis close reason / reopen gate | DONE | P5: close reason, reopen gate (flag) |
| E15 | Capability ledger | PARTIAL | Derived after the run |
| E16 | Coverage ledger | HAVE | `coverage_cells.py` |
| E17 | Coverage frontier across assets + waiver | PARTIAL | Single target; no audited waiver |
| E18 | Discovery gate | SKIP | Completion gate already covers it |
| E19 | Hierarchical budgets + admission | DONE | P4: `run_budget.py` clamp + admission (flag `AGENT_HIERARCHICAL_BUDGET`) |
| E20 | Task clock and settle sequence | DONE | P4: final-round reserve; no wall-clock task clock |
| E21 | Wrap-up prompts | HAVE | Fireteam wrap-up turns |
| E22 | Cold-graph digest compaction | PARTIAL | Deterministic trace collapse, no expand |
| E23 | Context-window refusal guard | DONE | P4: `context_guard.py` (on) |
| E24 | Context-size telemetry | DONE | P6: see P12 |
| E25 | Prompt-cache prefix split, deferred tools | HAVE | `prompt_cache.py`, `describe_tools` |
| E26 | Tool RAG | PARTIAL | Phase-gated tool lists |
| E27 | Worker projection | HAVE | Lead packets, brain slice |
| E28 | Task brief (who holds what) | DONE | P4: lease holders block in specialist context |
| E29 | Per-host mutation leases | DONE | P4: per-host mutation leases at tool level (flag `AGENT_MUTATION_LEASES`) |
| E30 | Worker trace tools (persisted) | PARTIAL | In-memory `search_peer_traces` |
| E31 | Planning continuations / waits | PARTIAL | — |
| E32 | Constant-response gate | DONE | P4: `constant_gate.py` (flag `AGENT_CONSTANT_RESPONSE_GATE`) |
| E33 | Fail-loop / poll-loop guards | HAVE | `loop_guard.py` |
| E34 | Untrusted boundary | HAVE | `content_shield.frame_untrusted` |
| E35 | Finding fingerprint | HAVE | `finding_fingerprint.py` |
| E36 | Semantic duplicate triage | DONE | P4: `duplicate_triage.py` (flag `AGENT_FINDING_TRIAGE`) |
| E37 | Adversarial gate | HAVE | `AGENT_SELF_CHALLENGE` |
| E38 | Finding verification, POE level | DONE | P3: `poe_level` 0-4 in table, detail and exports |
| E39 | Counterevidence / confidence rationale | DONE | P3: `confidence_rationale`, `counterevidence` on create_finding |
| E40 | Finding `report_state` (bounty) | DONE | P3: `report_state` column + API |
| E41 | Evidence snapshots, replay retests | HAVE | Deliberate replay-only divergence |
| E42 | RSI lessons | PARTIAL | Shadow, commander only, no usage ledger |
| E43 | Dreamer | PARTIAL | `observation_followups.py` |
| E44 | Side questions | DONE | P5: side questions from read-only snapshot |
| E45 | `ask_operator` | HAVE | Commander `ask_user` |
| E46 | Skills (SKILL.md) | HAVE | `skill_md.py`, packs |
| E47 | Skill usage + gaps | MISSING | — |
| E48 | Task outcome card | PARTIAL | Ledger, no cost-per-finding |
| E49 | LLM resolution chain, rotation | HAVE | `model_router.py` |
| E50 | Provider refusal → failover | DONE | P4: refusal failover in `model_router.py` (on) |
| E51 | Knowledge pack (ATT&CK/WSTG/CWE lookup) | PARTIAL | Methodology catalog, no lookup tool |
| E52 | VEDAS signature catalog | MISSING | — |
| E53 | Offline identity diff | PARTIAL | Live resend only |
| E54 | Noise profile prompt | HAVE | Egress governor |
| E55 | Deterministic scanner ingest | PARTIAL | Compacted output reaches the model |
| E56 | Output spill to file | HAVE | `compact_results.py` |
| E57 | Durable state, lease recovery | HAVE | Postgres checkpointer, snapshots |
| E58 | RSI Loop C contract | PARTIAL | Process gap |
| E59 | Field methodology lessons | PARTIAL | Skill packs |

## Inventory: traffic, evidence, control (T)

| # | ARTEX feature | Status | Prowl today / gap |
|---|---|---|---|
| T1 | Recording MITM proxy + CA | PARTIAL | Sandbox MITM, optional Caido; CLIs bypass |
| T2 | Traffic list/search API + page | DONE | P2: traffic API + Traffic tab (`agent_traffic.py`) |
| T3 | Live traffic stream | DONE | P2: SSE live tail |
| T4 | HAR import | HAVE | Per session/identity |
| T5 | HAR export | DONE | P2: HAR 1.2 export, round-trips with import |
| T6 | Capture extension → ingest | HAVE | Stronger (HMAC, encrypted queue) |
| T7 | DevTools send-request panel | HAVE | Prowl extra |
| T8 | Traffic replay from UI | DONE | P2: analyst replay through scope/RoE + assessment transport |
| T9 | Rewrite rules | MISSING | — |
| T10 | Tamper hooks | MISSING | — |
| T11 | SOCKS5 inbound | PARTIAL | Sandbox, counts only |
| T12 | SOCKS5 UDP | MISSING | — |
| T13 | Transparent proxy | MISSING | — |
| T14 | WebSocket/SSE recording | MISSING | — |
| T15 | Traffic retention controls | PARTIAL | P2: read-only retention endpoint only |
| T16 | Traffic encrypted at rest | PARTIAL | Evidence dir and index plaintext |
| T17 | Identity diff | HAVE | Agent-only |
| T18 | Surface inventory from traffic | HAVE | `coverage_from_traffic.py` |
| T19 | Human bind/unbind evidence | DONE | P3: evidence panel, bind/unbind/edit/reorder API |
| T20 | Batch evidence ZIP, proof strength in exports | DONE | P3: batch evidence ZIP, proof fields in CSV/PDF/DOCX |
| T21 | POE level + quote check in bound body | DONE | P3: indicator check at bind, POE 0-4 |
| T22 | Stale-evidence and coverage gaps in report | DONE | P3: stale-evidence warning + evidence coverage section |
| T23 | Findings bulk status | HAVE | `/bulk-update` |
| T24 | Findings groups | PARTIAL | Duplicates/related only |
| T25 | Retest loop | HAVE | Replay retests |
| T26 | Interception rules by string/regex | DONE | P1 |
| T27 | argv-prefix rules | DONE | P1 |
| T28 | Always allow | DONE | P1 |
| T29 | Batch decide + pending summary | DONE | P1 |
| T30 | `decided_by` + durable history | DONE | P1 |
| T31 | Model judge for approvals | HAVE | AI reviewer |
| T32 | Deterministic risk score | DONE | P1 |
| T33 | Turbo mode per run | DONE | P1 (RoE stays human) |
| T34 | Target gate approval flow | PARTIAL | Out-of-scope refused outright |
| T35 | Scope rows, block lists | HAVE | RoE service, tool guard |
| T36 | Constraints CRUD | DONE | P5: see E6 |
| T37 | Per-task sandbox containers | PARTIAL | Shared probe runner |
| T38 | Egress denials surfaced | PARTIAL | Per-job log |
| T39 | Host egress-guard overlay | MISSING | — |
| T40 | Kill switch | PARTIAL | `/stop`, no org-wide stop |
| T41 | Isolation self-test | MISSING | — |
| T42 | Shared browser live view / take-over | MISSING | Capture extension workaround |
| T43 | `ask_operator` from any worker | DONE | P5: specialist ask_operator (flag) |
| T44 | Task credentials tab | DONE | P5: encrypted per-session test identities, approval for agent-proposed ones |
| T45 | Task archives (+ S3) | MISSING | — |
| T46 | Scanner UA per engagement | PARTIAL | Scans only, hard-coded agent UAs |
| T47 | OOB / SSRF verification | HAVE | Interactsh |
| T48 | Noise status endpoint | PARTIAL | Governor not in UI |
| T49 | Retarget | MISSING | — |
| T50 | Native HTTP receipt | HAVE | `proof_receipt.py` |
| T51 | Target fingerprint | HAVE | Kickoff |
| T52 | Stateful guard (mutation lease) | DONE | P4: see E29 |
| T53 | Persistence-tool approvals always human | DONE | P1: never turbo/always-allow; autonomous auto-approve still applies, see note |

## Inventory: platform and integrations (P)

| # | ARTEX feature | Status | Prowl today / gap |
|---|---|---|---|
| P1 | LLM profiles (stored, priced, named) | DONE | P6: `llm_profiles` (encrypted keys, prices, limits) |
| P2 | Custom OpenAI-compatible base URL + model list | DONE | P6: custom base URL with SSRF guard, model list |
| P3 | Bedrock gateway | PARTIAL | P6: `bedrock_gateway` format; native SigV4 not built |
| P4 | Ollama | HAVE | — |
| P5 | LLM connection test | DONE | P6: one-completion connection test |
| P6 | Per-run model chain UI | DONE | P6: chain + rotate in launch dialog, resolution endpoint |
| P7 | Quota/fail-streak escalation, reset | DONE | P6: error classifier, fail-streak trip, admin reset |
| P8 | Pool health view, retry policy | DONE | P6: `/llm/health`, org retry policy |
| P9 | LLM call records | DONE | P6: opt-in `llm_records` (redacted, capped) |
| P10 | Usage table + rollups with cache | DONE | P6: `llm_usage` per call + usage dashboard |
| P11 | Per-profile prices | DONE | P6: profile prices feed cost |
| P12 | Context telemetry | DONE | P6: per-section byte telemetry |
| P13 | Cache affinity (OpenAI keys, sticky) | DONE | P6: OpenAI `prompt_cache_key`, sticky header |
| P14 | Inbound chat bridge | DONE | P7: Telegram chat bridge (flag `CHAT_BRIDGE_ENABLED`); Slack inbound not built |
| P15 | Remote approvals from chat | DONE | P7: one-time-nonce approval buttons |
| P16 | Chat excerpt filter | DONE | P7: outbound filter |
| P17 | Notification channels | DONE | P7: slack/teams/discord/webhook/email/telegram channels |
| P18 | Notification filters, delivery log, retry | DONE | P7: filters, delivery log, retry |
| P19 | Notification page | DONE | P7: `/settings/notifications` |
| P20 | MCP server exposing the platform | DONE | P7: `/api/v1/mcp/platform` JSON-RPC MCP server |
| P21 | MCP client registry + UI | DONE | P7: `mcp_server_registrations` + registry tools |
| P22 | Task-scoped stdio MCP containers | MISSING | — |
| P23 | Custom tools | PARTIAL | `custom_probe`, Loom scripts |
| P24 | Tool catalog page | PARTIAL | Install status only |
| P25 | Skills management (zip, editor) | PARTIAL | Repo packs only |
| P26 | Skill usage + gaps | MISSING | — |
| P27 | Memory / knowledge | HAVE | Palace memory, knowledge API |
| P28 | Workspace browser | MISSING | — |
| P29 | Chat file uploads | PARTIAL | HAR only |
| P30 | Chat @mentions | MISSING | — |
| P31 | Conversation pin/rename/batch delete | PARTIAL | — |
| P32 | Side questions | DONE | P5: see E44 |
| P33 | Agents / prompt editor | PARTIAL | JSON override only |
| P34 | Event triggers | PARTIAL | Cron only |
| P35 | Task templates | PARTIAL | Scan profiles, playbooks |
| P36 | Task categories, batch control | MISSING | — |
| P37 | Task relations | MISSING | — |
| P38 | Task archives | MISSING | See T45 |
| P39 | ScopeSentry sync | MISSING | Many other ASM connectors |
| P40 | bbot ingest | MISSING | — |
| P41 | Async enrichment | HAVE | — |
| P42 | Ghidra | MISSING | — |
| P43 | Web search backends | PARTIAL | Tavily via env |
| P44 | Auth, setup token, login limits | HAVE | — |
| P45 | RBAC | HAVE | Ahead (multi-tenant, custom roles) |
| P46 | Backend logs view | MISSING | — |
| P47 | Update check | MISSING | Low value for SaaS |
| P48 | Command history / tool stats | PARTIAL | Per-run ledger |
| P49 | Proxy pool | PARTIAL | Single assessment proxy |
| P50 | Shared browser | PARTIAL | See T42 |
| P51 | Turbo mode | DONE | P1 |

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
