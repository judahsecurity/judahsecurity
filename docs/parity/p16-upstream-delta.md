# Parity phase P16: upstream changes since the audit

The parity audit compared Prowl with ARTEX at `fcfeb8a`. Since then upstream
has merged 10 PRs. For each change that alters behavior, this phase checked
whether Prowl has the same weakness. Where it does, Prowl now has a fix and a
regression test. Where it does not, the table below says why. ARTEX was read
for behavior only; none of its code or text is used.

**New audit baseline:** ARTEX `e7c8874e27d7e35bf034592233a36a1cb5645cd2`
(merge of #1264). Compare later upstream changes against this commit.

## Summary

| ARTEX PR | Prowl analog | Affected? | Change and test |
|---|---|---|---|
| #1397 (`dacb226b`): refuse an intent that duplicates one in flight | `fireteam_dispatch` (`tools.py`), `specialist_control` registry, `hunt_engine._accept`, leases in `penetration_task_graph` and `coverage_cells` | **Partly.** See [#1397](#1397-duplicate-in-flight-dispatch). | New module `dispatch_dedup.py`. One wave always keeps each name once. Behind `AGENT_DISPATCH_INFLIGHT_DEDUP`, a duplicate of a running member is refused. The hunt engine now names the live task it duplicates. Tests: `test_p16_upstream_delta.py` (`test_normalize_target_*`, `test_find_in_flight_duplicate_rules`, `test_in_flight_*`, `test_repeated_name_*`, `test_in_flight_duplicate_is_refused_with_its_name`, `test_refused_member_gives_back_its_task_lease`, `test_hunt_engine_names_the_live_duplicate_*`) |
| #1454 (`8b884302`): prepare replacement digests before retiring stale ones | `digest_compaction.py` (P13a E22) and the orchestrator's compaction block | **Yes, two ways.** See [#1454 and #1415](#1454-and-1415-compaction). | `append_entry` trims the archive without losing originals. The orchestrator builds the new archive before it swaps in the trace. Tests: `test_archive_trim_*`, `test_digest_failure_keeps_the_trace_and_archive_whole` |
| #1415 (`c5e8668c`): compaction may use a larger profile output cap | `digest_compaction._resolve_llm`, `llm_profiles.build_profile_chat_model`, `model_router.get_llm_for_task` | **Yes.** See [#1454 and #1415](#1454-and-1415-compaction). | New `use_profile_output_cap` / `prefer_profile_cap`. A digest cut off at its token cap falls back to the deterministic brief. Tests: `test_profile_output_cap_raises_the_digest_cap`, `test_digest_resolves_its_model_with_the_profile_cap`, `test_truncated_model_digest_falls_back_to_the_brief` |
| #1423 (`86e3d714`): pool fails over when a stream errors after message start | `ResilientFallbackChatModel` (`model_router.py`), `llm_errors.classify_llm_error` | **Not in the streaming sense. One related gap fixed.** See [#1423](#1423-failover-after-a-mid-stream-error). | Mid-stream server errors are now classified as `server`. Behind `LLM_TRANSIENT_FAILOVER`, a transient failure moves this one call to the next model. Tests: `test_mid_stream_*`, `test_non_transient_mid_stream_error_still_raises_with_the_flag` |
| #1261 + `39fa82a0`, `70a4d051`, `6d3e2b25`, `7530c3dd`, `5761252b`, `29fe76db`, `69c0a397` (target_resolve / target_request) | `scope_requests.py` (P11 T34): `request_network_access` and the decide route | **Yes.** See [#1261](#1261-and-the-target-resolve-commits). | Approving a missing name closes the request (409). A missing name is confirmed per address family. Single-label names are refused. NAT64 and IPv4-mapped addresses are judged by their IPv4 address. The first decision wins and keeps its reason. Tests: `test_approving_a_name_that_does_not_exist_*`, `test_a_failed_family_*`, `test_timeout_*`, `test_single_label_*`, `test_mapped_and_nat64_*`, `test_first_decision_wins_*`, `test_missing_name_after_another_decision_*` |
| #1416 (`b27bc55e`): set CA env vars only when the capture CA is mounted | `probe_sandbox/runner.py` `run_script`, which the docker worker also runs | **No.** The variables were already set only for jobs that carry a CA, and the file is written in the same job. Hardened anyway. | The CA file is written only when the job carries a CA. The variables are set only when that file is non-empty. Test: `test_sandbox_sets_ca_variables_only_when_it_has_a_ca` |
| #1150 (`aba77901`): ask before a command loads a target-supplied object | Prowl's own YAML/pickle loading; P1 interception rules | **No** (Prowl's own code). Not ported (agent commands). See [#1150](#1150-unsafe-loaders). | Lint test `test_unsafe_loader_lint.py` fails on any unsafe deserializer call in backend, harness or aegis-vanguard |
| #1308 TanStack settings, #1342 header wrap | Frontend | Skipped | Pure UI refactors |
| #1264 Helm e2e | `deploy/helm`, probe_sandbox container backend | Skipped | Another phase owns Kubernetes |

## Details

### #1397 duplicate in-flight dispatch

In ARTEX the planner could start two workers on the same proof of concept,
because de-duplication was only a rule in the prompt.

Prowl already enforces most of this in code:

- A task-graph lease stops a second member from claiming a hypothesis node
  that is already leased.
- A coverage-cell lease does the same for coverage cells.
- `hunt_engine._accept` refuses a task whose specialist, target and parameter
  match a waiting, queued or running task.

Three gaps remained:

1. **A repeated name in one wave.** With `specialists="ssrf,ssrf"`, the
   specialist ran twice under one directive and one lease. Directives are
   keyed by name. Now each name is always kept once. This is a bug fix and is
   not behind a flag.
2. **Members with no lease.** Some members carry no lease: explicit
   specialists, judge roles, or a wave with no ready cell. A member of an
   earlier wave can also still run after its wave returned (cancelled with a
   tool in flight). A new dispatch could start the same work again. With
   `AGENT_DISPATCH_INFLIGHT_DEDUP` on, `fireteam_dispatch` compares each
   member with the `specialist_control` registry for the session:
   - A duplicate is the same specialist on the same target (normalized URL)
     with overlapping hypothesis ids, the same coverage cell, or no goal on
     either side.
   - A refused member is dropped. It gives back the task lease it claimed
     (`release_unstarted_lease`). Its claimed coverage or follow-up cell is
     restored from a snapshot taken before the claim.
   - The result lists `refused_duplicates`. Each message names the running
     specialist's id, target, goal and running time, and says to wait for it
     or steer it.
   - If every member was refused, nothing runs and `selection_source` is
     `duplicate_in_flight`.
3. **Hunt engine rejections.** The rejection now names the live task it
   duplicates, for example `duplicate of task T1 (queued: ...)`. With the
   flag on, targets are compared normalized, so a respelled URL is still a
   duplicate. The respellings covered are host case, default port, trailing
   slash and query string.

### #1454 and #1415 compaction

**Not affected.** Prowl's digest compaction (E22) never retired a digest
before its replacement existed. `digest_compact` is pure: it returns the new
trace and the archive entry together. When the model call fails, the result
is the deterministic brief, and the originals are still archived.

**Fixed: originals could be lost.**

- **Archive trim.** The archive was trimmed with `[-MAX_ARCHIVE:]`. The
  oldest digest's trace step is usually folded into a later digest by then.
  `expand_digest` on that later digest then pointed at an id whose originals
  had been dropped. This is the same "retired with no replacement" loss as in
  ARTEX. `append_entry` now handles the trim, oldest entry first:
  - An entry whose step sits inside a later entry is merged into it. The
    original steps replace the folded step, and the later entry records the
    id in `absorbed`. `expand_digest(old_id)` still works and reports
    `merged_into`.
  - An entry that nothing refers to and that is no longer on the trace is
    dropped.
  - An entry that is still on the trace is kept, even over the cap.
- **Half-applied swap.** The orchestrator assigned the digested trace before
  it built the new archive. If anything failed in between, the next step
  compacted the digested trace deterministically, without the archive entry.
  Both are now built first and then swapped together.

**#1415 (output cap).** The digest call asked for `max_tokens=700`, and a
profile cap could only lower that number. Now:

- `get_llm_for_task(..., use_profile_output_cap=True)` and
  `build_profile_chat_model(..., prefer_profile_cap=True)` treat the
  requested value as a floor. A profile with a larger `max_output_tokens`
  uses that cap.
- The digest uses this. Thinking models spend output tokens before they
  write, so they can now finish the digest.
- A digest whose `finish_reason` / `stop_reason` says it hit the cap counts
  as a failed digest. The deterministic brief is used instead of a cut-off
  summary.

`session_ops.compact_execution_trace` and `context_guard` make no model
calls and are unchanged.

### #1423 failover after a mid-stream error

**Not affected in the streaming sense.** `ResilientFallbackChatModel`
implements only `_generate` and `_agenerate`. LangChain's `stream()` and
`astream()` therefore fall back to `invoke`. A member that streams
internally either returns a whole result or raises, so no partial text or
tool call from a failed member ever reaches the caller. No Prowl code streams
model tokens to the UI: the WebSocket carries status events. The test
`test_mid_stream_failure_fails_over_and_discards_partial_output` locks this
in. It uses a member that yields text and the start of a tool call, then
raises.

**Two related gaps fixed:**

- **Misclassified errors.** An error event inside an accepted stream comes
  with HTTP status 200. `classify_llm_error` labelled `api_error` /
  `Internal server error` as `unknown`, so it was not retried as a transient
  error. It now returns `server`. Only text markers are used, and only when
  the status is below 400.
- **No failover on transient errors.** By P6 design, a transient failure
  (overload, 5xx, timeout, network) raises unless its breaker opens
  (`LLM_SOFT_FAIL_TRIP_AFTER`). ARTEX fails over on these. With
  `LLM_TRANSIENT_FAILOVER` on, a transient failure moves this one call to the
  next model, without opening the breaker. This happens after the
  same-member retries. A non-transient error (bad request, unknown) still
  raises.

### #1261 and the target_resolve commits

`scope_requests.py` is Prowl's version of the target gate's
approve-by-name flow. It had all four weaknesses:

1. **A missing name blocked forever.** Approving a name that does not
   resolve refused with 403 and left the request pending, so the agent's
   `request_network_access` call waited until someone denied it. Now:
   - When the name does not exist, approval closes the request as `denied`
     with `decided_by="system"`. The reason is the lookup error and says
     nothing was pinned. The route answers 409 and audits
     `agent.scope.resolve_failed`.
   - The agent tool reports `resolve_failed`.
   - A later call files a new request, because a system close is not an
     operator's answer.
   - Any other lookup failure (timeout, SERVFAIL) still refuses with 403 and
     leaves the request open.
2. **A failed family looked like a missing name.** A merged
   `getaddrinfo` can say "not found" when A failed and AAAA was empty. Now a
   "not found" is confirmed by asking A and AAAA separately, in parallel.
   Only when both say "not found" is the name treated as missing. If either
   family answers, its addresses are used. If either fails another way, that
   error stands.
3. **Single-label names and embedded IPv4 addresses.**
   - Single-label names (`intranet`) are refused when filed. Their meaning
     depends on the resolver's search domains, so no RoE rule can name them.
   - IPv4-mapped (`::ffff:a.b.c.d`) and NAT64 (`64:ff9b::/96`) addresses
     are also judged by their embedded IPv4 address, in both the non-public
     check and the RoE `scope_out` match. Before, a name that answered
     `64:ff9b::a9fe:a9fe` passed as a global IPv6 address.
4. **A later decision could overwrite the first.** `decide` checked
   `status == "pending"` on a row it had loaded before the DNS lookup, then
   wrote over whatever was there. A concurrent denial could be overwritten by
   an approval, or the other way round. Now every decision is one
   conditional `UPDATE ... WHERE status = 'pending'`, including the system
   close. The loser gets "already decided" (403), and the message names the
   first decision and its reason. The first decision is kept unchanged.

### #1416 sandbox CA variables

`run_script` already set `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
`CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` and `GIT_SSL_CAINFO` only for a job
with `ca_pem`. It writes the file in the same job directory, and the
dispatcher rejects a `ca_pem` that is not PEM. The docker backend's worker
runs this same `run_script`, and its container spec carries no CA variables.
The MCP container spec does not either.

The hardening:

- The file is now written only when there is a CA.
- The variables are set only when the file is non-empty.

The new test runs `env` in a job without a CA and a job with one.

### #1150 unsafe loaders

The ARTEX PR adds built-in interception "ask" rules for agent commands that
load target-supplied objects (pickle, `yaml.load` with an unsafe Loader,
`torch.load`, `pip install` from a path, and others).

**Prowl's own code is clean.** An AST scan of `backend/app`,
`backend/probe_sandbox`, `backend/packages`, `harness` and `aegis-vanguard`
found no `yaml.load` / `load_all` without a safe Loader. It also found no
`unsafe_load` / `full_load`, and no `pickle`, `marshal`, `dill`, `shelve`,
`joblib` or `torch.load` loads. `backend/tests/test_unsafe_loader_lint.py`
now keeps it that way:

- It parses the AST, so prompts and report text that mention these calls do
  not count.
- It includes a self-test of the checker.

**Not ported: ask rules for agent commands.** Prowl runs agent shell
commands in the isolated, unprivileged probe sandbox worker, not in the
backend process. `run_custom_probe` and `run_poc_python` are already
`NEVER_AUTO_TOOLS`, so a person always approves them. An operator who wants
the same pause for `sandbox_shell` can add a P1 `regex` confirm rule on the
`command` argument. Seeding built-in rules would change approvals for every
org, so it is left for a decision. It is not done here.

## Flags

Both flags are new and default to off. Each changes agent-loop or model-chain
behavior.

| Flag | Default | Effect |
|---|---|---|
| `AGENT_DISPATCH_INFLIGHT_DEDUP` | `False` | Turns on two things. `fireteam_dispatch` refuses members that duplicate a specialist still running in the session. The hunt engine compares targets normalized. |
| `LLM_TRANSIENT_FAILOVER` | `False` | A transient model failure, including one raised mid-response, moves this one call to the next model in the chain, without opening the breaker. |

The fixes below are not behind a flag:

- A wave keeps each specialist name once.
- The digest archive trim is lossless, and the trace and archive swap
  together.
- The profile cap floor applies to digests.
- A truncated digest falls back to the deterministic brief.
- Mid-stream server errors are classified as `server`.
- Hunt rejection messages name the live task.
- All scope-request fixes.
- The runner CA hardening.

The scope-request fixes include refusing single-label names. Each of these is
a correctness or safety fix.

## API

`POST /agent/scope-requests/{id}/decide` can now answer **409**. This happens
when the approval found that the name does not exist. The request is then
closed (`status=denied`, `decided_by=system`) and the detail gives the
reason. "Already decided" stays 403, and its detail now includes who decided
and why.

## Left out

- **#1150 ask rules.** Built-in ask rules for loader and install commands
  are not seeded. See [#1150](#1150-unsafe-loaders).
- **Archive growth.** The digest archive can grow past `MAX_ARCHIVE` while
  every entry is still reachable from the trace. There is no byte cap.
  Individual steps are already clipped to 6000 characters.
- **Hunt engine lease check.** The hunt engine does not consult the
  `specialist_control` registry, because the orchestrator runs one tool at a
  time and a hunt cannot overlap a fireteam wave.
- **Frontend.** There is no change to show the system-closed state
  differently. It appears as `denied` with `decided_by` `system` and the
  reason as the note.
