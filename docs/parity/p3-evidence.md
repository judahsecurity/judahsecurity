# P3: evidence on findings

Rows: T19, T20, T21, T22, E38, E39, E40.

## What shipped

**Evidence panel** (`frontend/src/components/findings/FindingEvidencePanel.tsx`,
in the finding detail Evidence tab). It shows each bound snapshot with its role,
note, indicator and whether the indicator was found, a hash-verified badge per
snapshot, and the redacted request and response in collapsible blocks. Response
bodies are shown with gzip/deflate undone and are clipped at 32 KB for display.
It also has the proof-of-exploit badge, the stale-evidence warning, the confidence
rationale and counterevidence, retest history with verdicts, the binding audit
trail, a report-state selector and a bundle download link. Analysts can edit,
unbind and reorder bindings there, and bind new evidence: list a session's
persisted exchanges, pick one, choose role/note/indicator, and give a force
reason if needed.

**Analyst binding API** (`backend/app/api/routes/finding_evidence.py`,
registered after the vulnerabilities router):

| Method | Path | Role |
|---|---|---|
| GET | `/vulnerabilities/{id}/evidence/session-records?session_id=` | viewer |
| POST | `/vulnerabilities/{id}/evidence/bindings` `{session_id, refs:[{evidence_id, role, note, indicator}], force_reason}` | analyst |
| PATCH | `/vulnerabilities/{id}/evidence/bindings/{snapshot_sha256}` `{role?, note?, indicator?, force_reason?}` | analyst |
| POST | `/vulnerabilities/{id}/evidence/bindings/{snapshot_sha256}/unbind` `{reason}` | analyst |
| PUT | `/vulnerabilities/{id}/evidence/order` `{order:[sha256...]}` | analyst |
| PUT | `/vulnerabilities/{id}/report-state` `{report_state, note}` | analyst |
| POST | `/vulnerabilities/evidence-bundle` `{ids:[...]}` | viewer |

GET `/vulnerabilities/{id}/evidence` (in `vulnerabilities.py`) now returns the full
panel view from `services/finding_evidence_view.evidence_view`. It keeps the old
keys (`finding_id`, `version`, `count`, `roles`, `intact`, `bindings`, `problems`,
`retest_status`, `retests`) and adds per-binding request/response, the POE result,
history, removed bindings and report state.

- Binding reads the record from the session's persisted evidence store
  (`evidence_store.read_persisted_record`, namespace `sha256(org:session)`, with
  the storage hash re-checked). The session must be an `AgentConversation` of the
  finding's organization, so another tenant's session or record id gives 404/409.
  Binding reuses `finding_evidence.bind_evidence` (same snapshot, same
  all-or-nothing rule, `bound_by="analyst:<email>"`).
- Unbind needs a reason. The removed binding is kept under
  `metadata_.evidence.removed` (the sealed replay request is not kept). The
  history entry records who and why, plus any retest or verification receipt that
  cited the snapshot (`referenced_by`). Retest history is never changed.
- Edits change only role, note and indicator, which are outside the snapshot hash.
  Every change appends to `metadata_.evidence.history` (capped at 200) and bumps
  the evidence version. All mutations write a `platform_audit` row
  (`finding_evidence.*`, `finding.report_state`).

**Indicator check** (`finding_evidence.check_indicator` /
`decoded_response_body`). The indicator is matched as a whitespace-normalized,
case-sensitive substring of the bound response body. One layer of gzip or deflate
(zlib or bare) is undone whether the body was stored base64 or as latin-1 text. A
body that does not decompress is checked as stored, because capture usually keeps
the `Content-Encoding` header on text that is already decoded. Binary bodies never
match, and indicators shorter than 4 characters prove nothing. Every binding that
has an indicator records `indicator_found` and `indicator_reason`. Older bindings
are checked when read. When the analyst API binds or edits a `proof` whose
indicator is not found, it refuses unless `force_reason` is given; the override is
stored on the binding and in the history.

**Proof-of-exploit level** (`backend/app/services/finding_proof.py`,
`derive_poe`). Levels: 0 none, 1 claim only, 2 bound HTTP response
(proof/verification/retest/supporting; a baseline alone does not count), 3 a bound
proof with its indicator found, 4 independently verified. Level 4 means either a
`reproduced` retest whose basis is `replay` or `original_request` (or the Validate
button's `validate_replay`) with a proof bound, or `exploit_verified` with a
`verification` snapshot bound. If any snapshot fails its hash check, the level is
capped at 1. The level is computed when read: detail views re-hash, list views
trust stored hashes. It is also stored in `metadata_.poe` when evidence or retests
change: analyst routes, agent `create_finding`, `bind_finding_evidence`,
`record_finding_retest`, and the worker's Validate replay. The findings table has
POE, last-retest and report-state columns.

**Batch evidence ZIP** (`finding_evidence_view.batch_bundle`). Each finding's own
single bundle sits unchanged under `findings/finding-<id>-evidence.zip`. A
top-level `manifest.json` (`prowl-evidence-batch/1`) lists each inner bundle's
SHA-256, size, POE level, last verdict and evidence digest, plus skipped findings
(hash failure or size cap). The request is all-or-nothing on tenancy: if any id is
not visible to the caller, the response is a 404 that does not say which id.
Limits are `EVIDENCE_BATCH_MAX_FINDINGS` (200) and `EVIDENCE_BATCH_MAX_BYTES`
(200 MB). The findings page bulk bar has an "Evidence ZIP" action. Bundles are now
deterministic (fixed ZIP timestamps), so the same content always gives the same
digest.

**Exports.** These fields are added to the findings CSV (findings page) and to the
PDF/HTML and DOCX reports: `verification_level`, `poe_level`/basis, last replay
verdict/time, `evidence_digest`, stale reasons and report state. The evidence
digest is SHA-256 over the ordered snapshot hashes; it is also recorded in the
bundle manifest, so a report row can be tied to its bundle without rebuilding the
ZIP for every row. Reports gain an "Evidence coverage" section: counts per POE
level, medium+ findings below L2 (coverage gaps), and stale findings. Each stale
finding also gets its own warning. Evidence is stale when the finding's content
fields (title, description, severity, CVSS, CVE/CWE, evidence, PoC, impact,
component, steps) were edited through `PUT /vulnerabilities/{id}` after its newest
evidence (`metadata_.content_edited_at`), or when its latest retest says `fixed` or
`inconclusive`. CSV quoting now also covers newlines.

**Finding fields.** `create_finding` accepts the optional `confidence_rationale`
and `counterevidence` (string or list), stored in metadata, shown in the panel and
in reports, and described in the tool prompt line. `report_state` (none /
submitted / accepted / rejected / duplicate / paid) is a new nullable column on
`vulnerabilities` (an `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` plus an index in
`main.py`). It is set through its own endpoint, with history in
`metadata_.report_state_history`, and is separate from triage and remediation
status.

## Flags

- `AGENT_PROOF_INDICATOR_STRICT` (default **off**): the agent's `create_finding`
  and `bind_finding_evidence` refuse a proof whose indicator is absent. When off,
  the agent path only records `indicator_found`; the analyst API is always strict.
  Everything else here is additive metadata plus new endpoints, so it is not
  behind a flag.
- `EVIDENCE_BATCH_MAX_FINDINGS`, `EVIDENCE_BATCH_MAX_BYTES`: batch ZIP limits.

## Left out on purpose

- Analysts can bind only records that were persisted (`AEGIS_EVIDENCE_DIR`).
  Records held only in a live run's memory, or already pruned (default retention
  is one day), cannot be bound. Human bindings do not get a sealed exact-replay
  request, because the raw request lives only in the run's memory. Retests of a
  human-bound proof therefore replay the redacted snapshot.
- `confidence_rationale` and `counterevidence` are agent-supplied and read-only in
  the UI. There is no analyst editor for them yet.
- `backend/app/services/pentest/report_generator.py` reports `ExploitResult` rows
  from pentest sessions, not `Vulnerability` findings, so it has no evidence
  bindings and was not changed.
- Retest/verification references for unbinding come from `metadata_.retests` and
  `metadata_.verification`. FindingValidation rows are not cross-referenced.
- The batch endpoint does not stream; the size cap bounds memory use.
