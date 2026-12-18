# q4-platform: finding reports, finding status tool, LLM spans, startup secret check, builds

Rows: E74 (extend), T22 (draft staleness), E91 (new), P6/P12 (LLM tracing),
P66 (extend), P3 (evidence display), P71/n3 (run counts), P79 (image
architecture), plus a CI image change and bugs found on the way.

## 1. Finding reports (E74, T22)

**Reporter prompt** (`services/agent/reporter_agent.py`). The draft now has
eleven sections: summary, severity, affected asset, measured impact (what the
evidence demonstrated, with anything else on a separate "not demonstrated"
line), steps to reproduce, proof of concept, expected vs observed, evidence,
root cause (marked as inference unless shown), remediation (temporary
mitigation and lasting fix as separate items) and a duplicate check. Rules: no
new live tests while writing; keep verification level, confidence and
severity apart; no raw HTML. The reporter's tools are unchanged (read-only).

**Evidence digest** (`services/report_drafts.py`). `draft_evidence_digest`
hashes the bound-evidence digest (`finding_evidence.evidence_digest`) plus the
finding's `evidence`, `proof_of_concept` and `steps_to_reproduce`. The
reporter stores it on the draft (`evidence_digest`). A draft written by hand
through the API starts from the current evidence.

**API** (`api/routes/agent_reporter.py`). `GET/POST/PUT
/vulnerabilities/{id}/report-draft` return the draft plus
`evidence_digest_current` and `stale`:

| `stale` | Meaning |
|---|---|
| `false` | The evidence is what the draft was written from |
| `true` | The evidence changed after the draft was written |
| `null` | The draft predates digests |

Accepting a draft does not clear `stale`. `PUT {"acknowledge_evidence": true}`
records that a person checked the draft against the current evidence (sets
the digest, `evidence_acknowledged_by`, audited). Empty Markdown is refused
(422). `edited_by` is set only when the text changed.

**Deliverables.** Only an `accepted` draft is used, cut with
`truncate_markdown` (closes a code fence left open, marks the cut):

| Deliverable | What it shows |
|---|---|
| Findings export (`findings_export.py`, CSV and JSON) | Columns `report_draft_status`, `report_draft_stale`, `accepted_report` (20,000 chars). CSV formula-injection guard applies |
| Findings report HTML/PDF (`report_service.py`, template) | "Accepted Report" section, escaped text; out-of-date warning |
| Findings report Word (`report_docx.py`) | "Accepted report" section; out-of-date warning |
| Run report Markdown (`run_report.py`) | "Accepted report" per finding through `embed_markdown`: raw HTML escaped, headings pushed below the report's own, `javascript:`/`data:`/`vbscript:`/`file:` link targets disabled, fences closed |
| Run report HTML/PDF (n3, `run_report_html.py`) | Escaped `<pre>` text; out-of-date warning |

**UI** (`ReportDraftPanel.tsx`, `SafeMarkdown.tsx`, `lib/safe-markdown.mjs`).
The draft is rendered from a small Markdown parser into React elements
(headings, paragraphs, fenced code, lists, quotes, rules, inline code,
bold, italic). Nothing is inserted as HTML; raw HTML shows as text; only
http(s) links are links (`noopener noreferrer nofollow`). Edit mode has Save,
Save and accept, Cancel. An "out of date" badge and banner show when `stale`,
with **Mark as checked**. A response for a finding the user already left is
ignored. Strings are in all 7 locales.

## 2. Finding status tool (E91)

`set_finding_status(finding_ids, status, reason, evidence?, duplicate_of?)`
(`services/agent/finding_status_tool.py`, registered in `tools.py`, described
in `prompts.py`). Statuses: `fixed` (resolved), `mitigated`, `accepted_risk`
(accepted), `false_positive`, `duplicate` (false_positive plus
`metadata.duplicate_of`), `open`.

1. **Check before asking.** In `ToolsManager.execute` the request is checked
   before the gate (`gate_view`). Every id must be a finding of the run's
   organization whose `metadata.session_id` is this run. Limits: at most 50
   ids, a reason of at least 10 characters, `duplicate_of` in the same org.
   A failing request is refused and nobody is asked. Another org's id and an
   unknown id get the same answer.
2. **Always a person.** `confirmation_service` treats `set_finding_status`
   like a DELETE approval. It is never auto, even with confirmations off, and
   never answered by an allow rule, turbo, autonomous auto-approve, the model
   judge or the AI reviewer. It is also in `NEVER_AUTO_TOOLS`. Unlike a
   DELETE, an explicit policy `deny` refuses it. The approver sees each
   finding's current and proposed status (`proposal`).
3. **Apply after approval.** The tool runs only when `human_approved_tool` is
   set for it, and it clears the flag. It re-checks under row locks and writes
   all rows in one transaction; a disallowed id or a write error rolls
   everything back. Each finding gets a `metadata.status_history` entry. The
   change is audited (`finding.status_by_agent`) and sends status-change
   notifications.

## 3. LLM call tracing (P6/P12)

`services/agent/llm_tracing.py`. `llm_usage.report_call` (every router
attempt) emits one span named `chat <model>` with these attributes:

- `gen_ai.operation.name`, `gen_ai.provider.name`;
- `gen_ai.request.model`, `gen_ai.response.model`;
- `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, and the cache
  read/creation tokens;
- `gen_ai.response.finish_reasons`, `error.type`;
- latency and real start/end time;
- task, agent, org and `session.id`.

All spans of one run share a trace id derived from the session id. Export is
OTLP/JSON to the existing endpoint settings, from a bounded queue (2,000;
overflow dropped and counted) and one daemon thread. It is independent of
`LLM_USAGE_LOG_ENABLED`.

| Setting | Default | Effect |
|---|---|---|
| `AGENT_OTEL_LLM_SPANS` | on | Spans are sent only when `OTEL_EXPORTER_OTLP_ENDPOINT`/`LANGFUSE_OTLP_ENDPOINT` is set |
| `AGENT_OTEL_CAPTURE_CONTENT` | **off** | Adds redacted, clipped `gen_ai.input.messages`/`gen_ai.output.messages`, and the model thoughts in the post-run replay export |

**Behaviour change:** the replay export used to send redacted thoughts
whenever an endpoint was set. It now sends them only with
`AGENT_OTEL_CAPTURE_CONTENT=true`.

## 4. Startup check of encrypted settings (P66)

`services/secret_startup_check.py`, called from `main.startup_event`. It runs
the read-only rekey dry run over `fernet_columns`, `pentest_auth`,
`session_credentials` and `finding_replay` in a worker thread.

| Setting | Default | Effect |
|---|---|---|
| `STARTUP_SECRET_CHECK` | on | Background scan. Logs an error with unreadable counts by table, or an info line |
| `STARTUP_SECRET_CHECK_STRICT` | off | Startup waits for the scan and fails on any unreadable value or scan error |

Only counts are reported: `unreadable_by_table`, `scanned`,
`on_previous_keys` and `errors`. No values or row ids. The last result is in
`GET /admin/key-rotation` as `startup_check`. Evidence files and archives are
not scanned at startup (`scripts/rekey.py --dry-run` covers them). Tests set
`STARTUP_SECRET_CHECK=false` in `conftest.py`.

## 5. Evidence display and counts (P3, P71)

**Evidence display.** `FindingEvidence.tsx` pretty-prints JSON evidence and
proof of concept (`lib/evidence-format.mjs`), shows it escaped and labels it
"JSON, formatted".

**Run counts.** `run_outcome` leaves out of `by_severity` the findings triaged
invalid (status `false_positive`, or `metadata.duplicate_of` set) and counts
them as `invalid`. A severity outside the five levels is `unrated`, not
`info`. A new `by_verification` field counts the remaining findings by
verification level (`none` when the level is not recorded). The Markdown and
HTML run reports and the run page show these counts.

## 6. Docker architecture checks (P79)

| Image | Change |
|---|---|
| `aegis-oracle/Dockerfile` | No hardcoded `GOARCH`. Builds for `TARGETOS`/`TARGETARCH`, falling back to the builder's `go env GOARCH`. amd64/arm64 only |
| `backend/Dockerfile` | `ARG TARGETARCH=amd64` removed. The build fails on an architecture other than amd64/arm64, or when `TARGETARCH` differs from the stage. Every per-tool mapping fails instead of falling back to amd64 |
| `backend/Dockerfile.scanner` | Same rules as `backend/Dockerfile` |
| `backend/probe_sandbox/Dockerfile` | Same rules as `backend/Dockerfile` |

`docker/check-binary-arch.sh` is a POSIX sh script using `od`, so it runs on
Debian and Alpine. It reads the ELF header's `e_machine` and fails the build
when a copied binary does not match the image architecture. It checks:

- the backend's `/usr/local/bin` and `/opt/projectdiscovery`;
- the scanner's `/usr/local/bin`;
- the probe's `ffuf`;
- the oracle's three binaries.

There are two identical copies, in `backend/docker/` and
`aegis-oracle/docker/`, because the build contexts differ; a test keeps them
equal. Unit tests use synthetic ELF headers.

## 7. CI

`.github/workflows/assessment-tests.yml` now uses
`public.ecr.aws/docker/library/postgres:15` (same tag) instead of an
anonymous Docker Hub pull.

## Bugs found and fixed

1. **Confirmation tokens could be replayed**
   (`confirmation_service.gate`, `existing_token`). Before the fix, an
   approved token in `_confirm_token` approved any call: another tool, other
   arguments, another session or org. That included a turbo or rule approval
   standing in for a person-only call, and the token could be used again and
   again. Now `token_matches` binds the token to tool, arguments (except
   `rendered_request`), org and session. It is single-use (`consume`), and a
   person-only call needs a `human` decision.
2. **`GET /vulnerabilities/duplicates` honoured another organization's
   `organization_id`** for non-superusers. With `dry_run=false` it linked that
   tenant's findings. Now 403.
3. **`POST /vulnerabilities/bulk-update`** raised a 500 on an unknown status
   or a malformed `remediation_deadline`. It could do so mid-loop. Both are
   now validated first (422).
4. **HTML findings report linked every reference**, `javascript:` and `data:`
   included, served inline from the API origin. Now only http(s) references
   are links (`safe_references`), dict references show their title, and the
   inline HTML responses carry a restrictive CSP (`sandbox`,
   `default-src 'none'`) and `nosniff`.
5. **Report download `Content-Disposition`** used the raw asset value. A quote
   or CR/LF broke the header, and a non-Latin-1 character crashed the route
   (500). Now `safe_filename`.
6. **`ReportDraftPanel`.** "Accept" re-sent the unchanged Markdown and marked
   the draft edited, and an unknown status crashed `t()`. Fixed.
7. **`FindingEvidence`** called `replaceAll` on possibly missing
   `detection_method`/`basis`. Now guarded.
8. **Word report reference text** had an operator-precedence slip
   (`a or b if dict else ref`). Fixed.

## Left out

- No OpenTelemetry SDK dependency. Spans are posted as OTLP/JSON by the
  platform's own exporter (the existing replay path). OTLP headers stay in the
  environment.
- `vulnx` still inherits the full process environment (`tools.py`). Noted by
  the audit; not changed here.
- The single-use mark on approval tokens is per process. A token hydrated in
  another worker from the coordinator is still bound to tool, arguments,
  session and org.
- No per-run findings table on the run page (only the counts).
- The startup check does not scan evidence files or archives.
