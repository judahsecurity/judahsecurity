# n1-upload-exec: upload-to-execution canary, and held browser writes in unscoped runs

This phase adds two opt-in features. **Neither is on by default.** Each stays
off until an operator turns it on.

1. Upload-to-execution testing (depth audit G8): a per-run operator grant.
2. Held browser writes in unscoped runs: a deployment setting, and a per-call
   option.

ARTEX was not used for either feature.

## 1. Upload-to-execution testing

### The operator switch

The switch is `upload_exec_allowed` in the run's assessment policy
(`AgentAssessmentPolicy`, `backend/app/api/routes/agent.py`). It defaults to
`false`. It sits next to the other per-run operator grants,
`oob_callbacks_allowed` and `credential_testing_allowed`, and works the same
way:

- **How the grant reaches the run.** It arrives through `/agent/query` or the
  agent WebSocket. A model tool cannot set it.
- **Who can set it.** Both of those routes need the analyst role or higher.
  Run templates carry it in their `assessment_policy`, and template create and
  update also need analyst.
- **How the run reads it.** `run_permissions.upload_exec_allowed(policy)` is
  true only for the structured flag `True`. Wording in the objective never
  turns it on. The orchestrator stores the result on the tool manager as
  `_upload_exec_allowed`, a per-session `SessionValue`.
- **Audit.** A launch that carries the grant writes the platform audit record
  `agent.upload_exec_granted`. Its detail holds the channel (`http` or `ws`),
  the session and `allow_writes`. The audit records for template create and
  update now include `upload_exec_allowed`.
- **No deployment-wide switch.** There is no `AGENT_*` setting for this
  feature, so the ARTEX profile cannot turn it on.

In the UI, the agent page's **Assessment policy** panel has a new switch,
"Allow upload-to-execution test", with help text. Its i18n keys are
`agent.allowUploadExecution` and `agent.allowUploadExecutionHelp`, in all 7
locales. The automation page's template editor already takes the policy as
JSON, so `upload_exec_allowed` can be set there as well.

### When the switch is off

- The tool `test_upload_execution` refuses to run (`upload_exec_not_authorized`).
  This check happens at the dispatch gate in `_execute_impl` and again inside
  the tool.
- `fireteam_service.operator_granted_tools` removes the tool from the
  `file_upload` and `independent_verifier` specialists.
- The upload skill pack (`never upload a webshell`) and the procedure pack
  `unsafe_file_upload.json` are unchanged. The current prohibition stands.
- An `upload_execution` candidate is marked inconclusive, and the verifier
  sends no requests.

### When the switch is on

The `file_upload` specialist gets the tool and a short grant notice
(`upload_exec.SPECIALIST_GUIDANCE`). The notice says to use only this tool and
never to write any other server-script file.

`test_upload_execution` takes these arguments:

| Argument | What it is |
|---|---|
| `upload_url` | The upload form's action URL. |
| `file_field` | The name of the form's file field. |
| `language` | One of `php`, `jsp`, `asp`, `aspx`, `ssi`. |
| `extension` | An extension from that language's allowlist: `.php`, `.phtml`, `.php5`, `.php7`, `.pht`, `.phar`, `.php.jpg`, `.php.png`, `.php.gif`, `.jsp`, `.jspf`, `.asp`, `.cer`, `.asa`, `.aspx`, `.ashx`, `.asmx`, `.shtml`, `.shtm`, `.stm`. |
| `content_type` | The declared MIME type, from an allowlist. |
| `extra_fields` | Other form values, such as a CSRF token. At most 8. |
| `retrieval_url_template` | Optional. The URL where the uploaded file is served, with `{filename}`. |
| `delete_url_template` | Optional. The app's delete route, with `{filename}`. |
| `identity` | Optional. Which test identity to send the requests as. |

The model supplies no file content. Everything else is fixed in
`backend/app/services/agent/upload_exec.py`.

#### The canary

The canary is an arithmetic-only template. The tool draws two four-digit
operands for each test and fills them in. The canary prints
`prowlux<nonce>:<result>`:

| Language | The canary's only statement |
|---|---|
| PHP | `echo "<marker>:" . (a * b);` |
| JSP | `<%= "<marker>:" + (a * b) %>` |
| Classic ASP | `Response.Write("<marker>:" & (CLng(a) * CLng(b)))` |
| ASP.NET (C#) | `<%= "<marker>:" + (a * b) %>` |
| SSI | Sets two variables and echoes them side by side, so the result is the joined digits. SSI has no arithmetic. |

The rendered source must pass `canary_is_safe`. That check needs both of these:

- an exact full match of the language's template, with two integer literals
  and a marker, and nothing else;
- no hit on a deny-list regex: shell or exec, eval, include, file, socket or
  HTTP, request input, `CreateObject`, `ProcessBuilder`, `#exec`, `#include`,
  and similar.

`new_canary` draws operands again until the result is absent from the uploaded
bytes. The result is computed server-side only.

#### What the probe does

The probe uses the same assessment httpx client as other target traffic.

1. **Checks.** Every URL must be in the run's scope (`assert_url_in_scope`).
   The upload is a write, so it goes through the existing write rules:
   `assert_method_allowed(POST)`. That needs `allow_writes` (or
   `AGENT_ALLOW_WRITES`), an unscoped run, or an operator-approved exact POST
   path.
2. **Upload.** It uploads the canary as multipart form data.
3. **Find and fetch.** It finds the stored object, from the template or from
   the upload response (`Location`, or a same-origin URL in the body that
   contains the generated filename). Then it fetches it.
4. **Control.** It uploads the same source again as `prowl-ux-<nonce>-control.txt`
   and fetches it.
5. **Cleanup.** It deletes every accepted upload through the app's delete
   route, then GETs each file's URL. A 404 or 410 means the deletion is
   verified. A DELETE still needs a person's approval of its exact path
   (`ensure_delete_approved`), unless that path is already approved.

#### Proof

A receipt (`upload_exec_probe`) is confirmed only when **both** of these are
true, recomputed from the stored receipt:

1. The object URL's response contains `marker:result`.
2. The `.txt` control returns 2xx and contains `marker:` (the source), without
   the result.

`receipt_valid` re-parses the stored source with the safe template. It checks:

- the operands;
- the sha256 of the source;
- that the result is absent from the source;
- the response excerpts of the retrieval and the control.

The stored `proof_confirmed` value is never trusted.

#### Proof route

`proof_policy` has a new class, `upload_execution`, whose only proof kind is
`upload_exec`. The claim pattern matches "RCE / remote code execution /
server-side execution ... upload". It is checked before command injection and
after XSS, so "stored XSS via SVG upload" stays XSS with `upload_xss`.

`_validate_upload_exec` requires all of the following:

- distinct, ordered hunter and verifier receipts;
- the same target and identity;
- both receipts valid;
- the same upload URL, language, extension and field;
- a fresh nonce and fresh operands in the verifier's receipt.

`evidence_store.validate` accepts `upload_exec_probe` with `proof_confirmed`.
`proof_packet` has an `upload_execution` branch.

The independent verifier (`_verify_upload_exec_candidate`) reruns the probe
with fresh operands. It uses the hunter's form values, which are kept only in
the session (`_upload_exec_params`) and never in evidence. It then applies
`validate_proof` and `store.validate`.

The tool suggests severity `critical`. The existing rules still apply:

- `publication_severity`, the lower of the hunter's and the verifier's
  severity;
- `AGENT_PUBLISH_RECHECK`, a second verifier session before publication of a
  high or critical finding. The verifier profile has the tool when the grant
  is on.

#### Cleanup ledger

Every accepted upload, canary or control, writes two run-ledger receipts
(`AgentActionReceipt`):

- `upload_canary`: `uploaded <filename> at <UTC time> -> <URL>`;
- `upload_canary_cleanup`: `deleted and verified`, `deleted, not verified`,
  or `RESIDUAL (<reason>)`.

The reason is one of `no_delete_route`, `delete_not_approved`,
`delete_failed`, or a transport error.

`list_created_records` now also returns `upload_canaries` and
`residual_upload_canaries`, with a text line per file that was not cleaned
up. The tool's own result lists the residual files under "NOT CLEANED UP", so
they can be reported to the analyst. The assessment client's usual write
recording (`created_record`) still applies on top of this.

## 2. Hold browser writes in unscoped runs

`docs/parity/m2-browser-harvest.md` left unscoped runs sending browser writes.
An unscoped run is assist mode without an assessment policy.

### New setting

`AGENT_STUBBED_HARVEST_UNSCOPED` defaults to `false`.

- **With it on**, every unscoped `execute_browser` call holds its writes, and
  a per-call `"stub_writes": false` is ignored.
- **Per call**, `"stub_writes": true` holds one call's writes whatever the
  setting says.

### How the hold works

1. **Tool layer.** `tools._hold_unscoped_browser_writes` runs only when no
   scoped policy is applied. It marks the call's spec `stub_writes: true`. If
   the caller put an `allowed_origin` in the spec, that origin's methods are
   also closed to `GET` and `HEAD`. If the setting is on and the arguments are
   not JSON, the call is refused.
2. **Browser service.** `browser_automation_service._run_action_chain` handles
   an unscoped spec with `stub_writes: true` and no `allowed_origin`. It
   installs `stubbed_harvest.recorder_for_unscoped_browser`. This is the same
   `HarvestRecorder` that m2 uses, with a write rule that refuses everything.
   Its origin is the first navigated URL's origin.
3. **What is held.**
   - Same-origin non-safe requests are answered by the stub and recorded.
     These are POST, PUT, PATCH, DELETE, and state-changing GETs such as
     `/logout`.
   - Non-safe requests to other origins are aborted.
   - Same-origin WebSockets are mocked and their frames recorded. Other
     sockets are closed.
4. **Result.** Recorded requests appear in `stubbed_requests`, in
   `stubbed_harvest`, and in the "Stubbed requests (recorded, NOT sent)"
   section, the same as in scoped runs.

This hold applies even with `AGENT_STUBBED_HARVEST` off, because holding
writes only sends less. Scoped runs are unchanged.

## Flags and defaults

| Setting | Default | Meaning |
|---|---|---|
| `assessment_policy.upload_exec_allowed` | `false` | Per-run grant for `test_upload_execution`. Analyst or admin; audited. Not in the ARTEX profile. |
| `AGENT_STUBBED_HARVEST_UNSCOPED` | `false` | Hold every unscoped `execute_browser` write. Not in the ARTEX profile. |
| per-call `stub_writes: true` | — | Hold one unscoped `execute_browser` call's writes. |

## Tests

### `backend/tests/test_n1_upload_exec.py` (26 tests)

- **Off by default.** The policy default, the permission helper and the
  manager default are all off. No `UPLOAD_EXEC` setting exists. The tool is in
  the phase map.
- **Refusal when off.** Both direct calls and dispatched calls are refused,
  and no request is sent.
- **Specialist tools.** The tool is removed from the specialists without the
  grant. The upload pack keeps its prohibition.
- **Write rules.** The upload needs the run's write rules. It is refused under
  a policy without writes.
- **Canary content.** For each of the 5 languages, 50 draws are safe, parse
  back, and never contain the result. Tampered templates are rejected,
  including `system()`, request input, `eval`, a second statement, and SSI
  `#exec`.
- **Upload bytes.** The computed result is absent from both multipart bodies
  sent.
- **Proof halves.** Both are needed. Each of these fails: the result missing,
  the control missing, the control not served as source, the control
  executed, the control not `.txt`, a forged `expected` value, an edited
  source. A pair needs fresh operands.
- **Fake app.** No execution gives no proof. A server that also executes
  `.txt` files gives no proof.
- **Cleanup ledger.** Each upload gets an entry with filename, time and URL.
  A declined DELETE becomes `RESIDUAL (delete_not_approved)` and nothing is
  deleted. A missing delete route is reported. `list_upload_canaries` reads
  the ledger back (sqlite) with the residual state, scoped to the
  organization.
- **Successful cleanup.** Approved deletes remove both files. CSRF values stay
  out of evidence.
- **Verifier.** It confirms with fresh operands, and is inconclusive when the
  file no longer executes. It is inconclusive, with no requests sent, when the
  grant is gone.
- **Proof class.** The class and proof-kind binding hold, and the
  "XSS via SVG upload" claim stays XSS.
- **Audit.** A launch with the grant is audited; one without is not.

### `backend/tests/test_n1_unscoped_browser_hold.py` (8 tests)

- the setting's default and unchanged calls;
- per-call holding;
- the setting forcing a hold over an opt-out;
- list specs;
- caller origins;
- non-JSON refusal;
- the tool layer applying the hold in an unscoped run;
- the recorder's classification.

**Real Chromium** (Playwright 1.66 from `k2pw`), parametrized `per_call` and
`setting`: an unscoped `execute_browser` performs these actions:

- a click that fires a POST, a DELETE and a cross-origin POST;
- an `execute_js` PUT;
- a form submit;
- a WebSocket frame.

Neither server receives any write or WebSocket upgrade. Each held request is
listed. A control test shows that without the hold the same page's POSTs still
reach the server.

Command:

```
PYTHONPATH=...:/tmp/.../k2pw pytest backend/tests/test_n1_unscoped_browser_hold.py
```

## Deliberately left out

- **Other ways to upload.** PUT/WebDAV uploads, raw-body upload APIs and
  base64-in-JSON uploads are not supported. The tool sends a multipart POST
  only.
- **Other ways to delete.** Delete routes that take POST with an id are not
  supported. Cleanup uses DELETE on `delete_url_template` only. Anything else
  is reported as residual.
- **Filename traversal (`../`) and SVG/XML into the XXE lane.** These are
  part of audit G8 step 3 and were not built.
- **No new approval prompt for the upload.** `test_upload_execution` is not a
  high-risk tool with a per-call approval prompt. The per-run grant plus the
  existing write rules gate it. A DELETE still needs a person's approval of its
  exact path.
- **SSI is concatenation.** SSI cannot do arithmetic, so its "result" is two
  random variables printed side by side.
- **The parity matrix.** `docs/PROWL_ARTEX_PARITY.md` is left for the coordinator to update.
