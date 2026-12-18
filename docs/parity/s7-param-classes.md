# s7-param-classes: test classes from evidence, not parameter names

s6 found the problem (see `s6-benchmark.md`, "Finding: name-based seeding").
Prowl chose server-side injection classes from the parameter's name:
`host` or `ping` meant command injection, `file` or `download` meant
traversal, `message` or `template` meant SSTI. Inputs with generic names
(`addr`, `doc`, `name`, `segment`, `link`, `value`, `data`) were never tested
for those classes. A run without a model never tested them at all, because
only the model-driven `server_injection` specialist ran them. ARTEX does not
depend on names this way.

## What changed in class selection

**Baseline.** In `vulnerability_catalog.parameter_test_classes`, every query,
form and body (form or JSON) input now gets the same baseline, whatever its
name:

- SQL injection
- XSS
- OS command injection
- path traversal
- SSTI

Names and observed value shapes only add classes or change their rank:

- SSRF and open redirect are added when the value is URL-, host- or IP-shaped.
- authz is added for UUID values and for integer values outside paging names.
- stored XSS is added for text values on POST.

Cookie, header and path-segment inputs keep their SQLi-only set. The
server-side probes cannot place a value there yet, so a cell for them would be
work that nothing can run. Flag: `AGENT_PARAM_CLASS_BASELINE` (default on).
When it is off, name-only behavior returns, with the value-shape additions
kept.

**Value shapes.** `value_shape(value)` labels an observed sample value as one
of:

- `url`, `hostname`, `ip_address`
- `file_path`, `file_name`
- `template_text`, `json_text`, `xml_text`
- `positive_integer`, `decimal`, `uuid`
- `email`, `token`, `text`, `other`

`collect_parameter_inventory` stores the label in `value_shape` for query
links, form fields with a value, captured form bodies and JSON leaves. The
value itself is never stored. The inventory stays value-free; a test checks
this. Seeded cells carry `value_shape`.

**Ranking.** `class_rank(row, class, leads)` returns 0 (test first) to
3 (baseline only). Evidence is weighed in this order:

1. A passive traffic lead (q2) on the same method, path and parameter: an
   error signature raises its class, and a reflection raises XSS and SSTI.
2. The value shape: a hostname or IP raises command injection, a file name or
   path raises traversal, template markers raise SSTI, and ids, numbers and
   tokens lower all three.
3. Method and body format: POST text raises SSTI, and JSON raises NoSQL.
4. Route segments (`/tools`, `/download`, `/greeting`...): whole segments only,
   so `/blog` is not a "log" route.
5. The name, last. `host`, `file` and `template` still rank first, so old-style
   names lose nothing.

`seed_parameter_coverage_cells` uses this rank in place of the old fixed rank 0
for every command-injection, SSRF and authz cell. It takes an optional `leads`
list. SQLi and XSS keep `parameter_priority`.

## Budget: the differential screen

All of this lives in `server_injection_screen.py`, with `screen_injection` in
`scoped_assessment/injection_probe.py` and `_run_injection_screen` in
`tools.py`.

`run_observed_input_batch` (the deterministic first pass) now also screens
open SSTI, command-injection and traversal cells after its SQLi/XSS work. The
screen shares that pass's deadline, check cap and request ceiling. Per input:

1. **Screen requests.** One shared inert control plus one probe per class,
   so at most 4 requests:
   - the SSTI probe carries all four expression syntaxes (`{{a*b}}`,
     `${a*b}`, `<%= a*b %>` and `#{a*b}`) over fresh random factors;
   - the command probe carries both the backtick substitution and the `;`
     separator;
   - the traversal probe asks for `/etc/passwd` through `../`.
2. **When a class escalates.** It escalates to the existing full recipe proof
   (`scoped_injection_probe_assigned`) when one of these holds:
   - its probe showed the computed product or the `passwd` signature;
   - its response differed from the control in a way that echoing cannot
     explain: the status class changed, new error text appeared, the body
     still differs after every echo of the sent values is removed (raw,
     HTML-, URL- and JSON-escaped), or the probe took more than 5 s longer
     than the control;
   - the input already had rank-0 evidence for the class.
3. **Uniform rejections.** When every probe gets the identical answer and none
   shows a signal, the handler is rejecting a value that does not match its
   expected format. That is not a sink, so the screen does not escalate.
4. **Proof and verification.** A proof goes to `submit_finding_candidate` and
   then the independent verifier, the same path the SQLi/XSS first pass uses.
5. **Clean classes.** A class with nothing to escalate is closed as
   `tested_clean` with the screen receipt (`scoped_injection_screen`
   evidence). The specialist can reopen it.

Limits:

- the scoped GET/POST budgets;
- the run's request ceiling: cells it stops stay `untested` and are never
  closed;
- the constant-response gate: in enforce mode, gated routes are blocked
  without traffic;
- `allowed_discovery_path`, operator approval for POST replay, and identity
  availability.

Flags: `AGENT_SERVER_INJECTION_SCREEN` (default on) and
`AGENT_SERVER_INJECTION_SCREEN_MAX_INPUTS` (default 12 per batch).
`tester_loop` and `streaming_first_pass` now schedule the batch when only
screen cells are pending.

Why both flags default to on: the change adds coverage, it is bounded (at most
4 requests per input unless there is a signal), and it runs only through the
existing scoped, budgeted, gated probe path.

## Benchmark check (class lab, no model)

Source: `backend/tests/test_s7_param_classes.py`.

Each renamed case runs on loopback through `run_observed_input_batch`, then
`run_independent_verifiers(llm=None)`. The run is exported as
`product_assessment.json`, `agent_ledger.json` and `findings.jsonl` and scored
with s6's `product_class_benchmark.score_case`.

| Case | Before (name-gated) | After |
|---|---|---|
| `command_injection` positive (`addr=127.0.0.1`) | no cell, `surface_not_reached`, 0 requests | proven and verified, `pass`, 8 requests |
| `command_injection` negative | – | all clean with evidence, `pass`, 9 requests |
| `path_traversal` positive (`doc=report.txt`) | no cell, `surface_not_reached`, 0 requests | proven and verified, `pass`, 8 requests |
| `path_traversal` negative | – | all clean with evidence, `pass`, 9 requests |
| `ssti` positive (`name=Hello`) | no cell, `surface_not_reached`, 0 requests | proven and verified, `pass`, 8 requests |
| `ssti` negative | – | all clean with evidence, `pass`, 4 requests |

Request counts are lab hits for the server-side lane, verifier replay
included. Each positive is 4 screen requests, 2 escalation requests and 2
verifier requests.

The other two classes on each positive input close clean. The negatives over
9 requests are the screen plus one full-recipe pass for the rank-0 class:
`addr` has an IP-shaped value and `doc` has a file name.

For comparison, running every recipe for all three classes on each input,
with no screen and no verification, costs 12 requests per positive and 15 per
negative. Across the six cases that is 81 requests, against 46 with the screen
(verification included). `test_lab_request_counts_screen_versus_full_recipes`
asserts that the screen costs less.

## Name-dependent class choices found (file:line)

Fixed, with tests:

1. `backend/app/services/agent/vulnerability_catalog.py` (`parameter_test_classes`,
   formerly lines 23-50): command injection, traversal, SSTI and SSRF were
   gated on name regexes. These are now baseline plus evidence.
2. `backend/app/services/agent/coverage_cells.py:710` (`seed_parameter_coverage_cells`):
   every command-injection, SSRF and authz cell was forced to rank 0, whatever
   the evidence. It now uses `class_rank`.
3. `backend/app/services/agent/intruder_automation.py:30` (`_candidate_value`):
   a field whose name matched none of the regexes (for example `link`, `addr`,
   `doc` or `value`) got no mutation at all. It now falls back to the value
   shape:
   - a URL or host gets the SSRF/redirect canary;
   - an id gets the adjacent-object check;
   - anything else gets the parser canary.
4. `backend/app/services/agent/parameter_inventory.py:20,102` (`_PROTECTED` /
   `_testable`): any name that *contained* `token`, `session`, `secret` or
   `nonce` was excluded from every injection class, for example
   `session_title`, `secretary` and `tokenizer`. Exact credential and
   anti-forgery names stay protected. The other protected-looking names are
   testable when their observed value is ordinary data.
5. `backend/app/services/agent/capability_map.py:93,244,414` and
   `backend/app/services/deep_crawl_service.py:2366`: upload forms were found
   only by field names (`file|upload|attachment|avatar|image|document`). The
   crawl now records `enctype` and `file_inputs`, and `_form_has_upload` checks
   the control type first. The inventory marks those fields
   `value_type=file`, so `file_upload` cells are opened for a file control
   with any name.

Listed, not changed (hints or prompts that do not stop cells being created,
or that need more design):

6. `backend/app/services/agent/vulnerability_catalog.py:329,343`: endpoint
   `race_condition` and `business_logic` cells come only from workflow route
   words (`cart|checkout|order|...`). A purchase flow under a generic route
   gets neither. Fixing this needs body-field evidence (price and quantity
   fields), not more words.
7. `backend/app/services/agent/vulnerability_catalog.py:337-341`: the `oauth`,
   `saml_sso` and `llm_ai` endpoint classes come from route words only.
8. `backend/app/services/agent/capability_map.py:553`: the SSRF attack vector
   (a planner hint) needs `webhook|callback|proxy|import|datasource|requesturl`
   in a path. SSRF cells no longer depend on it.
9. `backend/app/services/agent/capability_map.py:544`: the XSS attack vector
   needs `q|query|search` names. XSS cells are baseline, so this is a hint
   only.
10. `backend/app/services/agent/fireteam_service.py:605`: the injection
    specialist prompt tells it to treat `url/uri/request/datasource/execute/query`
    fields as SSRF. This is model guidance, not a gate.
11. `backend/app/services/agent/android_depth.py:48`: `_SSRF_NAME` picks
    Android SSRF candidates by name. This is a separate Android lane.
12. `backend/app/services/agent/parameter_inventory.py:21-22` (`_XSS_HINT` and
    `_SQL_HINT`): these order SQLi and XSS work only. They are unchanged.

## Deliberately left out

- **Cookie, header and path-segment inputs** do not get command-injection,
  traversal or SSTI cells, because the probes cannot place values there.
- **Blind command injection** is not covered: there is no time-based or
  out-of-band recipe in the screen. The screen records timing differentials
  only. OOB stays with `run_oob_callback_workflow` in the specialist.
- **Windows traversal** is not screened directly: the screen asks only for
  `/etc/passwd`. `win.ini` is reached through escalation when the response
  differs, or at rank 0.
- **NoSQL and SSRF** have no deterministic screen. Their cells are ranked by
  evidence and left to the existing lanes.
- **`docs/PROWL_ARTEX_PARITY.md`** is left to the coordinator.
