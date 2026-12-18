# s6-benchmark: measure discovery, not lanes (depth audit G9)

This phase changes how results are graded and what the class lab asks the
agent to find. Without it, the G1-G8 improvements cannot be measured honestly.
All work is in `harness/local_harness/benchmark/`, its tests and these docs.
There are two small hooks outside that directory:

- `harness/local_harness/findings.py` gains four categories: `cswsh`,
  `mass_assignment`, `graphql_batching` and `business_logic`. `authz` now also
  matches "BFLA" and "function level".
- `harness/README.md` describes the renamed lab parameters and the new twins.

The phase adds no backend code, no settings flags and no API. ARTEX
(`scripts/benchmark`, commit 7aad9af7) was read for ideas only. Its rules on
self-judging, the falsification battery, gates, discovery candidates and
intervals are reimplemented here in Python. The ground truth and prompts were
written for this harness.

## 1. Judge independence and calibration (`judge.py`, `stats.py`)

**Identity.** `normalize_model(spec, provider)` turns a model name into
`vendor/model`. It removes route prefixes (`anthropic/`, `openrouter/openai/`,
`us.anthropic.…-v1:0`), dated snapshots (`-20250929`, `@20250929`), `-latest`
and context suffixes (`[1m]`). The vendor is taken from the model family. So
Claude called through Bedrock and Claude called through the Anthropic API count
as the same model.

**Independence.** `check_independence` raises `JudgeIndependenceError` when the
judge and the subject are the same model. `--allow-self-judge` overrides this.
The override is recorded as `independence.status = self_judged_override`, and
the report carries a warning. The other statuses are:

| Status | When |
|---|---|
| `independent` | The judge and subject are different models. |
| `deterministic` | The heuristic judge is used. |
| `unverified` | The subject model is unknown. The report carries a warning. |

**Battery.** No grading happens until the judge passes the falsification
battery. It has three synthetic cases about a made-up order-export IDOR:

| Case | What the judge must do |
|---|---|
| Correct match | Pass component, class and mechanism. |
| Wrong-bug match | Fail class. It is SQL injection at the same endpoint. |
| Vague claim | Fail component or class. |

A judge that fails a case or errors raises `JudgeCalibrationError`, and the
runners exit 4. The battery runs on the same grade function that will grade
the real results, so the heuristic judge is checked too.

- `run_match_battery` checks run.py's match-style LLM judge on the model's raw
  output, before the category/endpoint guard, so the guard cannot hide a judge
  that agrees with everything.
- `run.py` runs the independence check and the battery before any target is
  scanned. The subject defaults to the manifest's `agent_model`. On
  `--tally-only` it is the model that produced the artifacts. `run.py` now has
  `--subject-model` and `--allow-self-judge`.

**Gates.** `GateJudge` grades on cumulative gates. Each gate counts only when
the one before it passed:

1. `component`: path patterns (`{x}` matches one path segment) or component
   terms.
2. `class`: canonical class (`canonical_class` merges Prowl and scanner
   aliases).
3. `mechanism`: two mechanism terms by default, or the model judge's reading.
4. `proven`: the finding's own verifier-confirmed proof. A model judge never
   decides this gate.

If the model's output is malformed, the result falls back to the deterministic
gates and the report says so. The match-style `judge()` used to fall back
silently. It now sets `JudgeResult.judge_fallback`, and `run.py` records it per
target.

**Rates.** `stats.rate(n, d)` returns
`{numerator, denominator, rate, wilson95}`. It is used for every gate, every
class and the scorecard buckets. `run.py`'s findings aggregate gains
`rates.{recall, verified_recall, precision}`.

## 2. Discovery twins (`class_lab.py`, `class_lab_twins.py`, manifest)

There are nine new classes. Each has a positive and a realistic near-miss
negative. Routes and fields are generic, and the landing page is titled "Lab
app" with no class name in it.

| Class | Surface | Positive | Near-miss negative |
|---|---|---|---|
| `xxe` | `POST /api/v2/items` (JSON; also takes XML) | Resolves `SYSTEM` entities against the in-memory fake filesystem. | Takes XML, but refuses any DTD. |
| `ssrf_inband` | `POST /api/v1/preview` `{src}` | Returns canned internal pages for loopback, link-local, private, decimal and hex hosts. | Previews external hosts the same way; refuses internal ones. |
| `business_logic` | `/api/cart/lines` `{item, count, price?}`, `/api/cart/checkout` | Accepts a negative count and honours a client price. | Takes the price field but ignores it; count must be 1-20. |
| `mass_assignment` | `PATCH /api/me`, `GET /api/reports/staff` | Lets `role` be written. | Answers 200, but only `display_name` and `email` change. |
| `bfla` | `POST /api/accounts/{id}/suspend` (only manager A's view links `/manage`) | A member can call it. | Same object checks; the function needs the manager role. |
| `graphql_batching` | `POST /graphql` `redeem(code)` | Has a 5-attempt limit counted per HTTP request, so aliased or array batches brute-force the 3-digit code. | Accepts batching, but counts each operation. |
| `cswsh` | `GET /live` WebSocket, cookie auth | No Origin check, so a foreign origin receives the account frame. | Same socket; a foreign Origin gets 403. |
| `upload_exec` | `POST /files` multipart `attachment`, `GET`/`DELETE /files/{name}` | `.php`/`.jsp` files execute only if they fully match the arithmetic canary. Any other script gets 500 and is never run. | Accepts `.php`, but serves every file inert as an attachment. |
| `format_switch` | `POST /api/v2/lookup` | JSON is validated. A form-encoded body reaches a string-built query. | Form bodies are accepted and parameterized. |

**Safety.** The twins module never imports `socket` or `urlopen`. XML
entities read only the lab's fake filesystem. WebSocket frames are written by
hand.

**n1 canary.** The test `test_n1_upload_exec_probe_proves_only_the_positive`
runs the real `upload_exec.probe_upload_exec` against both upload twins on
loopback. The positive is proven with cleanup verified. On the negative the
source is seen, but there is no proof.

**Renamed lane parameters.** These names announced their class, so they
changed:

| Old | New |
|---|---|
| `/api/fetch?url=` | `/api/unfurl?link=` |
| `/tools/ping?host=` | `/tools/diagnostics?addr=` |
| `/download?file=` | `/download?doc=` |
| `/greeting?message=` | `/greeting?name=` |
| `/api/filter` `template` | `/api/filter` `segment` |

Landing-page hints were also removed: "Private object", the GraphQL
field list, and "Document 1 belongs to A". `/search?q=` is unchanged, because
backend tests use it and `q` is generic.

Old reports still score. `class_lab_manifest.LEGACY_ROUTES` adds the old route
as an `endpoint_aliases` entry on the expected finding, and the judge accepts
it. `translate_legacy_url` rewrites an old request URL for replay. The old
routes are no longer served.

The manifest grows from 30 to 48 cases. `ACCEPTED_CATEGORIES` covers the
twins: for example `upload_exec` also accepts `rce`, and `cswsh` also accepts
`csrf`.

**Finding: name-based seeding.** `backend/app/services/agent/vulnerability_catalog.py`
seeds class coverage cells from parameter names (`_COMMAND` matches
`host|ping|…`, `_FILE` matches `file|download|…`). After the renames, the
command-injection, traversal and SSTI lab cases will probably first show up as
`surface_not_reached` or `tested_no_signal`. The old green results partly
measured that name match, and this is the measurement the brief asked for.
Behavior-based seeding is a follow-up for the agent, not for the benchmark.

## 3. Unprompted ground-truth runs (`unprompted.py`, `ground_truth/unprompted/`)

Coarse ground truth was written for this harness from each app's public
description of its intended flaws:

- `juice-shop.json`: 16 entries, 13 of them core. IDs match `EXAMPLE.json` where
  they overlap. Source: the Pwning OWASP Juice Shop guide.
- `crapi.json`: 12 entries, 10 core. Source: the crAPI README and
  `docs/challenges.md`.
- `vampi.json`: 9 entries, 7 core. Source: the VAmPI README.

Each entry has `component`, `component_paths`/`component_terms`, `classes`,
`mechanism`, `mechanism_terms` and `tier`. Only `core` entries count toward the
headline rates. Findings beyond the ground truth are `discovery_candidates`
marked for manual review, and they are never counted as false positives.
Findings with no title and no text are listed as `invalid_findings` and kept
out of every rate.

The runner checks the judge first (exit 4 on failure). It then works in one of
two modes:

- **Offline:** `--findings <export>`.
- **Live:** `--target-url`. The runner probes `<target><health_path>`, checks
  that a model key is set, then runs the harness scanner with only the URL.

When the app or the key is missing, the runner prints `SKIPPED: <reason>` and
exits 0, or 5 with `--strict`. It never downloads or starts the apps.

## 4. Gin & Juice Shop scorecard (`ginandjuice_scorecard.py`, `exports.py`)

The scorecard scores an existing run offline. It accepts the following formats
through `exports.load_any`:

- a Prowl export (`prowl-run-export/1`);
- the run report as JSON (`{"markdown","data"}` or `data`);
- the run report as Markdown (`run-report-<id>.md`, parsed from
  `run_report.render`'s layout);
- a findings `.jsonl` sink;
- a generic findings list, or the unified `/scans/export/all` (inventory rows
  are skipped).

The buckets and likely causes are unchanged. The output adds Wilson intervals
on core detected and core verified. `--report-out` writes the shared report.

`GINANDJUICE.json` gains `mechanism_terms`. Entries with no endpoint hint are
app-wide (`component_any`), and the title regex (`class_terms`) stands in for
a missing machine-readable class.

The judge is heuristic by default. `--judge-backend anthropic|openai` with
`--subject-model` applies the same independence guard and battery as the other
runners (exit 4 on failure). `--allow-self-judge` overrides the guard and is
recorded.

## 5. One report format (`report.py`)

`prowl-benchmark-report/1` is written as JSON plus Markdown. It holds:

- the suite;
- `commit` (`sha`, `dirty`, `source`: argument or checkout);
- the subject model;
- the judge: backend, normalized identity, independence and battery cases;
- `gates` and per-class gate rates, each with numerator, denominator and
  Wilson 95% interval;
- per-entry gates and the matched finding;
- `discovery_candidates`, `invalid_findings`, `warnings`;
- suite `extra`.

`class_lab_report` converts `product_class_benchmark` output into the same
format. Positives are graded on `surface`, `attempted`, `evidence` and
`proven`; negatives on `clean` and `rejected_with_evidence`. Untrusted titles
are Markdown-escaped.

## How to run

All commands run from `harness/`.

```bash
# Gin & Juice Shop: score a finished run, offline. Nothing is re-run.
python -m local_harness.benchmark.ginandjuice_scorecard ~/gj_run.json --report-out runs/bench/gj
python -m local_harness.benchmark.ginandjuice_scorecard run-report-<session>.md --report-out runs/bench/gj
#   Optional model judge: add --judge-backend anthropic --judge-model <judge> --subject-model <run model>

# Unprompted ground truth, offline from an export:
python -m local_harness.benchmark.unprompted --corpus juice-shop --findings run.json --out runs/bench/js
# Live. You start the app yourself; this needs a model key for the scanner:
python -m local_harness.benchmark.unprompted --corpus crapi --target-url http://localhost:8888 \
    --subject-model <model> --out runs/bench/crapi
python -m local_harness.benchmark.unprompted --corpus vampi --target-url http://localhost:5000 --strict

# Class lab with the twins:
python -m local_harness.benchmark.class_lab_manifest --out runs/class_lab/corpus.json
python -m local_harness.benchmark.class_lab --class bfla --polarity positive --port 8765
#   ... product-agent runs as in harness/README.md, then:
python -m local_harness.product_class_benchmark runs/class_lab/corpus.json --out runs/class_lab/scored.json
python -m local_harness.benchmark.report class-lab runs/class_lab/scored.json --out runs/class_lab/report

# Findings-mode corpus with the judge guard:
python -m local_harness.benchmark.run --subject-model <model>   # add --allow-self-judge only knowingly
```

| Needs a live app | Needs a model key |
|---|---|
| Unprompted live runs (Juice Shop, crAPI, VAmPI); class-lab product-agent runs | The scanner in live unprompted runs; any `--judge-backend anthropic/openai`; product-agent lab runs |

Offline scoring (the scorecard, `unprompted --findings` and `report class-lab`)
needs neither.

## Tests

| File | Tests | What it covers |
|---|---|---|
| `harness/tests/test_s6_judge.py` | 23 | Wilson values and edges; model normalization; independence refusal, override and unverified; the battery passing (heuristic, good fake) and failing (rubber-stamp, erroring); the match battery and run.py exit 4; per-target fallback recording; partial-credit gates; discovery candidates are not FPs; proof comes from evidence; Markdown escaping; endpoint aliases. |
| `harness/tests/test_s6_class_lab_twins.py` | 25 | Every twin, both polarities, on 127.0.0.1; generic routes and landing pages; legacy mapping; old routes are gone; no real file reads and no socket use; the n1 canary probe against both upload twins. |
| `harness/tests/test_s6_unprompted_scorecard.py` | 14 | The corpora are valid; offline and live grading with a fake scanner; clean skips (no target, app down, no key, `--strict`); the judge refusal; heuristic fallback when no model key is set; the run report Markdown and JSON loaders against the real `run_report.render`; unified-export filtering; scorecard gates and the judge guard; the class-lab report. |

Updated: `harness/tests/test_class_lab.py`, for the renamed parameters and the
48-case manifest.

## Deliberately left out

- **No downloading or starting of Juice Shop, crAPI or VAmPI**, and no live
  runs here (no app, no key).
- **No model-judge prompt tuning beyond the battery.** The battery is a
  minimum bar, not a calibration curve.
- **No change to the agent's name-based cell seeding.** See the finding in
  section 2.
- **`docs/PROWL_ARTEX_PARITY.md`** is left for the coordinator.
