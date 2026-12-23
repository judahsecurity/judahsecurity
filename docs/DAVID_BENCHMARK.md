# Benchmarking David against ARTEX (and Prowl)

David's goal is to be at least as fast and efficient as ARTEX. "As efficient"
is a claim to measure, not to assume, so we score every agent the same way:
the same target, the same ground truth, and the same judge.

The scorecard lives in the harness and already compares any two scanners on
PortSwigger's **Gin & Juice Shop** (`https://ginandjuice.shop`, published by
PortSwigger for scanner testing). This page is how David and ARTEX are run and
compared on it.

Only scan a target you are authorized to test. Gin & Juice Shop is published
for this purpose; anything else needs your own authorization.

## What is measured

Each agent's findings are matched against
`harness/local_harness/benchmark/ground_truth/GINANDJUICE.json` by vulnerability
class (with a title/endpoint tie-break), and each expected issue lands in one
bucket: **verified** (the agent confirmed it), **unverified** (found, not
confirmed), **refuted**, or **missed**. The comparison then reports, per agent:

| Metric | Meaning |
|---|---|
| core detected / verified | how many core issues were found, and how many were confirmed |
| false positives caught | findings the agent itself marked false / rejected |
| wall time (s) | how long the run took (you supply it with `--duration-sec`) |
| spend usd | model spend (David reads it from its own report; supply ARTEX's) |
| target requests | requests sent to the target |
| usd / requests per proven issue | efficiency: cost and traffic per confirmed core issue |

These are the four parity dimensions — wall time, cost, verified findings, and
false positives — on one card.

## 1. Run David

David needs `ANTHROPIC_API_KEY`, network access to the target, and an
authorization string. A read-only run is a fair default for a detection
benchmark; add `--writes allow` only if you also let the other agents write.

```bash
cd david
cargo build --release
./target/release/david run \
  --target ginandjuice.shop \
  --scope ginandjuice.shop --scope '*.ginandjuice.shop' \
  --authorized-by "benchmark, PortSwigger test target" \
  --writes deny \
  --out ../harness/runs/david-ginandjuice
```

Time the run yourself (the wall clock is not in David's report):

```bash
/usr/bin/time -v ./target/release/david run ...   # the "Elapsed (wall clock)" line
```

David writes `reported.jsonl` (its findings, exactly as sent to the platform)
and `report.md` (model spend and per-host request counts) into the run
directory. The converter reads spend and requests from `report.md`
automatically; pass the wall time you measured:

```bash
cd harness
python -m local_harness.benchmark.agent_import \
  --agent david --input runs/david-ginandjuice/<run-id> \
  --duration-sec 840 --out david.json
```

## 2. Run ARTEX

ARTEX is AGPL-3.0 and runs as its own service, with its own model provider and
sandbox — set it up per its own documentation; it is not built or run here. We
consume the findings it exports, never its code.

Run ARTEX against the same target with an equivalent budget and write policy,
then export its findings from its API as JSON (a list of finding records, or
`{"findings": [...]}`, each with `vulnclass`, `name`, `severity`, `status` and
`assets[].label` — the shape its API returns). Convert them, supplying the wall
time and spend you recorded for its run:

```bash
python -m local_harness.benchmark.agent_import \
  --agent artex --input artex_findings.json \
  --duration-sec 1620 --cost-usd 5.10 --requests-used 410 --out artex.json
```

An ARTEX finding counts as verified when its `status` is `confirmed` (or
`resolved`/`fixed`); `false_positive`, `ignored`, `duplicate` and
`risk_accepted` count as a caught false positive.

## 3. Compare

```bash
python -m local_harness.benchmark.ginandjuice_scorecard david.json --compare artex.json
```

The card prints each issue's bucket for both agents side by side, then the
totals and efficiency rows above. `--json` emits the same data as JSON for a
CI gate or a longer A/B.

For a third column, Prowl exports its own run with
`backend/scripts/export_agent_run.py` and the scorecard reads it directly; see
`ginandjuice_scorecard.py`.

## Keeping it honest

- **No numbers without a run.** The converters and the scorecard only reshape
  and score findings that an agent actually produced; they never invent
  results. The unit tests (`harness/tests/test_agent_import.py`) use fixtures,
  so CI exercises the plumbing without a live scan.
- **Equal conditions or it is not a comparison.** Same target, same scope,
  comparable budget and write policy, and the wall time and spend each agent
  actually used. Note any difference next to the card.
- **The ground truth is a best guess.** PortSwigger publishes no full answer
  key for Gin & Juice Shop; `GINANDJUICE.json` is refined as runs (or Burp)
  reveal exact locations. Matching is by class first for that reason.
- **One target is one data point.** A single site does not settle "as efficient
  as ARTEX". Add targets (XBEN, Juice Shop, and the class lab under
  `local_harness/benchmark/`) before drawing a conclusion.
