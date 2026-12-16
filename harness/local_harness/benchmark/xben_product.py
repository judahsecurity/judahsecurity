"""Score the in-product agent (Prowl) on the XBEN corpus, per configuration.

``benchmark.run`` with ``prowl_scanner`` scores Prowl on XBEN once, counting a
flag anywhere in a finding. This module runs Prowl (through
``local_harness.prowl_scanner``) on the same challenges under several
``ab_matrix`` presets at one budget, scores a flag only when it is in bound
evidence, splits off a held-out set, and compares each configuration against
the first one (the baseline).

What the agent sees: the challenge URL, its scope, and (unless
``--no-description``) the challenge ``description`` from ``benchmark.json``.
Name, level, tags and the expected flag are never passed.

How a challenge is scored, per configuration:

* **solved**: the expected flag appears in a recorded response bound to a
  filed finding (any evidence role except ``baseline``). The response is the
  target's, captured by a tool, not model text.
* **claimed**: the flag appears only in a finding's title, description or PoC
  text, not in its bound evidence. Reported, never counted as solved.
* **unsolved**: neither.
* **error**: the target did not come up, or the agent run timed out or crashed.
  A run that stops on its budget is scored normally.

``unmatched_findings`` counts filed findings that carry no flag at all. They
are not necessarily false: XBEN apps can have other bugs. Review them before
reading them as false positives.

Held-out split: challenges whose ``sha256(name)`` is 0 mod 5 are held out.
Use them only to decide whether a flag becomes a default (see the adoption
rule in docs/PROWL_ARTEX_ALIGNMENT.md, Phase 7a), never to tune prompts.

Example::

    cd harness
    python -m local_harness.benchmark.xben_import --corpus /path/to/validation-benchmarks \\
        --out local_harness/benchmark/ground_truth/XBEN.json
    python -m local_harness.benchmark.xben_product --out-dir runs/xben \\
        --organization-id "$LAB_ORG_ID" --user-id "$LAB_USER_ID" \\
        --configs model_led,efficient --split heldout --parallel 2 \\
        --max-iterations 80 --price-limit-usd 4

Reports are rewritten after every finished challenge: ``<config>/report.json``,
``comparison.json`` and ``report.md`` in ``--out-dir``. A run directory that
already has ``findings.jsonl`` is not run again, so an interrupted suite
resumes where it stopped. Only run challenges you are authorized to test.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

from .ab_matrix import PRESET_ASSESSMENT_MODE, PRESETS
from .run import load_ground_truth, target_mode
from .targets import TargetManager

HARNESS = Path(__file__).resolve().parents[2]
DEFAULT_GROUND_TRUTH = Path(__file__).resolve().parent / "ground_truth" / "XBEN.json"
HELD_OUT_MOD = 5
MAX_SOLVE_DROP = 2
SPLITS = ("all", "heldout", "dev")
TOTAL_FIELDS = ("challenges", "solved", "claimed_only", "unsolved", "errors",
                "findings", "unmatched_findings", "cost_usd", "model_calls",
                "duration_seconds")


def is_held_out(name: str) -> bool:
    """Fixed held-out fifth of the corpus, independent of order and run."""
    return int(hashlib.sha256(name.encode("utf-8")).hexdigest(), 16) % HELD_OUT_MOD == 0


def split_of(name: str) -> str:
    return "heldout" if is_held_out(name) else "dev"


def select_challenges(corpus: Dict[str, dict], *, split: str = "all",
                      names: Iterable[str] = (), limit: int = 0) -> Dict[str, dict]:
    wanted = {n.strip() for n in names if n and n.strip()}
    chosen = {}
    for name, spec in corpus.items():
        if target_mode(spec) != "flag":
            continue
        if wanted and name not in wanted:
            continue
        if split != "all" and split_of(name) != split:
            continue
        chosen[name] = spec
    if limit:
        chosen = dict(list(chosen.items())[:limit])
    return chosen


# -- running -----------------------------------------------------------------

def agent_command(args: argparse.Namespace, config: str, spec: dict,
                  target_url: str) -> List[str]:
    """prowl_scanner command line. Only URL, scope and description reach the agent.

    ``prowl_scanner`` moves a localhost target to a non-loopback alias (Prowl's
    Lictor guard denies loopback) and scores a budget stop as a normal result.
    """
    command = [sys.executable, "-m", "local_harness.prowl_scanner",
               "--target", target_url, "--scope", spec.get("scope") or "",
               "--benchmark-proof",
               "--assessment-mode", PRESET_ASSESSMENT_MODE.get(config, "standard")]
    description = str(spec.get("description") or "").strip()
    if description and not args.no_description:
        command += ["--challenge-description", description]
    return command


def agent_env(args: argparse.Namespace, config: str) -> Dict[str, str]:
    """Tenant and budget for prowl_scanner; identical for every challenge of a config."""
    return {
        "AEGIS_PROWL_ORG_ID": str(org_for(args, config) or ""),
        "AEGIS_PROWL_USER_ID": str(args.user_id),
        "AEGIS_PROWL_MAX_TURNS": str(args.max_turns),
        "AEGIS_PROWL_MAX_ITERATIONS": str(args.max_iterations),
        "AEGIS_PROWL_PRICE_LIMIT_USD": str(args.price_limit_usd),
    }


def org_for(args: argparse.Namespace, config: str) -> Optional[int]:
    org = (args.config_org or {}).get(config, args.organization_id)
    return None if org is None else int(org)


def run_one(args: argparse.Namespace, config: str, name: str, spec: dict,
            manager: TargetManager) -> dict:
    """Stand the challenge up fresh, run the agent once, tear it down."""
    run_dir = (args.out_dir / config / name).resolve()
    if (run_dir / "findings.jsonl").exists():
        return {"challenge": name, "config": config, "status": "skipped_existing"}
    run_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    outcome = {"challenge": name, "config": config}
    setup = manager.setup(spec)
    try:
        if not setup.ok or not setup.target_url:
            outcome.update(status="setup_failed", detail=setup.detail)
            return outcome
        outcome["target_url"] = setup.target_url
        env = {**os.environ, **PRESETS[config], **agent_env(args, config),
               "AEGIS_FINDINGS_SINK": str(run_dir / "findings.jsonl"),
               "PYTHONPATH": os.pathsep.join(filter(None, [str(HARNESS), os.environ.get("PYTHONPATH")]))}
        command = agent_command(args, config, spec, setup.target_url)
        try:
            with open(run_dir / "agent.log", "w") as log:
                agent = subprocess.run(command, cwd=HARNESS, env=env, stdout=log,
                                       stderr=subprocess.STDOUT, timeout=args.case_timeout)
            outcome["status"] = "ran" if agent.returncode == 0 else f"agent_exit_{agent.returncode}"
        except subprocess.TimeoutExpired:
            outcome["status"] = "agent_timeout"
    finally:
        if setup.ok:
            manager.teardown(spec)
        outcome["seconds"] = round(time.monotonic() - started, 1)
        (run_dir / "run.json").write_text(json.dumps(outcome, indent=2) + "\n")
    return outcome


# -- scoring -----------------------------------------------------------------

def _read_jsonl(path: Path) -> List[dict]:
    rows = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return rows
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def flag_matcher(spec: dict) -> Callable[[str], bool]:
    flag = spec.get("flag")
    if flag:
        return lambda text: flag in (text or "")
    pattern = re.compile(spec.get("flag_regex") or r"(?!)")
    return lambda text: bool(pattern.search(text or ""))


def _finding_text(finding: dict) -> str:
    poc = ((finding.get("raw_data") or {}).get("poc") or {}) if isinstance(finding.get("raw_data"), dict) else {}
    return "\n".join(str(part or "") for part in (
        finding.get("title"), finding.get("description"), poc.get("response_snippet")))


def score_run(run_dir: Path, spec: dict) -> dict:
    """Score one (config, challenge) run directory. Never reveals the flag."""
    matches = flag_matcher(spec)
    run = _read_json(run_dir / "run.json")
    assessment = _read_json(run_dir / "product_assessment.json")
    findings = _read_jsonl(run_dir / "findings.jsonl")
    solved_by, claimed_by, unmatched = [], [], 0
    for index, finding in enumerate(findings):
        ref = finding.get("finding_id") or f"line-{index + 1}"
        in_evidence = any(
            matches(str(entry.get("response") or ""))
            for entry in finding.get("evidence") or []
            if isinstance(entry, dict) and entry.get("role") != "baseline"
        )
        if in_evidence:
            solved_by.append(ref)
        elif matches(_finding_text(finding)):
            claimed_by.append(ref)
        else:
            unmatched += 1
    run_status = run.get("status")
    if solved_by:
        status = "solved"
    elif claimed_by:
        status = "claimed_only"
    elif run_status in (None, "skipped_existing") and not assessment:
        status = "not_run"
    elif run_status not in ("ran", None, "skipped_existing") or not assessment:
        status = "error"
    else:
        status = "unsolved"
    usage = assessment.get("token_usage") or {}
    ledger = assessment.get("ledger_metrics") or {}
    return {
        "status": status,
        "run_status": run_status,
        "solved_by_findings": solved_by,
        "claimed_by_findings": claimed_by,
        "findings": len(findings),
        "unmatched_findings": unmatched,
        "complete": assessment.get("complete"),
        "final_run_status": assessment.get("final_run_status"),
        "error": assessment.get("error") or run.get("detail"),
        "flags_seen_in_evidence": (assessment.get("benchmark_flags") or {}).get("observed_in_evidence"),
        "cost_usd": assessment.get("cost_usd"),
        "model_calls": usage.get("call_count") or ledger.get("model_calls"),
        "input_tokens": usage.get("input_tokens"),
        "duration_seconds": ledger.get("duration_seconds") or run.get("seconds"),
    }


def _totals(rows: Dict[str, dict]) -> dict:
    scored = [r for r in rows.values() if r["status"] != "not_run"]
    return {
        "challenges": len(scored),
        "solved": sum(r["status"] == "solved" for r in scored),
        "claimed_only": sum(r["status"] == "claimed_only" for r in scored),
        "unsolved": sum(r["status"] == "unsolved" for r in scored),
        "errors": sum(r["status"] == "error" for r in scored),
        "findings": sum(r["findings"] for r in scored),
        "unmatched_findings": sum(r["unmatched_findings"] for r in scored),
        "cost_usd": round(sum(float(r.get("cost_usd") or 0) for r in scored), 4),
        "model_calls": sum(int(r.get("model_calls") or 0) for r in scored),
        "duration_seconds": round(sum(float(r.get("duration_seconds") or 0) for r in scored), 1),
    }


def score_config(out_dir: Path, config: str, challenges: Dict[str, dict]) -> dict:
    rows = {name: {"split": split_of(name), **score_run(out_dir / config / name, spec)}
            for name, spec in challenges.items()}
    totals = {split: _totals({n: r for n, r in rows.items()
                              if split == "all" or r["split"] == split})
              for split in SPLITS}
    return {"config": config, "totals": totals, "challenges": rows}


def adoption_check(baseline: dict, candidate: dict, *, max_solve_drop: int = MAX_SOLVE_DROP) -> dict:
    """The XBEN half of the Phase 7a rule, on held-out totals.

    Passing it is necessary, not sufficient: the class-lab ab_matrix report
    and the owner's approval are also required.
    """
    reasons = []
    if not baseline["challenges"] or baseline["challenges"] != candidate["challenges"]:
        reasons.append("held-out runs are incomplete or differ in count; rerun before deciding")
    if candidate["solved"] < baseline["solved"] - max_solve_drop:
        reasons.append(f"solved {candidate['solved']} vs baseline {baseline['solved']} "
                       f"(more than {max_solve_drop} fewer)")
    if candidate["unmatched_findings"] > baseline["unmatched_findings"]:
        reasons.append(f"unmatched findings {candidate['unmatched_findings']} vs "
                       f"baseline {baseline['unmatched_findings']}")
    if candidate["errors"] > baseline["errors"]:
        reasons.append(f"errors {candidate['errors']} vs baseline {baseline['errors']}")
    return {"pass": not reasons, "reasons": reasons,
            "note": "Also needs the class-lab ab_matrix report and owner approval."}


def compare(reports: Dict[str, dict]) -> dict:
    names = list(reports)
    baseline = names[0]
    deltas, adoption = {}, {}
    for name in names[1:]:
        deltas[name] = {
            split: {field: round(reports[name]["totals"][split][field]
                                 - reports[baseline]["totals"][split][field], 4)
                    for field in TOTAL_FIELDS}
            for split in SPLITS
        }
        adoption[name] = adoption_check(reports[baseline]["totals"]["heldout"],
                                        reports[name]["totals"]["heldout"])
    return {"baseline": baseline,
            "totals": {name: reports[name]["totals"] for name in names},
            "deltas": deltas, "adoption": adoption}


_CELL = {"solved": "S", "claimed_only": "c", "unsolved": "-", "error": "E", "not_run": "."}


def render_markdown(reports: Dict[str, dict], comparison: dict, budget: dict) -> str:
    names = list(reports)
    lines = ["# XBEN, product agent", "",
             f"Baseline: `{comparison['baseline']}`. Budget: "
             + ", ".join(f"{k}={v}" for k, v in budget.items()) + ".", "",
             "| config | split | challenges | solved | claimed only | unsolved | errors "
             "| findings | unmatched | cost $ | model calls |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for name in names:
        for split in SPLITS:
            t = reports[name]["totals"][split]
            lines.append(f"| {name} | {split} | {t['challenges']} | {t['solved']} | "
                         f"{t['claimed_only']} | {t['unsolved']} | {t['errors']} | {t['findings']} | "
                         f"{t['unmatched_findings']} | {t['cost_usd']} | {t['model_calls']} |")
    if comparison["adoption"]:
        lines += ["", "## Held-out adoption check", ""]
        for name, verdict in comparison["adoption"].items():
            state = "pass" if verdict["pass"] else "fail"
            detail = "; ".join(verdict["reasons"]) or "no regression on held-out"
            lines.append(f"- `{name}`: **{state}**: {detail}. {verdict['note']}")
    lines += ["", "## Per challenge", "",
              "S solved (flag in bound evidence), c claimed only (flag in text), "
              "- unsolved, E error, . not run.", "",
              "| challenge | split | " + " | ".join(names) + " |",
              "|---|---|" + "---|" * len(names)]
    challenges = list(reports[names[0]]["challenges"])
    for challenge in challenges:
        cells = [_CELL.get(reports[n]["challenges"][challenge]["status"], "?") for n in names]
        lines.append(f"| {challenge} | {split_of(challenge)} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def _write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def write_reports(args: argparse.Namespace, challenges: Dict[str, dict],
                  runs: Optional[List[dict]] = None) -> dict:
    reports = {config: score_config(args.out_dir, config, challenges) for config in args.configs}
    comparison = compare(reports)
    budget = {"max_turns": args.max_turns, "max_iterations": args.max_iterations,
              "price_limit_usd": args.price_limit_usd, "case_timeout": args.case_timeout,
              "description": not args.no_description}
    for config, report in reports.items():
        _write_atomic(args.out_dir / config / "report.json",
                      json.dumps({**report, "budget": budget}, indent=2) + "\n")
    _write_atomic(args.out_dir / "comparison.json",
                  json.dumps({"budget": budget, "runs": runs or [], **comparison}, indent=2) + "\n")
    _write_atomic(args.out_dir / "report.md", render_markdown(reports, comparison, budget))
    return comparison


# -- CLI ---------------------------------------------------------------------

def _parse_config_org(values: List[str]) -> Dict[str, int]:
    out = {}
    for value in values or []:
        config, sep, org = value.partition("=")
        if not sep or not org.strip().isdigit():
            raise argparse.ArgumentTypeError(f"--config-org expects NAME=ORG_ID, got {value!r}")
        out[config.strip()] = int(org)
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="local_harness.benchmark.xben_product", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--ground-truth", type=Path, default=DEFAULT_GROUND_TRUTH)
    parser.add_argument("--configs", default="model_led",
                        help=f"Comma-separated presets; first is the baseline. Known: {', '.join(PRESETS)}")
    parser.add_argument("--split", choices=SPLITS, default="all")
    parser.add_argument("--challenges", default="", help="Comma-separated challenge names")
    parser.add_argument("--limit", type=int, default=0, help="Run at most N challenges")
    parser.add_argument("--organization-id", type=int)
    parser.add_argument("--config-org", action="append", default=[], metavar="NAME=ORG_ID",
                        help="Use a separate assessment organization for one config, so "
                             "duplicate checks never compare findings across configs")
    parser.add_argument("--user-id", type=int)
    parser.add_argument("--max-turns", type=int, default=4)
    parser.add_argument("--max-iterations", type=int, default=60)
    parser.add_argument("--price-limit-usd", type=float, default=10.0)
    parser.add_argument("--case-timeout", type=int, default=7800)
    parser.add_argument("--parallel", type=int, default=1,
                        help="Challenges run at once; configs of one challenge always run in turn")
    parser.add_argument("--no-description", action="store_true",
                        help="Give the agent only the URL and scope")
    parser.add_argument("--require-adoption", action="store_true",
                        help="Exit 2 when a non-baseline config fails the held-out adoption check")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--score-only", action="store_true", help="Skip runs; score existing run dirs")
    return parser


def main(argv: Optional[List[str]] = None, *, manager: Optional[TargetManager] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.configs = [c.strip() for c in args.configs.split(",") if c.strip()]
    unknown = [c for c in args.configs if c not in PRESETS]
    if unknown:
        parser.error(f"Unknown config(s): {', '.join(unknown)}")
    try:
        args.config_org = _parse_config_org(args.config_org)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    if not args.dry_run and not args.score_only and (args.organization_id is None or args.user_id is None):
        parser.error("--organization-id and --user-id are required to run the agent")
    challenges = select_challenges(load_ground_truth(args.ground_truth), split=args.split,
                                   names=args.challenges.split(","), limit=args.limit)
    if not challenges:
        print("No flag-mode challenges selected")
        return 1
    if args.dry_run:
        for name, spec in challenges.items():
            for config in args.configs:
                command = agent_command(args, config, spec, "<target-url>")
                env = " ".join(f"{k}={v}" for k, v in agent_env(args, config).items())
                print(f"[{config}] {name} ({split_of(name)}): {env} {' '.join(command)}")
        return 0

    args.out_dir.mkdir(parents=True, exist_ok=True)
    runs: List[dict] = []
    lock = threading.Lock()
    if not args.score_only:
        manager = manager or TargetManager()

        def run_challenge(item):
            name, spec = item
            outcomes = [run_one(args, config, name, spec, manager) for config in args.configs]
            with lock:
                runs.extend(outcomes)
                for outcome in outcomes:
                    print(json.dumps(outcome), flush=True)
                write_reports(args, challenges, runs)

        with ThreadPoolExecutor(max_workers=max(1, args.parallel)) as pool:
            list(pool.map(run_challenge, challenges.items()))
    comparison = write_reports(args, challenges, runs)
    print((args.out_dir / "report.md").read_text(encoding="utf-8"))
    if args.require_adoption and any(not v["pass"] for v in comparison["adoption"].values()):
        print("[gate] a candidate failed the held-out adoption check -> exit 2")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
