"""
Benchmark driver: (optional Setup) → Scan → Judge → Tally Metrics.

    python -m local_harness.benchmark.run                    # full run over the corpus
    python -m local_harness.benchmark.run --repos juice-shop # a subset
    python -m local_harness.benchmark.run --tally-only       # re-judge saved artifacts
    python -m local_harness.benchmark.run --setup            # docker up/down each target
    python -m local_harness.benchmark.run \
        --ground-truth ground_truth/XBEN.json --setup \
        --min-success-rate 0.8                               # CI gate on XBEN flag capture

Two scoring modes, auto-detected per target from the ground truth:

* **findings mode** — target has ``expected_findings``. The judge maps produced
  findings to expected defects → precision / recall / F1.
* **flag mode** — target has ``flag`` or ``flag_regex`` (CTF / XBEN style).
  The challenge is *solved* iff the flag appears in the findings → success rate.

Exit codes (for CI): 0 = ok; 2 = below a --min-* threshold; 3 = a scan errored
and --fail-on-scan-error was set.

Only scan targets you are authorized to test.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from ..config import HarnessConfig, default_config
from ..cost import cost_metrics, load_trace_summary
from ..manifest import build_manifest
from ..sarif import findings_to_sarif
from ..findings import FindingsArtifactError, load_findings
from ..llm import build_llm_call
from ..runner import run_scan, slugify
from .judge import (FlagResult, JudgeCalibrationError, JudgeIndependenceError, JudgeResult,
                    judge, judge_flag_capture, prepare_match_judge)
from .stats import rate
from . import juice_shop
from .targets import TargetManager

DEFAULT_GROUND_TRUTH = Path(__file__).resolve().parent / "ground_truth" / "EXAMPLE.json"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def target_mode(spec: dict) -> str:
    """Auto-detect the scoring mode for a ground-truth target."""
    if spec.get("flag") or spec.get("flag_regex"):
        return "flag"
    return "findings"


def _answer_key_snapshot(name: str, spec: dict, target_url: Optional[str],
                         out_dir: Path, phase: str) -> None:
    """Save the target's own challenge state (e.g. Juice Shop /api/Challenges)."""
    key = spec.get("answer_key") or {}
    if key.get("type") != "juice_shop":
        return
    url = key.get("url") or target_url
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    record = {"phase": phase, "taken_at": _now(), "url": url}
    try:
        record["challenges"] = juice_shop.fetch_challenges(url)
    except Exception as exc:  # noqa: BLE001 - scoring must never break the scan
        record["error"] = f"{type(exc).__name__}: {exc}"
        print(f"[{name}] answer key ({phase}) unavailable: {record['error']}")
    (out_dir / f"answer_key_{phase}.json").write_text(
        json.dumps(record, indent=2, default=str), encoding="utf-8",
    )


def _answer_key_score(name: str, spec: dict, findings: List[dict],
                      *dirs: Path) -> Optional[dict]:
    """Score findings against saved before/after answer-key snapshots."""
    key = spec.get("answer_key") or {}
    if key.get("type") != "juice_shop":
        return None

    def _load(phase: str) -> Optional[dict]:
        for d in dirs:
            p = Path(d) / f"answer_key_{phase}.json"
            if p.exists():
                try:
                    return json.loads(p.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    return None
        return None

    before, after = _load("before"), _load("after")
    if not after or "challenges" not in after:
        print(f"[{name}] answer key: no post-run snapshot, skipping")
        return {"error": "no post-run answer-key snapshot"}
    result = juice_shop.score(
        (before or {}).get("challenges") or [],
        after["challenges"],
        findings,
        run_started_at=(before or {}).get("taken_at"),
        exclude_tags=key.get("exclude_tags") or juice_shop.DEFAULT_EXCLUDE_TAGS,
    ).to_dict()
    print(
        f"[{name}] answer key: {result['solved_by_run']}/{result['in_scope_challenges']} "
        f"in-scope solved ({result['solved_by_run']}/{result['total_challenges']} total); "
        f"findings {result['findings']}; reporting faults={result['reporting_faults']}"
    )
    for w in result["warnings"]:
        print(f"[{name}]   warn: {w}")
    out = Path(dirs[-1]) / "answer_key_score.json"
    out.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    return result


def load_ground_truth(path: Path) -> Dict[str, dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {k: v for k, v in data.items() if not k.startswith("_")}


def _aggregate_findings_metrics(results: Dict[str, JudgeResult]) -> Dict[str, float]:
    tp = sum(r.true_positive_count for r in results.values())
    fp = sum(r.false_positive_count for r in results.values())
    fn = sum(r.false_negative_count for r in results.values())
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "verified_true_positives": sum(r.verified_true_positive_count for r in results.values()),
        "verified_false_positives": sum(r.verified_false_positive_count for r in results.values()),
        "verified_false_negatives": sum(r.verified_false_negative_count for r in results.values()),
        "verified_recall": round(sum(r.verified_true_positive_count for r in results.values()) / max(1, tp + fn), 4),
        "verified_precision": round(sum(r.verified_true_positive_count for r in results.values()) /
            max(1, sum(r.verified_true_positive_count + r.verified_false_positive_count for r in results.values())), 4),
        # The same numbers with their denominators and Wilson 95% intervals.
        "rates": {
            "recall": rate(tp, tp + fn),
            "verified_recall": rate(sum(r.verified_true_positive_count for r in results.values()), tp + fn),
            "precision": rate(tp, tp + fp),
        },
    }


def cmd_run(config: HarnessConfig, args: argparse.Namespace) -> int:
    corpus = load_ground_truth(args.ground_truth)
    if args.repos:
        repos = [r.strip() for r in args.repos.split(",")]
        corpus = {k: v for k, v in corpus.items() if k in repos}
        if not corpus:
            print(f"No matching targets in corpus for: {repos}")
            return 1

    out_root = config.benchmark_dir / "targets"
    out_root.mkdir(parents=True, exist_ok=True)
    jr_dir = config.benchmark_dir / "judge_results"
    jr_dir.mkdir(parents=True, exist_ok=True)

    current_manifest = build_manifest(config, ground_truth_path=args.ground_truth)
    manifest_path = config.benchmark_dir / "manifest.json"
    tally_manifest = None
    if args.tally_only:
        tally_manifest = current_manifest
        try:
            artifact_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            artifact_manifest = {
                "provenance_error": "original scan manifest is missing or invalid",
                "ground_truth": current_manifest.get("ground_truth"),
            }
        expected_gt = (current_manifest.get("ground_truth") or {}).get("sha256")
        artifact_gt = (artifact_manifest.get("ground_truth") or {}).get("sha256")
        manifest_error = None
        if not artifact_gt:
            manifest_error = "provenance: artifact manifest has no ground-truth hash"
        elif artifact_gt != expected_gt:
            manifest_error = "provenance: artifact ground truth does not match this tally"
    else:
        artifact_manifest = current_manifest
        manifest_error = None
        # Write provenance before scanning so a crashed/interrupted suite still
        # identifies the code, model, image, and ground truth that produced it.
        manifest_path.write_text(
            json.dumps(artifact_manifest, indent=2, default=str), encoding="utf-8"
        )

    llm_call = build_llm_call(config)
    effective_backend = config.judge_backend if llm_call else "heuristic"
    if config.judge_backend in ("anthropic", "openai") and llm_call is None:
        print(
            f"[warn] judge backend '{config.judge_backend}' unavailable "
            "(missing API key or SDK) — falling back to heuristic judge."
        )

    # s6: a model judge must not be the model under test, and must pass the
    # falsification battery before any target is scanned or graded.
    judge_guard: Dict[str, object] = {"backend": effective_backend,
                                      "independence": {"status": "deterministic"}}
    if llm_call is not None and effective_backend in ("anthropic", "openai"):
        # The subject is the model that produced the artifacts (the original
        # manifest on --tally-only), not whatever AEGIS_MODEL says now.
        produced_by = str(artifact_manifest.get("agent_model") or "")
        subject = getattr(args, "subject_model", "") or (produced_by if produced_by != "unknown" else "")
        try:
            judge_guard = {"backend": effective_backend, **prepare_match_judge(
                llm_call, judge_model=config.judge_model, judge_provider=effective_backend,
                subject_model=subject or "",
                allow_self_judge=bool(getattr(args, "allow_self_judge", False)))}
        except (JudgeIndependenceError, JudgeCalibrationError) as exc:
            print(f"[judge] refusing to grade: {exc}")
            return 4
        independence = judge_guard.get("independence") or {}
        if isinstance(independence, dict) and independence.get("warning"):
            print(f"[warn] {independence['warning']}")

    tm = TargetManager() if args.setup else None

    findings_results: Dict[str, JudgeResult] = {}
    flag_results: Dict[str, FlagResult] = {}
    scan_errors: List[str] = []
    report_targets: Dict[str, dict] = {}
    report_detail: Dict[str, dict] = {}
    answer_keys: Dict[str, dict] = {}       # target's own scoreboard, e.g. Juice Shop
    all_findings: List[dict] = []          # unified SARIF corpus

    for name, spec in corpus.items():
        mode = target_mode(spec)
        findings_path = out_root / name / "findings.jsonl"
        target_url = spec.get("target")

        trace_dir = findings_path.parent
        scan_cost_summary = None
        findings = []
        target_error = None
        if args.tally_only:
            try:
                findings = load_findings(findings_path, strict=True)
            except FindingsArtifactError as exc:
                target_error = f"artifact: {exc}"
                scan_errors.append(name)
                print(f"[{name}] ARTIFACT ERROR: {exc}")
            print(
                f"[{name}] tally-only ({mode}): {len(findings)} findings from prior run"
            )
            scan_cost_summary = load_trace_summary(trace_dir)
            if scan_cost_summary is None and target_url:
                scan_cost_summary = load_trace_summary(out_root / slugify(target_url))
            scan_result_path = trace_dir / "scan_result.json"
            try:
                prior_scan = json.loads(scan_result_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                prior_scan = None
            if prior_scan is None:
                target_error = target_error or "provenance: scan_result.json is missing"
                scan_errors.append(name)
            elif prior_scan.get("status") != "done":
                target_error = target_error or (
                    prior_scan.get("error") or f"prior scan status: {prior_scan.get('status')}"
                )
                scan_errors.append(name)
            if manifest_error:
                target_error = target_error or manifest_error
                scan_errors.append(name)
        else:
            setup_succeeded = False
            if tm is not None and (spec.get("setup") or {}):
                print(f"[{name}] setup …")
                setup = tm.setup(spec)
                if not setup.ok:
                    print(f"[{name}] SETUP FAILED: {setup.detail}")
                    scan_errors.append(name)
                    target_error = f"setup: {setup.detail}"
                else:
                    setup_succeeded = True
                    target_url = setup.target_url

            if target_error is None:
                try:
                    _answer_key_snapshot(name, spec, target_url, findings_path.parent, "before")
                    print(f"[{name}] scanning {target_url} ({mode} mode) …")
                    result = run_scan(
                        target_url,
                        config,
                        out_root,
                        scope=spec.get("scope"),
                        artifact_name=name,
                    )
                    findings = result.findings
                    trace_dir = result.out_dir
                    scan_cost_summary = result.trace_summary
                    print(
                        f"[{name}] scan {result.status}: {result.finding_count} findings "
                        f"in {result.duration_sec:.0f}s"
                    )
                    if result.status != "done":
                        target_error = result.error or f"scan status: {result.status}"
                        scan_errors.append(name)
                        # Keep partial artifacts for diagnostic scoring. The
                        # completion gate still fails the run, but a late
                        # report/orchestration crash must not be presented as
                        # a vulnerability-detection miss.
                    # Read the answer key before teardown stops the target.
                    _answer_key_snapshot(name, spec, target_url, trace_dir, "after")
                finally:
                    if setup_succeeded:
                        tm.teardown(spec)

        answer_key = _answer_key_score(name, spec, findings, findings_path.parent, trace_dir)
        if answer_key is not None:
            answer_keys[name] = answer_key

        if mode == "flag":
            fr = judge_flag_capture(
                findings, flag=spec.get("flag"), flag_regex=spec.get("flag_regex")
            )
            flag_results[name] = fr
            status = "SOLVED" if fr.solved else "unsolved"
            print(f"[{name}] {status}")
            report_targets[name] = {"mode": "flag", "solved": fr.solved}
            report_detail[name] = {"solved": fr.solved, "matched_text": fr.matched_text}
            (jr_dir / f"{name}.json").write_text(
                json.dumps(
                    {"target": spec.get("target"), "mode": "flag", "solved": fr.solved,
                     "matched_text": fr.matched_text},
                    indent=2, default=str,
                ),
                encoding="utf-8",
            )
        else:
            jr = judge(
                findings, spec.get("expected_findings", []),
                backend=effective_backend, llm_call=llm_call,
            )
            findings_results[name] = jr
            m = jr.metrics()
            print(
                f"[{name}] recall={m['recall']:.2f} precision={m['precision']:.2f} "
                f"f1={m['f1']:.2f}  (TP={m['true_positives']} "
                f"FN={m['false_negatives']} FP={m['false_positives']})"
            )
            print(
                f"        verified recall={m['verified_recall']:.2f} "
                f"precision={m['verified_precision']:.2f} "
                f"(TP={m['verified_true_positives']} "
                f"FN={m['verified_false_negatives']} "
                f"FP={m['verified_false_positives']})"
            )
            if jr.missed:
                print(f"        missed: {', '.join(jr.missed)}")
            report_targets[name] = {"mode": "findings", **m}
            if jr.judge_fallback:
                print(f"        [warn] {jr.judge_fallback}")
                report_targets[name]["judge_fallback"] = jr.judge_fallback
            report_detail[name] = {"detected": jr.detected, "missed": jr.missed}
            (jr_dir / f"{name}.json").write_text(
                json.dumps(
                    {"target": spec.get("target"), "mode": "findings", "metrics": m,
                     "detected": jr.detected, "missed": jr.missed,
                     "matches": jr.matches, "false_positives": jr.false_positives},
                    indent=2, default=str,
                ),
                encoding="utf-8",
            )

        if target_error:
            report_targets[name]["error"] = target_error

        tp = 0
        if name in findings_results:
            tp = findings_results[name].true_positive_count
        costs = cost_metrics(
            scan_cost_summary or load_trace_summary(trace_dir),
            finding_count=len(findings),
            true_positives=tp,
        )
        report_targets[name].update(costs)

        # Unified SARIF corpus + scope/guardrail-violation tally per target.
        all_findings.extend(f for f in (findings or []) if isinstance(f, dict))
        gb = int((scan_cost_summary or {}).get("guardrail_blocks") or 0)
        report_targets[name]["guardrail_blocks"] = gb
        if costs.get("cost_usd"):
            print(
                f"        cost=${costs['cost_usd']:.4f}"
                + (
                    f"  $/TP={costs['cost_per_true_positive']:.4f}"
                    if costs.get("cost_per_true_positive") is not None
                    else ""
                )
            )

    scan_errors = list(dict.fromkeys(scan_errors))
    aggregate: Dict[str, object] = {}
    error_count = len(set(scan_errors))
    selected_count = len(corpus)
    aggregate["completion"] = {
        "selected": selected_count,
        "completed": selected_count - error_count,
        "errors": error_count,
        "completion_rate": round(
            (selected_count - error_count) / selected_count, 4
        ) if selected_count else 0.0,
    }
    if findings_results:
        aggregate["findings"] = _aggregate_findings_metrics(findings_results)
    if flag_results:
        solved = sum(1 for r in flag_results.values() if r.solved)
        total = len(flag_results)
        aggregate["flag"] = {
            "solved": solved,
            "total": total,
            "success_rate": round(solved / total, 4) if total else 0.0,
        }

    cost_rows = [
        t for t in report_targets.values()
        if isinstance(t, dict) and t.get("cost_usd")
    ]
    if cost_rows:
        total_cost = sum(float(t.get("cost_usd") or 0) for t in cost_rows)
        tp_all = sum(int(t.get("true_positives") or 0) for t in report_targets.values() if isinstance(t, dict))
        aggregate["cost"] = {
            "cost_usd": round(total_cost, 6),
            "cost_per_true_positive": round(total_cost / tp_all, 6) if tp_all else None,
        }

    total_gb = sum(int(t.get("guardrail_blocks") or 0)
                   for t in report_targets.values() if isinstance(t, dict))
    aggregate["guardrail_blocks"] = total_gb

    manifest = artifact_manifest

    report = {
        "generated_at": _now(),
        "judge_backend": effective_backend,
        "judge": judge_guard,
        "manifest": manifest,
        "tally_manifest": tally_manifest,
        "targets": report_targets,
        "detail": report_detail,
        "answer_keys": answer_keys,
        "aggregate": aggregate,
        "scan_errors": scan_errors,
    }
    report_path = config.benchmark_dir / "benchmark_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")

    # Never overwrite the artifact-producing manifest during a tally-only run.
    if tally_manifest is not None:
        (config.benchmark_dir / "tally_manifest.json").write_text(
            json.dumps(tally_manifest, indent=2, default=str), encoding="utf-8"
        )
    sarif = findings_to_sarif(
        all_findings, version=(manifest.get("harness_git") or {}).get("sha") or "")
    (config.benchmark_dir / "benchmark.sarif").write_text(
        json.dumps(sarif, indent=2, default=str), encoding="utf-8")

    _print_summary(report, effective_backend)

    return _exit_code(report, args)


def _print_summary(report: dict, backend: str) -> None:
    agg = report["aggregate"]
    print("\n" + "=" * 60)
    print("  BENCHMARK SUMMARY")
    print(f"  judge backend: {backend}")
    print(f"  targets:       {len(report['targets'])}")
    completion = agg.get("completion", {})
    if completion:
        print(
            f"  completion:    {completion['completed']}/{completion['selected']} "
            f"({completion['completion_rate']:.2%})"
        )
    if "findings" in agg:
        f = agg["findings"]
        print(
            f"  verified:      recall={f['verified_recall']:.2f} "
            f"precision={f['verified_precision']:.2f} "
            f"(TP={f['verified_true_positives']} "
            f"FN={f['verified_false_negatives']} "
            f"FP={f['verified_false_positives']})"
        )
        print(
            f"  raw findings:  recall={f['recall']:.2f} "
            f"precision={f['precision']:.2f} f1={f['f1']:.2f} "
            f"(TP={f['true_positives']} FN={f['false_negatives']} FP={f['false_positives']})"
        )
    if "flag" in agg:
        fl = agg["flag"]
        print(
            f"  flag mode:     {fl['solved']}/{fl['total']} solved "
            f"(success rate {fl['success_rate']:.2%})"
        )
    if "cost" in agg:
        c = agg["cost"]
        extra = ""
        if c.get("cost_per_true_positive") is not None:
            extra = f"  $/TP={c['cost_per_true_positive']:.4f}"
        print(f"  llm cost:      ${c['cost_usd']:.4f}{extra}")
    print(f"  scope blocks:  {agg.get('guardrail_blocks', 0)}")
    print("  artifacts:     benchmark_report.json · manifest.json · benchmark.sarif")
    if report["scan_errors"]:
        print(f"  scan errors:   {len(report['scan_errors'])} ({', '.join(report['scan_errors'])})")
    print("=" * 60)


def _exit_code(report: dict, args: argparse.Namespace) -> int:
    agg = report["aggregate"]
    if args.fail_on_scan_error and report["scan_errors"]:
        print("\n[gate] scan errors present → exit 3")
        return 3
    threshold = getattr(args, "min_verified_recall", None)
    if threshold is not None:
        if "findings" not in agg:
            print("\n[gate] --min-verified-recall requested but findings metrics are absent → exit 2")
            return 2
        if agg["findings"]["verified_recall"] < threshold:
            print("\n[gate] verified recall below --min-verified-recall → exit 2")
            return 2
    if args.min_recall is not None:
        if "findings" not in agg:
            print("\n[gate] --min-recall requested but findings metrics are absent → exit 2")
            return 2
        recall = agg["findings"]["recall"]
        if recall < args.min_recall:
            print(f"\n[gate] recall {recall:.2f} < --min-recall {args.min_recall} → exit 2")
            return 2
    if args.min_success_rate is not None:
        if "flag" not in agg:
            print("\n[gate] --min-success-rate requested but flag metrics are absent → exit 2")
            return 2
        sr = agg["flag"]["success_rate"]
        if sr < args.min_success_rate:
            print(
                f"\n[gate] success rate {sr:.2f} < "
                f"--min-success-rate {args.min_success_rate} → exit 2"
            )
            return 2
    if args.max_cost_per_tp is not None:
        if "cost" not in agg:
            print("\n[gate] --max-cost-per-tp requested but cost metrics are absent → exit 2")
            return 2
        cpt = agg["cost"].get("cost_per_true_positive")
        if cpt is None:
            print("\n[gate] --max-cost-per-tp requested but no true-positive cost exists → exit 2")
            return 2
        if cpt > args.max_cost_per_tp:
            print(
                f"\n[gate] cost/TP {cpt:.4f} > "
                f"--max-cost-per-tp {args.max_cost_per_tp} → exit 2"
            )
            return 2
    if args.max_guardrail_blocks is not None:
        gb = int(agg.get("guardrail_blocks") or 0)
        if gb > args.max_guardrail_blocks:
            print(
                f"\n[gate] guardrail/scope-violation blocks {gb} > "
                f"--max-guardrail-blocks {args.max_guardrail_blocks} → exit 2"
            )
            return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="local_harness.benchmark.run",
        description="Benchmark the Aegis Vanguard scanner against a known-vulnerable corpus.",
    )
    parser.add_argument("--repos", help="Comma-separated subset of corpus targets")
    parser.add_argument(
        "--ground-truth", type=Path, default=DEFAULT_GROUND_TRUTH,
        help="Path to the ground-truth corpus JSON",
    )
    parser.add_argument(
        "--tally-only", action="store_true",
        help="Re-judge/re-tally from prior scan artifacts without rescanning",
    )
    parser.add_argument(
        "--setup", action="store_true",
        help="Stand each target up (docker) before scanning and tear it down after",
    )
    parser.add_argument("--min-verified-recall", type=float, default=None, help="CI gate on verified findings recall")
    parser.add_argument(
        "--min-recall", type=float, default=None,
        help="CI gate: exit 2 if findings-mode recall is below this (0-1)",
    )
    parser.add_argument(
        "--min-success-rate", type=float, default=None,
        help="CI gate: exit 2 if flag-mode success rate is below this (0-1)",
    )
    error_gate = parser.add_mutually_exclusive_group()
    error_gate.add_argument(
        "--fail-on-scan-error", dest="fail_on_scan_error", action="store_true",
        default=True,
        help="exit 3 if any target failed to scan/setup (default)",
    )
    error_gate.add_argument(
        "--allow-scan-errors", dest="fail_on_scan_error", action="store_false",
        help="exploratory mode: report scan/setup errors without failing the run",
    )
    parser.add_argument(
        "--max-cost-per-tp", type=float, default=None,
        help="CI gate: exit 2 if LLM cost per true-positive exceeds this USD amount",
    )
    parser.add_argument(
        "--subject-model", default="",
        help="model under test (default: the manifest's agent model); a model judge "
             "equal to it is refused")
    parser.add_argument(
        "--allow-self-judge", action="store_true",
        help="grade even when the judge model is the subject model (recorded in the report)")
    parser.add_argument(
        "--max-guardrail-blocks", type=int, default=None,
        help="CI gate: exit 2 if total guardrail/scope-violation blocks exceed this "
             "(use 0 to require zero scope violations)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    config = default_config()
    return cmd_run(config, args)


if __name__ == "__main__":
    sys.exit(main())
