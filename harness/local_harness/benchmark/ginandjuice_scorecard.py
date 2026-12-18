"""Score a Prowl (or any scanner's) run against Gin & Juice Shop's expected issues.

Turns "it should find more" into a number. Each expected issue in
``ground_truth/GINANDJUICE.json`` lands in exactly one bucket:

- ``verified``    a matching candidate the independent verifier confirmed
- ``reproduced``  not confirmed, but replaying the hunter's own request showed the
                  same proof marker again (Prowl's replay_verify.py)
- ``unverified``  found (pending, inconclusive, or reported by a tool with no
                  verifier) but not confirmed
- ``refuted``     found, and every match was refuted by the verifier
- ``missed``      nothing matched

Matching is by vulnerability class first, then by a title regex; the endpoint
hint only breaks ties, because the ground truth's locations are best guesses.
Candidates that match nothing expected are listed too: a confirmed one is a
possible real issue the ground truth lacks, a refuted one is a false positive
the verifier caught.

For a Prowl export, each miss gets a likely cause from the run record (no
coverage for that class, browser/OAST/POST tooling never ran, budget end).

Inputs:
- Prowl: ``scripts/export_agent_run.py`` output (schema ``prowl-run-export/1``).
- Anything else (AntiFox, Burp, ZAP): a JSON list of findings, or
  ``{"findings": [...]}``, each with ``title`` and optionally ``severity``,
  ``url``/``target``/``endpoint``, ``vulnerability_class`` and ``verified``.

The same run also gets the shared benchmark report (``report.py``): cumulative
gates (component, class, mechanism, proven) with Wilson 95% intervals, the judge
identity and its falsification-battery result, and unmatched findings as
discovery candidates. The default judge is deterministic; ``--judge-backend``
selects a model judge, which must not be the run's model (``--subject-model``).

Usage::

    cd harness
    python -m local_harness.benchmark.ginandjuice_scorecard prowl_run.json
    python -m local_harness.benchmark.ginandjuice_scorecard prowl_run.json --compare antifox.json
    python -m local_harness.benchmark.ginandjuice_scorecard prowl_run.json --json
    python -m local_harness.benchmark.ginandjuice_scorecard run-report-<id>.md --report-out out/gj
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .exports import load_any
from .judge import GateJudge, JudgeCalibrationError, JudgeIndependenceError
from .report import build_report, commit_under_test, render_markdown, write_report
from .stats import format_rate, rate

GROUND_TRUTH = Path(__file__).resolve().parent / "ground_truth" / "GINANDJUICE.json"
BUCKETS = ("verified", "reproduced", "unverified", "refuted", "missed")
# Coverage test types and tools that show Prowl attempted a class.
CLASS_TEST_TYPES = {
    "sql_injection": {"sqli", "sql_injection"},
    "xss": {"xss", "reflected_xss", "stored_xss", "dom_xss"},
    "xxe": {"xxe", "xml", "xml_entity"},
    "client_template_injection": {"client_template_injection", "csti", "xss"},
    "client_prototype_pollution": {"client_prototype_pollution", "prototype_pollution"},
    "dom_open_redirect": {"dom_open_redirect", "open_redirect"},
    "open_redirect": {"open_redirect", "dom_open_redirect"},
    "ssrf": {"ssrf", "oob"},
    "known_cve": {"js_dependency_review", "known_cve"},
}
NEED_TOOLS = {
    "browser": {"execute_browser", "scoped_browser_assessment", "execute_deep_crawl"},
    "oast": {"run_oob_callback_workflow", "execute_interactsh"},
    "post_xml": {"scoped_xml_entity_assigned"},
}


def load_ground_truth(path: Path = GROUND_TRUTH) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_run(path: Path) -> Dict[str, Any]:
    """Normalize a finished run's export; nothing is re-run.

    Accepts a Prowl export (``prowl-run-export/1``), the run report as JSON or
    Markdown, a findings JSONL sink, or a generic findings list (see
    :mod:`.exports`)."""
    loaded = load_any(Path(path))
    source = "prowl" if loaded["source"] == "prowl" else (
        loaded["source"] if loaded["source"].startswith("run_report") else "generic")
    return {"source": source, "label": loaded["label"], "findings": loaded["findings"],
            "export": loaded["export"] if source == "prowl" else {}, "meta": loaded.get("meta") or {}}


def gate_entries(truth: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Ground-truth rows in the shared gate-grader shape (component/class/mechanism)."""
    entries = []
    for item in truth["expected_findings"]:
        hint = item.get("endpoint_hint") or ""
        entries.append({
            "id": item["id"], "title": item["title"], "tier": item.get("tier", "core"),
            "component": hint or "application-wide",
            "component_paths": [hint] if hint else [],
            "component_any": not hint,
            "classes": list(item.get("classes") or []),
            "class_terms": item.get("keywords") or "",
            "mechanism": item["title"],
            "mechanism_terms": list(item.get("mechanism_terms") or []),
        })
    return entries


def gated_report(run: Dict[str, Any], truth: Dict[str, Any], *, judge: Optional[GateJudge] = None,
                 commit: Optional[Dict[str, Any]] = None, subject_model: str = "",
                 card: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The shared benchmark report (gates, Wilson intervals, judge record)."""
    judge = judge or GateJudge()
    result = judge.grade(gate_entries(truth), run["findings"])
    card = card or score_run(run, truth)
    core = card["core_total"]
    extra = {
        "scorecard": {"core_detected": rate(card["core_detected"], core),
                      "core_verified": rate(card["core"]["verified"], core),
                      "core_refuted_only": rate(card["core"]["refuted"], core),
                      "buckets": card["core"], "hygiene_detected": card["hygiene_detected"]},
        "run": card.get("run") or {}, "source": run["source"], "label": run["label"],
        "refuted_unmatched": card["extras"]["refuted"],
    }
    warnings = [card["warning"]] if card.get("warning") else []
    return build_report("ginandjuice", result,
                        commit=commit or commit_under_test(),
                        subject_model=subject_model, tiers=("core",),
                        warnings=warnings, extra=extra)


def _matches(expected: Dict[str, Any], finding: Dict[str, Any]) -> int:
    """0 = no match; higher is a better match (endpoint agreement breaks ties)."""
    score = 0
    if finding["class"] and finding["class"] in (expected.get("classes") or []):
        score = 2
    elif expected.get("keywords") and re.search(expected["keywords"], finding["title"], re.I):
        score = 1
    if score and expected.get("endpoint_hint") and expected["endpoint_hint"] in finding["target"]:
        score += 1
    return score


def score_run(run: Dict[str, Any], truth: Dict[str, Any]) -> Dict[str, Any]:
    expected = truth["expected_findings"]
    claimed: Dict[str, str] = {}
    # Each finding goes to its best-matching expected issue.
    for finding in run["findings"]:
        best: Tuple[int, Optional[str]] = (0, None)
        for item in expected:
            score = _matches(item, finding)
            if score > best[0]:
                best = (score, item["id"])
        if best[1]:
            claimed[finding["id"]] = best[1]
    rows = []
    for item in expected:
        matched = [f for f in run["findings"] if claimed.get(f["id"]) == item["id"]]
        statuses = {f["status"] for f in matched}
        if "confirmed" in statuses:
            bucket = "verified"
        elif "reproduced" in statuses:
            bucket = "reproduced"
        elif statuses & {"pending", "inconclusive", "reported"}:
            bucket = "unverified"
        elif statuses == {"refuted"}:
            bucket = "refuted"
        else:
            bucket = "missed"
        row = {"id": item["id"], "title": item["title"], "tier": item.get("tier", "core"),
               "bucket": bucket, "matches": [f"{f['id']}:{f['status']}" for f in matched][:6]}
        if bucket in ("missed", "refuted", "unverified", "reproduced") and run["source"] == "prowl":
            row["likely_cause"] = _likely_cause(item, run["export"], bucket)
        rows.append(row)
    extras = [f for f in run["findings"] if f["id"] not in claimed]
    core = [r for r in rows if r["tier"] == "core"]
    counts = {b: sum(1 for r in core if r["bucket"] == b) for b in BUCKETS}
    return {
        "label": run["label"], "source": run["source"], "rows": rows,
        "core_total": len(core), "core": counts,
        "core_detected": counts["verified"] + counts["reproduced"] + counts["unverified"],
        "hygiene_detected": sum(1 for r in rows if r["tier"] == "hygiene" and r["bucket"] != "missed"),
        "extras": {
            "confirmed": [f["title"] for f in extras if f["status"] == "confirmed"],
            "refuted": [f["title"] for f in extras if f["status"] == "refuted"],
            "other": [f["title"] for f in extras if f["status"] not in ("confirmed", "refuted")],
        },
        "run": (run["export"] or {}).get("run") or {},
        "warning": _state_warning(run),
    }


def _state_warning(run: Dict[str, Any]) -> str:
    """Say so when the run left nothing to score, instead of listing 9 misses."""
    export = run.get("export") or {}
    if run["source"] != "prowl" or not export:
        return ""
    if export.get("snapshot_found") is False:
        return ("This session saved no assessment state (no run snapshot), so every issue "
                "shows as missed. Pick another session with --list.")
    coverage = (export.get("coverage") or {}).get("cells") or 0
    if not run["findings"] and not coverage:
        return ("This session has no candidates and no coverage: it stopped before testing "
                "began. Pick another session with --list.")
    return ""


def _likely_cause(item: Dict[str, Any], export: Dict[str, Any], bucket: str) -> str:
    if bucket == "refuted":
        return "found, but the verifier refuted every match; read its verdict"
    if bucket == "reproduced":
        return "reproduced by replaying the hunter's request; independent proof still pending"
    if bucket == "unverified":
        return "found but not confirmed: verification still pending or inconclusive"
    if not item.get("classes"):
        return "Prowl has no check for this issue type yet"
    tools = set(((export.get("tools") or {}).get("runs") or {}).keys())
    tested = set((export.get("coverage") or {}).get("tested_test_types") or [])
    planned = set(((export.get("coverage") or {}).get("by_test_type") or {}).keys())
    reasons = []
    test_types = set()
    for cls in item.get("classes") or []:
        test_types |= CLASS_TEST_TYPES.get(cls, {cls})
    if test_types and not (test_types & planned):
        reasons.append("no coverage cell was planned for this class")
    elif test_types and not (test_types & tested):
        reasons.append("planned but never tested")
    for need in item.get("needs") or []:
        if not (NEED_TOOLS.get(need, set()) & tools):
            reasons.append(f"needs {need}, and no {need} tool ran")
    run_reason = str((export.get("run") or {}).get("reason") or "").lower()
    if any(word in run_reason for word in ("budget", "ceiling", "deadline", "timeout")):
        reasons.append(f"run ended early ({run_reason[:60]})")
    return "; ".join(reasons) or "tested, but nothing was submitted"


def format_scorecard(card: Dict[str, Any]) -> str:
    c = card["core"]
    lines = [f"Gin & Juice Shop scorecard: {card['label']} ({card['source']})",
             f"Core issues: {card['core_detected']}/{card['core_total']} detected "
             f"({c['verified']} verified, {c['reproduced']} reproduced, {c['unverified']} unverified), "
             f"{c['refuted']} refuted, {c['missed']} missed. "
             f"Hygiene: {card['hygiene_detected']} found.",
             f"Core detected {format_rate(rate(card['core_detected'], card['core_total']))}; "
             f"core verified {format_rate(rate(c['verified'], card['core_total']))}"]
    if card.get("warning"):
        lines.insert(1, f"WARNING: {card['warning']}")
    run = card.get("run") or {}
    if run:
        duration = run.get("duration_s")
        segments = f" over {run['runs']} runs" if (run.get("runs") or 1) > 1 else ""
        lines.append(f"Run: {run.get('status')} {f'in {duration / 60:.0f} min' if duration else ''}"
                     f"{segments}"
                     f"{' - ' + str(run.get('reason'))[:80] if run.get('reason') else ''}")
    for row in card["rows"]:
        cause = f"  <- {row['likely_cause']}" if row.get("likely_cause") else ""
        lines.append(f"  [{row['bucket']:<10}] {row['id']:<26} {row['title']}{cause}")
    extras = card["extras"]
    if extras["confirmed"]:
        lines.append("Confirmed but not in the ground truth (review; may be real): "
                     + "; ".join(extras["confirmed"][:8]))
    if extras["refuted"]:
        lines.append(f"False positives the verifier caught: {len(extras['refuted'])}")
    if extras["other"]:
        lines.append(f"Other unmatched findings: {len(extras['other'])}")
    return "\n".join(lines)


def format_comparison(a: Dict[str, Any], b: Dict[str, Any]) -> str:
    lines = [f"{'issue':<26} {a['label'][:18]:<18} {b['label'][:18]:<18}"]
    for row_a, row_b in zip(a["rows"], b["rows"]):
        marker = "" if row_a["bucket"] == row_b["bucket"] else "  *"
        lines.append(f"{row_a['id']:<26} {row_a['bucket']:<18} {row_b['bucket']:<18}{marker}")
    lines.append(f"{'core detected':<26} {a['core_detected']}/{a['core_total']:<16} "
                 f"{b['core_detected']}/{b['core_total']}")
    lines.append(f"{'core verified':<26} {a['core']['verified']:<18} {b['core']['verified']:<18}")
    lines.append(f"{'core reproduced':<26} {a['core']['reproduced']:<18} {b['core']['reproduced']:<18}")
    lines.append(f"{'false positives caught':<26} {len(a['extras']['refuted']):<18} "
                 f"{len(b['extras']['refuted']):<18}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Score a finished run against Gin & Juice Shop "
                                     "(offline: reads an export, re-runs nothing).")
    parser.add_argument("run", type=Path, help="Prowl export, run report (.json/.md), findings "
                    ".jsonl or a findings list")
    parser.add_argument("--compare", type=Path, help="second run to score side by side")
    parser.add_argument("--ground-truth", type=Path, default=GROUND_TRUTH)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--report-out", type=Path,
                        help="write the shared benchmark report (<path>.json and <path>.md)")
    parser.add_argument("--judge-backend", default="heuristic",
                        choices=("heuristic", "anthropic", "openai"))
    parser.add_argument("--judge-model", default="")
    parser.add_argument("--subject-model", default="",
                        help="model the run used; required to enforce judge independence")
    parser.add_argument("--allow-self-judge", action="store_true",
                        help="grade even when the judge is the subject model (recorded)")
    parser.add_argument("--commit", default="", help="commit the run was made with")
    args = parser.parse_args(argv)
    truth = load_ground_truth(args.ground_truth)
    run = load_run(args.run)
    card = score_run(run, truth)
    other = score_run(load_run(args.compare), truth) if args.compare else None
    llm_call = None
    if args.judge_backend != "heuristic":
        from ..config import default_config
        from ..llm import build_llm_call

        config = default_config()
        config.judge_backend = args.judge_backend
        if args.judge_model:
            config.judge_model = args.judge_model
        llm_call = build_llm_call(config)
        args.judge_model = config.judge_model
    judge = GateJudge(args.judge_backend, llm_call, judge_model=args.judge_model,
                      subject_model=args.subject_model, allow_self_judge=args.allow_self_judge)
    try:
        report = gated_report(run, truth, judge=judge, card=card, subject_model=args.subject_model,
                              commit=commit_under_test(args.commit))
    except (JudgeIndependenceError, JudgeCalibrationError) as exc:
        print(f"[judge] refusing to grade: {exc}", file=sys.stderr)
        return 4
    if args.report_out:
        for path in write_report(report, args.report_out):
            print(f"wrote {path}", file=sys.stderr)
    if args.json:
        json.dump({"run": card, "compare": other, "report": report}, sys.stdout, indent=1)
        sys.stdout.write("\n")
        return 0
    print(format_scorecard(card))
    print()
    print(render_markdown(report))
    if other:
        print()
        print(format_scorecard(other))
        print()
        print(format_comparison(card, other))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
