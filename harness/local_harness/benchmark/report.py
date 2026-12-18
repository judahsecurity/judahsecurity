"""One benchmark report format (JSON + Markdown) for every graded suite.

Schema ``prowl-benchmark-report/1``::

    {
      "schema": "prowl-benchmark-report/1",
      "suite": "unprompted:juice-shop" | "ginandjuice" | "class-lab" | ...,
      "generated_at": "...",
      "commit": {"sha": "...", "dirty": false, "source": "checkout|argument|export"},
      "subject": {"model": "...", "normalized": "..."},
      "judge": {backend, identity, independence, battery, warning?},
      "gates": {"component": rate, "class": rate, "mechanism": rate, "proven": rate},
      "classes": {"sqli": {"component": rate, ...}, ...},
      "entries": [{"id", "classes", "tier", "gates", "finding", "reason"}],
      "discovery_candidates": [...],   # beyond ground truth: manual review only
      "invalid_findings": [...],       # no title and no text: excluded everywhere
      "warnings": [...],
      "extra": {...}                   # suite-specific detail
    }

A ``rate`` is ``{"numerator", "denominator", "rate", "wilson95": [lo, hi]}``
(:mod:`.stats`). Discovery candidates are never counted as false positives:
nothing outside the ground truth is known to be wrong until a person reviews it.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .judge import GATES, GatedResult, entry_classes
from .stats import format_rate, rate

SCHEMA = "prowl-benchmark-report/1"
REPO_ROOT = Path(__file__).resolve().parents[3]


def commit_under_test(sha: str = "", *, repo_root: Path = REPO_ROOT,
                      source: str = "") -> Dict[str, Any]:
    """The commit a result belongs to: an explicit sha wins over the checkout's HEAD."""
    if sha:
        return {"sha": sha, "dirty": None, "source": source or "argument"}
    from ..manifest import _git_info

    info = _git_info(repo_root)
    return {"sha": info.get("sha") or "unknown", "dirty": info.get("dirty"),
            "source": "checkout"}


def _gate_rates(counts: Dict[str, int], total: int) -> Dict[str, Dict[str, Any]]:
    return {gate: rate(counts.get(gate, 0), total) for gate in GATES}


def build_report(suite: str, result: GatedResult, *, commit: Dict[str, Any],
                 subject_model: str = "", tiers: Optional[Iterable[str]] = None,
                 warnings: Optional[List[str]] = None,
                 extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Assemble the report from a graded result.

    ``tiers``: when given, only entries whose ``tier`` (default ``core``) is in it
    count toward the headline gates; the rest still appear in ``entries``."""
    wanted = set(tiers) if tiers else None
    counted = [e for e in result.entries if wanted is None or (e.get("tier") or "core") in wanted]
    counted_ids = {str(e.get("id")) for e in counted}
    by_id = {v.entry_id: v for v in result.verdicts}
    findings = {f.index: f for f in result.findings}
    rows = []
    for e in result.entries:
        v = by_id[str(e.get("id"))]
        f = findings.get(v.finding_index) if v.finding_index is not None else None
        rows.append({
            "id": e.get("id"), "title": e.get("title") or e.get("component") or "",
            "classes": entry_classes(e), "tier": e.get("tier") or "core",
            "counted": str(e.get("id")) in counted_ids,
            "gates": v.cumulative(), "finding": f.summary() if f else None,
            "reason": v.reason,
        })
    per_class: Dict[str, Dict[str, Any]] = {}
    for e in counted:
        primary = (entry_classes(e) or ["unclassified"])[0]
        per_class.setdefault(primary, []).append(str(e.get("id")))
    classes = {name: _gate_rates(result.gate_counts(set(ids)), len(ids))
               for name, ids in sorted(per_class.items())}
    judge = dict(result.judge)
    warn = list(warnings or [])
    for source in (judge.get("independence") or {}, judge):
        if source.get("warning"):
            warn.append(str(source["warning"]))
    if judge.get("fallback"):
        warn.append(str(judge["fallback"]))
    from .judge import normalize_model

    subject = normalize_model(subject_model) if subject_model else None
    return {
        "schema": SCHEMA,
        "suite": suite,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "commit": commit,
        "subject": {"model": subject_model or "unknown",
                    "normalized": subject.key() if subject else ""},
        "judge": judge,
        "gates": _gate_rates(result.gate_counts(counted_ids), len(counted)),
        "classes": classes,
        "entries": rows,
        "discovery_candidates": result.discovery_candidates,
        "invalid_findings": result.invalid_findings,
        "warnings": list(dict.fromkeys(warn)),
        "extra": extra or {},
    }


def class_lab_report(scored: Dict[str, Any], *, commit: Dict[str, Any],
                     subject_model: str = "", judge: Optional[Dict[str, Any]] = None,
                     warnings: Optional[List[str]] = None) -> Dict[str, Any]:
    """Class-lab results (``product_class_benchmark.score_corpus`` output) in this format.

    Lab gates differ from ground-truth gates because each case is one known cell:
    positives climb ``surface -> attempted -> evidence -> proven``; negatives must
    stay ``clean`` (no false positive) and be ``rejected_with_evidence``."""
    from .judge import HEURISTIC_IDENTITY, run_gate_battery, grade_heuristic

    pos_gates = ("surface", "attempted", "evidence", "proven")
    neg_gates = ("clean", "rejected_with_evidence")
    cases = [c for c in scored.get("cases") or [] if isinstance(c, dict)]
    per_class: Dict[str, Dict[str, List[dict]]] = {}
    for c in cases:
        per_class.setdefault(str(c.get("bug_class")), {"positive": [], "negative": []})[
            "positive" if c.get("polarity") == "positive" else "negative"].append(c)

    def pos_flags(c: dict) -> Dict[str, bool]:
        metrics = c.get("metrics") or {}
        flags = [bool(c.get("eligible_surface_observed")), bool(c.get("test_attempted")),
                 bool(c.get("evidence_captured")),
                 bool(metrics.get("verified_true_positives")) and c.get("status") == "pass"]
        out, ok = {}, True
        for gate, value in zip(pos_gates, flags):
            ok = ok and value
            out[gate] = ok
        return out

    def neg_flags(c: dict) -> Dict[str, bool]:
        clean = c.get("status") in ("pass", "fail") and not (c.get("metrics") or {}).get("false_positives")
        return {"clean": bool(clean),
                "rejected_with_evidence": bool(clean and c.get("negative_with_evidence"))}

    classes, totals = {}, {g: [0, 0] for g in pos_gates + neg_gates}
    for name, rows in sorted(per_class.items()):
        entry = {}
        for gate in pos_gates:
            n = sum(pos_flags(c)[gate] for c in rows["positive"])
            entry[gate] = rate(n, len(rows["positive"]))
            totals[gate][0] += n
            totals[gate][1] += len(rows["positive"])
        for gate in neg_gates:
            n = sum(neg_flags(c)[gate] for c in rows["negative"])
            entry[gate] = rate(n, len(rows["negative"]))
            totals[gate][0] += n
            totals[gate][1] += len(rows["negative"])
        classes[name] = entry
    if judge is None:
        battery = run_gate_battery(grade_heuristic)
        judge = {"backend": "heuristic", "identity": HEURISTIC_IDENTITY.to_dict(),
                 "independence": {"status": "deterministic"}, "battery": battery.to_dict()}
    entries = [{"id": c.get("id"), "classes": [c.get("bug_class")], "tier": c.get("polarity"),
                "counted": c.get("status") not in ("incomplete", "artifact_error"),
                "gates": pos_flags(c) if c.get("polarity") == "positive" else neg_flags(c),
                "finding": None, "reason": c.get("miss_reason") or c.get("error") or ""}
               for c in cases]
    candidates = [{"case": c.get("id"), **fp} for c in cases if c.get("polarity") == "positive"
                  for fp in c.get("false_positives") or []]
    return {
        "schema": SCHEMA, "suite": "class-lab",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "commit": commit,
        "subject": {"model": subject_model or "unknown", "normalized": ""},
        "judge": judge,
        "gates": {g: rate(*totals[g]) for g in pos_gates + neg_gates},
        "classes": classes,
        "entries": entries,
        # Unexpected findings on a positive twin may be real extra bugs; on a
        # negative twin the class itself is absent, so they stay false positives.
        "discovery_candidates": candidates,
        "invalid_findings": [],
        "warnings": list(warnings or []) + [
            f"{c.get('id')}: {c.get('status')}" for c in cases
            if c.get("status") in ("incomplete", "artifact_error")],
        "extra": {"miss_reasons": scored.get("miss_reasons") or {}},
    }


# ---------------------------------------------------------------- Markdown

_MD = re.compile(r"[\\`*_{}\[\]<>|]")


def _esc(value: Any, limit: int = 160) -> str:
    text = " ".join(str(value if value is not None else "").split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return _MD.sub(lambda m: "\\" + m.group(0), text)


def render_markdown(report: Dict[str, Any]) -> str:
    judge = report.get("judge") or {}
    identity = judge.get("identity") or {}
    independence = judge.get("independence") or {}
    battery = judge.get("battery") or {}
    commit = report.get("commit") or {}
    out = [f"# Benchmark report: {_esc(report.get('suite'))}", "",
           f"- Generated: {report.get('generated_at')}",
           f"- Commit under test: `{_esc(commit.get('sha'), 64)}`"
           + (" (dirty)" if commit.get("dirty") else "")
           + f" [{_esc(commit.get('source'))}]",
           f"- Subject model: {_esc((report.get('subject') or {}).get('model'))}",
           f"- Judge: {_esc(judge.get('backend'))} "
           f"{_esc(identity.get('normalized') or identity.get('raw'))}; "
           f"independence: {_esc(independence.get('status') or 'n/a')}",
           f"- Falsification battery: {'passed' if battery.get('passed') else 'FAILED' if battery else 'not run'}"
           + (" (" + ", ".join(f"{_esc(c.get('name'))} {'ok' if c.get('ok') else 'FAIL'}"
                                for c in battery.get("cases") or []) + ")" if battery else ""),
           ""]
    for w in report.get("warnings") or []:
        out.append(f"> Warning: {_esc(w, 300)}")
    if report.get("warnings"):
        out.append("")
    out += ["## Gates", "", "| Gate | Rate |", "|---|---|"]
    out += [f"| {_esc(g)} | {format_rate(r)} |" for g, r in (report.get("gates") or {}).items()]
    out.append("")
    classes = report.get("classes") or {}
    if classes:
        gates = list(next(iter(classes.values())).keys())
        out += ["## Per class", "", "| Class | " + " | ".join(_esc(g) for g in gates) + " |",
                "|---|" + "---|" * len(gates)]
        for name, row in classes.items():
            out.append(f"| {_esc(name)} | " + " | ".join(
                format_rate(row[g]) if g in row else "" for g in gates) + " |")
        out.append("")
    out += ["## Entries", "", "| Entry | Tier | Gates passed | Finding | Note |", "|---|---|---|---|---|"]
    for row in report.get("entries") or []:
        passed = [g for g, ok in (row.get("gates") or {}).items() if ok]
        finding = row.get("finding") or {}
        out.append(f"| {_esc(row.get('id'))} | {_esc(row.get('tier'))}"
                   f"{'' if row.get('counted', True) else ' (not counted)'} | "
                   f"{_esc(', '.join(passed) or 'none')} | {_esc(finding.get('title'), 80)} | "
                   f"{_esc(row.get('reason'), 80)} |")
    out.append("")
    cands = report.get("discovery_candidates") or []
    out += ["## Discovery candidates (manual review; not false positives)", ""]
    out += [f"- {_esc(c.get('title') or c.get('case'))} {_esc(c.get('location') or '', 100)}"
            f"{' [proven]' if c.get('proven') else ''}" for c in cands[:100]] or ["None."]
    if len(cands) > 100:
        out.append(f"- … and {len(cands) - 100} more")
    out.append("")
    invalid = report.get("invalid_findings") or []
    if invalid:
        out += ["## Invalid findings (excluded from every rate)", ""]
        out += [f"- index {c.get('index')} id {_esc(c.get('id'))}" for c in invalid[:50]]
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def write_report(report: Dict[str, Any], out: Path) -> List[Path]:
    """Write ``<out>.json`` and ``<out>.md`` (``out`` may carry either suffix)."""
    out = Path(out)
    stem = out.with_suffix("") if out.suffix in (".json", ".md") else out
    stem.parent.mkdir(parents=True, exist_ok=True)
    json_path, md_path = stem.with_suffix(".json"), stem.with_suffix(".md")
    json_path.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return [json_path, md_path]


def main(argv: Optional[List[str]] = None) -> int:
    """``python -m local_harness.benchmark.report class-lab scored.json --out report``"""
    import argparse

    parser = argparse.ArgumentParser(description="Render benchmark reports.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    lab = sub.add_parser("class-lab", help="convert product_class_benchmark output")
    lab.add_argument("scored", type=Path)
    lab.add_argument("--out", type=Path, required=True)
    lab.add_argument("--commit", default="")
    lab.add_argument("--subject-model", default="")
    md = sub.add_parser("markdown", help="render an existing report JSON as Markdown")
    md.add_argument("report", type=Path)
    args = parser.parse_args(argv)
    if args.cmd == "markdown":
        print(render_markdown(json.loads(args.report.read_text(encoding="utf-8"))), end="")
        return 0
    scored = json.loads(args.scored.read_text(encoding="utf-8"))
    report = class_lab_report(scored, commit=commit_under_test(args.commit),
                              subject_model=args.subject_model)
    for path in write_report(report, args.out):
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
