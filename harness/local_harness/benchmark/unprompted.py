"""Unprompted ground-truth runs: OWASP Juice Shop, crAPI, VAmPI.

The scanner gets the target URL and nothing else: no class hints, no routes,
no lane names. Its findings are graded against coarse ground truth
(``ground_truth/unprompted/<corpus>.json``: component, class, mechanism) on
cumulative gates with partial credit:

    component  the finding names the right endpoint or feature
    class      ... and an acceptable vulnerability class
    mechanism  ... and describes how the flaw works (two mechanism terms, or
               the model judge's reading)
    proven     ... and carries a verifier-confirmed proof

Findings that match nothing are **discovery candidates** for manual review;
they are never counted as false positives (the ground truth is incomplete by
design).

Two ways to run:

* Score a finished run offline (no app, no model key)::

    python -m local_harness.benchmark.unprompted --corpus juice-shop \\
        --findings run-export.json --out runs/bench/juice-shop

  ``--findings`` takes a Prowl export, a run report (.json/.md), a findings
  .jsonl sink or a findings list.

* Live: scan a running instance with the harness scanner, then grade::

    python -m local_harness.benchmark.unprompted --corpus crapi \\
        --target-url http://localhost:8888 --subject-model <model> --out runs/bench/crapi

  This needs the app running at ``--target-url`` and a model key for the
  scanner. When either is missing the runner prints why and exits 0 without
  scanning (``--strict`` makes that exit 5). It never downloads or starts the
  apps.

The judge is checked first: a model judge equal to ``--subject-model`` is
refused (``--allow-self-judge`` overrides and is recorded) and every judge must
pass the falsification battery before anything is graded (exit 4 otherwise).
Only test instances you run yourself.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .exports import load_any
from .judge import GateJudge, JudgeCalibrationError, JudgeIndependenceError
from .report import build_report, commit_under_test, render_markdown, write_report

GROUND_TRUTH_DIR = Path(__file__).resolve().parent / "ground_truth" / "unprompted"
MODEL_KEY_ENV = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY",
                 "GOOGLE_API_KEY", "GEMINI_API_KEY", "LLM_API_KEY", "AWS_BEARER_TOKEN_BEDROCK")
EXIT_SKIPPED_STRICT = 5
EXIT_JUDGE = 4

Probe = Callable[[str], Tuple[bool, str]]


def corpora() -> List[str]:
    return sorted(p.stem for p in GROUND_TRUTH_DIR.glob("*.json"))


def load_corpus(name: str) -> Dict:
    path = Path(name)
    if not path.is_file():
        path = GROUND_TRUTH_DIR / f"{name}.json"
    if not path.is_file():
        raise ValueError(f"unknown corpus {name!r}; choose one of {corpora()} or pass a path")
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"{path}: no entries")
    ids = [e.get("id") for e in entries]
    if any(not i for i in ids) or len(ids) != len(set(ids)):
        raise ValueError(f"{path}: entry ids must be present and unique")
    for e in entries:
        if not e.get("classes") or not (e.get("component_paths") or e.get("component_terms")):
            raise ValueError(f"{path}: {e['id']} needs classes and a component")
    data["_path"] = str(path)
    return data


def default_probe(url: str) -> Tuple[bool, str]:
    """GET ``url``; reachable means any HTTP answer below 500."""
    import urllib.error
    import urllib.request

    try:
        with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310 - operator lab URL
            return resp.status < 500, f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        return exc.code < 500, f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"[:200]


def model_key_present(env: Optional[Dict[str, str]] = None,
                      names: Tuple[str, ...] = MODEL_KEY_ENV) -> Optional[str]:
    env = os.environ if env is None else env
    return next((n for n in names if (env.get(n) or "").strip()), None)


def grade(corpus: Dict, findings: List[Dict], *, judge: GateJudge, commit: Dict,
          subject_model: str, extra: Optional[Dict] = None,
          warnings: Optional[List[str]] = None) -> Dict:
    result = judge.grade(corpus["entries"], findings)
    return build_report(f"unprompted:{corpus.get('corpus')}", result, commit=commit,
                        subject_model=subject_model, tiers=("core",),
                        warnings=warnings,
                        extra={"ground_truth": {"path": corpus.get("_path"),
                                                "version": corpus.get("version"),
                                                "sources": corpus.get("sources") or []},
                               **(extra or {})})


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="local_harness.benchmark.unprompted",
                                     description="Unprompted ground-truth benchmark runs.")
    parser.add_argument("--corpus", required=True, help=f"one of {corpora()} or a ground-truth path")
    parser.add_argument("--target-url", default="", help="where the app runs (live mode)")
    parser.add_argument("--findings", type=Path, help="score this finished run export offline")
    parser.add_argument("--out", type=Path, help="report path stem (.json and .md are written)")
    parser.add_argument("--subject-model", default=os.environ.get("AEGIS_MODEL", ""),
                        help="model under test (default $AEGIS_MODEL)")
    parser.add_argument("--judge-backend", default="heuristic",
                        choices=("heuristic", "anthropic", "openai"))
    parser.add_argument("--judge-model", default="")
    parser.add_argument("--allow-self-judge", action="store_true")
    parser.add_argument("--commit", default="", help="commit under test (default: checkout HEAD)")
    parser.add_argument("--strict", action="store_true",
                        help=f"exit {EXIT_SKIPPED_STRICT} instead of 0 when the run is skipped")
    return parser


def _judge(args) -> GateJudge:
    llm_call = None
    judge_model = args.judge_model
    if args.judge_backend != "heuristic":
        from ..config import default_config
        from ..llm import build_llm_call

        config = default_config()
        config.judge_backend = args.judge_backend
        if judge_model:
            config.judge_model = judge_model
        judge_model = config.judge_model
        llm_call = build_llm_call(config)
    return GateJudge(args.judge_backend, llm_call, judge_model=judge_model,
                     subject_model=args.subject_model, allow_self_judge=args.allow_self_judge)


def _skip(args, message: str) -> int:
    print(f"SKIPPED: {message}")
    return EXIT_SKIPPED_STRICT if args.strict else 0


def main(argv: Optional[List[str]] = None, *, probe: Probe = default_probe,
         scan: Optional[Callable] = None, env: Optional[Dict[str, str]] = None,
         judge: Optional[GateJudge] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        corpus = load_corpus(args.corpus)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    judge = judge or _judge(args)
    try:
        judge.prepare()   # independence + battery, before any scanning
    except (JudgeIndependenceError, JudgeCalibrationError) as exc:
        print(f"[judge] refusing to grade: {exc}", file=sys.stderr)
        return EXIT_JUDGE
    commit = commit_under_test(args.commit)
    extra: Dict = {}
    warnings: List[str] = []

    if args.findings:
        loaded = load_any(args.findings)
        findings = loaded["findings"]
        extra["run"] = {"mode": "offline", "source": loaded["source"], "label": loaded["label"],
                        **(loaded.get("meta") or {})}
    else:
        target = (args.target_url or "").rstrip("/")
        if not target:
            return _skip(args, f"no --target-url for {corpus['corpus']} and no --findings "
                               f"export (the app usually runs at {corpus.get('default_target')})")
        health = target + (corpus.get("health_path") or "/")
        ok, detail = probe(health)
        if not ok:
            return _skip(args, f"{corpus['corpus']} is not reachable at {health} ({detail}); "
                               "start it yourself, then re-run (this runner never downloads "
                               "or starts the app)")
        key = model_key_present(env)
        if not key:
            return _skip(args, "no model key for the scanner (set one of "
                               + ", ".join(MODEL_KEY_ENV) + ")")
        if scan is None:
            from ..config import default_config
            from ..runner import run_scan

            config = default_config()

            def scan(url: str):  # noqa: E306
                out_root = config.benchmark_dir / "unprompted"
                return run_scan(url, config, out_root, scope=urlsplit(url).hostname,
                                artifact_name=str(corpus["corpus"]))
        result = scan(target)
        findings = list(result.findings)
        extra["run"] = {"mode": "live", "target": target, "status": result.status,
                        "error": getattr(result, "error", None),
                        "findings": len(findings)}
        if result.status != "done":
            warnings.append(f"scan ended with status {result.status}: partial results")
    report = grade(corpus, findings, judge=judge, commit=commit,
                   subject_model=args.subject_model, extra=extra, warnings=warnings)
    if args.out:
        for path in write_report(report, args.out):
            print(f"wrote {path}", file=sys.stderr)
    print(render_markdown(report), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
