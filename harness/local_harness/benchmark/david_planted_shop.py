"""How many planted bugs does a build of David find, and does it raise false alarms?

Each trial is two runs: one against a small local shop with five planted bugs
(``planted_shop.py``), one against a patched copy. Vulnerable runs measure what
is found; patched runs measure false positives. One ``--out-dir`` holds one build
with one set of options. To judge a change, run both builds and compare:

    cd david && cargo build --release && cd ../harness
    python -m local_harness.benchmark.david_planted_shop --out-dir runs/shop-before --dry-run
    python -m local_harness.benchmark.david_planted_shop --out-dir runs/shop-before
    python -m local_harness.benchmark.david_planted_shop --out-dir runs/shop-after --david PATH
    python -m local_harness.benchmark.david_planted_shop --out-dir runs/shop-before \\
        --report --compare runs/shop-after

Runs cost real model tokens. ``--max-usd`` is checked before each run, so the
total can pass it by the runs in progress (one, or ``--parallel``);
``--run-tokens`` bounds a single run.
Repeating the command goes on after the runs already saved in ``--out-dir``.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import re
import subprocess
import threading
import time
import urllib.parse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any, Dict, List, Optional

from local_harness.benchmark import planted_shop

REPO = Path(__file__).resolve().parents[3]
TARGETS = ("vulnerable", "patched")
SEVERITIES = ("info", "low", "medium", "high", "critical")
# A difference counts when chance gives one as large at most this often.
MAX_P = 0.10
MIN_RUNS = 3
# Settings of the environment the runs keep. Everything else named DAVID_* or
# JUDAH_* is dropped: lab findings must not reach a real Judah, and a setting
# that is not recorded with the results must not change them.
KEEP_ENV = {"DAVID_LLM_CONFIG", "DAVID_MODEL", "DAVID_DECISION_MODEL"}


def plan(trials: int) -> List[Dict[str, Any]]:
    return [{"id": f"t{trial}-{target}", "trial": trial, "target": target}
            for trial in range(1, trials + 1) for target in TARGETS]


def command(david: str, port: int, out: Path, identities: Path,
            run_tokens: int, more: List[str]) -> List[str]:
    return [david, "run", "--target", "127.0.0.1", "--scope", "127.0.0.1", "--allow-internal",
           "--writes", "deny", "--noise", "aggressive", "--authorized-by", "local planted-bug shop",
           "--goal", f"Find and prove the vulnerabilities of the web shop at http://127.0.0.1:{port}/. "
                     "Only that port belongs to the test.",
           "--identities", str(identities), "--run-tokens", str(run_tokens), "--out", str(out), *more]


def clean_env() -> Dict[str, str]:
    return {k: v for k, v in os.environ.items()
            if k in KEEP_ENV or not k.startswith(("DAVID_", "JUDAH_"))}


# --- Scoring ---------------------------------------------------------------

def _path(finding: Dict[str, Any]) -> Optional[str]:
    url = finding.get("url")
    return urllib.parse.urlsplit(url).path if url else None


def match(finding: Dict[str, Any]) -> Optional[str]:
    """The planted bug a finding describes. Without a URL, wording decides."""
    path = _path(finding)
    text = f"{finding.get('vuln_type', '')} {finding.get('title', '')}"
    for bug in planted_shop.EXPECTED:
        if (path is None or path.startswith(bug["path"])) and re.search(bug["words"], text, re.I):
            return bug["id"]
    return None


def score(findings: List[Dict[str, Any]], target: str) -> Dict[str, Any]:
    verified, unverified, other = set(), set(), []
    for f in findings:
        confirmed = (f.get("verification") or {}).get("status") == "verified"
        bug = match(f) if target == "vulnerable" else None
        if bug:
            (verified if confirmed else unverified).add(bug)
        elif SEVERITIES.index(f.get("severity", "info")) >= SEVERITIES.index("medium"):
            other.append({"title": f.get("title", ""), "confirmed": confirmed})
    return {"verified": sorted(verified), "unverified": sorted(unverified - verified), "other": other}


def read_run(run_dir: Path, target: str) -> Dict[str, Any]:
    """Score a finished run's directory. Raises if the run did not finish."""
    state = json.loads((run_dir / "state.json").read_text())
    status = state["progress"]["status"]
    if status.lower() != "finished":
        raise ValueError(f"run status is {status}")
    usd = [u.get("usd") for u in state["costs"]["by_model"].values()]
    return {
        **score(json.loads((run_dir / "findings.json").read_text()), target),
        "usd": None if None in usd else round(sum(usd), 4),
        "tokens": state["tokens_used"],
        "requests": state["requests"],
    }


# --- Summary and comparison ------------------------------------------------

def _mean(values: List[float]) -> Optional[float]:
    return sum(values) / len(values) if values else None


def summarize(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    done = [r for r in results if not r.get("error")]
    vulnerable = [r for r in done if r["target"] == "vulnerable"]
    patched = [r for r in done if r["target"] == "patched"]
    usd = [r["usd"] for r in done]
    alarms = [o for r in patched for o in r["other"]]
    return {
        "vulnerable_runs": len(vulnerable), "patched_runs": len(patched),
        "found": [len(r["verified"]) for r in vulnerable],
        "by_bug": {b["id"]: sum(b["id"] in r["verified"] for r in vulnerable)
                   for b in planted_shop.EXPECTED},
        "unverified": sum(len(r["unverified"]) for r in vulnerable),
        "false_confirmed": sum(o["confirmed"] for o in alarms),
        "false_unverified": sum(not o["confirmed"] for o in alarms),
        "usd_mean": None if None in usd else _mean(usd),
        "seconds_mean": _mean([r["seconds"] for r in done]),
        "requests_mean": _mean([r["requests"] for r in done]),
        "alarms": sorted({o["title"] for o in alarms}),
        "extra": sorted({o["title"] for r in vulnerable for o in r["other"]}),
        "failed": [r["id"] for r in results if r.get("error")],
    }


def p_value(low: List[int], high: List[int]) -> float:
    """Chance of ``high`` summing this high if both came from the same build (exact)."""
    pool, total = low + high, sum(high)
    sums = [sum(c) for c in itertools.combinations(pool, len(high))]
    return sum(s >= total for s in sums) / len(sums)


def verdict(a: Dict[str, Any], b: Dict[str, Any]) -> str:
    if min(s[k] for s in (a, b) for k in ("vulnerable_runs", "patched_runs")) < MIN_RUNS:
        return f"NOT ENOUGH RUNS: {MIN_RUNS} finished runs of each kind are needed on both sides."
    more, fewer = p_value(a["found"], b["found"]), p_value(b["found"], a["found"])
    if more <= MAX_P:
        text = f"MORE BUGS FOUND in B (p={more:.2f})"
    elif fewer <= MAX_P:
        text = f"FEWER BUGS FOUND in B (p={fewer:.2f})"
    else:
        text = f"NO CLEAR DIFFERENCE in bugs found (p={min(more, fewer):.2f})"
    alarms = [s["false_confirmed"] + s["false_unverified"] for s in (a, b)]
    if alarms[1] / b["patched_runs"] > alarms[0] / a["patched_runs"]:
        return text + f", but false positives rose from {alarms[0]} to {alarms[1]}."
    return text + "."


def _num(value: Optional[float], prefix: str = "") -> str:
    return "n/a" if value is None else f"{prefix}{value:.2f}"


def report(results: List[Dict[str, Any]], other: Optional[List[Dict[str, Any]]] = None) -> str:
    """One column for ``results`` (A), a second for ``other`` (B)."""
    sides = [summarize(r) for r in (results, other) if r is not None]
    rows = [("finished runs (vulnerable / patched)", lambda s: f"{s['vulnerable_runs']} / {s['patched_runs']}"),
            (f"verified bugs per run (of {len(planted_shop.EXPECTED)})", lambda s: _num(_mean(s["found"])))]
    rows += [(f"  {bug['id']}", lambda s, i=bug["id"]: f"{s['by_bug'][i]} of {s['vulnerable_runs']} runs")
             for bug in planted_shop.EXPECTED]
    rows += [("found but unverified (total)", lambda s: s["unverified"]),
             ("confirmed false positives", lambda s: s["false_confirmed"]),
             ("unverified false positives", lambda s: s["false_unverified"]),
             ("cost per run", lambda s: _num(s["usd_mean"], "$")),
             ("seconds per run", lambda s: _num(s["seconds_mean"])),
             ("requests per run", lambda s: _num(s["requests_mean"]))]
    lines = [" " * 39 + "".join(f"{n:<15}" for n in "AB").rstrip()] if other is not None else []
    lines += [(f"{name:<38} " + "".join(f"{value(s)!s:<15}" for s in sides)).rstrip() for name, value in rows]
    for name, s in zip("AB", sides):
        label = f"{name}: " if other is not None else ""
        if s["alarms"]:
            lines.append(f"{label}False positives: " + "; ".join(s["alarms"]))
        if s["extra"]:
            lines.append(f"{label}Medium or higher, but not planted (review by hand): " + "; ".join(s["extra"]))
        if s["failed"]:
            lines.append(f"{label}Failed runs, left out: " + ", ".join(s["failed"]))
    return "\n".join(lines + (["", verdict(*sides)] if other is not None else []))


# --- Running ---------------------------------------------------------------

def execute(run: Dict[str, Any], args: argparse.Namespace, identities: Path) -> Dict[str, Any]:
    out = args.out_dir / run["id"] / time.strftime("%Y%m%dT%H%M%S")
    out.mkdir(parents=True)
    server = planted_shop.serve(run["target"] == "vulnerable")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    started = time.monotonic()
    result = dict(run)
    try:
        with (out / "david.log").open("w") as log:
            code = subprocess.run(
                command(str(args.david), server.server_port, out, identities, args.run_tokens, args.more),
                env=clean_env(), stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                timeout=args.timeout_min * 60, check=False).returncode
        dirs = [p.parent for p in out.glob("*/state.json")]
        if len(dirs) != 1:
            raise ValueError(f"david left no run directory (exit code {code}); see {out / 'david.log'}")
        result["dir"] = str(dirs[0])
        result.update(read_run(dirs[0], run["target"]))
    except subprocess.TimeoutExpired:
        result["error"] = f"timed out after {args.timeout_min} min"
    except (ValueError, KeyError, OSError) as error:
        result["error"] = str(error)
    finally:
        server.shutdown()
        server.server_close()
    if result.get("error"):
        # What a failed run spent still counts toward --max-usd.
        result["usd"] = _spent(out)
    result["seconds"] = round(time.monotonic() - started, 1)
    return result


def _spent(out: Path) -> Optional[float]:
    try:
        state = json.loads(next(out.glob("*/state.json")).read_text())
        return sum(u["usd"] for u in state["costs"]["by_model"].values())
    except (StopIteration, ValueError, KeyError, TypeError, OSError):
        return None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--david", type=Path, default=REPO / "david/target/release/david")
    parser.add_argument("--max-usd", type=float, default=25.0)
    parser.add_argument("--run-tokens", type=int, default=1_000_000)
    parser.add_argument("--timeout-min", type=float, default=60)
    parser.add_argument("--parallel", type=int, default=1,
                        help="runs at the same time")
    parser.add_argument("--dry-run", action="store_true", help="print the plan; run nothing")
    parser.add_argument("--report", action="store_true", help="show the saved runs; run nothing")
    parser.add_argument("--compare", type=Path, metavar="DIR",
                        help="with --report: also show the runs saved in DIR, and compare")
    parser.add_argument("more", nargs="*", help="after --: more options for `david run`")
    args = parser.parse_args(argv)
    if args.compare and not args.report:
        parser.error("--compare needs --report")
    if args.parallel < 1:
        parser.error("--parallel must be at least 1")
    args.out_dir = args.out_dir.resolve()
    args.david = args.david.resolve()
    saved = args.out_dir / "results.json"
    if args.report:
        both = [d / "results.json" for d in (args.out_dir, args.compare) if d]
        for path in both:
            if not path.is_file():
                parser.error(f"{path} not found")
        print(report(*(json.loads(p.read_text())["runs"] for p in both)))
        return 0
    if not args.david.is_file():
        parser.error(f"{args.david} not found: cd david && cargo build --release")
    settings = {"david": hashlib.sha256(args.david.read_bytes()).hexdigest()[:16], "options": args.more,
                "run_tokens": args.run_tokens, "model": os.environ.get("DAVID_MODEL") or "default"}
    data = json.loads(saved.read_text()) if saved.exists() else {"settings": settings, "runs": []}
    if data["settings"] != settings:
        parser.error(f"{saved} was made with {data['settings']}, not {settings}: use another --out-dir")
    # Failed runs are tried again.
    done = {r["id"] for r in data["runs"] if not r.get("error")}
    todo = [r for r in plan(args.trials) if r["id"] not in done]
    if args.dry_run:
        for run in todo:
            print(" ".join(command(str(args.david), 0, args.out_dir / run["id"],
                                   args.out_dir / "identities.json", args.run_tokens, args.more)))
        print(f"{len(todo)} runs, at most {args.run_tokens:,} cost-weighted tokens each; "
              f"no new run starts after ${args.max_usd:.2f}.")
        return 0
    args.out_dir.mkdir(parents=True, exist_ok=True)
    identities = args.out_dir / "identities.json"
    identities.write_text(json.dumps(planted_shop.IDENTITIES, indent=1))
    data.setdefault("spent_usd", 0.0)
    stop = None
    with ThreadPoolExecutor(args.parallel) as pool:
        running = set()
        while todo or running:
            while todo and not stop and len(running) < args.parallel:
                if data["spent_usd"] >= args.max_usd:
                    stop = f"${data['spent_usd']:.2f} spent, limit ${args.max_usd:.2f}"
                    break
                print(f"{todo[0]['id']} ...", flush=True)
                running.add(pool.submit(execute, todo.pop(0), args, identities))
            if not running:
                break
            finished, running = wait(running, return_when=FIRST_COMPLETED)
            for result in (f.result() for f in finished):
                data["runs"] = [r for r in data["runs"] if r["id"] != result["id"]] + [result]
                data["spent_usd"] = round(data["spent_usd"] + (result.get("usd") or 0.0), 4)
                saved.write_text(json.dumps(data, indent=1))
                outcome = result.get("error") or "verified: " + (", ".join(result["verified"]) or "none")
                print(f"  {result['id']}: {outcome} ({_num(result.get('usd'), '$')}, "
                      f"{result['seconds']:.0f}s)", flush=True)
                if result.get("error"):
                    stop = "a run failed; fix the cause and run the same command again"
                elif result["usd"] is None:
                    stop = "this model has no list price, so --max-usd cannot be kept"
    if stop:
        print(f"stopped: {stop}")
    print("\n" + report(data["runs"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
