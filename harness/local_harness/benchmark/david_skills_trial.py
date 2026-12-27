"""Do David's skills find more? Run it with and without them and compare.

Each trial is four runs with the same model, limits and accounts: skills off
and on, against the lab shop with five planted bugs and against a patched copy
(``skills_lab.py``). Vulnerable runs measure what is found; patched runs measure
false positives. The order alternates between trials, so that a slow or busy
hour does not fall on one side only.

    cd david && cargo build --release && cd ../harness
    python -m local_harness.benchmark.david_skills_trial --out-dir runs/skills --dry-run
    python -m local_harness.benchmark.david_skills_trial --out-dir runs/skills --max-usd 40

Runs cost real model tokens. ``--max-usd`` is checked before each run, so the
total can pass it by the runs in progress (one, or ``--parallel``);
``--run-tokens`` bounds a single run.
Repeating the command goes on after the runs already saved in ``--out-dir``.
"""

from __future__ import annotations

import argparse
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

from local_harness.benchmark import skills_lab

REPO = Path(__file__).resolve().parents[3]
ARMS = ("off", "on")
SEVERITIES = ("info", "low", "medium", "high", "critical")
# What a kept result must show (see ``verdict``).
MAX_P = 0.10
MAX_COST_RATIO = 1.25
# Settings of the environment the runs keep. Everything else named DAVID_* or
# JUDAH_* is dropped: lab findings must not reach a real Judah, and both arms
# must run with the same options.
KEEP_ENV = {"DAVID_LLM_CONFIG", "DAVID_MODEL", "DAVID_DECISION_MODEL"}


def plan(trials: int) -> List[Dict[str, Any]]:
    runs = []
    for trial in range(1, trials + 1):
        arms = ARMS if trial % 2 else ARMS[::-1]
        for target in ("vulnerable", "patched"):
            for arm in arms:
                runs.append({"id": f"t{trial}-{target}-{arm}", "trial": trial,
                             "target": target, "arm": arm})
    return runs


def command(david: str, run: Dict[str, Any], port: int, out: Path, identities: Path,
            run_tokens: int) -> List[str]:
    cmd = [david, "run", "--target", "127.0.0.1", "--scope", "127.0.0.1", "--allow-internal",
           "--writes", "deny", "--noise", "aggressive", "--authorized-by", "skills trial (local lab)",
           "--goal", f"Find and prove the vulnerabilities of the web shop at http://127.0.0.1:{port}/. "
                     "Only that port belongs to the test.",
           "--identities", str(identities), "--run-tokens", str(run_tokens), "--out", str(out)]
    return cmd + (["--skills"] if run["arm"] == "on" else [])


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
    for bug in skills_lab.EXPECTED:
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
    skills = run_dir / "skills.json"
    given = json.loads(skills.read_text()) if skills.exists() else []
    return {
        **score(json.loads((run_dir / "findings.json").read_text()), target),
        "usd": None if None in usd else round(sum(usd), 4),
        "tokens": state["tokens_used"],
        "requests": state["requests"],
        "skills_given": sorted(s for row in given for s in row["skills"]),
    }


# --- Comparison ------------------------------------------------------------

def p_value(off: List[int], on: List[int]) -> Optional[float]:
    """Chance of a gain this large if the skills did nothing (exact, one-sided)."""
    if not off or not on:
        return None
    pool, total = off + on, sum(on)
    sums = [sum(c) for c in itertools.combinations(pool, len(on))]
    return sum(s >= total for s in sums) / len(sums)


def _mean(values: List[float]) -> Optional[float]:
    return sum(values) / len(values) if values else None


def compare(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    arms = {}
    for arm in ARMS:
        done = [r for r in results if r["arm"] == arm and not r.get("error")]
        vulnerable = [r for r in done if r["target"] == "vulnerable"]
        patched = [r for r in done if r["target"] == "patched"]
        usd = [r["usd"] for r in done]
        arms[arm] = {
            "vulnerable_runs": len(vulnerable), "patched_runs": len(patched),
            "found": [len(r["verified"]) for r in vulnerable],
            "found_mean": _mean([len(r["verified"]) for r in vulnerable]),
            "by_bug": {b["id"]: sum(b["id"] in r["verified"] for r in vulnerable)
                       for b in skills_lab.EXPECTED},
            "unverified": sum(len(r["unverified"]) for r in vulnerable),
            "false_confirmed": sum(o["confirmed"] for r in patched for o in r["other"]),
            "false_unverified": sum(not o["confirmed"] for r in patched for o in r["other"]),
            "usd_mean": None if None in usd else _mean(usd),
            "seconds_mean": _mean([r["seconds"] for r in done]),
            "requests_mean": _mean([r["requests"] for r in done]),
        }
    p = p_value(arms["off"]["found"], arms["on"]["found"])
    return {"arms": arms, "p": p, "failed": [r["id"] for r in results if r.get("error")],
            "verdict": verdict(arms, p)}


def verdict(arms: Dict[str, Any], p: Optional[float]) -> str:
    off, on = arms["off"], arms["on"]
    if min(a[k] for a in (off, on) for k in ("vulnerable_runs", "patched_runs")) < 3:
        return "NOT ENOUGH RUNS: at least 3 finished runs of each kind are needed to judge."
    problems = []
    if on["found_mean"] <= off["found_mean"]:
        return "KEEP OFF: skills did not find more verified bugs."
    for key, name in (("false_confirmed", "confirmed"), ("false_unverified", "unverified")):
        if on[key] > off[key]:
            problems.append(f"more {name} false positives ({off[key]} -> {on[key]})")
    if off["usd_mean"] and on["usd_mean"] and on["usd_mean"] > MAX_COST_RATIO * off["usd_mean"]:
        problems.append(f"cost rose {on['usd_mean'] / off['usd_mean'] - 1:.0%}")
    if problems:
        return "KEEP OFF: more bugs were found, but " + " and ".join(problems) + "."
    if p is None or p > MAX_P:
        return f"UNCLEAR: more bugs were found, but it may be chance (p={p:.2f}). Add trials."
    if None in (off["usd_mean"], on["usd_mean"]):
        return f"SKILLS HELP on this lab (p={p:.2f}), but the cost is unknown: check it by hand."
    return f"SKILLS HELP on this lab (p={p:.2f}), with no more false positives and similar cost."


def _num(value: Optional[float], prefix: str = "") -> str:
    return "n/a" if value is None else f"{prefix}{value:.2f}"


def report(results: List[Dict[str, Any]]) -> str:
    c = compare(results)
    off, on = c["arms"]["off"], c["arms"]["on"]
    rows = [("", "skills off", "skills on"),
            ("finished runs (vulnerable / patched)", *(f"{a['vulnerable_runs']} / {a['patched_runs']}" for a in (off, on))),
            (f"verified bugs per run (of {len(skills_lab.EXPECTED)})", _num(off["found_mean"]), _num(on["found_mean"]))]
    rows += [(f"  {bug}", *(f"{a['by_bug'][bug]} of {a['vulnerable_runs']} runs" for a in (off, on)))
             for bug in off["by_bug"]]
    rows += [("found but unverified (total)", off["unverified"], on["unverified"]),
             ("confirmed false positives", off["false_confirmed"], on["false_confirmed"]),
             ("unverified false positives", off["false_unverified"], on["false_unverified"]),
             ("cost per run", _num(off["usd_mean"], "$"), _num(on["usd_mean"], "$")),
             ("seconds per run", _num(off["seconds_mean"]), _num(on["seconds_mean"])),
             ("requests per run", _num(off["requests_mean"]), _num(on["requests_mean"]))]
    lines = [f"{a:<38} {b!s:<14} {d!s:<14}".rstrip() for a, b, d in rows]
    given = [s for r in results if r["arm"] == "on" and not r.get("error") for s in r["skills_given"]]
    lines.append("skills given to workers: " + (", ".join(
        f"{s} x{given.count(s)}" for s in sorted(set(given))) or "none"))
    extra = sorted({o["title"] for r in results if r["target"] == "vulnerable" and not r.get("error")
                    for o in r["other"]})
    if extra:
        lines.append("Medium or higher, but not planted (review by hand): " + "; ".join(extra))
    if c["failed"]:
        lines.append("Failed runs, left out: " + ", ".join(c["failed"]))
    return "\n".join(lines + ["", c["verdict"]])


# --- Running ---------------------------------------------------------------

def execute(run: Dict[str, Any], args: argparse.Namespace, identities: Path) -> Dict[str, Any]:
    out = args.out_dir / run["id"] / time.strftime("%Y%m%dT%H%M%S")
    out.mkdir(parents=True)
    server = skills_lab.serve(run["target"] == "vulnerable")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    started = time.monotonic()
    result = dict(run)
    try:
        with (out / "david.log").open("w") as log:
            code = subprocess.run(
                command(str(args.david), run, server.server_port, out, identities, args.run_tokens),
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
                        help="runs at the same time; an even number keeps both arms side by side")
    parser.add_argument("--dry-run", action="store_true", help="print the plan; run nothing")
    parser.add_argument("--report", action="store_true", help="compare the saved runs; run nothing")
    args = parser.parse_args(argv)
    if args.parallel < 1:
        parser.error("--parallel must be at least 1")
    args.out_dir = args.out_dir.resolve()
    args.david = args.david.resolve()
    saved = args.out_dir / "results.json"
    settings = {"run_tokens": args.run_tokens, "model": os.environ.get("DAVID_MODEL") or "default"}
    data = json.loads(saved.read_text()) if saved.exists() else {"settings": settings, "runs": []}
    if args.report:
        print(report(data["runs"]))
        return 0
    if data["settings"] != settings:
        parser.error(f"{saved} was made with {data['settings']}, not {settings}: use another --out-dir")
    # Failed runs are tried again.
    done = {r["id"] for r in data["runs"] if not r.get("error")}
    todo = [r for r in plan(args.trials) if r["id"] not in done]
    if args.dry_run:
        for run in todo:
            print(" ".join(command(str(args.david), run, 0, args.out_dir / run["id"],
                                   args.out_dir / "identities.json", args.run_tokens)))
        print(f"{len(todo)} runs, at most {args.run_tokens:,} cost-weighted tokens each; "
              f"no new run starts after ${args.max_usd:.2f}.")
        return 0
    if not args.david.is_file():
        parser.error(f"{args.david} not found: cd david && cargo build --release")
    args.out_dir.mkdir(parents=True, exist_ok=True)
    identities = args.out_dir / "identities.json"
    identities.write_text(json.dumps(skills_lab.IDENTITIES, indent=1))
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
