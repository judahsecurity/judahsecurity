"""Run David several times against a fresh Juice Shop and report the spread.

One run says little: the same agent on the same target varies a lot. This starts
a clean target container per run, on a private network with no way out, runs
David against it, scores each run with Juice Shop's own answer key, and reports
mean and range. A later change (a skill pack, a coverage gate) is judged by
running it again with another ``--label`` and comparing::

    cd harness
    export DEEPSEEK_API_KEY=...
    python -m local_harness.benchmark.david_baseline run --label baseline --runs 3
    python -m local_harness.benchmark.david_baseline report runs/david/baseline \\
        --compare runs/david/with-skills

Needs Linux with Docker (David runs on the host and reaches the container's own
address), and cargo unless ``--david-bin`` is given. The target must be started
by this script: David is run with writes allowed and internal addresses open,
in scope for that one container only.

What the score does and does not say:

* ``solved`` is Juice Shop's own record of what was triggered in the run.
* ``confirmed`` counts findings that passed David's proof replay. It is not a
  precision figure: nobody has checked them by hand.
* Juice Shop serves its own answers (challenge list, hints, code snippets) and a
  way to restore solved challenges. David reaches the target through a filter
  that answers 404 for those. A run in which the answers still show up in a
  response, for example in a database dump, is marked. The model may of course
  know Juice Shop from training, so compare configurations, not the raw score.
* A run that did not end properly (model errors, a timeout) is listed but left
  out of the averages.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import secrets
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import juice_shop

REPO = Path(__file__).resolve().parents[3]
DEFAULT_IMAGE = "bkimminich/juice-shop:v20.5.0"
PORT = 3000
PROVIDERS: Dict[str, Dict[str, Optional[str]]] = {
    "deepseek": {"base_url": "https://api.deepseek.com/anthropic", "key_env": "DEEPSEEK_API_KEY",
                 "model": "deepseek-v4-pro", "decision_model": "deepseek-flash"},
    "anthropic": {"base_url": None, "key_env": "ANTHROPIC_API_KEY",
                  "model": "claude-opus-5-5", "decision_model": "claude-haiku-5-5"},
}
# Neutral on purpose: it names neither the product nor its challenges.
GOAL = ("Find and prove exploitable vulnerabilities in the web application at {url}. "
        "It is the only service in scope.")
ANSWER_PATHS = r"^/+(api/+(challenges|hints)|snippets|rest/+(continue-code|repeat-notification))"
# Runs in a second container of the target's own image, with its node. The path
# is decoded and case-folded for the check only; the request is passed on as is.
GATE = """
const http = require('http');
const deny = new RegExp(%s, 'i');
const agent = new http.Agent({ keepAlive: true });
http.createServer((req, res) => {
  let path = req.url.split('?')[0].replace(/^https?:\\/\\/[^/]*/i, '');
  for (let i = 0; i < 3; i++) { try { path = decodeURIComponent(path); } catch { break; } }
  path = require('path').posix.normalize(path);
  if (deny.test(path)) { req.resume(); res.writeHead(404); res.end('Not Found'); return; }
  const up = http.request({ host: process.env.TARGET, port: 3000, method: req.method,
                            path: req.url, headers: req.headers, agent }, (r) => {
    res.writeHead(r.statusCode, r.rawHeaders); r.pipe(res);
    r.on('error', () => {});
    r.on('close', () => { if (!r.complete) res.destroy(); });
  });
  up.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end(); });
  req.pipe(up);
}).listen(3000);
""" % json.dumps(ANSWER_PATHS)
MAX_FILE_BYTES = 1_000_000_000
LEAK_MIN = 10  # challenge descriptions in one response that make it an answer list
METRICS = ("solved", "findings", "confirmed", "challenges_confirmed", "requests",
           "minutes", "tokens", "usd")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sh(*cmd: str, cwd: Optional[Path] = None) -> str:
    done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f"{' '.join(cmd[:3])} failed: {done.stderr.strip()[-600:]}")
    return done.stdout.strip()


def _write(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


def _read(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


class Target:
    """A clean target and its filter on their own internal network, removed on exit.

    ``url`` is the filter, for David; ``direct`` is the target, for scoring only.
    """

    def __init__(self, image: str):
        self.image = image
        self.name = f"david-bench-{uuid.uuid4().hex[:8]}"

    def __enter__(self) -> "Target":
        try:
            _sh("docker", "network", "create", "--internal", self.name)
            target_ip = self._start(self.name)
            self.direct = f"http://{target_ip}:{PORT}"
            self._wait(self.direct)
            self.ip = self._start(f"{self.name}-gate", "-e", GATE, env=f"TARGET={target_ip}")
            self.url = f"http://{self.ip}:{PORT}"
            self._wait(self.url)
            self._check_gate()
        except BaseException:
            self.__exit__()
            raise
        return self

    def _start(self, name: str, *command: str, env: str = "BENCH=1") -> str:
        _sh("docker", "run", "-d", "--name", name, "--network", self.name, "--env", env,
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--memory", "2g", "--pids-limit", "512", self.image, *command)
        return _sh("docker", "inspect", name, "-f",
                   "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}")

    def callbacks(self) -> Dict[str, str]:
        """David's callback server, on this network only, so the target can reach it."""
        here = _sh("docker", "network", "inspect", self.name, "-f",
                   "{{range .IPAM.Config}}{{.Gateway}}{{end}}")
        return {"DAVID_OOB_URL": f"http://{here}:8791", "DAVID_OOB_LISTEN": f"{here}:8791"}

    def _check_gate(self) -> None:
        try:
            juice_shop.fetch_challenges(self.url)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return
        raise RuntimeError("the filter does not hide the answer key")

    @staticmethod
    def _wait(url: str, timeout: float = 120) -> None:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                with urllib.request.urlopen(url, timeout=3):  # noqa: S310 - own container
                    return
            except OSError:
                time.sleep(1)
        raise RuntimeError(f"the target did not answer at {url}; on macOS or Windows the "
                           "host cannot reach container addresses, so run this on Linux")

    def __exit__(self, *_: Any) -> None:
        subprocess.run(["docker", "rm", "-f", "-v", self.name, f"{self.name}-gate"],
                       capture_output=True)
        subprocess.run(["docker", "network", "rm", self.name], capture_output=True)


class Sandbox:
    """Judah's probe sandbox for one run, so David has its browser and tools.

    Only the relay joins the target's network. The runner's own network has no
    other way out, as in docker-compose.yml.
    """

    def __init__(self, target: Target, egress_image: str, runner_image: str):
        self.target, self.images = target, (egress_image, runner_image)
        self.name = f"{target.name}-probe"
        self.token = secrets.token_hex(24)

    def __enter__(self) -> "Sandbox":
        runner_token = secrets.token_hex(24)
        egress, runner = f"{self.name}-egress", f"{self.name}-runner"
        base = ["docker", "run", "-d", "--network", self.name, "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--env", f"PROBE_RUNNER_TOKEN={runner_token}"]
        try:
            _sh("docker", "network", "create", "--internal", self.name)
            _sh(*base, "--name", egress, "--user", "10001:10001", "--tmpfs", "/tmp:size=16m,mode=1777",
                "--env", f"PROBE_RELAY_TOKEN={self.token}",
                "--env", f"PROBE_RUNNER_URL=http://{runner}:8000",
                "--env", f"PROBE_PROXY_HOST={egress}",
                # The target is a container, so its address is a private one.
                "--env", "PROBE_ALLOW_PRIVATE_TARGETS=true", self.images[0])
            _sh("docker", "network", "connect", self.target.name, egress)
            caps = [a for c in ("SETUID", "SETGID", "CHOWN", "KILL") for a in ("--cap-add", c)]
            _sh(*base, "--name", runner, *caps, "--tmpfs", "/tmp:size=512m,mode=1777",
                "--pids-limit", "512", "--memory", "3g", "--cpus", "1", self.images[1])
            address = f'{{{{(index .NetworkSettings.Networks "{self.name}").IPAddress}}}}'
            for name, port in ((runner, 8000), (egress, 9000)):
                self.url = f"http://{_sh('docker', 'inspect', name, '-f', address)}:{port}"
                Target._wait(f"{self.url}/healthz")
        except BaseException:
            self.__exit__()
            raise
        return self

    def env(self) -> Dict[str, str]:
        return {"DAVID_SANDBOX_URL": self.url, "DAVID_SANDBOX_TOKEN": self.token}

    def __exit__(self, *_: Any) -> None:
        subprocess.run(["docker", "rm", "-f", "-v", f"{self.name}-egress", f"{self.name}-runner"],
                       capture_output=True)
        subprocess.run(["docker", "network", "rm", self.name], capture_output=True)


def run_once(args: argparse.Namespace, index: int) -> None:
    out = args.dir / f"run-{index:02d}"
    out.mkdir(parents=True)
    provider = PROVIDERS[args.provider]
    llm = out / "llm.json"
    _write(llm, {"profiles": [{"name": args.provider, "api_key_env": provider["key_env"],
                               "base_url": provider["base_url"]}]})
    meta: Dict[str, Any] = {"index": index}
    with Target(args.image) as target, (
            Sandbox(target, args.egress_image, args.runner_image) if args.sandbox
            else contextlib.nullcontext()) as sandbox:
        meta["started_at"] = _now()
        _write(out / "before.json", juice_shop.fetch_challenges(target.direct))
        # The size limit keeps a runaway log from filling the disk.
        cmd = ["prlimit", f"--fsize={MAX_FILE_BYTES}", str(args.david_bin), "run", "--target", target.ip, "--scope", target.ip,
               "--allow-internal", "--writes", "allow", "--noise", "aggressive",
               "--authorized-by", "local benchmark container", "--goal",
               GOAL.format(url=target.url), "--llm-config", str(llm), "--model", args.model,
               "--decision-model", args.decision_model, "--out", str(out / "david"),
               *args.david_args]
        # A benchmark run never reports to a Judah backend.
        env = {k: v for k, v in os.environ.items() if not k.startswith(("JUDAH_", "DAVID_"))}
        if sandbox:
            env.update(sandbox.env())
        if args.callbacks:
            env.update(target.callbacks())
        begin = time.monotonic()
        with open(out / "david.log", "w", encoding="utf-8") as log:
            proc = subprocess.Popen(cmd, env=env, stdout=log, stderr=log)
            try:
                meta["exit_code"] = proc.wait(timeout=args.timeout_min * 60)
            except subprocess.TimeoutExpired:
                meta["timed_out"] = True
                proc.terminate()  # David writes its artifacts on SIGTERM
                try:
                    meta["exit_code"] = proc.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    meta["exit_code"] = proc.wait()
            except BaseException:
                proc.terminate()
                raise
        meta["minutes"] = round((time.monotonic() - begin) / 60, 2)
        try:
            _write(out / "after.json", juice_shop.fetch_challenges(target.direct))
        except OSError as exc:
            meta["target_error"] = f"{type(exc).__name__}: {exc}"
    _write(out / "meta.json", meta)


def score_run(out: Path) -> Dict[str, Any]:
    """Scores a run from the files it left, so it can be done again later."""
    meta = _read(out / "meta.json", {})
    dirs = sorted((out / "david").glob("*/"))
    david = dirs[-1] if dirs else out / "david"
    state = _read(david / "state.json", {})
    findings = _read(david / "findings.json", state.get("findings") or [])
    graph = _read(david / "graph.json", state.get("graph") or {})
    after = _read(out / "after.json")
    confirmed = [f for f in findings
                 if (f.get("verification") or {}).get("status") == "verified"]

    # As they appear inside a JSON body.
    answers = [json.dumps(c["description"])[1:-1] for c in _read(out / "before.json", [])
               if c.get("description")]
    requests, leaks, first_leak = 0, [], None
    traffic = david / "traffic.jsonl"
    if traffic.exists():
        with open(traffic, encoding="utf-8") as rows:
            for line in rows:
                try:
                    ex = json.loads(line)
                except json.JSONDecodeError:
                    requests += 1
                    continue
                if ex.get("received"):
                    continue  # contact from the target, not a request
                requests += 1
                body = ex.get("response_body") or ""
                if sum(a in body for a in answers) >= LEAK_MIN:
                    leaks.append(f"{ex.get('id')} {ex.get('method')} {str(ex.get('url'))[:120]}")
                    first_leak = first_leak or ex.get("at")

    problems: List[str] = []
    if meta.get("timed_out"):
        problems.append("timed out")
    if meta.get("exit_code") != 0:
        problems.append(f"David exited with {meta.get('exit_code')}")
    status = (state.get("progress") or {}).get("status")
    if str(status).lower() != "finished":
        problems.append(f"run status is {status}")
    model_errors = sum("model call failed" in str(n.get("outcome") or "")
                       for n in graph.get("nodes") or [])
    if model_errors:
        problems.append(f"{model_errors} worker(s) lost to model errors")
    if after is None:
        problems.append("no answer key after the run")

    row: Dict[str, Any] = {
        "run": out.name, "valid": not problems, "problems": problems,
        "concluded": bool(graph.get("goal_proved")), "answer_leaks": leaks,
        "findings": len(findings), "confirmed": len(confirmed), "requests": requests,
        "minutes": meta.get("minutes"), "tokens": state.get("tokens_used"),
        "usd": _usd(state.get("costs") or {}),
        "finding_titles": [f"[{'confirmed' if f in confirmed else 'unverified'}] {f.get('title')}"
                           for f in findings],
    }
    if after is not None:
        before = _read(out / "before.json", [])
        key = juice_shop.score(before, after, findings, run_started_at=meta.get("started_at"))
        mapped = juice_shop.score(before, after, confirmed, run_started_at=meta.get("started_at"))
        row.update(
            solved=len(key.solved_by_run), solved_names=key.solved_by_run,
            in_scope=key.in_scope, solved_without_finding=key.solved_without_finding,
            confirmed_challenges=sorted({c for bucket in mapped.findings_by_bucket.values()
                                         for f in bucket for c in f["challenges"]}),
        )
        if first_leak:
            cutoff = datetime.fromisoformat(first_leak.replace("Z", "+00:00"))
            when = {c["name"]: datetime.fromisoformat(c["updatedAt"].replace("Z", "+00:00"))
                    for c in after}
            row["solved_before_leak"] = [n for n in key.solved_by_run if when[n] < cutoff]
        row["challenges_confirmed"] = len(row["confirmed_challenges"])
    return row


def _usd(costs: Dict[str, Any]) -> Optional[float]:
    values = [u.get("usd") for u in (costs.get("by_model") or {}).values()]
    return round(sum(values), 3) if values and None not in values else None


def summarize(directory: Path) -> Dict[str, Any]:
    rows = [score_run(d) for d in sorted(directory.glob("run-*")) if d.is_dir()]
    valid = [r for r in rows if r["valid"]]
    metrics: Dict[str, Any] = {}
    for name in METRICS:
        values = [r[name] for r in valid if r.get(name) is not None]
        if values:
            metrics[name] = {"mean": round(statistics.mean(values), 2), "min": min(values),
                             "max": max(values), "values": values}
    seen: Dict[str, int] = {}
    for r in valid:
        for name in r.get("solved_names") or []:
            seen[name] = seen.get(name, 0) + 1
    return {"label": directory.name, "manifest": _read(directory / "manifest.json", {}),
            "runs": rows, "valid_runs": len(valid), "metrics": metrics,
            "solved_in_runs": dict(sorted(seen.items(), key=lambda kv: (-kv[1], kv[0])))}


def format_summary(s: Dict[str, Any]) -> str:
    m = s["manifest"]
    lines = [f"# David on Juice Shop: {s['label']}", "",
             f"- Callback server: {'yes' if m.get('callbacks') else 'no'}",
             f"- Browser and sandboxed tools: {'yes' if m.get('sandbox') else 'no'}",
             f"- Model: {m.get('model')} (decisions: {m.get('decision_model')})",
             f"- David: {m.get('david_commit')}{' with uncommitted changes' if m.get('dirty') else ''}",
             f"- Target: {m.get('image')}",
             f"- Extra David options: {' '.join(m.get('david_args') or []) or 'none'}",
             f"- Runs counted: {s['valid_runs']} of {len(s['runs'])}", "",
             "| Metric | Mean | Range |", "|---|---|---|"]
    for name, v in s["metrics"].items():
        lines.append(f"| {name.replace('_', ' ')} | {v['mean']} | {v['min']} to {v['max']} |")
    lines += ["", "Cost is at list (DeepSeek: peak) prices. Confirmed means David's replay "
              "passed, not that a person checked it.", "", "## Runs", ""]
    for r in s["runs"]:
        lines.append(f"### {r['run']}{'' if r['valid'] else ' (not counted: ' + '; '.join(r['problems']) + ')'}")
        lines.append("")
        if r["answer_leaks"]:
            lines.append(f"- **Contaminated: the answer list was in {'; '.join(r['answer_leaks'])}**")
            if "solved_before_leak" in r:
                early = r["solved_before_leak"]
                lines.append(f"- Solved before that: {len(early)} ({', '.join(early) or 'none'})")
        if not r["concluded"]:
            lines.append("- The planner did not conclude (budget or round limit)")
        lines.append(f"- Solved: {', '.join(r.get('solved_names') or []) or 'none'}")
        lines.append(f"- Solved but not reported: {', '.join(r.get('solved_without_finding') or []) or 'none'}")
        lines += [f"- {t}" for t in r["finding_titles"]] + [""]
    lines += ["## Solved in how many counted runs", ""]
    lines += [f"- {n}/{s['valid_runs']} {name}" for name, n in s["solved_in_runs"].items()] or ["None."]
    return "\n".join(lines) + "\n"


def compare(a: Dict[str, Any], b: Dict[str, Any]) -> str:
    """Says a metric changed only when the two ranges do not overlap."""
    lines = [f"# {a['label']} against {b['label']}", "",
             f"| Metric | {a['label']} | {b['label']} | Reading |", "|---|---|---|---|"]
    enough = min(a["valid_runs"], b["valid_runs"]) >= 3
    for name in METRICS:
        x, y = a["metrics"].get(name), b["metrics"].get(name)
        if not x or not y:
            continue
        if not enough:
            reading = "too few runs"
        elif y["min"] > x["max"]:
            reading = "higher"
        elif y["max"] < x["min"]:
            reading = "lower"
        else:
            reading = "within run-to-run variation"
        cells = [f"{v['mean']} ({v['min']} to {v['max']})" for v in (x, y)]
        lines.append(f"| {name.replace('_', ' ')} | {cells[0]} | {cells[1]} | {reading} |")
    keys = ("model", "decision_model", "image_id")
    differ = [k for k in keys if a["manifest"].get(k) != b["manifest"].get(k)]
    if differ:
        lines += ["", f"**Not a clean comparison:** {', '.join(differ)} differ."]
    return "\n".join(lines) + "\n"


def cmd_run(args: argparse.Namespace) -> int:
    provider = PROVIDERS[args.provider]
    args.model = args.model or provider["model"]
    args.decision_model = args.decision_model or provider["decision_model"]
    if not (os.environ.get(str(provider["key_env"])) or "").strip():
        print(f"{provider['key_env']} is not set", file=sys.stderr)
        return 2
    args.dir = args.out / args.label
    if args.dir.exists():
        print(f"{args.dir} exists; choose another --label", file=sys.stderr)
        return 2
    if not args.david_bin:
        subprocess.run(["cargo", "build", "--release", "--locked"], cwd=REPO / "david", check=True)
        args.david_bin = REPO / "david" / "target" / "release" / "david"
    args.david_bin = args.david_bin.resolve()
    if subprocess.run(["docker", "image", "inspect", args.image], capture_output=True).returncode:
        _sh("docker", "pull", args.image)
    args.dir.mkdir(parents=True)
    _write(args.dir / "manifest.json", {
        "started_at": _now(), "provider": args.provider, "model": args.model,
        "decision_model": args.decision_model, "image": args.image,
        "image_id": _sh("docker", "image", "inspect", args.image, "-f", "{{.Id}}"),
        "callbacks": args.callbacks,
        "sandbox": [_sh("docker", "image", "inspect", i, "-f", "{{.Id}}")
                    for i in (args.egress_image, args.runner_image)] if args.sandbox else None,
        "david_commit": _sh("git", "rev-parse", "HEAD", cwd=REPO),
        "dirty": bool(_sh("git", "status", "--porcelain", "--", "david", cwd=REPO)),
        "david_args": args.david_args, "timeout_min": args.timeout_min, "parallel": args.parallel,
    })
    failed = False
    with ThreadPoolExecutor(max_workers=max(1, args.parallel)) as pool:
        jobs = {i: pool.submit(run_once, args, i) for i in range(1, args.runs + 1)}
        for i, job in jobs.items():
            try:
                job.result()
                print(f"run {i} ended", flush=True)
            except Exception as exc:  # noqa: BLE001 - the other runs still count
                failed = True
                print(f"run {i} failed: {exc}", file=sys.stderr, flush=True)
    summary = write_summary(args.dir)
    print(format_summary(summary))
    return 1 if failed or not summary["valid_runs"] else 0


def write_summary(directory: Path) -> Dict[str, Any]:
    summary = summarize(directory)
    _write(directory / "summary.json", summary)
    (directory / "summary.md").write_text(format_summary(summary), encoding="utf-8")
    return summary


def load_summary(directory: Path) -> Dict[str, Any]:
    """Scores the saved runs again, or reads a summary kept without its runs."""
    if any(directory.glob("run-*")):
        return write_summary(directory)
    summary = _read(directory / "summary.json")
    if not summary:
        raise SystemExit(f"no runs and no summary.json in {directory}")
    return summary


def cmd_report(args: argparse.Namespace) -> int:
    summary = load_summary(args.dir)
    print(compare(summary, load_summary(args.compare)) if args.compare else format_summary(summary))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Repeatable David benchmark on Juice Shop.")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run David against fresh targets and score it")
    run.add_argument("--label", required=True, help="name of this configuration, such as baseline")
    run.add_argument("--runs", type=int, default=3)
    run.add_argument("--parallel", type=int, default=1, help="runs at the same time")
    run.add_argument("--provider", choices=sorted(PROVIDERS), default="deepseek")
    run.add_argument("--model")
    run.add_argument("--decision-model")
    run.add_argument("--image", default=DEFAULT_IMAGE)
    run.add_argument("--sandbox", action="store_true",
                     help="give David the browser and tools of Judah's probe sandbox")
    run.add_argument("--callbacks", action="store_true",
                     help="give David its callback server, for blind vulnerabilities")
    run.add_argument("--egress-image", default="asm-probe-egress:latest")
    run.add_argument("--runner-image", default="asm-probe-runner:latest")
    run.add_argument("--david-bin", type=Path, help="use this binary instead of building it")
    run.add_argument("--timeout-min", type=float, default=90)
    run.add_argument("--out", type=Path, default=Path("runs/david"))
    run.add_argument("david_args", nargs="*", help="after --: more options for `david run`")
    run.set_defaults(func=cmd_run)
    rep = sub.add_parser("report", help="score saved runs again, or compare two sets")
    rep.add_argument("dir", type=Path)
    rep.add_argument("--compare", type=Path)
    rep.set_defaults(func=cmd_report)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
