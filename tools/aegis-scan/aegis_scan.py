#!/usr/bin/env python3
"""aegis-scan: run an Aegis Prowl dynamic scan from a CI pipeline.

Queues a scan of a running app on the Judah platform, waits for it, saves the
results, and exits with a code a pipeline can gate on:

    0  the scan finished and no new verified finding is at or above --fail-on
    2  one or more new verified findings are at or above --fail-on
    1  the scan errored, was refused, timed out, or (with --fail-on-incomplete)
       did not finish its assessment

Unverified findings never fail the build, and neither do findings that were
already known before this scan (baseline), unless --include-baseline is set.

Standard library only, so it runs on any CI image with Python 3.9+.

    export AEGIS_API_URL=https://asm.example.com     # platform URL
    export AEGIS_API_KEY=tfasm_...                   # key with pipeline:scan
    python aegis_scan.py run --target https://pr-42.preview.example.com --out aegis-results
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS = 0, 1, 2
SEVERITIES = ("info", "low", "medium", "high", "critical")
API_PREFIX = "/api/v1"
TERMINAL = {"completed", "blocked", "cancelled"}


class ApiError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status
        self.detail = detail


class Client:
    def __init__(self, base_url: str, api_key: str, *, timeout: float = 30.0):
        base = base_url.rstrip("/")
        self.base = base if base.endswith(API_PREFIX) else base + API_PREFIX
        self.api_key = api_key
        self.timeout = timeout

    def request(self, method: str, path: str, body: Optional[dict] = None, *, retries: int = 4) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(retries + 1):
            req = urllib.request.Request(self.base + path, data=data, method=method)
            req.add_header("X-API-Key", self.api_key)
            req.add_header("Accept", "application/json")
            req.add_header("User-Agent", "aegis-scan/1")
            if data is not None:
                req.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as exc:
                detail = _detail(exc)
                # Retry server-side and rate-limit errors; client errors are final.
                if exc.code in (429, 500, 502, 503, 504) and attempt < retries:
                    time.sleep(min(2 ** attempt * 2, 30))
                    continue
                raise ApiError(exc.code, detail) from None
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                if attempt < retries:
                    time.sleep(min(2 ** attempt * 2, 30))
                    continue
                raise ApiError(0, f"cannot reach {self.base}: {exc}") from None
        raise ApiError(0, "unreachable")


def _detail(exc: urllib.error.HTTPError) -> str:
    try:
        payload = json.loads(exc.read() or b"{}")
        detail = payload.get("detail")
        return detail if isinstance(detail, str) else json.dumps(detail)
    except Exception:
        return exc.reason or "error"


# ---------------------------------------------------------------------------
# Gate and report (pure, unit-tested)
# ---------------------------------------------------------------------------

def failing_findings(results: dict, fail_on: str, *, include_baseline: bool = False) -> list[dict]:
    if fail_on == "none":
        return []
    floor = SEVERITIES.index(fail_on)
    out = []
    for finding in results.get("findings") or []:
        severity = str(finding.get("severity") or "info").lower()
        rank = SEVERITIES.index(severity) if severity in SEVERITIES else 0
        if not finding.get("verified") or rank < floor:
            continue
        if finding.get("baseline") and not include_baseline:
            continue
        out.append(finding)
    return out


def gate(results: dict, *, fail_on: str, fail_on_incomplete: bool,
         include_baseline: bool = False) -> tuple[int, str]:
    status = results.get("status")
    failing = failing_findings(results, fail_on, include_baseline=include_baseline)
    if failing:
        return EXIT_FINDINGS, f"{len(failing)} new verified finding(s) at or above {fail_on}"
    if status == "completed":
        return EXIT_CLEAN, "Scan completed with no new verified findings at or above the threshold"
    reason = results.get("stop_reason") or status or "unknown"
    if fail_on_incomplete or status == "cancelled":
        return EXIT_ERROR, f"Scan did not complete ({status}): {reason}"
    return EXIT_CLEAN, f"Scan did not complete ({status}): {reason}. Not failing (--fail-on-incomplete is off)"


def _cell(text: Any) -> str:
    return str(text or "").replace("|", "\\|").replace("\n", " ")


def render_markdown(results: dict, verdict: str, *, platform_url: str = "") -> str:
    counts = results.get("counts") or {}
    lines = [
        "## Aegis Prowl dynamic scan",
        "",
        f"**Target:** {results.get('target')}  ",
        f"**Status:** {results.get('status')} · profile `{results.get('profile')}` · "
        f"{results.get('turns')} turn(s) · ${results.get('spent_usd', 0):.2f} spent  ",
        f"**Result:** {verdict}",
        "",
        f"Findings: {counts.get('total', 0)} total, {counts.get('verified', 0)} verified, "
        f"{counts.get('new_verified', 0)} new verified, {counts.get('baseline', 0)} already known.",
        "",
    ]
    if results.get("stop_reason"):
        lines += [f"> Stopped: {_cell(results['stop_reason'])}", ""]
    findings = results.get("findings") or []
    if findings:
        lines += ["| Severity | Finding | Proof | New | URL |", "|---|---|---|---|---|"]
        for f in findings:
            title = _cell(f.get("title"))
            if platform_url and f.get("platform_path"):
                title = f"[{title}]({platform_url.rstrip('/')}{f['platform_path']})"
            proof = "verified" if f.get("verified") else (f.get("verification_level") or "unverified")
            lines.append(f"| {f.get('severity')} | {title} | {proof} | "
                         f"{'no' if f.get('baseline') else 'yes'} | {_cell(f.get('url'))} |")
        lines.append("")
    lines.append("Evidence and reproduction steps are on the platform, not in CI output.")
    return "\n".join(lines) + "\n"


def default_idempotency_key(target: str, profile: str) -> Optional[str]:
    """Same CI run + attempt + target = same scan, so a retried step doesn't double-scan."""
    run_id = os.environ.get("GITHUB_RUN_ID") or os.environ.get("CI_PIPELINE_ID") or os.environ.get("BUILD_ID")
    if not run_id:
        return None
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT") or os.environ.get("CI_JOB_ID") or "1"
    digest = hashlib.sha256(f"{target}|{profile}".encode()).hexdigest()[:12]
    return f"ci-{run_id}-{attempt}-{digest}"


def ci_context() -> dict:
    env = os.environ
    context: dict[str, Any] = {}
    if env.get("GITHUB_REPOSITORY"):
        context["repository"] = env["GITHUB_REPOSITORY"]
        context["ref"] = env.get("GITHUB_HEAD_REF") or env.get("GITHUB_REF")
        context["commit_sha"] = env.get("GITHUB_SHA")
        if env.get("GITHUB_SERVER_URL") and env.get("GITHUB_RUN_ID"):
            context["run_url"] = (f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}"
                                  f"/actions/runs/{env['GITHUB_RUN_ID']}")
        ref = env.get("GITHUB_REF", "")
        if ref.startswith("refs/pull/"):
            number = ref.split("/")[2]
            if number.isdigit():
                context["pr_number"] = int(number)
    elif env.get("CI_PROJECT_PATH"):
        context["repository"] = env["CI_PROJECT_PATH"]
        context["ref"] = env.get("CI_COMMIT_REF_NAME")
        context["commit_sha"] = env.get("CI_COMMIT_SHA")
        context["run_url"] = env.get("CI_PIPELINE_URL")
        if (env.get("CI_MERGE_REQUEST_IID") or "").isdigit():
            context["pr_number"] = int(env["CI_MERGE_REQUEST_IID"])
    return {k: v for k, v in context.items() if v}


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def _log(message: str) -> None:
    print(f"[aegis-scan] {message}", flush=True)


def _write_outputs(out: Path, results: dict, sarif: Optional[dict], markdown: str) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=2))
    if sarif is not None:
        (out / "results.sarif").write_text(json.dumps(sarif, indent=2))
    (out / "report.md").write_text(markdown)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(markdown)


def wait_for(client: Client, job_id: str, *, timeout: float, interval: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while True:
        status = client.request("GET", f"/pipeline/scans/{job_id}")
        summary = (status.get("status"), status.get("turns"))
        if summary != last:
            _log(f"status={status.get('status')} turns={status.get('turns')}/{status.get('max_turns')} "
                 f"spent=${status.get('spent_usd', 0):.2f}")
            last = summary
        if status.get("terminal") or status.get("status") in TERMINAL:
            return status
        if time.monotonic() >= deadline:
            raise TimeoutError(f"scan {job_id} still {status.get('status')} after {int(timeout)}s")
        time.sleep(interval)


def cmd_run(args: argparse.Namespace) -> int:
    url = args.api_url or os.environ.get("AEGIS_API_URL")
    key = os.environ.get(args.api_key_env)
    if not url or not key:
        _log(f"Set AEGIS_API_URL (or --api-url) and {args.api_key_env}")
        return EXIT_ERROR
    client = Client(url, key)
    out = Path(args.out)
    body: dict[str, Any] = {"target": args.target, "profile": args.profile, "scope": args.scope or []}
    idem = args.idempotency_key or default_idempotency_key(args.target, args.profile)
    if idem:
        body["idempotency_key"] = idem
    if args.max_spend_usd:
        body["max_spend_usd"] = args.max_spend_usd
    if args.max_seconds:
        body["max_seconds"] = args.max_seconds
    context = ci_context()
    if context:
        body["context"] = context

    try:
        job = client.request("POST", "/pipeline/scans", body, retries=2)
    except ApiError as exc:
        _log(f"Scan was not queued: {exc.detail}")
        return EXIT_ERROR
    job_id = job["job_id"]
    _log(f"{'Queued' if job.get('created', True) else 'Reusing'} scan {job_id} for {args.target}")
    # Wait a little longer than the server's own cap so a finished scan is seen.
    wait = (args.wait_seconds if args.wait_seconds is not None
            else float(job.get("max_total_seconds") or 900) + 300)
    stopped_early = False
    try:
        wait_for(client, job_id, timeout=wait, interval=args.poll_seconds)
    except (TimeoutError, KeyboardInterrupt) as exc:
        stopped_early = True
        _log(f"Stopping: {exc or 'interrupted'}; cancelling scan {job_id}")
        try:
            client.request("POST", f"/pipeline/scans/{job_id}/cancel", retries=1)
        except ApiError as cancel_exc:
            _log(f"Cancel failed: {cancel_exc.detail}")
    except ApiError as exc:
        _log(f"Lost track of scan {job_id}: {exc.detail}")
        return EXIT_ERROR

    try:
        results = client.request("GET", f"/pipeline/scans/{job_id}/results?format=json")
        sarif = client.request("GET", f"/pipeline/scans/{job_id}/results?format=sarif")
    except ApiError as exc:
        _log(f"Could not download results: {exc.detail}")
        return EXIT_ERROR
    code, verdict = gate(results, fail_on=args.fail_on, fail_on_incomplete=args.fail_on_incomplete,
                         include_baseline=args.include_baseline)
    if stopped_early and code == EXIT_CLEAN:
        code, verdict = EXIT_ERROR, f"Gave up waiting for the scan; partial results only ({verdict})"
    _write_outputs(out, results, sarif, render_markdown(results, verdict, platform_url=url))
    for finding in failing_findings(results, args.fail_on, include_baseline=args.include_baseline):
        _log(f"FAIL {finding.get('severity')}: {finding.get('title')} ({finding.get('url')})")
    _log(f"{verdict}. Results in {out}/")
    return code


def cmd_gate(args: argparse.Namespace) -> int:
    """Re-apply the gate to a saved results.json (no network)."""
    results = json.loads(Path(args.results).read_text())
    code, verdict = gate(results, fail_on=args.fail_on, fail_on_incomplete=args.fail_on_incomplete,
                         include_baseline=args.include_baseline)
    _log(verdict)
    return code


def _gate_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--fail-on", choices=(*SEVERITIES, "none"), default="high",
                        help="Lowest severity of a new verified finding that fails the build (default: high)")
    parser.add_argument("--fail-on-incomplete", action="store_true",
                        help="Fail when the scan stops before finishing its assessment")
    parser.add_argument("--include-baseline", action="store_true",
                        help="Also fail on verified findings that were already known before this scan")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis-scan", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="Queue a scan, wait, save results, and gate")
    run.add_argument("--target", required=True, help="URL of the running app (preview, staging)")
    run.add_argument("--profile", choices=("pr", "nightly"), default="pr")
    run.add_argument("--scope", action="append", help="Extra host the app uses (repeatable)")
    run.add_argument("--api-url", help="Platform URL (default: $AEGIS_API_URL)")
    run.add_argument("--api-key-env", default="AEGIS_API_KEY", help="Env var holding the API key")
    run.add_argument("--out", default="aegis-results", help="Directory for results.json, .sarif, report.md")
    run.add_argument("--idempotency-key", help="Default: derived from the CI run id, attempt, and target")
    run.add_argument("--max-spend-usd", type=float, help="Lower the profile's spend cap")
    run.add_argument("--max-seconds", type=int, help="Lower the profile's time cap")
    run.add_argument("--wait-seconds", type=float, help="Give up and cancel after this long")
    run.add_argument("--poll-seconds", type=float, default=15.0)
    _gate_flags(run)
    run.set_defaults(func=cmd_run)
    check = sub.add_parser("gate", help="Apply the gate to a saved results.json")
    check.add_argument("results")
    _gate_flags(check)
    check.set_defaults(func=cmd_gate)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
