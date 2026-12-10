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

Source-aware scans (optional): --source . uploads the app's code so Prowl maps
routes from it and reports findings at file:line; --diff-base origin/main tests
the files this change touched first; --leads semgrep.json turns static-analysis
hits into hypotheses Prowl must prove against the running app.
"""

from __future__ import annotations

import argparse
import fnmatch
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS = 0, 1, 2
SEVERITIES = ("info", "low", "medium", "high", "critical")
API_PREFIX = "/api/v1"
TERMINAL = {"completed", "blocked", "cancelled"}

# Mirrors the server's limits (source_store, pipeline_scans) so problems show up here.
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_ARCHIVE_FILES = 50_000
MAX_CHANGED_FILES = 2000
MAX_LEADS = 200
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "env", "__pycache__",
    "dist", "build", ".next", "out", "target", ".tox", ".mypy_cache", ".pytest_cache",
    "coverage", "site-packages", ".gradle", ".idea", ".vscode",
    "tests", "test", "__tests__", "spec", "e2e", "cypress", "fixtures", "testdata",
})
# Never uploaded, even if committed: the scan needs routes and handlers, not secrets.
SECRET_PATTERNS = (
    ".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", ".npmrc", ".pypirc", ".netrc",
    "credentials", "credentials.*", "*.tfstate", "*.tfstate.*", "*.tfvars", "secrets.*",
    "*.sqlite", "*.sqlite3", "*.db",
)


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

    def request(self, method: str, path: str, body: Optional[dict] = None, *, retries: int = 4,
                raw: Optional[bytes] = None, content_type: str = "application/json") -> Any:
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        for attempt in range(retries + 1):
            req = urllib.request.Request(self.base + path, data=data, method=method)
            req.add_header("X-API-Key", self.api_key)
            req.add_header("Accept", "application/json")
            req.add_header("User-Agent", "aegis-scan/1")
            if data is not None:
                req.add_header("Content-Type", content_type)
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
# Source, diff, and leads (pure, unit-tested)
# ---------------------------------------------------------------------------

def _is_secret(name: str) -> bool:
    lower = name.lower()
    return any(fnmatch.fnmatch(lower, pattern) for pattern in SECRET_PATTERNS)


def _looks_binary(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return b"\0" in fh.read(8192)
    except OSError:
        return True


def build_source_archive(root: Path) -> tuple[bytes, dict]:
    """Pack the app's source as .tar.gz: text files only, no dependencies, tests, or secrets."""
    root = root.resolve()
    if not root.is_dir():
        raise ValueError(f"{root} is not a directory")
    stats = {"files": 0, "skipped_secrets": 0, "skipped_large": 0, "skipped_binary": 0}
    buf = io.BytesIO()
    # Fixed mtime and ordering: the same tree gives the same archive.
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames
                                 if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
            for name in sorted(filenames):
                path = Path(dirpath) / name
                if path.is_symlink() or not path.is_file():
                    continue
                if _is_secret(name):
                    stats["skipped_secrets"] += 1
                    continue
                size = path.stat().st_size
                if size > MAX_FILE_BYTES:
                    stats["skipped_large"] += 1
                    continue
                if _looks_binary(path):
                    stats["skipped_binary"] += 1
                    continue
                if stats["files"] >= MAX_ARCHIVE_FILES:
                    raise ValueError(f"more than {MAX_ARCHIVE_FILES} source files; point --source at the app")
                info = tarfile.TarInfo(path.relative_to(root).as_posix())
                info.size, info.mode, info.mtime = size, 0o644, 0
                with open(path, "rb") as fh:
                    tar.addfile(info, fh)
                stats["files"] += 1
    data = buf.getvalue()
    if stats["files"] == 0:
        raise ValueError(f"no source files found under {root}")
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError(f"source archive is {len(data) // (1024 * 1024)} MiB; the limit is "
                         f"{MAX_UPLOAD_BYTES // (1024 * 1024)} MiB. Point --source at the app's own directory")
    stats["bytes"] = len(data)
    return data, stats


def _git(cwd: Path, *args: str) -> Optional[str]:
    try:
        done = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def changed_files(source: Path, base: str) -> Optional[list[str]]:
    """Files this change touched, relative to --source. None if git can't tell."""
    if base.startswith("-"):
        return None
    # --relative keeps paths relative to --source and drops files outside it.
    for spec in (f"{base}...HEAD", base):
        out = _git(source, "diff", "--name-only", "--relative", "--diff-filter=ACMR", spec, "--")
        if out is not None:
            return [line.strip() for line in out.splitlines() if line.strip()]
    return None


_SEVERITY_RANK = {"critical": 4, "high": 3, "error": 3, "medium": 2, "warning": 2, "moderate": 2,
                  "low": 1, "note": 1, "info": 0, "informational": 0}
_LOCATION = re.compile(r"^(?P<file>[^:\s]+?)(?::(?P<line>\d+))?(?:[:\s].*)?$")


def _relative(file: str, source: Optional[Path]) -> str:
    """Make a lead's path relative to --source (tools often report absolute or repo-root paths)."""
    file = file.replace("\\", "/")
    if file.startswith("file://"):
        file = file[len("file://"):]
    if source is not None:
        root = source.resolve()
        candidate = Path(file)
        if candidate.is_absolute():
            try:
                return candidate.resolve().relative_to(root).as_posix()
            except ValueError:
                return file
        # Repo-root relative path while --source is a subdirectory.
        prefix = _git(root, "rev-parse", "--show-prefix")
        if prefix and prefix.strip() and file.startswith(prefix.strip()):
            return file[len(prefix.strip()):]
    while file.startswith("./"):
        file = file[2:]
    return file


def _semgrep_leads(doc: dict) -> list[dict]:
    leads = []
    for hit in doc.get("results") or []:
        extra = hit.get("extra") or {}
        meta = extra.get("metadata") or {}
        category = meta.get("vulnerability_class") or meta.get("cwe") or meta.get("category") or ""
        if isinstance(category, list):
            category = category[0] if category else ""
        leads.append({"file": hit.get("path"), "line": (hit.get("start") or {}).get("line"),
                      "rule": hit.get("check_id"), "category": str(category),
                      "message": extra.get("message"), "severity": extra.get("severity"), "tool": "semgrep"})
    return leads


def _sarif_leads(doc: dict) -> list[dict]:
    leads = []
    for run in doc.get("runs") or []:
        tool = (((run.get("tool") or {}).get("driver") or {}).get("name") or "sarif")[:40]
        for result in run.get("results") or []:
            locations = result.get("locations") or []
            physical = (locations[0].get("physicalLocation") or {}) if locations else {}
            uri = (physical.get("artifactLocation") or {}).get("uri")
            line = (physical.get("region") or {}).get("startLine")
            props = result.get("properties") or {}
            severity = props.get("security-severity") or result.get("level")
            if isinstance(severity, (int, float)) or (isinstance(severity, str) and _is_number(severity)):
                score = float(severity)
                severity = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
            leads.append({"file": uri, "line": line, "rule": result.get("ruleId"),
                          "message": (result.get("message") or {}).get("text"),
                          "severity": severity, "tool": tool})
    return leads


def _is_number(text: str) -> bool:
    try:
        float(text)
        return True
    except ValueError:
        return False


def _generic_leads(items: list) -> list[dict]:
    """Aegis /code-scan findings.json, or any list of {file|path|location, line, ...}."""
    leads = []
    for item in items:
        if not isinstance(item, dict):
            continue
        location = item.get("location")
        file = item.get("file") or item.get("path")
        line = item.get("line") or item.get("start_line")
        if isinstance(location, dict):
            file = file or location.get("path") or location.get("file")
            line = line or location.get("line") or location.get("start_line")
        elif isinstance(location, str) and not file:
            match = _LOCATION.match(location.strip())
            if match:
                file, line = match.group("file"), line or match.group("line")
        leads.append({"file": file, "line": line or 1, "rule": item.get("rule") or item.get("id"),
                      "category": item.get("category"), "title": item.get("title"),
                      "message": item.get("message") or item.get("exploit_scenario") or item.get("evidence"),
                      "severity": item.get("severity"), "tool": item.get("tool") or "aegis-code-scan"})
    return leads


def parse_leads(doc: Any, *, source: Optional[Path] = None) -> list[dict]:
    """Semgrep JSON, SARIF, or a findings list → the platform's lead shape."""
    if isinstance(doc, dict) and "runs" in doc:
        raw = _sarif_leads(doc)
    elif isinstance(doc, dict) and isinstance(doc.get("results"), list):
        raw = _semgrep_leads(doc)
    elif isinstance(doc, dict) and isinstance(doc.get("findings"), list):
        raw = _generic_leads(doc["findings"])
    elif isinstance(doc, list):
        raw = _generic_leads(doc)
    else:
        raise ValueError("unrecognised leads file: expected Semgrep JSON, SARIF, or a findings list")
    leads = []
    for lead in raw:
        try:
            line = int(lead.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        if not lead.get("file") or line < 1:
            continue
        lead = {k: str(v) for k, v in lead.items() if v not in (None, "") and k != "line"}
        lead["file"] = _relative(lead["file"], source)
        lead["line"] = line
        leads.append(lead)
    return leads


def select_leads(leads: list[dict], changed: Optional[list[str]] = None, limit: int = MAX_LEADS) -> list[dict]:
    """Dedupe, then keep the most useful: in changed files first, then by severity."""
    seen, unique = set(), []
    for lead in leads:
        key = (lead["file"], lead["line"], lead.get("rule"))
        if key not in seen:
            seen.add(key)
            unique.append(lead)
    touched = set(changed or ())
    unique.sort(key=lambda lead: (lead["file"] not in touched,
                                  -_SEVERITY_RANK.get(str(lead.get("severity", "")).lower(), 1)))
    return unique[:limit]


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
        archive = _source_inputs(args, body)
    except (ValueError, OSError) as exc:
        _log(f"Scan was not queued: {exc}")
        return EXIT_ERROR

    try:
        job = client.request("POST", "/pipeline/scans", body, retries=2)
    except ApiError as exc:
        _log(f"Scan was not queued: {exc.detail}")
        return EXIT_ERROR
    job_id = job["job_id"]
    _log(f"{'Queued' if job.get('created', True) else 'Reusing'} scan {job_id} for {args.target}")
    if archive is not None and job.get("status") == "awaiting_source":
        try:
            uploaded = client.request("POST", f"/pipeline/scans/{job_id}/source", raw=archive,
                                      content_type="application/gzip", retries=2)
            _log(f"Uploaded source: {(uploaded.get('upload') or {}).get('files')} file(s)")
        except ApiError as exc:
            if exc.status != 409:  # 409: a retried upload already landed
                _log(f"Source upload failed: {exc.detail}; cancelling scan {job_id}")
                try:
                    client.request("POST", f"/pipeline/scans/{job_id}/cancel", retries=1)
                except ApiError:
                    pass
                return EXIT_ERROR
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


def _source_inputs(args: argparse.Namespace, body: dict) -> Optional[bytes]:
    """Fill body with with_source, changed_files, and leads; return the archive to upload."""
    if not args.source:
        if args.diff_base or args.leads:
            raise ValueError("--diff-base and --leads need --source")
        return None
    source = Path(args.source)
    archive, stats = build_source_archive(source)
    _log(f"Source: {stats['files']} file(s), {stats['bytes'] // 1024} KiB "
         f"(skipped {stats['skipped_secrets']} secret-looking, {stats['skipped_large']} large, "
         f"{stats['skipped_binary']} binary)")
    body["with_source"] = True
    changed: Optional[list[str]] = None
    if args.diff_base:
        changed = changed_files(source, args.diff_base)
        if changed is None:
            _log(f"Could not diff against {args.diff_base} (shallow clone? fetch it first); "
                 "scanning without change scoping")
        else:
            if len(changed) > MAX_CHANGED_FILES:
                _log(f"{len(changed)} changed files; sending the first {MAX_CHANGED_FILES}")
            body["changed_files"] = changed[:MAX_CHANGED_FILES]
            _log(f"Change touches {len(changed)} file(s) under {source}")
    if args.leads:
        leads: list[dict] = []
        for path in args.leads:
            leads += parse_leads(json.loads(Path(path).read_text()), source=source)
        chosen = select_leads(leads, changed)
        if len(chosen) < len(leads):
            _log(f"{len(leads)} static-analysis lead(s); sending {len(chosen)} (changed files and severity first)")
        body["leads"] = chosen
    return archive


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
    run.add_argument("--source", help="Upload the app's source from this directory (read, never run; "
                                      "deleted when the scan ends). Dependencies, tests, binaries, and "
                                      "secret-looking files are left out")
    run.add_argument("--diff-base", help="Git ref to diff against (e.g. origin/main); the changed files "
                                         "are tested first. Needs --source")
    run.add_argument("--leads", action="append", help="Static-analysis output to verify dynamically: "
                                                      "Semgrep JSON, SARIF, or Aegis findings.json "
                                                      "(repeatable). Needs --source")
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
