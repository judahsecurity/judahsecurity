"""aegis-scan CLI: gate rules, report, CI context, and a run against a fake server."""

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import aegis_scan  # noqa: E402

TARGET = "https://pr-42.preview.example.com"


def _finding(**kw):
    base = {"id": 1, "title": "SQL injection", "severity": "high", "verified": True,
            "baseline": False, "url": TARGET + "/search", "platform_path": "/vulnerabilities/1"}
    base.update(kw)
    return base


def _results(status="completed", findings=None, **kw):
    out = {"status": status, "target": TARGET, "profile": "pr", "turns": 1, "spent_usd": 0.4,
           "stop_reason": None, "counts": {}, "findings": findings or []}
    out.update(kw)
    return out


@pytest.mark.parametrize("finding,fail_on,expected", [
    (_finding(), "high", 2),
    (_finding(severity="critical"), "high", 2),
    (_finding(severity="medium"), "high", 0),
    (_finding(verified=False, severity="critical"), "info", 0),
    (_finding(baseline=True), "high", 0),
    (_finding(), "none", 0),
])
def test_gate_only_fails_on_new_verified_at_threshold(finding, fail_on, expected):
    code, _ = aegis_scan.gate(_results(findings=[finding]), fail_on=fail_on, fail_on_incomplete=False)
    assert code == expected


def test_gate_baseline_can_be_included():
    code, _ = aegis_scan.gate(_results(findings=[_finding(baseline=True)]), fail_on="high",
                              fail_on_incomplete=False, include_baseline=True)
    assert code == 2


def test_incomplete_scan_is_warning_unless_asked():
    blocked = _results(status="blocked", stop_reason="Assessment time budget reached")
    assert aegis_scan.gate(blocked, fail_on="high", fail_on_incomplete=False)[0] == 0
    assert aegis_scan.gate(blocked, fail_on="high", fail_on_incomplete=True)[0] == 1
    assert aegis_scan.gate(_results(status="cancelled"), fail_on="high", fail_on_incomplete=False)[0] == 1


def test_findings_beat_incomplete():
    blocked = _results(status="blocked", findings=[_finding()])
    assert aegis_scan.gate(blocked, fail_on="high", fail_on_incomplete=True)[0] == 2


def test_report_links_platform_and_escapes_pipes():
    md = aegis_scan.render_markdown(_results(findings=[_finding(title="a | b")]), "verdict",
                                    platform_url="https://asm.example.com")
    assert "[a \\| b](https://asm.example.com/vulnerabilities/1)" in md
    assert "Evidence and reproduction steps are on the platform" in md


def test_ci_context_from_github(monkeypatch):
    for name, value in {
        "GITHUB_REPOSITORY": "acme/app", "GITHUB_REF": "refs/pull/42/merge",
        "GITHUB_HEAD_REF": "feature", "GITHUB_SHA": "abc", "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_RUN_ID": "99", "GITHUB_RUN_ATTEMPT": "2",
    }.items():
        monkeypatch.setenv(name, value)
    assert aegis_scan.ci_context() == {
        "repository": "acme/app", "ref": "feature", "commit_sha": "abc", "pr_number": 42,
        "run_url": "https://github.com/acme/app/actions/runs/99",
    }
    key = aegis_scan.default_idempotency_key(TARGET, "pr")
    assert key.startswith("ci-99-2-") and key == aegis_scan.default_idempotency_key(TARGET, "pr")
    assert key != aegis_scan.default_idempotency_key(TARGET, "nightly")


class FakePlatform:
    """Minimal stand-in for /api/v1/pipeline/*."""

    def __init__(self, findings, *, final_status="completed", polls_before_done=1, fail_first_post=False):
        self.findings = findings
        self.final_status = final_status
        self.polls_left = polls_before_done
        self.fail_first_post = fail_first_post
        self.requests = []
        self.cancelled = False

    def status(self):
        done = self.polls_left <= 0
        status = "cancelled" if self.cancelled else (self.final_status if done else "running")
        return {"job_id": "job-1", "status": status, "terminal": status != "running",
                "turns": 1, "max_turns": 2, "spent_usd": 0.4, "max_total_seconds": 1,
                "target": TARGET, "profile": "pr", "stop_reason": None}

    def handle(self, method, path, body, headers):
        self.requests.append((method, path, body, headers.get("X-API-Key")))
        if headers.get("X-API-Key") != "tfasm_test":
            return 401, {"detail": "Invalid or expired API key"}
        if method == "POST" and path == "/api/v1/pipeline/scans":
            if self.fail_first_post:
                self.fail_first_post = False
                return 503, {"detail": "try again"}
            return 202, {**self.status(), "status": "queued", "terminal": False, "created": True}
        if method == "GET" and path == "/api/v1/pipeline/scans/job-1":
            self.polls_left -= 1
            return 200, self.status()
        if method == "POST" and path == "/api/v1/pipeline/scans/job-1/cancel":
            self.cancelled = True
            return 200, self.status()
        if path.startswith("/api/v1/pipeline/scans/job-1/results"):
            if path.endswith("format=sarif"):
                return 200, {"version": "2.1.0", "runs": [{"results": []}]}
            return 200, {**self.status(), "counts": {"total": len(self.findings)}, "findings": self.findings}
        return 404, {"detail": "not found"}


@pytest.fixture
def server():
    started = []

    def start(platform):
        class Handler(BaseHTTPRequestHandler):
            def _do(self, method):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                code, payload = platform.handle(method, self.path, body, self.headers)
                raw = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self._do("GET")

            def do_POST(self):
                self._do("POST")

            def log_message(self, *args):
                pass

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        started.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}"

    yield start
    for httpd in started:
        httpd.shutdown()


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(aegis_scan.time, "sleep", lambda s: None)
    for name in ("GITHUB_RUN_ID", "GITHUB_REPOSITORY", "GITHUB_STEP_SUMMARY", "CI_PIPELINE_ID",
                 "BUILD_ID", "CI_PROJECT_PATH"):
        monkeypatch.delenv(name, raising=False)


def _run(url, tmp_path, *extra):
    return aegis_scan.main(["run", "--target", TARGET, "--api-url", url, "--out", str(tmp_path / "out"),
                            "--poll-seconds", "0", *extra])


def test_run_end_to_end_fails_on_new_verified_finding(server, tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "tfasm_test")
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    platform = FakePlatform([_finding()], fail_first_post=True)
    code = _run(server(platform), tmp_path, "--scope", "https://api.preview.example.com")
    assert code == 2
    out = tmp_path / "out"
    assert json.loads((out / "results.json").read_text())["findings"][0]["title"] == "SQL injection"
    assert json.loads((out / "results.sarif").read_text())["version"] == "2.1.0"
    assert "SQL injection" in (out / "report.md").read_text() and "SQL injection" in summary.read_text()
    posts = [r for r in platform.requests if r[0] == "POST" and r[1].endswith("/scans")]
    assert len(posts) == 2  # retried after 503
    assert posts[-1][2]["scope"] == ["https://api.preview.example.com"]


def test_run_clean_exit(server, tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "tfasm_test")
    assert _run(server(FakePlatform([_finding(severity="low")])), tmp_path) == 0


def test_run_bad_key_is_error_not_retried(server, tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "tfasm_wrong")
    platform = FakePlatform([])
    assert _run(server(platform), tmp_path) == 1
    assert len(platform.requests) == 1


def test_run_timeout_cancels_and_errors(server, tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "tfasm_test")
    platform = FakePlatform([], polls_before_done=10**6)
    assert _run(server(platform), tmp_path, "--wait-seconds", "0") == 1
    assert platform.cancelled
    assert (tmp_path / "out" / "results.json").exists()


def test_missing_config_is_error(tmp_path, monkeypatch):
    monkeypatch.delenv("AEGIS_API_KEY", raising=False)
    monkeypatch.delenv("AEGIS_API_URL", raising=False)
    assert aegis_scan.main(["run", "--target", TARGET, "--out", str(tmp_path)]) == 1
