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
        self.uploaded = None
        self.upload_status = 200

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
            status = "awaiting_source" if body.get("with_source") else "queued"
            return 202, {**self.status(), "status": status, "terminal": False, "created": True}
        if method == "POST" and path == "/api/v1/pipeline/scans/job-1/source":
            if self.upload_status != 200:
                return self.upload_status, {"detail": "rejected"}
            self.uploaded = body
            return 200, {"status": "queued", "upload": {"files": 2}}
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
                raw_body = self.rfile.read(length) if length else b""
                if self.headers.get("Content-Type") == "application/json" and raw_body:
                    body = json.loads(raw_body)
                else:
                    body = raw_body or None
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


# ---------------------------------------------------------------------------
# Source, diff, and leads
# ---------------------------------------------------------------------------

def _tree(root: Path) -> Path:
    files = {
        "app/main.py": "from fastapi import FastAPI\n",
        "app/routes/orders.py": "def orders(): pass\n",
        "node_modules/lib/index.js": "x",
        "tests/test_main.py": "def test(): pass\n",
        ".env": "SECRET=1\n",
        "config/prod.env": "SECRET=1\n",
        "deploy/server.pem": "-----BEGIN-----\n",
        "static/logo.png": "\x89PNG\x00\x00",
    }
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (root / "big.js").write_bytes(b"a" * (aegis_scan.MAX_FILE_BYTES + 1))
    (root / "link.py").symlink_to("/etc/passwd")
    return root


def _names(data: bytes) -> list:
    import io
    import tarfile

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        return sorted(tar.getnames())


def test_source_archive_leaves_out_deps_tests_secrets_and_binaries(tmp_path):
    data, stats = aegis_scan.build_source_archive(_tree(tmp_path / "repo"))
    assert _names(data) == ["app/main.py", "app/routes/orders.py"]
    assert stats["skipped_secrets"] == 3 and stats["skipped_large"] == 1 and stats["skipped_binary"] == 1
    again, _ = aegis_scan.build_source_archive(tmp_path / "repo")
    assert again == data  # deterministic, so retries upload identical bytes


def test_source_archive_errors(tmp_path):
    with pytest.raises(ValueError):
        aegis_scan.build_source_archive(tmp_path / "missing")
    (tmp_path / "empty").mkdir()
    with pytest.raises(ValueError):
        aegis_scan.build_source_archive(tmp_path / "empty")


def _git(cwd, *args):
    import subprocess

    subprocess.run(["git", "-c", "user.email=ci@example.com", "-c", "user.name=ci", *args],
                   cwd=cwd, check=True, capture_output=True)


def test_changed_files_relative_to_source(tmp_path):
    repo = tmp_path / "repo"
    (repo / "svc").mkdir(parents=True)
    (repo / "svc" / "a.py").write_text("a\n")
    (repo / "README.md").write_text("r\n")
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    _git(repo, "checkout", "-qb", "feature")
    (repo / "svc" / "a.py").write_text("changed\n")
    (repo / "svc" / "b.py").write_text("new\n")
    (repo / "README.md").write_text("changed\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "change")
    assert sorted(aegis_scan.changed_files(repo / "svc", "main")) == ["a.py", "b.py"]
    assert sorted(aegis_scan.changed_files(repo, "main")) == ["README.md", "svc/a.py", "svc/b.py"]
    assert aegis_scan.changed_files(repo, "no-such-ref") is None
    assert aegis_scan.changed_files(repo, "--output=/tmp/x") is None


SEMGREP = {"results": [
    {"check_id": "python.sqli", "path": "app/routes/orders.py", "start": {"line": 12},
     "extra": {"message": "SQL built from input", "severity": "ERROR",
               "metadata": {"vulnerability_class": ["SQL Injection"]}}},
    {"check_id": "python.no-line", "path": "app/x.py", "start": {}, "extra": {}},
]}
SARIF = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": [
    {"ruleId": "py/path-injection", "message": {"text": "path from user"},
     "properties": {"security-severity": "7.5"},
     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/files.py"},
                                         "region": {"startLine": 30}}}]},
]}]}
CODE_SCAN = [
    {"id": "F-1", "title": "IDOR on orders", "severity": "high", "category": "authorization",
     "location": "app/routes/orders.py:40 get_order", "exploit_scenario": "change the id"},
    {"id": "F-2", "title": "weak hash", "severity": "low", "location": {"path": "app/crypto.py"}},
]


def test_parse_leads_formats():
    (sqli, ) = aegis_scan.parse_leads(SEMGREP)
    assert sqli == {"file": "app/routes/orders.py", "line": 12, "rule": "python.sqli",
                    "category": "SQL Injection", "message": "SQL built from input",
                    "severity": "ERROR", "tool": "semgrep"}
    (path,) = aegis_scan.parse_leads(SARIF)
    assert path["file"] == "app/files.py" and path["line"] == 30
    assert path["severity"] == "high" and path["tool"] == "CodeQL"
    idor, weak = aegis_scan.parse_leads(CODE_SCAN)
    assert (idor["file"], idor["line"], idor["category"]) == ("app/routes/orders.py", 40, "authorization")
    assert idor["message"] == "change the id" and idor["tool"] == "aegis-code-scan"
    assert (weak["file"], weak["line"]) == ("app/crypto.py", 1)
    assert aegis_scan.parse_leads({"findings": CODE_SCAN}) == [idor, weak]
    with pytest.raises(ValueError):
        aegis_scan.parse_leads({"something": "else"})


def test_lead_paths_made_relative_to_source(tmp_path):
    lead = {"results": [{"check_id": "r", "path": str(tmp_path / "app" / "x.py"), "start": {"line": 3}}]}
    (tmp_path / "app").mkdir()
    assert aegis_scan.parse_leads(lead, source=tmp_path)[0]["file"] == "app/x.py"


def test_select_leads_dedupes_and_prioritises():
    leads = [
        {"file": "old.py", "line": 1, "rule": "a", "severity": "critical"},
        {"file": "new.py", "line": 2, "rule": "b", "severity": "low"},
        {"file": "old.py", "line": 3, "rule": "c", "severity": "info"},
        {"file": "old.py", "line": 1, "rule": "a", "severity": "critical"},
    ]
    chosen = aegis_scan.select_leads(leads, ["new.py"], limit=2)
    assert [(lead["file"], lead["line"]) for lead in chosen] == [("new.py", 2), ("old.py", 1)]


def test_run_with_source_uploads_and_sends_leads(server, tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "tfasm_test")
    repo = _tree(tmp_path / "repo")
    leads = tmp_path / "semgrep.json"
    leads.write_text(json.dumps(SEMGREP))
    platform = FakePlatform([])
    assert _run(server(platform), tmp_path, "--source", str(repo), "--leads", str(leads)) == 0
    (post,) = [r for r in platform.requests if r[1].endswith("/scans")]
    assert post[2]["with_source"] is True and post[2]["leads"][0]["rule"] == "python.sqli"
    assert "changed_files" not in post[2]
    assert _names(platform.uploaded) == ["app/main.py", "app/routes/orders.py"]


def test_run_cancels_when_upload_is_rejected(server, tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "tfasm_test")
    platform = FakePlatform([])
    platform.upload_status = 413
    assert _run(server(platform), tmp_path, "--source", str(_tree(tmp_path / "repo"))) == 1
    assert platform.cancelled


def test_leads_without_source_is_error(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "tfasm_test")
    assert _run("http://127.0.0.1:9", tmp_path, "--diff-base", "main") == 1
