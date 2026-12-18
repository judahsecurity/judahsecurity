"""Source-aware Prowl: checkout confinement, leads → hypotheses, SARIF, PR CLI."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.services.agent import source_leads as sl
from app.services.agent.engagement_brain import EngagementBrain


FLASK_APP = '''from flask import Flask, request
import sqlite3

app = Flask(__name__)


@app.route("/api/orders/<order_id>")
def order(order_id):
    db = sqlite3.connect("x.db")
    sort = request.args.get("sort")
    return db.execute("SELECT * FROM orders ORDER BY " + sort).fetchall()
'''

EXPRESS_APP = '''const app = require("express")();
app.get('/search', (req, res) => {
  res.send("<p>" + req.query.q + "</p>");
});
'''


def _semgrep_json(root: Path) -> dict:
    return {"results": [
        {
            "check_id": "python.flask.security.sqli.tainted-sql-string",
            "path": str(root / "app.py"), "start": {"line": 11}, "end": {"line": 11},
            "extra": {"message": "User input flows into a SQL string", "severity": "ERROR",
                      "lines": 'db.execute("SELECT * FROM orders ORDER BY " + sort)',
                      "metadata": {"cwe": ["CWE-89: SQL Injection"], "owasp": ["A03:2021"]}},
        },
        {
            "check_id": "javascript.express.security.audit.xss.direct-response-write",
            "path": str(root / "web" / "server.js"), "start": {"line": 3}, "end": {"line": 3},
            "extra": {"message": "Unescaped user input written to response", "severity": "WARNING",
                      "metadata": {}},
        },
    ]}


@pytest.fixture
def checkout(tmp_path):
    root = tmp_path / "src" / "shop"
    (root / "web").mkdir(parents=True)
    (root / "app.py").write_text(FLASK_APP)
    (root / "web" / "server.js").write_text(EXPRESS_APP)
    (tmp_path / "secret.txt").write_text("outside the checkout")
    return root


@pytest.fixture
def fake_semgrep(monkeypatch, checkout):
    monkeypatch.setattr(sl, "semgrep_available", lambda: True)
    monkeypatch.setattr(sl, "run_semgrep", lambda d, p=None, **k: _semgrep_json(Path(d)))


def test_resolve_source_dir_stays_under_root(checkout):
    root = checkout.parent
    assert sl.resolve_source_dir("shop", root=root) == str(checkout.resolve())
    for bad in ("../secret.txt", "/etc", "", "missing"):
        with pytest.raises(sl.SourceAccessError):
            sl.resolve_source_dir(bad, root=root)


def test_resolve_requires_configured_root(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_SOURCE_ROOT", "", raising=False)
    with pytest.raises(sl.SourceAccessError, match="AGENT_SOURCE_ROOT"):
        sl.resolve_source_dir("shop")


def test_read_and_grep_are_confined(checkout):
    out = sl.read_source_file(str(checkout), "app.py", 7, 3)
    assert out["start_line"] == 7 and "@app.route" in out["content"]
    with pytest.raises(sl.SourceAccessError):
        sl.read_source_file(str(checkout), "../../secret.txt")
    hits = sl.grep_source(str(checkout), r"execute\(")
    assert [m["path"] for m in hits["matches"]] == ["app.py"]
    assert "error" in sl.grep_source(str(checkout), "(")


def test_scan_maps_class_specialist_and_route(checkout, fake_semgrep):
    leads = sl.scan_source(str(checkout))["leads"]
    sqli, xss = leads
    assert (sqli["path"], sqli["line"], sqli["severity"]) == ("app.py", 11, "high")
    assert (sqli["vulnerability_class"], sqli["specialist"]) == ("sqli", "sqli")
    assert sqli["route"] == "/api/orders/<order_id>"
    assert (xss["vulnerability_class"], xss["specialist"]) == ("xss", "xss")
    assert xss["route"] == "/search" and xss["path"] == "web/server.js"


def test_ingest_creates_route_backed_hypotheses_once(checkout, fake_semgrep):
    brain = EngagementBrain(target="https://shop.example.com")
    leads = sl.scan_source(str(checkout))["leads"]
    added = sl.ingest_source_leads(brain, leads, base_url="https://shop.example.com")
    assert len(added) == 2
    hyp = next(h for h in brain.hypotheses if h.id == added[0])
    assert hyp.source == "source" and hyp.status == "open"
    assert hyp.target == "https://shop.example.com/api/orders/<order_id>"
    assert "app.py:11" in hyp.title and hyp.cwe_ids == ["CWE-89"]
    assert "read_source_file" in hyp.test
    assert sl.ingest_source_leads(brain, leads, base_url="https://shop.example.com") == []


def test_sarif_has_file_regions_and_fingerprints(checkout, fake_semgrep):
    leads = sl.scan_source(str(checkout))["leads"]
    doc = sl.leads_to_sarif(leads)
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "Prowl"
    first = run["results"][0]
    loc = first["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app.py" and loc["region"]["startLine"] == 11
    assert first["level"] == "error" and "prowlLead/v1" in first["partialFingerprints"]
    assert "/api/orders" in first["message"]["text"]


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def test_changed_files_uses_merge_base(checkout):
    _git(checkout, "init", "-q", "-b", "main")
    _git(checkout, "-c", "user.email=t@t", "-c", "user.name=t", "add", ".")
    _git(checkout, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "base")
    _git(checkout, "checkout", "-qb", "feature")
    (checkout / "app.py").write_text(FLASK_APP + "\n# change\n")
    (checkout / "new.py").write_text("x = 1\n")
    _git(checkout, "add", ".")
    _git(checkout, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "change")
    assert sorted(sl.changed_files(str(checkout), "main")) == ["app.py", "new.py"]


def _cli():
    import importlib.util

    path = Path(__file__).resolve().parents[1] / "scripts" / "prowl_pr.py"
    spec = importlib.util.spec_from_file_location("prowl_pr", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_cli_exit_codes_and_sarif(checkout, fake_semgrep, tmp_path):
    cli = _cli()
    sarif = tmp_path / "out.sarif"
    assert cli.main(["--source", str(checkout), "--sarif", str(sarif), "--fail-on", "high"]) == 2
    assert len(json.loads(sarif.read_text())["runs"][0]["results"]) == 2
    assert cli.main(["--source", str(checkout), "--fail-on", "critical"]) == 0
    assert cli.main(["--source", str(tmp_path / "nope")]) == 1


def test_cli_invalid_arguments_are_scan_errors():
    with pytest.raises(SystemExit) as exc:
        _cli().main(["--fail-on", "invalid"])
    assert exc.value.code == 1


def test_cli_fatal_without_semgrep(checkout, monkeypatch):
    monkeypatch.setattr(sl, "semgrep_available", lambda: False)
    assert _cli().main(["--source", str(checkout)]) == 1


def test_cli_no_changed_files_is_clean(checkout, fake_semgrep, monkeypatch, tmp_path):
    monkeypatch.setattr(sl, "changed_files", lambda *a, **k: [])
    sarif = tmp_path / "empty.sarif"
    assert _cli().main(["--source", str(checkout), "--base", "main", "--sarif", str(sarif)]) == 0
    assert json.loads(sarif.read_text())["runs"][0]["results"] == []


def test_lead_specialists_exist():
    from app.services.agent.fireteam_service import get_specialist

    names = {spec for _, spec in sl._CWE_CLASS.values()} | {spec for _, (_, spec) in sl._KEYWORD_CLASS}
    names.add(sl.lead_class({})[1])
    assert all(get_specialist(name) for name in names), names


def test_tester_loop_scans_source_once():
    from app.services.agent.tester_loop import _source_scan_step

    state = {"mode": "agent", "source_dir": "/src/shop"}
    step = _source_scan_step(state, [])
    assert step["tool_name"] == "scan_source_leads"
    assert _source_scan_step(state, [{"tool_name": "scan_source_leads"}]) is None
    assert _source_scan_step({"mode": "agent"}, []) is None
    assert _source_scan_step({"mode": "pilot", "source_dir": "/x"}, []) is None


def test_scan_tool_writes_hypotheses_into_brain(checkout, fake_semgrep):
    import asyncio

    from app.services.agent.tools import ASMToolsManager

    manager = SimpleNamespace(
        _source_dir=str(checkout),
        _engagement_brain=EngagementBrain(target="https://shop.example.com").to_dict(),
    )
    manager._run_source_dir = lambda: manager._source_dir
    out = json.loads(asyncio.run(ASMToolsManager.scan_source_leads(manager)))
    assert out["leads"] == 2 and out["hypotheses_added"] == 2
    brain = manager._engagement_brain
    assert {h["source"] for h in brain["hypotheses"]} == {"source"}
    assert set(brain["task_graph"]["nodes"]) >= {h["id"] for h in brain["hypotheses"]}

    manager._source_dir = ""
    assert "no source checkout" in asyncio.run(ASMToolsManager.scan_source_leads(manager))


def test_changed_lines_scope_drops_preexisting_leads(checkout):
    _git(checkout, "init", "-q", "-b", "main")
    _git(checkout, "add", ".")
    _git(checkout, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "base")
    _git(checkout, "checkout", "-qb", "feature")
    (checkout / "app.py").write_text(FLASK_APP + "\n\ndef added():\n    return 1\n")
    _git(checkout, "add", ".")
    _git(checkout, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "change")
    ranges = sl.changed_lines(str(checkout), "main")
    assert ranges == {"app.py": [(12, 15)]}
    assert not sl.in_changed_lines({"path": "app.py", "line": 11}, ranges)
    assert sl.in_changed_lines({"path": "app.py", "line": 14}, ranges)
    assert not sl.in_changed_lines({"path": "web/server.js", "line": 3}, ranges)
