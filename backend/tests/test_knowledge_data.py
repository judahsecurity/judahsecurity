"""E51 (P14b): OWASP WSTG and MITRE ATT&CK data in knowledge_lookup, and the
generator that builds it from the upstream sources."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from app.services.agent import knowledge_lookup
from app.services.agent.knowledge_lookup import lookup

BACKEND = Path(__file__).resolve().parents[1]
DATA = BACKEND / "app" / "services" / "agent" / "knowledge_data"
GENERATOR = BACKEND / "scripts" / "build_knowledge_data.py"

ATTACK_FIXTURE = {
    "attack_enterprise.json": {
        "tactics": [{"id": "TA0002", "name": "Execution", "shortname": "execution",
                     "description": "The adversary is trying to run malicious code.",
                     "url": "https://attack.mitre.org/tactics/TA0002"}],
        "techniques": [
            {"id": "T1059", "name": "Command and Scripting Interpreter", "tactics": ["execution"],
             "platforms": ["Linux"], "description": "Adversaries may abuse command interpreters.",
             "url": "https://attack.mitre.org/techniques/T1059"},
            {"id": "T1059.001", "name": "PowerShell", "tactics": ["execution"], "platforms": ["Windows"],
             "description": "Adversaries may abuse PowerShell.",
             "url": "https://attack.mitre.org/techniques/T1059/001"},
            {"id": "T1190", "name": "Exploit Public-Facing Application", "tactics": ["initial-access"],
             "platforms": ["Linux"], "description": "Weakness in an Internet-facing host.",
             "url": "https://attack.mitre.org/techniques/T1190"},
        ],
    },
    "wstg.json": {
        "tests": [
            {"id": "WSTG-INPV-05", "name": "Testing for SQL Injection", "category": "WSTG-INPV",
             "version": "4.2", "description": "Identify SQL injection points.",
             "url": "https://owasp.org/www-project-web-security-testing-guide/v42/x"},
            {"id": "WSTG-INFO-02", "name": "Fingerprint Web Server", "category": "WSTG-INFO",
             "version": "latest", "description": "Determine the web server type.",
             "url": "https://wstg.owasp.org/latest/y"},
            {"id": "WSTG-INFO-02", "name": "Fingerprint Web Server", "category": "WSTG-INFO",
             "version": "4.2", "description": "Determine the web server type.",
             "url": "https://owasp.org/www-project-web-security-testing-guide/v42/y"},
        ],
    },
}


@pytest.fixture
def fixture_data(tmp_path, monkeypatch):
    for name, payload in ATTACK_FIXTURE.items():
        (tmp_path / name).write_text(json.dumps(payload))
    monkeypatch.setattr(knowledge_lookup, "DATA_DIR", tmp_path)
    knowledge_lookup.reload()
    yield tmp_path
    knowledge_lookup.reload()


def test_attack_lookup_by_id(fixture_data):
    hit = lookup("T1059")
    assert hit["exact"] and hit["results"][0]["kind"] == "attack_technique"
    assert hit["results"][0]["url"] == "https://attack.mitre.org/techniques/T1059"
    assert lookup("t1059/001")["results"][0]["id"] == "T1059.001"
    assert lookup("T1059.001")["results"][0]["title"] == "PowerShell"
    assert lookup("TA0002")["results"][0]["kind"] == "attack_tactic"
    # The platform's own tactic label is kept when the full entry replaces it.
    assert lookup("T1190")["results"][0].get("tactic")


def test_wstg_lookup_by_id_returns_each_version(fixture_data):
    hit = lookup("WSTG-INPV-05")
    assert hit["exact"] and hit["results"][0]["kind"] == "wstg"
    assert lookup("wstg inpv 5")["results"][0]["id"] == "WSTG-INPV-05"
    both = lookup("WSTG-INFO-02")["results"]
    assert [r["version"] for r in both] == ["4.2", "latest"]


def test_keyword_search_and_kind_filter(fixture_data):
    hits = lookup("sql injection")["results"]
    assert any(r["id"] == "WSTG-INPV-05" and r["kind"] == "wstg" for r in hits)
    only = lookup("powershell", kind="attack_technique")["results"]
    assert [r["id"] for r in only] == ["T1059.001"]
    assert lookup("fingerprint web server", kind="wstg")["results"][0]["version"]


def test_missing_data_files_fall_back(tmp_path, monkeypatch):
    monkeypatch.setattr(knowledge_lookup, "DATA_DIR", tmp_path / "absent")
    knowledge_lookup.reload()
    try:
        assert lookup("T1190")["results"][0]["kind"] == "attack_technique"  # platform subset
        assert lookup("WSTG-INPV-05")["exact"] is False
        assert "platform subset" in " ".join(knowledge_lookup.sources())
    finally:
        knowledge_lookup.reload()


def test_shipped_data_is_small_licensed_and_wired():
    knowledge_lookup.reload()
    files = sorted(p.name for p in DATA.iterdir())
    assert {"LICENSE.md", "attack_enterprise.json", "wstg.json"} <= set(files)
    assert sum(p.stat().st_size for p in DATA.glob("*.json")) < 1_500_000
    notice = (DATA / "LICENSE.md").read_text()
    assert "CC BY-SA 4.0" in notice and "MITRE" in notice and "Terms of Use" in notice
    for name in ("attack_enterprise.json", "wstg.json"):
        data = json.loads((DATA / name).read_text())
        rows = data.get("techniques") or data.get("tests")
        assert rows and all(len(r["description"]) <= 300 for r in rows)
        assert all(r["url"].startswith("https://") for r in rows)
    assert lookup("T1059")["results"][0]["title"] == "Command and Scripting Interpreter"
    assert lookup("WSTG-INPV-05")["results"][0]["title"] == "Testing for SQL Injection"


# ── generator ─────────────────────────────────────────────────────────────

def _bundle():
    def pattern(ext_id, name, desc, **extra):
        return {"type": "attack-pattern", "id": f"attack-pattern--{ext_id}", "name": name,
                "description": desc, "modified": "2026-05-01T00:00:00Z",
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                "x_mitre_platforms": ["Linux"],
                "external_references": [{"source_name": "mitre-attack", "external_id": ext_id,
                                         "url": f"https://attack.mitre.org/techniques/{ext_id}"}],
                **extra}

    return {"type": "bundle", "objects": [
        pattern("T1059", "Command and Scripting Interpreter",
                "Adversaries may abuse [Unix Shell](https://attack.mitre.org/techniques/T1059/004) "
                "interpreters.(Citation: Some Paper) " + "x" * 600),
        pattern("T1000", "Revoked", "gone", revoked=True),
        pattern("T1001", "Deprecated", "old", x_mitre_deprecated=True),
        {**pattern("T1002", "Bad url", "evil"),
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1002",
                                  "url": "javascript:alert(1)"}]},
        {**pattern("../../etc", "Bad id", "evil")},
        {"type": "x-mitre-tactic", "name": "Execution", "description": "Run code.",
         "x_mitre_shortname": "execution",
         "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002",
                                  "url": "https://attack.mitre.org/tactics/TA0002"}]},
        {"type": "malware", "name": "ignored"},
    ]}


def _checklist():
    return {"categories": {"Injection": {"id": "WSTG-INJT", "tests": [
        {"id": "WSTG-INJT-05", "name": "Testing for SQL Injection",
         "reference": "https://wstg.owasp.org/latest/x/05-Testing_for_SQL_Injection",
         "objectives": ["Identify SQL injection points.", "Assess the severity."]},
        {"id": "not-an-id", "name": "bad", "reference": "https://wstg.owasp.org/latest/z", "objectives": []},
    ]}}}


def test_generator_builds_compact_files_from_fixtures(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "attack.json").write_text(json.dumps(_bundle()))
    (src / "checklist.json").write_text(json.dumps(_checklist()))
    docs = src / "docs"
    test_dir = docs / "4-Web_Application_Security_Testing" / "07-Input_Validation_Testing"
    test_dir.mkdir(parents=True)
    (test_dir / "05-Testing_for_SQL_Injection.md").write_text(
        "# Testing for SQL Injection\n\n|ID          |\n|------------|\n|WSTG-INPV-05|\n\n"
        "## Summary\n\nSQL injection testing checks...\n\n## Test Objectives\n\n"
        "- Identify SQL injection points.\n- Assess the severity of the injection.\n\n## How to Test\n")
    (src / "toc.md").write_text(
        "#### 4.7.5 [Testing for SQL Injection](4-Web_Application_Security_Testing/"
        "07-Input_Validation_Testing/05-Testing_for_SQL_Injection.md)\n"
        "#### 4.7.99 [Escape](../../../etc/passwd.md)\n")
    out = tmp_path / "out"
    result = subprocess.run(
        [sys.executable, "-I", str(GENERATOR), "--attack", str(src / "attack.json"),
         "--wstg", str(src / "checklist.json"), "--wstg-stable-toc", str(src / "toc.md"),
         "--wstg-stable-docs", str(docs), "--out", str(out)],
        capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}, cwd=str(tmp_path))
    assert result.returncode == 0, result.stderr
    attack = json.loads((out / "attack_enterprise.json").read_text())
    # Revoked, deprecated and malformed ids are dropped; an unsafe url is blanked.
    assert [t["id"] for t in attack["techniques"]] == ["T1002", "T1059"]
    assert attack["techniques"][0]["url"] == ""
    technique = attack["techniques"][1]
    assert len(technique["description"]) <= 300 and "Citation" not in technique["description"]
    assert "](" not in technique["description"] and "Unix Shell" in technique["description"]
    assert technique["tactics"] == ["execution"] and attack["tactics"][0]["id"] == "TA0002"
    wstg = json.loads((out / "wstg.json").read_text())
    by_id = {t["id"]: t for t in wstg["tests"]}
    assert set(by_id) == {"WSTG-INJT-05", "WSTG-INPV-05"}
    assert by_id["WSTG-INPV-05"]["version"] == "4.2"
    assert by_id["WSTG-INPV-05"]["description"].startswith("Identify SQL injection points.")
    assert by_id["WSTG-INPV-05"]["url"].startswith("https://owasp.org/www-project-web-security-testing-guide/v42/")
    assert by_id["WSTG-INJT-05"]["version"] == "latest"
    assert not (out / "LICENSE.md").exists()  # the notice is maintained by hand
