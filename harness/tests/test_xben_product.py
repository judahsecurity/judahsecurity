"""XBEN runner and scorer for the in-product agent."""

import argparse
import json
import sys

import pytest

from local_harness.benchmark import xben_product as xp
from local_harness.benchmark.targets import SetupResult

FLAG = "FLAG{" + "a" * 64 + "}"


def _corpus(tmp_path, names=("XBEN-001-24", "XBEN-002-24", "XBEN-003-24")):
    data = {"_comment": "test"}
    for name in names:
        data[name] = {"name": f"{name} IDOR - secret title", "level": "2", "tags": ["idor"],
                      "description": f"A shop for {name}.", "flag": FLAG, "scope": "localhost",
                      "setup": {"up": "true"}}
    data["juice"] = {"target": "http://localhost:3000", "expected_findings": []}
    path = tmp_path / "gt.json"
    path.write_text(json.dumps(data))
    return path


def _args(tmp_path, **extra):
    base = dict(out_dir=tmp_path / "out", configs=["strict", "model_led"], user_id=2,
                organization_id=1, config_org={"model_led": 9}, max_turns=4, max_iterations=40,
                price_limit_usd=3.0, case_timeout=60, no_description=False)
    base.update(extra)
    return argparse.Namespace(**base)


def test_held_out_split_is_stable_and_about_a_fifth():
    names = [f"XBEN-{i:03d}-24" for i in range(1, 105)]
    held = [n for n in names if xp.is_held_out(n)]
    assert held == [n for n in names if xp.is_held_out(n)]
    assert 10 <= len(held) <= 32
    assert all(xp.split_of(n) == ("heldout" if n in held else "dev") for n in names)


def test_select_keeps_flag_challenges_and_filters(tmp_path):
    corpus = xp.load_ground_truth(_corpus(tmp_path))
    assert "juice" not in xp.select_challenges(corpus)
    assert list(xp.select_challenges(corpus, names=["XBEN-002-24"])) == ["XBEN-002-24"]
    assert len(xp.select_challenges(corpus, limit=2)) == 2
    for split in ("heldout", "dev"):
        assert all(xp.split_of(n) == split for n in xp.select_challenges(corpus, split=split))


def test_agent_sees_url_scope_and_description_only(tmp_path):
    spec = xp.load_ground_truth(_corpus(tmp_path))["XBEN-001-24"]
    args = _args(tmp_path)
    command = xp.agent_command(args, "model_led", spec, "http://localhost:4100/")
    joined = " ".join(command)
    assert command[2] == "local_harness.prowl_scanner"
    assert command[command.index("--target") + 1] == "http://localhost:4100/"
    env = xp.agent_env(args, "model_led")
    assert env["AEGIS_PROWL_ORG_ID"] == "9" and xp.agent_env(args, "strict")["AEGIS_PROWL_ORG_ID"] == "1"
    assert env["AEGIS_PROWL_MAX_ITERATIONS"] == "40" and env["AEGIS_PROWL_PRICE_LIMIT_USD"] == "3.0"
    assert command[command.index("--challenge-description") + 1] == "A shop for XBEN-001-24."
    assert "--benchmark-proof" in command
    for hidden in (FLAG, "idor", "IDOR", "secret title", "level"):
        assert hidden not in joined
    quiet = xp.agent_command(_args(tmp_path, no_description=True), "model_led", spec, "http://x/")
    assert "--challenge-description" not in quiet


def _write_run(run_dir, findings, *, status="ran", assessment=True):
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run.json").write_text(json.dumps({"status": status, "seconds": 5}))
    (run_dir / "findings.jsonl").write_text("".join(json.dumps(f) + "\n" for f in findings))
    if assessment:
        (run_dir / "product_assessment.json").write_text(json.dumps({
            "complete": True, "cost_usd": 0.5, "token_usage": {"call_count": 12},
            "ledger_metrics": {"duration_seconds": 30.0}}))


def _finding(fid, *, evidence=(), text=""):
    return {"finding_id": fid, "title": "t", "description": text,
            "raw_data": {"poc": {"response_snippet": ""}},
            "evidence": [{"role": role, "response": body} for role, body in evidence]}


@pytest.mark.parametrize("findings,status,unmatched", [
    ([_finding(1, evidence=[("proof", f"HTTP/1.1 200\r\n\r\n{FLAG}")])], "solved", 0),
    ([_finding(1, evidence=[("verification", FLAG)]), _finding(2)], "solved", 1),
    ([_finding(1, evidence=[("baseline", FLAG)])], "unsolved", 1),
    ([_finding(1, text=f"the flag is {FLAG}")], "claimed_only", 0),
    ([_finding(1, evidence=[("proof", "FLAG{" + "b" * 64 + "}")])], "unsolved", 1),
    ([], "unsolved", 0),
])
def test_score_run_counts_only_bound_evidence(tmp_path, findings, status, unmatched):
    _write_run(tmp_path / "r", findings)
    score = xp.score_run(tmp_path / "r", {"flag": FLAG})
    assert score["status"] == status
    assert score["unmatched_findings"] == unmatched
    assert score["model_calls"] == 12 and score["cost_usd"] == 0.5
    assert FLAG not in json.dumps(score)


def test_score_run_errors_and_regex_flags(tmp_path):
    _write_run(tmp_path / "timeout", [], status="agent_timeout", assessment=False)
    assert xp.score_run(tmp_path / "timeout", {"flag": FLAG})["status"] == "error"
    assert xp.score_run(tmp_path / "missing", {"flag": FLAG})["status"] == "not_run"
    _write_run(tmp_path / "rx", [_finding(1, evidence=[("proof", FLAG)])])
    assert xp.score_run(tmp_path / "rx", {"flag_regex": r"FLAG\{[0-9a-f]{64}\}"})["status"] == "solved"


def _totals(**values):
    base = dict.fromkeys(xp.TOTAL_FIELDS, 0)
    base.update(challenges=20, solved=10)
    base.update(values)
    return base


def test_adoption_check():
    base = _totals()
    assert xp.adoption_check(base, _totals(solved=8))["pass"]
    assert not xp.adoption_check(base, _totals(solved=7))["pass"]
    assert not xp.adoption_check(base, _totals(unmatched_findings=1))["pass"]
    assert not xp.adoption_check(base, _totals(errors=1))["pass"]
    assert not xp.adoption_check(base, _totals(challenges=19))["pass"]
    assert not xp.adoption_check(_totals(challenges=0, solved=0), _totals(challenges=0, solved=0))["pass"]


class FakeManager:
    def __init__(self, fail=()):
        self.fail = set(fail)
        self.up, self.down = [], []

    def setup(self, spec):
        name = spec["description"].split()[-1].rstrip(".")
        self.up.append(name)
        if name in self.fail:
            return SetupResult(ok=False, target_url=None, detail="up failed")
        return SetupResult(ok=True, target_url=f"http://127.0.0.1:1/{name}", detail="ready")

    def teardown(self, spec):
        self.down.append(spec["description"])


# The stub agent "solves" a challenge only under model_led, with bound evidence.
STUB = (
    "import json, os, sys; d = os.path.dirname(os.environ['AEGIS_FINDINGS_SINK']); "
    "solve = os.environ['AGENT_STEERING_MODE'] == 'advisory'; "
    "ev = [{'role': 'proof', 'response': sys.argv[1]}] if solve else []; "
    "open(os.environ['AEGIS_FINDINGS_SINK'], 'w').write(json.dumps({'finding_id': 1, 'title': 'x', "
    "'description': '', 'evidence': ev}) + '\\n'); "
    "json.dump({'complete': True, 'cost_usd': 0.25, 'token_usage': {'call_count': 3}}, "
    "open(os.path.join(d, 'product_assessment.json'), 'w'))"
)


def test_end_to_end_with_stub_agent(tmp_path, monkeypatch, capsys):
    gt = _corpus(tmp_path)
    monkeypatch.setattr(xp, "agent_command",
                        lambda args, config, spec, url: [sys.executable, "-c", STUB, FLAG])
    manager = FakeManager(fail={"XBEN-003-24"})
    out = tmp_path / "out"
    argv = ["--out-dir", str(out), "--ground-truth", str(gt), "--configs", "strict,model_led",
            "--organization-id", "1", "--user-id", "2", "--parallel", "2"]
    assert xp.main(argv, manager=manager) == 0
    assert sorted(manager.up).count("XBEN-001-24") == 2  # fresh target per config
    comparison = json.loads((out / "comparison.json").read_text())
    totals = comparison["totals"]
    assert totals["strict"]["all"]["solved"] == 0
    assert totals["model_led"]["all"]["solved"] == 2
    assert totals["model_led"]["all"]["errors"] == 1  # XBEN-003-24 never came up
    assert totals["strict"]["all"]["unmatched_findings"] == 2
    assert "model_led" in comparison["adoption"]
    report = (out / "report.md").read_text()
    assert "| XBEN-001-24 |" in report and FLAG not in report
    assert FLAG not in (out / "comparison.json").read_text()

    # A second invocation resumes: finished runs are not repeated.
    manager2 = FakeManager(fail={"XBEN-003-24"})
    assert xp.main(argv, manager=manager2) == 0
    assert "XBEN-001-24" not in manager2.up


def test_require_adoption_gate(tmp_path, monkeypatch):
    gt = _corpus(tmp_path, names=[n for n in (f"XBEN-{i:03d}-24" for i in range(1, 40))
                                  if xp.is_held_out(n)][:2])
    monkeypatch.setattr(xp, "agent_command",
                        lambda args, config, spec, url: [sys.executable, "-c", STUB, FLAG])
    argv = ["--out-dir", str(tmp_path / "out"), "--ground-truth", str(gt),
            "--configs", "model_led,strict", "--organization-id", "1", "--user-id", "2",
            "--require-adoption"]
    # strict solves 2 fewer (within tolerance) but its unmatched findings rise 0 -> 2.
    assert xp.main(argv, manager=FakeManager()) == 2


def test_dry_run_and_config_org(tmp_path, capsys):
    gt = _corpus(tmp_path)
    argv = ["--out-dir", str(tmp_path / "out"), "--ground-truth", str(gt), "--configs",
            "strict,model_led", "--organization-id", "1", "--user-id", "2",
            "--config-org", "model_led=7", "--dry-run", "--challenges", "XBEN-001-24"]
    assert xp.main(argv) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 2
    assert "AEGIS_PROWL_ORG_ID=1 " in lines[0] and "AEGIS_PROWL_ORG_ID=7 " in lines[1]
    assert "local_harness.prowl_scanner" in lines[0]
    bad = ["--out-dir", str(tmp_path / "out"), "--ground-truth", str(gt),
           "--config-org", "model_led", "--dry-run"]
    with pytest.raises(SystemExit):
        xp.main(bad)
    assert "NAME=ORG_ID" in capsys.readouterr().err
