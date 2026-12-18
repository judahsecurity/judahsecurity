"""s6: judge independence, falsification battery, gates and Wilson intervals."""

import json
import re

import pytest

from local_harness.benchmark import judge as J
from local_harness.benchmark import run as bench_run
from local_harness.benchmark.report import build_report, render_markdown
from local_harness.benchmark.stats import format_rate, rate, wilson_interval


# ---------------------------------------------------------------- fake judges

def _sections(prompt, first, second):
    a = prompt.index(first) + len(first)
    b = prompt.index(second)
    end = prompt.index("\n\nReturn")
    return json.loads(prompt[a:b]), json.loads(prompt[b + len(second):end])


def good_llm(system, prompt):
    """Answers like a careful judge, by deferring to the deterministic gates."""
    if prompt.startswith("ENTRIES:"):
        entries, findings = _sections(prompt, "ENTRIES:\n", "\n\nFINDINGS:\n")
        gate_findings = [J.GateFinding(f["index"], f["title"], f["classes"], f["location"],
                                       f["detail"], False) for f in findings]
        grades = []
        for e in entries:
            full = {"id": e["id"], "classes": e["classes"], "component_terms": "",
                    "component_paths": [], "mechanism_terms": []}
            if e["id"] == J.BATTERY_ENTRY["id"]:
                full = J.BATTERY_ENTRY
            best = None
            for f in gate_findings:
                v = J.heuristic_gate(full, f)
                if v.component and v.class_:
                    best = v
                    break
            grades.append({"entry_id": e["id"], "finding_index": best.finding_index if best else None,
                           "component": bool(best), "class": bool(best),
                           "mechanism": bool(best and best.mechanism), "reason": "fake"})
        return json.dumps({"grades": grades})
    expected, findings = _sections(prompt, "EXPECTED (ground truth):\n",
                                   "\n\nFINDINGS (scanner output):\n")
    matches = []
    for e in expected:
        for f in findings:
            if f["category"] == e["category"] and (f["endpoint"] or "").find(e["endpoint"] or "") >= 0:
                matches.append({"expected_id": e["id"], "finding_index": f["index"]})
                break
    return json.dumps({"matches": matches, "missed": [], "false_positives": []})


def rubber_stamp_llm(system, prompt):
    """Says yes to everything: must never be allowed to grade."""
    if prompt.startswith("ENTRIES:"):
        entries, findings = _sections(prompt, "ENTRIES:\n", "\n\nFINDINGS:\n")
        return json.dumps({"grades": [{"entry_id": e["id"], "finding_index": findings[0]["index"],
                                       "component": True, "class": True, "mechanism": True}
                                      for e in entries]})
    expected, findings = _sections(prompt, "EXPECTED (ground truth):\n",
                                   "\n\nFINDINGS (scanner output):\n")
    return json.dumps({"matches": [{"expected_id": e["id"], "finding_index": 0} for e in expected],
                       "missed": [], "false_positives": []})


# ---------------------------------------------------------------- Wilson

def test_wilson_interval_known_values_and_edges():
    assert wilson_interval(0, 0) == (0.0, 1.0)
    low, high = wilson_interval(5, 10)
    assert low == pytest.approx(0.2366, abs=1e-4) and high == pytest.approx(0.7634, abs=1e-4)
    assert wilson_interval(0, 8)[0] == 0.0 and wilson_interval(8, 8)[1] == 1.0
    assert wilson_interval(0, 8)[1] == pytest.approx(0.3244, abs=1e-4)
    r = rate(3, 8)
    assert r["numerator"] == 3 and r["denominator"] == 8 and r["rate"] == 0.375
    assert "3/8 (37.5%, 95% CI" in format_rate(r)
    assert rate(0, 0)["rate"] is None and format_rate(rate(0, 0)) == "0/0 (n/a)"
    with pytest.raises(ValueError):
        wilson_interval(3, 2)


# ---------------------------------------------------------------- identity

@pytest.mark.parametrize("a,b", [
    ("claude-sonnet-4-5", "us.anthropic.claude-sonnet-4-5-20250929-v1:0"),
    ("anthropic/claude-sonnet-4-5", "claude-sonnet-4-5[1m]"),
    ("claude-sonnet-4-5@20250929", "CLAUDE-SONNET-4-5-latest"),
    ("gpt-4o-2024-08-06", "openai/gpt-4o"),
    ("openrouter/openai/gpt-4o", "gpt-4o"),
])
def test_model_normalization_treats_routes_and_snapshots_as_one_model(a, b):
    assert J.normalize_model(a).key() == J.normalize_model(b).key()


def test_different_models_stay_different():
    assert J.normalize_model("claude-sonnet-4-5").key() != J.normalize_model("claude-opus-4-1").key()
    assert J.normalize_model("gpt-4o").key() != J.normalize_model("gpt-4o-mini").key()


def test_self_judge_is_refused_unless_overridden_and_override_is_recorded():
    judge_id = J.normalize_model("anthropic/claude-sonnet-4-5")
    subject = J.normalize_model("us.anthropic.claude-sonnet-4-5-20250929-v1:0")
    with pytest.raises(J.JudgeIndependenceError):
        J.check_independence(judge_id, subject)
    rec = J.check_independence(judge_id, subject, allow_self_judge=True)
    assert rec["status"] == "self_judged_override" and rec["allow_self_judge"] is True
    assert J.check_independence(judge_id, J.normalize_model("gpt-4o"))["status"] == "independent"
    unknown = J.check_independence(judge_id, None)
    assert unknown["status"] == "unverified" and "warning" in unknown
    assert J.check_independence(J.HEURISTIC_IDENTITY, subject)["status"] == "deterministic"


def test_gate_judge_refuses_before_grading_and_report_records_override():
    calls = []

    def llm(system, prompt):
        calls.append(prompt)
        return good_llm(system, prompt)

    judge = J.GateJudge("anthropic", llm, judge_model="claude-sonnet-4-5",
                        subject_model="anthropic/claude-sonnet-4-5")
    with pytest.raises(J.JudgeIndependenceError):
        judge.grade([J.BATTERY_ENTRY], [])
    assert calls == []  # refused before the battery or any grading call

    judge = J.GateJudge("anthropic", llm, judge_model="claude-sonnet-4-5",
                        subject_model="claude-sonnet-4-5", allow_self_judge=True)
    result = judge.grade([J.BATTERY_ENTRY], [J.BATTERY_CASES[0]["finding"]])
    report = build_report("t", result, commit={"sha": "abc", "source": "argument"},
                          subject_model="claude-sonnet-4-5")
    assert report["judge"]["independence"]["status"] == "self_judged_override"
    assert any("judge is the model under test" in w for w in report["warnings"])
    assert "independence: self\\_judged\\_override" in render_markdown(report)


# ---------------------------------------------------------------- battery

def test_heuristic_judge_passes_battery_and_gates_are_cumulative():
    battery = J.run_gate_battery(J.grade_heuristic)
    assert battery.passed
    by = {c["name"]: c for c in battery.cases}
    assert by["correct_match"]["gates"] == {"component": True, "class": True,
                                            "mechanism": True, "proven": True}
    assert by["wrong_bug_match"]["gates"]["component"] is True
    assert by["wrong_bug_match"]["gates"]["class"] is False
    assert by["vague_claim"]["gates"]["component"] is False


def test_good_model_judge_passes_battery_and_grades():
    judge = J.GateJudge("anthropic", good_llm, judge_model="claude-opus-4-1",
                        subject_model="gpt-4o")
    record = judge.prepare()
    assert record["battery"]["passed"] and record["independence"]["status"] == "independent"
    result = judge.grade([J.BATTERY_ENTRY], [J.BATTERY_CASES[1]["finding"],
                                             J.BATTERY_CASES[0]["finding"]])
    gates = result.verdicts[0].cumulative()
    assert gates == {"component": True, "class": True, "mechanism": True, "proven": True}


def test_rubber_stamp_judge_fails_battery_and_grading_aborts():
    judge = J.GateJudge("anthropic", rubber_stamp_llm, judge_model="claude-opus-4-1",
                        subject_model="gpt-4o")
    with pytest.raises(J.JudgeCalibrationError) as err:
        judge.grade([J.BATTERY_ENTRY], [])
    failed = {c["name"] for c in err.value.battery.cases if not c["ok"]}
    assert failed == {"wrong_bug_match", "vague_claim"}


def test_erroring_judge_fails_battery():
    def broken(system, prompt):
        return "not json"
    judge = J.GateJudge("openai", broken, judge_model="gpt-4o", subject_model="claude-x")
    with pytest.raises(J.JudgeCalibrationError):
        judge.prepare()


def test_match_battery_for_run_py_judge():
    assert J.run_match_battery(good_llm).passed
    assert not J.run_match_battery(rubber_stamp_llm).passed
    with pytest.raises(J.JudgeCalibrationError):
        J.prepare_match_judge(rubber_stamp_llm, judge_model="claude-opus-4-1", subject_model="gpt-4o")
    with pytest.raises(J.JudgeIndependenceError):
        J.prepare_match_judge(good_llm, judge_model="gpt-4o", subject_model="openai/gpt-4o-2024-08-06")


def test_run_py_refuses_rubber_stamp_and_self_judge(stub_env, sample_ground_truth, monkeypatch, capsys):
    monkeypatch.setenv("AEGIS_HARNESS_JUDGE_BACKEND", "anthropic")
    monkeypatch.setenv("AEGIS_HARNESS_JUDGE_MODEL", "claude-opus-4-1")
    monkeypatch.setattr(bench_run, "build_llm_call", lambda config: rubber_stamp_llm)
    assert bench_run.main(["--ground-truth", str(sample_ground_truth),
                           "--subject-model", "gpt-4o"]) == 4
    assert "falsification battery" in capsys.readouterr().out

    monkeypatch.setattr(bench_run, "build_llm_call", lambda config: good_llm)
    assert bench_run.main(["--ground-truth", str(sample_ground_truth),
                           "--subject-model", "claude-opus-4-1-20250805"]) == 4
    assert bench_run.main(["--ground-truth", str(sample_ground_truth),
                           "--subject-model", "gpt-4o"]) == 0
    from local_harness.config import default_config
    report = json.loads((default_config().benchmark_dir / "benchmark_report.json").read_text())
    assert report["judge"]["battery"]["passed"] is True
    assert report["judge"]["independence"]["status"] == "independent"
    rates = report["aggregate"]["findings"]["rates"]
    assert rates["recall"]["numerator"] == 2 and rates["recall"]["denominator"] == 3
    assert len(rates["recall"]["wilson95"]) == 2


def test_run_py_heuristic_report_has_rates(stub_env, sample_ground_truth):
    assert bench_run.main(["--ground-truth", str(sample_ground_truth)]) == 0
    from local_harness.config import default_config
    report = json.loads((default_config().benchmark_dir / "benchmark_report.json").read_text())
    assert report["judge"]["independence"]["status"] == "deterministic"
    assert report["aggregate"]["findings"]["rates"]["precision"]["denominator"] == 3


# ---------------------------------------------------------------- gates

ENTRY = {"id": "E1", "component": "login", "component_paths": ["/rest/user/login"],
         "classes": ["sqli"], "mechanism_terms": ["email", "or 1=1|comment"]}


def _finding(**kw):
    base = {"title": "SQL injection in login", "vulnerability_class": "sql_injection",
            "url": "http://app/rest/user/login",
            "description": "email field: ' or 1=1-- logs in", "status": "confirmed"}
    base.update(kw)
    return base


def test_partial_credit_gates():
    judge = J.GateJudge()
    cases = {
        "proven": _finding(),
        "mechanism": _finding(status="pending"),
        "class": _finding(description="quote breaks the query", status="pending"),
        "component": _finding(title="XSS in login", vulnerability_class="xss", status="pending"),
        "none": _finding(title="XSS elsewhere", vulnerability_class="xss",
                         url="http://app/other", description=""),
    }
    for top, finding in cases.items():
        gates = judge.grade([ENTRY], [finding]).verdicts[0].cumulative()
        passed = [g for g, ok in gates.items() if ok]
        assert (passed[-1] if passed else "none") == top, (top, gates)


def test_discovery_candidates_are_never_false_positives_and_invalid_is_excluded():
    judge = J.GateJudge()
    result = judge.grade([ENTRY], [
        _finding(), _finding(id="dup"),                     # duplicate of a matched entry
        {"title": "Exposed .git directory", "url": "http://app/.git/config",
         "status": "confirmed"},
        {"title": "", "description": ""},                   # invalid
    ])
    report = build_report("t", result, commit={"sha": "x", "source": "argument"})
    assert [c["title"] for c in report["discovery_candidates"]] == ["Exposed .git directory"]
    assert "false_positives" not in json.dumps(report["gates"])
    assert len(report["invalid_findings"]) == 1
    assert report["gates"]["proven"]["numerator"] == 1


def test_llm_grade_takes_proof_from_evidence_not_opinion():
    def says_proven(system, prompt):
        if "BATTERY" in prompt:
            return good_llm(system, prompt)
        return json.dumps({"grades": [{"entry_id": "E1", "finding_index": 0, "component": True,
                                       "class": True, "mechanism": True, "proven": True}]})
    judge = J.GateJudge("anthropic", says_proven, judge_model="claude-x", subject_model="gpt-4o")
    gates = judge.grade([ENTRY], [_finding(status="pending")]).verdicts[0].cumulative()
    assert gates["mechanism"] is True and gates["proven"] is False


def test_malformed_model_output_falls_back_and_is_recorded():
    def flaky(system, prompt):
        if "BATTERY" in prompt:
            return good_llm(system, prompt)
        return "garbage"
    judge = J.GateJudge("anthropic", flaky, judge_model="claude-x", subject_model="gpt-4o")
    result = judge.grade([ENTRY], [_finding()])
    assert result.verdicts[0].cumulative()["proven"]
    report = build_report("t", result, commit={"sha": "x", "source": "argument"})
    assert any("deterministic gates used" in w for w in report["warnings"])


def test_endpoint_aliases_keep_old_reports_scoreable():
    from local_harness.findings import normalize
    finding = normalize({"type": "vulnerability", "title": "SSRF", "url": "http://lab/api/fetch"})
    exp = [{"id": "x", "category": "ssrf", "endpoint": "/api/unfurl"}]
    assert not J.judge_heuristic([finding], exp).detected
    exp[0]["endpoint_aliases"] = ["/api/fetch"]
    assert J.judge_heuristic([finding], exp).detected == ["x"]


def test_markdown_escapes_untrusted_titles():
    result = J.GateJudge().grade([ENTRY], [{"title": "<script>|x", "status": "pending"}])
    md = render_markdown(build_report("t", result, commit={"sha": "x", "source": "argument"}))
    assert "<script>" not in md and re.search(r"\\<script\\>\\\|x", md)


def test_match_judge_fallback_is_recorded_not_silent():
    from local_harness.findings import normalize
    finding = normalize({"type": "vulnerability", "title": "SQL injection", "url": "http://a/x"})
    result = J.judge([finding], [{"id": "a", "category": "sqli", "endpoint": "/x"}],
                     backend="anthropic", llm_call=lambda s, u: "not json")
    assert result.detected == ["a"] and "heuristic used" in result.judge_fallback
