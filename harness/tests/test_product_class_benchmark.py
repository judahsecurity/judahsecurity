import json

from local_harness.product_class_benchmark import main, score_corpus


def _run(root, name, *, target, specialist, state, attempts, finding=None, complete=True):
    directory = root / name
    directory.mkdir()
    assessment = {
        "target": target, "scope": target, "complete": complete, "error": None,
        "cost_usd": 0.25,
        "token_usage": {"calls": [{"model": "lab-model"}]},
        "max_turns": 4, "max_iterations": 30, "price_limit_usd": 5.0,
        "ledger_metrics": {"receipt_complete": True, "duration_seconds": 12, "test_actions": 2},
    }
    ledger = [{"status": "completed", "hypotheses": [{
        "specialist": specialist, "state": state, "attempts": attempts,
        "evidence_ids": ["evidence-1"] if attempts else [],
    }]}]
    (directory / "product_assessment.json").write_text(json.dumps(assessment))
    (directory / "agent_ledger.json").write_text(json.dumps(ledger))
    (directory / "findings.jsonl").write_text(json.dumps(finding) + "\n" if finding else "")


def _case(name, polarity, *, expected):
    return {
        "id": name, "bug_class": "idor", "polarity": polarity,
        "run_dir": name, "target": f"https://{name}.test",
        "specialist": "api_authz", "expected_findings": expected,
    }


def test_positive_and_negative_require_verified_proof_and_evidenced_rejection(tmp_path):
    expected = [{"id": "owner-read", "category": "idor", "endpoint": "/private/1"}]
    finding = {
        "type": "vulnerability", "title": "IDOR in private object",
        "url": "https://positive.test/private/1", "confidence": "confirmed",
        "raw_data": {"poc": {
            "confirmed": True, "endpoint": "https://positive.test/private/1",
            "response_snippet": "verified owner record",
        }},
    }
    _run(tmp_path, "positive", target="https://positive.test", specialist="api_authz",
         state="proven_with_evidence", attempts=1, finding=finding)
    _run(tmp_path, "negative", target="https://negative.test", specialist="api_authz",
         state="negative_with_evidence", attempts=1)
    corpus = {"cases": [_case("positive", "positive", expected=expected),
                        _case("negative", "negative", expected=[])]}
    path = tmp_path / "corpus.json"
    path.write_text(json.dumps(corpus))

    report = score_corpus(path)
    assert [row["status"] for row in report["cases"]] == ["pass", "pass"]
    assert report["by_class"]["idor"]["pass"] is True
    assert report["by_class"]["idor"]["verified_recall"] == 1.0

    assessment_path = tmp_path / "negative" / "product_assessment.json"
    assessment = json.loads(assessment_path.read_text())
    assessment["price_limit_usd"] = 10.0
    assessment_path.write_text(json.dumps(assessment))
    assert score_corpus(path)["by_class"]["idor"]["comparable_runs"] is False
    assessment["price_limit_usd"] = 5.0
    assessment_path.write_text(json.dumps(assessment))

    finding["raw_data"]["poc"]["confirmed"] = False
    (tmp_path / "positive" / "findings.jsonl").write_text(json.dumps(finding) + "\n")
    assert score_corpus(path)["cases"][0]["status"] == "fail"


def test_negative_false_positive_and_incomplete_run_are_not_passing(tmp_path):
    false_positive = {
        "type": "vulnerability", "title": "IDOR claim", "url": "https://negative.test/private/1"
    }
    _run(tmp_path, "negative", target="https://negative.test", specialist="api_authz",
         state="negative_with_evidence", attempts=1, finding=false_positive)
    _run(tmp_path, "positive", target="https://positive.test", specialist="api_authz",
         state="proven_with_evidence", attempts=1, complete=False)
    path = tmp_path / "corpus.json"
    path.write_text(json.dumps({"cases": [
        _case("positive", "positive", expected=[
            {"id": "owner-read", "category": "idor", "endpoint": "/private/1"}]),
        _case("negative", "negative", expected=[]),
    ]}))

    report = score_corpus(path)
    assert report["cases"][0]["status"] == "incomplete"
    assert report["cases"][1]["status"] == "fail"
    assert report["by_class"]["idor"]["incomplete_or_error"] == 1
    assert report["by_class"]["idor"]["pass"] is False


def test_partial_ledger_cannot_pass_even_if_response_claims_completion(tmp_path):
    _run(tmp_path, "negative", target="https://negative.test", specialist="api_authz",
         state="negative_with_evidence", attempts=1)
    ledger_path = tmp_path / "negative" / "agent_ledger.json"
    ledger = json.loads(ledger_path.read_text())
    ledger[-1]["status"] = "partial"
    ledger_path.write_text(json.dumps(ledger))
    path = tmp_path / "corpus.json"
    path.write_text(json.dumps({"cases": [_case("negative", "negative", expected=[])]}))

    report = score_corpus(path)
    assert report["cases"][0]["status"] == "incomplete"
    assert report["cases"][0]["final_run_status"] == "partial"


def test_known_gap_class_is_reported_but_does_not_gate_exit(tmp_path):
    expected = [{"id": "owner-read", "category": "idor", "endpoint": "/private/1"}]
    finding = {
        "type": "vulnerability", "title": "IDOR in private object",
        "url": "https://positive.test/private/1", "confidence": "confirmed",
        "raw_data": {"poc": {"confirmed": True, "endpoint": "https://positive.test/private/1",
                             "response_snippet": "verified owner record"}},
    }
    _run(tmp_path, "positive", target="https://positive.test", specialist="api_authz",
         state="proven_with_evidence", attempts=1, finding=finding)
    _run(tmp_path, "negative", target="https://negative.test", specialist="api_authz",
         state="negative_with_evidence", attempts=1)
    _run(tmp_path, "gap-positive", target="https://gap-positive.test", specialist="auth_logic",
         state="candidate", attempts=1)
    _run(tmp_path, "gap-negative", target="https://gap-negative.test", specialist="auth_logic",
         state="negative_with_evidence", attempts=1)
    gap = "no deterministic validator"
    cases = [_case("positive", "positive", expected=expected), _case("negative", "negative", expected=[])]
    for name, polarity in (("gap-positive", "positive"), ("gap-negative", "negative")):
        cases.append({
            "id": name, "bug_class": "jwt", "polarity": polarity, "run_dir": name,
            "target": f"https://{name}.test", "specialist": "auth_logic", "known_gap": gap,
            "expected_findings": [{"id": "jwt", "category": "auth", "endpoint": "/api/documents/{id}"}]
            if polarity == "positive" else [],
        })
    path = tmp_path / "corpus.json"
    path.write_text(json.dumps({"cases": cases}))

    report = score_corpus(path)
    assert report["by_class"]["jwt"]["known_gap"] == gap
    assert report["by_class"]["jwt"]["verified_recall"] == 0.0
    assert report["by_class"]["jwt"]["pass"] is False
    assert report["by_class"]["idor"]["known_gap"] is None
    assert main([str(path)]) == 0
    cases[-1].pop("known_gap")
    cases[-2].pop("known_gap")
    path.write_text(json.dumps({"cases": cases}))
    assert main([str(path)]) == 2


def _positive(tmp_path, name, hypotheses, *, complete=True):
    directory = tmp_path / name
    _run(tmp_path, name, target=f"https://{name}.test", specialist="api_authz",
         state="negative_with_evidence", attempts=1, complete=complete)
    ledger_path = directory / "agent_ledger.json"
    ledger = json.loads(ledger_path.read_text())
    ledger[-1]["hypotheses"] = hypotheses
    ledger_path.write_text(json.dumps(ledger))
    return _case(name, "positive", expected=[
        {"id": "owner-read", "category": "idor", "endpoint": "/private/1"}])


def test_miss_reason_names_the_stage_that_lost_the_bug(tmp_path):
    def hyp(state, attempts):
        return {"specialist": "api_authz", "state": state, "attempts": attempts,
                "evidence_ids": ["e"] if attempts else []}

    cases = [
        _positive(tmp_path, "unreached", []),
        _positive(tmp_path, "budget", [hyp("skipped_by_budget", 0)]),
        _positive(tmp_path, "blocked", [hyp("blocked", 0)]),
        _positive(tmp_path, "idle", [hyp("not_attempted", 0)]),
        _positive(tmp_path, "gated", [hyp("proven_with_evidence", 2)]),
        _positive(tmp_path, "nosignal", [hyp("negative_with_evidence", 3)]),
        _positive(tmp_path, "cut", [hyp("interrupted", 1)]),
        _positive(tmp_path, "crashed", [hyp("proven_with_evidence", 1)], complete=False),
    ]
    path = tmp_path / "corpus.json"
    path.write_text(json.dumps({"cases": cases}))

    report = score_corpus(path)
    reasons = {row["id"]: row["miss_reason"] for row in report["cases"]}
    assert reasons == {
        "unreached": "surface_not_reached",
        "budget": "skipped_by_budget",
        "blocked": "blocked",
        "idle": "not_attempted",
        "gated": "found_not_published",
        "nosignal": "tested_no_signal",
        "cut": "interrupted",
        "crashed": "incomplete_run",
    }
    assert report["miss_reasons"]["surface_not_reached"] == 1
    assert report["by_class"]["idor"]["miss_reasons"]["found_not_published"] == 1


def test_passing_cases_have_no_miss_reason_and_mode_breaks_comparability(tmp_path):
    expected = [{"id": "owner-read", "category": "idor", "endpoint": "/private/1"}]
    finding = {
        "type": "vulnerability", "title": "IDOR in private object",
        "url": "https://positive.test/private/1", "confidence": "confirmed",
        "raw_data": {"poc": {"confirmed": True, "endpoint": "https://positive.test/private/1",
                             "response_snippet": "verified owner record"}},
    }
    _run(tmp_path, "positive", target="https://positive.test", specialist="api_authz",
         state="proven_with_evidence", attempts=1, finding=finding)
    _run(tmp_path, "negative", target="https://negative.test", specialist="api_authz",
         state="negative_with_evidence", attempts=1)
    path = tmp_path / "corpus.json"
    path.write_text(json.dumps({"cases": [_case("positive", "positive", expected=expected),
                                          _case("negative", "negative", expected=[])]}))
    report = score_corpus(path)
    assert [row["miss_reason"] for row in report["cases"]] == [None, None]
    assert report["miss_reasons"] == {}

    assessment_path = tmp_path / "negative" / "product_assessment.json"
    assessment = json.loads(assessment_path.read_text())
    assessment["assessment_mode"] = "deep"
    assessment_path.write_text(json.dumps(assessment))
    assert score_corpus(path)["by_class"]["idor"]["comparable_runs"] is False


def test_model_calls_and_input_tokens_are_reported_per_case_and_class(tmp_path):
    for name in ("positive", "negative"):
        _run(tmp_path, name, target=f"https://{name}.test", specialist="api_authz",
             state="negative_with_evidence", attempts=1)
        path = tmp_path / name / "product_assessment.json"
        assessment = json.loads(path.read_text())
        assessment["token_usage"].update({
            "call_count": 120, "input_tokens": 900_000,
            "calls_by_task": {"reasoning": 70, "offensive": 50},
        })
        path.write_text(json.dumps(assessment))
    expected = [{"id": "owner-read", "category": "idor", "endpoint": "/private/1"}]
    corpus = {"cases": [_case("positive", "positive", expected=expected),
                        _case("negative", "negative", expected=[])]}
    corpus_path = tmp_path / "corpus.json"
    corpus_path.write_text(json.dumps(corpus))

    report = score_corpus(corpus_path)

    assert report["cases"][0]["model_calls"] == 120
    assert report["cases"][0]["model_calls_by_task"] == {"reasoning": 70, "offensive": 50}
    assert report["by_class"]["idor"]["model_calls"] == 240
    assert report["by_class"]["idor"]["input_tokens"] == 1_800_000
