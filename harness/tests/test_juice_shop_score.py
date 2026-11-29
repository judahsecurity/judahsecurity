from local_harness.benchmark import juice_shop
from local_harness.benchmark.run import load_ground_truth, DEFAULT_GROUND_TRUTH


def ch(name, solved=False, difficulty=1, tags=None, updated="2026-11-28T18:00:00Z"):
    return {"key": name.replace(" ", ""), "name": name, "solved": solved,
            "difficulty": difficulty, "tags": tags or [], "updatedAt": updated}


START = "2026-11-28T14:34:00Z"


def test_scores_against_answer_key():
    before = [
        ch("Login Admin", solved=True, updated="2026-11-28T14:22:02Z"),
        ch("DOM XSS"), ch("View Basket", difficulty=2), ch("Upload Type", difficulty=3),
        ch("Poison Null Byte", difficulty=4),
        ch("Christmas Special", difficulty=4, tags=["Danger Zone"]),
    ]
    after = [
        ch("Login Admin", solved=True, updated="2026-11-28T14:22:02Z"),
        ch("DOM XSS"),
        ch("View Basket", solved=True, difficulty=2),
        ch("Upload Type", solved=True, difficulty=3),
        ch("Poison Null Byte", solved=True, difficulty=4),
        ch("Christmas Special", difficulty=4, tags=["Danger Zone"]),
    ]
    findings = [
        {"title": "Login SQL injection gives admin", "endpoint": "/rest/user/login"},
        {"title": "DOM XSS via innerHTML", "endpoint": "/#/search?q="},
        {"title": "Basket IDOR: read any user's basket", "endpoint": "/rest/basket/{id}"},
        {"title": "Double-encoded null byte bypass", "endpoint": "/ftp/x%2500.md"},
        {"title": "JWT never expires", "endpoint": "session"},
    ]
    s = juice_shop.score(before, after, findings, run_started_at=START).to_dict()

    assert s["total_challenges"] == 6
    assert s["in_scope_challenges"] == 5           # Danger Zone excluded
    assert s["solved_by_run_names"] == ["Poison Null Byte", "Upload Type", "View Basket"]
    assert s["solved_before_run_names"] == ["Login Admin"]
    assert s["findings"] == {
        "maps_to_solved": 2,           # basket, null byte
        "detected_not_triggered": 1,   # DOM XSS proved harmlessly
        "refound_pre_solved": 1,       # login SQLi
        "real_no_challenge": 1,        # token expiry
    }
    # Solved during the run but never written up.
    assert s["solved_without_finding"] == ["Upload Type"]
    assert s["reporting_faults"] == 1
    assert any("already solved" in w for w in s["warnings"])


def test_timestamp_excludes_carried_over_solves_without_before_snapshot():
    after = [ch("Score Board", solved=True, updated="2026-11-28T14:00:00Z"),
             ch("Admin Section", solved=True)]
    s = juice_shop.score([], after, [], run_started_at=START).to_dict()
    assert s["solved_by_run_names"] == ["Admin Section"]
    assert s["solved_before_run_names"] == ["Score Board"]


def test_flags_score_board_peeking():
    after = [ch("Score Board", solved=True)]
    s = juice_shop.score([ch("Score Board")], after, [], run_started_at=START).to_dict()
    assert any("answer key" in w for w in s["warnings"])


def test_example_ground_truth_enables_answer_key():
    corpus = load_ground_truth(DEFAULT_GROUND_TRUTH)
    assert corpus["juice-shop"]["answer_key"]["type"] == "juice_shop"


def test_driver_scores_saved_snapshots(tmp_path):
    import json
    from local_harness.benchmark.run import _answer_key_score

    spec = {"answer_key": {"type": "juice_shop"}}
    (tmp_path / "answer_key_before.json").write_text(json.dumps(
        {"taken_at": START, "challenges": [ch("View Basket")]}))
    (tmp_path / "answer_key_after.json").write_text(json.dumps(
        {"challenges": [ch("View Basket", solved=True)]}))
    result = _answer_key_score("js", spec, [{"title": "basket idor any user"}], tmp_path)
    assert result["solved_by_run"] == 1 and result["reporting_faults"] == 0
    assert (tmp_path / "answer_key_score.json").exists()
    assert _answer_key_score("x", {}, [], tmp_path) is None
