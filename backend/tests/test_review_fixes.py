"""Fixes from the branch review: per-session probe state, replay safety."""

import base64

from app.services.agent.tools import ASMToolsManager, current_session_id
from app.services.deep_crawl_service import safe_form_submit_allowed
from probe_sandbox import egress


def _exchange(url="https://t.example/a", body="same", elapsed=0.05, **response):
    return {"request": {"method": "GET", "url": url, "headers": {}, "body": ""},
            "response": {"status": 200, "headers": {"Content-Type": "text/html"},
                         "body": body, "elapsed_s": elapsed, **response}}


def test_probe_state_is_per_session():
    manager = ASMToolsManager()
    token = current_session_id.set("session-a")
    try:
        manager._observe_for_replay([_exchange(), _exchange()])
        manager._probe_memo()["k"] = {"result": {"ok": True}}
        manager._loop_guard_history.append("attempt")
        assert manager._replay_cache_for_job()
    finally:
        current_session_id.reset(token)
    token = current_session_id.set("session-b")
    try:
        assert manager._replay_cache_for_job() == []
        assert manager._probe_memo() == {}
        assert manager._loop_guard_history == []
    finally:
        current_session_id.reset(token)


def test_slow_and_undecoded_answers_are_never_replayed():
    manager = ASMToolsManager()
    manager._observe_for_replay([_exchange(elapsed=5.0), _exchange(elapsed=5.0)])
    assert manager._replay_cache_for_job() == []
    manager = ASMToolsManager()
    note = {"decode_note": "stored still br-encoded"}
    manager._observe_for_replay([_exchange(**note), _exchange(**note)])
    assert manager._replay_cache_for_job() == []


def test_replay_cache_stays_within_the_relay_budget():
    manager = ASMToolsManager()
    big = "x" * (60 * 1024)
    for i in range(60):
        url = f"https://t.example/p{i}"
        manager._observe_for_replay([_exchange(url, big), _exchange(url, big)])
    rows = manager._replay_cache_for_job()
    total = sum(len(base64.b64decode(row["body_b64"])) for row in rows)
    assert rows and total <= egress.MAX_REPLAY_BYTES
    # The newest entries are kept.
    assert any(row["fingerprint"] == egress.request_fingerprint(
        "GET", "https://t.example/p59", {}, "") for row in rows)


def test_custom_credential_headers_are_never_replayed():
    for name in ("X-Api-Key", "X-Auth-Token", "X-Access-Token", "Api-Key", "x-session-id"):
        assert egress.request_fingerprint("GET", "https://t.example/a", {name: "k"}, "") is None
    assert egress.request_fingerprint("GET", "https://t.example/a", {"Accept": "*/*"}, "")


def test_probe_reuse_skips_commands_that_read_data_files():
    assert not ASMToolsManager._probe_reusable("curl -d @payload.xml https://t/s")
    assert not ASMToolsManager._probe_reusable("curl -b cookies.txt https://t/")
    assert ASMToolsManager._probe_reusable("curl -d '<a><b>1</b></a>' https://t/s")
    assert ASMToolsManager._probe_reusable("cat > a.py <<'EOF'\nprint(1)\nEOF\npython3 a.py")


def test_check_out_form_is_not_submitted():
    form = {"method": "POST", "action": "https://t.example/api/process",
            "submit_label": "Check out", "input_types": ["text"]}
    assert not safe_form_submit_allowed(form)
    assert safe_form_submit_allowed(dict(form, submit_label="Check stock"))
