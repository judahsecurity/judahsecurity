"""World-model recorder, shadow scorer and trainer (ARTEX docs/jepa.md parity)."""

import json
import os
import sys
import threading
from pathlib import Path

import httpx
import pytest

from app.services.agent import jepa

SIDECAR = Path(__file__).resolve().parents[1] / "jepa_sidecar"
sys.path.insert(0, str(SIDECAR))
import model as wm  # noqa: E402
import server as wm_server  # noqa: E402
import train as wm_train  # noqa: E402


def _record(rid, url, status, *, length=500, method="GET", identity="anonymous",
            secret="Bearer sk_live_abcdef1234567890", test_type=""):
    return {"id": rid, "identity": identity, "test_type": test_type, "payload": {
        "request": {"method": method, "url": url,
                    "headers": {"Authorization": secret, "Cookie": "session=s3cr3t"}},
        "response": {"status": status, "length": length, "elapsed_s": 0.12,
                     "headers": {"Content-Type": "application/json"}, "body": "token=abc"},
    }}


def test_canonical_form_carries_no_secret_or_url():
    features = jepa.canonical(_record("e1", "https://shop.test/api/orders/12345?id=9&x=1", 200))
    text = json.dumps(features)
    for leaked in ("shop.test", "orders", "12345", "sk_live", "s3cr3t", "token=abc", "Bearer"):
        assert leaked not in text
    assert features["params"] == 2 and features["status"] == 200 and features["content"] == "json"
    # Ids collapse: two orders share one route.
    other = jepa.canonical(_record("e2", "https://shop.test/api/orders/777", 404))
    assert other["route"] == features["route"]
    assert jepa.canonical({"payload": {"request": {"url": "nope"}, "response": {}}}) is None


def test_pairs_follow_each_route_across_passes():
    last = {}
    first = jepa.pairs_from([_record("a", "https://s.test/p/1", 200)], last)
    assert first == []
    pairs = jepa.pairs_from([_record("b", "https://s.test/p/2", 403),
                             _record("c", "https://s.test/other", 200)], last)
    assert len(pairs) == 1 and pairs[0][0]["status"] == 200 and pairs[0][1]["status"] == 403


def test_labels_match_the_sidecar():
    c = {"status": 200, "length_bucket": 5}
    for t in ({"status": 200, "length_bucket": 5}, {"status": 403, "length_bucket": 5},
              {"status": 429, "length_bucket": 2}, {"status": "x"}):
        assert jepa.refused(t) == wm.refused(t)
        assert jepa.unchanged(c, t) == wm.unchanged(c, t)


def _synthetic_pairs(n=200):
    """An admin route always refuses; a list route repeats; a search route varies."""
    pairs = []
    for i in range(n):
        kind = i % 3
        if kind == 0:
            c = {"method": "GET", "route": "admin", "status": 403, "length_bucket": 4}
            t = {"method": "GET", "route": "admin", "status": 403, "length_bucket": 4}
        elif kind == 1:
            c = {"method": "GET", "route": "list", "status": 200, "length_bucket": 10}
            t = {"method": "GET", "route": "list", "status": 200, "length_bucket": 10}
        else:
            c = {"method": "POST", "route": "search", "status": 200, "length_bucket": 8 + i % 4}
            t = {"method": "POST", "route": "search", "status": 200, "length_bucket": 8 + (i + 1) % 4}
        pairs.append((c, t))
    return pairs


def test_model_learns_refusal_and_repeats_then_round_trips(tmp_path):
    model = wm.WorldModel()
    assert model.score({}, {})["untrained"] is True
    model.fit(_synthetic_pairs())
    admin = {"method": "GET", "route": "admin", "status": 403, "length_bucket": 4}
    listing = {"method": "GET", "route": "list", "status": 200, "length_bucket": 10}
    assert model.predict(admin, admin)["p_refused"] > 0.8
    assert model.predict(listing, listing)["p_refused"] < 0.2
    assert model.predict(listing, listing)["p_no_change"] > 0.8
    # An admin route that suddenly answers 200 is surprising.
    odd = {**admin, "status": 200, "length_bucket": 12}
    assert model.score(admin, odd)["surprise"] > model.score(admin, admin)["surprise"] * 3
    path = str(tmp_path / "m.npz")
    model.save(path)
    again = wm.WorldModel.load(path)
    assert again.score(admin, admin) == model.score(admin, admin)


def test_server_requires_its_token_and_scores(tmp_path, monkeypatch):
    model = wm.WorldModel()
    model.fit(_synthetic_pairs())
    path = str(tmp_path / "model.npz")
    model.save(path)
    state = wm_server.State(path)
    server = wm_server.ThreadingHTTPServer(("127.0.0.1", 0),
                                           wm_server.make_handler(state, "tok"))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        assert httpx.get(base + "/health", trust_env=False).json()["trained"] is True
        body = {"pairs": [{"context": {"route": "admin", "status": 403},
                           "target": {"route": "admin", "status": 403}}]}
        assert httpx.post(base + "/score", json=body, trust_env=False).status_code == 401
        reply = httpx.post(base + "/score", json=body, trust_env=False,
                           headers={"Authorization": "Bearer tok"}).json()
        assert reply["untrained"] is False and len(reply["results"]) == 1

        # The backend client talks to it and keeps calibration only.
        from app.core.config import settings

        monkeypatch.setattr(settings, "AGENT_JEPA_MODE", "shadow")
        monkeypatch.setattr(settings, "AGENT_JEPA_RECORD", True)
        monkeypatch.setattr(settings, "AGENT_JEPA_ARCHIVE_DIR", str(tmp_path / "archive"))
        monkeypatch.setattr(settings, "AGENT_JEPA_URL", base)
        monkeypatch.setattr(settings, "AGENT_JEPA_TOKEN", "tok")
        monkeypatch.setattr(jepa, "_breaker_until", 0.0)

        class Manager:
            pass

        manager, brain = Manager(), {}
        records = [_record(str(i), f"https://s.test/admin/{i}", 403) for i in range(5)]
        assert jepa.observe(manager, brain, records, "sess-1")
        summary = jepa.calibration_summary(brain)
        assert summary["scored"] == 4 and 0.0 <= summary["brier_refused"] <= 1.0
        assert "mean_surprise" in summary
        archived = (tmp_path / "archive" / "sess-1.jsonl").read_text().splitlines()
        assert len(archived) == 4 and "s.test" not in archived[0]
    finally:
        server.shutdown()
        server.server_close()


def test_dead_scorer_opens_the_breaker(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_JEPA_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(settings, "AGENT_JEPA_TIMEOUT_S", 0.2)
    monkeypatch.setattr(jepa, "_breaker_until", 0.0)
    pair = [({"status": 200}, {"status": 200})]
    assert jepa.score(pair) is None
    assert jepa._breaker_until > 0
    calls = []
    monkeypatch.setattr(httpx, "post", lambda *a, **k: calls.append(1))
    assert jepa.score(pair) is None and calls == []   # breaker open: no call


def test_off_by_default_and_active_never_acts(monkeypatch):
    from app.core.config import settings

    assert jepa.mode() == "off" and jepa.recording() is False
    assert jepa.observe(object(), {}, [_record("a", "https://s.test/x", 200)], "r") is False
    monkeypatch.setattr(settings, "AGENT_JEPA_MODE", "active")
    assert jepa.mode() == "shadow"


def test_untrained_reply_is_counted_not_scored():
    brain = {}
    jepa.update_calibration(brain, [({}, {})], {"untrained": True, "results": [{}]})
    assert jepa.calibration_summary(brain) == {"seen": 1, "scored": 0, "untrained_batches": 1}


def test_train_script_writes_a_checkpoint_and_reports_calibration(tmp_path, capsys):
    archive = tmp_path / "archive"
    archive.mkdir()
    with (archive / "run.jsonl").open("w") as handle:
        for c, t in _synthetic_pairs(150):
            handle.write(json.dumps({"context": c, "target": t}) + "\n")
        handle.write("not json\n")
    out = tmp_path / "model" / "model.npz"
    assert wm_train.main(["--archive", str(archive), "--out", str(out)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert os.path.exists(out) and report["trained_on"] == 120
    assert report["brier_refused"] < report["brier_refused_baseline"]
    assert wm_train.main(["--archive", str(tmp_path / "empty"), "--out", str(out)]) == 1


def test_orchestrator_pass_keeps_calibration_in_the_brain(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from app.core.config import settings
    from app.services.agent import orchestrator
    from app.services.agent.engagement_brain import EngagementBrain, engagement_brain_from_dict
    from app.services.agent.evidence_store import evidence_store

    monkeypatch.setattr(settings, "AGENT_PASSIVE_SIGNALS", True)
    monkeypatch.setattr(settings, "AGENT_JEPA_MODE", "shadow")
    monkeypatch.setattr(settings, "AGENT_JEPA_ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setattr(jepa, "score", lambda pairs: {
        "untrained": False, "results": [{"surprise": 1.0, "p_refused": 0.9, "p_no_change": 0.9}
                                        for _ in pairs]})
    manager = SimpleNamespace()
    store = evidence_store(manager)
    for i in range(3):
        rec = _record(str(i), f"https://s.test/admin/{i}", 403)
        store.record("http_exchange", rec["payload"], target="https://s.test/")
    me = SimpleNamespace(tool_manager=manager)
    brain = EngagementBrain(target="https://s.test").to_dict()
    updated = orchestrator.AgentOrchestrator._queue_passive_signals(me, brain)
    stats = jepa.calibration_summary(engagement_brain_from_dict(updated).to_dict())
    assert stats["scored"] == 2 and stats["brier_refused"] == pytest.approx(0.01)
