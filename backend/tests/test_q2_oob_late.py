"""q2 (T77): late OOB callbacks on one owner-bound session per run; interactsh owner binding."""

from __future__ import annotations

import asyncio
import threading
from types import SimpleNamespace

import pytest

from app.services import interactsh_service
from app.services.agent import live_hunt, oob_late
from app.services.agent.evidence_store import evidence_store
from app.services.agent.oob_callback_workflow import run_callback_workflow
from app.services.agent.proof_policy import validate_proof

ORG, SID = 11, "sess-oob-q2"
DOMAIN = "c0rr3lati0n1d.oast.test"


class _Manager:
    def __init__(self, allowed=True):
        self._oob_callbacks_allowed = allowed

    async def _http_exchange(self, method, url, headers=None, body=None, **kwargs):
        exchange = {"request": {"method": method, "url": url, "headers": headers or {},
                                "body": body or ""},
                    "response": {"status": 202, "url": url, "headers": {}, "body": "queued"}}
        artifact_id = evidence_store(self).record("http_exchange", exchange, target=url,
                                                  hypothesis_id=kwargs.get("hypothesis_id", ""))
        return {**exchange, "evidence_id": artifact_id}


class _FakeInteractsh:
    def __init__(self):
        self.registered = []
        self.stopped = []
        self.queue = []
        self.lock = threading.Lock()

    def register(self, server=None, token=None, owner=None):
        self.registered.append(owner)
        return {"success": True, "session_id": "run0sess0001", "payload_domain": DOMAIN,
                "payload_url": f"https://{DOMAIN}", "reused": False}

    def poll(self, session_id, only_new=True, owner=None):
        assert owner == f"{ORG}:{SID}"
        with self.lock:
            rows, self.queue = self.queue, []
        return {"success": True, "session_id": session_id, "alive": True, "interactions": rows}

    def stop(self, session_id, owner=None):
        self.stopped.append((session_id, owner))
        return {"success": True}

    def callback(self, token, protocol="dns"):
        with self.lock:
            self.queue.append({"protocol": protocol, "unique_id": "c0rr3lati0n1d",
                               "full_id": f"{token}.c0rr3lati0n1d", "raw_request": "x"})


@pytest.fixture
def fake(monkeypatch):
    from app.services.agent.tools import current_organization_id, current_session_id

    fake = _FakeInteractsh()
    monkeypatch.setattr(interactsh_service, "register", fake.register)
    monkeypatch.setattr(interactsh_service, "poll", fake.poll)
    monkeypatch.setattr(interactsh_service, "stop", fake.stop)
    tokens = (current_organization_id.set(ORG), current_session_id.set(SID))
    oob_late.stop_run(ORG, SID)
    yield fake
    oob_late.stop_run(ORG, SID)
    current_organization_id.reset(tokens[0])
    current_session_id.reset(tokens[1])


def _plant(manager, monkeypatch, **kw):
    # One in-window poll: no sleep (patching asyncio.sleep would patch it everywhere).
    return run_callback_workflow(manager, url="https://app.test/fetch", field="resource",
                                 hypothesis_id="hyp-1", poll_attempts=1, **kw)


def test_no_grant_means_no_run_session(fake, monkeypatch):
    manager = _Manager(allowed=False)
    assert asyncio.run(oob_late.acquire(manager)) is None
    assert fake.registered == []


def test_probe_uses_a_fresh_token_on_the_run_session(fake, monkeypatch):
    manager = _Manager()

    async def scenario():
        first = await _plant(manager, monkeypatch)
        second = await _plant(manager, monkeypatch)
        return first, second

    first, second = asyncio.run(scenario())
    assert fake.registered == [f"{ORG}:{SID}"]  # one registration for the run
    assert first["late_watch"] and not first["callback_observed"]
    assert first["payload_domain"] != second["payload_domain"]
    assert first["payload_domain"].endswith("." + DOMAIN)
    records = evidence_store(manager).records
    plant = records[first["evidence_ids"][1]]
    assert first["payload_domain"] in plant["payload"]["request"]["url"]


def test_in_window_callback_is_attributed_and_proof_validates(fake, monkeypatch):
    manager = _Manager()
    original = fake.poll

    def poll_with_hit(session_id, only_new=True, owner=None):
        watch = oob_late.get(ORG, SID)
        token = next(iter(watch.plants))
        fake.callback(token)
        return original(session_id, only_new, owner)

    monkeypatch.setattr(interactsh_service, "poll", poll_with_hit)
    result = asyncio.run(_plant(manager, monkeypatch))
    assert result["callback_observed"] and result["proof"]["kind"] == "oob_callback"
    candidate = SimpleNamespace(title="Blind SSRF callback", description="DNS callback",
                                target="https://app.test/fetch", nonce="n")
    ok, why = validate_proof(evidence_store(manager), candidate, result["proof"],
                             result["evidence_ids"])
    assert ok, why


def test_late_callback_is_recorded_attributed_and_wakes_the_planner(fake, monkeypatch):
    manager = _Manager()
    woken = []
    box = live_hunt.inbox(SID)
    box.add_listener(lambda: woken.append(1))

    async def scenario():
        result = await _plant(manager, monkeypatch)
        watch = oob_late.get(ORG, SID)
        token = next(iter(watch.plants))
        fake.callback(token, "http")
        fake.queue.append({"protocol": "dns", "full_id": "unknowntoken1.c0rr3lati0n1d"})
        hits = await watch.poll_now()
        return result, watch, token, hits

    result, watch, token, hits = asyncio.run(scenario())
    assert not result["callback_observed"] and len(hits) == 1
    assert watch.unattributed == 1 and watch.late_hits == 1
    poll_id = hits[0][1]
    record = evidence_store(manager).records[poll_id]
    assert record["kind"] == "oob_poll" and record["hypothesis_id"] == "hyp-1"
    assert record["payload"]["late"] and record["payload"]["canary"] == token
    # Proof with the late poll validates like an in-window one.
    proof = {"kind": "oob_callback", "register_id": result["evidence_ids"][0],
             "plant_id": result["evidence_ids"][1], "poll_id": poll_id}
    candidate = SimpleNamespace(title="Blind SSRF callback", description="late HTTP callback",
                                target="https://app.test/fetch", nonce="n")
    ok, why = validate_proof(evidence_store(manager), candidate, proof,
                             [*result["evidence_ids"], poll_id])
    assert ok, why
    # Wake-up: a live-hunt lead with the proof ids, and a commander note.
    assert woken and any(f["source"] == "oob_callback" and poll_id in f["evidence_ids"]
                         for f in box.facts())
    block = oob_late.block_for_session(ORG, SID)
    assert "Late out-of-band callbacks" in block and poll_id in block
    assert oob_late.block_for_session(ORG, SID) == ""  # drained
    # Another org/session sees nothing.
    assert oob_late.drain_notes(ORG + 1, SID) == [] and oob_late.get(ORG + 1, SID) is None


def test_background_poller_backs_off_and_stops_at_run_end(fake, monkeypatch):
    monkeypatch.setattr(oob_late, "POLL_MIN", 0.01)
    monkeypatch.setattr(oob_late, "POLL_MAX", 0.05)
    manager = _Manager()

    async def scenario():
        await _plant(manager, monkeypatch)
        watch = oob_late.get(ORG, SID)
        token = next(iter(watch.plants))
        fake.callback(token)
        for _ in range(100):
            await asyncio.sleep(0.01)
            if watch.late_hits:
                break
        assert watch.late_hits == 1
        assert oob_late.stop_run(ORG, SID, reason="run completed")
        await asyncio.sleep(0.05)
        return watch

    watch = asyncio.run(scenario())
    assert watch.stopped and watch._task.done()
    for _ in range(50):
        if fake.stopped:
            break
        threading.Event().wait(0.01)
    assert fake.stopped == [("run0sess0001", f"{ORG}:{SID}")]
    assert oob_late.get(ORG, SID) is None


def test_lifetime_cap_ends_the_watch(fake, monkeypatch):
    monkeypatch.setattr(oob_late, "POLL_MIN", 0.01)
    manager = _Manager()

    async def scenario():
        await _plant(manager, monkeypatch)
        watch = oob_late.get(ORG, SID)
        watch.deadline = 0
        watch.kick()
        for _ in range(100):
            await asyncio.sleep(0.01)
            if watch.stopped:
                break
        return watch

    watch = asyncio.run(scenario())
    assert watch.stopped and oob_late.get(ORG, SID) is None


def test_tokens_are_bounded(fake, monkeypatch):
    monkeypatch.setattr(oob_late, "MAX_TOKENS", 3)
    watch = oob_late.RunWatch(ORG, SID, SimpleNamespace(), "s", DOMAIN)
    for n in range(5):
        watch.plant(url=f"https://a.test/{n}", method="GET", location="query", field_name="u")
    assert len(watch.plants) == 3


def test_feature_flag_off_keeps_per_probe_session(fake, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_OOB_LATE_CALLBACKS", False)
    assert asyncio.run(oob_late.acquire(_Manager())) is None


# ------------------------------------------------------------- interactsh ownership


def _session(sid, owner, domain):
    proc = SimpleNamespace(poll=lambda: None)
    session = interactsh_service._Session(sid=sid, proc=proc, output_file="/nonexistent",
                                          owner=owner)
    session.payload_domain = domain
    return session


def test_interactsh_sessions_are_bound_to_their_owner(monkeypatch):
    monkeypatch.setattr(interactsh_service, "_rpc_enabled", lambda: False)
    monkeypatch.setattr(interactsh_service, "_reap_locked", lambda: None)
    monkeypatch.setattr(interactsh_service, "_persist_session", lambda s: None)
    monkeypatch.setattr(interactsh_service, "_stop_locked",
                        lambda sid: interactsh_service._SESSIONS.pop(sid, None) is not None)
    sessions = {"aaaaaaaaaaaa": _session("aaaaaaaaaaaa", "1:run-a", "a1.oast.test")}
    monkeypatch.setattr(interactsh_service, "_SESSIONS", sessions)
    registered = []
    monkeypatch.setattr(interactsh_service, "register",
                        lambda server=None, token=None, owner=None: registered.append(owner)
                        or {"success": True, "session_id": "new"})
    # Another org's run never reuses (and so never learns) org 1's session.
    assert interactsh_service.ensure_session(owner="2:run-b")["session_id"] == "new"
    assert registered == ["2:run-b"]
    reused = interactsh_service.ensure_session(owner="1:run-a")
    assert reused["session_id"] == "aaaaaaaaaaaa" and reused["reused"]
    # Poll, list and stop refuse a foreign owner as if the session did not exist.
    assert not interactsh_service.poll("aaaaaaaaaaaa", owner="2:run-b")["success"]
    assert interactsh_service.list_sessions(owner="2:run-b")["sessions"] == []
    assert interactsh_service.list_sessions(owner="1:run-a")["active_sessions"] == 1
    assert not interactsh_service.stop("aaaaaaaaaaaa", owner="2:run-b")["success"]
    assert "aaaaaaaaaaaa" in sessions
    # Outside an agent run the owner is "", which matches no run's session.
    assert not interactsh_service.poll("aaaaaaaaaaaa")["success"]
    assert interactsh_service.stop("aaaaaaaaaaaa", owner="1:run-a")["success"]


def test_owner_comes_from_the_agent_context(monkeypatch):
    from app.services.agent.tools import current_organization_id, current_session_id

    tokens = (current_organization_id.set(5), current_session_id.set("abc"))
    try:
        assert interactsh_service._owner(None) == "5:abc"
        assert interactsh_service._owner("") == ""
        assert interactsh_service._owner("bad owner!").startswith("invalid:")
    finally:
        current_organization_id.reset(tokens[0])
        current_session_id.reset(tokens[1])
    assert interactsh_service._owner(None) == ""


def test_rpc_carries_the_owner(monkeypatch):
    calls = []
    monkeypatch.setattr(interactsh_service, "_rpc_enabled", lambda: True)
    monkeypatch.setattr(interactsh_service, "_rpc_call",
                        lambda op, **kw: calls.append((op, kw)) or {"success": True})
    interactsh_service.poll("s1", owner="3:x")
    interactsh_service.stop("s1", owner="3:x")
    interactsh_service.list_sessions(owner="3:x")
    assert [kw["owner"] for _op, kw in calls] == ["3:x", "3:x", "3:x"]


def test_owner_survives_persistence(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_INTERACTSH_STATE_DIR", str(tmp_path))
    session = _session("bbbbbbbbbbbb", "4:run", "b.oast.test")
    session.metadata_file = str(tmp_path / "bbbbbbbbbbbb.metadata.json")
    interactsh_service._persist_session(session)
    import json

    assert json.loads((tmp_path / "bbbbbbbbbbbb.metadata.json").read_text())["owner"] == "4:run"


def test_one_owner_cannot_take_every_session_slot(monkeypatch):
    monkeypatch.setattr(interactsh_service, "_rpc_enabled", lambda: False)
    monkeypatch.setattr(interactsh_service, "_pinned", lambda s, t: (s, t, None))
    monkeypatch.setattr(interactsh_service, "_binary", lambda: "/bin/true")
    monkeypatch.setattr(interactsh_service, "_reap_locked", lambda: None)
    sessions = {f"{n:012x}": _session(f"{n:012x}", "1:greedy", f"d{n}.oast.test")
                for n in range(interactsh_service._MAX_SESSIONS_PER_OWNER)}
    monkeypatch.setattr(interactsh_service, "_SESSIONS", sessions)
    refused = interactsh_service.register(owner="1:greedy")
    assert not refused["success"] and "already holds" in refused["error"]


def test_payload_generator_needs_the_oob_grant(monkeypatch):
    from app.services.agent.injection_payloads import generate_payloads

    calls = []
    monkeypatch.setattr(interactsh_service, "ensure_session",
                        lambda *a, **k: calls.append(1) or {"success": True,
                                                            "payload_domain": "x.oast.test"})
    out = generate_payloads("ssrf", allow_oob=False)
    assert calls == [] and "interactsh" not in out and "oob_note" in out
    assert any("COLLABORATOR" in p for p in out["payloads"])
    out = generate_payloads("ssrf")
    assert calls == [1] and not any("COLLABORATOR" in p for p in out["payloads"])


def test_legacy_workflow_stops_its_session_when_polling_fails(monkeypatch):
    stopped = []
    monkeypatch.setattr(interactsh_service, "register", lambda server=None, token=None: {
        "success": True, "session_id": "legacy000001", "payload_domain": "abc123456789.oast.test",
        "payload_url": "https://abc123456789.oast.test", "reused": False})

    def broken_poll(session_id):
        raise RuntimeError("worker gone")

    monkeypatch.setattr(interactsh_service, "poll", broken_poll)
    monkeypatch.setattr(interactsh_service, "stop", lambda session_id: stopped.append(session_id))
    with pytest.raises(RuntimeError):
        asyncio.run(run_callback_workflow(_Manager(allowed=False), url="https://app.test/fetch",
                                          field="resource", poll_attempts=1))
    assert stopped == ["legacy000001"]
