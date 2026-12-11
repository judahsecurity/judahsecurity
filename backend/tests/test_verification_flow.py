"""Findings reach the verifier early, with what it needs: the proof packet at
submission, best-supported-first batches, and verification during the hunt."""

import asyncio
import json
from types import SimpleNamespace

from app.core.config import settings
from app.services.agent import independent_verify, proof_packet, tester_loop
from app.services.agent.engagement_brain import engagement_brain_from_dict
from app.services.agent.evidence_store import evidence_store
from app.services.agent.tools import ASMToolsManager

T = "https://shop.test"


def _exchange(manager, url, body, method="GET", identity="anonymous", headers=None):
    return evidence_store(manager).record(
        "http_exchange", {"request": {"method": method, "url": url, "identity": identity},
                          "response": {"status": 200, "url": url, "body": body,
                                       "headers": headers or {}}},
        target=url, success=True)


def test_packet_rules_per_class():
    manager = ASMToolsManager()
    store = evidence_store(manager)
    true_id = _exchange(manager, T + "/catalog?category=Gin'+AND+1=1--", "12 products")
    false_id = _exchange(manager, T + "/catalog?category=Gin'+AND+1=2--", "0 products")
    xss_id = _exchange(manager, T + "/blog?search=prowlx91ab", "<b>prowlx91ab</b>")

    assert proof_packet.assess(store, vulnerability_class="sql_injection",
                               evidence_ids=[true_id, false_id])["complete"]
    single = proof_packet.assess(store, vulnerability_class="sql_injection", evidence_ids=[true_id])
    assert not single["complete"] and "pair" in single["missing"][0]
    assert proof_packet.assess(store, vulnerability_class="xss", evidence_ids=[xss_id],
                               proof_marker="prowlx91ab")["complete"]
    assert not proof_packet.assess(store, vulnerability_class="xss", evidence_ids=[xss_id])["complete"]
    xxe = proof_packet.assess(store, vulnerability_class="xxe", evidence_ids=[xss_id])
    assert not xxe["complete"] and "run_oob_callback_workflow" in xxe["missing"][0]
    poll = store.record("oob_poll", {"interactions": [{"protocol": "http"}]}, target=T + "/x",
                        success=True)
    assert proof_packet.assess(store, vulnerability_class="xxe", evidence_ids=[poll])["complete"]
    made_up = proof_packet.assess(store, vulnerability_class="xss", evidence_ids=["ev-fake"])
    assert not made_up["complete"] and "never recorded" in made_up["missing"][0]


def test_submission_refuses_once_by_name_then_accepts_marked(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_PROOF_PACKET", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_SELF_CHALLENGE", False, raising=False)
    manager = ASMToolsManager()
    manager._engagement_brain = {}
    one = _exchange(manager, T + "/catalog?category=Gin'", "error")
    first = json.loads(asyncio.run(manager.submit_finding_candidate(
        title="SQL injection in category", target=T + "/catalog", evidence="error",
        evidence_ids=[one], vulnerability_class="sql_injection")))
    assert first["error"] == "proof_packet_incomplete" and "pair" in first["missing"][0]
    second = json.loads(asyncio.run(manager.submit_finding_candidate(
        title="SQL injection in category", target=T + "/catalog", evidence="error",
        evidence_ids=[one], vulnerability_class="sql_injection")))
    assert second["candidate"]["id"]
    raw = engagement_brain_from_dict(manager._engagement_brain).candidates[0]
    assert raw["proof_packet"]["complete"] is False

    xss = _exchange(manager, T + "/blog?search=prowlx91ab", "<b>prowlx91ab</b>")
    ok = json.loads(asyncio.run(manager.submit_finding_candidate(
        title="Reflected XSS in search", target=T + "/blog", evidence="reflected",
        evidence_ids=[xss], vulnerability_class="xss", proof_marker="prowlx91ab")))
    raw = next(c for c in engagement_brain_from_dict(manager._engagement_brain).candidates
               if c["id"] == ok["candidate"]["id"])
    assert raw["proof_packet"]["complete"] is True


def test_verification_order_and_batches():
    candidates = [
        {"id": "rest", "status": "pending", "vulnerability_class": "authorization",
         "evidence_ids": ["e"]},
        {"id": "weak", "status": "pending", "vulnerability_class": "authorization",
         "evidence_ids": ["e"], "proof_packet": {"complete": False}},
        {"id": "packet", "status": "pending", "vulnerability_class": "ssti",
         "evidence_ids": ["e"], "proof_packet": {"complete": True}},
        {"id": "replayed", "status": "pending", "vulnerability_class": "authorization",
         "evidence_ids": ["e"], "reproduction": {"status": "reproduced"}},
        {"id": "scripted", "status": "pending", "vulnerability_class": "exposure"},
        {"id": "nothing", "status": "pending", "vulnerability_class": "authorization"},
        {"id": "done", "status": "inconclusive", "vulnerability_class": "xss", "evidence_ids": ["e"]},
    ]
    state = {"engagement_brain": {"candidates": candidates}}
    step = tester_loop._pending_candidate_verify_step(state, [])
    assert step["tool_args"]["candidate_ids"] == "replayed,packet,scripted,rest"
    assert step["tool_args"]["max_parallel"] == 3
    # Each batch counts as an attempt for its members; two attempts each.
    trace = [step, step]
    nxt = tester_loop._pending_candidate_verify_step(state, trace)
    assert nxt["tool_args"]["candidate_id"] == "weak" and "candidate_ids" not in nxt["tool_args"]


def test_independent_verify_takes_a_batch(monkeypatch):
    manager = ASMToolsManager()
    brain = engagement_brain_from_dict({})
    for cid in ("a", "b", "c"):
        brain.candidates.append({"id": cid, "title": cid, "status": "pending"})
    manager._engagement_brain = brain.to_dict()
    seen = []

    async def fake_verify(cands, **kwargs):
        seen.append(sorted(c.id for c in cands))
        return []

    monkeypatch.setattr(independent_verify, "run_independent_verifiers", fake_verify)
    asyncio.run(manager.independent_verify(candidate_ids="a,c", max_parallel=3))
    assert seen == [["a", "c"]]


def test_hunt_verifies_a_workers_candidates_when_it_finishes(monkeypatch):
    """Candidates used to wait for the whole hunt to end."""
    from app.services.agent import fireteam_service, hunt_engine, prior_findings, replay_verify

    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_HUNT_VERIFY_INLINE", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_HUNT_LIVE_TRAFFIC", False, raising=False)
    monkeypatch.setattr(settings, "AGENT_APP_GRAPH", False, raising=False)
    monkeypatch.setattr(prior_findings, "ensure_prior_findings", lambda *a, **k: None)
    manager = ASMToolsManager()
    manager._engagement_brain = {}
    manager._capability_map = {"target": T + "/"}
    manager._cheap_llm = lambda: None
    order = []

    async def fake_specialist(profile, mission, targets, llm, tools, **kwargs):
        brain = engagement_brain_from_dict(tools._engagement_brain)
        independent_verify.submit_candidate(brain, title="Reflected XSS in search",
                                            target=T + "/blog", evidence="x", evidence_ids=["e1"])
        tools._engagement_brain = brain.to_dict()
        order.append("worker_done")
        return SimpleNamespace(verdict="proven", summary="xss", key_findings=[], facts=[],
                               hypothesis_results=[], leads=[], tool_calls=[], specialist="xss",
                               mission=mission, hypothesis_ids=[], coverage_cell_id="")

    async def fake_verify(cands, **kwargs):
        order.append(("verify", [c.title for c in cands]))
        return []

    async def fake_reproduce(manager, ids=()):
        order.append("replay")
        return []

    class OneTaskEngine:
        def __init__(self, **kwargs):
            self._run_worker = kwargs["run_worker"]
            self.deadline = 10 ** 12
            self.facts = []

        def notify(self):
            pass

        def memory(self):
            return {"facts": [], "routes": [], "todo": []}

        async def run(self):
            await self._run_worker(hunt_engine.Intent(id="T1", title="xss", specialist="xss",
                                                      target=T + "/blog", parameter="search",
                                                      objective="test", round=1))
            order.append("hunt_done")
            return {"rounds": 1, "tasks": [], "by_status": {}, "rejected": [], "facts": [],
                    "todo": [], "stop_reason": "idle", "elapsed_seconds": 1}

    monkeypatch.setattr(fireteam_service, "_run_specialist", fake_specialist)
    monkeypatch.setattr(fireteam_service, "get_specialist", lambda name: SimpleNamespace(name=name))
    monkeypatch.setattr(independent_verify, "run_independent_verifiers", fake_verify)
    monkeypatch.setattr(replay_verify, "reproduce_open_candidates", fake_reproduce)
    monkeypatch.setattr(hunt_engine, "HuntEngine", OneTaskEngine)
    result = asyncio.run(manager.run_hunt_engine(target=T + "/", max_seconds=120))
    assert result["success"], result
    assert order.index("worker_done") < order.index("replay") < order.index(
        ("verify", ["Reflected XSS in search"]))
    assert result["hunt"]["verified_while_hunting"] == 1
