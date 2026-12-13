"""David ARTEX-parity, step 5: worker reliability and receipts.

Model-error retries, provider refusals, the wrap-up turn, the stagnation
signal, and the quote rules shared by the worker and the goal gate.
"""

import json
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import (
    DavidActivity, DavidAnchor, DavidEdge, DavidHostState, DavidNode, DavidRun,
)
from app.services.agent.david import activity as act
from app.services.agent.david import agent_worker as aw
from app.services.agent.david import goal_gate as gg
from app.services.agent.david import graph_store as gs
from app.services.agent.david import planner as P
from app.services.agent.david import state as S
from app.services.agent.david.budget import Budget

pytestmark = pytest.mark.filterwarnings("ignore")


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (DavidRun, DavidNode, DavidEdge, DavidAnchor, DavidActivity, DavidHostState):
        model.__table__.create(engine)
    s = sessionmaker(bind=engine)()
    yield s
    s.close()


@pytest.fixture(autouse=True)
def _fast_retries(monkeypatch):
    monkeypatch.setattr(aw, "MODEL_RETRY_BACKOFF_SECONDS", 0.0)


def _intent(db, summary="Probe /greeting for SSTI"):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, payload={"statement": "Prove SSTI on https://shop.test"})
    gs.add_node(db, run.id, kind=S.KIND_INTENT, payload={"summary": summary, "goal_id": goal.id},
                parents=[goal.id], parent_edge=S.EDGE_SPAWNS)
    return run.id, goal, gs.claim_next_intent(db, run.id, owner="w")


class LLM:
    """Replies in order; an Exception instance is raised; the last repeats."""

    def __init__(self, *replies, meta=None):
        self.replies = list(replies)
        self.calls = 0
        self.meta = meta or {}
        self.seen = []

    async def ainvoke(self, messages):
        self.seen.append(messages)
        r = self.replies[min(self.calls, len(self.replies) - 1)]
        self.calls += 1
        if isinstance(r, Exception):
            raise r
        return SimpleNamespace(content=r if isinstance(r, str) else json.dumps(r),
                               usage_metadata={"total_tokens": 10}, response_metadata=self.meta)


class Tools:
    def __init__(self):
        self.tools = {t: None for t in aw.WORKER_TOOLS}

    async def execute(self, tool, args):
        body = "Hello 49 from the template"
        return {"success": True, "output": json.dumps(
            {"response": {"status": 200, "url": args.get("url", ""), "body_preview": body, "length": len(body)}})}


FINISH = {"actions": [{"finish": {"verdict": "killed", "summary": "not vulnerable"}}]}


@pytest.mark.asyncio
async def test_transient_model_errors_are_retried(db):
    run_id, _, intent = _intent(db)
    llm = LLM(RuntimeError("stream broke"), TimeoutError(), FINISH)
    report = await aw.run_generic_intent(db, run_id, intent, llm=llm, tools_manager=Tools(),
                                         budget=Budget(tokens=10_000, turns=10))
    assert report.verdict == "killed" and report.stop_reason == "done"
    assert report.model_retries == 2 and llm.calls == 3


@pytest.mark.asyncio
async def test_model_errors_past_the_retries_block_the_intent(db):
    run_id, _, intent = _intent(db)
    llm = LLM(RuntimeError("down"))
    report = await aw.run_generic_intent(db, run_id, intent, llm=llm, tools_manager=Tools(),
                                         budget=Budget(tokens=10_000, turns=10))
    assert report.verdict == "blocked" and report.stop_reason == S.StopReason.ERROR.value
    assert "after 3 attempts" in report.error and llm.calls == 3
    assert not report.wrapped_up  # a dead model gets no wrap-up


@pytest.mark.asyncio
@pytest.mark.parametrize("meta", [{"stop_reason": "refusal"}, {"finish_reason": "content_filter"}])
async def test_provider_refusal_is_named_not_read_as_a_verdict(db, meta):
    run_id, _, intent = _intent(db)
    llm = LLM(FINISH, meta=meta)
    report = await aw.run_generic_intent(db, run_id, intent, llm=llm, tools_manager=Tools(),
                                         budget=Budget(tokens=10_000, turns=10))
    assert report.stop_reason == S.StopReason.REFUSAL.value and report.verdict == "blocked"
    assert "refused" in report.error and llm.calls == 1
    from app.services.agent.david.worker import _report_verdict_to_state
    assert _report_verdict_to_state(report) == S.INTENT_BLOCKED


@pytest.mark.asyncio
async def test_wrap_up_saves_observations_after_the_turn_cap(db):
    run_id, _, intent = _intent(db)
    probe = {"calls": [{"tool": "replay_http_request",
                        "args": {"method": "GET", "url": "https://shop.test/greeting?m={{7*7}}"}}]}

    class Wrapper(LLM):
        async def ainvoke(self, messages):
            if "WRAP-UP" in str(messages[-1].content):
                acts = [m.content for m in messages if "[act_" in str(m.content)]
                aid = acts[-1].split("[", 1)[1].split("]", 1)[0]
                self.calls += 1
                return SimpleNamespace(content=json.dumps({
                    "calls": [{"tool": "replay_http_request", "args": {"url": "https://shop.test/x"}}],
                    "actions": [
                        {"record_fact": {"summary": "7*7 renders 49", "activity_id": aid,
                                         "evidence_quote": "Hello 49 from"}},
                        {"finish": {"verdict": "killed", "summary": "ran out; next: try {{7*8}}"}},
                    ]}), usage_metadata={"total_tokens": 10}, response_metadata={})
            return await super().ainvoke(messages)

    llm = Wrapper(probe)
    tools = Tools()
    report = await aw.run_generic_intent(
        db, run_id, intent, llm=llm, tools_manager=tools, budget=Budget(tokens=10_000, turns=50),
        config=aw.GenericWorkerConfig(max_turns=2),
    )
    assert report.wrapped_up and report.facts_written == 1
    # A non-proven verdict given in wrap-up reads as cut short, not as a clean kill.
    assert report.verdict == "inconclusive" and report.summary.startswith("[wrap-up")
    assert len(report.tool_calls) == 2  # wrap-up ran no tools
    fact = gs.nodes_by_kind(db, run_id, S.KIND_FACT)[0].payload
    assert fact["confidence"] == S.CONFIDENCE_OBSERVED


@pytest.mark.asyncio
async def test_no_wrap_up_for_a_killed_intent(db):
    run_id, _, intent = _intent(db)
    gs.update_node_state(db, run_id, intent.id, S.INTENT_STOPPED)
    llm = LLM(FINISH)
    report = await aw.run_generic_intent(db, run_id, intent, llm=llm, tools_manager=Tools(),
                                         budget=Budget(tokens=10_000, turns=10))
    assert llm.calls == 0 and not report.wrapped_up and report.stop_reason == S.StopReason.OPERATOR.value


def test_quotes_normalize_whitespace_only():
    out = "<p>Hello\n    49</p>\r\n<footer>ok</footer>"
    assert act.quote_in(out, "<p>Hello 49</p>")
    assert not act.quote_in(out, "<p>hello 49</p>")  # case still exact
    assert not act.quote_in(out, "ok")  # too short
    assert not act.quote_in(out * 30, "\n".join(["<footer>ok</footer>"] * 21))  # a pasted block
    # The goal gate applies the worker's rule, with the fact floor.
    assert gg._quote_is_verbatim("<p>Hello  49</p>", out)
    assert not gg._quote_is_verbatim("49</p>", out)


def test_fact_quote_floor(db):
    run_id, _, intent = _intent(db)
    row = act.record(db, run_id, intent.id, "replay_http_request", {"url": "https://shop.test/"},
                     {"success": True, "output": "status 200 ok, Hello 49 from the template"})
    short = aw.record_fact(db, run_id, intent.id, {"summary": "ok", "activity_id": row.id, "evidence_quote": "200 ok"})
    long = aw.record_fact(db, run_id, intent.id, {"summary": "49", "activity_id": row.id,
                                                  "evidence_quote": "Hello 49 from"})
    assert short.confidence == S.CONFIDENCE_INFERRED and long.confidence == S.CONFIDENCE_OBSERVED


def test_stagnation_signal(db):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, payload={"statement": "Prove IDOR on https://shop.test"})
    for i in (1, 2, 3):
        gs.add_node(db, run.id, kind=S.KIND_INTENT, state=S.INTENT_DONE,
                    payload={"summary": f"Try order id {i} on /api/orders"}, parents=[goal.id],
                    parent_edge=S.EDGE_SPAWNS)
    for i in (1, 2, 3):
        it = gs.add_node(db, run.id, kind=S.KIND_INTENT, state=S.INTENT_DONE,
                         payload={"summary": f"Fuzz param {i}"}, parents=[goal.id], parent_edge=S.EDGE_SPAWNS)
        if i == 3:
            gs.add_node(db, run.id, kind=S.KIND_FINDING, state="confirmed", payload={"title": "x"},
                        parents=[it.id], parent_edge=S.EDGE_YIELDS)
    got = P.stagnating_directions(db, run.id)
    assert [d["direction"] for d in got] == ["try order id # on /api/orders"]
    assert got[0]["attempts"] == 3
    assert "Stagnating directions" in P._planner_context(db, run.id)
