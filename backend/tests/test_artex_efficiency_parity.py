"""ARTEX-parity efficiency: sweep guard, specialist compaction, layered
budgets with a wrap-up reserve, and scoped worker context."""

import asyncio
import json
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from app.core.config import settings
from app.services.agent import fireteam_service, layered_budget, orchestrator
from app.services.agent.fireteam_service import (
    SpecialistProfile,
    SpecialistReport,
    _run_specialist,
    _specialist_opening,
    run_fireteam,
)
from app.services.agent.layered_budget import (
    ParentBudget,
    RunBudget,
    current_run_budget,
    parent_budget,
)
from app.services.agent.loop_guard import (
    Attempt,
    attempts_from_trace,
    call_route,
    check_before_call,
)
from app.services.agent.operation_directive import OperationDirective
from app.services.agent.specialist_compaction import RECALL_TOOL, TranscriptCompactor
from app.services.agent.worker_projection import (
    OVERVIEW_TOOL,
    BrainOverview,
    project_brain,
)

TARGET = "https://app.example.test"


# ---------------------------------------------------------------------------
# 1. Sweep guard
# ---------------------------------------------------------------------------

def _sweep(n, *, route="https://a.test/api/user", body=lambda i: f"forbidden for id {i}",
           tool="scoped_http_get", success=True):
    return [
        Attempt(tool, {"url": f"{route}?id={i}"}, success,
                "" if success else body(i),
                json.dumps({"status": 403, "body": body(i), "elapsed_ms": 10 + i})
                + f" [[UNTRUSTED_DATA_BEGIN nonce=n{i}x]]")
        for i in range(1, n + 1)
    ]


def test_route_ignores_query_and_keeps_method_host_path():
    assert call_route("t", {"url": "https://A.test:8443/api//user/?id=1", "method": "post"}) \
        == "POST https://a.test:8443/api/user"
    assert call_route("t", {"endpoint": "/api/x?q=1", "host": "a.test"}) == "ANY a.test/api/x"
    assert call_route("t", {"request": {"url": "https://a.test/p", "method": "PUT"}}) \
        == "PUT https://a.test/p"
    assert call_route("t", {"command": "id"}) == ""


def test_five_varied_values_with_one_answer_refuse_the_sixth():
    history = _sweep(5)
    verdict = check_before_call("scoped_http_get", {"url": "https://a.test/api/user?id=99"}, history)
    assert verdict is not None and verdict.kind == "sweep_loop"
    assert verdict.count == 5 and "a.test/api/user" in verdict.route
    assert "SWEEP GUARD" in verdict.message()
    # Four is below the threshold.
    assert check_before_call("scoped_http_get", {"url": "https://a.test/api/user?id=99"},
                             history[:4]) is None


def test_sweep_needs_identical_answers_same_route_and_same_tool():
    varied = _sweep(5, body=lambda i: "alice" if i == 3 else "forbidden")
    assert check_before_call("scoped_http_get", {"url": "https://a.test/api/user?id=9"}, varied) is None
    history = _sweep(5)
    assert check_before_call("scoped_http_get", {"url": "https://a.test/api/other?id=9"}, history) is None
    assert check_before_call("replay_http_request", {"url": "https://a.test/api/user?id=9"},
                             history) is None


def test_identical_failures_across_values_also_count():
    history = _sweep(5, success=False, body=lambda i: "HTTP 401 unauthorized")
    verdict = check_before_call("scoped_http_get", {"url": "https://a.test/api/user?id=9"}, history)
    assert verdict is not None and verdict.kind == "sweep_loop"


def test_sweep_poll_exempt_flag_and_threshold(monkeypatch):
    history = [Attempt("read_evidence", {"url": f"https://a.test/e?id={i}"}, True, "", "same")
               for i in range(8)]
    assert check_before_call("read_evidence", {"url": "https://a.test/e?id=99"}, history) is None
    monkeypatch.setattr(settings, "AGENT_SWEEP_GUARD", False)
    assert check_before_call("scoped_http_get", {"url": "https://a.test/api/user?id=9"}, _sweep(6)) is None
    monkeypatch.setattr(settings, "AGENT_SWEEP_GUARD", True)
    monkeypatch.setattr(settings, "AGENT_SWEEP_GUARD_THRESHOLD", 7)
    assert check_before_call("scoped_http_get", {"url": "https://a.test/api/user?id=9"}, _sweep(6)) is None
    assert check_before_call("scoped_http_get", {"url": "https://a.test/api/user?id=9"}, _sweep(7))


def test_sweep_works_with_loop_guard_off_and_from_the_trace(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_LOOP_GUARD", False)
    trace = [{"tool_name": a.tool, "tool_args": a.args, "success": True, "tool_output": a.output}
             for a in _sweep(5)]
    trace.append({"tool_name": "scoped_http_get", "tool_args": {"url": "https://a.test/api/user?id=8"},
                  "success": False, "error_message": "loop_guard:sweep_loop", "tool_output": "x"})
    verdict = check_before_call("scoped_http_get", {"url": "https://a.test/api/user?id=9"},
                                attempts_from_trace(trace))
    assert verdict is not None and verdict.kind == "sweep_loop"


class _Manager:
    _credential_testing_allowed = False
    _oob_callbacks_allowed = False

    def __init__(self, brain=None):
        self._pending_llm_usage = []
        if brain is not None:
            self._engagement_brain = brain

    def get_tool(self, _name):
        def tool():
            pass
        return tool


def _profile(tools=("scoped_http_get", "submit_finding_candidate", "save_note"), max_iterations=10):
    return SpecialistProfile(name="bounded", role="Safe test", allowed_tools=list(tools),
                             max_iterations=max_iterations, max_tools_per_iteration=4)


def _directive(**kwargs):
    base = dict(specialist="bounded", epithet="Bounded", target=TARGET, goal="Check")
    base.update(kwargs)
    return OperationDirective(**base)


def _patch(monkeypatch, reply, *, output=lambda name, args: "ok", seen=None, cost=None):
    sent, kinds = [], []

    async def fake_llm(_llm, messages, kind="", **_kwargs):
        kinds.append(kind)
        if seen is not None:
            seen.append([m.content for m in messages])
        return SimpleNamespace(content=json.dumps(reply(kind, len(kinds))))

    async def fake_invoke(_manager, name, args, **_kwargs):
        sent.append((name, args))
        return fireteam_service.ToolInvocation(tool=name, args=args, success=True,
                                               summary=output(name, args))

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    if cost is not None:
        monkeypatch.setattr("app.services.agent.observability.estimate_cost_usd", lambda *_a: cost)
        monkeypatch.setattr("app.services.agent.observability.usage_from_llm_response",
                            lambda _r: {"input_tokens": 1, "output_tokens": 1})
    return sent, kinds


@pytest.mark.asyncio
async def test_specialist_value_sweep_is_refused_then_blocked(monkeypatch):
    def reply(kind, n):
        return {"tool_calls": [{"tool": "scoped_http_get",
                                "args": {"url": f"{TARGET}/api/user?id={n}"}}]}

    sent, _ = _patch(monkeypatch, reply, output=lambda _n, _a: "403 forbidden")
    report = await _run_specialist(_profile(), "Assess", [TARGET], llm=None,
                                   tools_manager=_Manager(), directive=_directive(max_iterations=10))
    assert len(sent) == 5
    assert report.stop_reason == "blocked"
    assert report.rewrite_hint.startswith("sweep guard")


# ---------------------------------------------------------------------------
# 2. Specialist transcript compaction
# ---------------------------------------------------------------------------

def _transcript(turns, size=3000):
    messages = [SystemMessage(content="system"), HumanMessage(content="Begin.")]
    for i in range(turns):
        messages.append(AIMessage(content=json.dumps({"tool_calls": [{"tool": "t"}]})))
        messages.append(HumanMessage(content=json.dumps({"tool_results": [{
            "tool": "t", "success": True, "summary": f"turn{i} " + "x" * size,
            "evidence_ids": [f"ev{i}"], "error": None,
        }]})))
    return messages


def test_compaction_digests_old_results_and_keeps_recent_turns():
    compactor = TranscriptCompactor(max_chars=10000, keep_turns=2, digest_chars=100)
    messages = _transcript(6)
    assert compactor.maybe_compact(messages)
    payloads = [json.loads(m.content) for m in messages[3::2]]
    assert [p.get("compacted", False) for p in payloads] == [True] * 4 + [False] * 2
    row = payloads[0]["tool_results"][0]
    assert row["evidence_ids"] == ["ev0"] and len(row["summary"]) <= 101
    assert row["ref"] == "r1" and RECALL_TOOL in row["full_output"]
    assert "read_evidence" in row["full_output"]
    assert compactor.recall({"ref": "r1"})["summary"].startswith("turn0 ")
    assert "error" in compactor.recall({"ref": "nope"})
    # System prompt and opening are never touched.
    assert messages[0].content == "system" and messages[1].content == "Begin."


def test_compaction_is_coarse_so_the_cached_prefix_stays_stable():
    compactor = TranscriptCompactor(max_chars=10000, keep_turns=3, digest_chars=100)
    messages = _transcript(6)
    assert compactor.maybe_compact(messages)
    snapshot = [m.content for m in messages]
    # The next turns append; until a whole batch has aged nothing is rewritten.
    for i in range(2):
        messages.extend(_transcript(1)[2:])
        assert not compactor.maybe_compact(messages)
        assert [m.content for m in messages[:len(snapshot)]] == snapshot
    messages.extend(_transcript(1)[2:])
    assert compactor.maybe_compact(messages)
    # Below the threshold nothing happens at all.
    small = _transcript(6, size=10)
    assert not TranscriptCompactor(max_chars=10000, keep_turns=2).maybe_compact(small)


def test_compaction_flag_off(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SPECIALIST_COMPACTION", False)
    messages = _transcript(8)
    assert not TranscriptCompactor(max_chars=5000, keep_turns=2).maybe_compact(messages)


@pytest.mark.asyncio
async def test_specialist_compacts_its_transcript_and_can_recall(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SPECIALIST_COMPACTION_CHARS", 4000)
    monkeypatch.setattr(settings, "AGENT_SPECIALIST_COMPACTION_KEEP_TURNS", 2)

    def reply(_kind, n):
        if n == 7:
            return {"tool_calls": [{"tool": RECALL_TOOL, "args": {"ref": "r1"}}]}
        if n >= 8:
            return {"done": True, "summary": "finished"}
        return {"tool_calls": [{"tool": "scoped_http_get", "args": {"url": f"{TARGET}/p{n}"}}]}

    seen = []
    sent, _ = _patch(monkeypatch, reply, seen=seen,
                     output=lambda _n, args: f"BODY<{args['url']}>" + "y" * 1500)
    report = await _run_specialist(_profile(), "Assess", [TARGET], llm=None,
                                   tools_manager=_Manager(), directive=_directive(max_iterations=10))
    assert report.summary == "finished" and len(sent) == 6
    joined = "\n".join(str(c) for c in seen[6])
    assert '"compacted": true' in joined
    last = json.loads(seen[7][-1])
    assert last["local_results"][0]["summary"].startswith(f"BODY<{TARGET}/p1>")
    assert RECALL_TOOL in seen[0][0]  # contract listed in the system prompt


# ---------------------------------------------------------------------------
# 3. Layered budgets with a wrap-up reserve
# ---------------------------------------------------------------------------

def test_parent_budget_takes_the_tightest_cap(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_RUN_COST_BUDGET_USD", 0.0)
    assert parent_budget({"cost_usd": 1.0}, price_limit_usd=0) is None
    monkeypatch.setattr(settings, "AGENT_FINAL_VERIFY", True)
    monkeypatch.setattr(settings, "AGENT_FINAL_VERIFY_SPEND_SHARE", 0.1)
    pb = parent_budget({"cost_usd": 3.0}, price_limit_usd=20.0)
    assert pb == ParentBudget(cap_usd=18.0, remaining_usd=15.0)
    monkeypatch.setattr(settings, "AGENT_RUN_COST_BUDGET_USD", 5.0)
    assert parent_budget({"cost_usd": 3.0}, price_limit_usd=20.0) == ParentBudget(5.0, 2.0)
    monkeypatch.setattr(settings, "AGENT_LAYERED_BUDGET", False)
    assert parent_budget({"cost_usd": 3.0}, price_limit_usd=20.0) is None


def test_run_budget_reserve_estimate_and_effective_cap(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_BUDGET_WRAPUP_RESERVE_PCT", 0.05)
    monkeypatch.setattr(settings, "AGENT_BUDGET_WRAPUP_RESERVE_MIN_USD", 0.25)
    monkeypatch.setattr(settings, "AGENT_MIN_WORKER_BUDGET_USD", 0.10)
    rb = RunBudget.from_parent(ParentBudget(cap_usd=10.0, remaining_usd=2.0))
    assert rb.reserve_usd == pytest.approx(0.5)
    assert rb.available() == pytest.approx(1.5)
    assert rb.effective_cap(0.0) == pytest.approx(1.5)
    assert rb.effective_cap(0.4) == pytest.approx(0.4)
    assert rb.can_afford_worker()
    rb.note_finished(1.0)
    rb.charge(0.6)
    assert rb.worker_estimate() == pytest.approx(1.0)
    assert not rb.can_afford_worker()  # 0.9 left for workers, one costs ~1.0


def _rb(remaining, cap=100.0):
    return RunBudget(cap_usd=cap, remaining_at_start=remaining, reserve_usd=0.5, min_worker_usd=0.1)


@pytest.mark.asyncio
async def test_run_budget_stop_wraps_up_from_the_reserve(monkeypatch):
    def reply(kind, _n):
        if kind == "agent_specialist_wrapup":
            return {"done": True, "summary": "saved", "progress": "stopped at /p"}
        return {"tool_calls": [{"tool": "scoped_http_get", "args": {"url": f"{TARGET}/p"}}]}

    sent, kinds = _patch(monkeypatch, reply, cost=0.3)
    rb = _rb(1.5)  # 1.0 above the reserve: about three model calls
    token = current_run_budget.set(rb)
    try:
        report = await _run_specialist(_profile(), "Assess", [TARGET], llm=None,
                                       tools_manager=_Manager(),
                                       directive=_directive(max_iterations=10))
    finally:
        current_run_budget.reset(token)
    assert report.stop_reason == "exhausted"
    assert report.rewrite_hint == "run spend budget exhausted"
    assert kinds.count("agent_specialist_model") == 4
    assert kinds[-1] == "agent_specialist_wrapup"  # the reserve pays for the wrap-up
    assert rb.spent_usd == pytest.approx(0.3 * len(kinds))
    assert report.progress == "stopped at /p"


@pytest.mark.asyncio
async def test_own_cap_still_binds_and_skips_wrap_up(monkeypatch):
    sent, kinds = _patch(monkeypatch, lambda _k, _n: {"tool_calls": [
        {"tool": "scoped_http_get", "args": {"url": f"{TARGET}/p"}}]}, cost=0.3)
    token = current_run_budget.set(_rb(50.0))
    try:
        report = await _run_specialist(_profile(), "Assess", [TARGET], llm=None,
                                       tools_manager=_Manager(),
                                       directive=_directive(max_iterations=10, max_spend_usd=0.5))
    finally:
        current_run_budget.reset(token)
    assert report.rewrite_hint == "specialist reported spend budget exhausted"
    assert "agent_specialist_wrapup" not in kinds


@pytest.mark.asyncio
async def test_unaffordable_run_starts_no_model_call(monkeypatch):
    sent, kinds = _patch(monkeypatch, lambda _k, _n: {"done": True, "summary": "x"}, cost=0.3)
    token = current_run_budget.set(_rb(0.4))
    try:
        report = await _run_specialist(_profile(), "Assess", [TARGET], llm=None,
                                       tools_manager=_Manager(), directive=_directive())
    finally:
        current_run_budget.reset(token)
    assert kinds == [] and report.stop_reason == "exhausted"


def _pool_stub(monkeypatch, cost):
    started = []

    async def specialist(profile, mission, targets, llm, tools_manager,
                         directive=None, execution_progress=None):
        started.append(profile.name)
        rb = current_run_budget.get()
        if rb is not None:
            rb.charge(cost)
        await asyncio.sleep(0.01)
        return SpecialistReport(specialist=profile.name, role="r", mission=mission, summary="done",
                                token_usage={"cost_usd": cost})

    monkeypatch.setattr(fireteam_service, "_run_specialist", specialist)
    return started


def _queue(n):
    names = [f"q{i}" for i in range(n)]
    claimed = []

    async def refill():
        if not names:
            return None
        name = names.pop(0)
        claimed.append(name)
        return SpecialistProfile(name=name, role=name, allowed_tools=[]), SimpleNamespace(
            lease_id=name, hypothesis_ids=[])

    return refill, claimed


@pytest.mark.asyncio
async def test_pool_stops_claiming_when_next_worker_is_unaffordable(monkeypatch):
    from app.services.agent.tools import current_session_id

    monkeypatch.setattr(settings, "AGENT_BUDGET_WRAPUP_RESERVE_MIN_USD", 0.5)
    monkeypatch.setattr(settings, "AGENT_BUDGET_WRAPUP_RESERVE_PCT", 0.0)
    monkeypatch.setattr(settings, "AGENT_MIN_WORKER_BUDGET_USD", 0.1)
    started = _pool_stub(monkeypatch, cost=1.0)
    refill, claimed = _queue(10)
    session_token = current_session_id.set("sess-budget")
    layered_budget.clear_wrapup("sess-budget")
    try:
        result = await run_fireteam(
            mission="m", targets=[TARGET], specialists=[SpecialistProfile(name="a", role="a", allowed_tools=[])],
            llm=None, tools_manager=None, max_parallel=1, member_timeout_sec=5,
            wave_timeout_sec=5, refill=refill, refill_min_seconds=0,
            parent_budget=ParentBudget(cap_usd=10.0, remaining_usd=3.6),
        )
        # 3.1 for workers, ~1.0 each: a, q0, q1 run; then 0.1 left, below one worker.
        assert started == ["a", "q0", "q1"] and claimed == ["q0", "q1"]
        assert "stopped claiming" in result.budget_note
        assert "Budget:" in result.merged_summary
        assert "Spend cap reserve reached" in layered_budget.wrapup_reason("sess-budget")
    finally:
        layered_budget.clear_wrapup("sess-budget")
        current_session_id.reset(session_token)


@pytest.mark.asyncio
async def test_pool_unchanged_without_a_run_cap(monkeypatch):
    started = _pool_stub(monkeypatch, cost=1.0)
    refill, claimed = _queue(4)
    result = await run_fireteam(
        mission="m", targets=[TARGET], specialists=[SpecialistProfile(name="a", role="a", allowed_tools=[])],
        llm=None, tools_manager=None, max_parallel=1, member_timeout_sec=5,
        wave_timeout_sec=5, refill=refill, refill_min_seconds=0,
    )
    assert len(started) == 5 and result.budget_note == ""


def test_commander_goes_to_wrap_up_report_when_asked(monkeypatch):
    from app.services.agent.orchestrator import AgentOrchestrator

    monkeypatch.setattr(settings, "AGENT_RUN_COST_BUDGET_USD", 0.0)
    orch = AgentOrchestrator()
    state = {"session_id": "sess-wrap", "current_iteration": 1, "max_iterations": 50,
             "token_usage": {"cost_usd": 0.0},
             "_decision": {"action": "use_tool", "tool_name": "fireteam_dispatch"}}
    layered_budget.clear_wrapup("sess-wrap")
    assert orch._route_after_analyze(state) == "think"
    layered_budget.request_wrapup("sess-wrap", "Spend cap reserve reached (x)")
    try:
        assert orch._route_after_analyze(state) == "generate_response"
        assert orch._route_after_think(state) == "generate_response"
    finally:
        layered_budget.clear_wrapup("sess-wrap")


def test_orchestrator_publishes_parent_budget(monkeypatch):
    from app.services.agent.orchestrator import AgentOrchestrator

    monkeypatch.setattr(settings, "AGENT_RUN_COST_BUDGET_USD", 4.0)

    def probe():
        AgentOrchestrator._set_parent_budget({"session_id": "s", "token_usage": {"cost_usd": 1.0},
                                              "price_limit_usd": 0})
        return layered_budget.current_parent_budget.get()

    import contextvars
    assert contextvars.copy_context().run(probe) == ParentBudget(cap_usd=4.0, remaining_usd=3.0)


# ---------------------------------------------------------------------------
# 4. Scoped worker context
# ---------------------------------------------------------------------------

def _brain():
    hyp = lambda id_, target, **kw: {"id": id_, "title": f"title {id_}", "status": "open",
                                     "assumption": "a", "test": "t", "pass_criteria": "p",
                                     "kill_criteria": "k", "specialist": "bounded",
                                     "target": target, **kw}
    return {
        "phase": "attack", "target": "app.example.test", "identities": ["anonymous", "alice"],
        "hypotheses": [
            hyp("h1", f"{TARGET}/api/orders", observation_id="obs1"),
            hyp("h2", "https://other.example.test/login", observation_id="obs1"),
            hyp("h3", f"{TARGET}/api/users", status="killed", evidence="no IDOR, 403 everywhere"),
            hyp("h4", "https://unrelated.example.test/x"),
        ],
        "approaches": [
            {"technique": "id swap", "target": f"{TARGET}/api/orders", "result": "failed"},
            {"technique": "sqli", "target": "https://unrelated.example.test/x", "result": "failed"},
        ],
        "credentials": [
            {"username": "alice", "secret": "hunter22", "valid_on": [TARGET]},
            {"username": "bob", "secret": "s3cret99", "valid_on": ["https://unrelated.example.test"]},
        ],
        "next_steps": ["try PATCH on app.example.test/api/orders", "scan unrelated.example.test"],
    }


def test_projection_keeps_directive_hosts_and_lineage_only():
    text = project_brain(_brain(), hosts=["app.example.test"], hypothesis_ids=["h1"])
    assert "h1" in text and "h2" in text  # h2 shares h1's observation (lineage)
    assert "h3" in text and "do not redo killed" in text
    assert "h4" not in text and "unrelated" not in text
    assert "id swap" in text and "sqli" not in text
    assert "alice" in text and "hunter22" not in text and "bob" not in text
    assert "PATCH" in text
    assert "3 of 4 hypotheses" in text and OVERVIEW_TOOL in text


def test_opening_is_scoped_in_deep_mode_and_full_when_flag_off(monkeypatch):
    from app.services.agent.assessment_depth import current_assessment_depth, set_assessment_depth

    manager = _Manager(brain=_brain())
    directive = _directive(hypothesis_ids=["h1"])
    token = set_assessment_depth("deep")
    try:
        scoped = _specialist_opening(manager, "bounded", directive=directive, targets=[TARGET])
        assert "scoped to your directive" in scoped and "unrelated" not in scoped
        monkeypatch.setattr(settings, "AGENT_WORKER_PROJECTION", False)
        full = _specialist_opening(manager, "bounded", directive=directive, targets=[TARGET])
        assert "scoped to your directive" not in full and "## Shared engagement state" in full
    finally:
        current_assessment_depth.reset(token)


def test_brain_overview_scopes_and_limit():
    overview = BrainOverview(_Manager(brain=_brain()))
    host = overview({"scope": "host", "host": "unrelated.example.test"})
    assert "h4" in host["summary"] and "h1" not in host["summary"]
    card = overview({"scope": "hypothesis", "hypothesis_id": "h2"})
    assert '"id": "h2"' in card["summary"] and "h1" in card["summary"]
    assert "error" in overview({"scope": "hypothesis", "hypothesis_id": "zzz"})
    assert overview({"scope": "full"})["summary"]
    assert "limit" in overview({"scope": "full"})["error"]


@pytest.mark.asyncio
async def test_specialist_can_expand_context_without_tool_budget(monkeypatch):
    def reply(_kind, n):
        if n == 1:
            return {"tool_calls": [{"tool": OVERVIEW_TOOL,
                                    "args": {"scope": "host", "host": "unrelated.example.test"}}]}
        return {"done": True, "summary": "ok"}

    seen = []
    sent, _ = _patch(monkeypatch, reply, seen=seen)
    report = await _run_specialist(_profile(), "Assess", [TARGET], llm=None,
                                   tools_manager=_Manager(brain=_brain()),
                                   directive=_directive(max_tool_calls=1))
    assert sent == [] and report.summary == "ok"
    assert OVERVIEW_TOOL in seen[0][0]
    result = json.loads(seen[1][-1])["local_results"][0]
    assert "h4" in result["summary"]
