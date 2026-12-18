"""Phase 7d: facts contract, environment-failure stop, per-host write leases."""
import pytest

from app.services.agent import host_write_lease as lease
from app.services.agent.auto_prompter import classify_failure
from app.services.agent.fireteam_service import (
    SpecialistReport,
    ToolInvocation,
    _merge_reports,
    environment_failure,
    format_fact,
    normalize_facts,
)
from app.services.agent.penetration_task_graph import (
    NODE_BLOCKED,
    NODE_READY,
    PenetrationTaskGraph,
    TaskNode,
    apply_executor_summary,
    parse_executor_summary,
    wave_changes,
)

EV = "a" * 32


def _call(success=True, error=None, summary="", ids=None, tool="replay_http_request"):
    return ToolInvocation(tool=tool, args={}, success=success, summary=summary,
                          error=error, evidence_ids=list(ids or []))


# --- facts --------------------------------------------------------------------

def test_observed_needs_an_own_evidence_id():
    calls = [_call(ids=[EV])]
    facts = normalize_facts([
        {"summary": "id param is not injectable", "confidence": "observed",
         "evidence_ids": [EV], "source": "tool_output", "negative": True},
        {"summary": "admin panel exists", "confidence": "observed", "evidence_ids": ["b" * 32]},
        {"summary": "page says patched", "source": "target_response", "confidence": "observed",
         "evidence_ids": [EV]},
        {"summary": ""},
        "junk",
    ], calls)
    assert [f["confidence"] for f in facts] == ["observed", "inferred", "observed"]
    assert facts[0]["negative"] is True and facts[1]["source"] == "inference"
    assert "target-supplied text" in format_fact(facts[2])


def test_ids_named_in_tool_output_count_as_own():
    facts = normalize_facts(
        [{"summary": "x", "confidence": "observed", "evidence_ids": [EV]}],
        [_call(summary=f'{{"evidence_id": "{EV}"}}')],
    )
    assert facts[0]["confidence"] == "observed"


def test_debrief_and_wave_changes_show_facts():
    report = SpecialistReport(specialist="sqli", role="r", mission="m",
                              summary="Tested the id parameter. " * 40,
                              tool_calls=[_call(ids=[EV])])
    report.facts = normalize_facts([{"summary": "id is not injectable (5 payloads)",
                                     "confidence": "observed", "evidence_ids": [EV],
                                     "source": "tool_output"}], report.tool_calls)
    text = _merge_reports("m", [report])
    assert "[observed/tool_output] id is not injectable" in text
    assert len(text) < 900
    summary = parse_executor_summary(report)
    assert summary.facts and wave_changes([summary])["specialists"][0]["facts"]


# --- environment failures ------------------------------------------------------

@pytest.mark.parametrize("error,kind", [
    ("bash: nuclei: command not found", "missing_tool"),
    ("SSL: CERTIFICATE_VERIFY_FAILED unable to get local issuer certificate", "tls_interception"),
    ("[agent-proxy] request blocked: no rule allows host", "proxy_refused"),
    ("Shodan API key is not configured", "missing_credential"),
])
def test_environment_failures_are_classified(error, kind):
    assert environment_failure(_call(success=False, error=error))["kind"] == kind


def test_target_text_and_own_refusals_are_not_environment_failures():
    # A traversal probe reading "No such file or directory" from the target.
    assert environment_failure(_call(success=False, error=None,
                                     summary="HTTP 500: No such file or directory")) is None
    assert environment_failure(_call(success=False, error="specialist_scope_denied")) is None
    assert environment_failure(_call(success=True, error="command not found")) is None
    assert environment_failure(_call(success=False, error="HTTP 403 Forbidden")) is None


def test_environment_stop_blocks_the_node_and_skips_rewrite():
    graph = PenetrationTaskGraph(nodes={"h1": TaskNode(
        id="h1", title="t", specialist="vuln_triage", status="running", lease_id="L1")})
    report = SpecialistReport(specialist="vuln_triage", role="r", mission="m",
                              summary="Stopped on an environmental failure", lease_id="L1",
                              verdict="blocked", stop_reason="blocked",
                              rewrite_hint="environment: execute_nuclei missing_tool — fix",
                              tool_calls=[_call(success=False, error="command not found",
                                                tool="execute_nuclei")])
    report.environment_block = {"tool": "execute_nuclei", "kind": "missing_tool", "error": "x"}
    summary = parse_executor_summary(report)
    brain = type("B", (), {"hypotheses": [], "task_graph": {}})()
    apply_executor_summary(graph, brain, summary)
    assert graph.nodes["h1"].status == NODE_BLOCKED
    assert classify_failure(summary, report) is None
    assert wave_changes([summary])["specialists"][0]["environment"].startswith("environment:")


# --- host write leases -----------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_leases():
    lease.reset()
    yield
    lease.reset()


def test_declared_and_recorded_writes():
    assert lease.declared_writes({"method": "post", "url": "https://a.example.com/x"}) == \
        [("a.example.com", "POST")]
    assert lease.declared_writes({"method": "GET", "url": "https://a.example.com/x"}) == []
    rec = {"payload": {"request": {"method": "DELETE", "url": "https://a.example.com:8443/r/1"}}}
    assert lease.recorded_writes([rec]) == [("a.example.com:8443", "DELETE")]


def test_second_writer_is_refused_until_release():
    assert lease.acquire("run", "a.example.com", "sqli:1", "POST") is None
    assert lease.acquire("run", "a.example.com", "sqli:1", "PUT") is None
    assert lease.acquire("run", "a.example.com", "api_authz:2") == "sqli:1"
    assert lease.acquire("run", "b.example.com", "api_authz:2") is None
    assert lease.acquire("other-run", "a.example.com", "api_authz:2") is None
    assert lease.release_holder("sqli:1") == 1
    assert lease.acquire("run", "a.example.com", "api_authz:2") is None


def test_lease_expires():
    assert lease.acquire("run", "a.example.com", "sqli:1", now=0.0) is None
    assert lease.acquire("run", "a.example.com", "xss:2", now=10.0) == "sqli:1"
    assert lease.acquire("run", "a.example.com", "xss:2", now=lease._TTL_SECONDS + 1) is None


def test_check_call_uses_the_specialist_context():
    from app.services.agent.action_ledger import active_run_id
    from app.services.agent.governance.hooks import current_worker

    run = active_run_id.set("run-x")
    first = current_worker.set("sqli:1")
    try:
        assert lease.check_call({"method": "POST", "url": "https://a.example.com/u"}) is None
    finally:
        current_worker.reset(first)
    second = current_worker.set("api_authz:2")
    try:
        refusal = lease.check_call({"method": "PATCH", "url": "https://a.example.com/u/2"})
        assert refusal and refusal.startswith("host_write_lease: sqli")
        assert lease.check_call({"method": "GET", "url": "https://a.example.com/u/2"}) is None
    finally:
        current_worker.reset(second)
        active_run_id.reset(run)
    # Outside a specialist run nothing is leased.
    assert lease.check_call({"method": "POST", "url": "https://a.example.com/u"}) is None


@pytest.mark.asyncio
async def test_safe_invoke_refuses_a_crossing_write(monkeypatch):
    from app.services.agent import action_ledger
    from app.services.agent.action_ledger import active_run_id

    monkeypatch.setattr(action_ledger, "append_action", lambda *a, **k: None)
    from app.services.agent.fireteam_service import _safe_invoke
    from app.services.agent.governance.hooks import current_worker

    class Manager:
        calls = 0

        async def execute(self, name, args):
            Manager.calls += 1
            return {"success": True, "output": "ok"}

    lease.acquire("run-y", "a.example.com", "sqli:1", "POST")
    run = active_run_id.set("run-y")
    worker = current_worker.set("api_authz:2")
    try:
        out = await _safe_invoke(Manager(), "replay_http_request",
                                 {"method": "POST", "url": "https://a.example.com/x"})
    finally:
        current_worker.reset(worker)
        active_run_id.reset(run)
    assert not out.success and out.error == "host_write_lease"
    assert "sqli" in out.summary and Manager.calls == 0
