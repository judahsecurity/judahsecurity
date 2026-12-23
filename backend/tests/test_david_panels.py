"""David's runs in the page's panels: ledger, attack graph and replay."""

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.db.database as database
from app.models.agent_autonomy_work import AgentRunSnapshot
from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage, AgentRunLedger
from app.models.organization import Organization  # noqa: F401 - resolves foreign keys
from app.models.user import User  # noqa: F401 - resolves foreign keys
from app.schemas.unified_results import UnifiedFinding
from app.services import david_bridge, david_panels
from app.services.agent import action_ledger, evograph
from app.services.agent.attack_graph import build_attack_graph


@pytest.fixture
def db(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (AgentRunLedger, AgentActionReceipt, AgentHypothesisCoverage, AgentRunSnapshot):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(action_ledger, "SessionLocal", factory)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(evograph, "_get_driver", lambda: None)
    david_bridge._runs.clear()
    yield factory
    david_bridge._runs.clear()


def _intent(node, status, **more):
    return {"id": node, "title": f"Test {node}", "specialist": "injection", "status": status,
            "host": "app.example.com", "endpoint": "/item", "requests": ["r1"], "requests_sent": 1,
            "facts": [], "findings": [], "dead_ends": [], **more}


SQLI = {"id": "n9", "title": "Blind SQL injection in id", "severity": "high", "class": "sqli",
        "verified": True, "url": "https://app.example.com/item?id=1", "requests": ["r5"]}
GRAPH = {
    "type": "graph", "target": "app.example.com", "goal": "Find bugs", "concluded": True,
    "intents": [
        _intent("n1", "done", specialist="recon", facts=["nginx 1.25"], outcome="Mapped"),
        _intent("n2", "done", findings=[SQLI], outcome="Found one"),
        _intent("n3", "done", dead_ends=[{"claim": "No XSS in q", "requests": ["r7"]}]),
        _intent("n4", "failed", outcome="Blocked; Authorization: Bearer abcdef0123456789abcdef0123"),
        _intent("n5", "skipped"),
        _intent("n6", "done", findings=[{**SQLI, "verified": False}]),
    ],
}


async def _handle(run_id, events, session="s1", org=3):
    run = david_bridge.DavidRun(session_id=session, organization_id=org, user_id=7, token="t" * 40,
                                ledger_id=run_id)
    david_bridge._runs[session] = run
    sent = []

    async def send(_sid, msg):
        sent.append(msg)

    accepted = await david_bridge.handle_events(session, run.token, events, send)
    assert accepted == len(events)
    return sent


def _open(session="s1"):
    return david_panels.open_run(session_id=session, organization_id=3, user_id=7,
                                 target="https://app.example.com/x?token=secret", budget_seconds=3600)


def _latest(factory, session="s1", org=3):
    with factory() as s:
        return action_ledger.latest_run(s, session_id=session, organization_id=org, user_id=7)


@pytest.mark.asyncio
async def test_work_record_shows_calls_and_intents(db):
    run_id = _open()

    def call(kind, call_id, **more):
        return {"type": kind, "tool_name": "http_request", "worker": "n2", "call_id": call_id, **more}

    await _handle(run_id, [
        call("tool_start", "a", host="app.example.com"),
        call("tool_complete", "a", success=True, requests=["r1"], output_summary="target text"),
        call("tool_start", "b", host="app.example.com"),
        call("tool_complete", "b", success=False, requests=[], output_summary="out of scope"),
        call("tool_start", "c", host="app.example.com"),
        GRAPH,
    ])
    live = _latest(db)
    assert live["status"] == "running" and live["objective"] == "https://app.example.com"
    by_id = {a["id"]: a for a in live["actions"]}
    assert by_id["n2:a"]["status"] == "completed" and by_id["n2:a"]["evidence_ids"] == ["r1"]
    assert "target text" not in str(live)
    assert (by_id["n2:b"]["status"], by_id["n2:b"]["detail"]) == ("failed", "out of scope")
    assert by_id["n2:c"]["status"] == "running"
    states = {h["id"]: h["state"] for h in live["hypotheses"]}
    assert states == {
        "n1": "tested_no_evidence", "n2": "proven_with_evidence", "n3": "negative_with_evidence",
        "n4": "blocked", "n5": "not_attempted", "n6": "proven_unverified",
    }
    assert live["coverage"]["test_actions"] == 1
    assert live["coverage"]["model_calls"] is None and live["coverage"]["untested_stages"] == []

    david_panels.close_run(run_id, david_panels.outcome({"task_complete": True}))
    ended = _latest(db)
    assert ended["status"] == "completed"
    assert {a["id"]: a["status"] for a in ended["actions"]}["n2:c"] == "interrupted"


def test_only_a_proved_finding_counts_as_published(db):
    run_id = _open()

    def finding(node, status):
        return UnifiedFinding.model_validate({
            "id": f"david-s1-{node}", "type": "vulnerability", "source": "david", "target": "app.example.com",
            "host": "app.example.com", "title": "T", "severity": "high",
            "raw_data": {"verification": {"status": status}},
        })

    david_panels.record_findings(run_id, [finding(1, "verified"), finding(2, "unverified")])
    run = _latest(db)
    assert run["coverage"]["published_findings"] == 1 and len(run["actions"]) == 2


@pytest.mark.asyncio
async def test_attack_chain_is_live_stored_redacted_and_kept_to_the_organization(db):
    sent = await _handle(None, [GRAPH])
    assert [m["type"] for m in sent] == ["attack_scenario_update"]
    chain = evograph.get_session_chain("s1", 3)
    assert chain == sent[0]["chain"]
    assert "abcdef0123456789" not in str(chain)
    assert evograph.get_session_chain("s1", 4)["meta"] == {}

    steps = [n for n in chain["nodes"] if n["id"].startswith("step-")]
    assert [s["type"] for s in steps] == ["step", "finding_critical", "step", "failure", "finding_critical"]
    titles = {n["title"]: n["status"] for n in chain["attack_graph"]["nodes"]}
    assert titles["/item"] == "observed" and "app.example.com" in titles
    # Only a finding filed and verified makes a step proven.
    proof = {"id": 1, "title": "[CONFIRMED] Blind SQL injection in id", "severity": "high",
             "host": "app.example.com", "verification_level": "exploit_verified",
             "chain": [{"tool": "david", "args": SQLI["url"]}]}
    graph = build_attack_graph(chain, proofs=[proof])
    actions = [n for n in graph["nodes"] if n["kind"] == "action"]
    assert [(a["status"], a["finding_id"]) for a in actions] == [("proven", 1)]


def test_another_organizations_snapshot_is_never_replaced(db):
    assert david_panels.save_graph(None, 3, "s1", GRAPH)
    assert david_panels.save_graph(None, 4, "s1", {**GRAPH, "goal": "other"}) is None
    assert david_panels.load_graph(3, "s1")["goal"] == "Find bugs"


def test_replay_and_token_totals():
    steps = david_panels.replay(GRAPH)
    assert [s["thought"] for s in steps] == ["Test n1", "Test n2", "Test n3", "Test n4", "Test n6"]
    assert steps[1]["finding_title"] == "Blind SQL injection in id (confirmed)"
    assert "Ruled out: No XSS in q" in steps[2]["evidence"]
    assert steps[3]["success"] is False
    assert david_panels.replay(None) == []
    usage = {"m1": {"input": 10, "cache_read": 5, "output": 2}, "m2": {"input": 1, "output": 1}}
    assert david_panels.usage_totals(usage) == {"input_tokens": 16, "output_tokens": 3}


@pytest.mark.asyncio
async def test_a_broken_ledger_does_not_fail_the_callback(monkeypatch):
    def broken(*_args, **_kwargs):
        raise RuntimeError("database is away")

    monkeypatch.setattr(action_ledger, "append_action", broken)
    monkeypatch.setattr(david_panels, "_clean", broken)
    start = {"type": "tool_start", "tool_name": "browse", "worker": "n1", "call_id": "x"}
    sent = await _handle("run", [start, GRAPH])
    assert sent == [start]
