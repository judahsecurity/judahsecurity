"""P16: Prowl's fixes for the ARTEX changes merged after the parity audit.

* #1397 duplicate in-flight dispatch (dispatch_dedup, fireteam_dispatch, hunt engine)
* #1454 / #1415 compaction: lossless archive trim, truncated digest, profile output cap
* #1423 failover when a member fails mid-response
* #1261 + target_resolve commits: scope request approval of a missing name, family
  confirmation, single-label names, NAT64 / mapped addresses, first decision wins
* #1416 sandbox CA variables only with a CA file
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import socket
from types import SimpleNamespace

import pytest
from langchain_core.language_models.chat_models import BaseChatModel, agenerate_from_stream
from langchain_core.messages import AIMessageChunk, HumanMessage
from langchain_core.outputs import ChatGenerationChunk
from pydantic import ConfigDict

from app.core.config import settings
from app.services.agent import digest_compaction, dispatch_dedup, specialist_control


# ---------------------------------------------------------------------------
# #1397: duplicate dispatch
# ---------------------------------------------------------------------------


def test_normalize_target_equates_spellings():
    same = ["https://App.test/a/", "https://app.test:443/a?x=1#f", "app.test/a"]
    assert {dispatch_dedup.normalize_target(v) for v in same} == {"app.test/a"}
    assert dispatch_dedup.normalize_target("http://app.test:8080/") == "app.test:8080"
    assert dispatch_dedup.normalize_target("https://app.test/b") != "app.test/a"


def test_find_in_flight_duplicate_rules():
    running = [
        {"id": "h1", "specialist": "sqli", "target": "https://app.test", "hypothesis_ids": [],
         "coverage_cell_id": ""},
        {"id": "h2", "specialist": "xss", "target": "https://app.test", "hypothesis_ids": ["H1"],
         "coverage_cell_id": ""},
        {"id": "h3", "specialist": "ssrf", "target": "https://app.test", "hypothesis_ids": [],
         "coverage_cell_id": "cell-1"},
    ]
    find = dispatch_dedup.find_in_flight_duplicate
    # Neither side binds a goal: same specialist on the same target is a duplicate.
    assert find("sqli", target="https://APP.test/", running=running)["id"] == "h1"
    # Another target, or another specialist, is not.
    assert find("sqli", target="https://other.test", running=running) is None
    assert find("auth_logic", target="https://app.test", running=running) is None
    # Overlapping hypothesis ids are a duplicate; a different hypothesis is not.
    assert find("xss", target="https://app.test", hypothesis_ids=["H1", "H2"],
                running=running)["id"] == "h2"
    assert find("xss", target="https://app.test", hypothesis_ids=["H2"], running=running) is None
    assert find("xss", target="https://app.test", running=running) is None
    # The same coverage cell is a duplicate; another cell is not.
    assert find("ssrf", target="https://app.test", coverage_cell_id="cell-1",
                running=running)["id"] == "h3"
    assert find("ssrf", target="https://app.test", coverage_cell_id="cell-2",
                running=running) is None


def test_in_flight_reads_the_registry_and_skips_killing():
    handle = specialist_control.register(session_id="p16-reg", organization_id=1,
                                         specialist="sqli", target="https://app.test")
    try:
        assert [v["id"] for v in dispatch_dedup.in_flight("p16-reg")] == [handle.id]
        handle.status = specialist_control.STATUS_KILLING
        assert dispatch_dedup.in_flight("p16-reg") == []
        assert dispatch_dedup.in_flight("") == []
    finally:
        specialist_control.unregister(handle)


from app.services.agent.engagement_brain import EngagementBrain, Hypothesis  # noqa: E402
from app.services.agent.fireteam_service import FireteamResult, SpecialistReport  # noqa: E402
from app.services.agent.tools import (  # noqa: E402
    ASMToolsManager, current_organization_id, current_session_id,
)

SESSION = "p16-dispatch"


@pytest.fixture
def manager(monkeypatch):
    org = current_organization_id.set(98766)
    session = current_session_id.set(SESSION)
    instance = ASMToolsManager()
    instance._assessment_scope.update({"app.test"})
    monkeypatch.setattr(settings, "AGENT_WORKER_POOL", False, raising=False)
    monkeypatch.setattr(instance, "_cheap_llm", lambda: object())
    monkeypatch.setattr("app.services.agent.run_snapshot.save_run_snapshot",
                        lambda *_a, **_k: None)
    yield instance
    current_session_id.reset(session)
    current_organization_id.reset(org)


def _hyp(hid, specialist):
    return Hypothesis(id=hid, title=hid, assumption="a", test="t", pass_criteria="p",
                      kill_criteria="k", specialist=specialist)


def _fake_fireteam(seen):
    async def fake(*, mission, specialists, directives, **_kw):
        names = [getattr(s, "name", s) for s in specialists]
        seen.append(names)
        reports = [SpecialistReport(
            specialist=n, role=n, mission=mission, summary="nothing", verdict="inconclusive",
            hypothesis_ids=list(getattr(directives.get(n), "hypothesis_ids", []) or []),
            lease_id=str(getattr(directives.get(n), "lease_id", "") or ""),
        ) for n in names]
        return FireteamResult(mission=mission, specialists_run=names, reports=reports)
    return fake


@pytest.mark.asyncio
async def test_repeated_name_runs_once_without_the_flag(manager, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_DISPATCH_INFLIGHT_DEDUP", False, raising=False)
    manager._engagement_brain = EngagementBrain(target="https://app.test").to_dict()
    seen = []
    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", _fake_fireteam(seen))
    await manager.fireteam_dispatch(mission="m", targets=["https://app.test"],
                                    specialists="ssrf,ssrf")
    assert seen[0] == ["ssrf"]


@pytest.mark.asyncio
async def test_in_flight_duplicate_is_refused_with_its_name(manager, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_DISPATCH_INFLIGHT_DEDUP", True, raising=False)
    manager._engagement_brain = EngagementBrain(target="https://app.test").to_dict()
    seen = []
    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", _fake_fireteam(seen))
    handle = specialist_control.register(session_id=SESSION, organization_id=98766,
                                         specialist="ssrf", target="https://APP.test/")
    try:
        out = json.loads(await manager.fireteam_dispatch(
            mission="m", targets=["https://app.test"], specialists="ssrf,auth_logic"))
        assert seen[0] == ["auth_logic"]
        refused = out["refused_duplicates"]
        assert [r["specialist"] for r in refused] == ["ssrf"]
        assert handle.id in refused[0]["message"] and "still running" in refused[0]["message"]

        # Only duplicates requested: nothing runs and the reply names the twin.
        seen.clear()
        out = json.loads(await manager.fireteam_dispatch(
            mission="m", targets=["https://app.test"], specialists="ssrf"))
        assert seen == []
        assert out["selection_source"] == "duplicate_in_flight"
        assert handle.id in out["message"]
    finally:
        specialist_control.unregister(handle)


@pytest.mark.asyncio
async def test_refused_member_gives_back_its_task_lease(manager, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_DISPATCH_INFLIGHT_DEDUP", True, raising=False)
    manager._engagement_brain = EngagementBrain(
        target="https://app.test", hypotheses=[_hyp("h-xss", "xss"), _hyp("h-sqli", "sqli")],
    ).to_dict()
    seen = []
    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", _fake_fireteam(seen))
    # A member of an earlier wave still works on h-xss; sqli works on another goal.
    twin = specialist_control.register(
        session_id=SESSION, organization_id=98766, specialist="xss",
        directive=SimpleNamespace(hypothesis_ids=["h-xss"], lease_id="old", coverage_cell_id=""),
        target="https://app.test")
    other = specialist_control.register(
        session_id=SESSION, organization_id=98766, specialist="sqli",
        directive=SimpleNamespace(hypothesis_ids=["h-elsewhere"], lease_id="x",
                                  coverage_cell_id=""),
        target="https://app.test")
    try:
        out = json.loads(await manager.fireteam_dispatch(
            mission="m", targets=["https://app.test"], specialists="xss,sqli"))
    finally:
        specialist_control.unregister(twin)
        specialist_control.unregister(other)
    assert seen[0] == ["sqli"]  # a different goal on the same target still runs
    assert [r["specialist"] for r in out["refused_duplicates"]] == ["xss"]
    assert "xss" not in out["task_leases"]
    node = manager._engagement_brain["task_graph"]["nodes"]["h-xss"]
    assert not node["lease_id"] and node["status"] != "running"


def test_hunt_engine_names_the_live_duplicate_and_normalizes_with_flag(monkeypatch):
    from app.services.agent.hunt_engine import HuntEngine

    def engine():
        calls = {"n": 0}

        async def plan(_prompt):
            calls["n"] += 1
            if calls["n"] == 1:
                return json.dumps({"intents": [
                    {"title": "SQLi id", "specialist": "sqli",
                     "target": "https://shop.test/a?id=1", "parameter": "id", "objective": "o"},
                    {"title": "SQLi id again", "specialist": "sqli",
                     "target": "https://SHOP.test/a/?id=2", "parameter": "id", "objective": "o"},
                ]})
            return json.dumps({"done": True, "intents": []})

        async def work(intent):
            await asyncio.sleep(0)
            return {"verdict": "inconclusive", "summary": "x", "key_findings": []}

        return HuntEngine(
            plan=plan, run_worker=work, overview=lambda intents: "state",
            in_scope=lambda url: "shop.test" in url.lower(), specialists=["sqli"],
            scope_label="https://shop.test", objective="o", workers=1, max_rounds=3,
            max_intents=10, max_seconds=30, debounce=0, planner_tick=0.2)

    monkeypatch.setattr(settings, "AGENT_DISPATCH_INFLIGHT_DEDUP", False, raising=False)
    summary = asyncio.run(engine().run())
    assert len(summary["tasks"]) == 2  # respelled target counts as new without the flag

    monkeypatch.setattr(settings, "AGENT_DISPATCH_INFLIGHT_DEDUP", True, raising=False)
    summary = asyncio.run(engine().run())
    assert len(summary["tasks"]) == 1
    reason = summary["rejected"][0]["reason"]
    assert reason.startswith("duplicate of task T1 (") and "SQLi id" in reason


# ---------------------------------------------------------------------------
# #1454 / #1415: compaction
# ---------------------------------------------------------------------------


def _steps(n, start=0):
    return [{"iteration": start + i, "tool_name": f"t{start + i}", "tool_args": {},
             "success": True, "tool_output": f"out {start + i}"} for i in range(n)]


def _digest_step(digest_id):
    return {"tool_name": "compact_context", "digest_id": digest_id,
            "tool_output": f"[digest {digest_id}] summary"}


def test_archive_trim_merges_a_folded_digest_instead_of_dropping_it(monkeypatch):
    monkeypatch.setattr(digest_compaction, "MAX_ARCHIVE", 2)
    a = {"id": "dg-a", "steps": _steps(3), "count": 3}
    # dg-b folded dg-a's trace step (without the digest_id key, as a trace may
    # carry it): only the note names the digest.
    folded = {"tool_name": "compact_context", "tool_output": "[digest dg-a] summary"}
    b = {"id": "dg-b", "steps": [folded, *_steps(2, 10)], "count": 3}
    c = {"id": "dg-c", "steps": _steps(2, 20), "count": 2}
    trace = [_digest_step("dg-b"), _digest_step("dg-c")]
    out = digest_compaction.append_entry([a, b], c, trace)
    assert [e["id"] for e in out] == ["dg-b", "dg-c"]
    merged = out[0]
    assert [s["tool_name"] for s in merged["steps"]] == ["t0", "t1", "t2", "t10", "t11"]
    assert merged["absorbed"] == ["dg-a"]

    digest_compaction.remember(1, "s-arch", out)
    page = digest_compaction.expand(1, "s-arch", "dg-a")
    assert page["ok"] and page["merged_into"] == "dg-b" and page["total_steps"] == 5


def test_archive_trim_keeps_a_live_digest_and_drops_an_unreachable_one(monkeypatch):
    monkeypatch.setattr(digest_compaction, "MAX_ARCHIVE", 2)
    live = {"id": "dg-live", "steps": _steps(2), "count": 2}
    orphan = {"id": "dg-orphan", "steps": _steps(2, 5), "count": 2}
    new = {"id": "dg-new", "steps": _steps(2, 9), "count": 2}
    trace = [_digest_step("dg-live"), _digest_step("dg-new")]
    out = digest_compaction.append_entry([live, orphan], new, trace)
    assert [e["id"] for e in out] == ["dg-live", "dg-new"]
    # Over the cap rather than lose a digest the trace still shows.
    third = {"id": "dg-3", "steps": _steps(1, 30), "count": 1}
    out = digest_compaction.append_entry(out, third, trace + [_digest_step("dg-3")])
    assert [e["id"] for e in out] == ["dg-live", "dg-new", "dg-3"]


class _Reply:
    def __init__(self, content, **meta):
        self.content = content
        self.response_metadata = meta


class _DigestLLM:
    def __init__(self, reply):
        self.reply = reply

    async def ainvoke(self, _messages):
        return self.reply


def test_truncated_model_digest_falls_back_to_the_brief():
    cold = _steps(6)
    text = asyncio.run(digest_compaction.model_digest(
        cold, 1, llm=_DigestLLM(_Reply("half a summ", finish_reason="length"))))
    assert text == ""
    text = asyncio.run(digest_compaction.model_digest(
        cold, 1, llm=_DigestLLM(_Reply("whole summary", stop_reason="end_turn"))))
    assert text == "whole summary"


def test_digest_failure_keeps_the_trace_and_archive_whole():
    trace = _steps(20)

    class Broken:
        async def ainvoke(self, _messages):
            raise RuntimeError("provider down")

    new_trace, note, entry = asyncio.run(digest_compaction.digest_compact(
        trace, organization_id=1, open_hypothesis_ids=set(), llm=Broken()))
    # The model failed: the digest uses the deterministic brief, and every
    # replaced step is in the archive entry returned with the new trace.
    assert entry is not None and entry["model_digest"] is False
    kept = [s for s in new_trace if s.get("tool_name") != "compact_context"]
    assert len(entry["steps"]) + len(kept) == len(trace)
    assert new_trace[0]["digest_id"] == entry["id"]


def test_profile_output_cap_raises_the_digest_cap(monkeypatch):
    from app.services.agent import llm_factory
    from app.services.agent.llm_profiles import build_profile_chat_model

    got = {}
    monkeypatch.setattr(llm_factory, "build_profile_model",
                        lambda *a, **k: got.setdefault("max_tokens", k["max_tokens"]))
    profile = SimpleNamespace(provider_format="anthropic", base_url=None, model="m",
                              max_output_tokens=16000, id=1, get_api_key=lambda: "k",
                              get_extra_headers=lambda: {}, egress_proxy="", updated_at="")
    monkeypatch.setattr("app.services.agent.llm_profiles.needs_guard", lambda *_a: False)
    monkeypatch.setattr("app.services.agent.llm_profiles.egress_proxy_for", lambda _p: "")
    build_profile_chat_model(profile, max_tokens=700)
    assert got.pop("max_tokens") == 700  # a ceiling by default
    build_profile_chat_model(profile, max_tokens=700, prefer_profile_cap=True)
    assert got.pop("max_tokens") == 16000  # a floor for summaries
    profile.max_output_tokens = 300
    build_profile_chat_model(profile, max_tokens=700, prefer_profile_cap=True)
    assert got.pop("max_tokens") == 700


def test_digest_resolves_its_model_with_the_profile_cap(monkeypatch):
    from contextlib import contextmanager

    from app.services.agent import engine_store, model_router

    seen = {}

    @contextmanager
    def fake_session():
        yield None

    monkeypatch.setattr(engine_store, "session", fake_session)
    monkeypatch.setattr(model_router, "get_llm_for_task",
                        lambda db, org, task, **kw: seen.update(kw) or "llm")
    assert digest_compaction._resolve_llm(1) == "llm"
    assert seen["use_profile_output_cap"] is True
    assert seen["max_tokens"] == digest_compaction.DIGEST_MAX_TOKENS


# ---------------------------------------------------------------------------
# #1423: failover when a member fails mid-response
# ---------------------------------------------------------------------------


from app.services.agent.llm_errors import SERVER, classify_llm_error  # noqa: E402
from app.services.agent.model_router import (  # noqa: E402
    ResilientFallbackChatModel, provider_breaker_key, reset_provider_breakers,
)


class _StreamError(Exception):
    """An error event inside an accepted stream: the HTTP status is 200."""

    status_code = 200


class _Streaming(BaseChatModel):
    """A member that streams internally and fails after its first chunk."""

    model_config = ConfigDict(arbitrary_types_allowed=True)
    text: str = "ok"
    fail_after_first: object = None

    @property
    def _llm_type(self):
        return "fake-stream"

    async def _astream(self, messages, stop=None, run_manager=None, **kwargs):
        if self.fail_after_first is not None:
            # message start, some text and the start of a tool call, then the
            # provider's error event.
            yield ChatGenerationChunk(message=AIMessageChunk(
                content="partial ", tool_call_chunks=[{"name": "sandbox_shell", "args": "{",
                                                       "id": "c1", "index": 0}]))
            raise self.fail_after_first
        yield ChatGenerationChunk(message=AIMessageChunk(content=self.text))

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        return await agenerate_from_stream(self._astream(messages, stop, run_manager, **kwargs))

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        raise NotImplementedError


def _stream_chain(primary, fallback):
    reset_provider_breakers()
    return ResilientFallbackChatModel(
        primary=primary, fallbacks=[fallback], fallback_labels=["openai:gpt-4o"],
        primary_label="anthropic:claude", breaker_keys=[
            provider_breaker_key("anthropic:claude", "k1"),
            provider_breaker_key("openai:gpt-4o", "k2"),
        ],
    )


def test_mid_stream_server_error_is_classified_transient():
    assert classify_llm_error(_StreamError("{'type': 'api_error', 'message': "
                                           "'Internal server error'}")) == SERVER
    assert classify_llm_error(_StreamError("overloaded_error: Overloaded")) == "overloaded"


def test_mid_stream_failure_fails_over_and_discards_partial_output(monkeypatch):
    monkeypatch.setattr(settings, "LLM_TRANSIENT_FAILOVER", True, raising=False)
    monkeypatch.setattr(settings, "LLM_SOFT_FAIL_TRIP_AFTER", 0, raising=False)
    chain = _stream_chain(
        _Streaming(fail_after_first=_StreamError("overloaded_error: Overloaded")),
        _Streaming(text="from the fallback"))

    async def collect():
        return [chunk async for chunk in chain.astream([HumanMessage(content="hi")])]

    chunks = asyncio.run(collect())
    text = "".join(str(c.content) for c in chunks)
    # The fallback's whole reply, and nothing of the failed member's: neither
    # its text nor the tool call it had started.
    assert text == "from the fallback"
    assert not any(getattr(c, "tool_call_chunks", None) or getattr(c, "tool_calls", None)
                   for c in chunks)
    result = asyncio.run(chain.ainvoke([HumanMessage(content="hi")]))
    assert result.content == "from the fallback" and not result.tool_calls


def test_mid_stream_failure_raises_without_the_flag(monkeypatch):
    monkeypatch.setattr(settings, "LLM_TRANSIENT_FAILOVER", False, raising=False)
    monkeypatch.setattr(settings, "LLM_SOFT_FAIL_TRIP_AFTER", 0, raising=False)
    chain = _stream_chain(
        _Streaming(fail_after_first=_StreamError("overloaded_error: Overloaded")),
        _Streaming(text="from the fallback"))
    with pytest.raises(_StreamError):
        asyncio.run(chain.ainvoke([HumanMessage(content="hi")]))


def test_non_transient_mid_stream_error_still_raises_with_the_flag(monkeypatch):
    monkeypatch.setattr(settings, "LLM_TRANSIENT_FAILOVER", True, raising=False)
    chain = _stream_chain(_Streaming(fail_after_first=ValueError("bad tool json")),
                          _Streaming(text="fallback"))
    with pytest.raises(ValueError):
        asyncio.run(chain.ainvoke([HumanMessage(content="hi")]))


# ---------------------------------------------------------------------------
# #1261 + target_resolve commits: scope request approvals
# ---------------------------------------------------------------------------


from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.api.deps import get_db, require_admin, require_analyst, require_viewer  # noqa: E402
from app.api.routes import agent_traffic_shaping as ts_routes  # noqa: E402
from app.models.agent_traffic_shaping import AgentScopeRequest  # noqa: E402
from app.models.organization import Organization  # noqa: E402,F401
from app.models.project_settings import MODULE_RULES_OF_ENGAGEMENT, ProjectSettings  # noqa: E402
from app.models.user import UserRole  # noqa: E402
from app.services.agent import scope_requests  # noqa: E402
from app.services.agent import traffic_shaping_store as ts_store  # noqa: E402

ORG = 7
NXDOMAIN = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
SERVFAIL = socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")


@pytest.fixture
def scope_env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (Organization, ProjectSettings, AgentScopeRequest):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(ts_store, "_session", factory)
    monkeypatch.setattr(scope_requests, "_db", factory)
    monkeypatch.setattr(ts_store, "invalidate", lambda *_a, **_k: None)
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append(action))
    answers = {"merged": ["93.184.216.34"], socket.AF_INET: [], socket.AF_INET6: []}

    def answer(key):
        value = answers[key]
        if isinstance(value, BaseException):
            raise value
        return list(value)

    monkeypatch.setattr(scope_requests, "resolver", lambda host: answer("merged"))
    monkeypatch.setattr(scope_requests, "family_resolver", lambda host, family: answer(family))
    user = SimpleNamespace(id=1, email="lead@example.test", username="lead",
                           organization_id=ORG, is_superuser=False, role=UserRole.ADMIN)
    app = FastAPI()
    app.include_router(ts_routes.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    for dep in (require_viewer, require_analyst, require_admin):
        app.dependency_overrides[dep] = lambda: user
    yield SimpleNamespace(client=TestClient(app), factory=factory, answers=answers, audits=audits)


def _file(host, session="s1"):
    return scope_requests.file_request(ORG, session, host, "needed")


def _decide(env, request_id, approve=True, note="ok"):
    return env.client.post(f"/agent/scope-requests/{request_id}/decide",
                           json={"approve": approve, "note": note})


def test_approving_a_name_that_does_not_exist_closes_the_request(scope_env):
    request = _file("gone.partner.test")
    scope_env.answers.update({"merged": NXDOMAIN, socket.AF_INET: NXDOMAIN,
                              socket.AF_INET6: NXDOMAIN})
    response = _decide(scope_env, request["id"])
    assert response.status_code == 409 and "did not resolve" in response.json()["detail"]
    row = scope_requests.get_request(request["id"])
    assert row["status"] == "denied" and row["decided_by"] == "system"
    assert row["pinned_addresses"] == [] and "nothing was pinned" in row["decision_note"]
    assert "agent.scope.resolve_failed" in scope_env.audits
    # Not an operator's answer: a later call files a new request.
    again = _file("gone.partner.test")
    assert again["id"] != request["id"] and again["status"] == "pending"


def test_a_failed_family_is_not_taken_for_a_missing_name(scope_env):
    request = _file("flaky.partner.test")
    # The merged lookup says "not found", but A failed (SERVFAIL) and AAAA was
    # empty: the name may exist. The approval is refused and the row stays open.
    scope_env.answers.update({"merged": NXDOMAIN, socket.AF_INET: SERVFAIL,
                              socket.AF_INET6: NXDOMAIN})
    response = _decide(scope_env, request["id"])
    assert response.status_code == 403
    assert scope_requests.get_request(request["id"])["status"] == "pending"
    # A family that answers on its own is used.
    scope_env.answers.update({socket.AF_INET: ["93.184.216.35"]})
    out = _decide(scope_env, request["id"]).json()
    assert out["status"] == "approved" and out["pinned_addresses"] == ["93.184.216.35"]


def test_timeout_leaves_the_request_open(scope_env):
    request = _file("slow.partner.test")
    scope_env.answers["merged"] = SERVFAIL
    assert _decide(scope_env, request["id"]).status_code == 403
    assert scope_requests.get_request(request["id"])["status"] == "pending"


def test_single_label_names_are_refused():
    for name in ("intranet", "db", "LOCALHOST."):
        with pytest.raises(scope_requests.ScopeRequestRefused, match="fully qualified"):
            scope_requests.normalize_host(name)
    assert scope_requests.normalize_host("10.0.0.1") == "10.0.0.1"
    assert scope_requests.normalize_host("[2001:db8::1]") == "2001:db8::1"


def test_mapped_and_nat64_addresses_are_judged_by_their_ipv4(scope_env, monkeypatch):
    assert scope_requests.embedded_ipv4("64:ff9b::7f00:1") == "127.0.0.1"
    assert scope_requests.embedded_ipv4("::ffff:10.0.0.5") == "10.0.0.5"
    assert scope_requests.embedded_ipv4("2001:db8::1") is None
    request = _file("nat.partner.test")
    scope_env.answers["merged"] = ["93.184.216.34", "64:ff9b::a9fe:a9fe"]  # 169.254.169.254
    response = _decide(scope_env, request["id"])
    assert response.status_code == 403 and "169.254.169.254" in response.json()["detail"]

    db = scope_env.factory()
    try:
        ProjectSettings.set_config(db, ORG, MODULE_RULES_OF_ENGAGEMENT,
                                   {"enabled": False, "scope_out": ["198.51.100.0/24"]})
        db.commit()
    finally:
        db.close()
    # Lab mode lets documentation ranges through the address check, so only
    # the RoE match on the embedded IPv4 address can refuse this one.
    monkeypatch.setattr(settings, "AGENT_SCOPE_REQUEST_ALLOW_PRIVATE", True, raising=False)
    other = _file("v6.partner.test")
    scope_env.answers["merged"] = ["2001:db8::5", "64:ff9b::c633:6414"]  # 198.51.100.20
    response = _decide(scope_env, other["id"])
    assert response.status_code == 403 and "198.51.100.20" in response.json()["detail"]


def test_first_decision_wins_and_keeps_its_reason(scope_env, monkeypatch):
    request = _file("race.partner.test")
    original = scope_requests.resolve_and_check

    def resolve_while_someone_denies(host):
        # Another operator denies while this approval resolves the name.
        db = scope_env.factory()
        try:
            row = db.get(AgentScopeRequest, request["id"])
            scope_requests.decide(db, row, approve=False, by="other@example.test",
                                  note="not this one")
        finally:
            db.close()
        return original(host)

    monkeypatch.setattr(scope_requests, "resolve_and_check", resolve_while_someone_denies)
    response = _decide(scope_env, request["id"])
    assert response.status_code == 403 and "not this one" in response.json()["detail"]
    row = scope_requests.get_request(request["id"])
    assert row["status"] == "denied" and row["decided_by"] == "other@example.test"
    assert row["decision_note"] == "not this one" and row["pinned_addresses"] == []


def test_missing_name_after_another_decision_keeps_that_decision(scope_env, monkeypatch):
    request = _file("gone2.partner.test")
    scope_env.answers.update({"merged": NXDOMAIN, socket.AF_INET: NXDOMAIN,
                              socket.AF_INET6: NXDOMAIN})
    original = scope_requests.lookup

    def lookup_after_a_denial(host):
        db = scope_env.factory()
        try:
            row = db.get(AgentScopeRequest, request["id"])
            scope_requests.decide(db, row, approve=False, by="first@example.test", note="first")
        finally:
            db.close()
        return original(host)

    monkeypatch.setattr(scope_requests, "lookup", lookup_after_a_denial)
    assert _decide(scope_env, request["id"]).status_code == 403
    row = scope_requests.get_request(request["id"])
    assert row["decided_by"] == "first@example.test" and row["decision_note"] == "first"


# ---------------------------------------------------------------------------
# #1416: sandbox CA variables only with a CA file
# ---------------------------------------------------------------------------


def _load_runner():
    path = os.path.join(os.path.dirname(__file__), "..", "probe_sandbox", "runner.py")
    spec = importlib.util.spec_from_file_location("probe_runner_p16", path)
    mod = importlib.util.module_from_spec(spec)
    os.environ.setdefault("PROBE_RUNNER_TOKEN", "x" * 24)
    spec.loader.exec_module(mod)
    return mod


CA_VARS = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
           "GIT_SSL_CAINFO")


def _env_of(result):
    return dict(line.split("=", 1) for line in result["stdout"].splitlines() if "=" in line)


def test_sandbox_sets_ca_variables_only_when_it_has_a_ca():
    runner = _load_runner()
    plain = runner.run_script("", 10, "http://127.0.0.1:9", command="env")
    assert plain["ok"], plain
    assert not set(CA_VARS) & set(_env_of(plain))

    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    with_ca = runner.run_script(
        "", 10, "http://127.0.0.1:9",
        command='env; test -s "$SSL_CERT_FILE" && echo CA_FILE_PRESENT', ca_pem=pem)
    assert with_ca["ok"], with_ca
    env = _env_of(with_ca)
    assert all(env.get(name) == env["SSL_CERT_FILE"] for name in CA_VARS)
    assert "CA_FILE_PRESENT" in with_ca["stdout"]
