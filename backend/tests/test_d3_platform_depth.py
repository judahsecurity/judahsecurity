"""d3-platform-depth: LLM pool fit/rotation, notification filters / rate limit /
digests / status events, trigger conditions and concurrency, MCP read tools,
chat bridge config binding, steer relay and /resume."""

import asyncio
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from langchain_core.messages import HumanMessage
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.api.deps import get_db, require_admin, require_analyst
from app.core.config import settings
from app.db.database import Base
from app.models.agent_engine_memory import AgentCoverageWaiver
from app.models.agent_run_objects import AgentRunGoal, AgentRunTriggerFire
from app.models.asset import Asset, AssetType
from app.models.chat_bridge import ChatApprovalMessage, ChatBridgeConfig
from app.models.label import Label, asset_labels
from app.models.notification_channel import NotificationChannel, NotificationDelivery
from app.models.organization import Organization
from app.models.project_settings import ProjectSettings
from app.models.user import UserRole
from app.models.vulnerability import Severity, Vulnerability
from app.services import net_guard
from app.services import notification_service as ns
from app.services.agent import llm_pool, model_router, run_triggers
from app.services.secret_box import encrypt_json
from test_llm_platform import _Fake
from test_run_objects import _client, _template, _trigger, env  # noqa: F401  (fixture)


# ---------------------------------------------------------------------------
# 1. LLM pool
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clean_pool(monkeypatch):
    llm_pool.clear()
    model_router.reset_provider_breakers()
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda *a, **k: None)
    yield
    llm_pool.clear()


def _pool(models, metas, **extra):
    return model_router.ResilientFallbackChatModel(
        primary=models[0], fallbacks=models[1:], fallback_labels=[m["label"] for m in metas[1:]],
        primary_label=metas[0]["label"], breaker_keys=[f"k{i}" for i in range(len(models))],
        member_meta=metas, usage_tags={"organization_id": 1, "task": "reasoning", "session_id": "s1"},
        **extra)


def _meta(pid, window=None, priority=100, max_out=1000):
    return {"label": f"profile:{pid}:m{pid}", "provider": "openai", "model": f"m{pid}",
            "profile_id": pid, "context_window": window, "max_output_tokens": max_out,
            "priority": priority}


def test_pool_skips_member_whose_window_cannot_hold_the_request(monkeypatch):
    reports = []
    monkeypatch.setattr("app.services.agent.llm_usage.report_call",
                        lambda **kw: reports.append(kw))
    small, big = _Fake(reply="small", calls=[]), _Fake(reply="big", calls=[])
    pool = _pool([small, big], [_meta(1, window=2000), _meta(2, window=200_000)])
    long_prompt = "x" * 7000  # ~2000 tokens + 1000 output > 2000
    out = pool.invoke([HumanMessage(content=long_prompt)])
    assert out.content == "big" and small.calls == []
    skips = llm_pool.recent_skips(1)
    assert skips and skips[0]["profile_id"] == 1 and "context window is 2,000" in skips[0]["detail"]
    assert any(r.get("status") == "skipped" and r["error_class"] == "context_window" for r in reports)
    # A short prompt fits the small model, which is first in the chain.
    assert pool.invoke([HumanMessage(content="hi")]).content == "small"
    assert llm_pool.recent_skips(2) == []  # other orgs see nothing


def test_pool_when_nothing_fits_tries_largest_window_only():
    a, b = _Fake(reply="a", calls=[]), _Fake(reply="b", calls=[])
    pool = _pool([a, b], [_meta(1, window=1500), _meta(2, window=1800)])
    assert pool.invoke([HumanMessage(content="y" * 20000)]).content == "b"
    assert a.calls == []
    assert [s["profile_id"] for s in llm_pool.recent_skips(1)] == [1]


def test_round_robin_rotates_among_equal_priority_least_recent_first():
    a, b, c = (_Fake(reply=x, calls=[]) for x in "abc")
    pool = _pool([a, b, c], [_meta(1, priority=10), _meta(2, priority=10), _meta(3, priority=50)],
                 rotation="round_robin", rotation_key="r1")
    got = [pool.invoke([HumanMessage(content="hi")]).content for _ in range(4)]
    assert got == ["a", "b", "a", "b"] and c.calls == []
    # priority mode keeps the chain order.
    a2, b2 = _Fake(reply="a", calls=[]), _Fake(reply="b", calls=[])
    plain = _pool([a2, b2], [_meta(1, priority=10), _meta(2, priority=10)])
    assert [plain.invoke([HumanMessage(content="hi")]).content for _ in range(3)] == ["a"] * 3


def test_round_robin_sorts_by_priority_and_falls_back_on_failure():
    from test_llm_platform import _StatusErr

    low = _Fake(reply="low", calls=[])
    bad = _Fake(error=_StatusErr("insufficient_quota", 429), calls=[])
    pool = _pool([low, bad], [_meta(1, priority=90), _meta(2, priority=5)],
                 rotation="round_robin", rotation_key="r2")
    # Priority 5 goes first even though it is second in the chain; it fails hard,
    # so the call falls back to the next member.
    assert pool.invoke([HumanMessage(content="hi")]).content == "low"
    assert len(bad.calls) == 1


def test_chain_rotation_is_validated_and_stored():
    from app.services.agent.llm_chain import normalize_chain

    assert normalize_chain([3, 4], False, "round_robin") == {
        "profile_ids": [3, 4], "rotate": False, "rotation": "round_robin"}
    assert "rotation" not in normalize_chain([3], False, "priority")
    assert llm_pool.normalize_rotation("bogus") == "priority"


# ---------------------------------------------------------------------------
# 2. Notifications
# ---------------------------------------------------------------------------


@pytest.fixture
def nfactory(monkeypatch):
    monkeypatch.setattr(net_guard, "_default_resolver", lambda host, port: ["93.184.216.34"])
    monkeypatch.setattr(settings, "NOTIFICATION_CHANNELS_ENABLED", True)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, ProjectSettings.__table__, NotificationChannel.__table__,
        NotificationDelivery.__table__, ChatBridgeConfig.__table__, Asset.__table__,
        Vulnerability.__table__, Label.__table__, asset_labels])
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add_all([Organization(id=7, name="Acme"), Organization(id=8, name="Other")])
        db.add(Asset(id=1, organization_id=7, name="app", value="app.example.com",
                     asset_type=AssetType.SUBDOMAIN))
        db.add(Asset(id=2, organization_id=7, name="api", value="api.example.com",
                     asset_type=AssetType.SUBDOMAIN))
        db.add(Asset(id=9, organization_id=8, name="o", value="o.example.net",
                     asset_type=AssetType.SUBDOMAIN))
        db.add(Label(id=5, name="prod", organization_id=7))
        db.flush()
        db.execute(asset_labels.insert().values(asset_id=1, label_id=5))
        db.add(Vulnerability(id=100, asset_id=1, title="Reflected XSS", severity=Severity.HIGH,
                             detected_by="agent", cwe_id="CWE-79",
                             metadata_={"session_id": "sess-abcdef12"}))
        db.add(Vulnerability(id=101, asset_id=2, title="SQL injection", severity=Severity.CRITICAL,
                             detected_by="agent", cwe_id="89", metadata_={"category": "injection"}))
        db.add(Vulnerability(id=900, asset_id=9, title="Foreign", severity=Severity.CRITICAL,
                             detected_by="agent", cwe_id="CWE-79"))
        db.commit()
    monkeypatch.setattr(ns, "_session", factory)
    return factory


def _channel(factory, *, filters=None, kinds=("finding.created",), rate=0, window=3600,
             digest="off", org=7):
    with factory() as db:
        row = NotificationChannel(organization_id=org, type="slack", name="c", enabled=True,
                                  min_severity="info", event_kinds=list(kinds),
                                  config_encrypted=encrypt_json({"webhook_url": "https://hooks.example.com/a"}),
                                  filters=filters or {}, rate_limit_count=rate,
                                  rate_limit_window_seconds=window, digest_mode=digest)
        db.add(row)
        db.commit()
        return row.id


def _finding(fid, severity="high", kind="finding.created"):
    return ns.make_event(kind, title=f"finding {fid}", severity=severity, text="t",
                         data={"finding_id": fid})


def _rows(factory, channel_id=None):
    with factory() as db:
        q = db.query(NotificationDelivery).order_by(NotificationDelivery.id)
        if channel_id is not None:
            q = q.filter(NotificationDelivery.channel_id == channel_id)
        return q.all()


def test_filter_validation_and_matching_by_run_asset_group_and_class(nfactory):
    clean = ns.validate_channel_filters({"session_ids": "sess-abcd", "asset_ids": ["1", 1],
                                         "label_ids": [5], "vuln_include": ["CWE-79", "XSS"]})
    assert clean["asset_ids"] == [1] and clean["vuln_include"] == ["cwe-79", "xss"]
    for bad in ({"asset_ids": ["x"]}, {"nope": []}, {"vuln_exclude": ["<script>"]}):
        with pytest.raises(ns.ConfigError):
            ns.validate_channel_filters(bad)
    by_run = _channel(nfactory, filters={"session_ids": ["sess-abcd"]})
    by_group = _channel(nfactory, filters={"label_ids": [5]})
    by_cwe = _channel(nfactory, filters={"vuln_include": ["79"]})
    no_xss = _channel(nfactory, filters={"vuln_exclude": ["cwe-79"]})
    by_category = _channel(nfactory, filters={"vuln_include": ["injection"], "asset_ids": [2]})
    ns.emit(7, "finding.created", _finding(100), background=False)
    ns.emit(7, "finding.created", _finding(101, "critical"), background=False)
    got = {(r.channel_id, r.payload["data"]["finding_id"]) for r in _rows(nfactory)}
    assert got == {(by_run, 100), (by_group, 100), (by_cwe, 100), (no_xss, 101),
                   (by_category, 101)}
    # A foreign org's finding id resolves to nothing: filtered channels skip it.
    ns.emit(7, "finding.created", _finding(900, "critical"), background=False)
    assert {r.channel_id for r in _rows(nfactory) if r.payload["data"]["finding_id"] == 900} == {no_xss}


def test_run_filter_applies_to_run_events(nfactory):
    cid = _channel(nfactory, filters={"session_ids": ["sess-abcdef12"]}, kinds=("run.failed",))
    ns.emit_run_end(7, session_id="sess-other", status="error", text="x", objective="o").result()
    ns.emit_run_end(7, session_id="sess-abcdef12", status="error", text="x", objective="o").result()
    assert [r.payload["data"]["session_id"] for r in _rows(nfactory, cid)] == ["sess-abcdef12"]


def test_status_change_event_kind(nfactory):
    cid = _channel(nfactory, kinds=("finding.status_changed",))
    assert ns.emit_finding_status_changed(7, finding_id=100, title="x", severity="high",
                                          old_status="open", new_status="open") is None
    ns.emit_finding_status_changed(7, finding_id=100, title="Reflected XSS", severity="high",
                                   old_status="open", new_status="resolved",
                                   changed_by="a@x").result()
    rows = _rows(nfactory, cid)
    assert len(rows) == 1 and rows[0].event_kind == "finding.status_changed"
    assert rows[0].payload["data"] == {"finding_id": 100, "old_status": "open",
                                       "new_status": "resolved"}


def test_rate_limit_holds_excess_and_folds_it_into_one_digest(nfactory):
    cid = _channel(nfactory, rate=2, window=600)
    for fid in (100, 100, 100, 101):
        ns.emit(7, "finding.created", _finding(fid, "critical"), background=False)
    statuses = [r.status for r in _rows(nfactory, cid)]
    assert statuses == ["pending", "pending", "held", "held"]
    sent = []

    def sender(kind, config, event, organization_id=None):
        sent.append(event)

    now = datetime.utcnow()
    ns.process_due(now=now, sender=sender)
    assert len(sent) == 2  # held rows wait for the end of the window
    ns.process_due(now=now + timedelta(seconds=601), sender=sender)
    assert len(sent) == 3 and sent[-1]["kind"] == "digest" and sent[-1]["data"]["count"] == 2
    rows = _rows(nfactory, cid)
    digest = [r for r in rows if r.event_kind == "digest"][0]
    assert digest.status == "sent"
    assert {r.digest_id for r in rows if r.status == "digested"} == {digest.id}


def test_digest_mode_batches_hourly(nfactory):
    cid = _channel(nfactory, digest="hourly")
    ns.emit(7, "finding.created", _finding(100), background=False)
    ns.emit(7, "finding.created", _finding(101, "critical"), background=False)
    rows = _rows(nfactory, cid)
    assert {r.status for r in rows} == {"held"}
    due = rows[0].next_attempt_at
    assert due.minute == 0 and due > datetime.utcnow()
    sent = []
    ns.process_due(now=due + timedelta(seconds=1),
                   sender=lambda kind, config, event, organization_id=None: sent.append(event))
    assert len(sent) == 1 and sent[0]["severity"] == "critical"
    assert "hourly digest" in sent[0]["title"] and "finding 101" in sent[0]["text"]


def test_channel_api_persists_filters_and_policy(nfactory):
    from app.api.routes import notification_channels as routes

    user = SimpleNamespace(id=1, email="admin@example.test", username="admin", organization_id=7,
                           is_superuser=False, role=UserRole.ADMIN)
    app = FastAPI()
    app.include_router(routes.router)

    def db_dep():
        db = nfactory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_admin] = lambda: user
    app.dependency_overrides[require_analyst] = lambda: user
    client = TestClient(app)
    body = {"type": "slack", "name": "s", "config": {"webhook_url": "https://hooks.example.com/x"},
            "event_kinds": ["finding.created", "finding.status_changed"], "min_severity": "low",
            "filters": {"asset_ids": [1], "vuln_exclude": ["info disclosure"]},
            "rate_limit_count": 5, "rate_limit_window_seconds": 900, "digest_mode": "daily"}
    created = client.post("/notifications/channels", json=body)
    assert created.status_code == 201, created.text
    out = created.json()
    assert out["filters"]["asset_ids"] == [1] and out["digest_mode"] == "daily"
    assert out["rate_limit_count"] == 5 and out["held_count"] == 0
    bad = client.put(f"/notifications/channels/{out['id']}", json={**body, "digest_mode": "weekly"})
    assert bad.status_code == 422
    meta = client.get("/notifications/meta").json()
    assert "finding.status_changed" in meta["event_kinds"] and meta["digest_modes"][0] == "off"


# ---------------------------------------------------------------------------
# 3. Triggers
# ---------------------------------------------------------------------------


def test_trigger_validation_for_new_conditions():
    with pytest.raises(ValueError):
        run_triggers.validate({"name": "i", "event_kind": "interval", "template_id": 1})
    with pytest.raises(ValueError):
        run_triggers.validate({"name": "t", "event_kind": "tool.call", "template_id": 1})
    with pytest.raises(ValueError):
        run_triggers.validate({"name": "c", "event_kind": "run.created", "template_id": 1,
                               "concurrency_policy": "yolo"})
    clean = run_triggers.validate({"name": "t", "event_kind": "tool.call", "template_id": 1,
                                   "tool_names": "execute_sqlmap, http_*",
                                   "concurrency_policy": "merge"})
    assert clean["tool_names"] == ["execute_sqlmap", "http_*"]
    assert run_triggers.tool_matches(clean["tool_names"], "http_request")
    assert not run_triggers.tool_matches(clean["tool_names"], "execute_curl")


def test_interval_trigger_fires_on_schedule_with_jitter(env):  # noqa: F811
    tid = _trigger(env, _template(env), event_kind="interval", min_severity="", interval_minutes=30,
                   jitter_seconds=120, target="staging.example.com", cooldown_seconds=60)
    now = datetime.utcnow()
    assert run_triggers.due_intervals(now) == 0  # first pass only schedules
    with env.factory() as db:
        from app.models.agent_run_objects import AgentRunTrigger

        due = db.get(AgentRunTrigger, tid).next_due_at
    assert timedelta(minutes=30) <= due - now <= timedelta(minutes=32)
    assert run_triggers.due_intervals(due - timedelta(seconds=1)) == 0
    assert run_triggers.due_intervals(due + timedelta(seconds=1)) == 1
    with env.factory() as db:
        fire = db.query(AgentRunTriggerFire).one()
        nxt = db.get(AgentRunTrigger, tid).next_due_at
    assert fire.target == "staging.example.com" and fire.status == "pending"
    assert nxt > due


def test_interval_trigger_out_of_scope_target_is_refused(env):  # noqa: F811
    _trigger(env, _template(env), event_kind="interval", min_severity="", interval_minutes=10,
             target="legacy.example.com", next_due_at=datetime.utcnow() - timedelta(minutes=1))
    run_triggers.due_intervals()
    with env.factory() as db:
        fire = db.query(AgentRunTriggerFire).one()
    assert fire.status == "refused"


def test_run_lifecycle_conditions_and_loop_guards(env):  # noqa: F811
    tpl = _template(env)
    goal = _trigger(env, tpl, name="goal", event_kind="goal.met", min_severity="")
    timeout = _trigger(env, tpl, name="timeout", event_kind="run.timeout", min_severity="")
    created = _trigger(env, tpl, name="created", event_kind="run.created", min_severity="")
    tool = _trigger(env, tpl, name="tool", event_kind="tool.call", min_severity="",
                    tool_names=["execute_sql*"])
    event = {"title": "x", "data": {"session_id": "sess-a"}}
    assert run_triggers.match_event(7, "goal.met", event)[0]["trigger_id"] == goal
    assert run_triggers.match_event(7, "run.timeout", event)[0]["trigger_id"] == timeout
    fired = run_triggers.match_event(7, "run.created", event)
    assert fired[0]["trigger_id"] == created and fired[0]["target"] == "https://app.example.com"
    assert run_triggers.match_event(7, "tool.call", {"data": {"session_id": "sess-a",
                                                              "tool_name": "execute_curl"}}) == []
    hit = run_triggers.match_event(7, "tool.call", {"data": {"session_id": "sess-a",
                                                             "tool_name": "execute_sqlmap"}})
    assert hit[0]["trigger_id"] == tool
    # A run launched by any trigger does not fire run.created.
    marked = {"title": "x", "data": {"session_id": "sess-a", "launched_by_trigger": 99}}
    assert run_triggers.match_event(7, "run.created", marked,
                                    now=datetime.utcnow() + timedelta(hours=5)) == []
    # A run started by the trigger itself never fires it again.
    with env.factory() as db:
        db.add(AgentRunTriggerFire(organization_id=7, trigger_id=goal, event_kind="goal.met",
                                   status="started", session_id="sess-b", event_data={}))
        db.commit()
    later = datetime.utcnow() + timedelta(hours=10)
    assert run_triggers.match_event(7, "goal.met", {"data": {"session_id": "sess-b"}}, now=later) == []


def test_emit_run_event_marks_trigger_launches(monkeypatch):
    seen = []
    monkeypatch.setattr(run_triggers, "on_event", lambda org, kind, event: seen.append(event))
    token = run_triggers.launching_trigger.set(4)
    try:
        run_triggers.emit_run_event(7, "run.created", session_id="s")
    finally:
        run_triggers.launching_trigger.reset(token)
    run_triggers.emit_run_event(7, "run.created", session_id="t")
    assert seen[0]["data"]["launched_by_trigger"] == 4 and "launched_by_trigger" not in seen[1]["data"]


def test_tool_call_hook_is_cheap_when_no_trigger_matches(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_RUN_TRIGGERS_ENABLED", True)
    submitted = []
    monkeypatch.setattr(run_triggers._pool, "submit", lambda *a: submitted.append(a))
    run_triggers.invalidate_tool_cache()
    with run_triggers._tool_cache_lock:
        run_triggers._tool_cache[7] = (run_triggers.time.monotonic(), [(1, ["execute_sqlmap"])])
    run_triggers.on_tool_call(7, "s", "execute_curl")
    assert submitted == []
    run_triggers.on_tool_call(7, "s", "execute_sqlmap")
    assert len(submitted) == 1
    run_triggers.on_tool_call(8, "s", "anything")  # unknown org: refresh happens on the pool
    assert len(submitted) == 2
    run_triggers.invalidate_tool_cache()


def _busy(env, monkeypatch, tid, policy):  # noqa: F811
    from app.services.agent import run_control

    with env.factory() as db:
        from app.models.agent_run_objects import AgentRunTrigger

        db.get(AgentRunTrigger, tid).concurrency_policy = policy
        db.add(AgentRunTriggerFire(organization_id=7, trigger_id=tid, event_kind="finding.created",
                                   status="started", session_id="sess-busy", event_data={}))
        db.commit()
    monkeypatch.setattr(run_control, "has_running_task", lambda sid: sid == "sess-busy")


async def _never(request, user, db):
    raise AssertionError("must not start a new run")


def test_serial_policy_skips_while_running(env, monkeypatch):  # noqa: F811
    tid = _trigger(env, _template(env), max_concurrent=3)
    _busy(env, monkeypatch, tid, "serial")
    run_triggers.match_event(7, "finding.created", {"severity": "high", "data": {"finding_id": 10}})
    out = asyncio.run(run_triggers.process_pending(start_run=_never))
    assert out[0]["status"] == "skipped" and out[0]["reason"].startswith("serial")


def test_merge_policy_steers_the_running_run(env, monkeypatch):  # noqa: F811
    tid = _trigger(env, _template(env))
    _busy(env, monkeypatch, tid, "merge")
    run_triggers.match_event(7, "finding.created", {"severity": "high", "data": {"finding_id": 10}})
    steered = []
    out = asyncio.run(run_triggers.process_pending(
        start_run=_never, steer=lambda sid, text: steered.append((sid, text)) or True))
    assert out[0]["status"] == "merged" and out[0]["session_id"] == "sess-busy"
    assert steered[0][0] == "sess-busy" and "Operator hint" in steered[0][1]
    assert "finding #10" in steered[0][1]


def test_parallel_policy_starts_up_to_cap(env, monkeypatch):  # noqa: F811
    tid = _trigger(env, _template(env), max_concurrent=2)
    _busy(env, monkeypatch, tid, "parallel")
    run_triggers.match_event(7, "finding.created", {"severity": "high", "data": {"finding_id": 10}})

    async def start(request, user, db):
        assert run_triggers.launching_trigger.get() == tid
        return SimpleNamespace(session_id="sess-2")

    out = asyncio.run(run_triggers.process_pending(start_run=start))
    assert out[0]["status"] == "started"


def test_trigger_routes_accept_conditions_and_stay_disabled(env, monkeypatch):  # noqa: F811
    template_id = _template(env)
    client = _client(env, monkeypatch)
    resp = client.post("/agent/run-triggers", json={
        "name": "nightly", "event_kind": "interval", "template_id": template_id,
        "interval_minutes": 60, "jitter_seconds": 300, "target": "app.example.com",
        "concurrency_policy": "serial", "enabled": True})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["enabled"] is False and body["next_due_at"] is None
    assert body["concurrency_policy"] == "serial"
    oos = client.post("/agent/run-triggers", json={
        "name": "x", "event_kind": "interval", "template_id": template_id,
        "interval_minutes": 60, "target": "legacy.example.com"})
    assert oos.status_code == 422
    enabled = client.patch(f"/agent/run-triggers/{body['id']}", json={"enabled": True}).json()
    assert enabled["enabled"] is True and enabled["next_due_at"]
    cleared = client.patch(f"/agent/run-triggers/{body['id']}", json={"interval_minutes": None})
    assert cleared.status_code == 422
    listing = client.get("/agent/run-triggers").json()
    assert "merge" in listing["concurrency_policies"] and "tool.call" in listing["event_kinds"]


def test_goal_met_emitted_when_last_goal_proven(env, monkeypatch):  # noqa: F811
    from app.services.agent import run_goals

    seen = []
    monkeypatch.setattr(run_triggers, "emit_run_event",
                        lambda org, kind, **kw: seen.append((org, kind, kw["session_id"])))
    with env.factory() as db:
        db.add(AgentRunGoal(organization_id=7, session_id="sess-a", goal_key="G2", title="second",
                            status="open"))
        db.commit()
    run_goals.prove_goal(7, "sess-a", "G2", finding_ids=[10])
    assert seen == [(7, "goal.met", "sess-a")]


# ---------------------------------------------------------------------------
# 4. MCP read tools
# ---------------------------------------------------------------------------


def _mcp_tools(env, org=7):  # noqa: F811
    from app.services import mcp_platform_server as mps

    engine = env.factory.kw["bind"]
    from app.models.agent_engine_memory import AgentFact, AgentGraphNode

    Base.metadata.create_all(engine, tables=[AgentGraphNode.__table__, AgentFact.__table__,
                                             AgentCoverageWaiver.__table__])
    db = env.factory()
    key = SimpleNamespace(organization_id=org, scopes=["mcp:read"])
    return mps.PlatformTools(db, key), db


def test_mcp_read_tools_listed_with_read_scope():
    from app.services import mcp_platform_server as mps

    names = {t["name"] for t in mps.visible_tools(SimpleNamespace(scopes=["mcp:read"]))}
    assert {"get_run_coverage", "get_run_egress", "get_run_outcome", "get_run_goals"} <= names


def test_mcp_outcome_goals_coverage_and_egress(env, monkeypatch):  # noqa: F811
    from app.api.routes import agent_engine_memory
    from app.services.agent import egress_ledger

    tools, db = _mcp_tools(env)
    try:
        outcome = asyncio.run(tools.call("get_run_outcome", {"run_id": "sess-a"}))
        assert outcome["findings"]["total"] >= 1
        goals = asyncio.run(tools.call("get_run_goals", {"run_id": "sess-a"}))
        assert goals["goals"][0]["id"] == "G1" and goals["all_closed"] is True
        monkeypatch.setattr(agent_engine_memory, "_graph_scope",
                            lambda org, sid, db: ({"app.example.com", "staging.example.com"},
                                                  {"app.example.com"}))
        cov = asyncio.run(tools.call("get_run_coverage", {"run_id": "sess-a"}))
        assert cov["total"] == 2 and cov["tested"] == 1
        assert [a["host"] for a in cov["untested"]] == ["staging.example.com"]
        egress_ledger.reset()
        egress_ledger.record_denial("sess-a", "evil.test", reason="not in scope", source="probe",
                                    organization_id=7)
        eg = asyncio.run(tools.call("get_run_egress", {"run_id": "sess-a"}))
        assert eg["source"] == "local" and eg["denials"][0]["host"] == "evil.test"
        assert eg["totals"]["denied"] == 1
        # Another org's run is not visible, and a ledger owned by another org is refused.
        from app.services.mcp_platform_server import ToolError

        with pytest.raises(ToolError):
            asyncio.run(tools.call("get_run_outcome", {"run_id": "sess-o"}))
        with pytest.raises(ToolError):
            asyncio.run(tools.call("get_run_goals", {}))
    finally:
        egress_ledger.reset()
        db.close()


# ---------------------------------------------------------------------------
# 5. Chat bridge
# ---------------------------------------------------------------------------


from test_chat_bridge import GROUP, MEMBER, PRIVATE, msg, pending, press, select  # noqa: E402
from test_chat_bridge import env as chat_env  # noqa: E402,F401  (fixture)


def _bump(chat_env, **changes):  # noqa: F811
    with chat_env.factory() as db:
        row = db.query(ChatBridgeConfig).filter(ChatBridgeConfig.organization_id == 7).one()
        for key, value in changes.items():
            setattr(row, key, value)
        row.config_version = int(row.config_version or 1) + 1
        db.commit()


def test_press_after_settings_change_is_refused(chat_env):  # noqa: F811
    select(chat_env, PRIVATE)
    pc = pending(chat_env)
    chat_env.bridge.announce_pending()
    sent = chat_env.api.sent[-1]
    with chat_env.factory() as db:
        assert db.query(ChatApprovalMessage).one().config_version == 1
    _bump(chat_env)  # e.g. an admin edited the allowlist
    outcome = press(chat_env, sent, "a")
    assert "settings changed" in outcome
    assert chat_env.store.get(pc.token).status == "pending"
    with chat_env.factory() as db:
        assert db.query(ChatApprovalMessage).one().status == "closed"


def test_press_uses_current_allowlist_not_cached(chat_env):  # noqa: F811
    select(chat_env, GROUP)
    pc = pending(chat_env)
    chat_env.bridge.announce_pending()
    sent = chat_env.api.sent[-1]
    # The member was removed in the stored settings; the poller cache still has them.
    with chat_env.factory() as db:
        row = db.query(ChatBridgeConfig).filter(ChatBridgeConfig.organization_id == 7).one()
        row.allowed_user_ids = []
        db.commit()
    assert MEMBER in press(chat_env, sent, "a")
    assert chat_env.store.get(pc.token).status == "pending"
    # Bridge turned off: refused too.
    _bump(chat_env, enabled=False)
    assert "turned off" in press(chat_env, sent, "a")


def test_press_with_unchanged_settings_still_works(chat_env):  # noqa: F811
    select(chat_env, PRIVATE)
    pc = pending(chat_env)
    chat_env.bridge.announce_pending()
    assert press(chat_env, chat_env.api.sent[-1], "a").startswith("Allowed by telegram:")
    assert chat_env.store.get(pc.token).status == "approved"


def test_steer_reply_says_where_it_went_and_resume_explains_pause(chat_env):  # noqa: F811
    b = chat_env.bridge
    b.handle_message(msg(chat_env, PRIVATE, PRIVATE, "/run sess-aaa"))
    b.handle_message(msg(chat_env, PRIVATE, PRIVATE, "focus on admin API"))
    reply = chat_env.api.sent[-1]["text"]
    assert reply.startswith("Received (18 chars)") and "run sess-aaa" in reply
    assert "operator steer" in reply and "You said" not in reply  # share_text off
    chat_env.cfg.share_text = True
    b.handle_message(msg(chat_env, PRIVATE, PRIVATE, "try the password=hunter2 login"))
    reply = chat_env.api.sent[-1]["text"]
    assert "You said:" in reply and "hunter2" not in reply
    # f4b: /pause holds the run (no longer a stop); /resume continues it.
    b.handle_message(msg(chat_env, PRIVATE, PRIVATE, "/resume"))
    assert "not paused" in chat_env.api.sent[-1]["text"]
    b.handle_message(msg(chat_env, PRIVATE, PRIVATE, "/pause"))
    assert "Pause requested" in chat_env.api.sent[-1]["text"] and chat_env.calls.stopped == []
    b.handle_message(msg(chat_env, PRIVATE, PRIVATE, "/resume"))
    assert chat_env.api.sent[-1]["text"].endswith("resumed.")
    chat_env.calls.running.clear()
    chat_env.calls.paused.clear()
    b.handle_message(msg(chat_env, PRIVATE, PRIVATE, "/resume"))
    assert "cannot be resumed" in chat_env.api.sent[-1]["text"]
    from app.services.chat_bridge import HELP_TEXT

    assert "/resume" in HELP_TEXT


def test_vulnerability_status_edits_emit_status_changed(nfactory, monkeypatch):
    from app.api.routes import vulnerabilities

    seen = []
    monkeypatch.setattr(ns, "emit_finding_status_changed", lambda org, **kw: seen.append((org, kw)))
    with nfactory() as db:
        vuln = db.get(Vulnerability, 100)
        from app.models.vulnerability import VulnerabilityStatus

        vuln.status = VulnerabilityStatus.RESOLVED
        vulnerabilities._emit_status_changed(db, [(vuln, "open")], "a@x.test")
    assert seen[0][0] == 7 and seen[0][1]["old_status"] == "open"
    assert seen[0][1]["new_status"] == VulnerabilityStatus.RESOLVED
