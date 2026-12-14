"""sec3: deleting a conversation purges every per-session store (one entry point).

Reuses the P9 fixture (org 7 owns run ``sess-a``; org 8 owns ``sess-o``).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.models.agent_engine_memory import AgentFact
from app.models.agent_operator_control import AgentSideQuestion
from app.models.agent_run_objects import AgentRunArchive
from app.models.agent_traffic_shaping import AgentScopeRequest
from app.models.agent_autonomy_work import AgentRunSnapshot
from tests import test_run_objects as _run_objects
from tests.test_run_objects import _client

env = _run_objects.env

ORG, SID = 7, "sess-a"


@pytest.fixture
def world(env, monkeypatch, tmp_path):
    with env.factory() as db:
        engine = db.get_bind()
    for model in (AgentFact, AgentSideQuestion, AgentScopeRequest):
        model.__table__.create(engine, checkfirst=True)
    monkeypatch.setattr(settings, "AGENT_WORKSPACE_DIR", str(tmp_path / "ws"))
    deleted_threads = []
    from app.services.agent import checkpointer

    class _Saver:
        async def adelete_thread(self, thread_id):
            deleted_threads.append(thread_id)
    monkeypatch.setattr(checkpointer, "get_checkpointer", lambda: _Saver())
    from app.services.agent import confirmation_service

    monkeypatch.setattr(confirmation_service, "_STORE", confirmation_service.ConfirmationStore())
    yield SimpleNamespace(env=env, threads=deleted_threads)
    from app.services.agent.session_purge import purge_session

    for org, sid in ((ORG, SID), (8, "sess-o")):  # leave no process-wide state behind
        purge_session(org, sid, durable=False)


def _seed(org: int, sid: str, factory) -> None:
    from app.services.agent import (confirmation_service, egress_governor, egress_ledger,
                                    interception_store, llm_chain, mutation_leases, request_budget,
                                    run_control, session_workspace, specialist_control)

    run_control.queue_steer(sid, "go left")
    run_control.queue_load_brief(sid, "old brief")
    run_control.set_price_limit(sid, 3.0)
    run_control.request_compact(sid)
    run_control._stop_requested.add(sid)
    run_control._run_orgs[sid] = org
    egress_ledger.record_denial(sid, "evil.test", reason="x", source="test", organization_id=org)
    interception_store._cached(("controls", None, sid), lambda: {"turbo": True, "rules": []})
    specialist_control.register(session_id=sid, organization_id=org, specialist="idor")
    confirmation_service.get_store().create("execute_sqlmap", {}, org, sid)
    request_budget.budget_for_session(org, sid, 100).refused = 7
    with mutation_leases._registry_lock:
        mutation_leases._registry[(org, sid, "run-1")] = mutation_leases._RunLeases()
    with egress_governor._registry_lock:
        egress_governor._registry[("default", org, sid, "run-1")] = SimpleNamespace(last_used=0.0)
    llm_chain._remember(sid, {"profile_ids": [1]})
    session_workspace.write_file(org, sid, "artifacts/notes.txt", b"secret notes")
    with factory() as db:
        db.add(AgentFact(organization_id=org, session_id=sid, summary="admin panel at /x",
                           dedupe_key=f"{org}-{sid}"))
        db.add(AgentSideQuestion(organization_id=org, session_id=sid, question="q", answer="a"))
        db.add(AgentScopeRequest(organization_id=org, session_id=sid, host="extra.example.com"))
        db.commit()


def _leftovers(org: int, sid: str, factory) -> dict:
    from app.services.agent import (confirmation_service, egress_governor, egress_ledger,
                                    interception_store, llm_chain, mutation_leases, request_budget,
                                    run_control, session_workspace, specialist_control)
    from app.services.agent.tenant_guard import session_owner_org

    with factory() as db:
        rows = {m.__name__: db.query(m).filter(m.organization_id == org, m.session_id == sid).count()
                for m in (AgentFact, AgentSideQuestion, AgentScopeRequest, AgentRunSnapshot)}
        owner = session_owner_org(sid, db=db)
    import os
    return {
        "load_briefs": run_control.drain_load_briefs(sid),
        "price_limit": run_control.get_price_limit(sid),
        "compact": run_control.consume_compact(sid),
        "stop": sid in run_control._stop_requested,
        "run_org": run_control.run_organization(sid),
        "egress_ledger": egress_ledger.organization_of(sid),
        "controls_cache": ("controls", None, sid) in interception_store._cache,
        "specialists": specialist_control.list_specialists(sid),
        "confirmations": confirmation_service.get_store().list_pending(session_id=sid),
        "request_budget": request_budget.existing_budget(org, sid),
        "leases": [k for k in mutation_leases._registry if k[1] == sid],
        "governors": [k for k in egress_governor._registry if k[2] == sid],
        "llm_chain": sid in llm_chain._CACHE,
        "workspace": os.path.isdir(session_workspace.session_dir(org, sid)),
        "rows": rows,
        "owner": owner,
    }


CLEAN = {
    "load_briefs": [], "price_limit": None, "compact": False, "stop": False, "run_org": None,
    "egress_ledger": None, "controls_cache": False, "specialists": [], "confirmations": [],
    "request_budget": None, "leases": [], "governors": [], "llm_chain": False, "workspace": False,
    "rows": {"AgentFact": 0, "AgentSideQuestion": 0, "AgentScopeRequest": 0, "AgentRunSnapshot": 0},
    "owner": None,
}


def test_every_store_registers_a_purge_callback():
    from app.services.agent.session_purge import registered

    names = registered()
    for name in ("run_control", "egress_ledger", "interception_controls_cache", "specialist_registry",
                 "confirmations", "shared_browser", "mutation_leases", "request_budget",
                 "egress_governor", "llm_chain_cache", "tool_runtime"):
        assert names.get(name) is False, name
    for name in ("workspace", "evidence", "run_snapshot_file", "session_rows", "checkpoint"):
        assert names.get(name) is True, name


def test_delete_purges_everything_and_the_same_id_starts_clean(world, monkeypatch):
    factory = world.env.factory
    _seed(ORG, SID, factory)
    _seed(8, "sess-o", factory)  # another org's session must be untouched
    client = _client(world.env, monkeypatch)
    assert client.delete(f"/agent/conversations/{SID}").status_code == 200
    assert _leftovers(ORG, SID, factory) == CLEAN
    assert world.threads == [SID]
    other = _leftovers(8, "sess-o", factory)
    assert other["workspace"] and other["rows"]["AgentFact"] == 1 and other["specialists"]
    assert other["request_budget"] is not None and other["llm_chain"]


def test_batch_delete_uses_the_same_purge(world, monkeypatch):
    factory = world.env.factory
    _seed(ORG, SID, factory)
    client = _client(world.env, monkeypatch)
    out = client.post("/agent/conversations/batch-delete", json={"session_ids": [SID]}).json()
    assert out["deleted"] == [SID]
    assert _leftovers(ORG, SID, factory) == CLEAN


def _archive_row(factory, counts):
    with factory() as db:
        db.add(AgentRunArchive(organization_id=ORG, session_id=SID, storage="local", location="x",
                               sha256="0" * 64, size_bytes=1, manifest={"counts": counts},
                               status="verified", trimmed=False, created_by="t"))
        db.commit()


def test_archived_session_keeps_engine_memory_and_old_archive_keeps_workspace(world):
    from app.services.agent import session_workspace
    from app.services.agent.session_purge import apurge_session

    factory = world.env.factory
    _seed(ORG, SID, factory)
    _archive_row(factory, {"runs": 1})  # made before sec3: no workspace inside
    asyncio.run(apurge_session(ORG, SID))
    import os
    assert os.path.isdir(session_workspace.session_dir(ORG, SID))
    with factory() as db:
        assert db.query(AgentFact).filter_by(session_id=SID).count() == 1
        assert db.query(AgentSideQuestion).filter_by(session_id=SID).count() == 0
    _archive_row(factory, {"runs": 1, "workspace_files": 1})
    asyncio.run(apurge_session(ORG, SID))
    assert not os.path.isdir(session_workspace.session_dir(ORG, SID))


def test_memory_only_purge_leaves_rows_and_files(world):
    from app.services.agent import run_control, session_workspace
    from app.services.agent.session_purge import purge_session

    factory = world.env.factory
    _seed(ORG, SID, factory)
    results = purge_session(ORG, SID, durable=False)
    assert "session_rows" not in results and "workspace" not in results
    assert run_control.get_price_limit(SID) is None
    import os
    assert os.path.isdir(session_workspace.session_dir(ORG, SID))
    with factory() as db:
        assert db.query(AgentFact).filter_by(session_id=SID).count() == 1


def test_archive_trim_purges_memory_and_archive_carries_the_workspace(world, monkeypatch):
    from app.services.agent import run_control, session_workspace

    factory = world.env.factory
    session_workspace.write_file(ORG, SID, "scripts/poc.py", b"print(1)")
    run_control.set_price_limit(SID, 5.0)
    client = _client(world.env, monkeypatch)
    archive = client.post(f"/agent/sessions/{SID}/archive", json={"trim": True}).json()
    assert archive["trimmed"] is True and archive["counts"]["workspace_files"] == 1
    assert run_control.get_price_limit(SID) is None
    # Delete the conversation (workspace goes: the archive carries it), then restore.
    assert client.delete(f"/agent/conversations/{SID}").status_code == 200
    import os
    assert not os.path.isdir(session_workspace.session_dir(ORG, SID))
    assert client.post(f"/agent/archives/{archive['id']}/restore").json()["restored"]["workspace_files"] == 1
    assert session_workspace.read_text(ORG, SID, "scripts/poc.py")["text"] == "print(1)"
    with factory() as db:
        assert db.query(AgentRunArchive).count() == 1
