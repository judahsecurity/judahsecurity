"""f7: bounded, audited workspace writes (operator API and agent tool)."""

import hashlib
import os
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, require_analyst, require_viewer
from app.api.routes import agent_workspace
from app.core.config import settings
from app.models.agent_conversation import AgentConversation
from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.user import User  # noqa: F401 - FK metadata
from app.services.agent import session_workspace as ws


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_WORKSPACE_DIR", str(tmp_path / "ws"))
    monkeypatch.setattr(settings, "AGENT_WORKSPACE_WRITE_MAX_BYTES", 64)
    return tmp_path / "ws"


@pytest.fixture
def env(root, monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (Organization, User, AgentConversation):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    audits = []
    monkeypatch.setattr(agent_workspace, "audit", lambda action, **k: audits.append((action, k)))
    user = SimpleNamespace(id=1, email="a@example.test", organization_id=7, is_superuser=False)

    def session_org(db, current_user, session_id):
        conv = db.query(AgentConversation).filter(AgentConversation.session_id == session_id).first()
        if conv is None or conv.organization_id != current_user.organization_id:
            raise HTTPException(status_code=404, detail="Conversation not found")
        return current_user.organization_id

    import app.api.routes.agent as agent_routes
    monkeypatch.setattr(agent_routes, "_require_session_org", session_org)
    app = FastAPI()
    app.include_router(agent_workspace.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_analyst] = lambda: user
    app.dependency_overrides[require_viewer] = lambda: user
    with factory() as db:
        db.add(AgentConversation(session_id="s7", user_id=1, organization_id=7, messages=[]))
        db.add(AgentConversation(session_id="s8", user_id=2, organization_id=8, messages=[]))
        db.commit()
    return SimpleNamespace(client=TestClient(app), app=app, audits=audits)


def _put(env, path, content="hello", **extra):
    return env.client.put("/agent/sessions/s7/workspace/file",
                          json={"path": path, "content": content, **extra})


def test_operator_writes_uploads_and_artifacts_and_is_audited(env):
    resp = _put(env, "notes.md", "# plan")
    assert resp.status_code == 200, resp.text
    assert resp.json()["created"] is True and resp.json()["preview"] == "markdown"
    resp = _put(env, "artifacts/poc/run.py", "print(1)")
    assert resp.status_code == 200 and resp.json()["path"] == "artifacts/poc/run.py"
    assert ws.read_text(7, "s7", "artifacts/poc/run.py")["text"] == "print(1)"
    again = _put(env, "artifacts/poc/run.py", "print(2)")
    assert again.json()["created"] is False
    actions = [a for a, _ in env.audits]
    assert actions == ["agent.workspace.write"] * 3
    detail = env.audits[-1][1]["detail"]
    assert detail["path"] == "artifacts/poc/run.py" and detail["actor"] == "operator"
    assert detail["sha256"] == hashlib.sha256(b"print(2)").hexdigest()


@pytest.mark.parametrize("path", [
    "../escape.txt", "artifacts/../../escape.txt", "/etc/passwd", "sandbox/abcdefgh/x.txt",
    "scripts/x.py", "artifacts/.hidden", "uploads", "artifacts\\x",
])
def test_paths_outside_the_writable_sections_are_refused(env, path):
    resp = _put(env, path)
    assert resp.status_code in (400, 422), resp.text
    assert not os.path.exists(os.path.join(ws.session_dir(7, "s7"), "..", "escape.txt"))


def test_size_cap_overwrite_and_stale_writes(env):
    assert _put(env, "artifacts/big.txt", "x" * 65).status_code == 413
    assert _put(env, "artifacts/a.txt", "one").status_code == 200
    assert _put(env, "artifacts/a.txt", "two", overwrite=False).status_code == 409
    stale = hashlib.sha256(b"not it").hexdigest()
    assert _put(env, "artifacts/a.txt", "two", expected_sha256=stale).status_code == 409
    fresh = hashlib.sha256(b"one").hexdigest()
    assert _put(env, "artifacts/a.txt", "two", expected_sha256=fresh).status_code == 200
    assert ws.read_text(7, "s7", "artifacts/a.txt")["text"] == "two"
    refused = [k for a, k in env.audits if k.get("outcome") == "refused"]
    assert len(refused) == 2


def test_other_org_session_is_404(env):
    resp = env.client.put("/agent/sessions/s8/workspace/file", json={"path": "a.txt", "content": "x"})
    assert resp.status_code == 404
    assert not os.path.exists(os.path.join(str(settings.AGENT_WORKSPACE_DIR), "8"))


def test_symlink_and_hard_link_escapes_are_refused(env, tmp_path):
    assert _put(env, "artifacts/a.txt", "a").status_code == 200
    base = ws.session_dir(7, "s7")
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("top secret")
    # A symlinked file, a symlinked directory component, and a hard link.
    os.symlink(secret, os.path.join(base, "artifacts", "link.txt"))
    os.symlink(outside, os.path.join(base, "artifacts", "dir"))
    os.link(secret, os.path.join(base, "artifacts", "hard.txt"))
    for path in ("artifacts/link.txt", "artifacts/dir/secret.txt", "artifacts/dir/new.txt",
                 "artifacts/hard.txt"):
        assert _put(env, path, "pwned").status_code == 400, path
    assert secret.read_text() == "top secret"
    assert not (outside / "new.txt").exists()


def test_parent_swapped_for_a_symlink_after_the_check_is_refused(root, tmp_path, monkeypatch):
    ws.write_file(7, "s7", "artifacts/sub/a.txt", b"a")
    base = ws.session_dir(7, "s7")
    outside = tmp_path / "outside2"
    outside.mkdir()
    real_resolve = ws._resolve
    calls = {"n": 0}

    def racing_resolve(b, rel):
        out = real_resolve(b, rel)
        calls["n"] += 1
        if calls["n"] == 1:  # swap the parent right after the first check
            sub = os.path.join(base, "artifacts", "sub")
            os.rename(sub, sub + ".old")
            os.symlink(outside, sub)
        return out

    monkeypatch.setattr(ws, "_resolve", racing_resolve)
    with pytest.raises(ws.WorkspaceError):
        ws.write_file(7, "s7", "artifacts/sub/b.txt", b"x")
    assert not (outside / "b.txt").exists()


@pytest.mark.asyncio
async def test_agent_write_stays_in_artifacts_and_is_audited(root, monkeypatch):
    from app.services import platform_audit
    from app.services.agent import tools as tools_module

    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    monkeypatch.setattr(tools_module, "get_tenant_context", lambda: (1, 7))
    token = tools_module.current_session_id.set("s7")
    try:
        manager = SimpleNamespace()
        out = await tools_module.ASMToolsManager.workspace_write_file(manager, "note.txt", "hi")
        assert '"path": "artifacts/note.txt"' in out
        out = await tools_module.ASMToolsManager.workspace_write_file(manager, "x.txt", "y" * 65)
        assert '"success": false' in out and "exceeds" in out
    finally:
        tools_module.current_session_id.reset(token)
    assert [a for a, _ in audits] == ["agent.workspace.write"]
    assert audits[0][1]["actor"] == "agent" and audits[0][1]["detail"]["path"] == "artifacts/note.txt"
    with pytest.raises(ws.WorkspaceError):
        ws.write_text(7, "s7", "notes.md", "x", writer="agent")
