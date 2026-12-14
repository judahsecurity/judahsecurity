"""d4 (P28): a hard-linked file in a workspace is never read, served,
overwritten or deleted (it could point at a file outside the workspace)."""

import os

import pytest

from app.core.config import settings
from app.services.agent import session_workspace as ws
from app.services.agent import workspace as legacy


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_WORKSPACE_DIR", str(tmp_path / "ws"))
    return tmp_path


def _hard_link(outside, inside):
    outside.write_text("outside secret")
    os.link(outside, inside)


def test_session_workspace_refuses_hard_links(root):
    ws.write_file(7, "s1", "artifacts/ok.txt", b"ok")
    base = ws.session_dir(7, "s1")
    _hard_link(root / "secret.txt", os.path.join(base, "artifacts", "link.txt"))
    listed = [f["path"] for f in ws.list_files(7, "s1")["files"]]
    assert listed == ["artifacts/ok.txt"]
    with pytest.raises(ws.WorkspaceError, match="hard-linked"):
        ws.read_file(7, "s1", "artifacts/link.txt")
    with pytest.raises(ws.WorkspaceError, match="hard-linked"):
        ws.write_file(7, "s1", "artifacts/link.txt", b"overwrite")
    with pytest.raises(ws.WorkspaceError, match="hard-linked"):
        ws.delete_file(7, "s1", "artifacts/link.txt")
    _hard_link(root / "secret2.txt", os.path.join(base, "upload.txt"))
    with pytest.raises(ws.WorkspaceError, match="hard-linked"):
        ws.attachment_manifest(7, "s1", ["upload.txt"])
    assert (root / "secret.txt").read_text() == "outside secret"
    # ordinary files still work, overwrite included
    ws.write_file(7, "s1", "artifacts/ok.txt", b"new")
    assert ws.read_file(7, "s1", "artifacts/ok.txt")["data"] == b"new"
    assert ws.delete_file(7, "s1", "artifacts/ok.txt")


def test_upload_workspace_refuses_hard_links(root):
    legacy.save(7, "s1", "ok.txt", b"ok")
    base = legacy.session_dir(7, "s1")
    _hard_link(root / "secret.txt", base / "link.txt")
    assert [f["name"] for f in legacy.list_files(7, "s1")] == ["ok.txt"]
    with pytest.raises(legacy.WorkspaceError, match="hard-linked"):
        legacy.resolve(7, "s1", "link.txt")
    with pytest.raises(legacy.WorkspaceError, match="hard-linked"):
        legacy.save(7, "s1", "link.txt", b"overwrite")
    with pytest.raises(legacy.WorkspaceError, match="hard-linked"):
        legacy.delete(7, "s1", "link.txt")
    assert (root / "secret.txt").read_text() == "outside secret"
