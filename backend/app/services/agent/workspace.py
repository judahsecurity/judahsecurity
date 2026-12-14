"""Per-session file workspace (operator uploads the agent may analyze).

Layout: ``AGENT_WORKSPACE_DIR/<org_id>/<session_id>/<file>``. Operator
uploads sit at the top of the session directory; the P8 workspace browser
(``session_workspace.py``) adds the agent-written sections ``sandbox/``,
``scripts/`` and ``artifacts/`` under the same directory. Tools receive a
path relative to the session directory; :func:`resolve` refuses absolute
paths, ``..`` components, symlinks and anything whose real path leaves the
session directory, so a model-supplied path cannot reach another session's or
tenant's files.
"""

from __future__ import annotations

import os
import re
from datetime import datetime
from pathlib import Path
from typing import Dict, List

_SAFE_SESSION = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
MAX_FILES = 200
# Subdirectories owned by session_workspace.py; an upload may not take their names.
RESERVED_NAMES = frozenset({"sandbox", "scripts", "artifacts", "uploads"})


class WorkspaceError(ValueError):
    pass


def root() -> Path:
    from app.core.config import settings

    return Path(getattr(settings, "AGENT_WORKSPACE_DIR", "/tmp/prowl-workspace") or "/tmp/prowl-workspace")


def session_dir(organization_id: int, session_id: str, *, create: bool = False) -> Path:
    if not isinstance(organization_id, int) or organization_id <= 0:
        raise WorkspaceError("missing organization")
    if not session_id or not _SAFE_SESSION.match(session_id) or session_id in (".", ".."):
        raise WorkspaceError("invalid session id")
    path = root() / str(organization_id) / session_id
    if create:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def safe_filename(name: str) -> str:
    base = os.path.basename(str(name or "").replace("\\", "/"))
    clean = _SAFE_NAME.sub("_", base).strip("._")[:120]
    if not clean:
        raise WorkspaceError("invalid file name")
    return clean


def resolve(organization_id: int, session_id: str, rel_path: str) -> Path:
    """Existing regular file inside the session workspace, or WorkspaceError."""
    text = str(rel_path or "").strip()
    if not text:
        raise WorkspaceError("path is required")
    if text.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", text):
        raise WorkspaceError("path must be relative to the session workspace")
    parts = Path(text.replace("\\", "/")).parts
    if any(p in ("..", "") for p in parts):
        raise WorkspaceError("path must not contain '..'")
    base = session_dir(organization_id, session_id)
    candidate = base.joinpath(*parts)
    if candidate.is_symlink():
        raise WorkspaceError("symlinks are not allowed")
    try:
        real = candidate.resolve(strict=True)
        real_base = base.resolve(strict=True)
    except (FileNotFoundError, RuntimeError):
        raise WorkspaceError(f"no such file in the session workspace: {text}") from None
    if real_base != real and real_base not in real.parents:
        raise WorkspaceError("path leaves the session workspace")
    if not real.is_file():
        raise WorkspaceError("not a regular file")
    if real.lstat().st_nlink > 1:
        raise WorkspaceError("hard-linked files are refused")
    return real


def save(organization_id: int, session_id: str, filename: str, content: bytes) -> Dict:
    from app.core.config import settings

    limit = int(getattr(settings, "AGENT_WORKSPACE_MAX_FILE_BYTES", 104857600) or 104857600)
    if len(content) > limit:
        raise WorkspaceError("file is larger than the workspace limit")
    base = session_dir(organization_id, session_id, create=True)
    if len(list(base.iterdir())) >= MAX_FILES:
        raise WorkspaceError("the session workspace is full")
    name = safe_filename(filename)
    if name.lower() in RESERVED_NAMES:
        raise WorkspaceError("this file name is reserved; rename the file")
    target = base / name
    if target.exists() and not target.is_file():
        raise WorkspaceError("this file name is reserved; rename the file")
    _check_session_quota(base, len(content), target)
    if target.is_symlink():
        raise WorkspaceError("symlinks are not allowed")
    if target.is_file() and target.lstat().st_nlink > 1:
        raise WorkspaceError("hard-linked files are refused")
    tmp = base / f".{name}.part"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(content)
    os.replace(tmp, target)
    return describe(target)


def _check_session_quota(base: Path, incoming: int, target: Path) -> None:
    from app.core.config import settings

    limit = int(getattr(settings, "AGENT_WORKSPACE_MAX_SESSION_BYTES", 0) or 0)
    if limit <= 0:
        return
    used = 0
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        for fname in filenames:
            try:
                used += os.lstat(os.path.join(dirpath, fname)).st_size
            except OSError:
                continue
    existing = target.stat().st_size if target.is_file() and not target.is_symlink() else 0
    if used - existing + incoming > limit:
        raise WorkspaceError("the session workspace is full")


def describe(path: Path) -> Dict:
    stat = path.stat()
    return {"name": path.name, "size": stat.st_size,
            "modified_at": datetime.utcfromtimestamp(stat.st_mtime).isoformat() + "Z"}


def list_files(organization_id: int, session_id: str) -> List[Dict]:
    base = session_dir(organization_id, session_id)
    if not base.is_dir():
        return []
    return [describe(p) for p in sorted(base.iterdir())
            if p.is_file() and not p.is_symlink() and not p.name.startswith(".")
            and p.lstat().st_nlink <= 1]


def delete(organization_id: int, session_id: str, name: str) -> bool:
    path = resolve(organization_id, session_id, safe_filename(name))
    path.unlink()
    return True
