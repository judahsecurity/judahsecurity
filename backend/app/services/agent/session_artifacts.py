"""Operator-uploaded files for one agent session: HAR, APK, native binaries, gRPC descriptors.

An analyst uploads an artifact for a conversation (``POST /agent/sessions/
{session_id}/artifacts``); the agent refers to it by ``artifact_id`` only, never
by path. Files are stored under one directory per (organization, session):

* ``AGENT_ARTIFACT_DIR`` if set, else ``$AEGIS_EVIDENCE_DIR/agent_artifacts``,
  else a private directory under the system temp dir;
* ``<id>.bin`` holds the bytes (mode 0600), ``<id>.json`` the metadata
  (kind, original file name, size, sha256, time).

Nothing here parses or executes the file. Parsers (har_traffic,
android_surface, ghidra_headless, grpc_assessment for ``proto``: a .proto
file, a ZIP of .proto files or a compiled FileDescriptorSet) read it as
untrusted data.

Modelled on ARTEX's workspace-relative artifact handling for its
android/ghidra/bbot ingest tools (independent implementation).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional

KINDS = ("har", "apk", "binary", "proto", "scan", "source")
MAX_BYTES = {"har": 64 * 1024 * 1024, "apk": 300 * 1024 * 1024, "binary": 300 * 1024 * 1024,
             "proto": 16 * 1024 * 1024, "scan": 64 * 1024 * 1024,
             # A ZIP of source code or cloud settings, or one such file: for David.
             "source": 300 * 1024 * 1024}
# Scanner output (nmap XML, nuclei/httpx JSON lines, ffuf JSON): scan_ingest.py.
SCAN_SUFFIXES = (".xml", ".jsonl", ".ndjson", ".nmap")
PROTO_SUFFIXES = (".proto", ".pb", ".protoset", ".desc", ".binpb")
MAX_ARTIFACTS_PER_SESSION = 50
_ID = re.compile(r"[0-9a-f]{32}\Z")
_SESSION = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")


class ArtifactError(ValueError):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _root() -> Path:
    explicit = (os.environ.get("AGENT_ARTIFACT_DIR") or "").strip()
    if explicit:
        return Path(explicit)
    evidence = (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()
    if evidence:
        return Path(evidence) / "agent_artifacts"
    return Path(tempfile.gettempdir()) / f"judah_agent_artifacts_{os.getuid() if hasattr(os, 'getuid') else 0}"


def _session_dir(organization_id: Any, session_id: Any, *, create: bool = False) -> Path:
    session = str(session_id or "")
    if not _SESSION.fullmatch(session):
        raise ArtifactError(422, "invalid or missing session id")
    name = hashlib.sha256(f"{organization_id}:{session}".encode()).hexdigest()[:32]
    directory = _root() / name
    if create:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if directory.is_symlink():
        raise ArtifactError(500, "artifact storage path is invalid")
    return directory


def guess_kind(filename: str, head: bytes) -> str:
    name = str(filename or "").lower()
    if name.endswith(PROTO_SUFFIXES):
        return "proto"
    if name.endswith(SCAN_SUFFIXES) or any(tool in name for tool in ("nmap", "nuclei", "ffuf", "httpx")) \
            or head.lstrip()[:5] == b"<?xml":
        return "scan"
    if name.endswith(".har") or head.lstrip()[:1] == b"{":
        return "har"
    if name.endswith((".apk", ".aab")):
        return "apk"
    return "binary"


def save(organization_id: Any, session_id: Any, stream: BinaryIO, *, filename: str = "",
         kind: str = "") -> Dict[str, Any]:
    """Copy ``stream`` into session storage (bounded). Returns the metadata."""
    directory = _session_dir(organization_id, session_id, create=True)
    if len(list(directory.glob("*.json"))) >= MAX_ARTIFACTS_PER_SESSION:
        raise ArtifactError(429, "too many artifacts for this session; delete some first")
    artifact_id = uuid.uuid4().hex
    temporary = directory / f".{artifact_id}.tmp"
    digest = hashlib.sha256()
    size = 0
    head = b""
    limit = max(MAX_BYTES.values())
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                if not head:
                    head = chunk[:64]
                size += len(chunk)
                if size > limit:
                    raise ArtifactError(413, "artifact too large")
                digest.update(chunk)
                out.write(chunk)
        kind = (kind or guess_kind(filename, head)).lower()
        if kind not in KINDS:
            raise ArtifactError(422, f"kind must be one of {', '.join(KINDS)}")
        if size == 0:
            raise ArtifactError(422, "empty artifact")
        if size > MAX_BYTES[kind]:
            raise ArtifactError(413, f"{kind} artifact larger than {MAX_BYTES[kind]} bytes")
        if kind == "apk" and head[:4] != b"PK\x03\x04":
            raise ArtifactError(422, "an APK must be a ZIP archive")
        os.replace(temporary, directory / f"{artifact_id}.bin")
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    meta = {
        "artifact_id": artifact_id, "kind": kind,
        "filename": re.sub(r"[^A-Za-z0-9._ -]", "_", Path(str(filename or "")).name)[:120],
        "size": size, "sha256": digest.hexdigest(), "uploaded_at": time.time(),
    }
    (directory / f"{artifact_id}.json").write_text(json.dumps(meta), encoding="utf-8")
    os.chmod(directory / f"{artifact_id}.json", 0o600)
    return meta


def save_bytes(organization_id: Any, session_id: Any, data: bytes, *, filename: str,
               kind: str) -> Dict[str, Any]:
    import io

    return save(organization_id, session_id, io.BytesIO(data), filename=filename, kind=kind)


def list_artifacts(organization_id: Any, session_id: Any) -> List[Dict[str, Any]]:
    try:
        directory = _session_dir(organization_id, session_id)
    except ArtifactError:
        return []
    if not directory.is_dir():
        return []
    rows = []
    for path in sorted(directory.glob("*.json")):
        try:
            rows.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return sorted(rows, key=lambda row: row.get("uploaded_at") or 0)


def resolve(organization_id: Any, session_id: Any, artifact_id: str,
            kind: Optional[str] = None) -> tuple[Path, Dict[str, Any]]:
    """(path to bytes, metadata) for one artifact of this session."""
    artifact_id = str(artifact_id or "").strip().lower()
    if not _ID.fullmatch(artifact_id):
        raise ArtifactError(422, "artifact_id must be the 32-hex id returned by the upload")
    directory = _session_dir(organization_id, session_id)
    data, meta_path = directory / f"{artifact_id}.bin", directory / f"{artifact_id}.json"
    if not data.is_file() or data.is_symlink() or not meta_path.is_file():
        raise ArtifactError(404, "unknown artifact for this session (upload it first)")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if kind and meta.get("kind") != kind:
        raise ArtifactError(422, f"artifact {artifact_id} is a {meta.get('kind')}, not a {kind}")
    return data, meta


def delete(organization_id: Any, session_id: Any, artifact_id: str) -> bool:
    path, _meta = resolve(organization_id, session_id, artifact_id)
    path.unlink(missing_ok=True)
    path.with_suffix(".json").unlink(missing_ok=True)
    return True


def current_owner() -> tuple[Any, Any]:
    """(organization_id, session_id) of the running agent call."""
    from app.services.agent.tools import current_organization_id, current_session_id

    return current_organization_id.get(), current_session_id.get()


__all__ = ["ArtifactError", "KINDS", "current_owner", "delete", "list_artifacts", "resolve",
           "save", "save_bytes"]
