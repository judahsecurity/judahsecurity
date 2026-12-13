"""Run archive package format: build and verify (standard library only).

No database or application imports, so ``scripts/verify_run_archive.py`` can
check a package on any machine.

A package is a gzip-compressed tar file holding regular files only:

* ``manifest.json``: ``{"format": "prowl-run-archive", "version": 1,
  "session_id", "organization_id", "created_at", "files": [{"path", "sha256",
  "size"}], ...}``
* every file the manifest lists, under ``data/``.

Verification fails on: a missing or extra member, a size or SHA-256 mismatch,
a link, device or directory member, an absolute or ``..`` path, a duplicate
name, an oversized member, or (when given) a package or manifest digest that
differs from the recorded one.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Tuple

FORMAT = "prowl-run-archive"
VERSION = 1
MANIFEST = "manifest.json"
DATA_PREFIX = "data/"
MAX_MEMBER_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 20_000


class ArchiveError(Exception):
    """The package is malformed or does not match its manifest."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_name(name: str) -> bool:
    if not name or "\\" in name or "\x00" in name:
        return False
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts and str(path) == name


def build_package(files: Iterable[Tuple[str, bytes]], meta: Dict[str, Any]) -> Tuple[bytes, Dict[str, Any]]:
    """Return (package bytes, manifest). ``files`` paths are relative to ``data/``."""
    entries: List[Dict[str, Any]] = []
    blobs: List[Tuple[str, bytes]] = []
    seen = set()
    for rel, data in files:
        name = DATA_PREFIX + rel
        if not _safe_name(name) or name in seen:
            raise ArchiveError(f"unsafe or duplicate file name: {rel!r}")
        seen.add(name)
        entries.append({"path": name, "sha256": sha256_bytes(data), "size": len(data)})
        blobs.append((name, data))
    manifest = {"format": FORMAT, "version": VERSION, **meta,
                "files": sorted(entries, key=lambda e: e["path"])}
    manifest_bytes = json.dumps(manifest, sort_keys=True, indent=1).encode()
    raw = io.BytesIO()
    # mtime=0 and fixed member metadata: the same content gives the same bytes.
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name, data in [(MANIFEST, manifest_bytes)] + sorted(blobs):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o600
                info.mtime = 0
                tar.addfile(info, io.BytesIO(data))
    return raw.getvalue(), manifest


def read_package(path: str) -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    """Read and fully verify a package; returns (manifest, {path: bytes})."""
    members: Dict[str, bytes] = {}
    try:
        with tarfile.open(path, mode="r:gz") as tar:
            count = 0
            for info in tar:
                count += 1
                if count > MAX_MEMBERS:
                    raise ArchiveError("too many members")
                if not info.isreg():
                    raise ArchiveError(f"member {info.name!r} is not a regular file")
                if not _safe_name(info.name):
                    raise ArchiveError(f"unsafe member path {info.name!r}")
                if info.name in members:
                    raise ArchiveError(f"duplicate member {info.name!r}")
                if info.size > MAX_MEMBER_BYTES:
                    raise ArchiveError(f"member {info.name!r} is too large")
                stream = tar.extractfile(info)
                members[info.name] = stream.read() if stream is not None else b""
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ArchiveError(f"not a readable package: {exc}") from None
    raw_manifest = members.pop(MANIFEST, None)
    if raw_manifest is None:
        raise ArchiveError("manifest.json is missing")
    try:
        manifest = json.loads(raw_manifest)
    except ValueError:
        raise ArchiveError("manifest.json is not JSON") from None
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        raise ArchiveError("not a Prowl run archive")
    if manifest.get("version") != VERSION:
        raise ArchiveError(f"unsupported archive version {manifest.get('version')!r}")
    listed = manifest.get("files")
    if not isinstance(listed, list):
        raise ArchiveError("manifest has no file list")
    names = set()
    for entry in listed:
        if not isinstance(entry, dict):
            raise ArchiveError("bad manifest entry")
        name = entry.get("path")
        if name in names:
            raise ArchiveError(f"manifest lists {name!r} twice")
        names.add(name)
        data = members.get(name)
        if data is None:
            raise ArchiveError(f"missing file {name!r}")
        if len(data) != entry.get("size") or sha256_bytes(data) != entry.get("sha256"):
            raise ArchiveError(f"file {name!r} does not match its manifest digest")
    extra = sorted(set(members) - names)
    if extra:
        raise ArchiveError("files not in the manifest: " + ", ".join(extra[:5]))
    manifest["_manifest_sha256"] = sha256_bytes(raw_manifest)
    return manifest, members


def verify_package(path: str, *, expect_sha256: Optional[str] = None,
                   expect_manifest_sha256: Optional[str] = None) -> Dict[str, Any]:
    """Verify a package file. Returns a summary; raises ArchiveError on any problem."""
    package_sha = sha256_file(path)
    if expect_sha256 and package_sha != expect_sha256.lower():
        raise ArchiveError("package SHA-256 differs from the recorded value")
    manifest, members = read_package(path)
    if expect_manifest_sha256 and manifest["_manifest_sha256"] != expect_manifest_sha256.lower():
        raise ArchiveError("manifest SHA-256 differs from the recorded value")
    return {
        "ok": True,
        "sha256": package_sha,
        "manifest_sha256": manifest["_manifest_sha256"],
        "session_id": manifest.get("session_id"),
        "organization_id": manifest.get("organization_id"),
        "created_at": manifest.get("created_at"),
        "files": len(members),
        "bytes": sum(len(v) for v in members.values()),
    }
