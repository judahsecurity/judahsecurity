"""Storage for application source uploaded with a pipeline scan.

A CI job uploads its checkout as a gzip tarball. It is untrusted: a crafted
archive could try to write outside its directory, plant symlinks to host
files, or exhaust the disk. Extraction therefore:

* accepts regular files and directories only (no symlinks, hard links,
  devices, or FIFOs);
* rejects absolute paths and any ``..`` component;
* skips dependency and build directories;
* caps the compressed size, file count, per-file size, and total size;
* writes files itself (never ``extractall``) and makes them read-only.

Source is deleted when the scan ends and swept after ``RETENTION_HOURS``.
"""

from __future__ import annotations

import io
import os
import shutil
import stat
import tarfile
import time
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from app.services.agent.source_routes import SKIP_DIRS

MAX_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_TOTAL_BYTES = 300 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_MEMBERS = 50_000
RETENTION_HOURS = 24


class SourceArchiveError(ValueError):
    pass


def sources_root() -> Path:
    explicit = os.environ.get("AEGIS_SOURCE_DIR")
    if explicit:
        return Path(explicit)
    evidence = os.environ.get("AEGIS_EVIDENCE_DIR") or "/app/data/evidence"
    return Path(evidence) / "sources"


def source_dir(organization_id: int, job_id: str) -> Path:
    safe_job = "".join(ch for ch in str(job_id) if ch.isalnum() or ch in "-_")[:64]
    if not safe_job:
        raise SourceArchiveError("invalid job id")
    return sources_root() / str(int(organization_id)) / safe_job


def read_limited(stream: BinaryIO, limit: int = MAX_UPLOAD_BYTES) -> bytes:
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise SourceArchiveError(f"archive is larger than {limit // (1024 * 1024)} MiB")
    return data


def _safe_member_path(name: str) -> PurePosixPath | None:
    """Relative path for a member, None to skip it; raises on hostile paths."""
    if "\\" in name or "\x00" in name:
        raise SourceArchiveError(f"invalid path in archive: {name[:120]!r}")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise SourceArchiveError(f"path escapes the archive: {name[:120]!r}")
    parts = [p for p in path.parts if p not in ("", ".")]
    if not parts:
        return None
    if any(p in SKIP_DIRS for p in parts[:-1]) or parts[-1] in SKIP_DIRS:
        return None
    return PurePosixPath(*parts)


def extract_archive(data: bytes, dest: Path) -> dict:
    """Extract a .tar.gz into ``dest`` (which must not exist). Returns stats."""
    dest = Path(dest)
    if dest.exists():
        raise SourceArchiveError("source was already uploaded for this scan")
    staging = dest.with_name(dest.name + ".partial")
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, mode=0o700)
    files = skipped = total = 0
    try:
        try:
            archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise SourceArchiveError(f"not a gzip tar archive: {exc}") from None
        with archive:
            for count, member in enumerate(archive, start=1):
                if count > MAX_MEMBERS:
                    raise SourceArchiveError(f"archive has more than {MAX_MEMBERS} entries")
                rel = _safe_member_path(member.name)
                if rel is None:
                    continue
                if member.isdir():
                    continue
                if not member.isreg():
                    # Symlinks, hard links, devices: never materialized.
                    skipped += 1
                    continue
                if member.size > MAX_FILE_BYTES:
                    skipped += 1
                    continue
                total += member.size
                if total > MAX_TOTAL_BYTES:
                    raise SourceArchiveError("archive expands to more than the allowed size")
                target = staging.joinpath(*rel.parts)
                # Parents are created by us, so no component can be a symlink.
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    skipped += 1
                    continue
                with source, open(target, "xb") as out:
                    shutil.copyfileobj(source, out, length=1024 * 1024)
                os.chmod(target, stat.S_IRUSR | stat.S_IRGRP)
                files += 1
        if files == 0:
            raise SourceArchiveError("archive contains no source files")
        staging.rename(dest)
    except OSError as exc:
        # Duplicate names, or a file where a directory is expected.
        remove_tree(staging)
        raise SourceArchiveError(f"archive could not be extracted: {exc.strerror or exc}") from None
    except BaseException:
        remove_tree(staging)
        raise
    return {"files": files, "skipped": skipped, "bytes": total}


def remove_tree(path: Path) -> None:
    """Delete a source tree; files were made read-only, so restore write first."""
    path = Path(path)
    if not path.exists():
        return
    for dirpath, _dirnames, filenames in os.walk(path):
        os.chmod(dirpath, stat.S_IRWXU)
        for name in filenames:
            try:
                os.chmod(os.path.join(dirpath, name), stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


def delete_source(organization_id: int, job_id: str) -> None:
    try:
        remove_tree(source_dir(organization_id, job_id))
    except SourceArchiveError:
        pass


def sweep_expired(*, now: float | None = None, retention_hours: float = RETENTION_HOURS) -> int:
    """Remove source trees older than the retention window. Returns count."""
    root = sources_root()
    if not root.is_dir():
        return 0
    cutoff = (now or time.time()) - retention_hours * 3600
    removed = 0
    for org_dir in root.iterdir():
        if not org_dir.is_dir() or org_dir.is_symlink():
            continue
        for job_dir in org_dir.iterdir():
            try:
                if job_dir.is_symlink():
                    job_dir.unlink()
                    continue
                if job_dir.stat().st_mtime < cutoff:
                    remove_tree(job_dir)
                    removed += 1
            except OSError:
                continue
    return removed
