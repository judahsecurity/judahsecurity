"""Run archives (P38/T45): package a finished run, store it, verify, trim, restore.

A package (``run_archive_package``) holds:

* ``data/conversation.json``  transcript and run summary fields;
* ``data/ledger.json``        run ledger rows, action receipts, hypothesis coverage;
* ``data/brain_snapshot.json`` the redacted run snapshot (brain, capability map);
* ``data/findings.json``      references to findings created or retested by the run;
* ``data/goals.json``, ``data/relations.json``, ``data/constraints.json``;
* ``data/evidence/<id>.json`` persisted evidence records (``AEGIS_EVIDENCE_DIR``);
* ``data/traffic.har``        the redacted HAR export of the run's traffic (P2).

The manifest lists every file with its SHA-256. The package digest and the
manifest digest are kept in ``agent_run_archives``; restore re-checks both.
Storage is a local directory (``AGENT_RUN_ARCHIVE_DIR``, default
``~/.aegis/archives``) or S3 (``AGENT_RUN_ARCHIVE_STORAGE=s3``, boto3).

Only after the stored copy has been read back and verified may the live
conversation's bulky JSON (messages, engagement replay) be trimmed.

Signing (``AGENT_RUN_ARCHIVE_SIGNING``, on): ``manifest.sig.json`` holds an
HMAC-SHA256 of the manifest (key derived from ``SECRET_KEY`` with HKDF) and,
when ``cryptography`` is installed, an Ed25519 signature whose key is derived
the same way. The public key is served by ``GET /agent/archives/signing-key``
(admin) so ``scripts/verify_run_archive.py --public-key`` can check a package
offline. Scheduled archiving lives in ``run_archive_schedule``.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import tempfile
import threading
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.services.agent.run_archive_package import (
    ArchiveError, build_package, derive_ed25519_seed, derive_hmac_key, hmac_manifest, key_id,
    read_package, sha256_bytes, verify_package,
)

logger = logging.getLogger(__name__)

TRIM_KEEP_MESSAGES = 2
BATCH_LIMIT = 50


class ArchiveConflict(Exception):
    """The run cannot be archived now (running, missing)."""


# ---------------------------------------------------------------------------
# Signing keys (derived from SECRET_KEY; nothing is stored)
# ---------------------------------------------------------------------------

_keys_lock = threading.Lock()
_keys_cache: Dict[str, Any] = {}


def signing_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_RUN_ARCHIVE_SIGNING", True))


def signing_keys(secret: Optional[str] = None) -> Dict[str, Any]:
    """{"hmac_key", "hmac_key_id", "ed25519_private" (or None), "ed25519_public", "ed25519_key_id"}.

    Keys of the current SECRET_KEY, or of ``secret`` (key history)."""
    if secret is None:
        from app.core.key_ring import current_secret

        secret = current_secret()
    secret = str(secret or "")
    fingerprint = sha256_bytes(b"archive-keys:" + secret.encode())
    with _keys_lock:
        cached = _keys_cache.get(fingerprint)
        if cached is not None:
            return cached
        hmac_key = derive_hmac_key(secret)
        keys: Dict[str, Any] = {"hmac_key": hmac_key, "hmac_key_id": key_id(hmac_key),
                                "ed25519_private": None, "ed25519_public": None,
                                "ed25519_key_id": None}
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

            private = Ed25519PrivateKey.from_private_bytes(derive_ed25519_seed(secret))
            public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            keys.update(ed25519_private=private, ed25519_public=public, ed25519_key_id=key_id(public))
        except ImportError:  # pragma: no cover - cryptography is a platform dependency
            logger.info("cryptography not installed: archives get an HMAC signature only")
        if len(_keys_cache) > 16:
            _keys_cache.clear()
        _keys_cache[fingerprint] = keys
        return keys


def key_history() -> List[Dict[str, Any]]:
    """Keys of SECRET_KEY and of every SECRET_KEY_PREVIOUS key, current first.

    Used to verify archives signed before a rotation; nothing secret is
    returned by :func:`public_key_history`."""
    from app.core.key_ring import secret_keys

    return [signing_keys(secret) for secret in secret_keys()]


def _public_entry(keys: Dict[str, Any], *, current: bool) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"current": current, "hmac_key_id": keys["hmac_key_id"],
                             "ed25519": None}
    if keys["ed25519_public"] is not None:
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat, load_der_public_key,
        )

        der = bytes.fromhex("302a300506032b6570032100") + keys["ed25519_public"]
        pem = load_der_public_key(der).public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        entry["ed25519"] = {"key_id": keys["ed25519_key_id"],
                            "public_key_b64": base64.b64encode(keys["ed25519_public"]).decode(),
                            "public_key_pem": pem}
    return entry


def public_key_history() -> List[Dict[str, Any]]:
    """Public half of :func:`key_history` (what an offline verifier keeps)."""
    return [_public_entry(keys, current=index == 0) for index, keys in enumerate(key_history())]


def signer(manifest_bytes: bytes) -> Dict[str, Any]:
    keys = signing_keys()
    out: Dict[str, Any] = {"hmac": {"alg": "HMAC-SHA256", "kdf": "HKDF-SHA256",
                                    "key_id": keys["hmac_key_id"],
                                    "value": hmac_manifest(manifest_bytes, keys["hmac_key"])}}
    if keys["ed25519_private"] is not None:
        out["ed25519"] = {
            "key_id": keys["ed25519_key_id"],
            "public_key": base64.b64encode(keys["ed25519_public"]).decode(),
            "signature": base64.b64encode(keys["ed25519_private"].sign(manifest_bytes)).decode(),
        }
    return out


def public_key_info() -> Dict[str, Any]:
    """What an offline verifier needs (no secret material)."""
    history = public_key_history()
    current = history[0] if history else _public_entry(signing_keys(), current=True)
    info: Dict[str, Any] = {"signing_enabled": signing_enabled(), "hmac_key_id": current["hmac_key_id"],
                            "ed25519": current["ed25519"],
                            # Keys of SECRET_KEY_PREVIOUS: archives signed before a
                            # rotation verify with these (save this JSON as the
                            # verifier's --key-history file).
                            "history": history[1:],
                            "verify_command": ("python -I backend/scripts/verify_run_archive.py PACKAGE "
                                               "--public-key prowl-archive.pub "
                                               "[--key-history prowl-archive-keys.json]")}
    return info


# ---------------------------------------------------------------------------
# Storage backends
# ---------------------------------------------------------------------------


class LocalStore:
    kind = "local"

    def __init__(self, root: Optional[str] = None):
        from app.core.config import settings

        configured = root or getattr(settings, "AGENT_RUN_ARCHIVE_DIR", "") or ""
        self.root = Path(configured or (Path.home() / ".aegis" / "archives")).resolve()

    def put(self, name: str, data: bytes) -> str:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        destination = self.root / name
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
        return str(destination)

    def _checked(self, location: str) -> Path:
        path = Path(location)
        if path.is_symlink():
            raise ArchiveError("archive path is a symlink")
        resolved = path.resolve()
        if self.root not in resolved.parents:
            raise ArchiveError("archive is outside the configured archive directory")
        if not resolved.is_file():
            raise ArchiveError("archive file is missing")
        return resolved

    def fetch(self, location: str) -> Tuple[str, bool]:
        """(local path, is_temporary)."""
        return str(self._checked(location)), False

    def delete(self, location: str) -> None:
        try:
            self._checked(location).unlink()
        except (ArchiveError, FileNotFoundError):
            pass


def _key_ok(key: str) -> bool:
    """No empty, "." or ".." segment, no leading slash, no backslash or control character."""
    if not key or len(key) > 1024 or key.startswith("/") or "\\" in key:
        return False
    if any(ord(c) < 32 or ord(c) == 127 for c in key):
        return False
    return all(part not in ("", ".", "..") for part in key.split("/"))


def _clean_prefix(raw: str) -> str:
    """AGENT_RUN_ARCHIVE_S3_PREFIX, validated at init (s2): no leading slash,
    no "."/".." or empty segment; one trailing slash is ignored."""
    prefix = str(raw).strip()
    if not prefix:
        return ""
    if prefix.startswith("/"):
        raise ArchiveError("AGENT_RUN_ARCHIVE_S3_PREFIX must not start with '/'")
    prefix = prefix[:-1] if prefix.endswith("/") else prefix
    if not _key_ok(prefix):
        raise ArchiveError("AGENT_RUN_ARCHIVE_S3_PREFIX must be a plain key prefix "
                           "(no '..', '.', empty segments, backslashes or control characters)")
    return prefix


class S3Store:
    kind = "s3"

    def __init__(self):
        from app.core.config import settings

        try:
            import boto3  # noqa: F401
        except ImportError as exc:  # pragma: no cover - depends on install
            raise ArchiveError("AGENT_RUN_ARCHIVE_STORAGE=s3 needs boto3 installed") from exc
        self.bucket = (getattr(settings, "AGENT_RUN_ARCHIVE_S3_BUCKET", "") or "").strip()
        if not self.bucket:
            raise ArchiveError("AGENT_RUN_ARCHIVE_S3_BUCKET is required for S3 archives")
        self.prefix = _clean_prefix(getattr(settings, "AGENT_RUN_ARCHIVE_S3_PREFIX", "") or "")
        self.sse = (getattr(settings, "AGENT_RUN_ARCHIVE_S3_SSE", "") or "AES256").strip()
        if self.sse not in ("AES256", "aws:kms"):
            raise ArchiveError("AGENT_RUN_ARCHIVE_S3_SSE must be AES256 or aws:kms")
        self.region = (getattr(settings, "AGENT_RUN_ARCHIVE_S3_REGION", "") or "").strip() or None
        self.endpoint = (getattr(settings, "AGENT_RUN_ARCHIVE_S3_ENDPOINT", "") or "").strip() or None

    def _client(self):
        import boto3

        return boto3.client("s3", region_name=self.region, endpoint_url=self.endpoint)

    def put(self, name: str, data: bytes) -> str:
        key = self._confined(f"{self.prefix}/{name}" if self.prefix else name)
        client = self._client()
        client.put_object(Bucket=self.bucket, Key=key, Body=data, ServerSideEncryption=self.sse,
                          ContentType="application/gzip")
        head = client.head_object(Bucket=self.bucket, Key=key)
        if int(head.get("ContentLength") or -1) != len(data):
            raise ArchiveError("S3 object size differs from the package")
        if head.get("ServerSideEncryption") != self.sse:
            raise ArchiveError("S3 did not confirm the requested server-side encryption")
        return f"s3://{self.bucket}/{key}"

    def _key(self, location: str) -> str:
        prefix = f"s3://{self.bucket}/"
        if not location.startswith(prefix):
            raise ArchiveError("archive is in a different bucket")
        return self._confined(location[len(prefix):])

    def _confined(self, key: str) -> str:
        """s2: a key this store may read, write or delete: well formed and
        under the configured prefix (a stored location from another prefix,
        or one edited to climb out of it, is refused)."""
        if not _key_ok(key):
            raise ArchiveError("archive key is malformed")
        if self.prefix and not key.startswith(self.prefix + "/"):
            raise ArchiveError("archive is outside the configured S3 prefix")
        return key

    def fetch(self, location: str) -> Tuple[str, bool]:
        fd, path = tempfile.mkstemp(prefix="prowl-archive-", suffix=".tar.gz")
        os.close(fd)
        self._client().download_file(self.bucket, self._key(location), path)
        return path, True

    def delete(self, location: str) -> None:
        self._client().delete_object(Bucket=self.bucket, Key=self._key(location))


def get_store(kind: Optional[str] = None):
    from app.core.config import settings

    kind = (kind or getattr(settings, "AGENT_RUN_ARCHIVE_STORAGE", "local") or "local").lower()
    if kind == "s3":
        return S3Store()
    if kind == "local":
        return LocalStore()
    raise ArchiveError(f"unknown archive storage {kind!r}")


# ---------------------------------------------------------------------------
# Collect
# ---------------------------------------------------------------------------


def _iso(value: Any) -> Any:
    return value.isoformat() if isinstance(value, datetime) else value


def _row(row: Any, fields: List[str]) -> Dict[str, Any]:
    return {f: _iso(getattr(row, f, None)) for f in fields}


def _dump(value: Any) -> bytes:
    return json.dumps(value, default=str, sort_keys=True, indent=1).encode()


CONV_FIELDS = ["session_id", "user_id", "organization_id", "title", "mode", "current_phase",
               "is_active", "messages", "execution_summary", "todo_list", "engagement_replay",
               "token_usage", "cost_usd", "llm_chain", "pinned", "category_id", "created_at",
               "updated_at"]
RUN_FIELDS = ["id", "session_id", "organization_id", "user_id", "objective", "mode", "status",
              "reason", "started_at", "deadline_at", "ended_at"]
RECEIPT_FIELDS = ["run_id", "action_id", "event", "tool_name", "target", "phase", "detail",
                  "evidence_ids", "fingerprint", "created_at"]
COVERAGE_FIELDS = ["run_id", "hypothesis_id", "title", "specialist", "status", "attempts",
                   "blocked_reason", "evidence_ids", "updated_at"]


def _evidence_files(organization_id: int, session_id: str) -> List[Tuple[str, bytes]]:
    from app.services.agent.evidence_store import EvidenceStore, session_namespace

    directory = (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()
    if not directory:
        return []
    root = Path(directory) / session_namespace(organization_id, session_id)
    if not root.is_dir() or root.is_symlink():
        return []
    out = []
    for path in sorted(root.glob("*.json")):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 3 * 1024 * 1024:
            continue
        try:
            data = path.read_bytes()
            record = json.loads(data)
        except (OSError, ValueError):
            continue
        if EvidenceStore._valid_record(record, path.stem):
            out.append((f"evidence/{path.stem}.json", data))
    return out


def _traffic_har(organization_id: int, session_id: str) -> Optional[bytes]:
    try:
        from app.services.agent import traffic_workbench as tw

        har = tw.har_document(tw.session_store(organization_id, session_id))
        return _dump(har)
    except Exception:
        logger.debug("archive HAR export skipped", exc_info=True)
        return None


def _workspace_files(organization_id: int, session_id: str) -> Tuple[List[Tuple[str, bytes]], int]:
    """The session workspace as ``workspace/<path>`` members (sec3), capped.

    Returns (members, files skipped over the cap). Links and dot-files are
    left out, as in the workspace listing.
    """
    from app.core.config import settings
    from app.services.agent import session_workspace

    cap = int(getattr(settings, "AGENT_ARCHIVE_WORKSPACE_MAX_BYTES", 64 * 1024 * 1024))
    try:
        base = session_workspace.session_dir(int(organization_id), session_id)
    except Exception:
        return [], 0
    if not os.path.isdir(base) or os.path.islink(base):
        return [], 0
    out: List[Tuple[str, bytes]] = []
    used = skipped = 0
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".")
                             and not os.path.islink(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if name.startswith(".") or os.path.islink(full) or not os.path.isfile(full):
                continue
            size = os.lstat(full).st_size
            if used + size > cap:
                skipped += 1
                continue
            rel = os.path.relpath(full, base).replace(os.sep, "/")
            try:
                with open(full, "rb") as handle:
                    out.append((f"workspace/{rel}", handle.read()))
            except OSError:
                skipped += 1
                continue
            used += size
    return out, skipped


def collect(db: Any, organization_id: int, session_id: str) -> Tuple[List[Tuple[str, bytes]], Dict[str, Any]]:
    from app.models.agent_conversation import AgentConversation
    from app.models.agent_operator_control import AgentOperatorConstraint
    from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage, AgentRunLedger
    from app.models.agent_run_objects import AgentRunGoal, AgentRunRelation
    from app.services.agent.run_outcome import session_findings
    from app.services.agent.run_snapshot import load_run_snapshot

    conv = db.query(AgentConversation).filter(
        AgentConversation.session_id == session_id,
        AgentConversation.organization_id == int(organization_id)).first()
    if conv is None:
        raise ArchiveConflict("Conversation not found")
    runs = (db.query(AgentRunLedger).filter(AgentRunLedger.organization_id == int(organization_id),
                                            AgentRunLedger.session_id == session_id)
            .order_by(AgentRunLedger.started_at).all())
    run_ids = [r.id for r in runs]
    receipts = (db.query(AgentActionReceipt).filter(AgentActionReceipt.run_id.in_(run_ids))
                .order_by(AgentActionReceipt.id).all()) if run_ids else []
    coverage = (db.query(AgentHypothesisCoverage)
                .filter(AgentHypothesisCoverage.run_id.in_(run_ids)).all()) if run_ids else []
    findings = []
    for row in session_findings(db, organization_id, session_id):
        meta = row.metadata_ if isinstance(row.metadata_, dict) else {}
        findings.append({
            "id": row.id, "title": row.title, "asset_id": row.asset_id,
            "severity": str(getattr(row.severity, "value", row.severity)),
            "status": str(getattr(row.status, "value", row.status)),
            "verification_level": row.verification_level,
            "created_by_session": str(meta.get("session_id") or "") == session_id,
            "poe": meta.get("poe"), "fingerprint": meta.get("fingerprint"),
            "evidence_ids": [b.get("evidence_id") for b in (meta.get("evidence") or {}).get("bindings") or []
                             if isinstance(b, dict)] if isinstance(meta.get("evidence"), dict) else [],
        })
    goals = db.query(AgentRunGoal).filter(AgentRunGoal.organization_id == int(organization_id),
                                          AgentRunGoal.session_id == session_id).all()
    relations = db.query(AgentRunRelation).filter(
        AgentRunRelation.organization_id == int(organization_id),
        (AgentRunRelation.child_session_id == session_id)
        | (AgentRunRelation.parent_session_id == session_id)).all()
    constraints = db.query(AgentOperatorConstraint).filter(
        AgentOperatorConstraint.organization_id == int(organization_id),
        AgentOperatorConstraint.session_id == session_id).all()

    files: List[Tuple[str, bytes]] = [
        ("conversation.json", _dump(_row(conv, CONV_FIELDS))),
        ("ledger.json", _dump({
            "runs": [_row(r, RUN_FIELDS) for r in runs],
            "receipts": [_row(r, RECEIPT_FIELDS) for r in receipts],
            "hypothesis_coverage": [_row(r, COVERAGE_FIELDS) for r in coverage],
        })),
        ("brain_snapshot.json", _dump(load_run_snapshot(organization_id, session_id) or {})),
        ("findings.json", _dump(findings)),
        ("goals.json", _dump([_row(g, ["goal_key", "title", "verify", "status", "source",
                                       "evidence_ids", "finding_ids", "note", "proven_at",
                                       "waived_by", "waiver_reason", "waived_at", "created_at"])
                              for g in goals])),
        ("relations.json", _dump([_row(r, ["parent_session_id", "child_session_id", "kind",
                                           "finding_id", "detail", "created_by", "created_at"])
                                  for r in relations])),
        ("constraints.json", _dump([_row(c, ["kind", "text", "origin", "created_by", "active",
                                             "created_at"]) for c in constraints])),
    ]
    evidence = _evidence_files(organization_id, session_id)
    files.extend(evidence)
    har = _traffic_har(organization_id, session_id)
    if har is not None:
        files.append(("traffic.har", har))
    workspace, workspace_skipped = _workspace_files(organization_id, session_id)
    files.extend(workspace)
    counts = {"messages": len(conv.messages or []), "runs": len(runs), "receipts": len(receipts),
              "findings": len(findings), "evidence_records": len(evidence),
              "goals": len(goals), "traffic_har": har is not None,
              "workspace_files": len(workspace), "workspace_skipped": workspace_skipped}
    return files, counts


# ---------------------------------------------------------------------------
# Archive / verify / trim
# ---------------------------------------------------------------------------


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def run_is_live(db: Any, organization_id: int, session_id: str) -> bool:
    from app.models.agent_run_ledger import AgentRunLedger
    from app.services.agent.run_control import has_running_task

    if has_running_task(session_id):
        return True
    row = db.query(AgentRunLedger).filter(
        AgentRunLedger.organization_id == int(organization_id),
        AgentRunLedger.session_id == session_id,
        AgentRunLedger.status == "running", AgentRunLedger.ended_at.is_(None)).first()
    return bool(row and (row.deadline_at is None or row.deadline_at > datetime.utcnow()))


def view(row: Any) -> Dict[str, Any]:
    manifest = row.manifest or {}
    return {
        "id": row.id, "session_id": row.session_id, "storage": row.storage,
        "location": row.location, "sha256": row.sha256, "size_bytes": row.size_bytes,
        "manifest_sha256": manifest.get("_manifest_sha256"),
        "counts": manifest.get("counts") or {}, "files": len(manifest.get("files") or []),
        "signed": bool(manifest.get("signature")),
        "signature_key_ids": manifest.get("signature") or None,
        "status": row.status, "trimmed": bool(row.trimmed), "error": row.error,
        "created_by": row.created_by,
        "created_at": _iso(row.created_at), "verified_at": _iso(row.verified_at),
        "restored_at": _iso(row.restored_at),
        "hold": bool(getattr(row, "hold", False)),
    }


def _verify_kwargs() -> Dict[str, Any]:
    """Keys the server checks with: the current key and SECRET_KEY_PREVIOUS
    keys. A signature made with a key that is no longer in that history reads
    as ``unknown_key`` (not a failure): the recorded package and manifest
    digests still bind the stored bytes to this row."""
    history = key_history()
    return {"hmac_keys": [k["hmac_key"] for k in history],
            "public_keys": [k["ed25519_public"] for k in history if k["ed25519_public"] is not None]}


def _verify_stored(store: Any, location: str, sha: str, manifest_sha: Optional[str]) -> Dict[str, Any]:
    path, temporary = store.fetch(location)
    try:
        return verify_package(path, expect_sha256=sha, expect_manifest_sha256=manifest_sha,
                              **_verify_kwargs())
    finally:
        if temporary:
            try:
                os.unlink(path)
            except OSError:
                pass


def trim_conversation(conv: Any, archive_id: int) -> None:
    messages = list(conv.messages or [])
    kept = messages[-TRIM_KEEP_MESSAGES:]
    conv.messages = [{"role": "system", "content": (
        f"Earlier messages of this run are in archive #{archive_id}. Restore it to see them.")}] + kept
    conv.engagement_replay = []
    conv.archived_at = datetime.utcnow()


def archive_session(organization_id: int, session_id: str, *, created_by: str,
                    trim: bool = False, store: Any = None) -> Dict[str, Any]:
    """Package, store, read back and verify; optionally trim the live row."""
    from app.models.agent_conversation import AgentConversation
    from app.models.agent_run_objects import AgentRunArchive

    store = store or get_store()
    with _session() as db:
        if run_is_live(db, organization_id, session_id):
            raise ArchiveConflict("Stop the run before archiving it")
        files, counts = collect(db, organization_id, session_id)
        created_at = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
        sign = signing_enabled()
        package, manifest = build_package(files, {
            "session_id": session_id, "organization_id": int(organization_id),
            "created_at": created_at, "created_by": created_by, "counts": counts},
            signer=signer if sign else None)
        manifest_bytes_sha = None
        sha = sha256_bytes(package)
        safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in session_id)[:64]
        # f4a: a random part keeps two archives of identical bytes (same second)
        # in separate objects, so deleting one never removes the other's package.
        name = (f"{int(organization_id)}/{safe}-{datetime.utcnow():%Y%m%dT%H%M%S}-{sha[:12]}"
                f"-{uuid.uuid4().hex[:8]}.tar.gz")
        row = AgentRunArchive(organization_id=int(organization_id), session_id=session_id,
                              storage=store.kind, location="", sha256=sha, size_bytes=len(package),
                              manifest={}, status="archived", trimmed=False,
                              created_by=str(created_by)[:64])
        try:
            row.location = store.put(name, package)
            result = _verify_stored(store, row.location, sha, None)
            manifest_bytes_sha = result["manifest_sha256"]
        except Exception as exc:
            row.status = "failed"
            row.error = str(exc)[:1000]
            row.location = row.location or name
            db.add(row)
            db.commit()
            raise ArchiveError(f"archive was not verified: {exc}") from exc
        row.manifest = {"_manifest_sha256": manifest_bytes_sha, "counts": counts,
                        "files": manifest["files"], "created_at": created_at}
        if sign:
            keys = signing_keys()
            row.manifest["signature"] = {"hmac_key_id": keys["hmac_key_id"],
                                         "ed25519_key_id": keys["ed25519_key_id"]}
        row.status = "verified"
        row.verified_at = datetime.utcnow()
        db.add(row)
        db.flush()
        if trim:
            conv = db.query(AgentConversation).filter(
                AgentConversation.session_id == session_id,
                AgentConversation.organization_id == int(organization_id)).first()
            if conv is not None:
                trim_conversation(conv, row.id)
                row.trimmed = True
        db.commit()
        if trim:
            # sec3: a trimmed run is finished; drop its in-memory state (the
            # rows, files and checkpoint stay: the conversation still exists).
            from app.services.agent.session_purge import purge_session

            purge_session(int(organization_id), session_id, durable=False)
        return view(row)


def verify_archive(organization_id: int, archive_id: int) -> Dict[str, Any]:
    from app.models.agent_run_objects import AgentRunArchive

    with _session() as db:
        row = db.query(AgentRunArchive).filter(AgentRunArchive.id == int(archive_id),
                                               AgentRunArchive.organization_id == int(organization_id)).first()
        if row is None:
            raise LookupError("Archive not found")
        try:
            result = _verify_stored(get_store(row.storage), row.location, row.sha256,
                                    (row.manifest or {}).get("_manifest_sha256"))
        except ArchiveError as exc:
            return {"ok": False, "error": str(exc), "archive": view(row)}
        row.verified_at = datetime.utcnow()
        db.commit()
        return {**result, "archive": view(row)}


# ---------------------------------------------------------------------------
# Restore
# ---------------------------------------------------------------------------


def _parse_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", ""))
    except ValueError:
        return None


def restore_archive(organization_id: int, archive_id: int, *, user_id: int) -> Dict[str, Any]:
    """Verify the package, then put back what the live database lacks."""
    from app.models.agent_autonomy_work import AgentRunSnapshot
    from app.models.agent_conversation import AgentConversation
    from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage, AgentRunLedger
    from app.models.agent_run_objects import AgentRunArchive, AgentRunGoal
    from app.models.user import User

    with _session() as db:
        row = db.query(AgentRunArchive).filter(AgentRunArchive.id == int(archive_id),
                                               AgentRunArchive.organization_id == int(organization_id)).first()
        if row is None:
            raise LookupError("Archive not found")
        store = get_store(row.storage)
        path, temporary = store.fetch(row.location)
        try:
            verify_package(path, expect_sha256=row.sha256,
                           expect_manifest_sha256=(row.manifest or {}).get("_manifest_sha256"),
                           **_verify_kwargs())
            manifest, members = read_package(path)
        finally:
            if temporary:
                try:
                    os.unlink(path)
                except OSError:
                    pass
        if manifest.get("session_id") != row.session_id or int(manifest.get("organization_id") or 0) != int(organization_id):
            raise ArchiveError("package belongs to a different run")

        def load(name: str, default: Any) -> Any:
            raw = members.get("data/" + name)
            return json.loads(raw) if raw is not None else default

        restored: Dict[str, Any] = {"conversation": None, "runs": 0, "receipts": 0,
                                    "snapshot": False, "goals": 0, "evidence_records": 0}
        if run_is_live(db, organization_id, row.session_id):
            raise ArchiveConflict("The run is live; stop it before restoring an archive")
        conv_data = load("conversation.json", {})
        conv = db.query(AgentConversation).filter(AgentConversation.session_id == row.session_id).first()
        if conv is not None and conv.organization_id != int(organization_id):
            raise ArchiveError("session id is used by another organization")
        if conv is None:
            owner = conv_data.get("user_id")
            owner_ok = owner and db.query(User.id).filter(
                User.id == int(owner), User.organization_id == int(organization_id)).first()
            conv = AgentConversation(session_id=row.session_id, organization_id=int(organization_id),
                                     user_id=int(owner) if owner_ok else int(user_id))
            db.add(conv)
            for field in ("title", "mode", "current_phase", "messages", "execution_summary",
                          "todo_list", "engagement_replay", "token_usage", "cost_usd", "llm_chain"):
                if field in conv_data:
                    setattr(conv, field, conv_data[field])
            conv.is_active = False
            conv.archived_at = None
            restored["conversation"] = "recreated"
        elif conv.archived_at is not None:
            # f4a: refill only a transcript that archiving trimmed, and merge:
            # messages added after the trim (a continued run) are kept.
            restored["conversation"] = "refilled"
            restored["messages_kept_newer"] = _refill_conversation(conv, conv_data)
            conv.archived_at = None
        else:
            # The live row was never trimmed (or was already restored): it is
            # at least as new as the package, so the transcript stays as is.
            restored["conversation"] = "kept"
        ledger = load("ledger.json", {})
        for run in ledger.get("runs") or []:
            if db.get(AgentRunLedger, run["id"]) is not None:
                continue
            db.add(AgentRunLedger(**{**{k: run[k] for k in ("id", "session_id", "objective", "mode",
                                                            "status", "reason")},
                                     "organization_id": int(organization_id),
                                     "user_id": conv.user_id,
                                     "started_at": _parse_dt(run.get("started_at")) or datetime.utcnow(),
                                     "deadline_at": _parse_dt(run.get("deadline_at")),
                                     "ended_at": _parse_dt(run.get("ended_at"))}))
            db.flush()
            restored["runs"] += 1
            for receipt in [r for r in ledger.get("receipts") or [] if r.get("run_id") == run["id"]]:
                db.add(AgentActionReceipt(**{**{k: receipt.get(k) for k in RECEIPT_FIELDS if k != "created_at"},
                                             "created_at": _parse_dt(receipt.get("created_at")) or datetime.utcnow()}))
                restored["receipts"] += 1
            for cov in [c for c in ledger.get("hypothesis_coverage") or [] if c.get("run_id") == run["id"]]:
                if db.get(AgentHypothesisCoverage, (cov.get("run_id"), cov.get("hypothesis_id"))) is not None:
                    continue
                db.add(AgentHypothesisCoverage(**{**{k: cov.get(k) for k in COVERAGE_FIELDS if k != "updated_at"},
                                                  "updated_at": _parse_dt(cov.get("updated_at")) or datetime.utcnow()}))
        snapshot = load("brain_snapshot.json", {})
        if snapshot and db.get(AgentRunSnapshot, row.session_id) is None and len(row.session_id) <= 64:
            db.add(AgentRunSnapshot(session_id=row.session_id, organization_id=int(organization_id),
                                    payload=snapshot))
            restored["snapshot"] = True
        has_goals = db.query(AgentRunGoal.id).filter(AgentRunGoal.session_id == row.session_id).first()
        if not has_goals:
            for goal in load("goals.json", []):
                db.add(AgentRunGoal(organization_id=int(organization_id), session_id=row.session_id,
                                    goal_key=goal["goal_key"], title=goal["title"],
                                    verify=goal.get("verify") or "", status=goal.get("status") or "open",
                                    source=goal.get("source") or "model",
                                    evidence_ids=goal.get("evidence_ids") or [],
                                    finding_ids=goal.get("finding_ids") or [], note=goal.get("note") or "",
                                    proven_at=_parse_dt(goal.get("proven_at")),
                                    waived_by=goal.get("waived_by"), waiver_reason=goal.get("waiver_reason"),
                                    waived_at=_parse_dt(goal.get("waived_at"))))
                restored["goals"] += 1
        restored["evidence_records"] = _restore_evidence(organization_id, row.session_id, members)
        restored["workspace_files"] = _restore_workspace(organization_id, row.session_id, members)
        row.trimmed = False
        row.restored_at = datetime.utcnow()
        db.commit()
        return {"restored": restored, "archive": view(row)}


def _is_trim_marker(message: Any) -> bool:
    return (isinstance(message, dict) and message.get("role") == "system"
            and "Restore it to see them." in str(message.get("content") or "")
            and str(message.get("content") or "").startswith("Earlier messages of this run are in archive #"))


def merge_messages(archived: List[Any], current: List[Any]) -> Tuple[List[Any], int]:
    """Archived transcript plus whatever the live row gained after the trim.

    The live row holds trim markers and the archive's last messages, then any
    message added since. The longest suffix of the archive that the live row
    starts with is the overlap; everything after it is newer and kept."""
    tail = [m for m in current if not _is_trim_marker(m)]
    overlap = 0
    for size in range(min(len(archived), len(tail)), 0, -1):
        if archived[-size:] == tail[:size]:
            overlap = size
            break
    newer = tail[overlap:]
    return list(archived) + newer, len(newer)


def _refill_conversation(conv: Any, data: Dict[str, Any]) -> int:
    """Put a trimmed row's transcript back without losing newer state.

    Messages are merged (``merge_messages``); cost and token totals never go
    down; other fields are filled only where the live row is empty."""
    messages, newer = merge_messages(list(data.get("messages") or []), list(conv.messages or []))
    conv.messages = messages
    if not conv.engagement_replay and data.get("engagement_replay"):
        conv.engagement_replay = data["engagement_replay"]
    for field in ("title", "mode", "current_phase", "execution_summary", "todo_list", "llm_chain"):
        if field in data and not getattr(conv, field, None):
            setattr(conv, field, data[field])
    try:
        conv.cost_usd = max(float(conv.cost_usd or 0), float(data.get("cost_usd") or 0))
    except (TypeError, ValueError):
        pass
    archived_tokens = data.get("token_usage") if isinstance(data.get("token_usage"), dict) else {}
    tokens = dict(conv.token_usage or {})
    for key, value in archived_tokens.items():
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            current = tokens.get(key)
            tokens[key] = max(current, value) if isinstance(current, (int, float)) else value
        elif key not in tokens:
            tokens[key] = value
    conv.token_usage = tokens
    return newer


def _restore_workspace(organization_id: int, session_id: str, members: Dict[str, bytes]) -> int:
    """Put archived workspace files back where the live folder lacks them."""
    from app.services.agent import session_workspace

    count = 0
    for name, data in members.items():
        if not name.startswith("data/workspace/"):
            continue
        rel = name[len("data/workspace/"):]
        try:
            session_workspace.write_file(int(organization_id), session_id, rel, data,
                                         overwrite=False)
            count += 1
        except Exception:
            logger.debug("workspace restore skipped %s", rel, exc_info=True)
    return count


def _restore_evidence(organization_id: int, session_id: str, members: Dict[str, bytes]) -> int:
    from app.services.agent.evidence_store import EvidenceStore, session_namespace

    directory = (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()
    if not directory:
        return 0
    root = Path(directory) / session_namespace(organization_id, session_id)
    count = 0
    for name, data in members.items():
        if not name.startswith("data/evidence/") or not name.endswith(".json"):
            continue
        artifact_id = name[len("data/evidence/"):-len(".json")]
        target = root / f"{artifact_id}.json"
        if target.exists():
            continue
        try:
            record = json.loads(data)
        except ValueError:
            continue
        if not EvidenceStore._valid_record(record, artifact_id):
            continue
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        count += 1
    return count


# ---------------------------------------------------------------------------
# Batch
# ---------------------------------------------------------------------------


def batch_archive(organization_id: Optional[int], *, older_than_days: Optional[int] = None,
                  trim: bool, created_by: str, limit: int = BATCH_LIMIT,
                  session_ids: Optional[List[str]] = None,
                  checkpoint: Optional[Callable[[], None]] = None) -> Dict[str, Any]:
    """Archive finished, not yet archived runs (admin).

    Either the runs untouched for ``older_than_days`` days, or (f4a) the
    runs named in ``session_ids`` (org-checked; unknown ids are skipped).
    ``checkpoint`` (q5, the scheduler's lease check) runs before each run is
    archived; whatever it raises stops the batch."""
    from app.models.agent_conversation import AgentConversation
    from app.models.agent_run_objects import AgentRunArchive

    if not session_ids and not older_than_days:
        raise ValueError("give older_than_days or session_ids")
    cutoff = None
    skipped: List[Dict[str, Any]] = []
    with _session() as db:
        archived = {sid for (sid,) in db.query(AgentRunArchive.session_id).filter(
            AgentRunArchive.status == "verified").all()}
        query = db.query(AgentConversation.organization_id, AgentConversation.session_id)
        if organization_id is not None:
            query = query.filter(AgentConversation.organization_id == int(organization_id))
        if session_ids:
            wanted = list(dict.fromkeys(str(s) for s in session_ids if s))[:200]
            found = dict((s, o) for o, s in query.filter(AgentConversation.session_id.in_(wanted)).all())
            candidates = []
            for sid in wanted:
                if sid not in found:
                    skipped.append({"session_id": sid, "reason": "not found"})
                elif sid in archived:
                    skipped.append({"session_id": sid, "reason": "already archived"})
                else:
                    candidates.append((found[sid], sid))
        else:
            cutoff = datetime.utcnow() - timedelta(days=max(1, int(older_than_days)))
            query = query.filter(AgentConversation.updated_at < cutoff,
                                 AgentConversation.archived_at.is_(None))
            candidates = [(o, s) for o, s in query.order_by(AgentConversation.updated_at).limit(limit * 4).all()
                          if s not in archived][:max(1, min(int(limit), 200))]
    done, failed = [], []
    for org, sid in candidates:
        if checkpoint is not None:
            checkpoint()
        try:
            done.append(archive_session(org, sid, created_by=created_by, trim=trim))
        except ArchiveConflict as exc:
            skipped.append({"session_id": sid, "reason": str(exc)})
        except Exception as exc:
            failed.append({"session_id": sid, "error": str(exc)[:300]})
    return {"archived": done, "skipped": skipped, "failed": failed,
            "cutoff": cutoff.isoformat() if cutoff else None}


# ---------------------------------------------------------------------------
# Get / hold / delete / retention (f4a)
# ---------------------------------------------------------------------------


class ArchiveHeld(ArchiveConflict):
    """The archive is under legal hold."""


def get_archive(db: Any, organization_id: int, archive_id: int) -> Dict[str, Any]:
    from app.models.agent_run_objects import AgentRunArchive

    row = db.query(AgentRunArchive).filter(AgentRunArchive.id == int(archive_id),
                                           AgentRunArchive.organization_id == int(organization_id)).first()
    if row is None:
        raise LookupError("Archive not found")
    out = view(row)
    out["manifest_files"] = [{"path": f.get("path"), "size": f.get("size")}
                             for f in (row.manifest or {}).get("files") or []
                             if isinstance(f, dict)][:500]
    return out


def set_hold(organization_id: int, archive_id: int, hold: bool) -> Dict[str, Any]:
    from app.models.agent_run_objects import AgentRunArchive

    with _session() as db:
        row = db.query(AgentRunArchive).filter(AgentRunArchive.id == int(archive_id),
                                               AgentRunArchive.organization_id == int(organization_id)).first()
        if row is None:
            raise LookupError("Archive not found")
        row.hold = bool(hold)
        db.commit()
        return view(row)


def _delete_row(db: Any, row: Any) -> Dict[str, Any]:
    """Remove the stored package, then the row. A store failure keeps the row."""
    from app.models.agent_run_objects import AgentRunArchive

    out = {"id": row.id, "session_id": row.session_id, "sha256": row.sha256}
    shared = row.location and db.query(AgentRunArchive.id).filter(
        AgentRunArchive.location == row.location, AgentRunArchive.storage == row.storage,
        AgentRunArchive.id != row.id).first() is not None
    if row.location and not shared:  # older rows may share one object
        try:
            get_store(row.storage).delete(row.location)  # a missing package is not an error
        except Exception as exc:
            raise ArchiveError(f"stored package could not be deleted: {exc}") from exc
    db.delete(row)
    return out


def delete_archives(organization_id: int, archive_ids: List[int], *,
                    checkpoint: Optional[Callable[[], None]] = None) -> Dict[str, Any]:
    """Delete archives of the org by id: package first, then the row.

    Held archives are refused. A run whose transcript is still trimmed by the
    deleted archive keeps its marker (the earlier messages are then gone);
    callers are told so in ``trimmed_runs``."""
    from app.models.agent_run_objects import AgentRunArchive

    ids = list(dict.fromkeys(int(i) for i in archive_ids))[:200]
    deleted, refused = [], []
    with _session() as db:
        rows = {r.id: r for r in db.query(AgentRunArchive).filter(
            AgentRunArchive.id.in_(ids), AgentRunArchive.organization_id == int(organization_id)).all()}
        for archive_id in ids:
            if checkpoint is not None:
                checkpoint()  # q5: a scheduled purge stops once its lease is lost
            row = rows.get(archive_id)
            if row is None:
                refused.append({"id": archive_id, "reason": "not found"})
                continue
            if getattr(row, "hold", False):
                refused.append({"id": archive_id, "reason": "under legal hold"})
                continue
            try:
                item = _delete_row(db, row)
                item["trimmed_run"] = bool(row.trimmed)
                db.commit()
                deleted.append(item)
            except Exception as exc:
                db.rollback()
                refused.append({"id": archive_id, "reason": str(exc)[:300]})
    return {"deleted": deleted, "refused": refused}


def purge_expired(organization_id: int, retention_days: int, *, limit: int = 200,
                  now: Optional[datetime] = None,
                  checkpoint: Optional[Callable[[], None]] = None) -> Dict[str, Any]:
    """Retention: delete the org's archives older than N days that are not held."""
    from app.models.agent_run_objects import AgentRunArchive

    if int(retention_days or 0) <= 0:
        return {"deleted": [], "refused": [], "cutoff": None}
    cutoff = (now or datetime.utcnow()) - timedelta(days=int(retention_days))
    with _session() as db:
        ids = [r[0] for r in db.query(AgentRunArchive.id).filter(
            AgentRunArchive.organization_id == int(organization_id),
            AgentRunArchive.created_at < cutoff,
            AgentRunArchive.hold.is_(False)).order_by(AgentRunArchive.id).limit(int(limit)).all()]
    result = (delete_archives(organization_id, ids, checkpoint=checkpoint) if ids
              else {"deleted": [], "refused": []})
    result["cutoff"] = cutoff.isoformat()
    return result


def list_archives(db: Any, organization_id: int, session_id: Optional[str] = None) -> List[Dict[str, Any]]:
    from app.models.agent_run_objects import AgentRunArchive

    query = db.query(AgentRunArchive).filter(AgentRunArchive.organization_id == int(organization_id))
    if session_id:
        query = query.filter(AgentRunArchive.session_id == session_id)
    return [view(r) for r in query.order_by(AgentRunArchive.id.desc()).limit(200).all()]
